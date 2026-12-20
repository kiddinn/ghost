# Copyright 2026 Kiddaland ehf. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Investigator agent: decomposes questions and assesses completeness."""

import json
import logging
import re

from ghost_investigator.base_agent import (
    BaseInvestigatorAgent,
)
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.manager import AgentManager
from ghost_investigator.forensic_knowledge import (
    build_tactic_checklist,
    describe_data_types,
)
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.sigs.assessment import (
    Contradiction,
    Hypothesis,
    HypothesisOutcome,
    InvestigationAssessment,
    IterationSummary,
)
from ghost_investigator.sigs.common_models import (
    CompletionReason,
    EntityRef,
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.helpers import (
    compact_finding_for_llm,
    is_substantive_finding,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.text_utils import (
    keyword_similarity,
)
from ghost_investigator.retrieval import (
    retrieve_findings_for_llm,
)

logger = logging.getLogger(
    'ghost_investigator.agents.investigator_agent'
)


_NARROW_QUESTION_WORDS_RE = re.compile(
    r'\b(?:what|which|how|where|when|who)\b', re.IGNORECASE,
)


# Filename-like (``foo.exe``, ``447018D5-00000006.eml``), hash-like
# (32-64 hex digits), or quoted token. Each pattern is non-greedy so
# composite question text does not accidentally swallow the rest of
# the sentence.
_ARTEFACT_PATTERNS = (
    re.compile(
        r'\b[A-Za-z0-9_][A-Za-z0-9_\-]*\.'
        r'(?:eml|exe|dll|zip|tar|gz|bin|sys|ps1|bat|'
        r'cmd|js|vbs|hta|pdf|docx|xlsx|pptx|msi|'
        r'lnk|reg|csv|log|txt|pem|crt|cer|der|p12|'
        r'pfx|key|jks|json|yaml|yml|xml|html|htm)\b',
        re.IGNORECASE,
    ),
    re.compile(r'\b[a-fA-F0-9]{32,64}\b'),
    re.compile(r'"[^"]{3,80}"'),
    re.compile(r"'[^']{3,80}'"),
)


def _is_narrow_artefact_lookup(question: str) -> bool:
    """True iff ``question`` looks like a narrow factual lookup.

    Three conjuncts (all must hold):
      1. Question is under ~120 characters of meaningful prose.
      2. Question contains a what / which / how-flavour word.
      3. Question mentions a specific named artefact (filename,
         hash, or quoted token).

    A non-empty result here drives ``decompose`` to emit a
    ``scope_hint`` that asks the planner to stay narrow.
    Conservative on purpose -- a missed positive just runs the
    full decomposition (no correctness loss); a false positive
    narrows an investigation question (one wasted iteration).
    """
    q = question.strip()
    if not q or len(q) > 120:
        return False
    if not _NARROW_QUESTION_WORDS_RE.search(q):
        return False
    return any(
        pat.search(q) for pat in _ARTEFACT_PATTERNS
    )


def _artefact_token(question: str) -> str | None:
    """Return the first artefact token in ``question`` or ``None``.

    Used as the grouping key for narrow-lookup dedup: two
    sub-questions targeting different artefacts are never
    treated as duplicates, regardless of textual overlap.
    The match is lower-cased and stripped of surrounding
    quotes so ``"foo.eml"`` and ``foo.eml`` collide.
    """
    for pat in _ARTEFACT_PATTERNS:
        match = pat.search(question)
        if match:
            return match.group(0).strip('\'"').lower()
    return None


# Coarse field-family taxonomy used for narrow-lookup dedup.
# Two sub-questions targeting the SAME artefact are treated as
# duplicates when their derived family sets overlap on at
# least one family. The taxonomy is intentionally coarse:
# false positives waste a sub-question (small cost); false
# negatives leave the LLM's duplicates intact (more wasted
# tokens). When in doubt, prefer over-grouping.
_FIELD_FAMILIES: tuple[tuple[str, frozenset[str]], ...] = (
    ('headers', frozenset({
        'header', 'headers', 'subject', 'sender',
        'recipient', 'sent', 'received', 'cc', 'bcc',
        'message-id', 'return-path', 'mime',
        'content-type', 'timezone', 'utc', 'offset',
        'address', 'email', 'reply', 'envelope',
    })),
    ('content', frozenset({
        'body', 'message', 'text', 'content',
        'attachment', 'attachments', 'payload', 'data',
        'raw',
    })),
    ('timestamps', frozenset({
        'timestamp', 'timestamps', 'time', 'when',
        'date', 'created', 'modified', 'written',
        'mtime', 'atime', 'ctime', 'birth',
    })),
    ('identity', frozenset({
        'user', 'username', 'owner', 'sid', 'uid',
        'gid', 'account', 'name', 'author', 'creator',
        'principal',
    })),
    ('structure', frozenset({
        'size', 'length', 'format', 'type', 'count',
        'version', 'extension', 'hash', 'signature',
        'compression',
    })),
)


def _field_families(question: str) -> frozenset[str]:
    """Classify a question's substantive tokens into families.

    Returns the set of family names whose keyword set
    intersects ``question``'s lowercase alphabetic tokens.
    Empty when no family keyword appears.
    """
    tokens = set(re.findall(r'[a-z]{3,}', question.lower()))
    return frozenset(
        family_name
        for family_name, family_keywords in _FIELD_FAMILIES
        if tokens & family_keywords
    )


def _dedupe_narrow_lookups(
    sub_questions: list[SubQuestion],
) -> list[SubQuestion]:
    """Collapse sub-questions that target the same artefact+family.

    Groups by the first artefact token in each question. Within
    each artefact group, two sub-questions are treated as
    duplicates UNLESS both classify into clearly disjoint
    field families (see ``_FIELD_FAMILIES``). Concretely:

      - both empty / unclassified -> duplicate (no
        distinguishing field, same artefact = same answer)
      - one empty, one classified -> duplicate (the empty
        side adds no signal beyond what the classified side
        already covers)
      - both classified, overlapping families -> duplicate
      - both classified, disjoint families -> PRESERVE both

    The highest-priority sub-question (lowest ``.priority``
    int) from each duplicate cluster survives; ties broken by
    original index. Sub-questions without a detectable
    artefact pass through unchanged (no grouping key to dedup
    against).

    Returns a list in the original input order, with
    duplicates removed.
    """
    if len(sub_questions) < 2:
        return list(sub_questions)

    buckets: dict[str, list[int]] = {}
    pass_through: list[int] = []
    for idx, sub_q in enumerate(sub_questions):
        token = _artefact_token(sub_q.question)
        if token is None:
            pass_through.append(idx)
            continue
        buckets.setdefault(token, []).append(idx)

    keep_indices: set[int] = set(pass_through)
    for indices in buckets.values():
        if len(indices) == 1:
            keep_indices.add(indices[0])
            continue
        # Union-find clusters of same-family duplicates.
        families = {
            i: _field_families(sub_questions[i].question)
            for i in indices
        }
        parent = {i: i for i in indices}

        def find(node: int) -> int:
            while parent[node] != node:
                parent[node] = parent[parent[node]]
                node = parent[node]
            return node

        def union(a: int, b: int) -> None:
            ra, rb = find(a), find(b)
            if ra != rb:
                parent[ra] = rb

        for i, j in _pairs(indices):
            fam_i, fam_j = families[i], families[j]
            # Same artefact + both classified into clearly
            # DISJOINT families => preserve both (e.g.
            # "sender" headers vs "attachments" content).
            # Every other case (overlap, or either side
            # unclassified) treats them as duplicates: a
            # narrow-lookup sub-question with no
            # distinguishing field keywords adds no
            # information that the other isn't already
            # extracting from the same artefact.
            if fam_i and fam_j and not (fam_i & fam_j):
                continue
            union(i, j)

        clusters: dict[int, list[int]] = {}
        for i in indices:
            clusters.setdefault(find(i), []).append(i)
        for cluster in clusters.values():
            winner = min(
                cluster,
                key=lambda i: (
                    sub_questions[i].priority, i,
                ),
            )
            keep_indices.add(winner)

    return [
        sub_questions[i]
        for i in sorted(keep_indices)
    ]


def _pairs(indices: list[int]):
    """Yield every ``(i, j)`` pair with i < j."""
    for a in range(len(indices)):
        for b in range(a + 1, len(indices)):
            yield indices[a], indices[b]


_NARROW_SCOPE_HINT = (
    'This is a narrow factual lookup against a specific named '
    'artefact. Produce EXACTLY 1 sub-question that targets the '
    'artefact directly (the investigation pipeline supports '
    'OpenRelik retrieval mid-iteration, so fetching file content '
    'and extracting the answer line via grep/strings/json/xml/pe/'
    'plist is in scope). Do NOT also produce a duplicate '
    'timeline-events sub-question -- the artefact extraction is '
    'the authoritative answer for narrow lookups, and a parallel '
    'Timesketch query against indexed events is redundant. Do '
    'not expand into kill-chain reasoning unless the artefact '
    'retrieval directly surfaces other named entities.'
)


def _sort_by_priority(sub_question: SubQuestion) -> int:
    """Return the priority value for sorting."""
    return sub_question.priority


# Bounds on the learned-context block: cross-case priors are a
# soft nudge, so cap how much past data is injected (token cost
# is real -- see plans/forensic_knowledge_expansion_v1.md Step 5,
# which deliberately opts out of token-neutrality for this hook).
_LEARNED_MAX_DECOMPOSITIONS = 2
_LEARNED_MAX_SUBQS_EACH = 3
_LEARNED_MAX_PROFILES = 2
_LEARNED_MAX_TACTICS_FOR_SOURCES = 3
_LEARNED_MAX_SOURCES_EACH = 3
_LEARNED_SUMMARY_CAP = 200


def _format_learned_context(
    memory_agent: object | None,
    tactic_ids: list[str],
) -> str:
    """Assemble cross-case learning for the decomposer prompt.

    Consumes three previously-orphaned ``MemoryAgent`` learning
    loops (Step 5): similar past decompositions, similar
    investigation profiles, and effective data sources per
    tactic. All recall is keyword/tactic-keyed SQLite (no LLM
    call). Output is bounded and returned as compact text;
    returns ``''`` when memory is unavailable, no tactics were
    classified, or nothing relevant was recorded.
    """
    if memory_agent is None or not tactic_ids:
        return ''

    sections: list[str] = []
    try:
        decomps = memory_agent.get_similar_decompositions(
            tactic_ids,
        )
    except (ValueError, AttributeError, RuntimeError):
        decomps = []
    lines: list[str] = []
    for d in decomps[:_LEARNED_MAX_DECOMPOSITIONS]:
        subqs = d.get('sub_questions') or []
        rendered = '; '.join(
            str(s)[:80]
            for s in subqs[:_LEARNED_MAX_SUBQS_EACH]
        )
        if rendered:
            lines.append(
                '- ({0:.0%}) {1}'.format(
                    d.get('overall_confidence', 0.0),
                    rendered,
                )
            )
    if lines:
        sections.append(
            'Sub-question patterns that resolved well in '
            'similar past cases:\n' + '\n'.join(lines)
        )

    try:
        profiles = memory_agent.get_similar_profiles(
            tactic_ids,
        )
    except (ValueError, AttributeError, RuntimeError):
        profiles = []
    plines: list[str] = []
    for p in profiles[:_LEARNED_MAX_PROFILES]:
        summary = (
            p.get('key_findings_summary') or ''
        ).strip()
        if summary:
            plines.append(
                '- ' + summary[:_LEARNED_SUMMARY_CAP]
            )
    if plines:
        sections.append(
            'Key findings from similar past incidents:\n'
            + '\n'.join(plines)
        )

    src_lines: list[str] = []
    for tid in tactic_ids[:_LEARNED_MAX_TACTICS_FOR_SOURCES]:
        try:
            ranked = memory_agent.get_effective_data_sources(
                tid,
            )
        except (ValueError, AttributeError, RuntimeError):
            ranked = []
        if not ranked:
            continue
        rendered = ', '.join(
            '{0} ({1:.0%})'.format(dt, score)
            for dt, score in ranked[:_LEARNED_MAX_SOURCES_EACH]
        )
        src_lines.append('- {0}: {1}'.format(tid, rendered))
    if src_lines:
        sections.append(
            'Data sources that proved effective per tactic:\n'
            + '\n'.join(src_lines)
        )

    return '\n\n'.join(sections)


def _format_entity_line(ref: EntityRef) -> str:
    """Render one EntityRef as ``type=canonical`` (+aliases)."""
    base = '{0}={1}'.format(
        ref.entity_type, ref.canonical,
    )
    if ref.aliases:
        return '{0} (aliases: {1})'.format(
            base, ', '.join(ref.aliases),
        )
    return base


def _apply_terminal_findings_override(
    assessment: InvestigationAssessment,
    findings: list[SubQuestionFinding],
) -> InvestigationAssessment:
    """Force completion when no open thread remains.

    "Terminal" here means a finding the loop cannot productively
    re-investigate: ANSWERED, PARTIAL, NEGATIVE (the asserted
    event provably did not occur), or INSUFFICIENT_DATA (data
    needed is absent). UNANSWERED is the *only* status another
    iteration could plausibly resolve, so as long as one open
    UNANSWERED thread remains we let the LLM keep going.

    The override fires only when the LLM said incomplete but the
    findings disagree -- i.e. every finding is terminal. The
    completion_reason picked depends on the mix:

    - any INSUFFICIENT_DATA present -> ``BOUNDED_BY_DATA``
      (collection-bound; further data would help).
    - otherwise (all ANSWERED/PARTIAL/NEGATIVE) -> if any
      NEGATIVE is present, ``CANNOT_ANSWER`` -- we have data
      and the data says no. If the mix is purely ANSWERED/
      PARTIAL the LLM should already have said complete; we
      defer to whatever it returned and don't override.
    """
    if assessment.is_complete:
        return assessment
    if not findings:
        return assessment
    no_unanswered = all(
        f.status != FindingStatus.UNANSWERED
        for f in findings
    )
    if not no_unanswered:
        return assessment
    has_insufficient = any(
        f.status == FindingStatus.INSUFFICIENT_DATA
        for f in findings
    )
    has_negative = any(
        f.status == FindingStatus.NEGATIVE
        for f in findings
    )
    if has_insufficient:
        reason = CompletionReason.BOUNDED_BY_DATA
        log_label = 'bounded_by_data'
    elif has_negative:
        reason = CompletionReason.CANNOT_ANSWER
        log_label = 'cannot_answer'
    else:
        # Defer to the LLM rather than force a completion the
        # assessor explicitly rejected.
        return assessment
    logger.info(
        'Assessor: forcing is_complete=True (%s): no '
        'open UNANSWERED threads across %d finding(s).',
        log_label, len(findings),
    )
    return assessment.model_copy(
        update={
            'is_complete': True,
            'completion_reason': reason,
        },
    )


# Legacy alias kept for any external import; new code should
# call _apply_terminal_findings_override directly.
_apply_bounded_by_data_override = (
    _apply_terminal_findings_override
)


def _apply_hypothesis_coverage_override(
    assessment: InvestigationAssessment,
    hypotheses: list[Hypothesis],
) -> InvestigationAssessment:
    """Force ``is_complete=False`` while any hypothesis is OPEN.

    Step 6 of the per-sub-question hypothesis refactor:
    completion now requires every hypothesis to have resolved
    past ``OPEN`` (PROVED, DISPROVED, or INCONCLUSIVE). The
    LLM is told this in its honesty rules but the
    deterministic override guarantees the invariant even if
    the LLM forgets. Each remaining ``OPEN`` hypothesis is
    surfaced as a ``missing_aspect`` so follow-up generation
    has a direct hook to attack it.
    """
    if not hypotheses:
        return assessment
    open_hypotheses = [
        h for h in hypotheses
        if h.outcome == HypothesisOutcome.OPEN
    ]
    if not open_hypotheses:
        return assessment
    if not assessment.is_complete:
        # Already incomplete; still surface open hypotheses
        # as missing_aspects so follow-up generation hits them.
        existing = list(assessment.missing_aspects)
    else:
        logger.info(
            'Assessor: forcing is_complete=False -- %d '
            'hypothesis/hypotheses still OPEN.',
            len(open_hypotheses),
        )
        existing = list(assessment.missing_aspects)
    new_aspects = list(existing)
    for hyp in open_hypotheses:
        aspect = (
            'Hypothesis still OPEN: {0}'.format(
                hyp.statement.strip()[:200],
            )
        )
        if aspect not in new_aspects:
            new_aspects.append(aspect)
    return assessment.model_copy(update={
        'is_complete': False,
        'missing_aspects': new_aspects,
    })


def _apply_open_anomaly_override(
    assessment: InvestigationAssessment,
    open_anomalies: list[Contradiction],
) -> InvestigationAssessment:
    """Force ``is_complete=False`` when genuine anomalies are open.

    Contradictions classified as ``GENUINE_ANOMALY`` by the
    arbiter must not be swept under the rug by a confident
    LLM — they represent cross-iteration evidence conflicts
    that a human analyst is entitled to see resolved.  Each
    anomaly is injected into ``missing_aspects`` so the
    follow-up generator gets a chance to target it.
    """
    if not open_anomalies:
        return assessment
    anomaly_aspects: list[str] = []
    for anomaly in open_anomalies:
        entity_hint = ''
        if anomaly.entity_key:
            entity_hint = ' ({0}={1})'.format(
                anomaly.entity_key[0],
                anomaly.entity_key[1],
            )
        summary = anomaly.explanation or (
            'conflicting findings via {0}'.format(
                anomaly.detector,
            )
        )
        anomaly_aspects.append(
            'Resolve conflicting evidence{0}: {1}'.format(
                entity_hint, summary,
            )
        )
    merged = list(anomaly_aspects) + [
        a for a in assessment.missing_aspects
        if a not in anomaly_aspects
    ]
    logger.info(
        'Assessor: forcing is_complete=False; %d '
        'unresolved anomaly pair(s) in flight.',
        len(open_anomalies),
    )
    return assessment.model_copy(
        update={
            'is_complete': False,
            'missing_aspects': merged,
            'completion_reason': (
                CompletionReason.UNSPECIFIED
            ),
        },
    )


def _filter_gap_blocked_aspects(
    missing_aspects: list[str],
    findings: list[SubQuestionFinding],
) -> list[str]:
    """Drop missing aspects already proven to be collection gaps.

    If any INSUFFICIENT_DATA finding's sub-question shares a
    meaningful term with a missing aspect, that aspect is
    considered gap-blocked and dropped so the follow-up
    generator does not waste an iteration re-asking it.
    """
    if not missing_aspects:
        return missing_aspects
    gap_findings = [
        f for f in findings
        if f.status == FindingStatus.INSUFFICIENT_DATA
    ]
    if not gap_findings:
        return missing_aspects
    gap_terms: set[str] = set()
    for f in gap_findings:
        for word in f.sub_question.lower().split():
            stripped = word.strip('?.,;:"\'()[]{}')
            if len(stripped) >= 4:
                gap_terms.add(stripped)
    if not gap_terms:
        return missing_aspects
    kept: list[str] = []
    for aspect in missing_aspects:
        lowered = aspect.lower()
        overlap = sum(
            1 for term in gap_terms if term in lowered
        )
        if overlap >= 2:
            logger.debug(
                'Follow-up: skipping gap-blocked '
                'aspect %r (overlap=%d).',
                aspect[:60], overlap,
            )
            continue
        kept.append(aspect)
    return kept


class InvestigatorAgent(BaseInvestigatorAgent):
    """Controls investigation decomposition and evaluation.

    Responsible for:
      - Breaking the main question into targeted
        sub-questions.
      - Assessing whether accumulated findings adequately
        answer the question.
      - Generating focused follow-up questions when gaps
        remain.
    """

    NAME = 'investigator'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        """Initialise the agent with its DSPy modules.

        Args:
            config (InvestigatorConfig): Top-level
                investigator configuration.
            factory: Shared module factory.  Required so
                DSPy modules are instantiated (and cached)
                exactly once per investigation.
        """
        super().__init__(config)
        self._classify_attack_module = (
            factory.classify_attack
        )
        self._decompose_module = (
            factory.decompose_question
        )
        self._assess_module = (
            factory.assess_completeness
        )
        self._followup_module = (
            factory.generate_followup
        )
        self._summarise_module = (
            factory.summarise_iterations
        )

    def _classify_tactics(
        self, question: str,
    ) -> list[str]:
        """Classify a question into MITRE ATT&CK tactics.

        Args:
            question (str): The forensic question.

        Returns:
            List of tactic IDs (e.g. ``['TA0001']``).
            Empty list on failure.
        """
        try:
            with self._use_lm():
                result = self._classify_attack_module(
                    question=question,
                )
            tactic_ids = result.tactic_ids
            if isinstance(tactic_ids, list):
                return [
                    t for t in tactic_ids
                    if isinstance(t, str)
                    and t.startswith('TA')
                ]
            return []
        except (
            ValueError,
            AttributeError,
            RuntimeError,
        ) as exception:
            logger.debug(
                'ATT&CK classification failed: %s',
                exception,
            )
            return []

    def decompose(
        self,
        question: str,
        schema: SchemaSummary,
        previous_findings: (
            list[SubQuestionFinding] | None
        ) = None,
        analyst_guidance: str = '',
        investigation_playbook: str = '',
        multi_platform_hint: str = '',
        memory_agent: object | None = None,
        case_anchors: str = '',
    ) -> tuple[InvestigationPlan, list[str]]:
        """Break the main question into sub-questions.

        First classifies the question into MITRE ATT&CK
        tactics, then builds a tactic evidence checklist
        filtered by available schema data. The checklist
        guides the decomposer to cover the kill chain.

        When previous_findings are provided the agent will
        skip already-answered aspects and focus only on what
        remains unknown.

        Args:
            question (str): The main forensic question to
                investigate.
            schema (SchemaSummary): Summary of data available
                in the sketch.
            previous_findings (list[SubQuestionFinding] | None):
                Optional findings from a prior investigation
                session to provide context and avoid
                repetition.
            analyst_guidance (str): Plain-text summary of
                analyst directives. Empty when no analyst
                input has been received.
            investigation_playbook (str): Formatted playbook
                text for the matched incident type. Empty
                when no playbook matched.
            multi_platform_hint (str): Comma-separated
                list of detected platforms. Empty when
                only one platform is detected.
            memory_agent (object | None): Optional cross-case
                memory. When provided, learned context (similar
                past decompositions, investigation profiles,
                and effective data sources for the classified
                tactics) is recalled and passed to the
                decomposer as soft prior guidance.

        Returns:
            Tuple of (InvestigationPlan, tactic_ids). The
            plan contains prioritised sub-questions. The
            tactic_ids are the MITRE ATT&CK tactic IDs
            identified by the classifier (may be empty).
        """
        previous_summary = ''
        if previous_findings:
            summaries = [
                '- [{0:s}] {1:s}'.format(
                    f.status.value, f.sub_question,
                )
                for f in previous_findings
            ]
            previous_summary = '\n'.join(summaries)

        schema_description = schema.description
        if schema.data_coverage_summary:
            described = describe_data_types(
                schema.data_sources[:12],
            )
            sources_line = ', '.join(
                '{0} ({1})'.format(dt, label)
                if label else dt
                for dt, label in described
            )
            schema_description = (
                '{0}\n\nForensic coverage: {1}'
                '\nAvailable artefacts: {2}'
            ).format(
                schema.description,
                schema.data_coverage_summary,
                sources_line,
            )

        tactic_ids = self._classify_tactics(question)
        tactic_checklist = ''
        if tactic_ids:
            tactic_checklist = build_tactic_checklist(
                tactic_ids,
                schema_data_types=schema.data_sources,
            )
            logger.debug(
                'ATT&CK tactics for %r: %s '
                '(%d checklist lines)',
                question[:60],
                ', '.join(tactic_ids),
                tactic_checklist.count('\n') + 1
                if tactic_checklist else 0,
            )

        learned_context = _format_learned_context(
            memory_agent, tactic_ids,
        )

        if _is_narrow_artefact_lookup(question):
            scope_hint = _NARROW_SCOPE_HINT
            max_subqs = 1
            logger.info(
                'Narrow factual lookup detected; '
                'capping decomposition at 1 sub-question '
                '(v4 Phase 9.6: artefact extraction is the '
                'authoritative answer; a parallel timeline '
                'sub-question would be redundant).',
            )
        else:
            scope_hint = ''
            max_subqs = (
                self._config.investigation.max_sub_questions
            )

        with self._use_lm():
            result = self._decompose_module(
                question=question,
                schema_description=schema_description,
                max_sub_questions=max_subqs,
                previous_findings_summary=(
                    previous_summary
                ),
                analyst_guidance=analyst_guidance,
                tactic_checklist=tactic_checklist,
                investigation_playbook=(
                    investigation_playbook
                ),
                multi_platform_hint=(
                    multi_platform_hint
                ),
                scope_hint=scope_hint,
                learned_context=learned_context,
                case_anchors=case_anchors,
            )

        plan: InvestigationPlan = (
            result.investigation_plan
        )
        sub_questions = sorted(
            plan.sub_questions,
            key=_sort_by_priority,
        )
        # v4 Phase 9.6: when the planner emits multiple
        # sub-questions for a narrow lookup, collapse same-
        # artefact + same-field-family duplicates while
        # preserving genuinely distinct sub-questions. Earlier
        # versions of this guard hard-truncated to ``[:1]``,
        # which threw away legitimately distinct narrow-lookup
        # follow-ups; the dedup pass is the principled
        # replacement.
        if (
            _is_narrow_artefact_lookup(question)
            and len(sub_questions) > 1
        ):
            deduped = _dedupe_narrow_lookups(sub_questions)
            if len(deduped) < len(sub_questions):
                logger.info(
                    'Narrow-lookup dedup collapsed %d sub-'
                    'questions to %d (same-artefact+field-'
                    'family duplicates merged).',
                    len(sub_questions), len(deduped),
                )
            sub_questions = deduped
        return (
            InvestigationPlan(
                sub_questions=sub_questions,
                reasoning=plan.reasoning,
            ),
            tactic_ids,
        )

    def assess(
        self,
        question: str,
        all_findings: list[SubQuestionFinding],
        current_iteration_start: int = 0,
        analyst_guidance: str = '',
        open_anomalies: list[Contradiction] | None = None,
        iteration_summaries: (
            list[IterationSummary] | None
        ) = None,
        hypotheses: list[Hypothesis] | None = None,
    ) -> InvestigationAssessment:
        """Assess whether the investigation is sufficient.

        Receives ALL accumulated findings across every
        iteration so the assessment has the full picture.
        ``current_iteration_start`` tells the LLM which
        findings are new.

        Args:
            question (str): The original forensic question.
            all_findings (list[SubQuestionFinding]): Every
                finding from all iterations so far.
            current_iteration_start (int): Index into
                all_findings where the current iteration
                begins.
            analyst_guidance: Plain-text summary of analyst
                HITL directives.
            open_anomalies: Unresolved ``GENUINE_ANOMALY``
                contradictions.  When non-empty, the assessor
                deterministically forces ``is_complete=False``
                and injects each anomaly as a missing aspect
                so follow-ups can target resolution.
            iteration_summaries: Append-only snapshots that
                compress past-iteration findings.  When
                non-empty, findings whose index falls before
                the latest snapshot's ``findings_end_idx`` are
                replaced by the snapshots in the LLM prompt;
                only "recent" findings (since the last
                snapshot) are sent verbatim.

        Returns:
            InvestigationAssessment with completeness flag
            and any identified gaps.
        """
        cfg = self._config.investigation
        summaries = list(iteration_summaries or [])
        if summaries:
            cutoff = summaries[-1].findings_end_idx
        else:
            cutoff = 0
        cutoff = max(0, min(cutoff, len(all_findings)))
        recent_findings = all_findings[cutoff:]
        recent_iteration_start = max(
            0, current_iteration_start - cutoff,
        )
        capped = retrieve_findings_for_llm(
            query_context=question,
            findings=recent_findings,
            max_total=cfg.max_findings_for_llm,
            enabled=cfg.retrieval_enabled,
        )
        prior_summaries_json = (
            json.dumps(
                [s.model_dump() for s in summaries],
                default=str,
            )
            if summaries
            else ''
        )
        hypotheses_payload = list(hypotheses or [])
        hypothesis_outcomes_summary = (
            json.dumps(
                [
                    {
                        'idx': h.sub_question_idx,
                        'statement': h.statement[:200],
                        'outcome': h.outcome.value,
                        'confidence': h.confidence,
                    }
                    for h in hypotheses_payload
                ],
                default=str,
            )
            if hypotheses_payload
            else ''
        )
        with self._use_lm():
            result = self._assess_module(
                original_question=question,
                findings=json.dumps(
                    [
                        compact_finding_for_llm(f)
                        for f in capped
                    ],
                    default=str,
                ),
                current_iteration_start=min(
                    recent_iteration_start,
                    len(capped),
                ),
                analyst_guidance=analyst_guidance,
                prior_iteration_summaries=(
                    prior_summaries_json
                ),
                hypothesis_outcomes_summary=(
                    hypothesis_outcomes_summary
                ),
            )
        assessment = _apply_terminal_findings_override(
            result.assessment, all_findings,
        )
        assessment = _apply_hypothesis_coverage_override(
            assessment, hypotheses_payload,
        )
        return _apply_open_anomaly_override(
            assessment, list(open_anomalies or []),
        )

    def summarise_iterations(
        self,
        question: str,
        findings: list[SubQuestionFinding],
        iteration: int,
        findings_start_idx: int,
    ) -> IterationSummary | None:
        """Compress past-iteration findings into a snapshot.

        Args:
            question: The original forensic question.
            findings: Full ``state.findings`` list. The
                snapshot covers
                ``findings[findings_start_idx:len(findings)]``.
            iteration: Iteration boundary at which the
                snapshot is being taken.
            findings_start_idx: Inclusive start index of the
                slice to summarise.

        Returns:
            Populated ``IterationSummary`` on success.  Returns
            ``None`` on any structural failure — raw findings
            stay on disk so a missed snapshot is always safe.
        """
        end_idx = len(findings)
        if findings_start_idx >= end_idx:
            return None
        slice_findings = findings[findings_start_idx:end_idx]
        try:
            with self._use_lm():
                result = self._summarise_module(
                    original_question=question,
                    findings=json.dumps(
                        [
                            compact_finding_for_llm(f)
                            for f in slice_findings
                        ],
                        default=str,
                    ),
                    iteration=iteration,
                )
            summary = result.summary
            if not isinstance(summary, IterationSummary):
                return None
        except (
            ValueError,
            AttributeError,
            RuntimeError,
        ) as exception:
            logger.debug(
                'Iteration summary failed: %s', exception,
            )
            return None
        # Caller-supplied indices win; the LLM cannot verify
        # absolute positions in state.findings.
        return IterationSummary(
            iteration=iteration,
            findings_start_idx=findings_start_idx,
            findings_end_idx=end_idx,
            confirmed=list(summary.confirmed or []),
            refuted=list(summary.refuted or []),
            pivots=list(summary.pivots or []),
            unresolved=list(summary.unresolved or []),
        )

    def generate_followup(
        self,
        question: str,
        missing_aspects: list[str],
        schema: SchemaSummary,
        prior_questions: list[str] | None = None,
        entities_discovered: (
            list['EntityRef'] | None
        ) = None,
        analyst_guidance: str = '',
        active_hypotheses: list[Hypothesis] | None = None,
        current_findings: (
            list['SubQuestionFinding'] | None
        ) = None,
    ) -> list[SubQuestion]:
        """Generate follow-up sub-questions for remaining gaps.

        Args:
            question (str): The original forensic question.
            missing_aspects (list[str]): Gaps identified by
                the most recent assessment.
            schema (SchemaSummary): Summary of data available
                in the sketch.
            prior_questions (list[str] | None): Sub-question
                texts already investigated. Used to avoid
                generating semantically equivalent questions.
            entities_discovered (list[EntityRef] | None):
                Canonicalised entity references accumulated
                from prior findings. When non-empty, the LLM
                is instructed to pivot at least one follow-up
                on a discovered entity. The canonical form is
                shown to the LLM along with each known alias.
            analyst_guidance (str): Plain-text summary of
                analyst directives.
            active_hypotheses (list[Hypothesis] | None):
                Current investigation hypotheses. Follow-ups
                should gather evidence for open hypotheses
                or attempt to rule them out.
            current_findings (list[SubQuestionFinding] | None):
                Findings from the current iteration, passed
                so follow-ups can reference concrete evidence.

        Returns:
            List of new SubQuestion objects, capped by
            max_followup_questions.
        """
        max_followup = (
            self._config.investigation
            .max_followup_questions
        )

        if current_findings:
            missing_aspects = _filter_gap_blocked_aspects(
                missing_aspects, current_findings,
            )
        if not missing_aspects:
            logger.info(
                'Follow-up generation: every missing '
                'aspect is gap-blocked; no follow-ups '
                'will be generated.'
            )
            return []

        entities_text = ''
        if entities_discovered:
            entities_text = '\n'.join(
                _format_entity_line(ref)
                for ref in entities_discovered
            )

        hypotheses_text = ''
        if active_hypotheses:
            from ghost_investigator.sigs.assessment import (
                HypothesisOutcome,
            )
            hypotheses_text = json.dumps(
                [
                    {
                        'statement': h.statement,
                        'outcome': h.outcome.value,
                        'confidence': h.confidence,
                    }
                    for h in active_hypotheses
                    if h.outcome != HypothesisOutcome.DISPROVED
                ],
                default=str,
            )

        findings_text = ''
        if current_findings:
            findings_text = json.dumps(
                [
                    compact_finding_for_llm(f)
                    for f in current_findings
                ],
                default=str,
            )

        with self._use_lm():
            result = self._followup_module(
                original_question=question,
                missing_aspects=json.dumps(
                    missing_aspects,
                ),
                schema_description=(
                    schema.compact_summary()
                ),
                prior_questions=json.dumps(
                    prior_questions or [],
                ),
                entities_discovered=entities_text,
                current_findings=findings_text,
                active_hypotheses=hypotheses_text,
                analyst_guidance=analyst_guidance,
                max_questions=max_followup,
            )

        followups = result.followup_questions
        if not isinstance(followups, list):
            followups = (
                [followups] if followups else []
            )
        return followups[:max_followup]

    def dedup_followups(
        self,
        followups: list[SubQuestion],
        prior_questions: list[str],
    ) -> list[SubQuestion]:
        """Drop follow-ups whose wording repeats a prior question.

        Only follow-ups without entities reach this check; the rest
        are deduplicated by lineage (``lineage.dedup_by_lineage``).
        A follow-up is dropped when its keyword Jaccard similarity
        with any prior question is at least
        ``dedup_threshold_high``.

        Args:
            followups (list[SubQuestion]): Candidate
                follow-up sub-questions.
            prior_questions (list[str]): All question
                texts investigated so far.

        Returns:
            Filtered list with duplicates removed.
        """
        drop_threshold = (
            self._config.investigation.dedup_threshold_high
        )
        kept: list[SubQuestion] = []
        for fup in followups:
            is_dup = False
            for prior in prior_questions:
                sim = keyword_similarity(
                    fup.question, prior,
                )
                if sim >= drop_threshold:
                    logger.info(
                        'Dedup: dropping follow-up '
                        '%r (%.0f%% overlap with '
                        'prior %r).',
                        fup.question[:50],
                        sim * 100,
                        prior[:50],
                    )
                    is_dup = True
                    break
            if not is_dup:
                kept.append(fup)
        return kept


AgentManager.register_agent(InvestigatorAgent)
