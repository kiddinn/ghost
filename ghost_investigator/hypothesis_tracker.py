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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied. See the License for the specific language governing
# permissions and limitations under the License.
"""Per-sub-question hypothesis lifecycle.

Each sub-question carries exactly one ``Hypothesis`` the investigation
drives toward proving or disproving. ``init_hypotheses_from_subquestions``
seeds the list 1:1 from a decomposition plan; Step 4 adds the
deterministic resolver that fills in the outcome once a finding lands.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ghost_investigator import llm_runtime

from ghost_investigator.config import get_agent_lm
from ghost_investigator.sigs.assessment import (
    Hypothesis,
    HypothesisOutcome,
)
from ghost_investigator.sigs.common_models import (
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
)
from ghost_investigator.sigs.helpers import (
    finding_status_to_outcome,
)

if TYPE_CHECKING:
    from ghost_investigator.config import (
        InvestigatorConfig,
    )
    from ghost_investigator.sigs.decomposition import (
        SubQuestion,
    )
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )
    from ghost_investigator.graph.state import (
        InvestigationState,
    )


logger = logging.getLogger(
    'ghost_investigator.hypothesis_tracker'
)


_FALLBACK_HYPOTHESIS_PREFIX = (
    'Evidence answering this sub-question is present in '
    'the sketch'
)


def _fallback_hypothesis_for(question: str) -> str:
    """Build a placeholder hypothesis when the LLM omits one.

    The strict ``hypothesis`` validator on ``SubQuestion`` rejects
    empty strings, so this only fires for legacy or hand-built
    plans that bypass the validator. The fallback keeps the rest
    of the pipeline running and the warning makes the omission
    visible.
    """
    snippet = question.strip()
    if len(snippet) > 120:
        snippet = snippet[:117] + '...'
    return '{0}: {1}'.format(
        _FALLBACK_HYPOTHESIS_PREFIX, snippet,
    )


def init_hypotheses_from_subquestions(
    plan: InvestigationPlan | None,
    existing: list[Hypothesis],
) -> list[Hypothesis]:
    """Build per-sub-question hypotheses from a decomposition plan.

    Each ``SubQuestion`` contributes exactly one ``Hypothesis``
    keyed by its index (1:1). Idempotent: returns ``existing``
    unchanged when already populated.

    Args:
        plan: The decomposition output. ``None`` or empty plans
            return an empty list.
        existing: Current hypothesis list.

    Returns:
        List of hypotheses, one per sub-question. Each hypothesis
        starts with ``outcome=OPEN`` and ``confidence=0.0`` and is
        resolved per-finding by Step 4's resolver.
    """
    if existing:
        return existing
    if plan is None or not plan.sub_questions:
        return []

    hypotheses: list[Hypothesis] = []
    missing_count = 0
    for idx, sq in enumerate(plan.sub_questions):
        statement = sq.hypothesis.strip()
        if not statement:
            statement = _fallback_hypothesis_for(sq.question)
            missing_count += 1
        hypotheses.append(
            Hypothesis(
                statement=statement,
                outcome=HypothesisOutcome.OPEN,
                sub_question_idx=idx,
                confidence=0.0,
            ),
        )

    if missing_count:
        logger.warning(
            'Decomposition omitted hypothesis text for %d of '
            '%d sub-question(s); using fallback statements.',
            missing_count,
            len(plan.sub_questions),
        )
    logger.debug(
        'Initialised %d per-sub-question hypotheses.',
        len(hypotheses),
    )
    return hypotheses


def extend_hypotheses_for_followups(
    state: 'InvestigationState',
) -> int:
    """Append a Hypothesis for any new SubQuestion in the plan.

    The loop driver appends follow-up sub-questions to
    ``state.plan.sub_questions`` between iterations. This helper
    keeps ``state.hypotheses`` in lockstep so every sub-question
    has exactly one hypothesis to resolve, indexed by position.

    Returns the number of hypotheses added.
    """
    if state.plan is None or not state.plan.sub_questions:
        return 0
    existing_count = len(state.hypotheses)
    plan_count = len(state.plan.sub_questions)
    if plan_count <= existing_count:
        return 0
    added: list[Hypothesis] = []
    missing_count = 0
    for idx in range(existing_count, plan_count):
        sq = state.plan.sub_questions[idx]
        statement = sq.hypothesis.strip()
        if not statement:
            statement = _fallback_hypothesis_for(sq.question)
            missing_count += 1
        added.append(
            Hypothesis(
                statement=statement,
                outcome=HypothesisOutcome.OPEN,
                sub_question_idx=idx,
                confidence=0.0,
            ),
        )
    state.set_hypotheses(
        list(state.hypotheses) + added,
    )
    if missing_count:
        logger.warning(
            'Follow-up generation omitted hypothesis text for '
            '%d of %d new sub-question(s); using fallback '
            'statements.',
            missing_count, len(added),
        )
    return len(added)


_REMEDIATION_SUFFIX_MARKER = ' [Verifier remediation:'


def _strip_remediation_suffix(question: str) -> str:
    """Return ``question`` without the verifier remediation tail.

    When the verifier flags a finding, ``rerun_flagged_subquestions``
    (in ``graph/_helpers.py``) builds a new ``SubQuestion`` whose
    text is ``"{original} [Verifier remediation: {directive}]"``.
    The rerun's hypothesis is also replaced with a generic
    placeholder, so neither the position-keyed nor the
    statement-fallback lookup in ``_locate_hypothesis`` matches
    the original plan entry. Stripping this suffix before the
    comparison restores the position-keyed match so the rerun
    finding can update the original hypothesis the verifier
    flagged in the first place. (Step 1 of
    ``plans/post_migration_bugfixes_v1.md`` surfaced this via
    the diagnostic dump; this is the targeted fix.)
    """
    if not question:
        return question
    marker_idx = question.find(_REMEDIATION_SUFFIX_MARKER)
    if marker_idx < 0:
        return question
    return question[:marker_idx]


def _locate_hypothesis(
    state: 'InvestigationState',
    sub_q: 'SubQuestion',
) -> int:
    """Return the ``state.hypotheses`` index that tracks ``sub_q``.

    Resolves by sub-question position in ``state.plan.sub_questions``;
    falls back to a statement match against ``sub_q.hypothesis``
    when the plan is missing or the position is out of range.
    Verifier-remediation reruns carry a ``[Verifier remediation:
    ...]`` suffix appended to ``sub_q.question`` that the original
    plan entry does not — stripped before comparison.
    Returns ``-1`` when no candidate is found.
    """
    candidate_question = _strip_remediation_suffix(sub_q.question)
    if state.plan is not None:
        for idx, planned in enumerate(
            state.plan.sub_questions,
        ):
            if planned.question == candidate_question:
                if idx < len(state.hypotheses):
                    return idx
                break
    target = sub_q.hypothesis.strip()
    if not target:
        return -1
    for idx, hyp in enumerate(state.hypotheses):
        if hyp.statement.strip() == target:
            return idx
    return -1


def _evaluate_open_hypothesis(
    hypothesis: Hypothesis,
    finding: 'SubQuestionFinding',
    evaluate_module: object,
    config: 'InvestigatorConfig',
) -> tuple[HypothesisOutcome, float, str]:
    """LLM judgement for the mid-confidence ANSWERED/PARTIAL band.

    Falls back to ``DISPROVED`` with the finding's confidence if
    the LLM call fails or returns an invalid outcome -- a stuck
    ``OPEN`` hypothesis would block early exit indefinitely.
    """
    fallback_outcome = HypothesisOutcome.DISPROVED
    fallback_rationale = (
        'LLM evaluation unavailable; defaulted to DISPROVED '
        'because no confirming evidence was found at the '
        'configured threshold.'
    )
    try:
        lm = get_agent_lm(config, 'investigator')
        with llm_runtime.use_lm(lm):
            result = evaluate_module(
                hypothesis=hypothesis.statement,
                finding_status=finding.status.value,
                finding_confidence=finding.confidence,
                evidence_summary=(
                    finding.evidence_summary[:600]
                ),
                confidence_explanation=(
                    finding.confidence_explanation[:300]
                ),
                data_gap_notes=(
                    finding.data_gap_notes[:300]
                ),
                attempted_queries='\n'.join(
                    finding.attempted_queries[:5],
                ),
            )
    except (
        ValueError, AttributeError, RuntimeError,
        TypeError,
    ) as exc:
        logger.debug(
            'EvaluateHypothesis failed for %r: %s; '
            'defaulting to DISPROVED.',
            hypothesis.statement[:60], exc,
        )
        return (
            fallback_outcome,
            finding.confidence,
            fallback_rationale,
        )

    raw_outcome = getattr(result, 'outcome', None)
    if isinstance(raw_outcome, HypothesisOutcome):
        outcome = raw_outcome
    else:
        try:
            outcome = HypothesisOutcome(raw_outcome)
        except (ValueError, TypeError):
            logger.debug(
                'EvaluateHypothesis returned invalid outcome '
                '%r for %r; defaulting to DISPROVED.',
                raw_outcome, hypothesis.statement[:60],
            )
            return (
                fallback_outcome,
                finding.confidence,
                fallback_rationale,
            )
    if outcome == HypothesisOutcome.OPEN:
        # The LLM is required to commit; refusing to do so
        # falls back to DISPROVED.
        outcome = HypothesisOutcome.DISPROVED

    confidence = float(
        getattr(result, 'confidence', finding.confidence)
        or finding.confidence,
    )
    confidence = max(0.0, min(1.0, confidence))
    rationale = (
        getattr(result, 'rationale', '') or ''
    ).strip()[:200]
    return outcome, confidence, rationale


def resolve_hypothesis(
    state: 'InvestigationState',
    sub_q: 'SubQuestion',
    finding: 'SubQuestionFinding',
    evaluate_module: object,
    config: 'InvestigatorConfig',
) -> Hypothesis | None:
    """Resolve the hypothesis attached to ``sub_q`` from ``finding``.

    Called by the sub-question runner immediately after a finding
    is recorded. Looks up the matching ``Hypothesis`` in
    ``state.hypotheses`` (1:1 with ``state.plan.sub_questions``),
    runs the deterministic ``finding_status_to_outcome`` mapping,
    and falls through to the ``EvaluateHypothesis`` LLM only for
    the ambiguous mid-confidence ANSWERED / PARTIAL band. Mutates
    the hypothesis in place and returns it for caller-side audit
    or testing; returns ``None`` when no matching hypothesis was
    found.
    """
    idx = _locate_hypothesis(state, sub_q)
    if idx < 0:
        # Step 1 of plans/post_migration_bugfixes_v1.md: dump
        # everything _locate_hypothesis compared against so the
        # actual string mismatch (or length mismatch, or
        # plan-replacement-mid-iteration) is visible in one
        # warning line group rather than guessed from
        # ``sub_q.question[:80]``. ``repr()`` on each question
        # surfaces trailing whitespace, smart quotes, and other
        # silent normalisation drift that exact-equality lookup
        # is brittle to.
        plan_lines: list[str] = []
        plan_count = 0
        if state.plan is not None:
            for plan_idx, planned in enumerate(
                state.plan.sub_questions,
            ):
                plan_lines.append(
                    '    [{0:d}] {1!r}'.format(
                        plan_idx, planned.question,
                    ),
                )
            plan_count = len(state.plan.sub_questions)
        plan_dump = (
            '\n'.join(plan_lines)
            if plan_lines
            else '    (state.plan is None or empty)'
        )
        logger.warning(
            'No hypothesis found for sub-question; finding '
            'will not contribute to hypothesis resolution.\n'
            '  sub_q.question   = %r\n'
            '  sub_q.hypothesis = %r\n'
            '  iteration = %d  hypotheses_count = %d  '
            'plan_sub_questions_count = %d\n'
            '  state.plan.sub_questions:\n%s',
            sub_q.question,
            sub_q.hypothesis,
            state.iteration,
            len(state.hypotheses),
            plan_count,
            plan_dump,
        )
        return None

    hypothesis = state.hypotheses[idx]
    finding_idx = len(state.findings) - 1

    outcome = finding_status_to_outcome(
        finding.status, finding.confidence, basis=finding.basis,
        stance=getattr(finding, 'stance', None),
    )
    if outcome == HypothesisOutcome.OPEN:
        outcome, confidence, rationale = (
            _evaluate_open_hypothesis(
                hypothesis, finding,
                evaluate_module, config,
            )
        )
    else:
        confidence = finding.confidence
        rationale = _deterministic_rationale(
            finding, outcome,
        )

    updated = hypothesis.model_copy(update={
        'outcome': outcome,
        'confidence': confidence,
        'rationale': rationale,
        'evidence_finding_idx': (
            finding_idx if finding_idx >= 0 else None
        ),
    })
    state.hypotheses[idx] = updated
    logger.debug(
        'Resolved hypothesis %d (%r) -> %s (confidence %.2f).',
        idx, hypothesis.statement[:60],
        outcome.value, confidence,
    )
    return updated


def coverage_complete(
    hypotheses: list[Hypothesis],
) -> bool:
    """True iff every hypothesis has resolved past ``OPEN``.

    The hypothesis-coverage gate the orchestrator uses for early
    exit (Step 6 of the per-sub-question hypothesis refactor):
    the investigation cannot be declared complete while any
    hypothesis is still in flight. An empty list is treated as
    incomplete -- a decomposition that produced no sub-questions
    has nothing to be confident about.
    """
    if not hypotheses:
        return False
    return all(
        h.outcome != HypothesisOutcome.OPEN
        for h in hypotheses
    )


def aggregate_outcome(
    hypotheses: list[Hypothesis],
) -> tuple[HypothesisOutcome, float]:
    """Roll up per-sub-question hypotheses into one outcome + confidence.

    The aggregate outcome reflects the strongest consensus we have
    across all hypotheses:

    - Empty list -> ``OPEN`` at confidence 0.0.
    - Any hypothesis still ``OPEN`` -> ``OPEN`` at confidence 0.0
      (the investigation has not finished).
    - Otherwise: pick the outcome that holds for the majority of
      hypotheses, weighted by per-hypothesis confidence. Ties
      among ``PROVED`` / ``DISPROVED`` resolve in favour of the
      one with higher total weight; if both are zero, fall back
      to ``INCONCLUSIVE``.
    - The aggregate confidence is the mean confidence of every
      hypothesis whose outcome equals the chosen aggregate. If
      ``INCONCLUSIVE`` dominates (every hypothesis was inconclusive
      or PROVED/DISPROVED carry zero weight), confidence stays at
      0.0 to signal the investigation could not commit.
    """
    if not hypotheses:
        return HypothesisOutcome.OPEN, 0.0
    if any(
        h.outcome == HypothesisOutcome.OPEN
        for h in hypotheses
    ):
        return HypothesisOutcome.OPEN, 0.0

    weight_by_outcome: dict[HypothesisOutcome, float] = {}
    for h in hypotheses:
        weight_by_outcome[h.outcome] = (
            weight_by_outcome.get(h.outcome, 0.0)
            + max(0.0, h.confidence)
        )
    proved_weight = weight_by_outcome.get(
        HypothesisOutcome.PROVED, 0.0,
    )
    disproved_weight = weight_by_outcome.get(
        HypothesisOutcome.DISPROVED, 0.0,
    )
    if proved_weight == 0.0 and disproved_weight == 0.0:
        return HypothesisOutcome.INCONCLUSIVE, 0.0

    if proved_weight >= disproved_weight:
        chosen = HypothesisOutcome.PROVED
    else:
        chosen = HypothesisOutcome.DISPROVED

    matching = [
        h for h in hypotheses if h.outcome == chosen
    ]
    if not matching:
        return HypothesisOutcome.INCONCLUSIVE, 0.0
    confidence = sum(h.confidence for h in matching) / len(
        matching,
    )
    return chosen, confidence


def _deterministic_rationale(
    finding: 'SubQuestionFinding',
    outcome: HypothesisOutcome,
) -> str:
    """Build a one-sentence rationale for a deterministic outcome."""
    status_label = finding.status.value
    if outcome == HypothesisOutcome.PROVED:
        return (
            'Resolved PROVED: {0} finding with confidence '
            '{1:.0%} provides confirming evidence.'.format(
                status_label, finding.confidence,
            )
        )[:200]
    if outcome == HypothesisOutcome.DISPROVED:
        if finding.status == FindingStatus.NEGATIVE:
            return (
                'Resolved DISPROVED: significant absence of '
                'evidence in the queried data.'
            )[:200]
        return (
            'Resolved DISPROVED: evidence does not support '
            'the hypothesis.'
        )[:200]
    if outcome == HypothesisOutcome.INCONCLUSIVE:
        if finding.status == FindingStatus.UNANSWERED:
            return (
                'Resolved INCONCLUSIVE: the queries found no '
                'matching events, which does not rule it out.'
            )[:200]
        return (
            'Resolved INCONCLUSIVE: required data was not '
            'available in the sketch.'
        )[:200]
    return ''
