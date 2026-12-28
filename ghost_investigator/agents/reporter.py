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
"""Reporter agent: compiles findings into a three-section report.

The body has exactly three top-level sections:

    ## Overview
        Original question, executive summary, overall confidence.
    ## Investigation
        Per sub-question: hypothesis statement, outcome badge,
        confidence, rationale, and inline verifier verdict.
    ## Details
        Per sub-question: evidence summary, attempted queries,
        data gaps, saved-search references; trailed by optional
        Actors & Assets / Conflicting Evidence / Evidence
        Reliability sub-blocks when those signals exist.

The LLM only writes the metadata fields (executive_summary,
recommendations, unanswered_aspects, confidence). The Markdown
body is assembled deterministically.
"""

import json
import logging

from ghost_investigator import evidence
from ghost_investigator import forensic_knowledge
from ghost_investigator import untrusted
from ghost_investigator.base_agent import BaseInvestigatorAgent
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.manager import AgentManager
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.sigs.assessment import (
    Contradiction,
    ContradictionCategory,
    Hypothesis,
    HypothesisOutcome,
)
from ghost_investigator.sigs.common_models import (
    DataGapReason,
    EntityRef,
    EvidenceBasis,
    EvidenceRef,
    FindingStatus,
)
from ghost_investigator.sigs.helpers import (
    compact_finding_for_llm,
)
from ghost_investigator.sigs.report import (
    InvestigationReport,
)
from ghost_investigator.sigs.validation import (
    AlternativeStatus,
    SubQuestionFinding,
    TamperingSignal,
)
from ghost_investigator.sigs.verification import (
    FindingVerdict,
    VerificationOutcome,
)

logger = logging.getLogger(
    'ghost_investigator.agents.reporter'
)


_OUTCOME_BADGE = {
    HypothesisOutcome.PROVED: 'PROVED',
    HypothesisOutcome.DISPROVED: 'DISPROVED',
    HypothesisOutcome.INCONCLUSIVE: 'INCONCLUSIVE',
    HypothesisOutcome.OPEN: 'OPEN',
}


_VERDICT_BADGE = {
    FindingVerdict.GROUNDED: 'GROUNDED',
    FindingVerdict.UNSUPPORTED: 'UNSUPPORTED',
    FindingVerdict.CONTRADICTED: 'CONTRADICTED',
}


def _confidence_band(confidence: float) -> str:
    """Map a 0-1 confidence to a qualitative label."""
    if confidence >= 0.8:
        return 'high'
    if confidence >= 0.5:
        return 'moderate'
    if confidence > 0.0:
        return 'low'
    return 'none'


def _hypotheses_summary_json(
    hypotheses: list[Hypothesis],
) -> str:
    """Compact JSON for the LLM's hypothesis input field."""
    if not hypotheses:
        return ''
    return json.dumps(
        [
            {
                'statement': h.statement[:200],
                'outcome': h.outcome.value,
                'confidence': h.confidence,
                'rationale': h.rationale[:200],
            }
            for h in hypotheses
        ],
        default=str,
    )


def _verdict_lookup(
    verification_outcome: VerificationOutcome | None,
) -> dict[str, FindingVerdict]:
    """Map sub-question text to its verifier verdict (latest round)."""
    if verification_outcome is None:
        return {}
    return {
        v.sub_question: v.verdict
        for v in verification_outcome.verifications
    }


class ReporterAgent(BaseInvestigatorAgent):
    """Compiles findings into a three-section forensic report.

    The body is rendered deterministically from per-sub-question
    hypotheses + findings + verifier outcome. The LLM only writes
    the prose metadata that surrounds it.
    """

    NAME = 'reporter'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        super().__init__(config)
        self._compile_module = factory.compile_report

    def compile_report(
        self,
        question: str,
        findings: list[SubQuestionFinding],
        conclusion: str,
        correlation_narrative: str = '',
        entities: list[EntityRef] | None = None,
        contradictions: list[Contradiction] | None = None,
        tampering_signals: list[TamperingSignal] | None = None,
        hypotheses: list[Hypothesis] | None = None,
        verification_outcome: (
            VerificationOutcome | None
        ) = None,
        overall_confidence: float | None = None,
        data_sources: list[str] | None = None,
    ) -> InvestigationReport:
        """Compile a structured three-section report.

        ``overall_confidence`` is the orchestrator's
        deterministic aggregate per-hypothesis confidence
        (``InvestigationState.overall_confidence``); when None,
        falls back to the mean confidence of the supplied
        hypotheses or 0.0.
        """
        hypotheses_list = list(hypotheses or [])
        if overall_confidence is None:
            overall_confidence = _default_overall_confidence(
                hypotheses_list,
            )
        report = self._call_compile(
            question=question,
            findings=findings,
            hypotheses=hypotheses_list,
            overall_confidence=overall_confidence,
            conclusion=conclusion,
            correlation_narrative=correlation_narrative,
            logging_gaps=logging_gaps_text(tampering_signals),
        )
        report = enforce_answer_citations(
            report, findings, verification_outcome,
        )
        # The answer's own confidence, judged from the evidence,
        # replaces the per-hypothesis mean when the model gave one.
        if report.answer_confidence is not None:
            overall_confidence = report.answer_confidence

        rendered_markdown = render_three_section_markdown(
            question=question,
            executive_summary=report.executive_summary,
            overall_confidence=overall_confidence,
            findings=findings,
            hypotheses=hypotheses_list,
            verification_outcome=verification_outcome,
            entities=entities,
            contradictions=contradictions,
            tampering_signals=tampering_signals,
            correlation_narrative=correlation_narrative,
            answer_citations=report.answer_citations,
            data_sources=data_sources,
        )

        compiled_report = report.model_copy(update={
            'claims': [],
            'detailed_findings_markdown': rendered_markdown,
            'confidence': overall_confidence,
        })

        logger.debug(
            'Report compiled: %d hypotheses, '
            'overall_confidence=%.2f.',
            len(hypotheses_list), overall_confidence,
        )
        return compiled_report

    def _call_compile(
        self,
        question: str,
        findings: list[SubQuestionFinding],
        hypotheses: list[Hypothesis],
        overall_confidence: float,
        conclusion: str,
        correlation_narrative: str,
        logging_gaps: str = '',
    ) -> InvestigationReport:
        """Invoke the DSPy compile-report module.

        On truncation/validation failure returns a minimal valid
        report so the deterministic renderer can still build a
        usable Markdown document. Better a sparse report than a
        crash on the last step of a multi-iteration
        investigation.
        """
        findings_json = _render_findings_for_llm(findings)
        hypotheses_summary = _hypotheses_summary_json(
            hypotheses,
        )
        try:
            with self._use_lm():
                result = self._compile_module(
                    original_question=question,
                    findings=findings_json,
                    hypotheses_summary=hypotheses_summary,
                    overall_confidence=overall_confidence,
                    conclusion=conclusion,
                    correlation_narrative=(
                        correlation_narrative
                    ),
                    logging_gaps=logging_gaps,
                )
            return result.report
        except (
            ValueError, RuntimeError, TypeError,
        ) as exception:
            logger.warning(
                'Reporter LLM call failed (likely '
                'truncated or schema-invalid): %s. '
                'Falling back to a sparse report so the '
                'investigation can finish.',
                exception,
            )
            return InvestigationReport(
                executive_summary=(
                    'Report compilation was interrupted '
                    '(LLM response truncated or invalid). '
                    'The detailed body below was rendered '
                    'deterministically from the resolved '
                    'hypotheses; consult the per-finding '
                    'evidence_refs in Timesketch for the '
                    'underlying events.'
                ),
                recommendations=[],
                unanswered_aspects=[],
                confidence=overall_confidence,
                detailed_findings_markdown='',
            )


# Logging-gap lines sent to the report model.
_MAX_LOGGING_GAPS = 8


def logging_gaps_text(
    signals: list[TamperingSignal] | None,
) -> str:
    """Render tampering signals for the report model, one per line.

    Highest confidence first, one line per (kind, host), at most
    ``_MAX_LOGGING_GAPS`` lines: a busy host can raise dozens of
    service-transition signals that say the same thing.
    """
    seen: set[tuple[str, str]] = set()
    lines = []
    for signal in sorted(
        signals or [], key=lambda s: s.confidence, reverse=True,
    ):
        key = (signal.kind.value, signal.host or '')
        if key in seen:
            continue
        seen.add(key)
        lines.append('- {0:s} on {1:s}, {2:s} to {3:s}: {4:s}'.format(
            signal.kind.value, signal.host or 'any host',
            signal.time_range_start or '?', signal.time_range_end or '?',
            untrusted.mark(signal.evidence_summary[:400]),
        ))
        if len(lines) >= _MAX_LOGGING_GAPS:
            break
    return '\n'.join(lines)


# A downgraded answer keeps at most this confidence: the model was
# sure, but nothing it cited backs the claim.
_DOWNGRADED_CONFIDENCE_CAP = 0.5

_EXTRACTION_MARKER = '[Extracted via '

_REJECTED_VERDICTS = frozenset({
    FindingVerdict.UNSUPPORTED, FindingVerdict.CONTRADICTED,
})


def _supports_yes(finding: SubQuestionFinding) -> bool:
    """True when the finding shows events (or an extracted quote)."""
    if finding.status in (
        FindingStatus.INSUFFICIENT_DATA, FindingStatus.NEGATIVE,
    ):
        return False
    return (
        evidence.hit_count(finding) > 0
        or _EXTRACTION_MARKER in (finding.evidence_summary or '')
    )


def _is_covered_absence(finding: SubQuestionFinding) -> bool:
    """True when the finding searched a present source, found nothing.

    The coverage check sets ``data_gap_reason`` when the data type,
    field or time window is missing; a finding without such a gap
    that is NEGATIVE, or found zero events, is a covered absence,
    unless a tampering signal (log clear, service stop) overlaps it.
    """
    if finding.status == FindingStatus.INSUFFICIENT_DATA:
        return False
    if finding.data_gap_reason != DataGapReason.UNSPECIFIED:
        return False
    if getattr(finding, 'tampering_risk', None) is not None:
        # A cleared or interrupted log is a gap, not an absence.
        return False
    return (
        finding.status == FindingStatus.NEGATIVE
        or evidence.hit_count(finding) == 0
    )


def citation_problem(
    answer: str,
    citations: list[int],
    findings: list[SubQuestionFinding],
    verification_outcome: VerificationOutcome | None,
) -> str:
    """Explain why ``citations`` do not support ``answer``.

    Args:
        answer: "yes", "no" or anything else (not checked).
        citations: ``finding_index`` values the model cited.
        findings: The findings, in the order the model saw them.
        verification_outcome: Verifier verdicts, if the verifier ran.

    Returns:
        An empty string when the answer is supported (or is not
        "yes"/"no"); otherwise a one-sentence reason.
    """
    if answer not in ('yes', 'no'):
        return ''
    verdicts = _verdict_lookup(verification_outcome)
    valid = [
        findings[i] for i in dict.fromkeys(citations)
        if 0 <= i < len(findings)
        and verdicts.get(findings[i].sub_question)
        not in _REJECTED_VERDICTS
    ]
    if not valid:
        return (
            'the "{0:s}" answer cited no existing finding that the '
            'verifier accepted'.format(answer)
        )
    if answer == 'yes' and not any(_supports_yes(f) for f in valid):
        return (
            'the "yes" answer cited no finding whose events show '
            'the activity'
        )
    if answer == 'no' and not any(_is_covered_absence(f) for f in valid):
        tampered = next((
            f.tampering_risk for f in valid
            if getattr(f, 'tampering_risk', None) is not None), None)
        if tampered is not None:
            return (
                'the "no" answer rests on an absence that a logging '
                'gap overlaps ({0:s}), so the missing events may have '
                'been removed'.format(
                    tampered.evidence_summary.rstrip('.'))
            )
        return (
            'the "no" answer cited no search of a source that is '
            'present for the period'
        )
    return ''


def enforce_answer_citations(
    report: InvestigationReport,
    findings: list[SubQuestionFinding],
    verification_outcome: VerificationOutcome | None,
) -> InvestigationReport:
    """Downgrade an uncited "yes" or "no" to "inconclusive".

    The check is code, not prompt: a conclusion counts only if it
    rests on evidence that exists in this investigation.

    Args:
        report: The model's report.
        findings: The findings the model saw.
        verification_outcome: Verifier verdicts, if any.

    Returns:
        ``report`` unchanged, or a copy with the answer downgraded,
        the confidence capped and the reason recorded.
    """
    answer = (report.answer or '').strip().lower()
    problem = citation_problem(
        answer, report.answer_citations, findings,
        verification_outcome,
    )
    if not problem:
        return report
    logger.info('Answer downgraded to inconclusive: %s.', problem)
    note = 'Answer downgraded from "{0:s}" to "inconclusive": {1:s}.'.format(
        answer, problem,
    )
    confidence = report.answer_confidence
    if confidence is not None:
        confidence = min(confidence, _DOWNGRADED_CONFIDENCE_CAP)
    return report.model_copy(update={
        'answer': 'inconclusive',
        'answer_confidence': confidence,
        'answer_downgrade_reason': problem,
        'executive_summary': '**{0:s}**\n\n{1:s}'.format(
            note, report.executive_summary,
        ),
        'unanswered_aspects': [note] + list(report.unanswered_aspects),
    })


# The reporter runs once per investigation and must see the events
# that answer the question, including a timeline scrub appended
# after the query summary, so it gets more than the 600-character
# per-finding default.
_REPORTER_EVIDENCE_CHARS = 2000


def _default_overall_confidence(
    hypotheses: list[Hypothesis],
) -> float:
    """Mean confidence across resolved hypotheses, else 0.0."""
    resolved = [
        h.confidence
        for h in hypotheses
        if h.outcome != HypothesisOutcome.OPEN
    ]
    if not resolved:
        return 0.0
    return sum(resolved) / len(resolved)


def _render_findings_for_llm(
    findings: list[SubQuestionFinding],
) -> str:
    """Compact the findings list into the JSON blob the LLM sees."""
    compacted: list[dict] = []
    for idx, f in enumerate(findings):
        entry = compact_finding_for_llm(
            f, evidence_limit=_REPORTER_EVIDENCE_CHARS,
        )
        entry['finding_index'] = idx
        entry['view_names'] = [
            ref.view_name
            for ref in f.evidence_refs
            if ref.event_count > 0
        ]
        compacted.append(entry)
    return json.dumps(compacted, default=str)


def render_three_section_markdown(
    question: str,
    executive_summary: str,
    overall_confidence: float,
    findings: list[SubQuestionFinding],
    hypotheses: list[Hypothesis] | None = None,
    verification_outcome: (
        VerificationOutcome | None
    ) = None,
    entities: list[EntityRef] | None = None,
    contradictions: list[Contradiction] | None = None,
    tampering_signals: list[TamperingSignal] | None = None,
    correlation_narrative: str = '',
    answer_citations: list[int] | None = None,
    data_sources: list[str] | None = None,
) -> str:
    """Render the three-section report body.

    Sections (always in this order):
        ## Overview
        ## Investigation
        ## Details

    The Investigation section iterates over the provided
    hypotheses (1:1 with sub-questions). The Details section
    iterates over the same hypotheses, displaying the evidence
    of the finding each hypothesis was resolved by, then
    appends Actors / Conflicting Evidence / Evidence Reliability
    sub-blocks when the corresponding signals exist.
    """
    hypotheses_list = list(hypotheses or [])
    verdict_by_question = _verdict_lookup(verification_outcome)

    lines: list[str] = []
    lines.extend(
        _render_overview(
            question, executive_summary, overall_confidence,
        ),
    )
    lines.extend(_render_answer_basis(findings, answer_citations))
    lines.extend(
        _render_investigation(
            hypotheses_list, findings, verdict_by_question,
            correlation_narrative,
        ),
    )
    lines.extend(
        _render_details(
            hypotheses_list, findings,
            entities=entities,
            contradictions=contradictions,
            tampering_signals=tampering_signals,
            data_sources=data_sources,
        ),
    )
    return '\n'.join(lines).rstrip() + '\n'


def render_claims_markdown(
    claims: list,  # legacy, ignored
    findings: list[SubQuestionFinding],
    dropped_count: int = 0,  # legacy, ignored
    correlation_narrative: str = '',
    entities: list[EntityRef] | None = None,
    contradictions: list[Contradiction] | None = None,
    tampering_signals: list[TamperingSignal] | None = None,
    hypotheses: list[Hypothesis] | None = None,
    *,
    question: str = '',
    executive_summary: str = '',
    overall_confidence: float = 0.0,
    verification_outcome: VerificationOutcome | None = None,
) -> str:
    """Backwards-compat alias forwarding to the new renderer."""
    del claims, dropped_count
    return render_three_section_markdown(
        question=question,
        executive_summary=executive_summary,
        overall_confidence=overall_confidence,
        findings=findings,
        hypotheses=hypotheses,
        verification_outcome=verification_outcome,
        entities=entities,
        contradictions=contradictions,
        tampering_signals=tampering_signals,
        correlation_narrative=correlation_narrative,
    )


def _render_overview(
    question: str,
    executive_summary: str,
    overall_confidence: float,
) -> list[str]:
    band = _confidence_band(overall_confidence)
    lines = ['## Overview', '']
    if question.strip():
        lines.append(
            '**Question:** {0}'.format(question.strip()),
        )
        lines.append('')
    summary = executive_summary.strip()
    if summary:
        lines.append(summary)
        lines.append('')
    lines.append(
        '**Overall confidence:** {0:.0%} ({1})'.format(
            overall_confidence, band,
        ),
    )
    lines.append('')
    return lines


def _render_answer_basis(
    findings: list[SubQuestionFinding],
    citations: list[int] | None,
) -> list[str]:
    """List the findings the answer cites, under the overview."""
    cited = [
        findings[i] for i in dict.fromkeys(citations or [])
        if 0 <= i < len(findings)
    ]
    if not cited:
        return []
    lines = ['**The answer rests on:**', '']
    lines.extend('- {0}'.format(f.sub_question) for f in cited)
    lines.append('')
    return lines


def _render_investigation(
    hypotheses: list[Hypothesis],
    findings: list[SubQuestionFinding],
    verdict_by_question: dict,
    correlation_narrative: str,
) -> list[str]:
    lines = ['## Investigation', '']
    if not hypotheses:
        lines.append(
            '_No hypotheses were tracked for this '
            'investigation._',
        )
        lines.append('')
        return lines
    for idx, hyp in enumerate(hypotheses, start=1):
        sub_question_text = _sub_question_for(hyp, findings)
        verdict = verdict_by_question.get(sub_question_text)
        verdict_badge = (
            ' [{0}]'.format(_VERDICT_BADGE[verdict])
            if verdict in _VERDICT_BADGE
            else ''
        )
        outcome_label = _OUTCOME_BADGE.get(
            hyp.outcome, hyp.outcome.value.upper(),
        )
        lines.append('### Q{0}: {1}'.format(
            idx,
            sub_question_text or '(sub-question text missing)',
        ))
        lines.append(
            '- **Hypothesis:** {0}'.format(
                hyp.statement.strip(),
            ),
        )
        lines.append(
            '- **Outcome:** {0}{1} (confidence {2:.0%})'.format(
                outcome_label, verdict_badge, hyp.confidence,
            ),
        )
        rationale = hyp.rationale.strip()
        if rationale:
            lines.append(
                '- **Rationale:** {0}'.format(rationale),
            )
        lines.append('')
    if correlation_narrative.strip():
        lines.append('### Cross-finding timeline')
        lines.append('')
        lines.append(correlation_narrative.strip())
        lines.append('')
    lines.extend(_render_chains(findings))
    return lines


def _render_chains(findings: list[SubQuestionFinding]) -> list[str]:
    """Render lineage chains, e.g. "F2: login -> F5: commands"."""
    from ghost_investigator import lineage
    by_id = {
        f.finding_id: f for f in findings
        if getattr(f, 'finding_id', '')
    }
    chains = [
        chain for chain in lineage.chains(by_id.values())
        if len(chain) > 1
    ]
    if not chains:
        return []
    lines = ['### Finding chains', '']
    for chain in chains:
        lines.append('- ' + ' → '.join(
            '**{0}** {1}'.format(fid, by_id[fid].sub_question[:80])
            for fid in chain
        ))
    lines.append('')
    return lines


def _render_details(
    hypotheses: list[Hypothesis],
    findings: list[SubQuestionFinding],
    *,
    entities: list[EntityRef] | None,
    contradictions: list[Contradiction] | None,
    tampering_signals: list[TamperingSignal] | None,
    data_sources: list[str] | None = None,
) -> list[str]:
    lines = ['## Details', '']
    rendered_finding_indices: set[int] = set()
    if hypotheses:
        for idx, hyp in enumerate(hypotheses, start=1):
            finding = _finding_for_hypothesis(hyp, findings)
            if finding is None:
                lines.append(
                    '### Q{0}: (no finding recorded)'.format(
                        idx,
                    ),
                )
                lines.append('')
                continue
            rendered_finding_indices.add(
                hyp.evidence_finding_idx
                if hyp.evidence_finding_idx is not None
                else -1,
            )
            lines.extend(
                _render_finding_block(
                    idx, finding,
                ),
            )
    # Findings without a hypothesis link (legacy or follow-ups
    # whose hypothesis was never resolved). Render them so no
    # evidence is silently dropped.
    leftover_findings = [
        (i, f)
        for i, f in enumerate(findings)
        if i not in rendered_finding_indices
    ]
    if leftover_findings and not hypotheses:
        for offset, (i, finding) in enumerate(
            leftover_findings, start=1,
        ):
            lines.extend(
                _render_finding_block(offset, finding),
            )
    elif leftover_findings:
        # Only render leftovers when there are hypotheses but
        # some findings did not match -- otherwise the loop
        # above already covered everything.
        for offset, (i, finding) in enumerate(
            leftover_findings, start=len(hypotheses) + 1,
        ):
            lines.extend(
                _render_finding_block(offset, finding),
            )

    actors_block = _render_actors_subblock(entities or [])
    if actors_block:
        lines.extend(actors_block)
    contradictions_block = _render_contradictions_subblock(
        contradictions or [], findings,
    )
    if contradictions_block:
        lines.extend(contradictions_block)
    reliability_block = _render_reliability_subblock(
        tampering_signals or [],
    )
    if reliability_block:
        lines.extend(reliability_block)
    boundaries_block = _render_visibility_boundaries_subblock(
        data_sources,
    )
    if boundaries_block:
        lines.extend(boundaries_block)
    return lines


def _sub_question_for(
    hyp: Hypothesis,
    findings: list[SubQuestionFinding],
) -> str:
    """Look up the sub-question text the hypothesis tracks."""
    if hyp.evidence_finding_idx is not None:
        idx = hyp.evidence_finding_idx
        if 0 <= idx < len(findings):
            return findings[idx].sub_question
    return ''


def _finding_for_hypothesis(
    hyp: Hypothesis,
    findings: list[SubQuestionFinding],
) -> SubQuestionFinding | None:
    if hyp.evidence_finding_idx is None:
        return None
    idx = hyp.evidence_finding_idx
    if 0 <= idx < len(findings):
        return findings[idx]
    return None


_MAX_CITED_LINES = 5
_BASIS_LABELS = {
    EvidenceBasis.OBSERVED: 'observed in cited events',
    EvidenceBasis.INFERRED: 'inferred, no event cited',
    EvidenceBasis.ABSENT_IN_COVERED_SOURCE: (
        'absent from a source that covers the window'),
    EvidenceBasis.NOT_TESTED: 'not tested',
}


def _render_finding_block(
    qnum: int,
    finding: SubQuestionFinding,
) -> list[str]:
    lines = ['### Q{0}: {1}'.format(
        qnum, finding.sub_question.strip(),
    )]
    basis = getattr(finding, 'basis', None)
    lines.append(
        '- **Status:** {0}{1} (confidence {2:.0%})'.format(
            finding.status.value,
            ' — ' + _BASIS_LABELS[basis] if basis in _BASIS_LABELS
            else '',
            finding.confidence,
        ),
    )
    derived_from = getattr(finding, 'derived_from', None) or []
    if derived_from:
        lines.append('- **Builds on:** {0}'.format(', '.join(derived_from)))
    summary = untrusted.unmark(finding.evidence_summary).strip()
    if summary:
        lines.append('')
        lines.append(summary)
    observed_facts = getattr(finding, 'observed_facts', None) or []
    if observed_facts:
        lines.append('- **Observed facts:**')
        for item in observed_facts:
            lines.append('  - {0}'.format(untrusted.unmark(item).strip()))
    inferred_claims = getattr(finding, 'inferred_claims', None) or []
    if inferred_claims:
        lines.append(
            '- **Inferred claims (not direct plaintext observation):**',
        )
        for item in inferred_claims:
            lines.append('  - {0}'.format(untrusted.unmark(item).strip()))
    caveats = getattr(finding, 'caveats', None) or []
    if caveats:
        lines.append('- **Caveats:**')
        for item in caveats:
            lines.append('  - {0}'.format(untrusted.unmark(item).strip()))
    cited = getattr(finding, 'evidence', None) or []
    if cited:
        lines.append('- **Cited events:**')
        for line in cited[:_MAX_CITED_LINES]:
            lines.append('  - `{0}/{1}`{2} {3}: {4}'.format(
                line.collection, line.event_id,
                ' ' + line.datetime if line.datetime else '',
                line.field, line.value.replace('`', "'"),
            ))
    if finding.confidence_explanation:
        lines.append(
            '- _{0}_'.format(
                finding.confidence_explanation.strip(),
            ),
        )
    if finding.attempted_queries:
        lines.append('- **Attempted queries:**')
        for q in finding.attempted_queries[:5]:
            lines.append('  - {0}'.format(q))
    if finding.data_gap_notes:
        lines.append(
            '- **Data gaps:** {0}'.format(
                finding.data_gap_notes.strip(),
            ),
        )
    if finding.tampering_risk is not None:
        risk = finding.tampering_risk
        lines.append(
            '- **Tampering caveat:** {0} — {1}'.format(
                risk.kind.value, risk.evidence_summary,
            ),
        )
    for alt in (
        getattr(finding, 'alternative_hypotheses', None) or []
    ):
        if alt.status == AlternativeStatus.RULED_OUT:
            label = 'Ruled out'
        elif alt.status == AlternativeStatus.SUPPORTED:
            label = 'Benign explanation SUPPORTED (confidence capped)'
        else:
            label = 'Benign explanation plausible (confidence capped)'
        detail = '- **{0}:** {1}'.format(label, alt.statement)
        if alt.rationale:
            detail = '{0} — {1}'.format(detail, alt.rationale)
        lines.append(detail)
    saved_view_lines = _render_evidence_refs(
        finding.evidence_refs,
    )
    if saved_view_lines:
        lines.append('- **Saved searches:**')
        lines.extend(saved_view_lines)
    lines.append('')
    return lines


def _render_evidence_refs(
    refs: list[EvidenceRef],
) -> list[str]:
    out: list[str] = []
    for ref in refs:
        if not ref.view_name:
            continue
        if ref.event_count <= 0:
            continue
        out.append(
            '  - `{0}` ({1} event(s))'.format(
                ref.view_name, ref.event_count,
            ),
        )
    return out


_CATEGORY_LABELS = {
    ContradictionCategory.GENUINE_ANOMALY: 'Genuine anomaly',
    ContradictionCategory.LIKELY_STALE_OR_SKEW: (
        'Likely stale/skew'
    ),
}


def _render_contradictions_subblock(
    contradictions: list[Contradiction],
    findings: list[SubQuestionFinding],
) -> list[str]:
    visible = [
        c for c in contradictions
        if c.category != (
            ContradictionCategory.NOT_A_CONTRADICTION
        )
    ]
    if not visible:
        return []
    sort_key = {
        ContradictionCategory.GENUINE_ANOMALY: 0,
        ContradictionCategory.LIKELY_STALE_OR_SKEW: 1,
    }
    visible.sort(
        key=lambda c: (
            sort_key.get(c.category, 9),
            c.finding_a_index,
            c.finding_b_index,
        ),
    )
    lines = ['### Conflicting Evidence', '']
    total = len(findings)
    for c in visible:
        label = _CATEGORY_LABELS.get(
            c.category, c.category.value,
        )
        pair = 'Q{0} vs Q{1}'.format(
            c.finding_a_index + 1,
            c.finding_b_index + 1,
        ) if (
            c.finding_a_index < total
            and c.finding_b_index < total
        ) else '(indices out of range)'
        entity = ''
        if c.entity_key:
            entity = ' [{0}={1}]'.format(
                c.entity_key[0], c.entity_key[1],
            )
        explanation = (
            c.explanation.strip()
            or 'No arbiter explanation.'
        )
        lines.append(
            '- **{0}** — {1}{2} ({3}): {4}'.format(
                label, pair, entity,
                c.detector, explanation,
            ),
        )
    lines.append('')
    return lines


_TAMPERING_KIND_LABELS = {
    'log_cleared': 'Log cleared',
    'log_service_interrupted': 'Log service interrupted',
    'temporal_cliff': 'Temporal cliff',
    'parser_error': 'Parser errors',
    'browser_private_mode': 'Browser private mode',
    'timestamp_anomaly': 'Timestamp anomaly',
}


def _render_reliability_subblock(
    signals: list[TamperingSignal],
) -> list[str]:
    if not signals:
        return []
    by_kind: dict[str, list[TamperingSignal]] = {}
    for s in signals:
        by_kind.setdefault(s.kind.value, []).append(s)
    lines = ['### Evidence Reliability', '']
    lines.append(
        'The anti-forensics scanner flagged the following '
        'signals. NEGATIVE findings whose scope overlaps any '
        'signal carry an inline _Tampering caveat_; treat '
        'their absence-of-evidence with caution.',
    )
    lines.append('')
    for kind in sorted(by_kind.keys()):
        bucket = sorted(
            by_kind[kind],
            key=lambda s: s.confidence,
            reverse=True,
        )
        label = _TAMPERING_KIND_LABELS.get(kind, kind)
        lines.append(
            '- **{0}** ({1} signal(s))'.format(
                label, len(bucket),
            ),
        )
        for sig in bucket[:3]:
            lines.append(
                '  - {0} (detector={1}, confidence={2:.2f})'
                .format(
                    sig.evidence_summary,
                    sig.detector,
                    sig.confidence,
                ),
            )
    lines.append('')
    return lines


def _render_visibility_boundaries_subblock(
    data_sources: list[str] | None,
) -> list[str]:
    """Render deterministic missing-artifact caveats from ``data_sources``."""
    if not data_sources:
        return []
    vis = forensic_knowledge.assess_visibility(data_sources)
    missing_labels = vis.get('missing_labels') or []
    caveats = vis.get('caveats') or []
    if not missing_labels and not caveats:
        return []
    lines = ['### Evidence Boundaries & Caveats', '']
    lines.append(
        'The following forensic artifact classes were not ingested '
        'in this sketch. Conclusions touching these areas rely on '
        'metadata or correlation rather than direct observation:',
    )
    lines.append('')
    for label, caveat in zip(missing_labels, caveats):
        lines.append('- **{0}:** {1}'.format(label, caveat))
    lines.append('')
    return lines


def _render_actors_subblock(
    entities: list[EntityRef],
) -> list[str]:
    informative = [e for e in entities if e.aliases]
    if not informative:
        return []
    by_type: dict[str, list[EntityRef]] = {}
    for ref in informative:
        by_type.setdefault(ref.entity_type, []).append(ref)
    lines = ['### Actors & Assets', '']
    for etype in sorted(by_type.keys()):
        lines.append('**{0}**'.format(etype))
        lines.append('')
        for ref in by_type[etype]:
            aliases = ', '.join(
                sorted(a for a in ref.aliases if a),
            )
            lines.append(
                '- `{0}` (aka: {1})'.format(
                    ref.canonical, aliases,
                ),
            )
        lines.append('')
    return lines


# Suppress F401 for the sentinel imports the renderer relies
# on through the FindingStatus enum (status string formatting).
_ = FindingStatus

AgentManager.register_agent(ReporterAgent)
