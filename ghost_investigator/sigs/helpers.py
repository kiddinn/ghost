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
"""Finding helpers and shared LLM-prompt sizing constants.

These functions tier findings into reporter-friendly categories and
shrink them to LLM-budget-sized dicts.  They are imported throughout
the runner, orchestrator, and reporter agents.
"""

from typing import TYPE_CHECKING

from ghost_investigator.sigs.common_models import (
    DataGapReason,
    EvidenceBasis,
    HypothesisStance,
    FindingStatus,
)

if TYPE_CHECKING:
    from ghost_investigator.sigs.assessment import (
        Hypothesis,
    )
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )

# Imported eagerly because finding_status_to_outcome returns
# its members at call time.
from ghost_investigator.sigs.assessment import (  # noqa: E402
    HypothesisOutcome,
)


# Token-budget caps shared by callers throughout the pipeline.
MAX_EVIDENCE_SUMMARY_LENGTH = 1500
MAX_SCHEMA_DESCRIPTION_LENGTH = 800

_EVIDENCE_SUMMARY_LLM_LIMIT = 600

_SUBSTANTIVE_STATUSES = frozenset({
    FindingStatus.ANSWERED,
    FindingStatus.PARTIAL,
    FindingStatus.NEGATIVE,
})

_HYPOTHESIS_ICONS: dict[str, str] = {
    'open': '○',
    'proved': '✔',
    'disproved': '✘',
    'inconclusive': '?',
}

_MAX_FINDINGS_FOR_LLM = 24


def is_substantive_finding(
    finding: 'SubQuestionFinding',
) -> bool:
    """Return True when the finding makes a factual claim.

    Substantive = ``ANSWERED``, ``PARTIAL``, or ``NEGATIVE``.
    Each of these asserts something about the world (an event
    happened, partially happened, or provably did not happen
    within available data). ``UNANSWERED`` and
    ``INSUFFICIENT_DATA`` are non-answers and should be
    excluded from correlation, hypothesis linkage, and
    template-storage logic.
    """
    return finding.status in _SUBSTANTIVE_STATUSES


def finding_tier(finding: 'SubQuestionFinding') -> str:
    """Classify a finding into a confidence/status tier.

    Tiers stratify findings for the report so analysts see
    high-confidence answers before lower-confidence noise.

    Args:
        finding (SubQuestionFinding): The finding to tier.

    Returns:
        One of ``'key'`` (high-confidence answered or negative
        answer), ``'supporting'`` (moderate confidence or
        partial), ``'collection_gap'`` (sketch lacks data
        needed to answer -- not the same as a negative answer),
        or ``'inconclusive'`` (low-confidence or unanswered
        residuals that are neither a gap nor a negative).
    """
    if finding.status == FindingStatus.INSUFFICIENT_DATA:
        return 'collection_gap'
    if (
        finding.status == FindingStatus.ANSWERED
        and finding.confidence >= 0.7
    ):
        return 'key'
    if (
        finding.status == FindingStatus.NEGATIVE
        and finding.confidence >= 0.7
    ):
        return 'key'
    if (
        finding.status == FindingStatus.PARTIAL
        or finding.confidence >= 0.4
    ):
        return 'supporting'
    return 'inconclusive'


def compact_finding_for_llm(
    finding: 'SubQuestionFinding',
    evidence_limit: int = _EVIDENCE_SUMMARY_LLM_LIMIT,
) -> dict:
    """Return a token-efficient dict of a finding.

    Strips evidence_refs (structural pointers the LLM has
    no use for) and truncates evidence_summary to limit
    token consumption. Callers that need the full
    model_dump should use finding.model_dump() directly.

    Args:
        finding (SubQuestionFinding): The finding to
            compact.
        evidence_limit (int): Characters of evidence_summary
            to keep.

    Returns:
        Dict with sub_question, status, confidence, tier,
        and a truncated evidence_summary suitable for
        inclusion in an LLM prompt.
    """
    result = {
        'sub_question': finding.sub_question,
        'status': finding.status.value,
        'confidence': finding.confidence,
        'tier': finding_tier(finding),
        'evidence_summary': (
            finding.evidence_summary[:evidence_limit]
        ),
    }
    if getattr(finding, 'finding_id', ''):
        result['finding_id'] = finding.finding_id
    risk = getattr(finding, 'tampering_risk', None)
    if risk is not None:
        result['logging_gap'] = risk.evidence_summary[:200]
    if finding.confidence_explanation:
        result['confidence_explanation'] = (
            finding.confidence_explanation[:200]
        )
    tier = result['tier']
    if tier in ('collection_gap', 'inconclusive'):
        if finding.data_gap_notes:
            result['data_gap_notes'] = (
                finding.data_gap_notes[:300]
            )
        if (
            finding.data_gap_reason
            != DataGapReason.UNSPECIFIED
        ):
            result['data_gap_reason'] = (
                finding.data_gap_reason.value
            )
        if finding.attempted_queries:
            result['attempted_queries'] = (
                finding.attempted_queries[:5]
            )
    return result


def select_findings_for_llm(
    findings: list['SubQuestionFinding'],
    max_total: int = _MAX_FINDINGS_FOR_LLM,
) -> list['SubQuestionFinding']:
    """Select the most important findings for LLM context.

    Keeps all key-tier findings, then fills remaining
    slots with the most recent supporting and inconclusive
    findings. Preserves original ordering.

    Args:
        findings: All accumulated findings.
        max_total: Maximum findings to return.

    Returns:
        Subset of findings, in their original order.
    """
    if len(findings) <= max_total:
        return findings

    key: list[int] = []
    other: list[int] = []
    for idx, f in enumerate(findings):
        if finding_tier(f) == 'key':
            key.append(idx)
        else:
            other.append(idx)

    remaining = max_total - len(key)
    if remaining <= 0:
        selected = set(key[:max_total])
    else:
        selected = set(key) | set(other[-remaining:])

    return [
        findings[i] for i in sorted(selected)
    ]


def format_hypothesis_line(hyp: 'Hypothesis') -> str:
    """Format a per-sub-question hypothesis as a display line."""
    label = hyp.outcome.value
    icon = _HYPOTHESIS_ICONS.get(label, '○')
    return '{0} [{1}] {2}  (confidence {3:.0%})'.format(
        icon, label.upper(),
        hyp.statement, hyp.confidence,
    )


def finding_status_to_outcome(
    status: FindingStatus,
    confidence: float,
    proved_threshold: float = 0.4,
    basis: 'EvidenceBasis | None' = None,
    stance: 'HypothesisStance | None' = None,
) -> 'HypothesisOutcome':
    """Map a finding's status + confidence to a hypothesis outcome.

    Deterministic mapping consumed by the per-sub-question
    hypothesis resolver (Step 4). Returns ``OPEN`` for the
    ambiguous mid-confidence ANSWERED/PARTIAL band where a
    targeted LLM judgement is needed; the resolver upgrades
    it to PROVED or DISPROVED based on that call.

    Args:
        status: The finding's classification.
        confidence: The finding's confidence score (0.0-1.0).
        proved_threshold: Minimum confidence at which an
            ANSWERED or PARTIAL finding is treated as proving
            its hypothesis without an additional LLM call.
        basis: The finding's settled evidence basis. When given it
            decides: only ``observed`` (cited events) can prove;
            ``absent_in_covered_source`` disproves; ``not_tested``
            is inconclusive; ``inferred`` needs a judgement.
        stance: Which way the evidence points, when stated. It sets
            the direction of an ``observed`` or absent basis:
            absence that supports a negative hypothesis proves;
            refuting events and ``unclear`` need a judgement. None
            keeps the basis default.

    Returns:
        ``HypothesisOutcome.INCONCLUSIVE`` when data was
        missing or the query found nothing, ``DISPROVED`` when
        the absence was judged significant (NEGATIVE),
        ``PROVED`` when evidence confirms with sufficient
        confidence, and ``OPEN`` for ambiguous low-confidence
        answers that need an LLM judgement.
    """
    if basis is not None:
        return _outcome_for_basis(
            basis, confidence, proved_threshold, stance,
        )
    if status == FindingStatus.INSUFFICIENT_DATA:
        return HypothesisOutcome.INCONCLUSIVE
    if status == FindingStatus.NEGATIVE:
        return HypothesisOutcome.DISPROVED
    if status == FindingStatus.UNANSWERED:
        # The query found nothing and the negative-evidence check
        # judged that absence not significant (else NEGATIVE). A
        # query that misses (wrong field, wrong wording) is not a
        # disproof, so the hypothesis stays untested.
        return HypothesisOutcome.INCONCLUSIVE
    if status in (
        FindingStatus.ANSWERED,
        FindingStatus.PARTIAL,
    ):
        if confidence >= proved_threshold:
            return HypothesisOutcome.PROVED
        return HypothesisOutcome.OPEN
    return HypothesisOutcome.OPEN


def _outcome_for_basis(
    basis: 'EvidenceBasis',
    confidence: float,
    proved_threshold: float,
    stance: 'HypothesisStance | None' = None,
) -> 'HypothesisOutcome':
    """Hypothesis outcome implied by an evidence basis and stance."""
    if basis in (
        EvidenceBasis.OBSERVED, EvidenceBasis.ABSENT_IN_COVERED_SOURCE,
    ):
        if stance is None:
            # No stated direction: cited events confirm, absence
            # refutes (the behaviour before stances existed).
            supports = basis == EvidenceBasis.OBSERVED
            if not supports:
                return HypothesisOutcome.DISPROVED
        elif stance == HypothesisStance.UNCLEAR:
            return HypothesisOutcome.OPEN
        elif (stance == HypothesisStance.REFUTES
              and basis == EvidenceBasis.OBSERVED):
            # Events refute only if they could have shown the claim
            # (process events cannot rule out a browser download),
            # so that judgement goes to the LLM.
            return HypothesisOutcome.OPEN
        else:
            supports = stance == HypothesisStance.SUPPORTS
        if confidence < proved_threshold:
            return HypothesisOutcome.OPEN
        return (
            HypothesisOutcome.PROVED if supports
            else HypothesisOutcome.DISPROVED
        )
    if basis == EvidenceBasis.NOT_TESTED:
        return HypothesisOutcome.INCONCLUSIVE
    return HypothesisOutcome.OPEN
