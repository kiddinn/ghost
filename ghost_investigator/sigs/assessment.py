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
"""Assessment domain — completion judgement, hypotheses, contradictions.

Owns the per-iteration assessment surface: ``InvestigationAssessment``
plus its driver ``AssessInvestigation``, the iteration-summary
compaction path (``IterationSummary`` + ``SummariseIterations``), the
per-sub-question ``Hypothesis`` model + ``HypothesisOutcome`` enum, and
the contradiction arbitration path (``Contradiction``,
``ContradictionCategory``, ``DetectContradiction``).
"""

import enum

import dspy
import pydantic

from ghost_investigator.sigs.common_models import (
    CompletionReason,
)


class ContradictionCategory(str, enum.Enum):
    """Arbitration verdict for a flagged contradiction pair.

    Produced by the ``DetectContradiction`` signature after the
    deterministic scanner flags a pair of findings as a possible
    conflict. ``GENUINE_ANOMALY`` is the only category that drives
    the assessor to extend the investigation -- the other two are
    recorded for audit / reporting but do not block completion.
    """

    NOT_A_CONTRADICTION = 'not_a_contradiction'
    GENUINE_ANOMALY = 'genuine_anomaly'
    LIKELY_STALE_OR_SKEW = 'likely_stale_or_skew'


class Contradiction(pydantic.BaseModel):
    """A pair of findings the scanner flagged as conflicting.

    ``finding_a_index`` and ``finding_b_index`` index into
    ``InvestigationState.findings``; by convention ``a < b`` so
    equality on contradiction identity is stable regardless of
    scan order. ``category`` records the arbiter's verdict;
    ``detector`` names the deterministic check that fired.
    """

    finding_a_index: int = pydantic.Field(
        ge=0,
        description=(
            'Zero-based index of the earlier finding in '
            'the pair.'
        ),
    )
    finding_b_index: int = pydantic.Field(
        ge=0,
        description=(
            'Zero-based index of the later finding in '
            'the pair. Must be strictly greater than '
            'finding_a_index.'
        ),
    )
    category: ContradictionCategory
    detector: str = pydantic.Field(
        description=(
            'Short tag for the deterministic check that '
            'flagged the pair: entity_state_disjoint, '
            'event_count_conflict, or tactic_mutex.'
        ),
    )
    entity_key: tuple[str, str] | None = pydantic.Field(
        default=None,
        description=(
            '(entity_type, canonical) tuple both findings '
            'reference when the detector is entity-scoped. '
            'None for purely temporal or tactic-based '
            'detectors.'
        ),
    )
    explanation: str = pydantic.Field(
        default='',
        description=(
            'One-sentence explanation from the arbiter '
            '(or the deterministic detector when the '
            'arbiter was skipped).'
        ),
    )
    detected_at_iteration: int = pydantic.Field(
        default=0,
        ge=0,
        description=(
            'Iteration that produced finding_b_index. '
            'Lets the assessor distinguish fresh anomalies '
            'from ones carried over from prior iterations.'
        ),
    )

    @pydantic.model_validator(mode='after')
    def _check_index_order(self) -> 'Contradiction':
        if self.finding_b_index <= self.finding_a_index:
            raise ValueError(
                'Contradiction requires '
                'finding_a_index < finding_b_index '
                '(got a={0}, b={1}).'.format(
                    self.finding_a_index,
                    self.finding_b_index,
                ),
            )
        return self


class InvestigationAssessment(pydantic.BaseModel):
    """Assessment of investigation completeness."""

    is_complete: bool
    missing_aspects: list[str] = pydantic.Field(
        description=(
            'Aspects of the original question still '
            'not answered'
        )
    )
    conclusion: str = pydantic.Field(
        description=(
            'Preliminary conclusion based on findings '
            'so far'
        )
    )
    confidence: float = pydantic.Field(
        ge=0.0, le=1.0
    )
    completion_reason: CompletionReason = pydantic.Field(
        default=CompletionReason.UNSPECIFIED,
        description=(
            'Why the investigation is considered '
            'complete. ``bounded_by_data`` means every '
            'remaining missing aspect is blocked by a '
            'collection gap and further iteration '
            'cannot make progress; ``question_answered`` '
            'is the normal success case.'
        ),
    )


class HypothesisOutcome(str, enum.Enum):
    """Resolution state of a per-sub-question hypothesis.

    Each sub-question carries exactly one hypothesis the
    investigation tries to prove or disprove. The outcome
    captures where the evidence landed:

    - ``OPEN``: not yet resolved (in-flight or no finding yet).
    - ``PROVED``: a finding confirms the hypothesis.
    - ``DISPROVED``: a finding contradicts the hypothesis, or
      the absence of evidence was judged significant (NEGATIVE).
    - ``INCONCLUSIVE``: the data needed to test the hypothesis
      was not available (sketch lacks the data type, field, or
      time window), or the queries simply found nothing.
    """

    OPEN = 'open'
    PROVED = 'proved'
    DISPROVED = 'disproved'
    INCONCLUSIVE = 'inconclusive'


class Hypothesis(pydantic.BaseModel):
    """A per-sub-question investigative hypothesis.

    Each sub-question carries exactly one hypothesis the
    investigation drives toward proving or disproving. The
    deterministic resolver (Step 4 of the per-sub-question
    hypothesis refactor) sets ``outcome``, ``confidence``,
    ``rationale``, and ``evidence_finding_idx`` once a finding
    lands. Indexing into ``InvestigationState.plan.sub_questions``
    is via ``sub_question_idx`` (1:1, never -1 in production).
    """

    statement: str = pydantic.Field(
        description=(
            'Concise declarative statement the sub-question '
            'is designed to test, e.g. "User svc-backup '
            'authenticated to HOST-A via RDP within the '
            'incident window."'
        )
    )
    outcome: HypothesisOutcome = pydantic.Field(
        default=HypothesisOutcome.OPEN,
        description=(
            'Resolution state of the hypothesis. Defaults '
            'to OPEN until a finding resolves it.'
        ),
    )
    sub_question_idx: int = pydantic.Field(
        default=-1,
        description=(
            'Index into ``InvestigationState.plan.sub_questions`` '
            'of the sub-question this hypothesis tests (1:1). '
            '-1 only for legacy checkpoints; production code '
            'always sets a real index at decomposition time.'
        ),
    )
    rationale: str = pydantic.Field(
        default='',
        description=(
            'One-sentence rationale for the resolved outcome '
            '(why PROVED / DISPROVED / INCONCLUSIVE).'
        ),
    )
    evidence_finding_idx: int | None = pydantic.Field(
        default=None,
        ge=0,
        description=(
            'Index into ``InvestigationState.findings`` of '
            'the finding that resolved this hypothesis. None '
            'while OPEN.'
        ),
    )
    confidence: float = pydantic.Field(
        default=0.0,
        ge=0.0,
        le=1.0,
        description=(
            'Confidence in the resolved outcome. 0.0 while '
            'OPEN; otherwise reflects the confidence of the '
            'finding (and any LLM judgement) that resolved '
            'the hypothesis.'
        ),
    )


class EvaluateHypothesis(dspy.Signature):
    """Resolve an ambiguous mid-confidence finding to a hypothesis outcome.

    The deterministic mapping in
    ``sigs.helpers.finding_status_to_outcome`` covers the strong
    cases:

    - ``INSUFFICIENT_DATA`` finding -> ``inconclusive``
    - ``NEGATIVE`` finding -> ``disproved``
    - ``UNANSWERED`` finding (data was present, query came back
      empty, absence is not significant) -> ``disproved``
    - ``ANSWERED`` / ``PARTIAL`` finding with confidence above
      the proved threshold -> ``proved``

    This signature only fires for the remaining mid-confidence
    ``ANSWERED`` / ``PARTIAL`` band where the deterministic
    mapping returned ``open``. Inputs are structured fields only
    -- never raw events -- so the per-finding token cost stays
    bounded.

    Honesty rules:
    - Pick ``inconclusive`` ONLY when the data needed to test
      the hypothesis was missing (the data_gap_notes confirm a
      gap). Never pick inconclusive just because the evidence
      is hard to interpret -- ambiguous evidence with the data
      present resolves to ``proved`` or ``disproved``.
    - Pick ``disproved`` when the evidence contradicts the
      hypothesis OR when the data needed to confirm it was
      present but produced no confirming evidence (absence-of-
      evidence as evidence-of-absence when data was available).
    - Pick ``proved`` when the evidence directly confirms the
      hypothesis statement.
    - Set ``confidence`` to reflect how strongly the evidence
      supports the chosen outcome. Stay close to the finding's
      own confidence unless the LLM judgement justifies a
      meaningful adjustment.
    - The ``rationale`` is a single sentence explaining WHY the
      evidence resolves the hypothesis the way it does.
    """

    hypothesis: str = dspy.InputField(
        desc=(
            'The hypothesis statement to evaluate, as written '
            'by the decomposer.'
        )
    )
    finding_status: str = dspy.InputField(
        desc=(
            'The finding\'s status (answered / partial / '
            'negative / unanswered / insufficient_data).'
        )
    )
    finding_confidence: float = dspy.InputField(
        desc=(
            'The finding\'s deterministic confidence score '
            '(0.0-1.0).'
        )
    )
    evidence_summary: str = dspy.InputField(
        desc=(
            'Concise summary of evidence found by the '
            'sub-question. May indicate confirmation, '
            'contradiction, or ambiguity.'
        )
    )
    confidence_explanation: str = dspy.InputField(
        desc=(
            'Brief rationale for the finding\'s confidence '
            'score. Explains what is present vs missing.'
        )
    )
    data_gap_notes: str = dspy.InputField(
        desc=(
            'Notes on which required data types / fields are '
            'present vs missing in the sketch. Empty when no '
            'gap was detected.'
        )
    )
    attempted_queries: str = dspy.InputField(
        desc=(
            'Newline-joined descriptions of every query the '
            'runner attempted for this sub-question.'
        )
    )
    outcome: HypothesisOutcome = dspy.OutputField(
        desc=(
            'Resolved outcome. Must be ``proved``, '
            '``disproved``, or ``inconclusive`` -- never '
            '``open``.'
        )
    )
    confidence: float = dspy.OutputField(
        desc=(
            'Confidence in the resolved outcome (0.0-1.0). '
            'Stay close to ``finding_confidence`` unless the '
            'rationale justifies adjusting.'
        )
    )
    rationale: str = dspy.OutputField(
        desc=(
            'One-sentence rationale, no more than 200 '
            'characters, grounded in the finding\'s evidence '
            'summary.'
        )
    )


class IterationSummary(pydantic.BaseModel):
    """Compact snapshot of findings produced by past iterations."""

    iteration: int = pydantic.Field(
        description=(
            'Iteration boundary at which this snapshot '
            'was taken (the value of state.iteration '
            'just after that iteration completed).'
        )
    )
    findings_start_idx: int = pydantic.Field(
        description=(
            'Inclusive start index into state.findings '
            'covered by this snapshot.'
        )
    )
    findings_end_idx: int = pydantic.Field(
        description=(
            'Exclusive end index into state.findings '
            'covered by this snapshot.'
        )
    )
    confirmed: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Short bullets (≤200 chars) describing '
            'sub-questions answered with strong evidence.'
        ),
    )
    refuted: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Short bullets describing hypotheses that '
            'were ruled out by the evidence.'
        ),
    )
    pivots: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Short bullets describing notable direction '
            'changes triggered by these findings.'
        ),
    )
    unresolved: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Short bullets describing aspects still open '
            'after these iterations.'
        ),
    )


class SummariseIterations(dspy.Signature):
    """Compress past-iteration findings into a snapshot.

    Group the supplied findings into four buckets:

    - confirmed: sub-questions whose answer is well-supported
      by the evidence (status answered, high confidence).
    - refuted: sub-questions whose hypothesis was ruled out
      by the evidence.
    - pivots: notable changes in investigative direction
      these findings triggered.
    - unresolved: sub-questions still open after these
      iterations (data gaps, low confidence, contradictory
      signals).

    Each bullet must be ≤200 characters and reference the
    sub-question or finding tersely so a downstream assessor
    can reason about the bucket without re-reading the raw
    findings.
    """

    original_question: str = dspy.InputField(
        desc='The original forensic investigation question'
    )
    findings: str = dspy.InputField(
        desc='JSON list of SubQuestionFinding objects to summarise'
    )
    iteration: int = dspy.InputField(
        desc=(
            'Iteration boundary at which the snapshot is '
            'being taken'
        )
    )
    summary: IterationSummary = dspy.OutputField()


class AssessInvestigation(dspy.Signature):
    """Assess whether a forensic investigation is complete.

    Determine whether the investigation has sufficiently
    answered the original question based on ALL accumulated
    findings across all iterations.

    Findings from the current iteration start at index
    current_iteration_start. Earlier findings provide
    historical context; focus your completeness judgement
    on the full picture.

    When ``prior_iteration_summaries`` is non-empty it
    contains JSON-serialised IterationSummary snapshots that
    cover findings from earlier iterations not present in
    ``findings`` -- treat the bullets in those snapshots as
    authoritative context for what has already been
    confirmed, refuted, pivoted on, or left unresolved.

    HONESTY RULES:
    - Base your assessment strictly on what was found,
      not on what you expect to find.
    - Set confidence to reflect the actual evidence
      quality: high confidence requires multiple
      corroborating findings, not just one matching
      query.
    - List missing_aspects honestly -- if data is simply
      not available in the sketch, say so rather than
      suggesting more queries that cannot succeed.
    - Never mark an investigation as complete when key
      aspects have zero supporting evidence.
    - Never mark complete while ``hypothesis_outcomes_summary``
      shows any hypothesis still ``open`` -- in-flight
      hypotheses mean the investigation has not yet
      resolved every sub-question. ``inconclusive``
      hypotheses do NOT block completion (the data is
      gone) but they cap how confident the assessment
      can be -- treat each ``inconclusive`` as a
      missing_aspect describing the data gap.
    """

    original_question: str = dspy.InputField(
        desc=(
            'The original forensic investigation '
            'question'
        )
    )
    findings: str = dspy.InputField(
        desc=(
            'JSON list of ALL SubQuestionFinding '
            'objects from every iteration so far'
        )
    )
    current_iteration_start: int = dspy.InputField(
        desc=(
            'Index into the findings list where the '
            'current iteration begins. Findings '
            'before this index are from prior '
            'iterations.'
        )
    )
    analyst_guidance: str = dspy.InputField(
        desc=(
            'Plain-text summary of any directives the '
            'analyst gave during prior HITL prompts. '
            'If the analyst declared a stop condition '
            'or said the question is answered, set '
            'is_complete to True even if the '
            'mechanical evidence count is low. Empty '
            'string when no analyst input has been '
            'received.'
        )
    )
    prior_iteration_summaries: str = dspy.InputField(
        default='',
        desc=(
            'Optional JSON list of IterationSummary '
            'snapshots covering findings from earlier '
            'iterations not included in `findings`. '
            'Empty string when no snapshots exist.'
        ),
    )
    hypothesis_outcomes_summary: str = dspy.InputField(
        default='',
        desc=(
            'JSON list of per-sub-question hypotheses with '
            '``idx`` (sub-question position), ``statement``, '
            '``outcome`` (open / proved / disproved / '
            'inconclusive) and ``confidence``. Treat any '
            '``open`` hypothesis as a hard block on '
            '``is_complete``; treat ``inconclusive`` as a '
            'data gap to surface in missing_aspects without '
            'blocking. Empty string when no hypotheses are '
            'tracked.'
        ),
    )
    assessment: InvestigationAssessment = (
        dspy.OutputField()
    )


class DetectContradiction(dspy.Signature):
    """Classify a candidate contradiction pair.

    A deterministic scanner has flagged two findings as possibly
    conflicting.  Decide which of three categories applies:

    - ``genuine_anomaly`` -- the conflict is real and forensically
      significant (e.g. a disabled account producing a successful
      interactive logon). The investigation must spend at least
      one extra iteration trying to resolve it.
    - ``likely_stale_or_skew`` -- the conflict is probably a
      timestamp skew, a mis-labelled finding, or one finding
      reflects state that changed between observations. Surface
      as a caveat only, do not block completion.
    - ``not_a_contradiction`` -- on close inspection the two
      findings are compatible (e.g. "disabled on 2026-04-01"
      and "logged on 2024-12-01" have non-overlapping time
      windows).

    Stay conservative.  Prefer ``likely_stale_or_skew`` over
    ``genuine_anomaly`` whenever a benign explanation is
    plausible -- unresolved anomalies extend the investigation,
    so false positives cost iterations.
    """

    finding_a_compact: str = dspy.InputField(
        desc=(
            'Compacted representation of the earlier '
            'finding (from compact_finding_for_llm).'
        ),
    )
    finding_b_compact: str = dspy.InputField(
        desc=(
            'Compacted representation of the later '
            'finding.'
        ),
    )
    detector: str = dspy.InputField(
        desc=(
            'Which deterministic check flagged the pair: '
            'entity_state_disjoint, event_count_conflict, '
            'or tactic_mutex. Explains why the pair was '
            'forwarded for arbitration.'
        ),
    )
    entity_key: str = dspy.InputField(
        desc=(
            'Entity both findings reference as '
            '"type=canonical" when the detector is '
            'entity-scoped, empty string otherwise.'
        ),
    )
    category: str = dspy.OutputField(
        desc=(
            'One of: genuine_anomaly, '
            'likely_stale_or_skew, not_a_contradiction.'
        ),
    )
    explanation: str = dspy.OutputField(
        desc=(
            'One-sentence rationale, no more than 200 '
            'characters. Must be grounded in the two '
            'compact findings.'
        ),
    )


