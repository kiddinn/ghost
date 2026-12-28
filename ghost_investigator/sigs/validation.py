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
"""Validation domain — finding integrity, tampering signals, learning.

Owns ``SubQuestionFinding`` (the central per-sub-question result
object), tampering scoping (``TamperingSignal`` /
``TamperingKind``), and the cross-case
forensic learning extractor (``ExtractForensicLearning`` +
``ForensicMemoryEntry``).
"""

import enum

from ghost_investigator.llm_runtime import (
    InputField,
    OutputField,
    PromptSpec,
)
import pydantic

from ghost_investigator.sigs.common_models import (
    DataGapReason,
    EvidenceBasis,
    EvidenceLine,
    EvidenceRef,
    FindingStatus,
    HypothesisStance,
)


class TamperingKind(str, enum.Enum):
    """Type of anti-forensics signal detected on a sketch.

    Used by Step 10's anti-forensics scanner to tag the deterministic
    indicator that fired. The kind drives how the reporter describes
    the signal and how the ``NEGATIVE``-finding gate decides whether
    to attach a caveat.
    """

    LOG_CLEARED = 'log_cleared'
    LOG_SERVICE_INTERRUPTED = 'log_service_interrupted'
    TEMPORAL_CLIFF = 'temporal_cliff'
    PARSER_ERROR = 'parser_error'
    BROWSER_PRIVATE_MODE = 'browser_private_mode'
    TIMESTAMP_ANOMALY = 'timestamp_anomaly'


class TamperingSignal(pydantic.BaseModel):
    """A deterministic anti-forensics indicator the scanner detected.

    Each signal carries enough scope information for the
    ``NEGATIVE``-finding gate to decide whether the indicator
    overlaps a sub-question's time window and host/user filter.
    Time fields are ISO-8601 strings (matching ``SchemaSummary``)
    so checkpoint JSON round-trips trivially. ``None`` on a scope
    field means "sketch-wide" or "indefinite", which is the
    conservative interpretation (the gate matches more, not less).
    """

    kind: TamperingKind
    evidence_summary: str = pydantic.Field(
        description=(
            'One-sentence prose describing the specific record '
            'that triggered the signal.'
        ),
    )
    detector: str = pydantic.Field(
        description=(
            'Short tag for the detector function that fired '
            '(mirrors Contradiction.detector audit field).'
        ),
    )
    host: str | None = pydantic.Field(
        default=None,
        description=(
            'Host scope; None means sketch-wide (any host '
            'matches the gate).'
        ),
    )
    user_canonical: str | None = pydantic.Field(
        default=None,
        description=(
            'User scope (canonical form per identity.py); '
            'None means non-user-bound.'
        ),
    )
    time_range_start: str | None = pydantic.Field(
        default=None,
        description=(
            'Inclusive start of the affected window (ISO-8601). '
            'None means "from the beginning of the sketch".'
        ),
    )
    time_range_end: str | None = pydantic.Field(
        default=None,
        description=(
            'Inclusive end of the affected window (ISO-8601). '
            'None means "until the end of the sketch".'
        ),
    )
    confidence: float = pydantic.Field(
        ge=0.0,
        le=1.0,
        description=(
            'Detector confidence in the signal, 0.0–1.0.'
        ),
    )
    cited_event_ids: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Plaso _id values the detector pulled. Lets the '
            'reporter cite specific events.'
        ),
    )

    @pydantic.model_validator(mode='after')
    def _check_time_range(self) -> 'TamperingSignal':
        if (
            self.time_range_start is not None
            and self.time_range_end is not None
            and self.time_range_end < self.time_range_start
        ):
            raise ValueError(
                'TamperingSignal requires '
                'time_range_end >= time_range_start '
                '(got start={0!r}, end={1!r}).'.format(
                    self.time_range_start,
                    self.time_range_end,
                ),
            )
        return self


class AlternativeStatus(str, enum.Enum):
    """Verdict on a benign/alternative explanation of a finding.

    Analysis-of-Competing-Hypotheses outcome: after a confirmed
    finding's leading benign alternative is tested with a
    discriminating query, the alternative is one of:

    - ``ruled_out`` -- the discriminating evidence rejects the
      benign explanation; the malicious finding stands.
    - ``plausible`` -- the discriminating query could not
      separate the two; the benign explanation cannot be
      excluded, so the malicious finding's confidence is capped.
    - ``supported`` -- the discriminating evidence actually
      favours the benign explanation; the malicious finding is
      strongly suspect and its confidence is capped hard.
    """

    RULED_OUT = 'ruled_out'
    PLAUSIBLE = 'plausible'
    SUPPORTED = 'supported'


class AlternativeHypothesis(pydantic.BaseModel):
    """A benign/alternative explanation of a finding's evidence.

    The Analysis-of-Competing-Hypotheses ledger entry attached to
    a confirmed finding: the competing (usually benign)
    explanation, the query crafted to discriminate it from the
    malicious hypothesis, and the verdict.
    """

    statement: str = pydantic.Field(
        description=(
            'The competing/benign explanation of the same '
            'evidence, stated as one falsifiable assertion.'
        )
    )
    status: AlternativeStatus
    rationale: str = pydantic.Field(
        default='',
        description=(
            'One sentence on why the discriminating evidence '
            'ruled the alternative out, left it plausible, or '
            'supported it.'
        ),
    )
    discriminating_query: str = pydantic.Field(
        default='',
        description=(
            'The query crafted to separate the malicious '
            'hypothesis from this alternative.'
        ),
    )
    discriminating_evidence_ref: EvidenceRef | None = (
        pydantic.Field(default=None)
    )


# Basis implied by a status when no events are cited. NEGATIVE
# already means "data present, the event did not occur".
_UNCITED_BASIS = {
    FindingStatus.ANSWERED.value: EvidenceBasis.INFERRED,
    FindingStatus.PARTIAL.value: EvidenceBasis.INFERRED,
    FindingStatus.NEGATIVE.value: EvidenceBasis.ABSENT_IN_COVERED_SOURCE,
}


class SubQuestionFinding(pydantic.BaseModel):
    """Result of investigating a single sub-question."""

    sub_question: str
    status: FindingStatus
    finding_id: str = pydantic.Field(
        default='',
        description=(
            'Stable id within the investigation (F1, F2, ...), '
            'assigned when the finding is added to the state.'
        ),
    )
    basis: EvidenceBasis = pydantic.Field(
        default=EvidenceBasis.NOT_TESTED,
        description=(
            'What the claim rests on; set by '
            '``evidence.settle_basis``, never by the model.'
        ),
    )
    evidence: list[EvidenceLine] = pydantic.Field(
        default_factory=list,
        description='Cited events, one quoted field each.',
    )
    derived_from: list[str] = pydantic.Field(
        default_factory=list,
        description='finding_ids this finding builds on.',
    )
    stance: HypothesisStance | None = pydantic.Field(
        default=None,
        description=(
            'How the evidence bears on the hypothesis, when the '
            'producer states it (the agentic worker does).'
        ),
    )
    observed_facts: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Facts directly visible in cited event fields.'
        ),
    )
    inferred_claims: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Timing/size correlations or attributions not directly '
            'observed in plaintext logs or decrypted payloads.'
        ),
    )
    caveats: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Missing artifact classes, opaque streams, or scope '
            'limits that qualify this finding.'
        ),
    )

    @pydantic.model_validator(mode='before')
    @classmethod
    def _default_basis(cls, data: object) -> object:
        """Give findings built without a basis (older checkpoints,
        code paths that never cite events) the strongest basis
        their status supports without citations."""
        if isinstance(data, dict) and 'basis' not in data:
            status = data.get('status')
            status = getattr(status, 'value', status)
            data = dict(data)
            data['basis'] = _UNCITED_BASIS.get(
                status, EvidenceBasis.NOT_TESTED,
            )
        return data
    evidence_summary: str = pydantic.Field(
        description=(
            'Concise summary of the evidence found '
            '(or lack thereof)'
        )
    )
    confidence: float = pydantic.Field(
        ge=0.0, le=1.0
    )
    confidence_explanation: str = pydantic.Field(
        default='',
        description=(
            'Brief explanation of why this confidence '
            'score was assigned. References the '
            'quantity and quality of supporting '
            'evidence, or explains what is missing.'
        ),
    )
    evidence_refs: list[EvidenceRef] = pydantic.Field(
        default_factory=list,
        description=(
            'Pointers to original evidence in Timesketch'
        ),
    )
    attempted_queries: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Short descriptions of every query attempted '
            'while investigating this sub-question, '
            'including retries. Populated for negative '
            'findings so analysts can see what was '
            'searched even when nothing was returned.'
        ),
    )
    data_gap_notes: str = pydantic.Field(
        default='',
        description=(
            'When the data coverage check identified a '
            'gap (missing data type, missing field, no '
            'temporal overlap), this field carries the '
            'specific gap details. Empty when no gap '
            'was detected.'
        ),
    )
    data_gap_reason: DataGapReason = pydantic.Field(
        default=DataGapReason.UNSPECIFIED,
        description=(
            'Structured reason the coverage check '
            'blocked the sub-question. Enables '
            'downstream code (reporter, assessor, '
            'hypothesis tracker) to branch on the gap '
            'category without re-parsing the '
            'human-readable data_gap_notes.'
        ),
    )
    tampering_risk: TamperingSignal | None = pydantic.Field(
        default=None,
        description=(
            'Anti-forensics signal whose scope overlaps '
            'this finding (Step 10). Set when the '
            'NEGATIVE-finding gate decides the underlying '
            'evidence may have been tampered with — the '
            'reporter must surface the caveat alongside '
            'the finding so the analyst is not silently '
            'misled by destroyed records.'
        ),
    )
    pending_analysis: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Request ids of deferred OpenRelik analyses '
            '(Step 10c) the runner queued for this finding '
            'but has not yet resolved. Verification skips a '
            'finding while this list is non-empty; '
            '``attach_openrelik_artifacts`` clears entries '
            'as the analyses land. Empty in legacy code paths '
            'and in any flow that does not use OpenRelik.'
        ),
    )
    alternative_hypotheses: list[AlternativeHypothesis] = (
        pydantic.Field(
            default_factory=list,
            description=(
                'Analysis-of-Competing-Hypotheses ledger: the '
                'benign/alternative explanations tested against '
                'this finding and their verdicts. Populated only '
                'for findings that cleared the ACH confidence '
                'gate. A still-``plausible`` or ``supported`` '
                'alternative caps this finding\'s confidence and '
                'is surfaced by the reporter so a confirmed '
                'finding is never reported without disclosing '
                'the benign explanation that could not be ruled '
                'out.'
            ),
        )
    )


class ForensicMemoryEntry(pydantic.BaseModel):
    """A generalizable forensic artifact or pattern.

    Entries must never contain case-specific details such
    as usernames, IP addresses, hostnames, or specific
    timestamps.
    """

    platform: str = pydantic.Field(
        description=(
            'Target platform: "windows", "macos", '
            '"linux", or "any"'
        )
    )
    category: str = pydantic.Field(
        description=(
            'MITRE ATT&CK tactic or forensic category, '
            'e.g. "execution", '
            '"persistence", "lateral_movement", '
            '"credential_access", '
            '"discovery", "exfiltration"'
        )
    )
    artifact_name: str = pydantic.Field(
        description=(
            'Short unique name for this artifact type'
        )
    )
    artifact_type: str = pydantic.Field(
        description=(
            'Kind of artifact: "registry_key", '
            '"file_path", "event_id", '
            '"log_source", or "query_pattern"'
        )
    )
    description: str = pydantic.Field(
        description=(
            'Generalizable forensic significance — '
            'what this artifact reveals '
            'about attacker activity, with no '
            'case-specific values'
        )
    )
    query: str = pydantic.Field(
        default='',
        description=(
            'Reusable Timesketch TSQ query for locating '
            'this artifact (quote field names, e.g. '
            '"data_type":"windows:prefetch")'
        ),
    )
    tags: list[str] = pydantic.Field(
        default_factory=list,
        description='Keywords for recall matching',
    )
    confidence: float = pydantic.Field(
        ge=0.0,
        le=1.0,
        default=0.8,
        description=(
            'Reliability of this as forensic guidance'
        ),
    )


class ExtractForensicLearning(PromptSpec):
    """Extract a generalizable forensic learning to store.

    Extract from an investigation finding to store in
    persistent memory for future investigations.

    Produce a ForensicMemoryEntry only when the finding
    contains novel, reusable knowledge about artifact
    locations, log sources, registry keys, or detection
    patterns. Do not include case-specific details such as
    usernames, IP addresses, hostnames, specific file
    names, or timestamps. The entry must be reusable on a
    completely different system with different users.
    Return is_novel=False when the finding is empty,
    trivial, or only confirms well-known behavior that
    needs no further recording.
    """

    sub_question: str = InputField(
        desc=(
            'The forensic sub-question that was '
            'investigated'
        )
    )
    evidence_summary: str = InputField(
        desc=(
            'Truncated pandas summary of what was '
            'found (600 char max)'
        )
    )
    platform: str = InputField(
        desc=(
            'Detected platform: "windows", "macos", '
            '"linux", or "unknown"'
        )
    )
    is_novel: bool = OutputField(
        desc=(
            'True only if this finding contains '
            'generalizable knowledge worth '
            'storing in memory for future '
            'investigations'
        )
    )
    memory_entry: ForensicMemoryEntry = (
        OutputField()
    )
