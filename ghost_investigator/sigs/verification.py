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
"""Verification domain — verdicts on findings before reporting.

Owns the contract used by the verifier agent that runs between
investigation completion and report compilation. The verifier
asks, in one call per round, whether each finding's
``evidence_summary`` and ``confidence_explanation`` are supported
by its evidence, ``attempted_queries`` and ``data_gap_notes``, and
whether any two findings conflict.

The verifier is purely judicial: it returns a verdict and (when
non-grounded) a remediation directive the orchestrator can feed
back into the per-sub-question rerun. It does NOT propose status
demotions or confidence caps — the orchestrator owns that policy
when the remediation budget is exhausted.

Raw events never reach the verifier; only the structured finding
fields. Each finding's evidence sample is capped (see
``MAX_EVIDENCE_REF_SAMPLE``) so input remains bounded regardless
of how many refs a finding actually carries.
"""

import enum

from ghost_investigator.llm_runtime import (
    InputField,
    OutputField,
    PromptSpec,
)
import pydantic


MAX_EVIDENCE_REF_SAMPLE = 10


class FindingVerdict(str, enum.Enum):
    """Verifier's judgement on whether a finding is grounded.

    ``GROUNDED`` claims fall within the cited evidence.
    ``UNSUPPORTED`` claims exceed the evidence — overreach,
    hallucinated specifics, or unjustified confidence with no
    active conflict. ``CONTRADICTED`` claims actively conflict
    with the cited evidence or with another finding's evidence.

    The split between UNSUPPORTED and CONTRADICTED matters for
    remediation: an unsupported finding can usually be salvaged
    by a tighter rerun, while a contradicted one signals a
    deeper modelling error the analyst may want to weigh in on.
    """

    GROUNDED = 'grounded'
    UNSUPPORTED = 'unsupported'
    CONTRADICTED = 'contradicted'


class FindingVerification(pydantic.BaseModel):
    """Verifier's verdict on a single ``SubQuestionFinding``."""

    sub_question: str = pydantic.Field(
        description=(
            'The sub-question text of the finding being '
            'verified. Used as a stable key to map the '
            'verdict back to the finding.'
        ),
    )
    verdict: FindingVerdict
    rationale: str = pydantic.Field(
        description=(
            'Concrete reason for the verdict. For non-'
            'grounded verdicts must cite the specific claim '
            'that exceeds or contradicts the evidence. Never '
            'invent supporting facts; if no specific '
            'discrepancy can be cited, the verdict must be '
            'GROUNDED.'
        ),
    )
    remediation_directive: str | None = pydantic.Field(
        default=None,
        description=(
            'When the verdict is non-grounded, a refined '
            'sub-question hint the orchestrator can feed to '
            'CraftQuery on the rerun. None when the verdict '
            'is GROUNDED.'
        ),
    )

    @pydantic.model_validator(mode='after')
    def _check_directive_consistency(
        self,
    ) -> 'FindingVerification':
        if (
            self.verdict == FindingVerdict.GROUNDED
            and self.remediation_directive
        ):
            # The LLM occasionally volunteers a hint even on
            # GROUNDED verdicts. Coerce to None rather than
            # abort the whole verifier round on a benign
            # contract slip.
            self.remediation_directive = None
        return self


class VerificationOutcome(pydantic.BaseModel):
    """All verdicts produced in a single verification round."""

    round_number: int = pydantic.Field(
        ge=0,
        description=(
            'Zero-based remediation round index. Round 0 is '
            'the initial verification; round N>0 follows the '
            'Nth rerun_flagged pass.'
        ),
    )
    verifications: list[FindingVerification] = pydantic.Field(
        default_factory=list,
        description=(
            'One entry per finding inspected this round, in '
            'the same order as state.findings.'
        ),
    )
    passed: bool = pydantic.Field(
        description=(
            'True when every verification has verdict '
            'GROUNDED. False when at least one finding is '
            'UNSUPPORTED or CONTRADICTED.'
        ),
    )
    unresolved: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Sub-question texts of findings that did not '
            'reach GROUNDED this round. Empty when '
            'passed=True.'
        ),
    )

    @pydantic.model_validator(mode='after')
    def _check_pass_consistency(self) -> 'VerificationOutcome':
        all_grounded = all(
            v.verdict == FindingVerdict.GROUNDED
            for v in self.verifications
        )
        if self.passed != all_grounded:
            raise ValueError(
                'VerificationOutcome.passed must equal '
                '(all verdicts GROUNDED); got passed={0} '
                'with all_grounded={1}.'.format(
                    self.passed, all_grounded,
                ),
            )
        if self.passed and self.unresolved:
            raise ValueError(
                'VerificationOutcome.unresolved must be '
                'empty when passed=True (got {0!r}).'.format(
                    self.unresolved,
                ),
            )
        return self


class BatchVerdict(pydantic.BaseModel):
    """The verdict on one numbered finding in a ``VerifyFindings`` call."""

    finding: int = pydantic.Field(
        description='The finding number from the input block header.',
    )
    verdict: FindingVerdict
    rationale: str = pydantic.Field(
        description=(
            'Concrete reason for the verdict. A non-grounded '
            'verdict names the specific claim that exceeds or '
            'contradicts the evidence, or the other finding it '
            'conflicts with.'
        ),
    )
    remediation_directive: str | None = pydantic.Field(
        default=None,
        description=(
            'For a non-grounded verdict, a refined sub-question '
            'hint for the rerun. None when grounded.'
        ),
    )


class VerifyFindings(PromptSpec):
    """Decide whether each finding's claims are grounded in evidence.

    You receive the structured fields of every finding in this
    round, numbered; you do not see raw events. For each finding,
    decide whether the claims in its evidence summary and
    confidence explanation are supported by its evidence items,
    attempted queries and data-gap notes, and whether it conflicts
    with another finding in the list (two findings that are each
    grounded on their own but claim contradictory things about the
    same entity, time window or causal chain).

    Rules:
    - Do not invent supporting evidence to justify a verdict.
    - If you cannot name a specific claim that exceeds or
      contradicts the evidence, or a specific conflicting finding,
      the verdict is GROUNDED. Silence is not contradiction.
    - Overconfidence without an active conflict is UNSUPPORTED,
      not CONTRADICTED. A conflict with the evidence or with
      another finding is CONTRADICTED.
    - A NEGATIVE or INSUFFICIENT_DATA finding is valid when its
      data-gap notes explain why: absence of evidence, properly
      scoped, is a finding.
    - A ``[source check]`` line among the attempted queries that
      reports results is the coverage proof for an absence: the
      sketch records events of that kind, so zero matching events
      is meaningful. Do not ask for coverage to be verified again;
      judge only whether the finding claims more than the absence.
    - Do not propose status demotions or confidence caps; the
      orchestrator decides what to do with non-grounded findings.
    - When an evidence summary contains a
      ``[Extracted via <worker>(...)]`` block, the lines that
      follow until the next blank line are verbatim quotes from a
      forensic artefact, not paraphrased model output. Treat them
      as primary evidence on par with cited events: a finding
      grounded in such a block is GROUNDED even with no evidence
      items, because the artefact extraction is the evidence.
    - Protocol attribution from port number alone is UNSUPPORTED:
      claiming a flow is HTTPS or T1071.001 solely because it uses
      port 443 (without a cited TLS handshake or application-layer
      protocol record) exceeds the evidence; direct a check of
      ``network:tls`` or mapping to raw TCP (T1095 / T1571).
    - Plaintext command or file-content claims over encrypted or
      opaque C2 streams (without a decrypted stream or
      ``[Extracted via ...]`` artefact) are UNSUPPORTED unless
      explicitly qualified as inferred from timing/size correlation.
    - Open-ended enumerations such as ``etc.`` for scanned ports,
      files or hosts without an aggregate count over the exact set
      are UNSUPPORTED.
    - On NTFS, ``$STANDARD_INFORMATION`` timestamps survive
      same-volume moves: claiming a file was originally downloaded
      directly into ``System32`` or ``Windows`` without checking
      USN rename, ``.partial`` or ``Downloads`` records is
      UNSUPPORTED when USN data is present.
    - Scope honesty: claiming a complete end-to-end attack
      lifecycle or full eradication IOC list without sweeping all
      ingested persistence categories (e.g. Autoruns and Run keys)
      is UNSUPPORTED.
    """

    findings: str = InputField(
        desc=(
            'One block per finding, headed "## Finding <n>", with '
            'its sub-question, status, confidence and explanation, '
            'evidence items (saved views, tagged sets and cited '
            'events; code checked that every cited event was '
            'returned by a search in this investigation), attempted '
            'queries, data-gap notes and evidence summary.'
        ),
    )
    verdicts: list[BatchVerdict] = OutputField(
        desc='Exactly one entry per finding, keyed by its number.',
    )
