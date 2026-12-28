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
"""Report domain — final report assembly and grounded claims."""

from ghost_investigator.llm_runtime import (
    InputField,
    OutputField,
    PromptSpec,
)
import pydantic

from ghost_investigator.sigs.common_models import (
    EvidenceRef,
)


class ReportClaim(pydantic.BaseModel):
    """A single grounded statement in the final report.

    Every narrative claim the reporter makes must cite at
    least one finding index so a downstream validator can
    reject fabricated claims. ``evidence_refs`` is copied
    from the cited findings so the rendered report can
    surface view names and tags inline without re-walking
    the finding list.
    """

    text: str = pydantic.Field(
        description=(
            'A single declarative statement about the '
            'investigation. One sentence preferred.'
        )
    )
    tier: str = pydantic.Field(
        default='key',
        description=(
            'Report section for the claim: key, '
            'supporting, collection_gap, or inconclusive.'
        ),
    )
    cited_finding_indices: list[int] = pydantic.Field(
        default_factory=list,
        description=(
            'Zero-based indices into the orchestrator '
            'findings list that justify this claim. '
            'Must contain at least one index; the '
            'validator rejects unsourced claims.'
        ),
    )
    evidence_refs: list[EvidenceRef] = pydantic.Field(
        default_factory=list,
        description=(
            'EvidenceRefs copied from the cited findings '
            'so the rendered report can link to the '
            'original Timesketch views and tags.'
        ),
    )


class InvestigationReport(pydantic.BaseModel):
    """Final compiled report.

    The body (``detailed_findings_markdown``) is rendered
    deterministically from the per-sub-question hypotheses,
    findings, and verifier outcome. The LLM only writes
    ``executive_summary``, ``recommendations``,
    ``unanswered_aspects``, and the ``confidence`` echo --
    that surrounds the rendered body without the renderer
    having to reason about prose.

    ``claims`` is retained as a default-empty field for
    backwards-compatibility with pre-Step-7 checkpoints; the
    new reporter does not populate it.
    """

    executive_summary: str
    claims: list[ReportClaim] = pydantic.Field(
        default_factory=list,
        description=(
            'Legacy field. Pre-Step-7 reporters wrote '
            'grounded claims here; the new renderer does '
            'not populate this list. Kept default-empty '
            'for checkpoint round-trip.'
        ),
    )
    recommendations: list[str] = pydantic.Field(
        default_factory=list,
    )
    unanswered_aspects: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Aspects of the original question that '
            'could not be answered due to missing '
            'data, insufficient evidence, or scope '
            'limitations. Each entry should clearly '
            'state what is unknown and why.'
        ),
    )
    answer: str = pydantic.Field(
        default='',
        description=(
            'Direct answer to the original question: "yes", '
            '"no" or "inconclusive".'
        ),
    )
    answer_confidence: float | None = pydantic.Field(
        default=None, ge=0.0, le=1.0,
        description=(
            'Confidence (0.0-1.0) in ``answer``, judged from '
            'the decisive evidence.'
        ),
    )
    answer_citations: list[int] = pydantic.Field(
        default_factory=list,
        description=(
            '``finding_index`` values of the findings the answer '
            'rests on. A "yes" or "no" without a valid citation '
            'is downgraded to "inconclusive".'
        ),
    )
    answer_downgrade_reason: str = pydantic.Field(
        default='',
        description=(
            'Set by code, not the model: why a "yes" or "no" '
            'was downgraded to "inconclusive".'
        ),
    )
    confidence: float = pydantic.Field(
        default=0.0, ge=0.0, le=1.0,
    )
    detailed_findings_markdown: str = pydantic.Field(
        default='',
        description=(
            'Deterministically rendered three-section '
            '(Overview / Investigation / Details) body. '
            'Populated by the reporter after the LLM call; '
            'the LLM itself is not asked to write it.'
        ),
    )


class CompileReport(PromptSpec):
    """Compile forensic findings into the narrative metadata for the report.

    Per-sub-question hypothesis refactor (Step 7): the report
    body is now rendered deterministically from the hypothesis
    list, the findings, and the verifier outcome -- the LLM
    only writes the prose metadata that surrounds it.

    Reporting discipline:
    - Distinguish directly observed facts from timing/size
      correlations or inferences over opaque/encrypted streams.
    - Use ONE canonical True UTC clock consistently across the
      summary and recommendations; explicitly label any skewed
      host clock.
    - Keep scope honest: do not claim a full end-to-end attack
      lifecycle or complete eradication IOC list when only a
      targeted question or subset of persistence mechanisms was
      investigated.
    - Note missing artifact classes (e.g. memory dumps, raw file
      contents, decrypted payloads) in unanswered_aspects when
      they limit confidence.

    Inputs include a per-hypothesis JSON summary so the
    executive summary can reflect the actual outcome
    distribution (proved / disproved / inconclusive) and the
    overall confidence the orchestrator computed.

    ANSWER THE QUESTION:
    - Set ``answer`` to "yes", "no" or "inconclusive" and open
      the executive summary with that answer and the decisive
      evidence (what, when, who, from where), then what
      happened next if the findings show it (commands run,
      files written, persistence).
    - Judge the answer from the evidence in the findings as a
      whole. Sub-question hypotheses test supporting details;
      they are inputs, not votes. A detail that was disproved
      or left inconclusive does not weaken an answer that other
      findings establish directly, and one unambiguous event
      (for example a successful login from an outside address
      after failed attempts) can be enough to answer "yes".
    - Answer "yes" or "no" only when the evidence supports it;
      say "inconclusive" when it does not, and name what is
      missing. Do not hedge when the evidence is clear.
    - Absence is evidence too. When the logs that would record
      the activity are present for the period and targeted
      searches for its known traces found nothing, answer "no"
      and name the benign activity the data does show. Answer
      "inconclusive" only when the relevant source is missing
      or does not cover the period.
    - A logging gap breaks that rule. When ``logging_gaps``
      lists a log clear or logging interruption for the host
      and period (findings resting on it carry
      ``logging_gap``), the missing events may have been
      removed: answer "inconclusive", name the gap in the
      executive summary, and do not argue "no" anywhere in the
      report. A later record whose earlier counterpart is
      missing (a logoff without its logon) inside the gap is a
      sign that the earlier record was erased.
    - A "[source check]" line with results proves the source is
      collected. When the primary sources for the activity are
      collected and show none of its traces, answer "no", even
      if secondary sources are missing (they lower the
      confidence) or other activity in the sketch is
      unexplained (it is not evidence of the asserted
      activity unless a finding ties it to it).
    - Set ``answer_confidence`` to your confidence in the
      answer and state it in the executive summary (e.g.
      "Confidence: 85%").
    - Set ``answer_citations`` to the ``finding_index`` of each
      finding the answer rests on. A "yes" must cite a finding
      whose events show the activity; a "no" must cite a
      finding that searched a source present for the period
      and found nothing. Code checks the citations: an
      uncited or wrongly cited "yes" or "no" becomes
      "inconclusive".

    HONESTY RULES:
    - Never fabricate evidence or claim events that were
      not found. The hypothesis JSON tells you which
      sub-questions were proved, disproved, or left
      inconclusive; do not contradict it, but do not let it
      override evidence the findings show directly. When a
      hypothesis outcome conflicts with events quoted in the
      findings, trust the events and say so.
    - Populate ``unanswered_aspects`` with each hypothesis
      that resolved INCONCLUSIVE (data was missing) plus any
      DISPROVED hypothesis whose disproof leaves the
      original question only partially answered. State the
      data that would be needed.
    - ``recommendations`` are concrete next steps the analyst
      can take (e.g. "ingest sysmon process_creation events
      to test hypothesis X", "label HOST-A as compromised").
      Avoid generic security advice unrelated to this
      investigation.
    - When a finding's ``evidence_summary`` starts with a
      ``[Extracted via <worker>(...)]`` block, the lines that
      follow until the next blank line are verbatim quotes
      from the source artefact. The final report quotes
      these lines literally when they answer the original
      question -- no paraphrase, no hedging language like
      "appears to contain", "exists within the artifact but
      cannot be definitively stated", or "stops short of
      definitively stating". The extraction has already been
      verified upstream; quote it.
    """

    original_question: str = InputField(
        desc=(
            'The original forensic investigation '
            'question'
        )
    )
    findings: str = InputField(
        desc=(
            'JSON list of compact SubQuestionFinding '
            'records (sub_question, status, confidence, '
            'evidence_summary). The renderer handles the '
            'detailed body; the LLM uses these only for '
            'the executive summary and recommendations.'
        )
    )
    hypotheses_summary: str = InputField(
        desc=(
            'JSON list of per-sub-question hypotheses with '
            '``statement``, ``outcome`` (proved / disproved '
            '/ inconclusive / open), ``confidence``, and '
            '``rationale``. Drives the executive summary '
            'and the unanswered_aspects list. Empty string '
            'when no hypotheses are tracked.'
        )
    )
    overall_confidence: float = InputField(
        desc=(
            'Mean confidence (0.0-1.0) of the sub-question '
            'hypotheses on the majority side. It measures how '
            'well the supporting details were established, '
            'not the answer itself; use answer_confidence for '
            'the answer.'
        )
    )
    conclusion: str = InputField(
        desc=(
            'Overall conclusion from the final '
            'assessment'
        )
    )
    correlation_narrative: str = InputField(
        desc=(
            'Cross-finding correlation analysis: '
            'attack timeline and relationships '
            'between findings. Empty string when '
            'no correlations were identified.'
        )
    )
    logging_gaps: str = InputField(
        desc=(
            'Detected log clears and logging interruptions, one '
            'per line: kind, host, window, detail. Empty when '
            'none were detected.'
        )
    )
    report: InvestigationReport = OutputField()
