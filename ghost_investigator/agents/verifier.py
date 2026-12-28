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
"""Verifier agent: judges whether findings are grounded in evidence.

Runs between investigation completion and report compilation. For
each ``SubQuestionFinding`` the agent issues one of three verdicts:

- ``GROUNDED`` -- claims fall within the cited evidence.
- ``UNSUPPORTED`` -- claims exceed the evidence (overreach,
  hallucinated specifics, unjustified confidence) without an
  active conflict.
- ``CONTRADICTED`` -- claims conflict with the cited evidence or
  with another finding.

The verifier is purely judicial: it produces verdicts and (when
non-grounded) a remediation directive the orchestrator feeds to
the rerun. It does not propose status demotions or confidence
caps -- the orchestrator owns that policy when the remediation
budget is exhausted.

One round:

1. Code decides what needs no model: a finding that answers the
   sub-question (answered or partial) but cites no event, saved
   view or artefact extract is UNSUPPORTED.
2. The rest go to one ``VerifyFindings`` call (in chunks of
   ``_MAX_BATCH``), which judges each finding against its own
   evidence and against the other findings. Sending the shared
   instructions once per round instead of once per finding is
   most of the verifier's cost saving.
3. Findings the model skipped are asked about once more; a
   finding still without a verdict is GROUNDED (silence is not a
   discrepancy), with a warning logged.

Raw events never reach the verifier; only structured finding
fields.
"""

import logging

from ghost_investigator.base_agent import (
    BaseInvestigatorAgent,
)
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.manager import AgentManager
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.sigs.common_models import (
    EvidenceLine,
    EvidenceRef,
    FindingStatus,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.sigs.verification import (
    MAX_EVIDENCE_REF_SAMPLE,
    FindingVerdict,
    FindingVerification,
    VerificationOutcome,
)

logger = logging.getLogger(
    'ghost_investigator.agents.verifier'
)

# Findings per ``VerifyFindings`` call. Runs average about six
# findings, so one call per round is the usual case; the cap
# bounds the prompt (about 1k tokens per finding) on large runs.
_MAX_BATCH = 10
_ANSWER_STATUSES = (FindingStatus.ANSWERED, FindingStatus.PARTIAL)
_EXTRACT_MARKER = '[Extracted via '


def _format_evidence_ref_sample(
    refs: list[EvidenceRef],
    cited: list[EvidenceLine] | None = None,
) -> str:
    """Compact a finding's evidence to a bounded string.

    Lists saved views / tagged event sets, then cited events, up
    to ``MAX_EVIDENCE_REF_SAMPLE`` entries in all; the full count
    is sent separately. Cited events show only their identity:
    their quoted values are already in the evidence summary.

    Args:
        refs: All evidence refs attached to a finding.
        cited: The finding's cited events (agentic runner), whose
            existence code checked against the search results.

    Returns:
        Newline-separated compact rendering, one item per line.
        Empty string when there is no evidence.
    """
    lines = []
    for ref in refs[:MAX_EVIDENCE_REF_SAMPLE]:
        lines.append(
            'view={0!s} | tag={1!s} | events={2:d} | {3!s}'.format(
                ref.view_name,
                ref.tag,
                ref.event_count,
                ref.query_description,
            )
        )
    for line in (cited or [])[:MAX_EVIDENCE_REF_SAMPLE - len(lines)]:
        lines.append(
            'cited_event={0:s}/{1:s} | {2:s} | field={3:s}'.format(
                line.collection, line.event_id, line.datetime,
                line.field,
            )
        )
    return '\n'.join(lines)


def _format_finding_block(number: int, finding: SubQuestionFinding) -> str:
    """Render one numbered finding for ``VerifyFindings``."""
    count = len(finding.evidence_refs) + len(finding.evidence)
    sample = _format_evidence_ref_sample(
        finding.evidence_refs, finding.evidence)
    queries = '\n'.join(
        '- {0:s}'.format(q) for q in finding.attempted_queries)
    extra_sections: list[str] = []
    if getattr(finding, 'observed_facts', None):
        extra_sections.append(
            'observed_facts:\n' + '\n'.join(
                '- {0:s}'.format(x) for x in finding.observed_facts
            )
        )
    if getattr(finding, 'inferred_claims', None):
        extra_sections.append(
            'inferred_claims:\n' + '\n'.join(
                '- {0:s}'.format(x) for x in finding.inferred_claims
            )
        )
    if getattr(finding, 'caveats', None):
        extra_sections.append(
            'caveats:\n' + '\n'.join(
                '- {0:s}'.format(x) for x in finding.caveats
            )
        )
    extra = ('\n' + '\n'.join(extra_sections)) if extra_sections else ''
    return (
        '## Finding {0:d}\n'
        'sub_question: {1:s}\n'
        'status: {2:s}\n'
        'confidence: {3:.2f} ({4:s})\n'
        'evidence items ({5:d}):\n{6:s}\n'
        'attempted queries:\n{7:s}\n'
        'data gaps: {8:s}\n'
        'evidence_summary:\n{9:s}{10:s}'.format(
            number, finding.sub_question, finding.status.value,
            finding.confidence, finding.confidence_explanation or '',
            count, sample or '(none)', queries or '(none)',
            finding.data_gap_notes or '(none)',
            finding.evidence_summary,
            extra,
        )
    )


def _code_verdict(
    finding: SubQuestionFinding,
) -> FindingVerification | None:
    """A verdict code can give without the model, or None.

    An answer (answered or partial) with no evidence item and no
    artefact extract has nothing to be grounded in.
    """
    if finding.status not in _ANSWER_STATUSES:
        return None
    if finding.evidence_refs or finding.evidence:
        return None
    if _EXTRACT_MARKER in (finding.evidence_summary or ''):
        return None
    return FindingVerification(
        sub_question=finding.sub_question,
        verdict=FindingVerdict.UNSUPPORTED,
        rationale=(
            'The finding answers the sub-question but cites no '
            'event, saved view or artefact extract.'
        ),
        remediation_directive=(
            'Find and cite the events that answer: {0:s}'.format(
                finding.sub_question)
        ),
    )


class VerifierAgent(BaseInvestigatorAgent):
    """Judges whether findings are grounded in evidence.

    Returns a single ``VerificationOutcome`` per round. With no
    findings it returns ``passed=True`` without any LLM call: an
    investigation that produced nothing has nothing to verify.
    """

    NAME = 'verifier'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        """Initialise the agent with its DSPy module.

        Args:
            config (InvestigatorConfig): Top-level
                investigator configuration.
            factory: Shared module factory. Required so DSPy
                modules are instantiated and cached exactly
                once per investigation.
        """
        super().__init__(config)
        self._verify = factory.verify_findings

    def verify_findings(
        self,
        findings: list[SubQuestionFinding],
        round_number: int = 0,
    ) -> VerificationOutcome:
        """Verify a list of findings and return a round outcome.

        Args:
            findings: Findings to verify, in
                ``state.findings`` order.
            round_number: Zero-based remediation round index.

        Returns:
            ``VerificationOutcome`` carrying one
            ``FindingVerification`` per input finding (in the
            same order), the aggregated ``passed`` flag, and
            the list of unresolved sub-question texts.
        """
        verdicts: list[FindingVerification | None] = [
            _code_verdict(f) for f in findings
        ]
        pending = [i for i, v in enumerate(verdicts) if v is None]
        if pending:
            with self._use_lm():
                self._judge(findings, pending, verdicts)
                missing = [i for i in pending if verdicts[i] is None]
                if missing:
                    logger.info(
                        'Verifier asking again for %d finding(s) '
                        'without a verdict.', len(missing))
                    self._judge(findings, missing, verdicts)
        verifications = []
        for finding, verdict in zip(findings, verdicts):
            if verdict is None:
                logger.warning(
                    'No verdict for %r; treating it as grounded.',
                    finding.sub_question)
                verdict = FindingVerification(
                    sub_question=finding.sub_question,
                    verdict=FindingVerdict.GROUNDED,
                    rationale='The verifier returned no verdict.',
                )
            verifications.append(verdict)

        unresolved = [
            v.sub_question for v in verifications
            if v.verdict != FindingVerdict.GROUNDED
        ]
        outcome = VerificationOutcome(
            round_number=round_number,
            verifications=verifications,
            passed=not unresolved,
            unresolved=unresolved,
        )
        logger.info(
            'Verifier round %d: %d finding(s), %d sent to the '
            'model; passed=%s; unresolved=%d.',
            round_number, len(findings), len(pending),
            outcome.passed, len(unresolved),
        )
        return outcome

    def _judge(
        self,
        findings: list[SubQuestionFinding],
        indices: list[int],
        verdicts: list[FindingVerification | None],
    ) -> None:
        """Fill ``verdicts[i]`` for ``indices`` via ``VerifyFindings``.

        Findings are numbered from 1 within each call. The
        sub-question is pinned to the finding's own text, so a
        paraphrasing model cannot break the mapping back.
        """
        for start in range(0, len(indices), _MAX_BATCH):
            chunk = indices[start:start + _MAX_BATCH]
            blocks = '\n\n'.join(
                _format_finding_block(n, findings[i])
                for n, i in enumerate(chunk, 1)
            )
            result = self._verify(findings=blocks)
            for item in result.verdicts or []:
                if not 1 <= item.finding <= len(chunk):
                    logger.warning(
                        'Verifier named unknown finding %d; '
                        'ignoring.', item.finding)
                    continue
                index = chunk[item.finding - 1]
                if verdicts[index] is not None:
                    continue
                verdicts[index] = FindingVerification(
                    sub_question=findings[index].sub_question,
                    verdict=item.verdict,
                    rationale=item.rationale,
                    remediation_directive=item.remediation_directive,
                )


AgentManager.register_agent(VerifierAgent)
