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
"""Shared pure helpers lifted from the legacy orchestrator.

These helpers carry no agent or tool collaborators and were lifted
verbatim out of ``InvestigatorOrchestrator`` so the corresponding
graph nodes (``apply_verification_demotions``, ``remediate_flagged``)
can call them directly without an orchestrator handle. The legacy
duplicates in ``agents/orchestrator.py`` will be removed in Step 8.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ghost_investigator.sigs.common_models import (
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)
from ghost_investigator.sigs.verification import (
    FindingVerdict,
)

if TYPE_CHECKING:
    from ghost_investigator.sigs.verification import (
        FindingVerification,
        VerificationOutcome,
    )
    from ghost_investigator.graph.state import InvestigationState


logger = logging.getLogger(__name__)


# Confidence caps applied when the verification budget is exhausted.
# Both sit below the supporting-tier threshold (0.4) in
# ``finding_tier()`` so demoted findings land in the inconclusive
# tier. CONTRADICTED carries the harder cap because an active
# conflict is more serious than an unsupported claim. Mirrors
# orchestrator.py:299-308 (which Step 8 will delete).
UNSUPPORTED_CONFIDENCE_CAP = 0.3
CONTRADICTED_CONFIDENCE_CAP = 0.1


def apply_verification_demotions(
    state: 'InvestigationState',
    outcome: 'VerificationOutcome',
) -> int:
    """Demote findings the verifier could not ground.

    Lifted verbatim from ``InvestigatorOrchestrator._apply_verification_demotions``
    (orchestrator.py:3021-3084). Pure mutation of ``state.findings``;
    no agent or tool collaborators required.

    Args:
        state: Investigation state. Findings are mutated in place.
        outcome: Final verification round.

    Returns:
        Number of findings demoted.
    """
    index_by_sq: dict[str, int] = {}
    for idx, finding in enumerate(state.findings):
        index_by_sq.setdefault(finding.sub_question, idx)

    demoted = 0
    for verification in outcome.verifications:
        if verification.verdict == FindingVerdict.GROUNDED:
            continue
        idx = index_by_sq.get(verification.sub_question)
        if idx is None:
            logger.warning(
                'Cannot demote: verifier names unknown '
                'sub_question %r.',
                verification.sub_question,
            )
            continue
        cap = (
            CONTRADICTED_CONFIDENCE_CAP
            if verification.verdict == FindingVerdict.CONTRADICTED
            else UNSUPPORTED_CONFIDENCE_CAP
        )
        current = state.findings[idx]
        replacement = current.model_copy(update={
            'status': FindingStatus.UNANSWERED,
            'confidence': min(current.confidence, cap),
        })
        state.replace_finding(idx, replacement)
        demoted += 1

    if demoted:
        logger.info(
            'Verifier budget exhausted: demoted %d '
            'finding(s) to inconclusive.', demoted,
        )
    return demoted


def rerun_flagged_subquestions(
    state: 'InvestigationState',
    flagged: 'list[FindingVerification]',
    fields_json: str,
    runner,
) -> int:
    """Rerun the sub-questions named by non-grounded verdicts.

    ``runner`` is the run's pre-built sub-question runner.

    Args:
        state: Current investigation state. The findings list is
            mutated in place.
        flagged: Verifications whose verdict is not ``GROUNDED``.
        fields_json: Pre-serialised schema fields, same value used
            by the main loop.
        runner: The ``AgenticSubQuestionRunner`` stored on
            ``RunContext.sub_question_runner``.

    Returns:
        Number of findings successfully replaced. A flagged
        verification whose original finding cannot be found or whose
        runner call raises is skipped (the original finding stays in
        place; it will surface again as ``unresolved`` on the next
        verification round).
    """
    index_by_sq: dict[str, int] = {}
    for idx, finding in enumerate(state.findings):
        index_by_sq.setdefault(finding.sub_question, idx)

    replaced = 0
    for verification in flagged:
        idx = index_by_sq.get(verification.sub_question)
        if idx is None:
            logger.warning(
                'Verifier flagged unknown sub_question %r; '
                'cannot rerun.',
                verification.sub_question,
            )
            continue

        original = state.findings[idx]
        directive = (
            verification.remediation_directive or ''
        ).strip()
        if directive:
            question_text = (
                '{0} [Verifier remediation: {1}]'.format(
                    original.sub_question, directive,
                )
            )
        else:
            question_text = original.sub_question
        sub_q = SubQuestion(
            question=question_text,
            hypothesis=(
                'The original claim for this sub-question '
                'is grounded in the cited evidence and '
                'survives verifier re-review.'
            ),
            data_requirements=(
                'Re-investigation of a finding the verifier '
                'flagged as {0}; resolve the discrepancy '
                'before reporting.'.format(
                    verification.verdict.value,
                )
            ),
            priority=1,
        )

        snapshot = len(state.findings)
        try:
            runner.run(state, sub_q, fields_json)
        except (
            OSError, ValueError, RuntimeError,
            AttributeError, TypeError,
        ) as exception:
            logger.warning(
                'Rerun for flagged sub_question %r raised %s; '
                'keeping original finding.',
                verification.sub_question, exception,
            )
            if len(state.findings) > snapshot:
                state.findings.pop()
            continue

        if len(state.findings) <= snapshot:
            logger.warning(
                'Rerun for flagged sub_question %r produced '
                'no new finding; keeping original.',
                verification.sub_question,
            )
            continue

        new_finding = state.findings.pop()
        new_finding = new_finding.model_copy(update={
            'sub_question': original.sub_question,
        })
        state.replace_finding(idx, new_finding)
        replaced += 1

    return replaced
