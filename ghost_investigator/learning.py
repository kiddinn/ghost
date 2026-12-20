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
"""Post-investigation learning: record outcomes in forensic memory."""

from __future__ import annotations

import logging

from ghost_investigator.sigs.common_models import FindingStatus

logger = logging.getLogger(__name__)


def record_post_investigation(
    state: object,
    memory_agent: object | None,
) -> None:
    """Record learning data after investigation completes.

    Args:
        state: Completed InvestigationState.
        memory_agent: Optional memory agent.
    """
    if memory_agent is None or not state.schema:
        return

    schema_types = list(state.schema.data_sources)

    try:
        memory_agent.record_decomposition_outcome(
            question=state.question,
            tactic_ids=state.tactic_ids,
            sub_questions=[
                f.sub_question
                for f in state.findings
            ],
            finding_statuses=[
                f.status.value
                for f in state.findings
            ],
            overall_confidence=(
                state.final_assessment.confidence
                if state.final_assessment
                else 0.0
            ),
            schema_data_types=schema_types,
        )
    except (
        ValueError, AttributeError, RuntimeError,
    ) as exc:
        logger.debug(
            'Decomposition outcome recording '
            'failed: %s', exc,
        )

    key_findings = [
        f for f in state.findings
        if (
            f.status == FindingStatus.ANSWERED
            and f.confidence >= 0.7
        )
    ]
    if not key_findings:
        return

    entity_types = sorted({
        ref.entity_type
        for ref in state.entities_discovered
    })
    # The legacy hypothesis model carried supporting_techniques on
    # each hypothesis; per-sub-question hypotheses do not. Until
    # MITRE technique surfacing is rewired (post Step 7), record
    # the empty set so the memory profile shape stays stable.
    techniques: list[str] = []

    summary_lines = [
        '{0}: {1}'.format(
            f.sub_question[:80],
            f.evidence_summary[:150],
        )
        for f in key_findings[:5]
    ]

    try:
        memory_agent.record_investigation_profile(
            tactic_ids=state.tactic_ids,
            entity_types_found=entity_types,
            key_findings_summary=(
                '\n'.join(summary_lines)
            ),
            techniques_confirmed=sorted(
                set(techniques)
            ),
            schema_data_types=schema_types,
        )
    except (
        ValueError, AttributeError, RuntimeError,
    ) as exc:
        logger.debug(
            'Investigation profile recording '
            'failed: %s', exc,
        )
