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
"""Cross-finding correlation and temporal context extraction."""

from __future__ import annotations

import json
import logging
import re
from typing import TYPE_CHECKING

import dspy

if TYPE_CHECKING:
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.sigs.common_models import EntityRef
    from ghost_investigator.graph.state import InvestigationState

from ghost_investigator.config import get_agent_lm
from ghost_investigator.retrieval import (
    retrieve_findings_for_llm,
)
from ghost_investigator.sigs.correlation import (
    CorrelationResult,
)
from ghost_investigator.sigs.helpers import (
    compact_finding_for_llm,
    is_substantive_finding,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)


logger = logging.getLogger(
    'ghost_investigator.correlation'
)

MIN_FINDINGS_FOR_CORRELATION = 3
MID_ITERATION_CORRELATION_THRESHOLD = 3

_TIME_RANGE_RE = re.compile(
    r'Time range:\s*'
    r'(\d{4}-\d{2}-\d{2}T[\d:+\-.Z]+)'
    r'\s+to\s+'
    r'(\d{4}-\d{2}-\d{2}T[\d:+\-.Z]+)',
)


def build_finding_entity_map(
    findings: list[SubQuestionFinding],
    entities_discovered: list['EntityRef'],
) -> dict[str, list[list[str]]]:
    """Build a mapping of finding indices to entities.

    Args:
        findings: All accumulated findings.
        entities_discovered: Canonical ``EntityRef`` list
            accumulated during the investigation.

    Returns:
        Dict mapping finding index (as string) to a list
        of ``[entity_type, canonical]`` pairs that appear
        in that finding's text. Matching is done against
        the canonical form and every alias so ``jdoe`` and
        ``CORP\\jdoe`` both resolve to the same entity.
    """
    if not entities_discovered:
        return {}
    entity_map: dict[str, list[list[str]]] = {}
    all_entities = [
        [ref.entity_type, ref.canonical]
        for ref in entities_discovered
    ]
    lowered_forms = [
        [form.lower() for form in ref.all_forms()]
        for ref in entities_discovered
    ]
    for idx, f in enumerate(findings):
        if not is_substantive_finding(f):
            continue
        combined = '{0} {1}'.format(
            f.sub_question, f.evidence_summary,
        ).lower()
        matched = [
            pair for pair, forms
            in zip(all_entities, lowered_forms)
            if any(form in combined for form in forms)
        ]
        if matched:
            entity_map[str(idx)] = matched
    return entity_map


def correlate_findings(
    question: str,
    findings: list[SubQuestionFinding],
    entities_discovered: list['EntityRef'],
    correlate_module: object,
    config: 'InvestigatorConfig',
) -> str:
    """Identify relationships across accumulated findings.

    Args:
        question: The original investigation question.
        findings: All accumulated findings.
        entities_discovered: Discovered ``EntityRef`` list.
        correlate_module: DSPy module for correlation.
        config: Investigator configuration.

    Returns:
        Attack timeline narrative string, or empty
        string when correlation is skipped or fails.
    """
    substantive = [
        f for f in findings
        if is_substantive_finding(f)
    ]
    if (
        len(substantive)
        < MIN_FINDINGS_FOR_CORRELATION
    ):
        return ''

    capped = retrieve_findings_for_llm(
        query_context=question,
        findings=findings,
        max_total=config.investigation.max_findings_for_llm,
        enabled=config.investigation.retrieval_enabled,
    )
    indexed_findings = []
    for f in capped:
        idx = findings.index(f)
        entry = compact_finding_for_llm(f)
        entry['index'] = idx
        indexed_findings.append(entry)

    entity_map = build_finding_entity_map(
        findings, entities_discovered,
    )

    try:
        lm = get_agent_lm(config, 'investigator')
        with dspy.context(lm=lm):
            result = correlate_module(
                original_question=question,
                findings=json.dumps(
                    indexed_findings,
                    default=str,
                ),
                discovered_entities=json.dumps(
                    entity_map, default=str,
                ),
            )

        cr: CorrelationResult = (
            result.correlation_result
        )

        if not cr.correlations:
            logger.debug(
                'Correlation: no relationships '
                'found across %d findings.',
                len(findings),
            )
            return ''

        parts: list[str] = []
        for c in cr.correlations:
            parts.append(
                '[{0:s}] {1:s}'.format(
                    c.relationship_type,
                    c.narrative,
                )
            )
        if cr.attack_timeline:
            parts.append(
                '\nTimeline: {0:s}'.format(
                    cr.attack_timeline
                )
            )

        narrative = '\n'.join(parts)
        logger.info(
            'Correlation: %d relationship(s) '
            'identified.',
            len(cr.correlations),
        )
        return narrative

    except (
        ValueError,
        AttributeError,
        RuntimeError,
    ) as exception:
        logger.debug(
            'Finding correlation failed: %s',
            exception,
        )
        return ''


def maybe_correlate_mid_iteration(
    state: 'InvestigationState',
    correlate_module: object,
    config: 'InvestigatorConfig',
    notify_fn: object,
) -> None:
    """Run correlation if enough new findings accumulated.

    Triggers when at least ``MID_ITERATION_CORRELATION_THRESHOLD``
    findings have been added since the last correlation pass.
    Updates ``state.correlation_narrative`` (when a new narrative
    is produced) or just bumps the last-correlation finding count
    (so the threshold resets) otherwise. Emits a
    ``mid_iteration_correlate`` progress notification when a
    fresh narrative lands.

    Args:
        state: Current investigation state.
        correlate_module: DSPy module for correlation.
        config: Investigator config (passed through to
            ``correlate_findings``).
        notify_fn: Progress callback (`event_name`, `payload`).
    """
    new_since = (
        len(state.findings)
        - state.last_correlation_finding_count
    )
    if new_since < MID_ITERATION_CORRELATION_THRESHOLD:
        return

    logger.info(
        'Mid-iteration correlation triggered '
        '(%d new findings since last run).',
        new_since,
    )
    narrative = correlate_findings(
        state.question,
        state.findings,
        state.entities_discovered,
        correlate_module,
        config,
    )
    if narrative:
        state.set_correlation(
            narrative, len(state.findings),
        )
        notify_fn(
            'mid_iteration_correlate', {
                'findings_count': len(state.findings),
            },
        )
    else:
        state.set_correlation(
            state.correlation_narrative,
            len(state.findings),
        )
