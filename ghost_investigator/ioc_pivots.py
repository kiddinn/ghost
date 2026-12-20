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
"""IOC pivots: look for discovered indicators in other sources.

After a high-confidence answered finding, the iteration graph
searches the message field for up to three discovered IOC entities
and appends the hit counts per data type to the finding.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ghost_investigator import backends
from ghost_investigator.backends import filters
from ghost_investigator.sigs.helpers import (
    MAX_EVIDENCE_SUMMARY_LENGTH,
)
from ghost_investigator.sigs.query import QuerySpec

if TYPE_CHECKING:
    from ghost_investigator.backends.opensearch.ts.query_executor import (
        QueryExecutor,
    )
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )

logger = logging.getLogger(__name__)

# The extractor labels IPs ``ip``; seeded case IOCs use ``ip_address``.
_IOC_ENTITY_TYPES = frozenset({
    'process', 'tool', 'ip', 'ip_address', 'hash',
    'filename', 'domain',
})


def run_ioc_pivots(
    state: object,
    finding: 'SubQuestionFinding',
    query_executor: 'QueryExecutor',
    sketch_context_agent: object | None,
) -> None:
    """Run lightweight IOC pivot queries.

    When a finding discovers IOC-type entities, searches
    for them in other data sources. Results are appended
    to the finding's evidence summary.

    Args:
        state: InvestigationState.
        finding: The ANSWERED finding to pivot from.
        query_executor: Timesketch query execution.
        sketch_context_agent: Optional sketch context agent.
    """
    if (
        sketch_context_agent is None
        or state.schema is None
    ):
        return

    pivot_entities: list[tuple[str, str]] = []
    seen: set[str] = set()
    for ref in state.entities_discovered:
        if (ref.entity_type.lower() in _IOC_ENTITY_TYPES
                and ref.canonical not in seen):
            seen.add(ref.canonical)
            pivot_entities.append(
                (ref.entity_type, ref.canonical),
            )

    if not pivot_entities:
        return

    pivot_entities = pivot_entities[:3]
    pivot_lines: list[str] = []

    for etype, value in pivot_entities:
        pivot_query = backends.compile_filter(
            filters.text(value, field='message'),
        )
        try:
            result_df, _ = (
                query_executor.execute_query_raw(
                    query_spec=QuerySpec(
                        query_type='search',
                        query_string=pivot_query,
                        return_fields=[
                            'datetime', 'message',
                            'data_type',
                        ],
                        rationale=(
                            'IOC pivot for {0}='
                            '{1}'.format(etype, value)
                        ),
                    ),
                    sub_question=(
                        'IOC pivot: {0}'.format(value)
                    ),
                )
            )
            if not result_df.empty:
                data_types = set()
                if 'data_type' in result_df.columns:
                    data_types = set(
                        result_df['data_type']
                        .dropna()
                        .unique()[:5]
                    )
                pivot_lines.append(
                    'IOC pivot {0}={1}: '
                    '{2:d} events across '
                    '{3}'.format(
                        etype, value,
                        len(result_df),
                        ', '.join(
                            sorted(data_types)
                        ) or 'unknown sources',
                    )
                )
        except (
            ValueError, RuntimeError, KeyError,
        ):
            continue

    if pivot_lines:
        pivot_text = (
            '\n\nIOC Pivots:\n'
            + '\n'.join(pivot_lines)
        )
        finding.evidence_summary = (
            finding.evidence_summary
            + pivot_text
        )[:MAX_EVIDENCE_SUMMARY_LENGTH]
        logger.debug(
            'IOC pivots: %d hits for %d entities.',
            len(pivot_lines),
            len(pivot_entities),
        )
