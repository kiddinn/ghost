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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Schema Explorer agent: discovers sketch data."""

import logging

from ghost_investigator import untrusted
from ghost_investigator.base_agent import (
    BaseInvestigatorAgent,
)
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.manager import AgentManager
from ghost_investigator.forensic_knowledge import (
    summarise_data_coverage,
)
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)

logger = logging.getLogger(
    'ghost_investigator.agents.schema_explorer'
)

_MAX_SOURCES_IN_SUMMARY = 15
_MAX_FIELD_SAMPLES = 5
_MAX_FIELDS_FOR_LLM = 20


def _field_interest_score(field: dict) -> int:
    """Score a field by forensic interestingness.

    Fields with moderate cardinality (2-100 distinct values)
    are the most useful for forensic investigation -- they
    represent meaningful categories like data_type, hostname,
    username. Constants (cardinality 1) are noise;
    very-high-cardinality fields (timestamps, UUIDs) provide
    less schema value.
    """
    samples = field.get('sample_values', [])
    card = field.get('cardinality')
    if not samples:
        return 4
    if card is None:
        return 2
    if 2 <= card <= 100:
        return 0
    if card <= 1_000:
        return 1
    return 3


# Sampled values are attacker-influenced; a short cap leaves room
# for identifiers but not for instructions.
_MAX_SAMPLE_VALUE_CHARS = 80


def _cap_sample_values(key_fields: list) -> list:
    """Return ``key_fields`` with each sample value truncated."""
    return [
        field.model_copy(update={
            'sample_values': [
                str(value)[:_MAX_SAMPLE_VALUE_CHARS]
                for value in field.sample_values
            ],
        })
        for field in key_fields
    ]


def _compact_field_stats(field_stats: dict) -> str:
    """Convert raw field statistics to a compact text block.

    Filters and ranks fields before passing to the LLM so
    that only the most forensically interesting ones are
    included. Structured metadata (total events, time range,
    data sources) is recovered from the raw API response in
    explore() regardless of what the LLM produces, so these
    lines are intentionally brief here.

    Args:
        field_stats (dict): Dict returned by
            TimesketchTools.discover_fields().

    Returns:
        Compact multi-line string summarising the sketch
        schema.
    """
    lines = []

    total = field_stats.get('total_events', 0)
    lines.append('Total events: {0:,}'.format(total))

    tr = field_stats.get('time_range', {})
    if tr.get('min') and tr.get('max'):
        lines.append(
            'Time range: {0:s} to {1:s}'.format(
                tr['min'], tr['max'],
            )
        )

    sources = field_stats.get('data_sources', [])
    if sources:
        # Data-source names and field values can come from
        # imported files, so they are marked untrusted.
        lines.append(
            untrusted.MARK + 'Data sources: {0:s}'.format(
                ', '.join(
                    str(s)
                    for s in sources[
                        :_MAX_SOURCES_IN_SUMMARY
                    ]
                )
            )
        )

    all_fields = field_stats.get('fields', [])

    useful = [
        f for f in all_fields
        if f.get('type') == 'date'
        or (
            f.get('sample_values')
            and f.get('cardinality', 2) != 1
        )
    ]
    useful.sort(key=_field_interest_score)
    useful = useful[:_MAX_FIELDS_FOR_LLM]

    lines.append(
        'Fields ({0:d} of {1:d}):'.format(
            len(useful), len(all_fields),
        )
    )
    for f in useful:
        name = f.get('name', '')
        ftype = f.get('type', '')
        samples = (
            f.get('sample_values', [])
            [:_MAX_FIELD_SAMPLES]
        )
        card = f.get('cardinality')
        desc = '  {0:s} ({1:s})'.format(name, ftype)
        if card and card > 1:
            desc = '{0:s}, ~{1:d} values'.format(
                desc, card,
            )
        if samples:
            desc = '{0:s}: {1:s}'.format(
                desc,
                ', '.join(
                    str(s)[:_MAX_SAMPLE_VALUE_CHARS]
                    for s in samples
                ),
            )
        lines.append(untrusted.mark(desc))

    return '\n'.join(lines)


class SchemaExplorerAgent(BaseInvestigatorAgent):
    """Discovers and summarises available sketch data.

    Uses a single LLM call to convert raw field statistics
    -- computed locally via the API client without any LLM
    involvement -- into a structured SchemaSummary that other
    agents use to guide their queries.
    """

    NAME = 'schema_explorer'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        """Initialise the agent with its DSPy module.

        Args:
            config (InvestigatorConfig): Top-level
                investigator configuration.
            factory: Shared module factory.  Required so
                DSPy modules are instantiated (and cached)
                exactly once per investigation.
        """
        super().__init__(config)
        self._explore = factory.explore_schema

    def explore(
        self,
        field_stats: dict,
        investigation_question: str,
    ) -> SchemaSummary:
        """Summarise available sketch data for investigation.

        Args:
            field_stats (dict): Dict returned by
                TimesketchTools.discover_fields().
            investigation_question (str): The main forensic
                question to investigate.

        Returns:
            Structured SchemaSummary describing available
            data.
        """
        with self._use_lm():
            result = self._explore(
                field_statistics=_compact_field_stats(
                    field_stats,
                ),
                investigation_question=(
                    investigation_question
                ),
            )

        schema: SchemaSummary = result.schema_summary

        overrides: dict = {}

        if (
            not schema.total_events
            and field_stats.get('total_events')
        ):
            overrides['total_events'] = (
                field_stats['total_events']
            )

        time_range = field_stats.get('time_range', {})
        if (
            not schema.time_range_start
            and time_range.get('min')
        ):
            overrides['time_range_start'] = (
                time_range['min']
            )
        if (
            not schema.time_range_end
            and time_range.get('max')
        ):
            overrides['time_range_end'] = (
                time_range['max']
            )

        if (
            not schema.data_sources
            and field_stats.get('data_sources')
        ):
            overrides['data_sources'] = (
                field_stats['data_sources']
            )

        overrides['key_fields'] = _cap_sample_values(
            schema.key_fields,
        )
        schema = schema.model_copy(update=overrides)

        coverage = summarise_data_coverage(
            schema.data_sources,
        )
        if coverage:
            schema = schema.model_copy(
                update={
                    'data_coverage_summary': coverage,
                },
            )

        logger.debug(
            'Schema explored: %d events, %d fields,'
            ' %d data sources.',
            schema.total_events,
            len(schema.key_fields),
            len(schema.data_sources),
        )
        return schema


AgentManager.register_agent(SchemaExplorerAgent)
