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
"""Query Expert agent: crafts OpenSearch queries."""

import json
import logging
from typing import TYPE_CHECKING

from ghost_investigator import backends
from ghost_investigator.backends import filters
from ghost_investigator.base_agent import (
    BaseInvestigatorAgent,
)
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.forensic_knowledge import (
    TIMESKETCH_QUERY_REFERENCE,
)
from ghost_investigator.manager import AgentManager
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.sigs.common_models import (
    QueryType,
)
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)
from ghost_investigator.sigs.helpers import (
    MAX_SCHEMA_DESCRIPTION_LENGTH,
)
from ghost_investigator.sigs.query import (
    AggregationRequest,
    FieldInfo,
    QuerySpec,
    SchemaSummary,
)

if TYPE_CHECKING:
    from ghost_investigator.sigs.common_models import EntityRef

logger = logging.getLogger(
    'ghost_investigator.agents.query_expert'
)

_COUNT_PATTERNS = (
    'how many', 'count of', 'total count',
    'number of events', 'number of times',
    'how often', 'how much', 'total number',
)


def _cardinality_hint(cardinality: int | None) -> str:
    """Return a one-line hint describing field cardinality.

    Args:
        cardinality (int | None): Number of unique values
            for a field, or None when unknown.

    Returns:
        Short human-readable hint guiding query construction
        (or an empty string when cardinality is unknown).
    """
    if cardinality is None:
        return ''
    if cardinality <= 1:
        return (
            'constant (always same value -- useless'
            ' for filtering)'
        )
    if cardinality <= 20:
        return 'low cardinality (good for aggregation)'
    if cardinality <= 1000:
        return 'medium cardinality'
    return (
        'high cardinality (avoid matching specific'
        ' values; aggregate instead)'
    )


def validate_query_spec(
    query_spec: QuerySpec,
    schema: SchemaSummary | None = None,
) -> QuerySpec:
    """Repair an LLM-written spec with the active backend's dialect.

    Deterministic, no LLM call. See the dialect's ``repair``
    (``backends/opensearch/hygiene.py`` for Lucene).
    """
    return backends.active_dialect().repair(query_spec, schema)


class QueryExpertAgent(BaseInvestigatorAgent):
    """Crafts targeted OpenSearch queries and aggregations.

    Receives a sub-question and the available schema, then
    produces a QuerySpec containing a ready-to-execute
    OpenSearch DSL body. Field names are validated against
    the schema before the spec is returned.
    """

    NAME = 'query_expert'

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
        self._craft_module = factory.craft_query

    def build_fields_json(
        self, schema: SchemaSummary,
    ) -> str:
        """Serialise schema field context for reuse.

        Args:
            schema (SchemaSummary): The sketch schema summary.

        Returns:
            JSON string ready to pass as available_fields.
        """
        return json.dumps(
            self._build_fields_context(schema.key_fields)
        )

    def craft_query(
        self,
        sub_question: SubQuestion,
        schema: SchemaSummary,
        platform_context: str = '',
        memory_hints: str = '',
        sketch_context: str = '',
        fields_json: str = '',
        error_context: str = '',
        analyst_guidance: str = '',
        query_templates: str = '',
        entities_discovered: (
            list['EntityRef'] | None
        ) = None,
    ) -> QuerySpec:
        """Craft an OpenSearch query for a sub-question.

        Args:
            sub_question (SubQuestion): The specific forensic
                question to answer.
            schema (SchemaSummary): Structured description of
                available data and fields.
            platform_context (str): OS-specific forensic
                guidance from a platform expert agent. Empty
                string when no platform was detected.
            memory_hints (str): Relevant forensic artifacts
                recalled from the memory agent. Empty string
                when no hints are available.
            sketch_context (str): Case-specific facts already
                discovered in this investigation. Empty
                string when no context is available yet.
            fields_json (str): Pre-serialised field context
                for the LLM prompt.
            error_context (str): Description of a previous
                query attempt that failed. When non-empty
                the LLM is asked to try a different
                approach.
            analyst_guidance (str): Plain-text summary of
                analyst directives accumulated from prior
                HITL prompts. Empty when no analyst input
                has been received.
            query_templates (str): Formatted proven query
                templates matching this sub-question. The
                LLM may copy or adapt one verbatim.

        Returns:
            QuerySpec ready for execution. Falls back to a
            safe match_all search query when the LLM call
            fails.
        """
        available_fields_json = (
            fields_json
            or json.dumps(
                self._build_fields_context(
                    schema.key_fields,
                )
            )
        )

        question_text = sub_question.question
        if error_context:
            question_text = (
                '{0:s}\n\n[Previous query attempt '
                'failed: {1:s}. Please try a different '
                'approach.]'
            ).format(question_text, error_context)

        suggested = sub_question.suggested_query_type
        lower_q = sub_question.question.lower()
        if (
            suggested == 'search'
            and any(
                p in lower_q for p in _COUNT_PATTERNS
            )
        ):
            logger.debug(
                'Count pattern detected in %r -- '
                'overriding suggested_query_type '
                'from "search" to "date_histogram".',
                sub_question.question[:60],
            )
            suggested = 'date_histogram'

        with self._use_lm():
            try:
                result = self._craft_module(
                    sub_question=question_text,
                    schema_description=(
                        schema.description[
                            :MAX_SCHEMA_DESCRIPTION_LENGTH
                        ]
                        if error_context
                        else schema.compact_summary()
                    ),
                    available_fields=(
                        available_fields_json
                    ),
                    platform_context=platform_context,
                    memory_hints=memory_hints,
                    sketch_context=sketch_context,
                    suggested_query_type=suggested,
                    analyst_guidance=analyst_guidance,
                    query_reference=(
                        TIMESKETCH_QUERY_REFERENCE
                    ),
                    query_templates=query_templates,
                )
                query_spec: QuerySpec = (
                    result.query_spec
                )
            except (
                ValueError,
                AttributeError,
                RuntimeError,
            ) as exception:
                logger.warning(
                    'Query crafting failed for %r: '
                    '%s. Using fallback.',
                    sub_question.question[:60],
                    exception,
                )
                return self._fallback_query(
                    sub_question,
                )

        return self.apply_post_craft_hygiene(
            query_spec, schema, entities_discovered,
        )

    def apply_post_craft_hygiene(
        self,
        query_spec: QuerySpec,
        schema: SchemaSummary,
        entities_discovered: (
            list['EntityRef'] | None
        ) = None,
    ) -> QuerySpec:
        """Apply post-craft sanitisation, alias expansion and
        return-field validation.

        Public so callers that bypass the LLM craft path
        (e.g. template short-circuits) can apply the same
        hygiene the LLM-crafted path receives.
        """
        if query_spec.query_string:
            sanitized = backends.active_dialect().sanitize(
                query_spec.query_string,
            )
            if sanitized != query_spec.query_string:
                logger.debug(
                    'Query string sanitized (leading'
                    ' wildcards / colon values'
                    ' fixed).',
                )
                query_spec = query_spec.model_copy(
                    update={
                        'query_string': sanitized,
                    }
                )

            if entities_discovered:
                expanded = backends.active_dialect().expand_aliases(
                    query_spec.query_string,
                    entities_discovered,
                )
                if expanded != query_spec.query_string:
                    logger.debug(
                        'Query string expanded with '
                        'entity aliases.',
                    )
                    query_spec = query_spec.model_copy(
                        update={
                            'query_string': expanded,
                        }
                    )

        return self._validate_return_fields(
            query_spec, schema,
        )

    def _build_fields_context(
        self, key_fields: list[FieldInfo],
    ) -> list[dict]:
        """Build a compact field context list.

        Includes field names, types, up to 5 sample
        values, cardinality, and a one-line cardinality
        hint so the LLM picks fields appropriately --
        e.g. avoids matching specific values on
        high-cardinality fields and avoids aggregating
        on constants.
        """
        return [
            {
                'name': f.name,
                'type': f.field_type,
                'cardinality': f.cardinality,
                'cardinality_hint': (
                    _cardinality_hint(f.cardinality)
                ),
                'samples': f.sample_values[:5],
            }
            for f in key_fields
        ]

    def _validate_return_fields(
        self,
        query_spec: QuerySpec,
        schema: SchemaSummary,
    ) -> QuerySpec:
        """Remove return_fields not in the schema."""
        known = {f.name for f in schema.key_fields}
        known.update({
            'datetime',
            'timestamp',
            'message',
            'timestamp_desc',
        })

        valid = [
            f for f in query_spec.return_fields
            if f in known
        ]
        if not valid:
            valid = [
                'datetime',
                'message',
                'timestamp_desc',
            ]

        return query_spec.model_copy(update={'return_fields': valid})

    def _fallback_query(
        self, sub_question: SubQuestion,
    ) -> QuerySpec:
        """Return a deliberately empty fallback query.

        Returns a query that matches nothing so the
        orchestrator records the finding as UNANSWERED
        rather than attributing a match-all result to the
        sub-question.
        """
        return QuerySpec(
            query_type=QueryType.SEARCH,
            query_string=backends.compile_filter(
                filters.eq('_id', 'FALLBACK_NO_MATCH'),
            ),
            return_fields=[
                'datetime',
                'message',
                'timestamp_desc',
            ],
            rationale=(
                'Fallback (query crafting failed)'
                ' for: {0:s}'.format(
                    sub_question.question,
                )
            ),
        )


AgentManager.register_agent(QueryExpertAgent)
