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
"""Query domain — schema introspection, case-knowledge lookup, query craft.

Owns the inputs and outputs of the query pipeline:
``ExploreSchema`` (sketch summarisation), ``ConsultCaseKnowledge``
(case-fact relevance filter), and ``CraftQuery`` (the per-sub-question
query specification produced by the Query Expert), plus their
referenced Pydantic models.
"""

import dspy
import pydantic

from ghost_investigator import backends
from ghost_investigator.forensic_knowledge import (
    describe_data_types,
)
from ghost_investigator.sigs.common_models import (
    QueryType,
)


class FieldInfo(pydantic.BaseModel):
    """Metadata about a single field in the sketch."""

    name: str
    field_type: str
    cardinality: int | None = None
    sample_values: list[str] = pydantic.Field(
        default_factory=list
    )


class SchemaSummary(pydantic.BaseModel):
    """Summary of data available in a Timesketch sketch."""

    total_events: int
    time_range_start: str | None = None
    time_range_end: str | None = None
    data_sources: list[str] = pydantic.Field(
        description='Distinct data_type values present'
    )
    key_fields: list[FieldInfo]
    description: str = pydantic.Field(
        description=(
            'Human-readable overview suitable for an '
            'LLM prompt. '
            'Keep under 200 words: one short paragraph '
            'covering total events, '
            'time range, platform/OS, and the 3-5 most '
            'forensically relevant '
            'data sources. Do not list every field — '
            'those are provided separately.'
        )
    )
    data_coverage_summary: str = pydantic.Field(
        default='',
        description=(
            'Deterministic forensic coverage line '
            'computed from data_sources, e.g. '
            '"authentication: yes, execution: yes, '
            'network: no". Populated by '
            'SchemaExplorerAgent after the LLM call.'
        ),
    )

    def compact_summary(self) -> str:
        """One-line token-efficient summary.

        Deterministic (no LLM call). Suitable for agents
        that need only basic awareness of sketch contents
        — platform experts, follow-up generation, query
        expert narrative context.

        Returns:
            Short pipe-separated summary string.
        """
        parts = [
            '{0:,} events'.format(self.total_events)
        ]
        if (
            self.time_range_start
            and self.time_range_end
        ):
            parts.append(
                '{0:s} to {1:s}'.format(
                    self.time_range_start,
                    self.time_range_end,
                )
            )
        if self.data_sources:
            described = describe_data_types(
                self.data_sources[:8],
            )
            rendered = [
                '{0} ({1})'.format(dt, label)
                if label else dt
                for dt, label in described
            ]
            parts.append(
                'Sources: {0:s}'.format(
                    ', '.join(rendered),
                )
            )
        if self.data_coverage_summary:
            parts.append(
                'Coverage: {0:s}'.format(
                    self.data_coverage_summary,
                )
            )
        return ' | '.join(parts)


class AggregationRequest(pydantic.BaseModel):
    """What to aggregate, in backend-neutral terms.

    The kind comes from ``QuerySpec.query_type``; the events
    aggregated are those matching ``QuerySpec.query_string``.
    """

    fields: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Field(s) to group or count by. terms_aggregation and '
            'distinct_count: exactly one field. '
            'composite_aggregation: 2-3 fields. date_histogram: '
            'leave empty to bucket by datetime.'
        ),
    )
    interval: str = pydantic.Field(
        default='1d',
        description=(
            'date_histogram bucket size: a number and a unit, '
            'e.g. 15m, 1h, 1d, 1w, 1M.'
        ),
    )
    limit: int = pydantic.Field(
        default=20,
        description='Maximum number of buckets to return (1-1000).',
    )

    @pydantic.field_validator('limit', mode='before')
    @classmethod
    def _clamp_limit(cls, value):
        """Clamp rather than reject, so one bad number costs no retry."""
        try:
            return max(1, min(1000, int(value)))
        except (TypeError, ValueError):
            return 20


_KIND_BY_TYPE = {
    QueryType.TERMS_AGGREGATION: backends.AggregationKind.COUNT_BY,
    QueryType.DATE_HISTOGRAM: backends.AggregationKind.HISTOGRAM,
    QueryType.COMPOSITE_AGGREGATION: backends.AggregationKind.COMPOSITE,
    QueryType.DISTINCT_COUNT: backends.AggregationKind.DISTINCT_COUNT,
}


class QuerySpec(pydantic.BaseModel):
    """A search or aggregation request from the Query Expert."""

    query_type: QueryType
    query_string: str | None = pydantic.Field(
        default=None,
        description=(
            'Query in the sketch query language (see '
            'query_reference). For search it selects the events; '
            'for aggregation types it filters which events are '
            'aggregated (null or "*" aggregates every event). '
            'Use field:(v1 OR v2 OR v3) for multi-value matching. '
            'Examples: "event_identifier:4624", '
            '"username:admin AND event_identifier:4625", '
            '"key_path:(UserAssist OR MuiCache OR RecentDocs)". '
            'Limit OR clauses to ~15 values max.'
        ),
    )
    aggregation: AggregationRequest | None = pydantic.Field(
        default=None,
        description=(
            'Required for aggregation types (terms_aggregation, '
            'date_histogram, composite_aggregation, '
            'distinct_count); null for search.'
        ),
    )
    return_fields: list[str] = pydantic.Field(
        description=(
            'Fields to include in hits '
            '(ignored for aggregation queries)'
        )
    )
    rationale: str = pydantic.Field(
        description=(
            'Why this query answers the sub-question'
        )
    )
    time_window: str | None = pydantic.Field(
        default=None,
        description=(
            'Optional ISO 8601 time window as '
            '"START,END" (e.g. '
            '"2024-01-01T00:00:00,'
            '2024-01-31T23:59:59"). '
            'When set, the executor injects a '
            'DateRangeChip so you do not need to '
            'embed the range in query_string. '
            'Use * for open-ended bounds '
            '(e.g. "2024-03-01T00:00:00,*").'
        ),
    )


    @pydantic.model_validator(mode='before')
    @classmethod
    def _upgrade_legacy(cls, data):
        """Accept specs saved before aggregations were neutral."""
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.backends.opensearch import legacy
        return legacy.upgrade_query_spec(data)

    @property
    def is_aggregation(self) -> bool:
        """Whether this spec aggregates rather than searches."""
        return self.query_type != QueryType.SEARCH

    def describe(self) -> str:
        """Short text for logs, attempts and audit records."""
        query = (self.query_string or '').strip() or '*'
        if not self.is_aggregation:
            return query
        request = self.aggregation or AggregationRequest()
        parts = [self.query_type.value]
        if request.fields:
            parts.append('by ' + ', '.join(request.fields))
        if self.query_type == QueryType.DATE_HISTOGRAM:
            parts.append('every ' + request.interval)
        if query != '*':
            parts.append('where ' + query)
        return ' '.join(parts)

    def aggregation_spec(self) -> backends.AggregationSpec:
        """The backend-neutral aggregation this spec asks for.

        Raises:
            ValueError: For a search spec.
        """
        if not self.is_aggregation:
            raise ValueError('a search spec has no aggregation')
        request = self.aggregation or AggregationRequest()
        where = (self.query_string or '').strip()
        return backends.AggregationSpec(
            kind=_KIND_BY_TYPE[self.query_type],
            fields=tuple(request.fields),
            where=where if where and where != '*' else None,
            interval=request.interval,
            limit=request.limit,
            time_window=backends.TimeWindow.parse(self.time_window),
        )


def repair_structure(query_spec: QuerySpec) -> QuerySpec:
    """Fix structural mistakes in an LLM-written spec, in any dialect.

    - An aggregation attached to a search is dropped.
    - An aggregation with no field to group by becomes a search (a
      histogram may omit its field: it buckets ``datetime``).
    """
    qtype = query_spec.query_type
    aggregation = query_spec.aggregation
    query = query_spec.query_string
    if qtype == QueryType.SEARCH:
        if aggregation is None:
            return query_spec
        return query_spec.model_copy(update={'aggregation': None})
    fields = [f for f in (aggregation.fields if aggregation else []) if f]
    if not fields and qtype != QueryType.DATE_HISTOGRAM:
        return query_spec.model_copy(update={
            'query_type': QueryType.SEARCH, 'aggregation': None,
            'query_string': query or '*',
        })
    if aggregation is None:
        return query_spec.model_copy(
            update={'aggregation': AggregationRequest()})
    return query_spec


class ExploreSchema(dspy.Signature):
    """Analyse sketch field statistics into a data summary.

    Produce a concise data summary explaining what
    forensic evidence is available and how it might
    relate to the investigation question.
    """

    field_statistics: str = dspy.InputField(
        desc=(
            'JSON string: field names, types, '
            'cardinalities, and sample values'
        )
    )
    investigation_question: str = dspy.InputField(
        desc='The forensic question to investigate'
    )
    schema_summary: SchemaSummary = dspy.OutputField()


class CaseKnowledgeConsultResult(pydantic.BaseModel):
    """Result of consulting case knowledge for a sub-question."""

    relevant_facts: str = pydantic.Field(
        description=(
            'Compact summary of case facts relevant '
            'to this specific sub-question. Include '
            'only facts that would help target the '
            'query — known usernames, hostnames, '
            'paths, or tools. Empty when no stored '
            'facts are relevant.'
        )
    )
    query_refinement_hint: str = pydantic.Field(
        default='',
        description=(
            'Specific suggestion for how to use the '
            'relevant facts to improve the query. '
            'E.g. "Filter by username jlogan instead '
            'of a broad user search." Empty when no '
            'refinement is warranted.'
        ),
    )


class ConsultCaseKnowledge(dspy.Signature):
    """Select case-specific facts relevant to a sub-question.

    Given the stored facts from this investigation and a
    specific sub-question, identify which facts are directly
    useful for crafting a targeted query. Only include facts
    that would change the query — e.g. known usernames,
    hostnames, file paths, or tool names that narrow the
    search. Do NOT repeat all stored facts; be selective.

    Return empty relevant_facts when nothing stored is
    relevant to this particular sub-question.
    """

    sub_question: str = dspy.InputField(
        desc=(
            'The specific forensic sub-question about '
            'to be investigated'
        )
    )
    stored_facts: str = dspy.InputField(
        desc=(
            'All case-specific facts currently known '
            'from this investigation, grouped by type'
        )
    )
    consult_result: CaseKnowledgeConsultResult = (
        dspy.OutputField()
    )


class CraftQuery(dspy.Signature):
    """Craft a search or aggregation for a forensic sub-question.

    SEARCH type rules (STRICT):
    - ALWAYS use query_string; leave aggregation null.
    - Use Lucene syntax:
      field:(value1 OR value2 OR value3)
    - For multi-value matching use parentheses, NOT
      bool/should with term lists.
    - Good: 'key_path:(UserAssist OR MuiCache OR
      RecentDocs)'
    - Good: 'message:(VeraCrypt OR TrueCrypt OR
      BitLocker) AND data_type:winreg*'
    - Keep the expression focused: at most 8 OR
      alternatives per clause.

    Forbidden shapes (these blow up server-side):
    - UNSCOPED ALTERNATIONS. Every alternative inside a
      parenthesised OR group MUST carry a ``field:``
      prefix, OR the group itself must follow a
      ``field:`` prefix that scopes it. Without scope,
      Lucene applies each alternative across every
      indexed field, multiplying the clause count by
      field cardinality and tripping the server's
      1024-clause cap on Timesketch sketches.
      Bad:  ``message:"X" AND ("a" OR "b" OR "c")``
      Good: ``message:"X" AND message:("a" OR "b" OR
            "c")``
      Good: ``message:"X" AND (message:"a" OR
            username:"b")``
    - LONG HYPHEN/DOT-RICH PHRASES IN UNSCOPED
      POSITION. A quoted phrase like
      ``"S-1-5-21-1234567890-..."`` tokenizes on every
      ``-`` into one clause per token (an 8-hyphen SID
      is 9 clauses, not 1). When such a phrase appears
      unscoped, the per-field multiplier above
      multiplies the per-token expansion. Prefer
      specific scoping: ``username:"BillyBob"`` or
      ``message:"S-1-5-21-..."`` over free-text use.

    Mechanics rules:
    - NO leading wildcards anywhere: field:*term and
      (*term are both invalid.
      Only suffix wildcards are allowed: term*
      (e.g. data_type:winreg*)
    - For file extension searches use a quoted suffix:
      message:".tc" not filename:*.tc
    - data_type values containing colons MUST be quoted:
      data_type:("windows:evtx:record" OR
      "windows:prefetch")
    - Process/file names containing dots should be
      quoted: message:"truecrypt.sys"
    - Set time_window when the question implies a
      specific period — the executor will inject the
      range filter for you.

    Aggregation type rules (terms_aggregation,
    date_histogram, composite_aggregation, distinct_count):
    - Set aggregation: the field(s) to group by, the
      histogram interval, and the bucket limit.
    - query_string filters which events are aggregated;
      leave it null or "*" to aggregate every event.
    - terms_aggregation: top values of one field.
      date_histogram: event counts over time.
      composite_aggregation: counts per combination of
      2-3 fields. distinct_count: how many distinct
      values one field has.

    Consult query_reference for the full Timesketch
    query syntax: date ranges, regex, tags, labels,
    cross-timeline filters, proximity, and negation.

    Use platform_context and memory_hints to target the
    most relevant event types, fields, artifact
    locations, and data sources for the detected OS.
    """

    sub_question: str = dspy.InputField(
        desc=(
            'The specific forensic question this query '
            'must answer'
        )
    )
    schema_description: str = dspy.InputField(
        desc=(
            'Available fields, their types, and sample '
            'values'
        )
    )
    available_fields: str = dspy.InputField(
        desc=(
            'JSON list of available field names with '
            'their types'
        )
    )
    platform_context: str = dspy.InputField(
        desc=(
            'OS-specific forensic guidance: relevant '
            'data types, event IDs, '
            'key fields, and artifact paths. Empty '
            'string if platform is unknown.'
        )
    )
    memory_hints: str = dspy.InputField(
        desc=(
            'Relevant forensic artifacts from '
            'investigation memory: artifact '
            'names, forensic descriptions, and example '
            'OpenSearch queries proven '
            'useful in prior investigations. Empty '
            'string if no hints available.'
        )
    )
    sketch_context: str = dspy.InputField(
        desc=(
            'Case-specific facts already discovered in '
            'this investigation: '
            'known usernames, hostnames, paths, '
            'processes, and tools. '
            'Use these to make queries more targeted — '
            'e.g. search for '
            'specific usernames or paths already '
            'identified rather than '
            'generic patterns. Empty string if no '
            'context is available yet.'
        )
    )
    suggested_query_type: str = dspy.InputField(
        desc=(
            'Hint from the investigator agent about the '
            'best query approach: '
            '"search", "terms_aggregation", '
            '"date_histogram", or '
            '"composite_aggregation". Treat as a strong '
            'recommendation; '
            'override only when the schema clearly '
            'requires a different approach.'
        )
    )
    analyst_guidance: str = dspy.InputField(
        desc=(
            'Plain-text summary of any directives the '
            'analyst gave during prior HITL prompts. '
            'When non-empty, treat as a soft constraint '
            'on this query: respect any platform, time '
            'window, user, host, or data-source the '
            'analyst said to focus on or skip. Empty '
            'string when no analyst input has been '
            'received.'
        )
    )
    query_reference: str = dspy.InputField(
        desc=(
            'Timesketch query syntax reference: '
            'supported Lucene features including date '
            'ranges, regex, tags, labels, cross-timeline '
            'filters, proximity, and negation. Use these '
            'capabilities when they fit the sub-question.'
        )
    )
    query_templates: str = dspy.InputField(
        desc=(
            'Proven forensic query templates that match '
            'this sub-question. You may copy or adapt '
            'one of these verbatim if it fits. Each '
            'template shows a name, description, and '
            'ready-to-use query_string. Empty string '
            'when no templates match.'
        )
    )
    query_spec: QuerySpec = dspy.OutputField()
