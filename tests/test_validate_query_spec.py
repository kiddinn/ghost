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
"""Tests for validate_query_spec in query_expert.py.

Uses importlib to load the module directly, bypassing the
package __init__.py which pulls in timesketch_api_client.
"""

import json
import logging
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

# ---------------------------------------------------------------------------
# Bootstrap: mock timesketch_api_client so the package __init__
# can import without the real library installed.
# ---------------------------------------------------------------------------
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search'
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch'
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config'
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config
)

from ghost_investigator.sigs.common_models import (  # noqa: E402
    QueryType,
)
from ghost_investigator.sigs.query import (  # noqa: E402
    QuerySpec,
)
from ghost_investigator.agents.query_expert import (  # noqa: E402
    validate_query_spec,
)
from ghost_investigator.backends.opensearch.hygiene import (  # noqa: E402
    _sanitize_query_string,
    _validate_range_queries,
    _warn_or_clause_cap,
)

# These cover the Lucene repair path; TSQ's is in test_tsq_hygiene.py.
pytestmark = pytest.mark.usefixtures('lucene_dialect')

_FIELDS = ['datetime', 'message', 'timestamp_desc']


def _make(
    query_type=QueryType.SEARCH,
    query_string=None,
    aggregation=None,
):
    """Shorthand to build a QuerySpec for testing."""
    return QuerySpec(
        query_type=query_type,
        query_string=query_string,
        aggregation=aggregation,
        return_fields=_FIELDS,
        rationale='test',
    )


def _legacy(query_type='search', query_string=None, query_dsl=None):
    """A spec in the pre-seam shape, with raw OpenSearch DSL."""
    return QuerySpec.model_validate({
        'query_type': query_type, 'query_string': query_string,
        'query_dsl': query_dsl, 'return_fields': _FIELDS,
        'rationale': 'test',
    })


class TestLegacyDslUpgrade:
    """Specs carrying raw OpenSearch DSL convert to the neutral form."""

    def test_extracts_embedded_query_string(self):
        spec = _legacy(query_dsl={
            'query': {'query_string': {'query': 'event_id:4624'}},
        })
        assert spec.query_type == QueryType.SEARCH
        assert spec.query_string == 'event_id:4624'
        assert spec.aggregation is None

    def test_terms_aggregation(self):
        spec = _legacy(query_dsl={
            'size': 0,
            'aggs': {'by_type': {'terms': {'field': 'data_type',
                                           'size': 5}}},
        })
        assert spec.query_type == QueryType.TERMS_AGGREGATION
        assert spec.aggregation.fields == ['data_type']
        assert spec.aggregation.limit == 5

    def test_bool_query_becomes_native_filter(self):
        spec = _legacy(query_type='terms_aggregation', query_dsl={
            'query': {'bool': {'must': [
                {'term': {'data_type': 'windows:evtx:record'}},
            ], 'must_not': [{'terms': {'username': ['a', 'b']}}]}},
            'aggs': {'x': {'terms': {'field': 'username'}}},
        })
        assert spec.query_string == (
            'data_type:"windows:evtx:record" AND '
            'NOT username:("a" OR "b")'
        )

    def test_date_histogram(self):
        spec = _legacy(query_dsl={'aggs': {'h': {'date_histogram': {
            'field': 'datetime', 'calendar_interval': 'hour'}}}})
        assert spec.query_type == QueryType.DATE_HISTOGRAM
        assert spec.aggregation.interval == '1h'
        assert spec.aggregation.fields == []

    def test_composite(self):
        spec = _legacy(query_dsl={'aggs': {'c': {'composite': {
            'size': 50,
            'sources': [{'u': {'terms': {'field': 'user'}}},
                        {'h': {'terms': {'field': 'host'}}}],
        }}}})
        assert spec.query_type == QueryType.COMPOSITE_AGGREGATION
        assert spec.aggregation.fields == ['user', 'host']

    def test_cardinality(self):
        spec = _legacy(query_dsl={'aggs': {'n': {'cardinality': {
            'field': 'user'}}}})
        assert spec.query_type == QueryType.DISTINCT_COUNT

    @pytest.mark.parametrize('dsl', [None, '', 'not json', {}])
    def test_empty_or_bad_dsl_is_dropped(self, dsl):
        spec = _legacy(query_string='a:1', query_dsl=dsl)
        assert spec.query_string == 'a:1'
        assert spec.aggregation is None

    def test_json_string_dsl(self):
        spec = _legacy(query_dsl=json.dumps(
            {'aggs': {'x': {'terms': {'field': 'f'}}}}))
        assert spec.aggregation.fields == ['f']


class TestAggregationHygiene:
    """validate_query_spec repairs inconsistent aggregation specs."""

    def test_drops_aggregation_on_search(self):
        spec = _make(query_string='a:1', aggregation={'fields': ['f']})
        result = validate_query_spec(spec)
        assert result.aggregation is None

    @pytest.mark.parametrize('qtype', [
        QueryType.TERMS_AGGREGATION, QueryType.COMPOSITE_AGGREGATION,
        QueryType.DISTINCT_COUNT,
    ])
    def test_aggregation_without_field_falls_back(self, qtype):
        result = validate_query_spec(_make(query_type=qtype))
        assert result.query_type == QueryType.SEARCH
        assert result.query_string == '*'

    def test_histogram_without_fields_is_fine(self):
        result = validate_query_spec(
            _make(query_type=QueryType.DATE_HISTOGRAM))
        assert result.query_type == QueryType.DATE_HISTOGRAM
        assert result.aggregation is not None

    def test_aggregation_spec_conversion(self):
        spec = _make(
            query_type=QueryType.TERMS_AGGREGATION,
            query_string='data_type:x',
            aggregation={'fields': ['username'], 'limit': 7},
        )
        neutral = spec.aggregation_spec()
        assert neutral.kind.value == 'count_by'
        assert neutral.fields == ('username',)
        assert neutral.where == 'data_type:x'
        assert neutral.limit == 7
        assert spec.describe() == (
            'terms_aggregation by username where data_type:x')


# ------------------------------------------------------------------
# Fix 5: Unbalanced parentheses
# ------------------------------------------------------------------

class TestFix5UnbalancedParentheses:
    """Unbalanced parentheses in query_string."""

    def test_appends_missing_close(self):
        spec = _make(query_string='(a OR b')
        result = validate_query_spec(spec)
        assert result.query_string == '(a OR b)'

    def test_strips_excess_close(self):
        spec = _make(query_string='a OR b))')
        result = validate_query_spec(spec)
        assert result.query_string.count('(') == (
            result.query_string.count(')')
        )

    def test_balanced_unchanged(self):
        spec = _make(query_string='(a OR b)')
        result = validate_query_spec(spec)
        assert result.query_string == '(a OR b)'


# ------------------------------------------------------------------
# Fix 6: Dangling boolean operators
# ------------------------------------------------------------------

class TestFix6DanglingBooleans:
    """Dangling AND/OR at start/end of query_string."""

    def test_strips_leading_and(self):
        spec = _make(query_string='AND event_id:4624')
        result = validate_query_spec(spec)
        assert result.query_string == 'event_id:4624'

    def test_strips_trailing_or(self):
        spec = _make(query_string='event_id:4624 OR')
        result = validate_query_spec(spec)
        assert result.query_string == 'event_id:4624'

    def test_collapses_double_and(self):
        spec = _make(
            query_string='a:1 AND AND b:2',
        )
        result = validate_query_spec(spec)
        assert 'AND AND' not in result.query_string
        assert 'a:1' in result.query_string
        assert 'b:2' in result.query_string


# ------------------------------------------------------------------
# Fix 7: JSON blob in query_string
# ------------------------------------------------------------------
# No-op when valid
# ------------------------------------------------------------------

class TestNoOpWhenValid:
    """Valid specs pass through unchanged (same object)."""

    def test_valid_search(self):
        spec = _make(query_string='event_id:4624')
        result = validate_query_spec(spec)
        assert result is spec

    def test_valid_aggregation(self):
        spec = _make(
            query_type=QueryType.TERMS_AGGREGATION,
            aggregation={'fields': ['f']},
        )
        assert validate_query_spec(spec) is spec

    def test_valid_date_histogram(self):
        spec = _make(
            query_type=QueryType.DATE_HISTOGRAM,
            aggregation={'interval': '1h'},
        )
        assert validate_query_spec(spec) is spec


# ------------------------------------------------------------------
# Range query validation
# ------------------------------------------------------------------

class TestRangeQueryValidation:
    """Validate Lucene range queries on datetime."""

    def test_valid_iso_range_no_warning(self, caplog):
        qs = (
            'datetime:'
            '[2024-01-01T00:00:00 TO '
            '2024-01-31T23:59:59]'
        )
        with caplog.at_level(logging.WARNING):
            _validate_range_queries(qs)
        assert 'non-ISO' not in caplog.text

    def test_open_ended_range_no_warning(self, caplog):
        qs = (
            'datetime:'
            '[2024-03-01T00:00:00 TO *]'
        )
        with caplog.at_level(logging.WARNING):
            _validate_range_queries(qs)
        assert 'non-ISO' not in caplog.text

    def test_bad_date_format_warns(self, caplog):
        qs = (
            'datetime:'
            '[last_week TO now]'
        )
        with caplog.at_level(logging.WARNING):
            _validate_range_queries(qs)
        assert 'non-ISO' in caplog.text

    def test_non_datetime_range_ignored(self, caplog):
        qs = 'event_id:[100 TO 200]'
        with caplog.at_level(logging.WARNING):
            _validate_range_queries(qs)
        assert 'non-ISO' not in caplog.text


# ------------------------------------------------------------------
# OR-clause soft cap
# ------------------------------------------------------------------

class TestOrClauseCap:
    """Warn when OR clause exceeds the soft cap."""

    def test_under_cap_no_warning(self, caplog):
        qs = 'event_id:(1 OR 2 OR 3 OR 4)'
        with caplog.at_level(logging.WARNING):
            _warn_or_clause_cap(qs)
        assert 'soft cap' not in caplog.text

    def test_over_cap_warns(self, caplog):
        values = ' OR '.join(str(i) for i in range(12))
        qs = 'event_id:({0})'.format(values)
        with caplog.at_level(logging.WARNING):
            _warn_or_clause_cap(qs)
        assert 'soft cap' in caplog.text


# ------------------------------------------------------------------
# time_window preserved through validation
# ------------------------------------------------------------------

class TestTimeWindowPreserved:
    """time_window field survives validation rewrites."""

    def test_time_window_survives_rewrite(self):
        spec = QuerySpec(
            query_type=QueryType.SEARCH,
            query_string='AND event_id:4624',
            return_fields=_FIELDS,
            rationale='test',
            time_window=(
                '2024-01-01T00:00:00,'
                '2024-01-31T23:59:59'
            ),
        )
        result = validate_query_spec(spec)
        assert result.query_string == 'event_id:4624'
        assert result.time_window == (
            '2024-01-01T00:00:00,'
            '2024-01-31T23:59:59'
        )

    def test_time_window_none_by_default(self):
        spec = _make(query_string='event_id:4624')
        assert spec.time_window is None


# ------------------------------------------------------------------
# tag and label recognised as known fields
# ------------------------------------------------------------------

class TestTagLabelFields:
    """tag: and label: should not be flagged as unknown."""

    def test_tag_accepted(self):
        from ghost_investigator.sigs.query import (
            FieldInfo,
            SchemaSummary,
        )
        schema = SchemaSummary(
            total_events=100,
            data_sources=[],
            key_fields=[
                FieldInfo(
                    name='event_id',
                    field_type='keyword',
                ),
            ],
            description='test',
        )
        spec = QuerySpec(
            query_type=QueryType.SEARCH,
            query_string=(
                'tag:"phishing" AND '
                'label:"suspicious"'
            ),
            return_fields=_FIELDS,
            rationale='test',
        )
        result = validate_query_spec(spec, schema)
        assert result.query_string == (
            spec.query_string
        )


# ------------------------------------------------------------------
# Bare colon-containing values (e.g. data_type:windows:recycle_bin)
# ------------------------------------------------------------------

class TestSanitizeBareColonValues:
    """Bare ``field:value:with:colons`` is auto-quoted.

    Without this fix the LLM-emitted token
    ``data_type:windows:recycle_bin*`` is parsed by Lucene as
    a field-on-field reference and triggers
    ``query_shard_exception``.
    """

    def test_bare_two_segment_value_is_quoted(self):
        out = _sanitize_query_string(
            'data_type:windows:recycle_bin',
        )
        assert out == 'data_type:"windows:recycle_bin"'

    def test_bare_value_with_trailing_wildcard(self):
        out = _sanitize_query_string(
            'data_type:windows:recycle_bin*',
        )
        assert out == 'data_type:"windows:recycle_bin*"'

    def test_bare_three_segment_value(self):
        out = _sanitize_query_string(
            'data_type:windows:registry:installation',
        )
        assert out == (
            'data_type:"windows:registry:installation"'
        )

    def test_inside_or_clause_is_quoted(self):
        out = _sanitize_query_string(
            'message:("$Recycle.Bin" OR "BillyBob") '
            'OR data_type:windows:recycle_bin*',
        )
        assert (
            'data_type:"windows:recycle_bin*"' in out
        )
        # Original parenthesised group survives intact.
        assert (
            'message:("$Recycle.Bin" OR "BillyBob")' in out
        )

    def test_already_quoted_value_unchanged(self):
        original = 'data_type:"windows:recycle_bin"'
        assert _sanitize_query_string(original) == original

    def test_value_without_internal_colon_unchanged(self):
        original = 'event_id:4624'
        assert _sanitize_query_string(original) == original

    def test_datetime_range_unchanged(self):
        # Range queries use brackets; the regex must not
        # touch them or the range will break.
        original = (
            'datetime:[2025-01-01 TO 2025-12-31]'
        )
        assert _sanitize_query_string(original) == original

    def test_existing_field_paren_quoting_still_works(self):
        # Pre-existing _quote_colon_values behaviour for
        # field:(a:b OR c:d) must not regress.
        out = _sanitize_query_string(
            'data_type:(a:b OR c:d)',
        )
        assert out == 'data_type:("a:b" OR "c:d")'


class TestDropFieldLeaf:
    """``_drop_field_leaf`` must leave parens balanced.

    Two regressions guarded here:
    1. The bare-token branch must not eat ``)`` of an enclosing
       group when the dropped value is unquoted.
    2. The outer-paren-strip cleanup must not strip the leading
       ``(`` and trailing ``)`` when they belong to *different*
       groups (the ``(g1) OR (g2)`` shape).
    """

    def test_drops_leaf_inside_parenthesised_group(self):
        from ghost_investigator.backends.opensearch.hygiene import (
            _drop_field_leaf,
        )
        out = _drop_field_leaf(
            '(parser:usnjrnl) AND message:"X"', 'parser',
        )
        assert out.count('(') == out.count(')')
        assert 'parser:' not in out
        assert 'message:"X"' in out

    def test_does_not_strip_outer_parens_of_two_groups(self):
        from ghost_investigator.backends.opensearch.hygiene import (
            _drop_field_leaf,
        )
        query = (
            '(message:"X" AND message:"Y") OR '
            '(message:"BillyBob" AND event_id:(4624 OR 4625) '
            'AND data_type:"Z")'
        )
        out = _drop_field_leaf(query, 'event_id')
        assert out.count('(') == out.count(')')
        assert 'event_id' not in out
        assert '(message:"X" AND message:"Y")' in out
        assert '(message:"BillyBob"' in out
        assert 'data_type:"Z")' in out

    def test_strips_redundant_outer_parens(self):
        from ghost_investigator.backends.opensearch.hygiene import (
            _drop_field_leaf,
        )
        out = _drop_field_leaf(
            '(message:"hi" AND foo:bar)', 'foo',
        )
        assert out == 'message:"hi"'

    def test_reverts_on_unbalanced_drop(self):
        from ghost_investigator.backends.opensearch.hygiene import (
            _drop_field_leaf,
        )
        original = 'foo:bar AND baz:qux'
        out = _drop_field_leaf(original, 'nonexistent')
        assert out == original
