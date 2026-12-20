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
"""Tests for the in-memory eval query engine."""

from __future__ import annotations

import re

import pytest

from evals.engine import dsl
from evals.engine import lucene
from evals.engine import matching
from evals.engine import sketch as mem
from ghost_investigator.forensic_knowledge import (
    TIMESKETCH_QUERY_REFERENCE,
)


_EVENTS = [
    {
        'datetime': '2026-04-10T08:00:00+00:00',
        'data_type': 'windows:evtx:record',
        'event_id': 4624,
        'username': 'alice',
        'hostname': 'HOST-A',
        'logon_type': 10,
        'message': 'An account was successfully logged on alice HOST-A',
    },
    {
        'datetime': '2026-04-10T08:05:00+00:00',
        'data_type': 'windows:evtx:record',
        'event_id': 4625,
        'username': 'bob',
        'hostname': 'HOST-A',
        'logon_type': 3,
        'message': 'An account failed to log on bob',
    },
    {
        'datetime': '2026-04-11T09:00:00+00:00',
        'data_type': 'shell:zsh:history',
        'command': 'powershell -enc SQBFAFgA',
        'username': 'alice',
        'message': 'powershell -enc SQBFAFgA',
    },
]


def _ids(query: str) -> list[int]:
    predicate = lucene.compile_query_string(query)
    return [i for i, e in enumerate(_EVENTS) if predicate(e)]


class TestLucene:
    """Lucene query-string semantics."""

    @pytest.mark.parametrize('query, expected', [
        ('event_id:4624', [0]),
        ('event_id:(4624 OR 4625)', [0, 1]),
        ('data_type:"windows:evtx:record"', [0, 1]),
        ('data_type:windows*', [0, 1]),
        (r'data_type:windows\:evtx*', [0, 1]),
        (r'data_type:windows\:evtx\:record', [0, 1]),
        ('username:ALICE', [0, 2]),
        ('event_id:4624 AND NOT username:"bob"', [0]),
        ('alice HOST-A', [0]),
        ('-username:alice', [1]),
        ('logon_type:>=5', [0]),
        ('logon_type:[1 TO 3]', [1]),
        ('datetime:[2026-04-11 TO *]', [2]),
        ('command:/power.*/', [2]),
        ('message:"account logged"~2', [0]),
        ('_exists_:command', [2]),
        ('*', [0, 1, 2]),
        ('message:"failed to log"', [1]),
    ])
    def test_matches(self, query, expected):
        assert _ids(query) == expected

    def test_unquoted_colon_value_is_parse_error(self):
        with pytest.raises(matching.QueryParseError) as excinfo:
            lucene.compile_query_string('data_type:windows:evtx*')
        assert 'failed to parse query' in str(excinfo.value)

    def test_query_reference_examples_parse(self):
        """Every example in the prompt's query reference is valid."""
        examples = [
            line.strip()
            for line in TIMESKETCH_QUERY_REFERENCE.splitlines()
            if re.match(r'\s+[\w.]+:\S', line)
        ]
        assert len(examples) > 10
        for example in examples:
            lucene.compile_query_string(example)

    def test_bad_regex_is_parse_error_at_compile_time(self):
        with pytest.raises(matching.QueryParseError):
            lucene.compile_query_string('command:/(unclosed/')

    def test_unbalanced_parens_is_parse_error(self):
        with pytest.raises(matching.QueryParseError):
            lucene.compile_query_string('event_id:(4624 OR')


class TestDslQuery:
    """OpenSearch DSL query clauses."""

    def _ids(self, query: dict) -> list[int]:
        predicate = dsl.compile_query(query)
        return [i for i, e in enumerate(_EVENTS) if predicate(e)]

    def test_bool_must_filter_must_not(self):
        query = {'bool': {
            'must': [{'term': {'hostname': 'HOST-A'}}],
            'must_not': [{'term': {'event_id': 4625}}],
        }}
        assert self._ids(query) == [0]

    def test_should_defaults_to_one_without_must(self):
        query = {'bool': {'should': [
            {'match': {'username': 'bob'}},
            {'match_phrase': {'command': 'powershell -enc'}},
        ]}}
        assert self._ids(query) == [1, 2]

    def test_keyword_term_is_exact(self):
        assert self._ids({'term': {'hostname.keyword': 'host-a'}}) == []
        assert self._ids({'term': {'hostname.keyword': 'HOST-A'}}) == [0, 1]

    def test_range_and_exists(self):
        query = {'bool': {'filter': [
            {'range': {'datetime': {'gte': '2026-04-10T08:01:00Z'}}},
            {'exists': {'field': 'hostname'}},
        ]}}
        assert self._ids(query) == [1]

    def test_query_string_clause(self):
        query = {'query_string': {'query': 'event_id:4625'}}
        assert self._ids(query) == [1]

    def test_unsupported_clause(self):
        with pytest.raises(matching.UnsupportedQueryError):
            dsl.compile_query({'script': {'source': 'x'}})

    def test_clause_cap(self):
        query = {'bool': {'should': [
            {'term': {'username': str(i)}} for i in range(1100)
        ]}}
        with pytest.raises(ValueError, match='too_many_nested_clauses'):
            dsl.compile_query(query)


class TestAggregations:
    """Aggregation response shapes."""

    def test_terms_with_sub_metric(self):
        result = dsl.run_aggregations({
            'users': {
                'terms': {'field': 'username', 'size': 1},
                'aggs': {'hosts': {'cardinality': {'field': 'hostname'}}},
            },
        }, _EVENTS)
        users = result['users']
        assert users['buckets'] == [
            {'key': 'alice', 'doc_count': 2, 'hosts': {'value': 1}},
        ]
        assert users['sum_other_doc_count'] == 1

    def test_date_histogram_fills_empty_buckets(self):
        result = dsl.run_aggregations({
            'per_day': {'date_histogram': {
                'field': 'datetime', 'calendar_interval': 'day',
            }},
        }, _EVENTS)
        buckets = result['per_day']['buckets']
        assert [b['doc_count'] for b in buckets] == [2, 1]
        assert buckets[0]['key_as_string'] == '2026-04-10T00:00:00.000Z'

    def test_fixed_interval_bucket_cap(self):
        events = [
            {'datetime': '2020-01-01T00:00:00Z'},
            {'datetime': '2026-01-01T00:00:00Z'},
        ]
        with pytest.raises(ValueError, match='too_many_buckets'):
            dsl.run_aggregations({'h': {'date_histogram': {
                'field': 'datetime', 'fixed_interval': '1m',
            }}}, events)

    def test_composite_paging(self):
        spec = {'combo': {'composite': {
            'size': 1,
            'sources': [{'user': {'terms': {'field': 'username'}}}],
        }}}
        first = dsl.run_aggregations(spec, _EVENTS)['combo']
        assert first['buckets'] == [{'key': {'user': 'alice'}, 'doc_count': 2}]
        spec['combo']['composite']['after'] = first['after_key']
        second = dsl.run_aggregations(spec, _EVENTS)['combo']
        assert second['buckets'][0]['key'] == {'user': 'bob'}

    def test_min_max_on_dates(self):
        result = dsl.run_aggregations({
            'first': {'min': {'field': 'datetime'}},
        }, _EVENTS)
        assert result['first']['value_as_string'].startswith('2026-04-10T08')


class TestInMemorySketch:
    """Search/Aggregation fakes through the patched client modules."""

    def test_search_table_raw_response_and_tagging(self):
        sketch = mem.InMemorySketch(_EVENTS)
        with mem.patch_timesketch_api(sketch):
            from timesketch_api_client import search as ts_search
            search = ts_search.Search(sketch=sketch)
            search.query_string = 'username:alice'
            search.return_fields = 'username'
            table = search.table
            assert list(table['username']) == ['alice', 'alice']
            assert 'command' not in table.columns
            raw = search._raw_response['objects']  # pylint: disable=W0212
            sketch.tag_events(events=raw, tags=['evidence'])

            again = ts_search.Search(sketch=sketch)
            again.query_string = 'tag:"evidence"'
            assert again.expected_size == 2
        assert [e.kind for e in sketch.query_log] == ['search', 'search']

    def test_date_range_chip(self):
        sketch = mem.InMemorySketch(_EVENTS)
        with mem.patch_timesketch_api(sketch):
            from timesketch_api_client import search as ts_search
            search = ts_search.Search(sketch=sketch)
            search.query_string = '*'
            chip = ts_search.DateRangeChip()
            chip.start_time = '2026-04-11T00:00:00'
            chip.end_time = '2026-04-12T00:00:00'
            search.add_chip(chip)
            assert len(search.table) == 1

    def test_bare_clause_dsl_body_is_rejected(self):
        sketch = mem.InMemorySketch(_EVENTS)
        with mem.patch_timesketch_api(sketch):
            from timesketch_api_client import search as ts_search
            search = ts_search.Search(sketch=sketch)
            search.query_dsl = {'bool': {'must': []}}
            with pytest.raises(matching.QueryParseError):
                search.table
        assert sketch.query_log[-1].error

    def test_aggregation_from_manual(self):
        sketch = mem.InMemorySketch(_EVENTS)
        with mem.patch_timesketch_api(sketch):
            from timesketch_api_client import aggregation as ts_agg
            agg = ts_agg.Aggregation(sketch=sketch)
            agg.from_manual(
                '{"query": {"match_all": {}}, "size": 0, '
                '"aggs": {"dt": {"terms": {"field": "data_type"}}}}'
            )
            buckets = agg.resource_data['objects'][0]['dt']['buckets']
        assert buckets[0] == {'key': 'windows:evtx:record', 'doc_count': 2}

    def test_unsupported_feature_is_logged(self):
        sketch = mem.InMemorySketch(_EVENTS)
        with pytest.raises(matching.UnsupportedQueryError):
            sketch.aggregate({'aggs': {'x': {'geohash_grid': {}}}})
        assert sketch.query_log[-1].unsupported

    def test_mappings_inferred(self):
        sketch = mem.InMemorySketch(_EVENTS)
        types = {m['name']: m['type'] for m in sketch.data['meta']['mappings']}
        assert types['datetime'] == 'date'
        assert types['event_id'] == 'long'
        assert types['username'] == 'text'
