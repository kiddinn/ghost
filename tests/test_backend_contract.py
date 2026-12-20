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
"""The contract every ``SearchBackend`` must satisfy.

Runs against the OpenSearch backend (real ``tools/ts`` code over the
eval engine's fake ``timesketch_api_client``) and the in-memory
backend, whose dialect is not Lucene. Queries are written as
``FilterExpr`` so the same test drives both.
"""

import pandas as pd
import pytest

from evals.engine import backend as memory_backend
from evals.engine import sketch as fake_sketch
from ghost_investigator import backends
from ghost_investigator.backends import filters
from ghost_investigator.config import InvestigationConfig
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.config import ModelConfig
from ghost_investigator.backends.opensearch.tools import TimesketchTools

_EVTX = 'windows:evtx:record'
_SSH = 'linux:syslog:ssh'

_EVENTS = [
    {'_id': 'e1', 'datetime': '2024-03-01T10:00:00+00:00',
     'data_type': _EVTX, 'event_identifier': 4624, 'username': 'alice',
     'message': 'An account was successfully logged on'},
    {'_id': 'e2', 'datetime': '2024-03-01T10:05:00+00:00',
     'data_type': _EVTX, 'event_identifier': 4625, 'username': 'bob',
     'message': 'An account failed to log on'},
    {'_id': 'e3', 'datetime': '2024-03-01T11:00:00+00:00',
     'data_type': _EVTX, 'event_identifier': 4624, 'username': 'bob',
     'message': 'An account was successfully logged on'},
    {'_id': 'e4', 'datetime': '2024-03-02T09:00:00+00:00',
     'data_type': _SSH, 'username': 'root',
     'message': 'Accepted password for root from 10.0.0.5'},
    {'_id': 'e5', 'datetime': '2024-03-03T09:00:00+00:00',
     'data_type': _SSH, 'username': 'carol',
     'message': 'Failed password for carol from 10.0.0.9'},
]


_CONFIG = InvestigatorConfig(
    default_model=ModelConfig(provider='openai', model='test-model'),
    investigation=InvestigationConfig(),
)


@pytest.fixture(params=['opensearch', 'memory'])
def backend(request, tmp_path):
    """Each registered backend, loaded with ``_EVENTS``."""
    if request.param == 'memory':
        yield backends.create('memory', events=_EVENTS)
        return
    sketch = fake_sketch.InMemorySketch(_EVENTS)
    with fake_sketch.patch_timesketch_api(sketch):
        tools = TimesketchTools(
            config=_CONFIG, sketch=sketch,
            cache_dir=tmp_path,
        )
        yield backends.create('opensearch', tools=tools)


def _ids(result: backends.SearchResult) -> list[str]:
    return sorted(r.event_id for r in result.refs)


def test_registry_lists_both():
    assert {'opensearch', 'memory'} <= set(backends.names())


def test_conforms_to_protocol(backend):
    assert isinstance(backend, backends.SearchBackend)
    assert isinstance(backend.dialect, backends.QueryDialect)
    assert backend.dialect.reference()


@pytest.mark.parametrize('expr, expected', [
    (filters.eq('event_identifier', 4624), ['e1', 'e3']),
    (filters.any_of('username', ['alice', 'carol']), ['e1', 'e5']),
    (filters.all_of(filters.eq('data_type', _EVTX),
                    filters.not_(filters.eq('username', 'bob'))), ['e1']),
    (filters.either(filters.eq('event_identifier', 4625),
                    filters.eq('username', 'root')), ['e2', 'e4']),
    (filters.text('Failed password', field='message'), ['e5']),
    (filters.Prefix('username', 'car'), ['e5']),
    (filters.Exists('event_identifier'), ['e1', 'e2', 'e3']),
    (filters.Range('event_identifier', gte=4625), ['e2']),
    (filters.MatchAll(), ['e1', 'e2', 'e3', 'e4', 'e5']),
])
def test_search_filters(backend, expr, expected):
    result = backend.search(expr)
    assert _ids(result) == expected
    assert result.total == len(expected)
    assert len(result.refs) == len(result.frame)


def test_search_compiled_text_matches_expr(backend):
    expr = filters.eq('username', 'bob')
    native = backend.dialect.compile(expr)
    assert _ids(backend.search(native)) == _ids(backend.search(expr))


def test_search_time_window_and_fields(backend):
    window = backends.TimeWindow('2024-03-01T10:30:00+00:00',
                                 '2024-03-02T23:59:59+00:00')
    result = backend.search(
        filters.MatchAll(), time_window=window,
        return_fields=['username', 'datetime'],
    )
    assert _ids(result) == ['e3', 'e4']
    assert 'username' in result.frame.columns
    assert '_id' not in result.frame.columns


def test_search_limit_truncates(backend):
    result = backend.search(filters.eq('data_type', _EVTX), limit=2)
    assert result.count == 2
    assert result.total == 3
    assert result.truncated


def test_refs_round_trip_through_fetch_events(backend):
    result = backend.search(filters.eq('username', 'bob'))
    refs = list(reversed(result.refs))
    fetched = backend.fetch_events(refs, fields=['username', 'message'])
    assert len(fetched) == 2
    assert set(fetched['username']) == {'bob'}


def test_fetch_events_skips_unknown(backend):
    good = backend.search(filters.eq('username', 'root')).refs
    bogus = backends.EventRef(good[0].collection, 'no-such-event')
    assert len(backend.fetch_events([bogus, *good])) == 1
    assert backend.fetch_events([]).empty


def test_coverage(backend):
    cover = backend.coverage([_EVTX, _SSH, 'fs:stat'])
    assert cover['fs:stat'] == backends.Coverage(present=False)
    assert cover[_EVTX].present and cover[_EVTX].count == 3
    assert pd.Timestamp(cover[_EVTX].first) == pd.Timestamp(
        '2024-03-01T10:00:00Z')
    assert pd.Timestamp(cover[_SSH].last) == pd.Timestamp(
        '2024-03-03T09:00:00Z')


def test_coverage_honours_time_window(backend):
    window = backends.TimeWindow('2024-03-02T00:00:00+00:00', None)
    cover = backend.coverage([_EVTX, _SSH], window)
    assert not cover[_EVTX].present
    assert cover[_SSH].count == 2


def test_aggregate_count_by(backend):
    frame = backend.aggregate(backends.AggregationSpec(
        kind=backends.AggregationKind.COUNT_BY, fields=('username',),
        where=filters.eq('data_type', _EVTX),
    ))
    counts = dict(zip(frame['username'], frame['count']))
    assert counts == {'bob': 2, 'alice': 1}


def test_aggregate_distinct_count(backend):
    frame = backend.aggregate(backends.AggregationSpec(
        kind=backends.AggregationKind.DISTINCT_COUNT, fields=('username',),
    ))
    assert int(frame['count'].iloc[0]) == 4


def test_aggregate_histogram(backend):
    frame = backend.aggregate(backends.AggregationSpec(
        kind=backends.AggregationKind.HISTOGRAM, interval='1d',
    ))
    days = {pd.Timestamp(b).date().isoformat(): int(c)
            for b, c in zip(frame['bucket'], frame['count'])}
    assert days == {'2024-03-01': 3, '2024-03-02': 1, '2024-03-03': 1}


def test_aggregate_composite(backend):
    frame = backend.aggregate(backends.AggregationSpec(
        kind=backends.AggregationKind.COMPOSITE,
        fields=('data_type', 'username'),
    ))
    rows = {(d, u): int(c) for d, u, c in
            zip(frame['data_type'], frame['username'], frame['count'])}
    assert rows[(_EVTX, 'bob')] == 2
    assert sum(rows.values()) == 5


def test_tag_then_fetch_by_tag(backend):
    refs = backend.search(filters.eq('username', 'bob')).refs
    backend.tag_events(refs, ['ai-inv-test'])
    assert _ids(backend.fetch_by_tag('ai-inv-test')) == ['e2', 'e3']


def test_save_view_returns_name(backend):
    query = backend.dialect.compile(filters.eq('username', 'bob'))
    assert backend.save_view('AI: bob', query)


def test_dialect_normalize_is_stable(backend):
    expr = filters.all_of(filters.eq('a', 1), filters.eq('b', 2))
    text = backend.dialect.compile(expr)
    assert backend.dialect.normalize(text) == backend.dialect.normalize(
        backend.dialect.normalize(text))


def test_dedup_wrapper_reuses_and_invalidates(backend):
    wrapped = backends.DedupingBackend(backend)
    expr = filters.eq('username', 'bob')
    first = wrapped.search(expr)
    second = wrapped.search(backend.dialect.compile(expr))
    assert not first.reused and second.reused
    assert _ids(first) == _ids(second)
    assert wrapped.queries_deduplicated == 1
    wrapped.tag_events(first.refs, ['ai-inv-x'])
    assert not wrapped.search(expr).reused


def test_dedup_wrapper_memoises_coverage(backend, monkeypatch):
    wrapped = backends.DedupingBackend(backend)
    calls = []
    real = backend.coverage

    def counting(data_types, time_window=None):
        calls.append(list(data_types))
        return real(data_types, time_window)

    monkeypatch.setattr(backend, 'coverage', counting)
    first = wrapped.coverage(['windows:evtx:record', 'nope:type'])
    again = wrapped.coverage(['nope:type', 'windows:evtx:record'])
    assert calls == [['windows:evtx:record', 'nope:type']]
    assert first['windows:evtx:record'] == again['windows:evtx:record']
    assert not again['nope:type'].present


@pytest.mark.parametrize('qtype, aggregation, expected', [
    ('terms_aggregation', {'fields': ['username']},
     {'bob': 2, 'alice': 1, 'root': 1, 'carol': 1}),
    ('distinct_count', {'fields': ['username']}, {'distinct username': 4}),
])
def test_executor_runs_neutral_aggregations(tmp_path, qtype, aggregation,
                                            expected):
    from ghost_investigator.sigs.query import QuerySpec
    sketch = fake_sketch.InMemorySketch(_EVENTS)
    with fake_sketch.patch_timesketch_api(sketch):
        tools = TimesketchTools(config=_CONFIG, sketch=sketch,
                                cache_dir=tmp_path)
        frame = tools.execute_query(QuerySpec(
            query_type=qtype, aggregation=aggregation, return_fields=[],
            rationale='t',
        ))
    assert dict(zip(frame['key'], frame['count'])) == expected


def test_executor_histogram_respects_filter_and_window(tmp_path):
    from ghost_investigator.sigs.query import QuerySpec
    sketch = fake_sketch.InMemorySketch(_EVENTS)
    with fake_sketch.patch_timesketch_api(sketch):
        tools = TimesketchTools(config=_CONFIG, sketch=sketch,
                                cache_dir=tmp_path)
        frame = tools.execute_query(QuerySpec(
            query_type='date_histogram',
            query_string='data_type:"windows:evtx:record"',
            aggregation={'interval': '1h'},
            time_window='2024-03-01T10:01:00,*',
            return_fields=[], rationale='t',
        ))
    assert list(frame['count']) == [1, 1]


def test_dialect_preflight_and_introspection(backend):
    from ghost_investigator.sigs.query import QuerySpec
    dialect = backend.dialect
    expr = filters.all_of(filters.eq('data_type', _EVTX),
                          filters.eq('username', 'bob'))
    native = dialect.compile(expr)
    spec = QuerySpec(query_type='search', query_string=native,
                     return_fields=[], rationale='t')
    assert dialect.preflight(spec).passed
    assert dialect.repair(spec).query_string
    assert dialect.data_types_in(native) == [_EVTX]
    assert {'data_type', 'username'} <= set(dialect.fields_in(native))
    assert dialect.query_metrics(spec)['bloated'] is False
    assert isinstance(dialect.diagnose(spec), str)
    bad = QuerySpec(query_type='search', query_string='((( "',
                    return_fields=[], rationale='t')
    assert not dialect.preflight(bad).passed
