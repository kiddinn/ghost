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
"""Tests for the Timesketch (ClickHouse) backend against a fake API."""

import pytest

from ghost_investigator.backends import base
from ghost_investigator.backends import filters as f
from ghost_investigator.backends.timesketch import backend as ts_backend
from ghost_investigator.backends.timesketch import client as ts_client
from ghost_investigator.config import (
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
)
from ghost_investigator.sigs.common_models import QueryType
from ghost_investigator.sigs.query import QuerySpec
from ghost_investigator.sketch_tools import SketchTools

from tests import timesketch_fake as fake


def _events(count):
    return [
        fake.event('e{0:03d}'.format(i), 'login {0:d}'.format(i),
                   '2026-01-01T00:{0:02d}:00.000000Z'.format(i % 60),
                   data_type='windows:evtx:record',
                   username='user{0:d}'.format(i % 3), event_identifier='4624')
        for i in range(count)
    ]


def _backend(server, **kwargs):
    client = ts_client.Client('https://ts.example', fake.API_KEY,
                              session=server.session, backoff=0)
    return ts_backend.TimesketchBackend(client, fake.SKETCH, **kwargs)


class TestClient:

    def test_bearer_tak_api_key_authenticates_directly(self):
        captured = []

        class _OkResponse:
            status_code = 200
            url = 'https://ts.example/api/v1/users/me/'
            headers = {'content-type': 'application/json'}
            content = b'{"username":"dev"}'
            text = '{"username":"dev"}'

            def json(self):
                return {'username': 'dev'}

        class _FakeSession:
            def __init__(self):
                self.headers = {}

            def request(self, method, url, **kwargs):
                del kwargs
                captured.append((method, url, dict(self.headers)))
                return _OkResponse()

        token = 'tak_' + 'A' * 43
        client = ts_client.Client(
            'https://ts.example', token,
            session=_FakeSession(), backoff=0,
        )
        assert client.me() == {'username': 'dev'}
        assert len(captured) == 1
        _, url, headers = captured[0]
        assert url == 'https://ts.example/api/v1/users/me/'
        assert headers['Authorization'] == 'Bearer ' + token
        assert 'x-timesketch-refresh-token' not in headers

    def test_rejected_tak_api_key_raises_auth_error_without_refresh(self):
        urls = []

        class _UnauthorizedResponse:
            status_code = 401
            url = 'https://ts.example/api/v1/users/me/'
            headers = {'content-type': 'application/json'}
            content = b'{"detail":"Invalid API key"}'
            text = '{"detail":"Invalid API key"}'

            def json(self):
                return {'detail': 'Invalid API key'}

        class _FakeSession:
            def __init__(self):
                self.headers = {}

            def request(self, method, url, **kwargs):
                del method, kwargs
                urls.append(url)
                return _UnauthorizedResponse()

        client = ts_client.Client(
            'https://ts.example', 'tak_invalid',
            session=_FakeSession(), backoff=0,
        )
        with pytest.raises(ts_client.AuthError) as raised:
            client.me()
        assert 'Invalid API key' in str(raised.value)
        assert urls == ['https://ts.example/api/v1/users/me/']

    def test_bearer_jwt_sends_authorization_header(self):
        captured = []

        class _OkResponse:
            status_code = 200
            url = 'https://ts.example/api/v1/users/me/'
            headers = {'content-type': 'application/json'}
            content = b'{"username":"oauth-user"}'
            text = '{"username":"oauth-user"}'

            def json(self):
                return {'username': 'oauth-user'}

        class _FakeSession:
            def __init__(self):
                self.headers = {}

            def request(self, method, url, **kwargs):
                del kwargs
                captured.append((method, url, dict(self.headers)))
                return _OkResponse()

        jwt_token = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig'
        client = ts_client.Client(
            'https://ts.example', jwt_token,
            session=_FakeSession(), backoff=0,
        )
        assert client.me() == {'username': 'oauth-user'}
        assert len(captured) == 1
        assert captured[0][2]['Authorization'] == 'Bearer ' + jwt_token

    def test_refreshes_access_token_on_401(self):
        server = fake.FakeServer(_events(1), require_refresh=True)
        backend = _backend(server)
        assert backend.known_fields() == ['event_identifier', 'username']
        paths = [p for _, p, _, _ in server.requests]
        assert paths[1] == '/auth/refresh'

    def test_rejected_key_raises_auth_error(self):
        server = fake.FakeServer(require_refresh=True)
        client = ts_client.Client('https://ts.example', 'wrong',
                                  session=server.session, backoff=0)
        with pytest.raises(ts_client.AuthError):
            client.fields(fake.SKETCH)

    def test_query_error_keeps_message_and_span(self):
        server = fake.FakeServer()
        server.error('user:(alice', 'Missing closing parenthesis', (5, 11))
        backend = _backend(server)
        with pytest.raises(ts_client.ApiError) as raised:
            backend.search('user:(alice')
        assert raised.value.status == 400
        assert raised.value.span == (5, 11)
        dialect = backend.dialect
        assert dialect.classify_error(raised.value) == (
            base.QueryErrorKind.SYNTAX)
        assert dialect.describe_error(raised.value) == (
            'Missing closing parenthesis (characters 6-11).')

    def test_non_json_response_raises_descriptive_backend_error(self):
        class _HtmlResponse:
            status_code = 200
            url = 'https://ts.example/auth/refresh'
            headers = {'content-type': 'text/html'}
            content = b'<!doctype html><html><body>SPA</body></html>'
            text = '<!doctype html><html><body>SPA</body></html>'

            def json(self):
                raise ValueError('Expecting value: line 1 column 1 (char 0)')

        class _UnauthorizedResponse:
            status_code = 401
            url = 'https://ts.example/api/v1/sketches/AB12CD34EF/'
            headers = {'content-type': 'application/json'}
            content = b'{"detail":"Token is missing"}'
            text = '{"detail":"Token is missing"}'

        class _FakeSession:
            def __init__(self):
                self.headers = {}

            def request(self, method, url, **kwargs):
                del method, kwargs
                if url.endswith('/auth/refresh'):
                    return _HtmlResponse()
                return _UnauthorizedResponse()

        client = ts_client.Client(
            'https://ts.example', fake.API_KEY,
            session=_FakeSession(), backoff=0,
        )
        with pytest.raises(base.BackendError) as raised:
            client.sketch(fake.SKETCH)
        msg = str(raised.value)
        assert 'non-JSON response' in msg
        assert 'HTTP 200' in msg
        assert '/auth/refresh' in msg
        assert 'text/html' in msg
        assert '<!doctype html>' in msg

    def test_refreshes_timeclick_endpoint_when_root_refresh_returns_html(self):
        class _Resp:
            def __init__(self, status_code, url, body=None, html=None):
                self.status_code = status_code
                self.url = url
                self._body = body
                if html is not None:
                    self.headers = {'content-type': 'text/html'}
                    self.text = html
                    self.content = html.encode()
                else:
                    self.headers = {'content-type': 'application/json'}
                    import json as _json
                    self.text = _json.dumps(body)
                    self.content = self.text.encode()

            def json(self):
                if self._body is None:
                    raise ValueError('Expecting value: line 1 column 1 (char 0)')
                return self._body

        class _TimeclickSession:
            def __init__(self):
                self.headers = {}
                self.urls = []

            def request(self, method, url, **kwargs):
                del method, kwargs
                self.urls.append(url)
                if url == 'https://tc.example/auth/refresh':
                    return _Resp(200, url, html='<!doctype html><html></html>')
                if url == 'https://tc.example/api/v1/auth/refresh':
                    if self.headers.get('x-timeclick-refresh-token') == 'jwt-key':
                        return _Resp(200, url, body={'new_access_token': 'tc-access'})
                    return _Resp(401, url, body={'detail': 'Token is missing'})
                if self.headers.get('x-timeclick-access-token') == 'tc-access':
                    return _Resp(200, url, body={'id': fake.SKETCH})
                return _Resp(401, url, body={'detail': 'Token is missing'})

        sess = _TimeclickSession()
        client = ts_client.Client(
            'https://tc.example', 'jwt-key', session=sess, backoff=0,
        )
        assert client.sketch(fake.SKETCH) == {'id': fake.SKETCH}
        assert sess.urls == [
            'https://tc.example/api/v1/sketches/AB12CD34EF/',
            'https://tc.example/auth/refresh',
            'https://tc.example/api/v1/auth/refresh',
            'https://tc.example/api/v1/sketches/AB12CD34EF/',
        ]


class TestSearch:

    def test_pages_with_cursor_and_projects_columns(self):
        server = fake.FakeServer(_events(1200))
        result = _backend(server).search(
            'x', return_fields=['datetime', 'message', 'username'])
        assert result.count == 1200
        assert result.total == 1200
        assert not result.truncated
        searches = server.searches()
        assert [s.get('cursor') for s in searches] == [None, '500', '1000']
        assert searches[0]['columns'] == ['data_type', 'username']
        assert searches[0]['with_total'] == 'true'
        assert 'with_total' not in searches[1]
        assert result.refs[0] == base.EventRef(fake.TIMELINE, 'e000')
        row = result.frame.iloc[0].to_dict()
        assert row == {'datetime': '2026-01-01T00:00:00.000000Z',
                       'message': 'login 0', 'data_type':
                       'windows:evtx:record', 'username': 'user0'}

    def test_limit_marks_truncation(self):
        server = fake.FakeServer(_events(30))
        result = _backend(server).search('x', return_fields=['username'],
                                         limit=10)
        assert result.count == 10
        assert result.total == 30
        assert result.truncated
        assert server.searches()[0]['limit'] == 10

    def test_total_capped_marks_truncation(self):
        server = fake.FakeServer(_events(10))
        server.total_capped = True
        result = _backend(server).search('x', return_fields=['username'],
                                         limit=10)
        assert result.count == 10
        assert result.total == 10
        assert result.truncated

    def test_time_window_and_filter_expr(self):
        server = fake.FakeServer(_events(1))
        _backend(server).search(
            f.eq('username', 'alice'),
            time_window=base.TimeWindow(start='2026-01-01T00:00:00',
                                        end='2026-01-02T00:00:00'),
            return_fields=['username'],
        )
        params = server.searches()[0]
        assert params['q'] == '"username":"alice"'
        assert params['start'] == '2026-01-01T00:00:00'
        assert params['end'] == '2026-01-02T00:00:00'

    def test_wide_field_list_uses_fields_pipe(self):
        server = fake.FakeServer(_events(3))
        wanted = ['f{0:d}'.format(i) for i in range(9)]
        query = ('x | fields timestamp, timeline_id, event_id, message, '
                 'data_type, ' + ', '.join(wanted) + ' | head 1000')
        server.table(query,
                     ['timestamp', 'timeline_id', 'event_id', 'message',
                      'data_type', *wanted],
                     [['2026-01-01T00:00:00Z', fake.TIMELINE, 'e001', 'm',
                       'dt', *['v'] * 9]])
        server.matching('x', ['e000', 'e001', 'e002'])
        result = _backend(server).search('x', return_fields=wanted)
        assert result.refs == [base.EventRef(fake.TIMELINE, 'e001')]
        assert result.total == 3
        assert result.truncated
        assert 'timeline_id' not in result.frame.columns
        assert result.frame.iloc[0]['datetime'] == '2026-01-01T00:00:00Z'

    def test_no_fields_requested_means_known_fields(self):
        server = fake.FakeServer(_events(2))
        _backend(server).search('x')
        assert server.searches()[0]['columns'] == [
            'data_type', 'event_identifier', 'username']

    def test_query_with_pipes_returns_table(self):
        server = fake.FakeServer()
        server.table('x | top 2 username', ['username', 'count'],
                     [['user0', 5], ['user1', 2]])
        result = _backend(server).search('x | top 2 username')
        assert result.refs == []
        assert result.frame.to_dict('records') == [
            {'username': 'user0', 'count': 5},
            {'username': 'user1', 'count': 2}]


class TestAggregate:

    def test_count_by_uses_top(self):
        server = fake.FakeServer()
        server.table('"data_type":"x" | top 5 username', ['username',
                                                          'count'],
                     [['alice', 3]])
        frame = _backend(server).aggregate(base.AggregationSpec(
            kind=base.AggregationKind.COUNT_BY, fields=('username',),
            where=f.eq('data_type', 'x'), limit=5))
        assert frame.to_dict('records') == [{'username': 'alice',
                                              'count': 3}]

    def test_histogram_on_datetime(self):
        server = fake.FakeServer()
        server.table('| count by bucket(timestamp, 7d) as bucket | sort '
                     'bucket', ['bucket', 'count'],
                     [['2026-01-05 00:00:00', 4]])
        frame = _backend(server).aggregate(base.AggregationSpec(
            kind=base.AggregationKind.HISTOGRAM, fields=('datetime',),
            interval='1w'))
        assert frame.to_dict('records') == [
            {'bucket': '2026-01-05 00:00:00', 'count': 4}]

    def test_distinct_and_composite(self):
        server = fake.FakeServer()
        server.table('| stats distinct(username) as count', ['count'], [[7]])
        server.table('| count by username, "Source IP" | sort -count | '
                     'head 20', ['username', 'Source IP', 'count'],
                     [['alice', '10.0.0.1', 2]])
        backend = _backend(server)
        distinct = backend.aggregate(base.AggregationSpec(
            kind=base.AggregationKind.DISTINCT_COUNT, fields=('username',)))
        assert distinct.to_dict('records') == [{'count': 7}]
        composite = backend.aggregate(base.AggregationSpec(
            kind=base.AggregationKind.COMPOSITE,
            fields=('username', 'Source IP')))
        assert composite.to_dict('records') == [
            {'username': 'alice', 'Source IP': '10.0.0.1', 'count': 2}]

    def test_coverage(self):
        server = fake.FakeServer()
        server.table(
            '"data_type":("a:b" OR "c:d") | stats count() as count, '
            'min(timestamp) as first, max(timestamp) as last by data_type',
            ['data_type', 'count', 'first', 'last'],
            [['a:b', 4, '2026-01-01', '2026-01-03']])
        cov = _backend(server).coverage(['a:b', 'c:d'])
        assert cov['a:b'] == base.Coverage(True, '2026-01-01',
                                           '2026-01-03', 4)
        assert cov['c:d'] == base.Coverage(present=False)


class TestSchema:

    def test_describe_schema_uses_bounds_endpoint(self):
        server = fake.FakeServer(_events(4))
        server.table('| top 50 data_type', ['data_type', 'count'],
                     [['windows:evtx:record', 4]])
        server.table(
            '| stats distinct(event_identifier) as n0, '
            'values(event_identifier) as v0, distinct(username) as n1, '
            'values(username) as v1',
            ['n0', 'v0', 'n1', 'v1'], [[1, ['4624'], 3,
                                        ['user0', 'user1', 'user2']]])
        schema = _backend(server, top_values=2).describe_schema()
        assert schema['total_events'] == 4
        assert schema['time_range'] == {
            'min': '2026-01-01T00:00:00.000000Z',
            'max': '2026-01-01T00:03:00.000000Z',
        }
        assert schema['data_sources'] == ['windows:evtx:record']
        by_name = {fld['name']: fld for fld in schema['fields']}
        assert by_name['username']['cardinality'] == 3
        assert by_name['username']['sample_values'] == ['user0', 'user1']
        assert 'data_type' in by_name
        assert len(server.requests) == 5  # fields, count, bounds, 2 pipe tables

    def test_describe_schema_falls_back_when_bounds_missing(self):
        server = fake.FakeServer(_events(4), bounds=False)
        server.table('| stats min(timestamp) as first, max(timestamp) as '
                     'last', ['first', 'last'],
                     [['2026-01-01 00:00:00', '2026-01-01 00:03:00']])
        server.table('| top 50 data_type', ['data_type', 'count'],
                     [['windows:evtx:record', 4]])
        server.table(
            '| stats distinct(event_identifier) as n0, '
            'values(event_identifier) as v0, distinct(username) as n1, '
            'values(username) as v1',
            ['n0', 'v0', 'n1', 'v1'], [[1, ['4624'], 3,
                                        ['user0', 'user1', 'user2']]])
        schema = _backend(server, top_values=2).describe_schema()
        assert schema['time_range'] == {'min': '2026-01-01 00:00:00',
                                        'max': '2026-01-01 00:03:00'}

    def test_describe_schema_empty_sketch_has_empty_time_range(self):
        server = fake.FakeServer([])
        server.table('| top 50 data_type', ['data_type', 'count'], [])
        schema = _backend(server).describe_schema()
        assert schema['total_events'] == 0
        assert schema['time_range'] == {}

    def test_describe_schema_empty_sketch_fallback_ignores_nulls(self):
        server = fake.FakeServer([], bounds=False)
        server.table('| stats min(timestamp) as first, max(timestamp) as '
                     'last', ['first', 'last'], [[None, None]])
        server.table('| top 50 data_type', ['data_type', 'count'], [])
        schema = _backend(server).describe_schema()
        assert schema['time_range'] == {}

    def test_describe_schema_prioritizes_dfir_fields_and_keeps_all_fields(self):
        attrs = {'aaa_{0:02d}'.format(i): 'v' for i in range(55)}
        attrs.update({
            'dst_ip': '203.78.103.109',
            'dst_port': '443',
            'executable': 'COREUPDATER.EXE',
            'registry_key': 'Run',
            'username': 'Administrator',
        })
        ev = fake.event(
            'e001', 'flow', '2026-01-01T00:00:00.000000Z',
            data_type='network:conn', **attrs,
        )
        server = fake.FakeServer([ev], evaluate=True)
        schema = _backend(server, max_fields=10).describe_schema()
        sampled = {fld['name'] for fld in schema['fields']}
        assert {'dst_ip', 'dst_port', 'executable', 'registry_key',
                'username'} <= sampled
        assert len(schema['all_fields']) == 62  # 60 attrs + data_type + message
        assert 'aaa_54' in schema['all_fields']
        vis = schema['visibility']
        assert 'network_metadata' in vis['present']
        assert 'memory_forensics' in vis['missing']
        assert 'packet_payloads_and_decryption' in vis['missing']

    def test_describe_timelines_merges_metadata_and_bounds(self):
        ev_host = fake.event(
            'e001', 'evtx', '2020-09-19T03:20:00.000000Z',
            data_type='windows:evtx:record',
        )
        ev_host['timeline_id'] = 'tl-host'
        ev_pcap = fake.event(
            'e002', 'pcap', '2020-09-18T21:58:10.000000Z',
            data_type='network:conn',
        )
        ev_pcap['timeline_id'] = 'tl-pcap'
        server = fake.FakeServer([ev_host, ev_pcap])
        server.timeline_names = {
            'tl-host': 'e01dc01.plaso',
            'tl-pcap': 'case001.pcap',
        }
        server.table(
            '| stats count() as n, min(timestamp) as first, '
            'max(timestamp) as last by timeline_id',
            ['timeline_id', 'n', 'first', 'last'],
            [
                ['tl-host', 100, '2020-09-19T03:00:00Z',
                 '2020-09-19T05:00:00Z'],
                ['tl-pcap', 50, '2020-09-18T21:58:10Z',
                 '2020-09-19T05:38:47Z'],
            ],
        )
        timelines = _backend(server).describe_timelines()
        assert [t['name'] for t in timelines] == [
            'e01dc01.plaso', 'case001.pcap',
        ]
        assert timelines[1]['first'] == '2020-09-18T21:58:10Z'
        assert timelines[1]['last'] == '2020-09-19T05:38:47Z'
        assert timelines[0]['count'] == 100


class TestWrites:

    def test_tags_and_comments_are_marked_as_agent(self):
        server = fake.FakeServer(_events(2))
        backend = _backend(server)
        refs = [base.EventRef(fake.TIMELINE, 'e000'),
                base.EventRef(fake.TIMELINE, 'e001')]
        backend.tag_events(refs, ['ai-inv-x', 'T1059/001'])
        key = (fake.TIMELINE, 'e000')
        assert server.tags[key] == [
            {'tag': 'ai-inv-x', 'by_agent': True},
            {'tag': 'T1059/001', 'by_agent': True}]
        backend.untag_events(refs[:1], ['T1059/001'])
        assert [t['tag'] for t in server.tags[key]] == ['ai-inv-x']
        backend.comment_events(refs[:1], 'Why this matters')
        assert server.comments == [{'event': key, 'body': 'Why this matters',
                                    'by_agent': True}]

    def test_star_label_uses_star_endpoint_and_other_labels_become_tags(self):
        server = fake.FakeServer(_events(2), evaluate=True)
        backend = _backend(server)
        ref0 = base.EventRef(fake.TIMELINE, 'e000')
        ref1 = base.EventRef(fake.TIMELINE, 'e001')
        backend.label_events([ref0], '__ts_star')
        assert server.stars[(fake.TIMELINE, 'e000')] == {'by_agent': True}
        assert (fake.TIMELINE, 'e000') not in server.tags
        found = backend.search(f.eq('label', '__ts_star'),
                               return_fields=['username'])
        assert found.refs == [ref0]
        backend.unlabel_events([ref0], '__ts_star')
        assert server.stars == {}
        backend.label_events([ref1], 'suspicious')
        assert server.tags[(fake.TIMELINE, 'e001')][0]['tag'] == 'suspicious'

    def test_missing_event_is_skipped(self):
        server = fake.FakeServer(_events(1))
        _backend(server).tag_events(
            [base.EventRef(fake.TIMELINE, 'gone'),
             base.EventRef(fake.TIMELINE, 'e000')], ['t'])
        assert list(server.tags) == [(fake.TIMELINE, 'e000')]

    def test_server_without_annotations_is_reported_once(self, caplog):
        server = fake.FakeServer(_events(3), annotations=False)
        tools = SketchTools(_backend(server), _config())
        refs = [base.EventRef(fake.TIMELINE, 'e000'),
                base.EventRef(fake.TIMELINE, 'e001')]
        tools.tag_events(refs, 'a')
        tools.tag_events(refs, 'b')
        annotation_calls = [p for _, p, _, _ in server.requests
                            if '/tags' in p]
        assert len(annotation_calls) == 1
        notes = [r.message for r in caplog.records if 'cannot' in r.message]
        assert len(notes) == 1

    def test_save_view_returns_ui_link(self):
        backend = _backend(fake.FakeServer(), ui_url='https://ui.example/')
        link = backend.save_view('AI: q', '"username":"alice"')
        assert link == ('https://ui.example/sketch/AB12CD34EF/events?'
                        'q=%22username%22%3A%22alice%22')


def _config():
    return InvestigatorConfig(
        default_model=ModelConfig(provider='openai', model='m'),
        investigation=InvestigationConfig(),
    )


class TestThroughSketchTools:

    def test_query_to_evidence(self):
        server = fake.FakeServer(_events(3))
        tools = SketchTools(_backend(server), _config())
        spec = QuerySpec(query_type=QueryType.SEARCH,
                         query_string='"username":"user0"',
                         return_fields=['username'], rationale='who')
        frame, pending = tools.execute_query_raw(spec, 'who logged in?')
        assert list(frame['_id']) == ['e000', 'e001', 'e002']
        assert set(frame['_index']) == {fake.TIMELINE}
        ref = tools.save_evidence(pending)
        assert ref.view_name.startswith('https://ts.example/sketch/')
        assert all(server.tags[(fake.TIMELINE, e)][0]['tag'] == pending.tag
                   for e in ('e000', 'e001', 'e002'))

    def test_syntax_error_asks_for_rewrite(self):
        server = fake.FakeServer()
        server.error('user:(x', 'Missing closing parenthesis', (5, 7))
        tools = SketchTools(_backend(server), _config())
        spec = QuerySpec(query_type=QueryType.SEARCH, query_string='user:(x',
                         return_fields=[], rationale='r')
        with pytest.raises(RuntimeError, match='Missing closing parenthesis'):
            tools.execute_query(spec)
