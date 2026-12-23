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
"""Tests for Ghost's zero-dependency MCP stdio server."""

from __future__ import annotations

import io
import json

from ghost_investigator import mcp_server
from ghost_investigator.backends.timesketch import backend as ts_backend
from ghost_investigator.backends.timesketch import client as ts_client

from tests import timesketch_fake as fake


def _make_server(events=None, *, annotations: bool = True):
    if events is None:
        events = [
            fake.event(
                'e001', 'mimikatz sekurlsa::logonpasswords',
                '2026-01-01T00:01:00.000000Z',
                data_type='windows:evtx:record',
                username='alice', event_identifier='4688',
            ),
            fake.event(
                'e002', 'normal logon',
                '2026-01-01T00:02:00.000000Z',
                data_type='windows:evtx:record',
                username='bob', event_identifier='4624',
            ),
        ]
    fake_api = fake.FakeServer(events, annotations=annotations, evaluate=True)

    def factory(sketch_id: str):
        client = ts_client.Client(
            'https://ts.example', fake.API_KEY,
            session=fake_api.session, backoff=0,
        )
        return ts_backend.TimesketchBackend(
            client, sketch_id, ui_url='https://ui.example',
        )

    return mcp_server.GhostMCPServer(
        backend_factory=factory, template_library=False,
    ), fake_api


class TestProtocol:

    def test_stdio_handshake_list_and_ping(self):
        server, _ = _make_server()
        requests = [
            {'jsonrpc': '2.0', 'id': 1, 'method': 'initialize', 'params': {}},
            {'jsonrpc': '2.0', 'method': 'notifications/initialized'},
            {'jsonrpc': '2.0', 'id': 2, 'method': 'ping'},
            {'jsonrpc': '2.0', 'id': 3, 'method': 'tools/list'},
        ]
        inp = io.StringIO('\n'.join(json.dumps(r) for r in requests) + '\n')
        out = io.StringIO()
        server.serve_stdio(stdin=inp, stdout=out)
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        assert [r['id'] for r in replies] == [1, 2, 3]
        assert replies[0]['result']['serverInfo']['name'] == 'ghost-forensics'
        assert 'Lines that start with "> "' in (
            replies[0]['result']['instructions']
        )
        assert replies[1]['result'] == {}
        tool_names = {t['name'] for t in replies[2]['result']['tools']}
        assert {
            'describe_sketch', 'tsq_search', 'tsq_aggregate', 'field_stats',
            'fetch_events', 'check_coverage', 'recall_templates',
            'record_finding', 'annotate_events', 'sketch_link',
        } <= tool_names

    def test_unknown_tool_and_parse_error(self):
        server, _ = _make_server()
        inp = io.StringIO(
            '{bad json\n'
            + json.dumps({
                'jsonrpc': '2.0', 'id': 9, 'method': 'tools/call',
                'params': {'name': 'nope', 'arguments': {}},
            }) + '\n'
        )
        out = io.StringIO()
        server.serve_stdio(stdin=inp, stdout=out)
        replies = [json.loads(line) for line in out.getvalue().splitlines()]
        assert replies[0]['error']['code'] == -32700
        assert replies[1]['error']['code'] == -32601

    def test_tool_exception_includes_type_name(self):
        server, _ = _make_server()
        reply = server.handle_message({
            'jsonrpc': '2.0',
            'id': 10,
            'method': 'tools/call',
            'params': {'name': 'tsq_search', 'arguments': {'sketch_id': fake.SKETCH}},
        })
        assert reply is not None
        assert reply['result']['isError'] is True
        text = reply['result']['content'][0]['text']
        assert text.startswith('ValueError: ')
        assert 'query is required' in text


class TestForensicTools:

    def test_describe_search_sanitize_fetch_and_record(self):
        server, _ = _make_server()
        desc = server.call_tool('describe_sketch', {'sketch_id': fake.SKETCH})
        assert 'Total events: 2' in desc
        assert 'TSQ QUERY LANGUAGE' in desc
        assert 'windows:evtx:record' in desc

        # Lucene habit ``message:mimikatz`` is sanitized to substring TSQ.
        res = server.call_tool('tsq_search', {
            'sketch_id': fake.SKETCH,
            'query': 'message:mimikatz',
        })
        assert 'Sanitized query: "message":*mimikatz*' in res
        assert '1 events matched' in res
        assert fake.TIMELINE + '/e001' in res
        assert '> ' in res  # untrusted marking

        # Unseen ref is refused by RefLedger; seen ref succeeds.
        refused = server.call_tool('fetch_events', {
            'sketch_id': fake.SKETCH,
            'refs': [fake.TIMELINE + '/e999'],
        })
        assert 'none of those refs' in refused.lower()
        fetched = server.call_tool('fetch_events', {
            'sketch_id': fake.SKETCH,
            'refs': [fake.TIMELINE + '/e001'],
        })
        assert 'mimikatz' in fetched

        # Epistemic gate: observed with seen ref is accepted.
        recorded = server.call_tool('record_finding', {
            'sketch_id': fake.SKETCH,
            'status': 'answered',
            'basis': 'observed',
            'summary': 'Mimikatz executed by alice.',
            'cited_events': [fake.TIMELINE + '/e001'],
            'stance': 'supports',
        })
        assert 'observed' in recorded.lower()

    def test_aggregate_coverage_and_sketch_link(self):
        server, _ = _make_server()
        agg = server.call_tool('tsq_aggregate', {
            'sketch_id': fake.SKETCH,
            'kind': 'count_by',
            'field': 'username',
        })
        assert 'alice' in agg and 'bob' in agg

        cov = server.call_tool('check_coverage', {
            'sketch_id': fake.SKETCH,
            'data_types': ['windows:evtx:record', 'chrome:history'],
        })
        assert 'windows:evtx:record' in cov
        assert 'chrome:history' in cov

        link = server.call_tool('sketch_link', {
            'sketch_id': fake.SKETCH,
            'query': '"username":"alice"',
        })
        assert link == (
            'https://ui.example/sketch/AB12CD34EF/events?'
            'q=%22username%22%3A%22alice%22'
        )

    def test_annotate_events_tags_stars_comments_and_fallback(self):
        server, fake_api = _make_server()
        ref = fake.TIMELINE + '/e001'
        out = server.call_tool('annotate_events', {
            'sketch_id': fake.SKETCH,
            'refs': [ref],
            'tags': ['T1003/001'],
            'star': True,
            'comment': 'Credential dumping observed.',
        })
        assert 'tagged' in out and 'starred' in out and 'commented' in out
        assert fake_api.tags[(fake.TIMELINE, 'e001')] == [
            {'tag': 'T1003/001', 'by_agent': True},
        ]
        assert fake_api.stars[(fake.TIMELINE, 'e001')] == {'by_agent': True}
        assert fake_api.comments[0]['by_agent'] is True

        # Graceful degradation when annotations are not deployed.
        no_ann_server, _ = _make_server(annotations=False)
        msg = no_ann_server.call_tool('annotate_events', {
            'sketch_id': fake.SKETCH,
            'refs': [ref],
            'tags': ['x'],
        })
        assert 'does not support event annotations' in msg
