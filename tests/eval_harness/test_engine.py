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
"""Tests for the in-memory eval query engine (TSQ)."""

from __future__ import annotations

import pytest

from evals.engine import matching
from evals.engine import server as fake_server
from evals.engine import targets
from evals.engine import tsq
from ghost_investigator.backends import filters
from ghost_investigator.backends.timesketch import reference


_FIXTURE = [
    {
        '_id': 'e0',
        'datetime': '2026-04-10T08:00:00+00:00',
        'data_type': 'windows:evtx:record',
        'event_identifier': 4624,
        'username': 'alice',
        'hostname': 'HOST-A',
        'logon_type': 10,
        'message': 'An account was successfully logged on alice HOST-A',
    },
    {
        '_id': 'e1',
        'datetime': '2026-04-10T08:05:00+00:00',
        'data_type': 'windows:evtx:record',
        'event_identifier': 4625,
        'username': 'bob',
        'hostname': 'HOST-A',
        'logon_type': 3,
        'message': 'An account failed to log on bob',
    },
    {
        '_id': 'e2',
        'datetime': '2026-04-11T09:00:00+00:00',
        'data_type': 'shell:zsh:history',
        'command': 'powershell -enc SQBFAFgA',
        'username': 'alice',
        'message': 'powershell -enc SQBFAFgA',
    },
]
_EVENTS = fake_server.from_fixture(_FIXTURE)


def _ids(query: str) -> list[int]:
    predicate = tsq.compile_search(query)
    return [i for i, e in enumerate(_EVENTS) if predicate(e)]


class TestSearch:
    """TSQ search semantics."""

    @pytest.mark.parametrize('query, expected', [
        ('"event_identifier":4624', [0]),
        ('"event_identifier":(4624 OR 4625)', [0, 1]),
        ('"data_type":"windows:evtx:record"', [0, 1]),
        ('data_type:windows*', [0, 1]),
        ('"username":ALICE', [0, 2]),
        ('"username":="alice"', [0, 2]),
        ('"username":="ALICE"', []),
        ('"event_identifier":4624 AND NOT "username":"bob"', [0]),
        # Bare terms are substrings of the message or any attribute.
        ('alice HOST-A', [0]),
        ('"failed to log"', [1]),
        ('-"username":alice', [1]),
        ('logon_type>=5', [0]),
        ('"logon_type":[1 TO 3]', [1]),
        ('"logon_type":{3 TO 10]', [0]),
        ('datetime:["2026-04-11T00:00:00" TO *]', [2]),
        ('after:2026-04-10T08:01:00 before:2026-04-11', [1]),
        ('"command":/power.*enc/i', [2]),
        ('"command":*', [2]),
        ('*', [0, 1, 2]),
    ])
    def test_matches(self, query, expected):
        assert _ids(query) == expected

    def test_field_value_is_a_whole_value_match(self):
        # The trap Ghost's hygiene guards against.
        assert _ids('"message":powershell') == []
        assert _ids('"message":*powershell*') == [2]

    def test_quoted_tag_is_an_attribute(self):
        tagged = [{**_EVENTS[0], 'tags': ['x']}, _EVENTS[1]]
        keyword = tsq.compile_search('tag:"x"')
        attribute = tsq.compile_search('"tag":"x"')
        assert [keyword(e) for e in tagged] == [True, False]
        assert [attribute(e) for e in tagged] == [False, False]

    @pytest.mark.parametrize('bad', [
        '"event_identifier":(4624 OR', '"command":/(unclosed/', '"a" OR',
        '"username":',
    ])
    def test_parse_errors(self, bad):
        with pytest.raises(matching.QueryParseError):
            tsq.compile_search(bad)

    def test_reference_examples_evaluate(self):
        """Search examples in the prompt's reference run on the engine."""
        section, examples = None, []
        for line in reference.TSQ_REFERENCE.splitlines():
            if line and not line.startswith(' '):
                section = line.split()[0]
            elif section == 'TERMS' and line.startswith('  '):
                examples.append(line.strip().split('  ')[0])
        assert len(examples) > 8
        for example in examples:
            search, _ = tsq.split(example)
            tsq.compile_search(search)


class TestPipes:

    def _run(self, query):
        search, stages = tsq.split(query)
        predicate = tsq.compile_search(search)
        return tsq.run_pipeline([e for e in _EVENTS if predicate(e)],
                                stages)

    def _rows(self, query):
        table = self._run(query)
        names = [c['name'] for c in table['columns']]
        return [dict(zip(names, row)) for row in table['rows']]

    def test_top(self):
        assert self._rows('| top 1 username') == [
            {'username': 'alice', 'count': 2}]

    def test_count_by_bucket(self):
        rows = self._rows('| count by bucket(timestamp, 1d) as bucket '
                          '| sort bucket')
        assert [r['count'] for r in rows] == [2, 1]
        assert rows[0]['bucket'].startswith('2026-04-10')

    def test_stats_by(self):
        rows = self._rows('| stats count() as count, min(timestamp) as first'
                          ' by data_type | sort -count')
        assert rows[0] == {'data_type': 'windows:evtx:record', 'count': 2,
                           'first': '2026-04-10T08:00:00+00:00'}

    def test_distinct_and_values(self):
        assert self._rows('| stats distinct(username) as n, '
                          'values(username) as v') == [
            {'n': 2, 'v': ['alice', 'bob']}]

    def test_composite_head(self):
        rows = self._rows('| count by data_type, username | sort -count')
        assert len(rows) == 3 and all(r['count'] == 1 for r in rows)
        assert len(self._rows('| count by data_type, username | head 2')) == 2
        rows = self._rows('| count by data_type | sort -count')
        assert rows[0] == {'data_type': 'windows:evtx:record', 'count': 2}

    def test_fields_projection(self):
        rows = self._rows('"username":bob | fields event_id, hostname')
        assert rows == [{'event_id': 'e1', 'hostname': 'HOST-A'}]

    def test_dedup_keeps_events(self):
        table = self._run('| dedup username')
        assert table['kind'] == 'events' and len(table['events']) == 2

    def test_unsupported_stage(self):
        with pytest.raises(matching.UnsupportedQueryError):
            self._run('| sequence a then b within 5m')


class TestServer:

    def test_queries_are_logged_with_hits_and_errors(self):
        target = targets.build('timesketch', _FIXTURE)
        backend = target.sketch.backend()
        result = backend.search(filters.eq('username', 'bob'))
        assert [r.event_id for r in result.refs] == ['e1']
        with pytest.raises(Exception):
            backend.search('"username":(bob')
        with pytest.raises(Exception):
            backend.search('x | sequence a then b')
        log = target.store.query_log
        assert log[0].hits == 1 and not log[0].error
        assert log[1].error and not log[1].unsupported
        assert log[2].unsupported

    def test_tags_are_visible_to_queries_and_metrics(self):
        target = targets.build('timesketch', _FIXTURE)
        backend = target.sketch.backend()
        refs = backend.search('"username":alice').refs
        backend.tag_events(refs, ['ai-inv-x'])
        assert sorted(r.event_id for r in
                      backend.fetch_by_tag('ai-inv-x').refs) == ['e0', 'e2']
        assert {e['_id'] for e in target.store.events if e['tag']} == {
            'e0', 'e2'}
