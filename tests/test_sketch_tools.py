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
"""Tests for the backend-neutral ``SketchTools``."""

import pandas as pd
import pytest

from ghost_investigator.backends import base
from ghost_investigator.config import (
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
)
from ghost_investigator.sigs.common_models import QueryType
from ghost_investigator.sigs.query import AggregationRequest, QuerySpec
from ghost_investigator import sketch_tools


class SyntaxProblem(Exception):
    """A query the fake backend rejects."""


class FakeDialect:
    name = 'fake'

    def classify_error(self, exception):
        if isinstance(exception, SyntaxProblem):
            return base.QueryErrorKind.SYNTAX
        return base.QueryErrorKind.OTHER

    def describe_error(self, exception):
        return 'bad query: {0!s}'.format(exception)

    def normalize(self, query):
        return ' '.join(query.split())


class FakeBackend:
    """In-memory backend recording searches and writes."""

    name = 'fake'

    def __init__(self, events=None, agg_frame=None, writes=True):
        self.dialect = FakeDialect()
        self.capabilities = base.Capabilities()
        self.events = events or []
        self.agg_frame = agg_frame
        self.searches = []
        self.aggregations = []
        self.tagged = []
        if not writes:
            self.tag_events = None

    def describe_schema(self):
        return {'total_events': len(self.events), 'fields': []}

    def search(self, query, *, time_window=None, return_fields=None,
               limit=None):
        self.searches.append((query, time_window, return_fields, limit))
        if query == 'raise':
            raise SyntaxProblem('unbalanced')
        refs = [base.EventRef('tl1', e['id']) for e in self.events]
        frame = pd.DataFrame(
            [{k: v for k, v in e.items() if k != 'id'} for e in self.events]
        )
        return base.SearchResult(frame=frame, refs=refs,
                                 total=len(refs))

    def aggregate(self, spec):
        self.aggregations.append(spec)
        return self.agg_frame

    def tag_events(self, refs, tags):  # pylint: disable=method-hidden
        self.tagged.append((list(refs), list(tags)))

    def label_events(self, refs, label):
        raise NotImplementedError

    def save_view(self, name, query, description=''):
        return name


def _config(max_tagged=20):
    return InvestigatorConfig(
        default_model=ModelConfig(provider='openai', model='m'),
        investigation=InvestigationConfig(
            max_tagged_events_per_query=max_tagged,
        ),
    )


def _events(count):
    return [
        {'id': 'e{0:d}'.format(i), 'message': 'm{0:d}'.format(i),
         'datetime': '2026-01-01T00:00:0{0:d}'.format(i % 10)}
        for i in range(count)
    ]


def _search(query='user:alice', window=None):
    return QuerySpec(
        query_type=QueryType.SEARCH, query_string=query,
        return_fields=['message'], rationale='why',
        time_window=window,
    )


class TestSearch:

    def test_frame_carries_event_identity(self):
        tools = sketch_tools.SketchTools(
            FakeBackend(_events(2)), _config())
        frame, rows = tools.search_events(_search())
        assert list(frame['_id']) == ['e0', 'e1']
        assert list(frame['_index']) == ['tl1', 'tl1']
        assert rows[1] == (base.EventRef('tl1', 'e1'),
                           {'message': 'm1',
                            'datetime': '2026-01-01T00:00:01'})

    def test_passes_window_fields_and_limit(self):
        backend = FakeBackend(_events(1))
        tools = sketch_tools.SketchTools(backend, _config())
        tools.search_events(_search(window='2026-01-01,*'))
        query, window, fields, limit = backend.searches[0]
        assert query == 'user:alice'
        assert window == base.TimeWindow(start='2026-01-01')
        assert fields == ['message']
        assert limit == _config().investigation.results_limit

    def test_syntax_error_is_raised_for_rewrite(self):
        tools = sketch_tools.SketchTools(FakeBackend(), _config())
        with pytest.raises(RuntimeError, match='bad query: unbalanced'):
            tools.search_events(_search('raise'))


class TestAggregate:

    def test_count_by_becomes_key_count(self):
        backend = FakeBackend(agg_frame=pd.DataFrame(
            {'user': ['a', 'b'], 'count': [3, 1]}))
        tools = sketch_tools.SketchTools(backend, _config())
        frame = tools.execute_query(QuerySpec(
            query_type=QueryType.TERMS_AGGREGATION, return_fields=[], query_string='x',
            aggregation=AggregationRequest(fields=['user']),
            rationale='r',
        ))
        assert frame.to_dict('records') == [
            {'key': 'a', 'count': 3}, {'key': 'b', 'count': 1}]
        assert backend.aggregations[0].kind == base.AggregationKind.COUNT_BY

    def test_histogram_and_distinct(self):
        tools = sketch_tools.SketchTools(FakeBackend(agg_frame=pd.DataFrame(
            {'bucket': ['2026-01-01'], 'count': [7]})), _config())
        frame = tools.execute_query(QuerySpec(
            query_type=QueryType.DATE_HISTOGRAM, return_fields=[], rationale='r',
            aggregation=AggregationRequest(fields=[]),
        ))
        assert frame.to_dict('records') == [
            {'key': '2026-01-01', 'count': 7}]

        tools = sketch_tools.SketchTools(FakeBackend(
            agg_frame=pd.DataFrame({'count': [4]})), _config())
        frame = tools.execute_query(QuerySpec(
            query_type=QueryType.DISTINCT_COUNT, return_fields=[], rationale='r',
            aggregation=AggregationRequest(fields=['user']),
        ))
        assert frame.to_dict('records') == [
            {'key': 'distinct user', 'count': 4}]


class TestEvidence:

    def test_identical_query_is_answered_from_memory(self):
        backend = FakeBackend(_events(2))
        tools = sketch_tools.SketchTools(backend, _config())
        tools.execute_query_raw(_search(), 'who logged in?')
        frame, pending = tools.execute_query_raw(
            _search('user:alice  '), 'who logged in again?')
        assert len(backend.searches) == 1
        assert tools.queries_deduplicated == 1
        assert pending.event_count == 2
        assert len(frame) == 2

    def test_save_evidence_tags_under_cap(self):
        backend = FakeBackend(_events(3))
        tools = sketch_tools.SketchTools(backend, _config())
        _, pending = tools.execute_query_raw(_search(), 'q')
        ref = tools.save_evidence(pending)
        assert ref.event_count == 3
        assert ref.view_name == 'AI: q'
        refs, tags = backend.tagged[0]
        assert [r.event_id for r in refs] == ['e0', 'e1', 'e2']
        assert tags == [pending.tag]

    def test_broad_result_is_not_tagged(self):
        backend = FakeBackend(_events(5))
        tools = sketch_tools.SketchTools(backend, _config(max_tagged=2))
        _, pending = tools.execute_query_raw(_search(), 'q')
        ref = tools.save_evidence(pending)
        assert backend.tagged == []
        assert ref.view_name == 'AI: q'

    def test_irrelevant_result_writes_nothing(self):
        backend = FakeBackend(_events(1))
        tools = sketch_tools.SketchTools(backend, _config())
        _, pending = tools.execute_query_raw(_search(), 'q')
        ref = tools.save_evidence(pending, save_view=False)
        assert ref.view_name == ''
        assert backend.tagged == []

    def test_crucial_tag_reuses_the_evidence_events(self):
        backend = FakeBackend(_events(2))
        tools = sketch_tools.SketchTools(backend, _config())
        _, pending = tools.execute_query_raw(_search(), 'q')
        ref = tools.save_evidence(pending)

        class Finding:
            evidence_refs = [ref]

        tools.tag_crucial_events(Finding())
        refs, tags = backend.tagged[-1]
        assert tags == [sketch_tools.TAG_CRUCIAL]
        assert len(refs) == 2

    def test_no_writes_when_artifacts_off(self):
        backend = FakeBackend(_events(1))
        tools = sketch_tools.SketchTools(backend, _config(),
                                         save_artifacts=False)
        _, pending = tools.execute_query_raw(_search(), 'q')
        tools.save_evidence(pending)
        assert backend.tagged == []

    def test_disk_cache_survives_a_new_session(self, tmp_path):
        tools = sketch_tools.SketchTools(
            FakeBackend(_events(2)), _config(), cache_dir=tmp_path)
        _, pending = tools.execute_query_raw(_search(), 'q')
        first = tools.save_evidence(pending)

        backend = FakeBackend(_events(2))
        again = sketch_tools.SketchTools(backend, _config(),
                                         cache_dir=tmp_path)
        frame, pending = again.execute_query_raw(_search(), 'q')
        assert backend.searches == []
        assert len(frame) == 2
        assert again.save_evidence(pending) == first


class TestUnsupportedWrites:

    def test_missing_writes_are_noted_once(self, caplog):
        backend = FakeBackend(_events(1))
        tools = sketch_tools.SketchTools(backend, _config())
        ref = [base.EventRef('tl1', 'e0')]
        tools.label_events(ref, 'star')
        tools.label_events(ref, 'star')
        tools.save_story('t', object())
        notes = [r.message for r in caplog.records
                 if 'cannot' in r.message]
        assert len(notes) == 2
        assert 'label events' in notes[0]
        assert 'save stories' in notes[1]


def test_report_formatters_get_sketch_tools():
    """Formatters re-query through ``search_events``; the CLI must hand
    them a ``SketchTools``, not a backend-specific client."""
    # pylint: disable-next=import-outside-toplevel
    from unittest import mock
    from ghost_investigator.cli import runner
    tools = runner._build_ts_tools_for_render(mock.MagicMock(), None)
    assert isinstance(tools, sketch_tools.SketchTools)
