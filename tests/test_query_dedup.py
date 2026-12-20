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
"""An identical query within one investigation is not run twice."""

from unittest import mock

import pandas as pd
import pytest

from ghost_investigator.sigs.common_models import QueryType
from ghost_investigator.sigs.query import QuerySpec
from ghost_investigator.backends.opensearch.ts.client import TimesketchClient
from ghost_investigator.backends.opensearch.ts.client import normalize_query_string
from ghost_investigator.backends.opensearch.ts.query_executor import QueryExecutor


def _spec(query: str, time_window: str | None = None) -> QuerySpec:
    return QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=query,
        return_fields=['datetime', 'message'],
        rationale='test',
        time_window=time_window,
    )


def _executor() -> tuple[QueryExecutor, mock.MagicMock]:
    client = mock.MagicMock()
    client._cache_dir = None
    client._manifest = {}
    client._make_tag.side_effect = lambda q: 'ti-' + q[:5]
    client._query_cache_key.side_effect = (
        lambda spec: TimesketchClient._query_cache_key(None, spec)
    )
    executor = QueryExecutor(client)
    search = mock.MagicMock(return_value=(
        pd.DataFrame({'message': ['a', 'b']}),
        [{'_id': '1'}, {'_id': '2'}],
        None,
    ))
    executor._execute_search_raw = search
    return executor, search


def test_identical_query_reuses_result():
    executor, search = _executor()
    df1, first = executor.execute_query_raw(_spec('a:1 AND b:2'), 'q one')
    df2, second = executor.execute_query_raw(
        _spec('b:2   AND a:1'), 'q two',
    )
    assert search.call_count == 1
    assert executor.queries_deduplicated == 1
    assert second.event_count == first.event_count == 2
    assert second.sub_question == 'q two'
    assert second.tag != first.tag
    assert len(second.raw_events) == 2
    df2.loc[0, 'message'] = 'changed'
    assert df1.loc[0, 'message'] == 'a'


@pytest.mark.parametrize('other', [
    _spec('a:1 AND b:3'),
    _spec('a:1 AND b:2', time_window='2026-01-01,2026-01-02'),
    _spec('a:1 OR b:2'),
])
def test_different_query_runs_again(other):
    executor, search = _executor()
    executor.execute_query_raw(_spec('a:1 AND b:2'), 'q')
    executor.execute_query_raw(other, 'q')
    assert search.call_count == 2
    assert executor.queries_deduplicated == 0


@pytest.mark.parametrize('query, expected', [
    ('b:2  AND a:1', 'a:1 AND b:2'),
    ('a:1 OR b:2 AND c', 'a:1 OR b:2 AND c'),
    ('a AND NOT b', 'NOT b AND a'),
    ('body:"x  AND  y"', 'body:"x  AND  y"'),
    ('(x OR y) AND a', '(x OR y) AND a'),
    ('a AND (b', 'a AND (b'),
])
def test_normalize_query_string(query, expected):
    assert normalize_query_string(query) == expected
