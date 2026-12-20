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
"""Unit tests for QueryExecutor's syntax-error escalation.

The executor must re-raise on Lucene/OpenSearch parse errors and
clause-cap errors so the sub-question runner can rerun the query
expert with ``error_context``. Silent empty-result returns hide
the failure behind a misleading "0 events matched".
"""

from unittest import mock

import pytest

from ghost_investigator.sigs.common_models import (
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
)
from ghost_investigator.backends.opensearch.ts.query_executor import (
    QueryExecutor,
    _is_query_syntax_error,
    diagnose_query_error,
)


class TestIsQuerySyntaxError:

    def test_too_many_nested_clauses(self):
        exc = ValueError(
            'Unable to query results, with error [400]: '
            '[too_many_nested_clauses] Query contains too '
            'many nested clauses; maxClauseCount is set '
            'to 1024.'
        )
        assert _is_query_syntax_error(exc) is True

    def test_query_shard_exception(self):
        exc = ValueError(
            'Unable to query results, with error [400]: '
            '[query_shard_exception] Failed to parse query'
        )
        assert _is_query_syntax_error(exc) is True

    def test_parsing_exception(self):
        exc = ValueError('parsing_exception: bad token')
        assert _is_query_syntax_error(exc) is True

    def test_network_error_is_not_syntax(self):
        exc = ValueError('Connection refused')
        assert _is_query_syntax_error(exc) is False

    def test_auth_error_is_not_syntax(self):
        exc = ValueError(
            '[401] Unauthorized: invalid token'
        )
        assert _is_query_syntax_error(exc) is False


def _make_executor(search_factory):
    """Build a QueryExecutor whose Search constructor is patched.

    ``search_factory`` is invoked in place of
    ``timesketch_api_client.search.Search``; raise from it to
    simulate an API failure.
    """
    client = mock.MagicMock()
    client.sketch = mock.MagicMock()
    client._results_limit = 10000
    client._search_max_depth = 0
    client._cache_dir = None
    client._manifest = {}
    executor = QueryExecutor(client)
    return executor, search_factory


class TestExecuteSearchRaiseOnSyntaxError:

    def _spec(self):
        return QuerySpec(
            query_type=QueryType.SEARCH,
            query_string='data_type:windows:recycle_bin*',
            return_fields=['datetime', 'message'],
            rationale='test',
        )

    def test_raises_runtime_error_on_nested_clauses(self):
        def _bad_search(sketch=None):
            raise ValueError(
                '[too_many_nested_clauses] Query contains '
                'too many nested clauses'
            )

        executor, _ = _make_executor(_bad_search)
        with mock.patch(
            'ghost_investigator.backends.opensearch.ts.'
            'query_executor.ts_search.Search',
            _bad_search,
        ):
            with pytest.raises(RuntimeError) as excinfo:
                executor._execute_search_raw(self._spec())
        assert 'too_many_nested_clauses' in str(excinfo.value)

    def test_raises_runtime_error_on_shard_exception(self):
        def _bad_search(sketch=None):
            raise ValueError(
                '[query_shard_exception] Failed to parse '
                'query [data_type:windows:recycle_bin*]'
            )

        executor, _ = _make_executor(_bad_search)
        with mock.patch(
            'ghost_investigator.backends.opensearch.ts.'
            'query_executor.ts_search.Search',
            _bad_search,
        ):
            with pytest.raises(RuntimeError) as excinfo:
                executor._execute_search_raw(self._spec())
        assert 'query_shard_exception' in str(excinfo.value)

    def test_diagnose_nested_clauses_forbids_dsl_rebuild(self):
        # The whole point of error-specific guidance is that the
        # rewrite must not retry the same shape. The dispatch
        # must explicitly forbid the failed pattern.
        exc = ValueError(
            '[400] [too_many_nested_clauses] Query contains '
            'too many nested clauses'
        )
        hint = diagnose_query_error(exc)
        assert 'DO NOT' in hint
        assert 'bool/should' in hint
        assert (
            'terms_aggregation' in hint
            or 'aggregation' in hint
        )

    def test_diagnose_parse_error_forbids_same_shape(self):
        exc = ValueError(
            '[400] [query_shard_exception] Failed to parse '
            'query [data_type:windows:recycle_bin*]'
        )
        hint = diagnose_query_error(exc)
        assert 'parse' in hint.lower()
        # Hint must point at the colon-quoting fix.
        assert (
            'colon' in hint.lower()
            or 'quoted' in hint.lower()
        )

    def test_diagnose_unknown_failure_falls_back_to_generic(
        self,
    ):
        exc = ValueError('something unexpected happened')
        hint = diagnose_query_error(exc)
        # Even the fallback must push the LLM off the failed
        # shape, not just say "try again".
        assert (
            'fundamentally different' in hint
            or 'aggregation' in hint
        )

    def test_swallows_non_syntax_failures(self):
        # Network/transient errors should keep the empty-result
        # behaviour so a flaky API call does not spam the rerun
        # path with the same syntactically-valid query.
        import pandas as pd

        def _flaky_search(sketch=None):
            raise ValueError('Connection reset by peer')

        executor, _ = _make_executor(_flaky_search)
        with mock.patch(
            'ghost_investigator.backends.opensearch.ts.'
            'query_executor.ts_search.Search',
            _flaky_search,
        ):
            df, events, search = (
                executor._execute_search_raw(self._spec())
            )
        assert df.empty
        assert events == []
        assert search is None
        assert isinstance(df, pd.DataFrame)
