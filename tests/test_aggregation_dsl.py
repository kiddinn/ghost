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
"""Unit tests for aggregation DSL execution.

Aggregations go through the sketch aggregation explore endpoint
(``Aggregation.from_manual``). The search explore endpoint never
returns caller-supplied aggregation results, so relying on it
silently produced empty DataFrames.
"""

import json
from unittest import mock

import pandas as pd

from ghost_investigator.sigs.common_models import (
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
)
from ghost_investigator.backends.opensearch.ts.client import (
    TimesketchClient,
)
from ghost_investigator.backends.opensearch.ts.query_executor import (
    QueryExecutor,
)
from ghost_investigator.backends.opensearch.ts.schema import (
    SchemaDiscovery,
)

_AGG_PATCH = (
    'ghost_investigator.backends.opensearch.ts.client.'
    'ts_aggregation.Aggregation'
)

_AGGS = {
    'by_type': {
        'buckets': [
            {'key': 'windows:evtx:record', 'doc_count': 42},
            {'key': 'fs:stat', 'doc_count': 7},
        ],
    },
}

_DSL = {
    'query': {'match_all': {}},
    'aggs': {
        'by_type': {'terms': {'field': 'data_type'}},
    },
    'size': 0,
}


def _make_client() -> TimesketchClient:
    """Build a TimesketchClient with a mocked config and sketch."""
    config = mock.MagicMock()
    config.investigation.event_batch_size = 500
    config.investigation.results_limit = 10000
    config.investigation.search_depth = 0
    config.investigation.api_retry_backoff_base = 0.0
    config.investigation.api_max_retries = 0
    return TimesketchClient(
        config=config, sketch=mock.MagicMock(id=1),
    )


def _fake_aggregation(resource_data=None, error=None):
    """Return a fake Aggregation class and the instance it builds."""
    instance = mock.MagicMock()
    instance.resource_data = resource_data
    if error is not None:
        instance.from_manual.side_effect = error
    return mock.MagicMock(return_value=instance), instance


class TestRunAggregationDsl:

    def test_returns_aggregations_from_objects(self):
        cls, instance = _fake_aggregation(
            {'meta': {}, 'objects': [_AGGS]},
        )
        with mock.patch(_AGG_PATCH, cls):
            result = _make_client().run_aggregation_dsl(_DSL)

        assert result == _AGGS
        sent = instance.from_manual.call_args.args[0]
        assert json.loads(sent) == _DSL

    def test_empty_objects_returns_empty_dict(self):
        cls, _ = _fake_aggregation({'meta': {}, 'objects': []})
        with mock.patch(_AGG_PATCH, cls):
            assert _make_client().run_aggregation_dsl(_DSL) == {}

    def test_api_error_returns_empty_dict(self):
        cls, _ = _fake_aggregation(
            error=ValueError('Unable to query results'),
        )
        with mock.patch(_AGG_PATCH, cls):
            assert _make_client().run_aggregation_dsl(_DSL) == {}


class TestExecuteAggregation:

    def _spec(self, dsl):
        return QuerySpec(
            query_type=QueryType.TERMS_AGGREGATION,
            query_dsl=dsl,
            return_fields=[],
            rationale='test',
        )

    def test_buckets_become_dataframe(self):
        client = mock.MagicMock()
        client.run_aggregation_dsl.return_value = _AGGS
        executor = QueryExecutor(client)

        df = executor._execute_aggregation(self._spec(_DSL))

        assert list(df['key']) == [
            'windows:evtx:record', 'fs:stat',
        ]
        assert list(df['count']) == [42, 7]

    def test_no_buckets_returns_empty_dataframe(self):
        client = mock.MagicMock()
        client.run_aggregation_dsl.return_value = {
            'by_type': {'buckets': []},
        }
        executor = QueryExecutor(client)

        df = executor._execute_aggregation(self._spec(_DSL))

        assert isinstance(df, pd.DataFrame)
        assert df.empty

    def test_missing_dsl_skips_api(self):
        client = mock.MagicMock()
        executor = QueryExecutor(client)

        df = executor._execute_aggregation(self._spec(None))

        assert df.empty
        client.run_aggregation_dsl.assert_not_called()


class TestSchemaRunAggDsl:

    def test_delegates_to_client(self):
        client = mock.MagicMock()
        client.run_aggregation_dsl.return_value = _AGGS
        schema = SchemaDiscovery(client)

        assert schema._run_agg_dsl(_DSL) == _AGGS
        client.run_aggregation_dsl.assert_called_once_with(_DSL)
