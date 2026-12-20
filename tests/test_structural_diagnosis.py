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
"""Tests for ``_structural_diagnosis`` in runner/execute.py.

Phase 4 of ``plans/step_3b_query_bloat_v1.md``: the error-retry
path now prepends a structural diagnosis to the LLM's error
context so the recraft sees *which* axis blew up rather than
just the raw exception string.
"""

import sys
import types
from pathlib import Path
from unittest import mock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType('timesketch_api_client.search')
_TS_MOCK.sketch = types.ModuleType('timesketch_api_client.sketch')
_TS_MOCK.config = types.ModuleType('timesketch_api_client.config')
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault('timesketch_api_client', _TS_MOCK)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search,
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch,
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config,
)

from ghost_investigator.backends.opensearch.preflight import (  # noqa: E402
    structural_diagnosis as _structural_diagnosis,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    QueryType,
)
from ghost_investigator.sigs.query import (  # noqa: E402
    QuerySpec,
)


def _spec(query_string):
    return QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=query_string,
        return_fields=['datetime', 'message'],
        rationale='test',
    )


class TestStructuralDiagnosis:

    def test_empty_for_clean_query(self):
        assert _structural_diagnosis(
            _spec('event_id:4624'),
        ) == ''

    def test_flags_unscoped_or_group(self):
        out = _structural_diagnosis(
            _spec(
                'message:"X" AND '
                '("BillyBob" OR "S-1-5" OR "other")',
            ),
        )
        assert 'Unscoped' in out
        assert 'field' in out.lower()

    def test_flags_high_phrase_tokenization(self):
        # SID has 7 hyphens -> 8 tokens; trips the >= 10 cap
        # only if combined with other phrases.
        out = _structural_diagnosis(
            _spec(
                'message:"$RECYCLE.BIN" AND '
                'username:"S-1-5-21-1234-5678-9012-1001" '
                'AND host:"WS-01.corp.local"',
            ),
        )
        assert 'tokenization' in out

    def test_flags_long_or_group(self):
        alts = ' OR '.join(
            '"v{0}"'.format(i) for i in range(20)
        )
        out = _structural_diagnosis(
            _spec('message:({0})'.format(alts)),
        )
        assert 'OR group' in out
        assert '20' in out

    def test_empty_for_aggregation_no_query_string(self):
        spec = QuerySpec(
            query_type=QueryType.TERMS_AGGREGATION,
            query_string=None,
            query_dsl={'query': {'match_all': {}}, 'aggs': {}},
            return_fields=['datetime'],
            rationale='test',
        )
        assert _structural_diagnosis(spec) == ''
