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
"""Tests for identity map SQLite persistence on SketchContextAgent."""

import sys
import sqlite3
import types
from pathlib import Path
from unittest import mock

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search',
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch',
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config',
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK,
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search,
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch,
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config,
)

from ghost_investigator.agents.sketch_context import (  # noqa: E402
    SketchContextAgent,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    EntityRef,
)


@pytest.fixture
def agent(tmp_path):
    ag = SketchContextAgent.__new__(SketchContextAgent)
    ag._config = mock.MagicMock()
    ag._lm = mock.MagicMock()
    ag._extract_module = mock.MagicMock()
    ag._consult_module = mock.MagicMock()
    ag._ttl_days = 90
    ag._db_dir = tmp_path
    return ag


def _ref(
    etype: str, canonical: str,
    aliases=None, view='', idx=-1,
) -> EntityRef:
    return EntityRef(
        entity_type=etype,
        canonical=canonical,
        raw=canonical,
        aliases=list(aliases or []),
        first_finding_index=idx,
        source_view_name=view,
    )


class TestPersistIdentityMap:

    def test_persist_and_load_roundtrips(self, agent):
        refs = [
            _ref(
                'user', 'jdoe',
                aliases=[
                    'CORP\\jdoe',
                    'S-1-5-21-1-2-3-1104',
                ],
                view='Logons',
                idx=3,
            ),
            _ref('ip', '10.0.0.5', view='Logons', idx=3),
        ]
        written = agent.persist_identity_map(7, refs)
        assert written == 4

        loaded = agent.load_identity_map(7)
        assert len(loaded) == 2
        jdoe = next(
            r for r in loaded if r.canonical == 'jdoe'
        )
        assert 'CORP\\jdoe' in jdoe.aliases
        assert 'S-1-5-21-1-2-3-1104' in jdoe.aliases
        assert jdoe.source_view_name == 'Logons'
        assert jdoe.first_finding_index == 3

    def test_persist_is_idempotent(self, agent):
        refs = [_ref('user', 'jdoe', aliases=['CORP\\jdoe'])]
        agent.persist_identity_map(7, refs)
        agent.persist_identity_map(7, refs)
        loaded = agent.load_identity_map(7)
        assert len(loaded) == 1
        assert loaded[0].aliases == ['CORP\\jdoe']

    def test_later_call_adds_new_alias(self, agent):
        agent.persist_identity_map(
            7, [_ref('user', 'jdoe', aliases=['CORP\\jdoe'])],
        )
        agent.persist_identity_map(
            7, [_ref(
                'user', 'jdoe',
                aliases=['S-1-5-21-1-2-3-1104'],
            )],
        )
        loaded = agent.load_identity_map(7)
        assert len(loaded) == 1
        assert sorted(loaded[0].aliases) == sorted([
            'CORP\\jdoe',
            'S-1-5-21-1-2-3-1104',
        ])

    def test_load_empty_returns_empty(self, agent):
        assert agent.load_identity_map(99) == []

    def test_empty_refs_noop(self, agent):
        assert agent.persist_identity_map(7, []) == 0

    def test_per_sketch_isolation(self, agent):
        agent.persist_identity_map(
            1, [_ref('user', 'alice')],
        )
        agent.persist_identity_map(
            2, [_ref('user', 'bob')],
        )
        only_sketch_1 = agent.load_identity_map(1)
        only_sketch_2 = agent.load_identity_map(2)
        assert [r.canonical for r in only_sketch_1] == [
            'alice',
        ]
        assert [r.canonical for r in only_sketch_2] == [
            'bob',
        ]


if __name__ == '__main__':
    sys.exit(pytest.main([__file__, '-v']))
