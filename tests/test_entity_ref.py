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
"""Unit tests for the EntityRef model.

``EntityRef`` is added in Step 8.1 ahead of wiring so the model's
semantics (equality, hashing, alias ordering) are locked in before
any call site starts using it.
"""

from __future__ import annotations

import sys
import types
from pathlib import Path
from unittest import mock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search'
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch'
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config'
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config
)

from ghost_investigator.sigs.common_models import EntityRef


class TestEntityRefEquality:
    """Equality on (entity_type, canonical)."""

    def test_same_canonical_same_type_equal(self):
        left = EntityRef(
            entity_type='user', canonical='jdoe',
            aliases=['CORP\\jdoe'],
        )
        right = EntityRef(
            entity_type='user', canonical='jdoe',
            aliases=['S-1-5-21-1'],
        )
        assert left == right
        assert hash(left) == hash(right)

    def test_different_canonical_not_equal(self):
        left = EntityRef(
            entity_type='user', canonical='jdoe',
        )
        right = EntityRef(
            entity_type='user', canonical='asmith',
        )
        assert left != right

    def test_different_type_not_equal(self):
        """user:admin is not the same entity as host:admin."""
        left = EntityRef(
            entity_type='user', canonical='admin',
        )
        right = EntityRef(
            entity_type='host', canonical='admin',
        )
        assert left != right

    def test_equality_against_non_entity_ref(self):
        left = EntityRef(
            entity_type='user', canonical='jdoe',
        )
        assert left != ('user', 'jdoe')
        assert left != 'jdoe'


class TestEntityRefAllForms:
    """``all_forms`` preserves first-seen ordering."""

    def test_canonical_appears_first(self):
        ref = EntityRef(
            entity_type='user',
            canonical='jdoe',
            aliases=['CORP\\jdoe', 'S-1-5-21-1'],
        )
        assert ref.all_forms() == [
            'jdoe', 'CORP\\jdoe', 'S-1-5-21-1',
        ]

    def test_dedupe_alias_equal_to_canonical(self):
        ref = EntityRef(
            entity_type='user',
            canonical='jdoe',
            aliases=['jdoe', 'CORP\\jdoe'],
        )
        assert ref.all_forms() == ['jdoe', 'CORP\\jdoe']

    def test_empty_alias_skipped(self):
        ref = EntityRef(
            entity_type='host',
            canonical='WEB-01',
            aliases=['', 'WEB-01.corp.tld'],
        )
        assert ref.all_forms() == [
            'WEB-01', 'WEB-01.corp.tld',
        ]


class TestEntityRefDefaults:
    """Fields that have defaults work without construction args."""

    def test_minimum_construction(self):
        ref = EntityRef(
            entity_type='ip', canonical='10.0.1.42',
        )
        assert ref.raw == ''
        assert ref.aliases == []
        assert ref.first_finding_index == -1

    def test_usable_in_set(self):
        """Equality + hashing lets callers dedupe via ``set``."""
        ref_a = EntityRef(
            entity_type='user', canonical='jdoe',
            aliases=['CORP\\jdoe'],
        )
        ref_b = EntityRef(
            entity_type='user', canonical='jdoe',
            aliases=['S-1-5-21-1'],
        )
        assert len({ref_a, ref_b}) == 1
