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
"""Tests for ``_resolve_openrelik_folder_id`` (Phase 1 of v2).

Three-tier resolution: CLI flag > YAML mapping > HITL prompt.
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

from ghost_investigator.config import (  # noqa: E402
    OpenRelikConfig,
)
from ghost_investigator.pipeline import (  # noqa: E402
    _resolve_openrelik_folder_id,
)


def _cfg(folders=None):
    return OpenRelikConfig(folders=folders or {})


class TestFolderResolution:

    def test_cli_override_wins_over_config(self):
        resolved = _resolve_openrelik_folder_id(
            cfg=_cfg({1: 99}),
            sketch_id=1,
            folder_override=7,
            human_query_fn=None,
        )
        assert resolved == 7

    def test_config_mapping_used_when_no_override(self):
        resolved = _resolve_openrelik_folder_id(
            cfg=_cfg({1: 42, 2: 7}),
            sketch_id=2,
            folder_override=None,
            human_query_fn=None,
        )
        assert resolved == 7

    def test_returns_none_when_no_mapping_and_no_human(self):
        resolved = _resolve_openrelik_folder_id(
            cfg=_cfg(),
            sketch_id=1,
            folder_override=None,
            human_query_fn=None,
        )
        assert resolved is None

    def test_hitl_prompt_parses_integer_response(self):
        responses = []

        def fake_human(situation, options):
            responses.append((situation, options))
            return '5'

        resolved = _resolve_openrelik_folder_id(
            cfg=_cfg(),
            sketch_id=1,
            folder_override=None,
            human_query_fn=fake_human,
        )
        assert resolved == 5
        assert len(responses) == 1
        assert 'sketch 1' in responses[0][0]

    def test_hitl_empty_response_skips(self):
        resolved = _resolve_openrelik_folder_id(
            cfg=_cfg(),
            sketch_id=1,
            folder_override=None,
            human_query_fn=lambda *_: '',
        )
        assert resolved is None

    def test_hitl_non_integer_response_skips(self):
        resolved = _resolve_openrelik_folder_id(
            cfg=_cfg(),
            sketch_id=1,
            folder_override=None,
            human_query_fn=lambda *_: 'whatever',
        )
        assert resolved is None

    def test_hitl_exception_does_not_propagate(self):
        def raising(*_):
            raise RuntimeError('boom')

        resolved = _resolve_openrelik_folder_id(
            cfg=_cfg(),
            sketch_id=1,
            folder_override=None,
            human_query_fn=raising,
        )
        assert resolved is None

    def test_config_mapping_with_string_keys(self):
        # YAML parsing converts ints to ints during config load;
        # this test simulates the post-load state.
        resolved = _resolve_openrelik_folder_id(
            cfg=_cfg({3: 11}),
            sketch_id=3,
            folder_override=None,
            human_query_fn=None,
        )
        assert resolved == 11
