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
"""Cross-finding deferred-request dedup at the queue merge point.

The bug Phase 7 fixes: each finding that mentions the same path
fragment was enqueuing a fresh ``DeferredAnalysisRequest`` per
worker, so the user saw 6 image_export prompts for 2 logical
artefacts (each appearing in two findings). The merge step now
dedups by ``(capability_name, normalised path)``.
"""

import sys
import types
from pathlib import Path
from unittest import mock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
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

from ghost_investigator.graph.iteration import (  # noqa: E402
    _merge_deferred_unique,
    _normalised_path_key,
)
from ghost_investigator.tools.openrelik_tools import (  # noqa: E402
    DeferredAnalysisRequest,
)


def _req(rid: str, worker: str, path: str):
    return DeferredAnalysisRequest(
        request_id=rid,
        capability_name=worker,
        params={'path': path},
        source_finding_id='sq',
        rationale='r',
    )


class TestNormalisedPathKey:

    def test_collapses_backslashes_to_slash(self):
        a = _normalised_path_key(r'\\Inbox\\msg.eml')
        b = _normalised_path_key('/inbox/msg.eml')
        assert a == b

    def test_case_insensitive(self):
        assert (
            _normalised_path_key('/Inbox/MSG.eml')
            == _normalised_path_key('/inbox/msg.eml')
        )


class TestMergeDeferredUnique:

    def test_dedups_same_worker_same_path(self):
        existing = [
            _req('a', 'image_export', r'\\Inbox\\msg.eml'),
        ]
        incoming = [
            _req('b', 'image_export', r'\\Inbox\\msg.eml'),
            _req('c', 'image_export', r'\\Inbox\\msg.eml'),
        ]
        merged = _merge_deferred_unique(existing, incoming)
        assert len(merged) == 1
        assert merged[0].request_id == 'a'

    def test_keeps_different_workers_same_path(self):
        existing = []
        incoming = [
            _req('a', 'image_export', r'\\Inbox\\msg.eml'),
            _req('b', 'log2timeline', r'\\Inbox\\msg.eml'),
        ]
        merged = _merge_deferred_unique(existing, incoming)
        assert len(merged) == 2

    def test_keeps_same_worker_different_paths(self):
        existing = []
        incoming = [
            _req('a', 'image_export', r'\\Inbox\\msg.eml'),
            _req('b', 'image_export', r'\\Users\\Jimmy'),
        ]
        merged = _merge_deferred_unique(existing, incoming)
        assert len(merged) == 2

    def test_live_bug_repro_6_to_2(self):
        # From session 20260518_071209: 6 expensive image_export
        # requests for 3 logical paths × 2 findings each. With
        # dedup the queue collapses to 3.
        existing = []
        incoming = [
            _req('1', 'image_export', r'\\USERS\\Jimmy'),
            _req('2', 'image_export', r'\\AppData\\Local\\Microsoft\\Windows'),
            _req('3', 'image_export', r'\\Inbox\\447018D5-00000006.eml'),
            _req('4', 'image_export', r'\\USERS\\Jimmy'),
            _req('5', 'image_export', r'\\AppData\\Local\\Microsoft\\Windows'),
            _req('6', 'image_export', r'\\Inbox\\447018D5-00000006.eml'),
        ]
        merged = _merge_deferred_unique(existing, incoming)
        assert len(merged) == 3
        kept_paths = sorted(
            r.params['path'] for r in merged
        )
        assert kept_paths == sorted([
            r'\\AppData\\Local\\Microsoft\\Windows',
            r'\\Inbox\\447018D5-00000006.eml',
            r'\\USERS\\Jimmy',
        ])

    def test_dedup_across_existing_and_incoming(self):
        existing = [
            _req('a', 'image_export', r'\\Inbox\\msg.eml'),
        ]
        incoming = [
            _req('b', 'image_export', r'\\Inbox\\msg.eml'),
            _req('c', 'image_export', r'\\Inbox\\other.eml'),
        ]
        merged = _merge_deferred_unique(existing, incoming)
        assert len(merged) == 2
        assert {r.request_id for r in merged} == {'a', 'c'}
