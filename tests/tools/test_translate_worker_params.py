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
"""Phase 7 tests for per-worker dispatch-param translation."""

import sys
import types
from pathlib import Path
from unittest import mock

import pytest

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

from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E402
    OpenRelikSkipDispatch,
    translate_worker_params,
)


class TestImageExport:

    def test_sets_filenames_from_source_path_basename(self):
        out = translate_worker_params(
            'image_export',
            {'file_id': 1},
            source_path=r'\\Inbox\\447018D5-00000006.eml',
        )
        assert out['filenames'] == '447018D5-00000006.eml'
        assert out['file_id'] == 1

    def test_preserves_explicit_filter(self):
        out = translate_worker_params(
            'image_export',
            {'file_id': 1, 'artifacts': 'WindowsEventLogs'},
            source_path=r'\\Users\\Jimmy',
        )
        # When the dispatch already supplied a filter, don't
        # overwrite it with a basename-derived filenames flag.
        assert out['artifacts'] == 'WindowsEventLogs'
        assert 'filenames' not in out

    def test_skip_when_no_path_and_no_filter(self):
        with pytest.raises(OpenRelikSkipDispatch):
            translate_worker_params(
                'image_export',
                {'file_id': 1},
                source_path=None,
            )

    def test_skip_when_basename_is_folder_jimmy(self):
        # \\USERS\\Jimmy -> basename "Jimmy" -> folder, not a
        # file. image_export with filenames=Jimmy returns no
        # output and burns 5 seconds.
        with pytest.raises(
            OpenRelikSkipDispatch, match='folder',
        ):
            translate_worker_params(
                'image_export',
                {'file_id': 1},
                source_path=r'\\USERS\\Jimmy',
            )

    def test_skip_when_basename_is_folder_windows(self):
        with pytest.raises(
            OpenRelikSkipDispatch, match='folder',
        ):
            translate_worker_params(
                'image_export',
                {'file_id': 1},
                source_path=(
                    r'\\AppData\\Local\\Microsoft\\Windows'
                ),
            )

    def test_accepts_basename_with_extension(self):
        # 447018D5-00000006.eml has .eml -> file, accepted.
        out = translate_worker_params(
            'image_export',
            {'file_id': 1},
            source_path=r'\\Inbox\\447018D5-00000006.eml',
        )
        assert out['filenames'] == '447018D5-00000006.eml'


class TestLog2Timeline:

    def test_skip_when_no_scope(self):
        with pytest.raises(
            OpenRelikSkipDispatch, match='artifacts',
        ):
            translate_worker_params(
                'log2timeline',
                {'file_id': 1},
                source_path=r'\\Inbox\\msg.eml',
            )

    def test_passthrough_when_artifacts_set(self):
        out = translate_worker_params(
            'log2timeline',
            {'file_id': 1, 'artifacts': 'WindowsEventLogs'},
        )
        assert out['artifacts'] == 'WindowsEventLogs'


class TestExtractArchive:

    def test_sets_file_filter_from_basename(self):
        out = translate_worker_params(
            'extract_archive',
            {'file_id': 1},
            source_path='/host/tools.zip/inner/payload.exe',
        )
        assert out['file_filter'] == 'payload.exe'

    def test_skip_when_no_path(self):
        with pytest.raises(OpenRelikSkipDispatch):
            translate_worker_params(
                'extract_archive',
                {'file_id': 1},
            )

    def test_skip_when_basename_is_folder(self):
        with pytest.raises(
            OpenRelikSkipDispatch, match='extension',
        ):
            translate_worker_params(
                'extract_archive',
                {'file_id': 1},
                source_path='/host/users/Jimmy',
            )


class TestGrep:

    def test_skip_when_no_regex(self):
        with pytest.raises(
            OpenRelikSkipDispatch, match='regex',
        ):
            translate_worker_params(
                'grep',
                {'file_id': 1},
                source_path='/x',
            )

    def test_passthrough_when_regex_set(self):
        out = translate_worker_params(
            'grep',
            {'file_id': 1, 'regex': r'password=\w+'},
        )
        assert out['regex'] == r'password=\w+'


class TestPassthroughWorkers:

    def test_strings_passes_through(self):
        out = translate_worker_params(
            'strings',
            {'file_id': 1, 'ASCII': True, 'UTF16LE': False},
            source_path='/anything',
        )
        assert out == {
            'file_id': 1,
            'ASCII': True,
            'UTF16LE': False,
        }

    def test_psort_passes_through(self):
        out = translate_worker_params(
            'psort',
            {'file_id': 1, 'output_format': 'csv'},
        )
        assert out == {
            'file_id': 1,
            'output_format': 'csv',
        }

    def test_unknown_worker_passes_through(self):
        out = translate_worker_params(
            'capa_decompile',
            {'file_id': 1},
        )
        assert out == {'file_id': 1}
