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
"""Tests for Phase 2 spec rewrite of ``openrelik_cli_spec``.

Args builders + JSON parsers for the workflow lifecycle:
``workflow create``, ``workflow run``, ``workflow status``,
``workflow info``, and ``file list``.
"""

import json
import sys
from pathlib import Path
from unittest import mock

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

import types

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
    build_file_list_args,
    build_workflow_create_args,
    build_workflow_info_args,
    build_workflow_run_args,
    build_workflow_status_args,
    find_file_id_by_basename,
    parse_file_list_output,
    parse_workflow_create_output,
)


class TestBuildWorkflowCreateArgs:

    def test_minimal_args_include_template_and_run(self):
        args = build_workflow_create_args(
            file_ids=[1], template_id=5,
        )
        assert args == [
            'workflow', 'create',
            '--file', '1',
            '--template', '5',
            '--run',
        ]

    def test_multiple_files_emit_multiple_file_flags(self):
        args = build_workflow_create_args(
            file_ids=[1, 7, 42], template_id=5,
            run_immediately=False,
        )
        assert args.count('--file') == 3
        assert '1' in args and '7' in args and '42' in args

    def test_no_files_raises(self):
        with pytest.raises(ValueError, match='at least one'):
            build_workflow_create_args(
                file_ids=[], template_id=5,
            )

    def test_folder_id_appended_when_set(self):
        args = build_workflow_create_args(
            file_ids=[1], template_id=5, folder_id=42,
            run_immediately=False,
        )
        assert '--folder' in args
        assert args[args.index('--folder') + 1] == '42'

    def test_params_json_serialised(self):
        args = build_workflow_create_args(
            file_ids=[1], template_id=5,
            params={'output_format': 'csv'},
            run_immediately=False,
        )
        assert '--params' in args
        params_str = args[args.index('--params') + 1]
        assert json.loads(params_str) == {
            'output_format': 'csv',
        }

    def test_run_flag_suppressed_when_false(self):
        args = build_workflow_create_args(
            file_ids=[1], template_id=5,
            run_immediately=False,
        )
        assert '--run' not in args


class TestPositionalWorkflowCommands:

    def test_run_args(self):
        assert build_workflow_run_args(99) == [
            'workflow', 'run', '99',
        ]

    def test_status_args(self):
        assert build_workflow_status_args(99) == [
            'workflow', 'status', '99',
        ]

    def test_info_args(self):
        assert build_workflow_info_args(99) == [
            'workflow', 'info', '99',
        ]

    def test_file_list_args(self):
        assert build_file_list_args(42) == [
            'file', 'list', '42',
        ]


class TestParseFileListOutput:
    """Real shape from ``openrelik file list 1 --format json``."""

    LIVE_FIXTURE = json.dumps([
        {
            'id': 1,
            'display_name': '2020JimmyWilson.E01',
            'filesize': 309818835,
            'data_type': 'file:generic',
            'magic_mime': 'application/octet-stream',
            'user': {'id': 2, 'username': 'kiddi'},
            'created_at': '2026-05-01T21:57:15.103115Z',
            'is_deleted': False,
        },
    ])

    def test_parses_live_fixture(self):
        files = parse_file_list_output(self.LIVE_FIXTURE)
        assert len(files) == 1
        assert files[0]['id'] == 1
        assert files[0]['display_name'] == (
            '2020JimmyWilson.E01'
        )

    def test_empty_list(self):
        assert parse_file_list_output('[]') == []

    def test_non_array_raises(self):
        with pytest.raises(
            ValueError, match='expected a JSON array',
        ):
            parse_file_list_output('{"id": 1}')


class TestFindFileIdByBasename:

    files = [
        {'id': 1, 'display_name': '2020JimmyWilson.E01'},
        {'id': 2, 'display_name': 'evidence.zip'},
        {'id': 3, 'display_name': 'msg.eml'},
    ]

    def test_exact_match(self):
        assert find_file_id_by_basename(
            self.files, 'msg.eml',
        ) == 3

    def test_basename_from_full_path(self):
        assert find_file_id_by_basename(
            self.files,
            r'S:\\USERS\\Jimmy\\Inbox\\msg.eml',
        ) == 3

    def test_case_insensitive(self):
        assert find_file_id_by_basename(
            self.files, 'MSG.EML',
        ) == 3

    def test_no_match_returns_none(self):
        assert find_file_id_by_basename(
            self.files, 'nope.txt',
        ) is None

    def test_empty_input_returns_none(self):
        assert find_file_id_by_basename(
            self.files, '',
        ) is None


class TestParseWorkflowCreateOutput:

    def test_extracts_id(self):
        fixture = json.dumps({'id': 99, 'spec': {}})
        assert parse_workflow_create_output(fixture) == 99

    def test_missing_id_raises(self):
        with pytest.raises(ValueError, match='missing'):
            parse_workflow_create_output('{"spec": {}}')

    def test_non_object_raises(self):
        with pytest.raises(
            ValueError, match='JSON object',
        ):
            parse_workflow_create_output('[1, 2, 3]')
