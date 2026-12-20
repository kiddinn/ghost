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
"""Tests for v2 file-id translation in ``RealOpenRelikTools``.

The wrapper's v2 path resolves ``params['path']`` to a file_id
against the configured folder's ``file list`` output, then calls
``openrelik run`` with the integer file id as the trailing
positional. Templates are not used; OpenRelik server versions
through 0.3.0 have no template-creation UI/CLI.
"""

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

from ghost_investigator.tools.openrelik_tools import (  # noqa: E402
    OpenRelikFileNotFound,
    RealOpenRelikTools,
)


def _make_tools(*, folder_id=1, files=None):
    tools = RealOpenRelikTools(
        cli_path='/opt/homebrew/bin/openrelik',
        folder_id=folder_id,
    )
    tools._files_in_folder = files if files is not None else [
        {'id': 1, 'display_name': '2020JimmyWilson.E01'},
        {'id': 3, 'display_name': 'msg.eml'},
    ]
    return tools


class TestTranslateParamsToFileId:

    def test_explicit_file_id_passes_through(self):
        tools = _make_tools()
        out = tools._translate_params_to_file_id({
            'file_id': 7, 'output_format': 'csv',
        })
        assert out['file_id'] == 7
        assert out['output_format'] == 'csv'
        assert 'path' not in out

    def test_basename_lookup_resolves_path_to_id(self):
        tools = _make_tools()
        out = tools._translate_params_to_file_id({
            'path': r'\\Inbox\\msg.eml',
        })
        assert out['file_id'] == 3
        assert 'path' not in out

    def test_sole_file_fallback(self):
        tools = _make_tools(files=[
            {'id': 99, 'display_name': 'image.E01'},
        ])
        out = tools._translate_params_to_file_id({
            'path': r'\\Inbox\\msg.eml',
        })
        assert out['file_id'] == 99

    def test_no_match_multi_file_raises(self):
        tools = _make_tools()
        with pytest.raises(OpenRelikFileNotFound):
            tools._translate_params_to_file_id({
                'path': '/nope/x.bin',
            })

    def test_empty_folder_raises(self):
        tools = _make_tools(files=[])
        with pytest.raises(OpenRelikFileNotFound):
            tools._translate_params_to_file_id({
                'path': '/some/x',
            })

    def test_strips_resolution_keys_from_output(self):
        # The CLI args builder must not see the host path as
        # the positional; only ``file_id`` should remain.
        tools = _make_tools()
        out = tools._translate_params_to_file_id({
            'path': r'\\Inbox\\msg.eml',
            'output_format': 'csv',
            'ASCII': True,
        })
        assert out == {
            'file_id': 3,
            'output_format': 'csv',
            'ASCII': True,
        }


class TestBuildRunArgsAcceptsFileId:
    """Spec change: build_run_args now takes file_id OR path."""

    def test_file_id_positional(self):
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            build_run_args,
        )
        args = build_run_args(
            capability_short_name='strings',
            params={'file_id': 123, 'ASCII': True},
            output_dir='/tmp/out',
        )
        # ``123`` is the trailing positional; ``--ASCII`` is a
        # bare boolean flag.
        assert args[-1] == '123'
        assert 'strings' in args
        assert '--ASCII' in args

    def test_path_still_works(self):
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            build_run_args,
        )
        args = build_run_args(
            capability_short_name='strings',
            params={'path': '/host/local.txt'},
            output_dir='/tmp/out',
        )
        assert args[-1] == '/host/local.txt'

    def test_neither_raises(self):
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            build_run_args,
        )
        with pytest.raises(ValueError, match='file_id'):
            build_run_args(
                capability_short_name='strings',
                params={'ASCII': True},
            )


class TestBuildRunArgsThenChain:
    """v4 Phase 9.7: ``--then`` server-side worker chaining."""

    def test_single_chain_link(self):
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            build_run_args,
        )
        args = build_run_args(
            capability_short_name='image_export',
            params={'file_id': 1, 'filenames': 'X.eml'},
            output_dir='/tmp/out',
            then_chain=[('grep', {'regex': '^Date:'})],
        )
        # The chain section appears between the primary's flags
        # and the trailing positional.
        idx_image_export = args.index('image_export')
        idx_then = args.index('--then')
        idx_grep = args.index('grep')
        idx_regex = args.index('--regex')
        assert idx_image_export < idx_then < idx_grep < idx_regex
        assert args[idx_regex + 1] == '^Date:'
        # File id is still the trailing positional.
        assert args[-1] == '1'

    def test_chain_with_boolean_param(self):
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            build_run_args,
        )
        args = build_run_args(
            capability_short_name='image_export',
            params={'file_id': 1, 'filenames': 'X.eml'},
            then_chain=[
                ('grep', {
                    'regex': 'Date:',
                    'case_insensitive': True,
                }),
            ],
        )
        # Boolean True renders as a bare ``--case_insensitive``
        # flag with no following value.
        assert '--case_insensitive' in args
        ci_idx = args.index('--case_insensitive')
        # Either the next token is the trailing positional or
        # another flag -- never a literal "True" string.
        assert args[ci_idx + 1] != 'True'

    def test_empty_chain_passes_through(self):
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            build_run_args,
        )
        args = build_run_args(
            capability_short_name='strings',
            params={'file_id': 5},
            then_chain=[],
        )
        assert '--then' not in args

    def test_none_chain_passes_through(self):
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            build_run_args,
        )
        args = build_run_args(
            capability_short_name='strings',
            params={'file_id': 5},
            then_chain=None,
        )
        assert '--then' not in args

    def test_multi_link_chain(self):
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            build_run_args,
        )
        args = build_run_args(
            capability_short_name='image_export',
            params={'file_id': 1, 'filenames': 'X.eml'},
            then_chain=[
                ('grep', {'regex': '^Date:'}),
                ('strings', {'min-len': 6}),
            ],
        )
        # Two ``--then`` markers, one per chain link.
        assert args.count('--then') == 2


class TestMockChainedInvocation:
    """Mock wrapper records chained calls for tests to inspect."""

    def test_records_chain_payload(self):
        from ghost_investigator.tools.openrelik_tools import (
            MockOpenRelikTools,
        )
        tools = MockOpenRelikTools()
        tools.register_payload(
            'grep',
            {'regex': '^Date:'},
            {'text': 'Date: Sun, 16 Feb 2014 12:55:09 -0500',
             'source': 'grep.txt'},
        )
        # The mock manifest doesn't include grep as a registered
        # capability; the chain falls back to the primary's
        # output_kind. That's fine for the recording test.
        primary = tools.discover_capabilities()[0].name
        result = tools.invoke_blocking_chained(
            primary,
            {'path': '/tmp/x.bin'},
            [('grep', {'regex': '^Date:'})],
            timeout_s=60,
        )
        assert len(tools.chained_calls) == 1
        primary_name, primary_params, chain = tools.chained_calls[0]
        assert primary_name == primary
        assert primary_params == {'path': '/tmp/x.bin'}
        assert chain == [('grep', {'regex': '^Date:'})]
        # JobResult is well-formed.
        assert result.error is None or result.status.value in (
            'succeeded', 'failed',
        )
