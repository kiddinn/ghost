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
"""Subprocess-mocked tests for ``RealOpenRelikTools`` (Step 11).

These tests pin the parser + dispatcher behaviour against
captured-real JSON fixtures from CLI v0.3.0. When the CLI surface
shifts (subcommand renames, JSON key renames, new status values),
update :mod:`openrelik_cli_spec` and re-capture fixtures via the
live test in :mod:`test_real_openrelik_live`.

These tests do NOT touch the live binary -- they mock
``subprocess.run`` entirely. Run as part of CI.
"""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from ghost_investigator.tools import openrelik_cli_spec as spec
from ghost_investigator.tools.openrelik_tools import (
    JobStatus,
    OpenRelikAuthError,
    RealOpenRelikTools,
)


# ── Fixtures captured from CLI v0.3.0 ──────────────────────────


# `openrelik auth status` — text only, parsed by spec.parse_auth_status.
AUTH_STATUS_OK = (
    'Active server: https://kiddi-openrelik.tailec5f2.ts.net/\n'
)
AUTH_STATUS_NONE = 'No active server.\n'

# `openrelik worker list --format json` — abbreviated to the 3 workers
# that exercise all four output_kind / cost_class branches in the
# curated taxonomy (strings -> structured/cheap, image_export ->
# file_bytes/expensive, log2timeline -> events/expensive).
WORKER_LIST_OK = json.dumps([
    {
        'task_name': 'openrelik-worker-strings.tasks.strings',
        'queue_name': 'openrelik-worker-strings',
        'display_name': 'Strings',
        'description': 'Extract strings from files',
        'task_config': [
            {
                'name': 'ASCII',
                'type': 'checkbox',
                'required': False,
            },
        ],
    },
    {
        'task_name': 'openrelik-worker-extraction.tasks.image_export',
        'queue_name': 'openrelik-worker-extraction',
        'display_name': 'Extract files from disk images',
        'description': 'Extract files from disk images using Plaso.',
        'task_config': [],
    },
    {
        'task_name': 'openrelik-worker-plaso.tasks.log2timeline',
        'queue_name': 'openrelik-worker-plaso',
        'display_name': 'Plaso Log2Timeline',
        'description': 'Super timelining',
        'task_config': [],
    },
])


# ── Subprocess mock helper ─────────────────────────────────────


def _completed(
    stdout: str = '', returncode: int = 0,
) -> subprocess.CompletedProcess:
    return subprocess.CompletedProcess(
        args=[], returncode=returncode, stdout=stdout, stderr='',
    )


@pytest.fixture
def patch_run():
    """Patch ``subprocess.run`` in the openrelik_tools module.

    Caller sets ``patch_run.return_value`` to a CompletedProcess
    or supplies a side_effect list/callable for multi-call tests.
    """
    with mock.patch(
        'ghost_investigator.tools.openrelik_tools.subprocess.run'
    ) as m:
        yield m


@pytest.fixture
def patch_which():
    """Force ``shutil.which`` inside openrelik_tools to True/False."""
    with mock.patch(
        'ghost_investigator.tools.openrelik_tools.shutil.which'
    ) as m:
        m.return_value = '/fake/openrelik'
        yield m


# ── verify_auth ────────────────────────────────────────────────


class TestVerifyAuth:

    def test_succeeds_when_active_server_present(
        self, patch_run, patch_which,
    ):
        patch_run.return_value = _completed(stdout=AUTH_STATUS_OK)
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        url = tools.verify_auth()

        assert 'kiddi-openrelik' in url

    def test_raises_when_binary_missing(self, patch_which):
        patch_which.return_value = None
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        with pytest.raises(
            OpenRelikAuthError, match='not found',
        ):
            tools.verify_auth()

    def test_raises_when_no_active_server(
        self, patch_run, patch_which,
    ):
        patch_run.return_value = _completed(stdout=AUTH_STATUS_NONE)
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        with pytest.raises(
            OpenRelikAuthError, match='no active',
        ):
            tools.verify_auth()

    def test_raises_when_server_url_mismatch(
        self, patch_run, patch_which,
    ):
        patch_run.return_value = _completed(stdout=AUTH_STATUS_OK)
        tools = RealOpenRelikTools(
            cli_path='/fake/openrelik',
            server_url='https://other-server.example/',
        )

        with pytest.raises(
            OpenRelikAuthError, match='does not match',
        ):
            tools.verify_auth()

    def test_url_match_ignores_trailing_slash(
        self, patch_run, patch_which,
    ):
        patch_run.return_value = _completed(stdout=AUTH_STATUS_OK)
        # Configured URL has no trailing slash; auth status reports
        # one. Should be treated as a match.
        tools = RealOpenRelikTools(
            cli_path='/fake/openrelik',
            server_url='https://kiddi-openrelik.tailec5f2.ts.net',
        )

        assert tools.verify_auth()


# ── discover_capabilities ──────────────────────────────────────


class TestDiscoverCapabilities:

    def _ok_run(self, patch_run, worker_payload):
        # First call: auth status. Second call: worker list.
        patch_run.side_effect = [
            _completed(stdout=AUTH_STATUS_OK),
            _completed(stdout=worker_payload),
        ]

    def test_returns_capabilities_translated_via_spec(
        self, patch_run, patch_which,
    ):
        self._ok_run(patch_run, WORKER_LIST_OK)
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        caps = tools.discover_capabilities()

        assert len(caps) == 3
        names = {c.name for c in caps}
        assert names == {'strings', 'image_export', 'log2timeline'}
        # Sample: spec.WORKER_TAXONOMY pinned strings as cheap/structured.
        strings_cap = next(c for c in caps if c.name == 'strings')
        assert strings_cap.cost_class == 'cheap'
        assert strings_cap.output_kind == 'structured'

    def test_caches_result_across_calls(
        self, patch_run, patch_which,
    ):
        self._ok_run(patch_run, WORKER_LIST_OK)
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        first = tools.discover_capabilities()
        second = tools.discover_capabilities()

        assert first is second
        # Only the auth+worker-list pair fired; no second worker-list.
        assert patch_run.call_count == 2

    def test_returns_empty_on_auth_failure(
        self, patch_run, patch_which,
    ):
        patch_run.return_value = _completed(stdout=AUTH_STATUS_NONE)
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        assert tools.discover_capabilities() == ()

    def test_returns_empty_on_worker_list_subprocess_failure(
        self, patch_run, patch_which,
    ):
        patch_run.side_effect = [
            _completed(stdout=AUTH_STATUS_OK),
            subprocess.CalledProcessError(1, ['openrelik']),
        ]
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        assert tools.discover_capabilities() == ()

    def test_returns_empty_on_malformed_json(
        self, patch_run, patch_which,
    ):
        patch_run.side_effect = [
            _completed(stdout=AUTH_STATUS_OK),
            _completed(stdout='not json'),
        ]
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        assert tools.discover_capabilities() == ()


# ── invoke_blocking + run-args composition ─────────────────────


class TestInvokeBlocking:

    def test_builds_run_command_with_cli_spec(
        self, patch_run, patch_which, tmp_path,
    ):
        # Auth + worker-list + run.
        patch_run.side_effect = [
            _completed(stdout=AUTH_STATUS_OK),
            _completed(stdout=WORKER_LIST_OK),
            _completed(stdout='workflow done'),
        ]
        tools = RealOpenRelikTools(
            cli_path='/fake/openrelik', cache_dir=tmp_path,
        )
        tools.discover_capabilities()  # populates cache
        # Drop a fake output file into a known temp parent so the
        # dispatcher's tempdir under cache_dir doesn't matter.

        result = tools.invoke_blocking(
            capability_name='strings',
            params={'path': '/tmp/x.bin', 'ASCII': True},
            timeout_s=30,
        )

        # Last subprocess call is the run command.
        last_call = patch_run.call_args
        cmd = last_call.args[0]
        assert cmd[:1] == ['/fake/openrelik']
        # ``run`` subcommand with --download final and explicit -o.
        assert 'run' in cmd
        assert '--download' in cmd
        assert 'final' in cmd
        assert 'strings' in cmd
        # Bare ``--ASCII`` flag (boolean True renders as flag-only).
        assert '--ASCII' in cmd
        # Trailing positional is the path.
        assert cmd[-1] == '/tmp/x.bin'
        assert result.status == JobStatus.SUCCEEDED
        assert result.output_kind == 'structured'

    def test_returns_failed_on_subprocess_error(
        self, patch_run, patch_which, tmp_path,
    ):
        patch_run.side_effect = [
            _completed(stdout=AUTH_STATUS_OK),
            _completed(stdout=WORKER_LIST_OK),
            subprocess.CalledProcessError(2, ['openrelik']),
        ]
        tools = RealOpenRelikTools(
            cli_path='/fake/openrelik', cache_dir=tmp_path,
        )
        tools.discover_capabilities()

        result = tools.invoke_blocking(
            capability_name='strings',
            params={'path': '/tmp/x.bin'},
            timeout_s=10,
        )

        assert result.status == JobStatus.FAILED
        assert 'CalledProcessError' in (result.error or '')

    def test_returns_timed_out_on_subprocess_timeout(
        self, patch_run, patch_which, tmp_path,
    ):
        patch_run.side_effect = [
            _completed(stdout=AUTH_STATUS_OK),
            _completed(stdout=WORKER_LIST_OK),
            subprocess.TimeoutExpired(['openrelik'], timeout=5),
        ]
        tools = RealOpenRelikTools(
            cli_path='/fake/openrelik', cache_dir=tmp_path,
        )
        tools.discover_capabilities()

        result = tools.invoke_blocking(
            capability_name='strings',
            params={'path': '/tmp/x.bin'},
            timeout_s=5,
        )

        assert result.status == JobStatus.TIMED_OUT
        assert '5s' in (result.error or '')


# ── submit/poll/fetch lifecycle ────────────────────────────────


class TestSubmitPollFetchLifecycle:

    def _wire_for_run(
        self, patch_run, run_stdout='ok',
    ):
        patch_run.side_effect = [
            _completed(stdout=AUTH_STATUS_OK),
            _completed(stdout=WORKER_LIST_OK),
            _completed(stdout=run_stdout),
        ]

    def test_submit_then_poll_returns_succeeded(
        self, patch_run, patch_which, tmp_path,
    ):
        self._wire_for_run(patch_run)
        tools = RealOpenRelikTools(
            cli_path='/fake/openrelik', cache_dir=tmp_path,
        )
        tools.discover_capabilities()

        job_id = tools.submit_job('strings', {'path': '/tmp/x'})

        assert tools.poll_job(job_id) == JobStatus.SUCCEEDED

    def test_fetch_returns_cached_result(
        self, patch_run, patch_which, tmp_path,
    ):
        self._wire_for_run(patch_run)
        tools = RealOpenRelikTools(
            cli_path='/fake/openrelik', cache_dir=tmp_path,
        )
        tools.discover_capabilities()

        job_id = tools.submit_job('strings', {'path': '/tmp/x'})
        result = tools.fetch_results(job_id)

        assert result.status == JobStatus.SUCCEEDED

    def test_poll_unknown_returns_failed(
        self, patch_run, patch_which,
    ):
        patch_run.return_value = _completed(stdout=AUTH_STATUS_OK)
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        assert tools.poll_job('nonexistent-id') == JobStatus.FAILED

    def test_fetch_unknown_raises(self, patch_run, patch_which):
        patch_run.return_value = _completed(stdout=AUTH_STATUS_OK)
        tools = RealOpenRelikTools(cli_path='/fake/openrelik')

        with pytest.raises(KeyError, match='unknown job_id'):
            tools.fetch_results('nonexistent-id')


# ── _harvest_output payload shapes ─────────────────────────────


class TestHarvestOutput:
    """The post-run harvest decides payload shape per output_kind."""

    def _tools(self, tmp_path):
        return RealOpenRelikTools(
            cli_path='/fake/openrelik', cache_dir=tmp_path,
        )

    def test_file_bytes_payload(self, tmp_path):
        tools = self._tools(tmp_path)
        out_file = tmp_path / 'out.bin'
        out_file.write_bytes(b'\x00\x01ABCD')

        result = tools._harvest_output(str(tmp_path), 'file_bytes')

        assert result == b'\x00\x01ABCD'

    def test_structured_parses_json(self, tmp_path):
        tools = self._tools(tmp_path)
        out_file = tmp_path / 'out.json'
        out_file.write_text('{"matches": [1, 2]}')

        result = tools._harvest_output(str(tmp_path), 'structured')

        assert result == {'matches': [1, 2]}

    def test_structured_falls_back_to_text_on_parse_error(
        self, tmp_path,
    ):
        tools = self._tools(tmp_path)
        out_file = tmp_path / 'out.txt'
        out_file.write_text('not json')

        result = tools._harvest_output(str(tmp_path), 'structured')

        assert result == {'text': 'not json', 'source': 'out.txt'}

    def test_report_returns_text_dict(self, tmp_path):
        tools = self._tools(tmp_path)
        out_file = tmp_path / 'report.txt'
        out_file.write_text('matches: 3')

        result = tools._harvest_output(str(tmp_path), 'report')

        assert result == {'text': 'matches: 3', 'source': 'report.txt'}

    def test_events_returns_plaso_path(self, tmp_path):
        tools = self._tools(tmp_path)
        out_file = tmp_path / 'timeline.plaso'
        out_file.write_bytes(b'PLASO\x00')

        result = tools._harvest_output(str(tmp_path), 'events')

        assert result == {'plaso_path': str(out_file)}

    def test_no_files_returns_default_per_output_kind(
        self, tmp_path,
    ):
        tools = self._tools(tmp_path)

        assert tools._harvest_output(
            str(tmp_path), 'file_bytes',
        ) == b''
        assert tools._harvest_output(
            str(tmp_path), 'structured',
        ) == {}
        assert tools._harvest_output(
            str(tmp_path), 'events',
        ) == []

    def test_picks_largest_file_when_multiple(self, tmp_path):
        tools = self._tools(tmp_path)
        (tmp_path / 'small.txt').write_bytes(b'x')
        (tmp_path / 'big.bin').write_bytes(b'X' * 1000)

        result = tools._harvest_output(str(tmp_path), 'file_bytes')

        assert len(result) == 1000


# ── cli_spec parser unit coverage ──────────────────────────────


class TestSpecParsers:
    """Round-trip the captured fixtures through the spec parsers."""

    def test_parse_auth_status_active(self):
        assert spec.parse_auth_status(AUTH_STATUS_OK) == (
            'https://kiddi-openrelik.tailec5f2.ts.net/'
        )

    def test_parse_auth_status_none(self):
        assert spec.parse_auth_status(AUTH_STATUS_NONE) is None

    def test_parse_worker_list_returns_list(self):
        workers = spec.parse_worker_list(WORKER_LIST_OK)
        assert len(workers) == 3
        assert workers[0]['task_name'].endswith('.strings')

    def test_worker_short_name(self):
        assert spec.worker_short_name(
            'openrelik-worker-strings.tasks.strings',
        ) == 'strings'
        assert spec.worker_short_name(
            'openrelik-worker-plaso.tasks.log2timeline',
        ) == 'log2timeline'
        assert spec.worker_short_name('') == ''

    def test_worker_taxonomy_known_workers(self):
        for name in [
            'extract_archive', 'image_export', 'log2timeline',
            'psort', 'grep', 'strings',
        ]:
            entry = spec.worker_taxonomy(name)
            assert entry is not spec.UNKNOWN_WORKER_DEFAULTS

    def test_worker_taxonomy_unknown_falls_back(self):
        entry = spec.worker_taxonomy('totally_new_worker_xyz')
        assert entry is spec.UNKNOWN_WORKER_DEFAULTS

    def test_map_status_canonical_strings(self):
        assert spec.map_status('success') == 'succeeded'
        assert spec.map_status('FAILED') == 'failed'
        assert spec.map_status('timeout') == 'timed_out'
        assert spec.map_status('running') == 'running'

    def test_map_status_unknown_defaults_pending(self):
        # Keeps the polling loop alive; budget eventually forces TIMED_OUT.
        assert spec.map_status('weird-new-status') == 'pending'
        assert spec.map_status(None) == 'pending'

    def test_build_run_args_required_path(self):
        with pytest.raises(ValueError, match='params\\["path"\\]'):
            spec.build_run_args(
                capability_short_name='strings', params={},
            )

    def test_build_run_args_renders_bool_as_bare_flag(self):
        args = spec.build_run_args(
            capability_short_name='strings',
            params={'path': '/tmp/x', 'ASCII': True, 'UTF16LE': False},
        )
        # True -> bare flag; False -> omitted entirely.
        assert '--ASCII' in args
        assert '--UTF16LE' not in args

    def test_build_run_args_path_is_last_positional(self):
        args = spec.build_run_args(
            capability_short_name='strings',
            params={'path': '/tmp/x'},
        )
        assert args[-1] == '/tmp/x'

    def test_parse_workflow_status_extracts_status(self):
        assert spec.parse_workflow_status(
            '{"status": "success"}',
        ) == 'success'

    def test_parse_workflow_status_missing_key(self):
        assert spec.parse_workflow_status('{}') is None

    def test_output_files_from_workflow_info(self):
        info = {
            'tasks': [
                {'output_files': [{'id': 1}, {'id': 2}]},
                {'output_files': [{'id': 3}]},
            ],
        }
        files = spec.output_files_from_workflow_info(info)
        assert [f['id'] for f in files] == [1, 2, 3]
