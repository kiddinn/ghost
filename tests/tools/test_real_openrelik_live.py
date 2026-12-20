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
"""Live OpenRelik CLI compatibility tests (Step 11).

Gated by the ``OPENRELIK_LIVE=1`` environment variable. When set,
runs against the actual ``openrelik`` binary on the host and
asserts the parsers + spec mappings still hold. Skipped by default
so CI doesn't depend on a running OpenRelik server.

Run when:
- A new ``openrelik`` CLI version is installed (bump
  ``CLI_VERSION_TESTED`` first, then re-run to confirm the new
  binary still parses).
- A new worker registers on the server (run once to confirm the
  curated taxonomy still covers the manifest, or to discover
  which new workers fall back to defaults).
- Diagnosing flaky behaviour against a real server.

Read-only: NEVER submits jobs, NEVER mutates server state. The
verifier hits ``--version``, ``auth status``, and
``--help`` only.

Usage::

    OPENRELIK_LIVE=1 ~/tsenv/bin/pytest \\
        tests/tools/test_real_openrelik_live.py -v
"""

from __future__ import annotations

import json
import os
import subprocess

import pytest

from ghost_investigator.tools import openrelik_cli_spec as spec


_LIVE = os.environ.get('OPENRELIK_LIVE') == '1'


pytestmark = pytest.mark.skipif(
    not _LIVE,
    reason=(
        'live OpenRelik CLI tests skipped (set OPENRELIK_LIVE=1 to '
        'run against the binary)'
    ),
)


def test_binary_present_and_version_matches_pinned():
    report = spec.verify_compatibility()

    assert report.cli_present, (
        'openrelik binary not found at {0!r}'.format(report.cli_path)
    )
    assert report.version_observed is not None, (
        'could not parse --version output'
    )
    assert not report.version_drift, (
        'CLI version drift: spec.CLI_VERSION_TESTED={0!s} but '
        'binary reports {1!s}. Bump CLI_VERSION_TESTED in '
        'openrelik_cli_spec.py after re-validating parsers '
        'against the new version.'.format(
            report.version_tested, report.version_observed,
        )
    )


def test_auth_active_server():
    """Active auth state is a precondition for the rest."""
    report = spec.verify_compatibility()

    assert report.auth_present, (
        'No active OpenRelik server. Run `openrelik auth login` '
        'and re-run.'
    )
    assert report.active_server, 'auth status returned no URL'


def test_top_level_subcommands_present():
    """The verbs we depend on exist in --help output."""
    report = spec.verify_compatibility()

    assert report.worker_subcommands_present, (
        'CLI --help no longer mentions ``worker`` subcommand'
    )
    assert report.workflow_subcommands_present, (
        'CLI --help no longer mentions ``workflow`` subcommand'
    )


def test_worker_list_parses_through_spec():
    """``worker list --format json`` parses + maps cleanly."""
    cli = spec.CLI_PATH_DEFAULT
    result = subprocess.run(
        [cli] + spec.WORKER_LIST_CMD + spec.JSON_FORMAT_FLAGS,
        capture_output=True, text=True, check=True, timeout=30,
    )
    workers = spec.parse_worker_list(result.stdout)
    assert workers, 'worker list returned an empty manifest'

    untaxonomied = []
    for worker in workers:
        kwargs = spec.worker_to_capability_kwargs(worker)
        assert kwargs['name']
        assert kwargs['category'] in {
            'collection', 'retrieval', 'analysis',
        }
        assert kwargs['output_kind'] in {
            'events', 'file_bytes', 'report', 'structured',
        }
        assert kwargs['cost_class'] in {
            'cheap', 'medium', 'expensive',
        }
        # Surface workers that fall back to defaults so on-call
        # can curate them.
        short = spec.worker_short_name(
            worker[spec.WORKER_KEY_TASK_NAME],
        )
        if short not in spec.WORKER_TAXONOMY:
            untaxonomied.append(short)
    if untaxonomied:
        pytest.fail(
            'These workers fell back to UNKNOWN_WORKER_DEFAULTS '
            '-- add curated entries to WORKER_TAXONOMY in '
            'openrelik_cli_spec.py: {0!s}'.format(untaxonomied),
        )


def test_real_open_relik_tools_discovers_capabilities():
    """End-to-end: RealOpenRelikTools against the live binary."""
    from ghost_investigator.tools.openrelik_tools import (
        RealOpenRelikTools,
    )
    tools = RealOpenRelikTools()
    server = tools.verify_auth()
    assert server

    capabilities = tools.discover_capabilities()
    assert capabilities, 'no capabilities discovered'
    # Every capability has a complete record after the spec maps it.
    for cap in capabilities:
        assert cap.name
        assert cap.category in {
            'collection', 'retrieval', 'analysis',
        }
        assert cap.output_kind in {
            'events', 'file_bytes', 'report', 'structured',
        }
        assert cap.cost_class in {
            'cheap', 'medium', 'expensive',
        }
