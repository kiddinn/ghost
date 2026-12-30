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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Setup helpers for the CLI: logging, connection, progress."""
from __future__ import annotations

import logging

import click


def _setup_logging(
    verbose: bool,
    json_logs: bool = False,
) -> None:
    """Configure logging level for the investigator namespace."""
    from ghost_investigator.logging_config import (
        configure_structured_logging,
    )
    level = logging.DEBUG if verbose else logging.WARNING
    configure_structured_logging(
        level=level, json_output=json_logs,
    )


def _connect_client(
    server: str | None,
    config_path: str | None,
):
    """Create an authenticated Timesketch API client.

    The server comes from ``--server``, then ``TIMESKETCH_SERVER_URL``,
    then ``timesketch.server_url`` in the config. The API key comes
    from ``TIMESKETCH_API_KEY``.

    Returns:
        A ``backends.timesketch.client.Client``.

    Raises:
        ValueError: When the server or API key is missing.
    """
    # pylint: disable=import-outside-toplevel
    import os

    from ghost_investigator.backends.timesketch import sketch as ts_sketch
    from ghost_investigator.config import load_config

    settings = load_config(config_path).timesketch
    server = (server or os.environ.get(ts_sketch.SERVER_ENV)
              or settings.server_url)
    return ts_sketch.connect_client(server, verify=settings.verify_tls)


def _connect(
    sketch_id: str,
    server: str | None,
    config_path: str | None,
):
    """Open the sketch on the Timesketch server.

    The server comes from ``--server``, then ``TIMESKETCH_SERVER_URL``,
    then ``timesketch.server_url`` in the config. The API key comes
    from ``TIMESKETCH_API_KEY``.

    Returns:
        A ``backends.timesketch.Sketch``.

    Raises:
        ValueError: When something needed is missing or malformed.
        base.BackendError: When the server refuses or is unreachable.
    """
    # pylint: disable=import-outside-toplevel
    import os

    from ghost_investigator.backends.timesketch import sketch as ts_sketch
    from ghost_investigator.config import load_config

    settings = load_config(config_path).timesketch
    server = (server or os.environ.get(ts_sketch.SERVER_ENV)
              or settings.server_url)
    return ts_sketch.connect(
        sketch_id, server, ui_url=settings.ui_url,
        verify=settings.verify_tls,
    )


def _make_progress_callback(quiet: bool):
    """Return a progress callback for status lines to stderr.

    Args:
        quiet (bool): If True the callback is a no-op.

    Returns:
        Callable suitable for the progress_callback parameter
        of run_investigation.
    """
    if quiet:
        return

    _SPINNERS = [
        '⠋', '⠙', '⠸', '⠼', '⠴', '⠦',
    ]
    _spinner_state = {'i': 0}

    def _spin() -> str:
        char = _SPINNERS[
            _spinner_state['i'] % len(_SPINNERS)
        ]
        _spinner_state['i'] += 1
        return char

    def _callback(event: str, data: dict) -> None:
        if event == 'schema_discovery_start':
            click.echo(
                '{0:s} Discovering schema…'.format(
                    _spin()),
                err=True,
            )
        elif event == 'schema_fetching_start':
            click.echo(
                '  Fetching field statistics…',
                err=True,
            )
        elif event == 'schema_summary_start':
            click.echo(
                '  {0:s} Summarising schema…'.format(
                    _spin()),
                err=True,
            )
        elif event == 'schema_discovery_done':
            total = data.get('total_events', 0)
            click.echo(
                '  Schema discovered —'
                ' {0:,} events.'.format(total),
                err=True,
            )
        elif event == 'schema_reused':
            click.echo(
                '  Reusing schema from previous'
                ' investigation.',
                err=True,
            )
        elif event == 'decompose_start':
            click.echo(
                '{0:s} Decomposing question into'
                ' sub-questions…'.format(_spin()),
                err=True,
            )
        elif event == 'decompose_done':
            qs = data.get('sub_questions', [])
            click.echo(
                '  {0:d} sub-question(s)'
                ' identified.'.format(len(qs)),
                err=True,
            )
            for idx, q in enumerate(qs, start=1):
                click.echo(
                    '    Q{0:d}. {1!s}'.format(idx, q),
                    err=True,
                )
            reasoning = data.get('reasoning', '')
            if reasoning:
                click.echo(
                    '  Reasoning: {0!s}'.format(
                        reasoning),
                    err=True,
                )
        elif event == 'iteration_start':
            n = data.get('iteration', '?')
            count = data.get('pending_count', '?')
            click.echo(
                '\n{0:s} Iteration {1!s} —'
                ' {2!s} sub-question(s) to'
                ' investigate.'.format(_spin(), n, count),
                err=True,
            )
        elif event == 'sub_question_start':
            q = data.get('question', '')
            click.echo(
                '  {0:s} {1!s}'.format(_spin(), q),
                err=True,
            )
        elif event == 'sub_question_skipped':
            q = data.get('question', '')
            click.echo(
                '  ⏩ Skipped (related query had'
                ' no data): {0!s}'.format(
                    q[:70]),
                err=True,
            )
        elif event == 'platform_context_start':
            platform = data.get('platform', '')
            click.echo(
                '    Getting {0!s} expert'
                ' context…'.format(platform),
                err=True,
            )
        elif event == 'query_crafting_start':
            click.echo(
                '    {0:s} Crafting'
                ' query…'.format(_spin()),
                err=True,
            )
        elif event == 'query_executing_start':
            qtype = data.get('query_type', 'search')
            click.echo(
                '    Executing {0!s}'
                ' query…'.format(qtype),
                err=True,
            )
        elif event == 'memory_learning_start':
            click.echo(
                '    Learning from finding…',
                err=True,
            )
        elif event == 'sketch_context_learning_start':
            click.echo(
                '    Updating sketch context…',
                err=True,
            )
        elif event == 'sub_question_done':
            status = data.get('status', '')
            count = data.get('event_count', 0)
            click.echo(
                '    → {0!s}, {1:d}'
                ' event(s) matched.'.format(status, count),
                err=True,
            )
        elif event == 'fast_path_check':
            total = data.get('total_events', 0)
            if total > 0 and total < 100:
                click.echo(
                    '{0:s} Small sketch ({1:,}'
                    ' events) — trying'
                    ' fast path…'.format(
                        _spin(), total),
                    err=True,
                )
        elif event == 'fast_path_complete':
            conf = data.get('confidence', 0.0)
            click.echo(
                '  Fast path answered the'
                ' question (confidence='
                '{0:.0%}).'.format(conf),
                err=True,
            )
        elif event == 'checkpoint_resumed':
            itr = data.get('iteration', '?')
            fc = data.get('findings', 0)
            click.echo(
                '✅ Resumed from checkpoint:'
                ' iteration {0!s}, {1:d}'
                ' finding(s).'.format(itr, fc),
                err=True,
            )
        elif event == 'correlate_start':
            click.echo(
                '{0:s} Analysing cross-finding'
                ' correlations…'.format(_spin()),
                err=True,
            )
        elif event == 'correlate_done':
            click.echo(
                '  Correlations identified.',
                err=True,
            )
        elif event == 'assess_start':
            click.echo(
                '{0:s} Assessing investigation'
                ' completeness…'.format(_spin()),
                err=True,
            )
        elif event == 'assess_done':
            conf = data.get('confidence', 0.0)
            done = data.get('is_complete', False)
            gaps = data.get('missing_aspects', [])
            click.echo(
                '  Assessment: complete={0!s},'
                ' confidence={1:.0%}'.format(done, conf),
                err=True,
            )
            if gaps and not done:
                click.echo(
                    '  Gaps: {0:s}'.format(
                        ', '.join(gaps[:3])),
                    err=True,
                )
        elif event == 'followup_generating_start':
            click.echo(
                '{0:s} Generating follow-up'
                ' questions…'.format(_spin()),
                err=True,
            )
        elif event == 'followup_generating_done':
            count = data.get('count', 0)
            click.echo(
                '  {0:d} follow-up question(s)'
                ' queued.'.format(count),
                err=True,
            )
        elif event == 'compile_report_start':
            click.echo(
                '\n{0:s} Compiling'
                ' report…'.format(_spin()),
                err=True,
            )
        elif event == 'openrelik_poll_tick':
            elapsed = data.get('elapsed_seconds', 0)
            wait = data.get('wait_seconds', 0)
            pending = data.get('pending_count', 0)
            click.echo(
                '  {0:s} OpenRelik poll: {1:d} pending,'
                ' waiting {2:d}/{3:d}s…'.format(
                    _spin(), pending, elapsed, wait,
                ),
                err=True,
            )
        elif event == 'openrelik_polling_round':
            terminal = data.get('terminal_count', 0)
            total = data.get('job_count', 0)
            click.echo(
                '  OpenRelik poll round complete: '
                '{0:d}/{1:d} jobs terminal.'.format(
                    terminal, total,
                ),
                err=True,
            )
        elif event == 'openrelik_jobs_submitted':
            n = data.get('submitted_count', 0)
            click.echo(
                '  {0:d} OpenRelik job(s) submitted.'.format(n),
                err=True,
            )
        elif event == 'openrelik_submission_failed':
            cap = data.get('capability_name', '?')
            err = data.get('error', '?')
            click.echo(
                '  ⚠ OpenRelik submission failed '
                '({0!s}): {1!s}'.format(cap, err[:120]),
                err=True,
            )
        elif event == 'hitl_auto_default':
            gate = data.get('gate_name', '?')
            click.echo(
                '  ⚠ HITL gate {0!r} auto-defaulted '
                '(re-run with --hitl to be prompted).'
                .format(gate),
                err=True,
            )

    return _callback
