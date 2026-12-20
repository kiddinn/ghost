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
"""Click entry point for the ghost command."""
from __future__ import annotations

import json
import sys

import click

from ghost_investigator import llm_calls
from ghost_investigator.cli import formatters as report_formatters
from ghost_investigator.cli.hitl import _make_human_query_fn
from ghost_investigator.cli.interactive import _run_interactive
from ghost_investigator.cli.runner import _run_single
from ghost_investigator.cli.setup import (
    _build_api_client,
    _make_progress_callback,
    _setup_logging,
)


@click.command(name='ghost')
@click.option(
    '--sketch-id',
    required=True,
    type=int,
    help='Timesketch sketch ID to investigate.',
)
@click.option(
    '--question',
    default=None,
    help=(
        'Forensic investigation question. '
        'Omit to start an interactive session.'
    ),
)
@click.option(
    '--host',
    default=None,
    help=(
        'Timesketch server URL'
        ' (e.g. https://ts.example.com). '
        'Omit to use ~/.timesketchrc.'
    ),
)
@click.option(
    '--username',
    default=None,
    help=(
        'Timesketch username.'
        ' Omit to use ~/.timesketchrc.'
    ),
)
@click.option(
    '--password',
    default=None,
    hide_input=True,
    help=(
        'Timesketch password.'
        ' Omit to use ~/.timesketchrc.'
    ),
)
@click.option(
    '--config',
    'config_path',
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help='Path to the investigator YAML config file.',
)
@click.option(
    '--quiet',
    is_flag=True,
    default=False,
    help=(
        'Suppress progress output'
        ' (results are still printed).'
    ),
)
@click.option(
    '--verbose',
    is_flag=True,
    default=False,
    help='Enable debug logging.',
)
@click.option(
    '--explain',
    is_flag=True,
    default=False,
    help=(
        'Write a JSONL audit log of every agent'
        ' decision to the session cache directory.'
    ),
)
@click.option(
    '--resume',
    is_flag=True,
    default=False,
    help=(
        'Resume the most recent interrupted'
        ' investigation for this sketch.'
    ),
)
@click.option(
    '--hitl/--no-hitl',
    'hitl',
    default=None,
    help=(
        'Enable human-in-the-loop prompts at key'
        ' decision points (post-decomposition,'
        ' post-finding pivots, pre-followup priority).'
        ' Default: on in interactive mode (no --question)'
        ' when stdin is a TTY; off otherwise. Pass'
        ' --no-hitl to override.'
    ),
)
@click.option(
    '--no-learn',
    'no_learn',
    is_flag=True,
    default=False,
    help=(
        'Freeze the forensic memory database for this'
        ' run. Disables cross-case and per-sketch'
        ' learning from findings (sensitive engagements).'
    ),
)
@click.option(
    '--enable-openrelik',
    'enable_openrelik',
    is_flag=True,
    default=False,
    help=(
        'Enable OpenRelik integration for this run.'
        ' Overrides the openrelik.enabled YAML setting.'
        ' Requires an active OpenRelik CLI auth state'
        ' (run `openrelik auth login` first).'
    ),
)
@click.option(
    '--openrelik-folder-id',
    'openrelik_folder_id',
    type=int,
    default=None,
    help=(
        'OpenRelik folder id holding the artefact files for'
        ' this sketch. Overrides the per-sketch'
        ' openrelik.folders YAML mapping. When neither is'
        ' set, the analyst is prompted via HITL at'
        ' investigation start.'
    ),
)
@click.option(
    '--quick/--no-quick',
    'quick',
    default=False,
    help=(
        'Force the quick-answer path, bypassing the'
        ' request classifier. Hard budget: 2 LLM calls,'
        ' 1 query. Mutually exclusive with --full.'
    ),
)
@click.option(
    '--full/--no-full',
    'full',
    default=False,
    help=(
        'Force the full investigation, bypassing the'
        ' request classifier. Mutually exclusive with'
        ' --quick.'
    ),
)
@click.option(
    '--save/--no-save',
    'save',
    default=None,
    help=(
        'Persist artifacts (saved view for the'
        ' underlying query). Default behaviour depends on'
        ' the path: full investigations save by default,'
        ' quick answers are ephemeral by default.'
    ),
)
@click.option(
    '--json-logs',
    is_flag=True,
    default=False,
    help=(
        'Emit log lines as structured JSON instead of'
        ' plain text. Useful for log aggregation.'
    ),
)
@click.option(
    '--report',
    'report_formats',
    multiple=True,
    type=click.Choice(
        report_formatters.names(), case_sensitive=False,
    ),
    default=None,
    help=(
        'Output format(s); repeat to emit multiple.'
        ' Default: story (save to Timesketch).'
        ' Available: story, markdown, json, html.'
    ),
)
@click.option(
    '--event-sample-size',
    type=int,
    default=20,
    show_default=True,
    help=(
        'Events to inline per evidence_ref in markdown / json'
        ' / html reports. 0 disables inlining (counts only).'
    ),
)
@click.option(
    '--json-output',
    is_flag=True,
    default=False,
    help=(
        'DEPRECATED. Equivalent to --report json. Emits the'
        ' full InvestigationResult as JSON on stdout.'
    ),
)
@click.option(
    '--output',
    'output_path',
    default=None,
    type=click.Path(dir_okay=False, writable=True),
    help=(
        'Write the chosen format to PATH instead of stdout.'
        ' Required for --report html. With --report json,'
        ' replaces today\'s --output. Without --report, implies'
        ' --report json (deprecated).'
    ),
)
@click.option(
    '--case-context',
    'case_context_path',
    default=None,
    type=click.Path(exists=True, dir_okay=False),
    help=(
        'Path to a case-context YAML (the analyst tasking:'
        ' incident summary, time anchors, known IOCs). Seeds the'
        ' investigation from your leads. In an interactive'
        ' session, anything omitted is asked at the start. See'
        ' data/case_context.example.yaml.'
    ),
)
@click.option(
    '--record-llm-calls',
    'record_llm_calls',
    default=None,
    type=click.Path(file_okay=False, writable=True),
    help=(
        'Write every LLM call (prompt, response, usage, latency)'
        ' as JSONL to DIR/llm_calls.jsonl, for prompt debugging.'
        ' Prompts contain event text from the sketch.'
    ),
)
@click.option(
    '--hint',
    'hints',
    multiple=True,
    help=(
        'Analyst hint (repeatable). With --question the run starts'
        ' with it; without, it is added to the latest running'
        ' investigation of the sketch, which reads it at its next'
        ' iteration.'
    ),
)
@click.option(
    '--ask',
    'side_question',
    default=None,
    help=(
        'Ask the latest running investigation of the sketch a side'
        ' question ("what are you doing and why?"). One LLM call'
        ' from its last saved state; the run is not changed.'
    ),
)
def main(
    sketch_id: int,
    question: str | None,
    host: str | None,
    username: str | None,
    password: str | None,
    config_path: str | None,
    quiet: bool,
    verbose: bool,
    explain: bool,
    resume: bool,
    hitl: bool | None,
    no_learn: bool,
    enable_openrelik: bool,
    openrelik_folder_id: int | None,
    quick: bool,
    full: bool,
    save: bool | None,
    json_logs: bool,
    report_formats: tuple[str, ...],
    event_sample_size: int,
    json_output: bool,
    output_path: str | None,
    case_context_path: str | None,
    record_llm_calls: str | None,
    hints: tuple[str, ...],
    side_question: str | None,
) -> None:
    """Investigate a Timesketch sketch with AI agents.

    Connects to Timesketch, analyses the available timeline
    data, labels matching events, and creates saved views for
    each finding.  The investigation result is rendered by one
    or more formatters selected via --report; the default is
    "story", which saves a Timesketch Story to the sketch and
    prints just a "Story saved to sketch N: <title>" pointer.
    Use --report markdown / json / html for standalone output
    that does not require Timesketch access to consume.

    When --question is omitted the tool enters interactive
    mode: you can ask follow-up questions one after another
    and each session reuses the schema from the previous
    run.  Type 'quit' to exit.

    \b
    Examples:
      # Single question, credentials from ~/.timesketchrc
      ghost --sketch-id 42 \\
          --question "Were there any lateral movement?"

      # Interactive session with explicit credentials
      ghost --sketch-id 42 \\
          --host https://ts.corp.example.com \\
          --username analyst

      # Non-interactive with custom model config
      ghost --sketch-id 42 \\
          --question "Identify persistence mechanisms." \\
          --config ~/my_investigator_config.yaml
    """
    _setup_logging(verbose, json_logs=json_logs)

    if side_question or (hints and not question):
        _session_command(
            sketch_id, config_path, list(hints), side_question,
            json_output=json_output,
        )
        return

    try:
        api_client = _build_api_client(
            host, username, password,
        )
    except (ValueError, RuntimeError, OSError) as exception:
        click.echo(
            'Error connecting to Timesketch:'
            ' {0!s}'.format(exception),
            err=True,
        )
        sys.exit(1)

    try:
        sketch = api_client.get_sketch(sketch_id)
    except (ValueError, RuntimeError) as exception:
        click.echo(
            'Error fetching sketch {0:d}:'
            ' {1!s}'.format(sketch_id, exception),
            err=True,
        )
        sys.exit(1)

    if quick and full:
        click.echo(
            '--quick and --full are mutually exclusive.',
            err=True,
        )
        sys.exit(2)
    force_path: str | None = (
        'quick' if quick else 'full' if full else None
    )

    progress_callback = _make_progress_callback(quiet)
    # ``hitl is None`` means the operator did not pass --hitl or
    # --no-hitl. Default to on in interactive mode when stdin is a
    # TTY (the analyst is sitting at the prompt and can respond);
    # off otherwise (single-question runs, service mode, pipes).
    if hitl is None:
        hitl = (
            question is None and sys.stdin.isatty()
        )
    human_query_fn = (
        _make_human_query_fn() if hitl else None
    )
    resolved_formats, format_error = _resolve_report_formats(
        report_formats, json_output, output_path,
    )
    if format_error:
        click.echo(format_error, err=True)
        sys.exit(2)

    from ghost_investigator.case_context import (
        interactive_intake,
        load_case_context_dict,
    )
    raw_case = None
    if case_context_path:
        try:
            raw_case = load_case_context_dict(case_context_path)
        except (OSError, ValueError) as exception:
            click.echo(
                'Invalid --case-context file: {0!s}'.format(
                    exception,
                ),
                err=True,
            )
            sys.exit(2)
    # Interactive intake: when a human is reachable, ask for any
    # tasking fields not supplied. No-op (never blocks) when
    # human_query_fn is None -- service mode, pipes, single-question
    # runs. A case with nothing supplied + no human -> empty context.
    case_context = interactive_intake(raw_case, human_query_fn)
    if case_context.is_empty():
        case_context = None

    with llm_calls.recording(record_llm_calls):
        if question:
            _run_single(
                sketch, question,
                config_path, progress_callback,
                explain=explain,
                resume=resume,
                human_query_fn=human_query_fn,
                learn_enabled=not no_learn,
                report_formats=resolved_formats,
                event_sample_size=event_sample_size,
                output_path=output_path,
                enable_openrelik=enable_openrelik,
                openrelik_folder_id=openrelik_folder_id,
                force_path=force_path,
                save=save,
                case_context=case_context,
                hints=list(hints),
            )
        else:
            if any(
                report_formatters.lookup(n).supports_path
                and not report_formatters.lookup(n).requires_sketch
                for n in resolved_formats
            ) and output_path:
                click.echo(
                    '--output is supported in single-question'
                    ' mode only; interactive mode prints to'
                    ' stdout.',
                    err=True,
                )
                sys.exit(2)
            _run_interactive(
                sketch, config_path, progress_callback,
                explain=explain,
                human_query_fn=human_query_fn,
                learn_enabled=not no_learn,
                report_formats=resolved_formats,
                event_sample_size=event_sample_size,
                enable_openrelik=enable_openrelik,
                openrelik_folder_id=openrelik_folder_id,
                force_path=force_path,
                save=save,
                case_context=case_context,
            )


def _session_command(
    sketch_id: int,
    config_path: str | None,
    hints: list[str],
    side_question: str | None,
    json_output: bool = False,
) -> None:
    """Add hints to, or ask about, the sketch's latest running session."""
    from ghost_investigator import config as inv_config
    from ghost_investigator import hints as analyst_hints
    from ghost_investigator import paths
    from ghost_investigator import side_question as side

    config = inv_config.load_config(config_path)
    session = paths.find_latest_session(
        sketch_id, base_dir=config.persistence.session_cache_path,
    )
    if session is None:
        click.echo(
            'No running investigation found for sketch {0:d}.'.format(
                sketch_id),
            err=True,
        )
        sys.exit(1)
    payload: dict = {'session': str(session)}
    if hints:
        payload['hints_added'] = analyst_hints.append(session, hints)
        if not json_output:
            click.echo('Added {0:d} hint(s) to {1!s}.'.format(
                len(payload['hints_added']), session), err=True)
    if side_question:
        lm = inv_config.get_agent_lm(config, 'side_question')
        payload['answer'] = side.answer(session, side_question, lm)
        if not json_output:
            click.echo(payload['answer'])
    if json_output:
        click.echo(json.dumps(payload, indent=2))


def _resolve_report_formats(
    report_formats: tuple[str, ...],
    json_output: bool,
    output_path: str | None,
) -> tuple[tuple[str, ...], str | None]:
    """Resolve --report tuple + deprecation aliases.

    Returns ``(resolved, error)``. ``error`` is None on success
    or a one-line message describing why the combination is
    invalid (caller exits with code 2).

    Resolution rules:
      - No --report given and --json-output set → ('json',)
        with a deprecation warning.
      - No --report given and --output PATH set → ('json',)
        with a deprecation warning (legacy --output-implies-json).
      - No --report given otherwise → ('story',).
      - --report given → use as-is (lower-cased, dedup'd).

    Validation rules:
      - --output PATH + any format with supports_path=False
        (e.g. story alone) → error.
      - --output PATH + multiple path-supporting formats →
        error (ambiguous which gets the path).
      - requires_path format (e.g. html) without --output PATH
        → error.
    """
    formats = tuple(report_formats) if report_formats else ()
    if not formats:
        if json_output or output_path:
            click.echo(
                'warning: --json-output and bare --output'
                ' are deprecated; use --report json instead.',
                err=True,
            )
            formats = ('json',)
        else:
            formats = ('story',)
    else:
        formats = tuple(dict.fromkeys(n.lower() for n in formats))
        if json_output and 'json' not in formats:
            click.echo(
                'warning: --json-output overridden by'
                ' explicit --report flag.',
                err=True,
            )

    if output_path:
        path_supporting = [
            n for n in formats
            if report_formatters.lookup(n).supports_path
        ]
        non_path = [
            n for n in formats
            if not report_formatters.lookup(n).supports_path
        ]
        if non_path and not path_supporting:
            return formats, (
                '--output is not supported by --report '
                '{0!s} (no file output).'.format(
                    ', '.join(non_path),
                )
            )
        if len(path_supporting) > 1:
            return formats, (
                '--output is ambiguous with multiple file-'
                'supporting formats: {0!s}'.format(
                    ', '.join(path_supporting),
                )
            )

    for name in formats:
        fmt = report_formatters.lookup(name)
        if fmt.requires_path and not output_path:
            return formats, (
                '--report {0!s} requires --output PATH.'
                .format(name)
            )

    return formats, None
