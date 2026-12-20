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
"""Interactive investigation session for the ghost CLI."""
from __future__ import annotations

import logging

import click

from ghost_investigator.cli.feedback import (
    _QUIT_COMMANDS,
    _collect_feedback,
)
from ghost_investigator.cli.runner import (
    _build_ts_tools_for_render,
    _dispatch_formats,
)
from ghost_investigator.pipeline import (
    is_save_previous_request,
    run_request,
    save_results_after,
)

logger = logging.getLogger(
    'ghost_investigator.cli'
)


def _run_interactive(
    sketch,
    config_path: str | None,
    progress_callback,
    explain: bool = False,
    human_query_fn=None,
    learn_enabled: bool = True,
    report_formats: tuple[str, ...] = ('story',),
    event_sample_size: int = 20,
    enable_openrelik: bool = False,
    openrelik_folder_id: int | None = None,
    force_path: str | None = None,
    save: bool | None = None,
    case_context: object | None = None,
) -> None:
    """Run an interactive investigation session.

    Each answer reuses the schema from the previous
    investigation and passes prior findings as context so
    the agent avoids re-asking answered questions.

    Args:
        sketch: Authenticated Timesketch sketch.
        config_path: Optional investigator YAML config.
        progress_callback: Optional progress callback.
        explain: Enable audit logging.
        report_formats: ``--report`` selection (typically just
            ``('story',)``; ``--output`` is rejected by main()
            for interactive mode).
        event_sample_size: Per-evidence_ref event cap for
            markdown / json / html.
        save: Override for per-finding view persistence.
    """
    click.echo(
        '\nInteractive investigation session'
        ' — sketch {0:d}'.format(sketch.id),
        err=True,
    )
    click.echo(
        'Type your forensic question and press Enter. '
        'Prefix with \'?\' for a quick-answer (one search, '
        'one sentence). Type \'quit\' to exit.\n',
        err=True,
    )

    ts_tools = _build_ts_tools_for_render(sketch, config_path)
    story_in_formats = 'story' in report_formats
    previous_result = None
    session_count = 0

    while True:
        try:
            raw = click.prompt(
                'Question', prompt_suffix=' > ',
            )
        except (click.exceptions.Abort, EOFError):
            click.echo('\nSession ended.', err=True)
            break

        question = raw.strip()
        if not question:
            continue
        if question.lower() in _QUIT_COMMANDS:
            click.echo('Session ended.', err=True)
            break

        # ``?`` prefix is the per-question quick-answer
        # shorthand; it overrides ``force_path`` for this
        # prompt only.
        per_question_force = force_path
        if question.startswith('?'):
            question = question[1:].lstrip()
            if not question:
                continue
            per_question_force = 'quick'

        if (
            is_save_previous_request(question)
            and previous_result is not None
        ):
            _save_previous_via_formatter(
                sketch, previous_result, config_path,
            )
            continue
        if (
            is_save_previous_request(question)
            and previous_result is None
        ):
            click.echo(
                'No previous investigation to save.',
                err=True,
            )
            continue

        session_count += 1
        click.echo(
            '\n[Session {0:d}] Investigating:'
            ' {1!r}'.format(session_count, question),
            err=True,
        )

        try:
            result = run_request(
                sketch=sketch,
                question=question,
                config_path=config_path,
                previous_result=previous_result,
                progress_callback=progress_callback,
                explain=explain,
                human_query_fn=human_query_fn,
                learn_enabled=learn_enabled,
                enable_openrelik=enable_openrelik,
                openrelik_folder_id=openrelik_folder_id,
                force_path=per_question_force,
                save_artifacts=save,
                case_context=case_context,
            )
        except (
            ValueError, RuntimeError, OSError,
        ) as exception:
            click.echo(
                '\nInvestigation failed:'
                ' {0!s}'.format(exception),
                err=True,
            )
            logger.debug(
                'Investigation error', exc_info=True,
            )
            click.echo(
                'You may continue with another'
                ' question.',
                err=True,
            )
            continue

        _dispatch_formats(
            result,
            report_formats=report_formats,
            sketch=sketch,
            ts_tools=ts_tools,
            path=None,
            event_sample_size=event_sample_size,
        )

        # Offer post-hoc story save only when the user did NOT
        # already select ``story`` (in which case it already
        # ran above) and the result is a full investigation.
        if (
            not story_in_formats
            and not getattr(result, 'artifacts_saved', False)
            and getattr(result, 'report', None) is not None
        ):
            if click.confirm(
                'No Story was saved. Save one now?',
                default=True,
                err=True,
            ):
                _save_previous_via_formatter(
                    sketch, result, config_path,
                )

        _collect_feedback(result)
        previous_result = result


def _save_previous_via_formatter(
    sketch, result, config_path: str | None,
) -> None:
    """Wrap ``save_results_after`` with consistent error output."""
    try:
        save_results_after(
            sketch, result, config_path=config_path,
        )
    except (
        ValueError, RuntimeError, OSError,
    ) as exception:
        click.echo(
            'Failed to save: {0!s}'.format(exception),
            err=True,
        )
