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
"""Single-shot investigation runner for the ghost CLI."""
from __future__ import annotations

import logging
import sys

import click

from ghost_investigator.cli import formatters
from ghost_investigator.config import load_config
from ghost_investigator.pipeline import run_request
from ghost_investigator.backends.opensearch.tools import (
    TimesketchTools,
)

logger = logging.getLogger(
    'ghost_investigator.cli'
)


def _run_single(
    sketch,
    question: str,
    config_path: str | None,
    progress_callback,
    explain: bool = False,
    resume: bool = False,
    human_query_fn=None,
    learn_enabled: bool = True,
    report_formats: tuple[str, ...] = ('story',),
    event_sample_size: int = 20,
    output_path: str | None = None,
    enable_openrelik: bool = False,
    openrelik_folder_id: int | None = None,
    force_path: str | None = None,
    save: bool | None = None,
    case_context: object | None = None,
    hints: list[str] | None = None,
) -> None:
    """Run a single investigation and dispatch the result.

    Args:
        sketch: Authenticated Timesketch sketch.
        question: Forensic question to investigate.
        config_path: Optional path to investigator YAML config.
        progress_callback: Optional progress reporting callable.
        explain: Enable audit logging.
        resume: Resume from last checkpoint.
        report_formats: Tuple of selected ``--report`` names.
            The dispatcher calls each in order against the
            result.
        event_sample_size: Per-evidence_ref cap on inlined
            events for markdown / json / html. ``0`` disables.
        output_path: Optional ``--output PATH``; routed to the
            (single) path-supporting formatter in the tuple.
        force_path: ``'quick'`` or ``'full'`` to bypass the
            classifier. ``None`` lets the classifier decide.
        save: Override for per-finding view persistence.
            Orthogonal to ``--report`` -- this controls whether
            the investigation persists labels / saved views to
            Timesketch during execution.
    """
    click.echo(
        'Investigating sketch {0:d}:'
        ' {1!r}'.format(sketch.id, question),
        err=True,
    )
    try:
        result = run_request(
            sketch=sketch,
            question=question,
            config_path=config_path,
            progress_callback=progress_callback,
            explain=explain,
            resume=resume,
            human_query_fn=human_query_fn,
            learn_enabled=learn_enabled,
            enable_openrelik=enable_openrelik,
            openrelik_folder_id=openrelik_folder_id,
            force_path=force_path,
            save_artifacts=save,
            case_context=case_context,
            hints=hints,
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
        sys.exit(1)

    ts_tools = _build_ts_tools_for_render(sketch, config_path)
    _dispatch_formats(
        result,
        report_formats=report_formats,
        sketch=sketch,
        ts_tools=ts_tools,
        path=output_path,
        event_sample_size=event_sample_size,
    )


def _build_ts_tools_for_render(
    sketch,
    config_path: str | None,
) -> TimesketchTools | None:
    """Build a ``TimesketchTools`` for formatter-time use.

    Formatters that re-query Timesketch (markdown / json / html)
    or write a Story (story) need a live ``TimesketchTools``
    handle. Constructed lazily after the investigation so we
    don't carry one through the run-context plumbing.

    Returns None on construction failure -- formatters that
    require it will skip with a stderr warning.
    """
    try:
        config = load_config(config_path)
        return TimesketchTools(
            config=config,
            sketch=sketch,
            save_artifacts=False,
        )
    except (ValueError, RuntimeError, OSError) as exception:
        logger.warning(
            'Could not build TimesketchTools for'
            ' formatter use: %s',
            exception,
        )
        return None


def _dispatch_formats(
    result,
    *,
    report_formats: tuple[str, ...],
    sketch,
    ts_tools: TimesketchTools | None,
    path: str | None,
    event_sample_size: int,
) -> None:
    """Run every selected formatter against the result.

    Skips formatters whose ``accepts`` returns False (e.g.
    markdown on a QuickAnswerResult). The ``path`` is routed to
    whichever single formatter in the tuple supports it -- the
    CLI validation in ``main._resolve_report_formats`` already
    rejected ambiguous / unsupported combinations.
    """
    for name in report_formats:
        fmt = formatters.lookup(name)
        if fmt is None:
            logger.warning(
                'Formatter %r missing from registry; skipping.',
                name,
            )
            continue
        if not fmt.accepts(result):
            logger.debug(
                'Formatter %r opted out via accepts(); '
                'skipping.', name,
            )
            continue
        if fmt.requires_sketch and sketch is None:
            click.echo(
                '{0!r}: no sketch available; skipping.'
                .format(name),
                err=True,
            )
            continue
        if fmt.requires_ts_tools and ts_tools is None:
            click.echo(
                '{0!r}: no Timesketch tools available;'
                ' skipping.'.format(name),
                err=True,
            )
            continue
        try:
            fmt.render(
                result,
                sketch=sketch,
                ts_tools=ts_tools,
                path=path if fmt.supports_path else None,
                event_sample_size=event_sample_size,
            )
        except Exception as exception:  # noqa: BLE001
            # Per-formatter isolation is the whole point of the
            # loop: a bug or missing optional dep (e.g.
            # ImportError from html's plotly/markdown imports,
            # a KeyError in the JSON payload assembly) in one
            # formatter MUST NOT kill the rest. Narrow except
            # tuples leak crashes to the analyst; broad except
            # routes them to stderr and lets the dispatcher
            # continue with the remaining formatters.
            click.echo(
                '{0!r}: render failed: {1!s}'.format(
                    name, exception,
                ),
                err=True,
            )
            logger.debug(
                'Formatter %r render failed', name,
                exc_info=True,
            )
