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
"""``story`` formatter -- writes a Timesketch Story (default).

The current Timesketch server has no stories; there the report is
printed as markdown instead.

This is the only formatter whose ``render`` is a side effect on
the sketch rather than text-to-stdout. Output to the analyst is a
single ``Story saved to sketch N: <title>`` line on stderr; the
report body lives inside Timesketch where saved-search references
remain interactive.

Title construction (lifted from the v1 ``pipeline._save_results``):
the first sentence of the executive summary, truncated to
``_STORY_TITLE_MAX_LENGTH`` chars, prefixed with the
``_STORY_TITLE_TEMPLATE``. Story-formatter-specific now that the
story write is no longer the pipeline's concern.
"""

from __future__ import annotations

import logging

import click

from ghost_investigator.agents.action_agent import (
    ActionResult,
)
from ghost_investigator.cli.print import (
    _print_action_result,
    _print_quick_answer,
)
from ghost_investigator.graph.state import (
    QuickAnswerResult,
)

from .registry import register

logger = logging.getLogger(__name__)

_STORY_TITLE_TEMPLATE = 'AI Investigation: {0:s}'
_STORY_TITLE_MAX_LENGTH = 80


@register
class StoryFormatter:
    """Default format: save a Timesketch Story."""

    name = 'story'
    description = (
        'Save the report as a Timesketch Story (default).'
    )
    requires_sketch = True
    requires_ts_tools = True
    supports_path = False
    requires_path = False

    def accepts(self, result: object) -> bool:
        # ``story`` is the default ``--report`` choice, so it has
        # to handle every result kind the dispatcher might see --
        # otherwise quick-answer / action invocations with the
        # default format silently produce no output. The render()
        # body branches on kind: investigation results save a
        # Timesketch Story; quick-answer / action results route
        # to the existing terminal pretty-printers.
        return True

    def render(
        self,
        result: object,
        *,
        sketch: object | None = None,
        ts_tools: object | None = None,
        path: str | None = None,
        event_sample_size: int = 20,
    ) -> None:
        del path  # not applicable here
        # Quick-answer / action results bypass the Story builder
        # (no per-finding evidence to wire into a Story) and go
        # straight to the terminal printers that today's CLI
        # already uses for those kinds.
        if isinstance(result, QuickAnswerResult):
            _print_quick_answer(result)
            return
        if isinstance(result, ActionResult):
            _print_action_result(result)
            return
        if ts_tools is None:
            click.echo(
                'story: no Timesketch tools available;'
                ' skipping story write.',
                err=True,
            )
            return
        if not _server_has_stories(ts_tools):
            # The current Timesketch server has no stories: print the
            # report instead so the default run still shows it.
            click.echo(
                'story: this Timesketch server has no stories;'
                ' printing the report instead (use --report'
                ' markdown/html/json to choose a format).',
                err=True,
            )
            # pylint: disable-next=import-outside-toplevel
            from .markdown import MarkdownFormatter
            MarkdownFormatter().render(
                result, sketch=sketch, ts_tools=ts_tools,
                event_sample_size=event_sample_size,
            )
            return
        sketch_id = getattr(sketch, 'id', None)
        title = _build_story_title(result)
        try:
            ts_tools.save_story(title=title, result=result)
        except (
            ValueError, RuntimeError, OSError, AttributeError,
        ) as exception:
            click.echo(
                'story: failed to save: {0!s}'.format(
                    exception,
                ),
                err=True,
            )
            logger.debug(
                'save_story failed', exc_info=True,
            )
            return
        result.artifacts_saved = True
        if sketch_id is not None:
            click.echo(
                'Story saved to sketch {0!s}: {1!s}'.format(
                    sketch_id, title,
                ),
                err=True,
            )
        else:
            click.echo(
                'Story saved: {0!s}'.format(title),
                err=True,
            )


def _server_has_stories(ts_tools: object) -> bool:
    """Whether the sketch's backend can save a story."""
    backend = getattr(ts_tools, 'backend', None)
    if backend is None:
        return True  # Test doubles and older tools objects.
    return callable(getattr(backend, 'save_story', None))


def _build_story_title(result: object) -> str:
    """Compose the Story title from the executive summary.

    Falls back to the original question when the report or its
    summary is missing (defensive -- the v1 pipeline did the
    same fallback).
    """
    report = getattr(result, 'report', None)
    summary = (
        report.executive_summary
        if report is not None
        else getattr(result, 'question', '') or ''
    )
    first_sentence = summary.split('.')[0].strip()
    if len(first_sentence) > _STORY_TITLE_MAX_LENGTH:
        first_sentence = (
            first_sentence[:_STORY_TITLE_MAX_LENGTH - 1]
            + '…'
        )
    return _STORY_TITLE_TEMPLATE.format(first_sentence)
