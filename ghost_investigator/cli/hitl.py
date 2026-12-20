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
"""Human-in-the-loop click prompt callback."""
from __future__ import annotations

import sys

import click


def _make_human_query_fn():
    """Build a click-based human query callback.

    Returns a callable that prompts the analyst on stderr,
    optionally presenting a numbered list of choices, and
    returns the selected text or free-text response.  In
    non-interactive contexts (no TTY) the callback returns
    an empty string immediately so the investigation
    continues autonomously.
    """
    def _ask(
        question_for_analyst: str,
        options: list[str] | None,
    ) -> str:
        if not sys.stdin.isatty():
            return ''
        click.echo('', err=True)
        click.echo(
            '── Analyst input requested '
            '──',
            err=True,
        )
        click.echo(question_for_analyst, err=True)
        if options:
            for idx, choice in enumerate(options, 1):
                click.echo(
                    '  {0:d}. {1!s}'.format(
                        idx, choice,
                    ),
                    err=True,
                )
            click.echo(
                '  0. (skip / continue autonomously)',
                err=True,
            )
            try:
                selection = click.prompt(
                    'Choice',
                    type=int,
                    default=0,
                    show_default=True,
                    err=True,
                )
            except (click.exceptions.Abort, EOFError):
                return ''
            if selection <= 0 or selection > len(options):
                return ''
            return options[selection - 1]
        try:
            return click.prompt(
                'Response',
                default='',
                show_default=False,
                err=True,
            ) or ''
        except (click.exceptions.Abort, EOFError):
            return ''

    return _ask
