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
"""Post-investigation feedback prompt for interactive sessions."""
from __future__ import annotations

import click


_QUIT_COMMANDS = frozenset({'quit', 'exit', 'q', ':q'})
_FEEDBACK_CHOICES = {'g': 'good', 'p': 'partial', 'b': 'bad'}


def _collect_feedback(result) -> None:
    """Prompt the user to rate the investigation and store it.

    Writes a single JSONL record to the feedback file in the
    user data directory.  Skipped silently on any error or
    if the user chooses to skip.

    Args:
        result: InvestigationResult to rate.
    """
    import datetime
    import json

    from ghost_investigator.paths import feedback_path

    try:
        raw = click.prompt(
            'Rate this investigation '
            '(g)ood / (p)artial / (b)ad / (s)kip',
            default='s',
            show_default=False,
            err=True,
        )
    except (click.exceptions.Abort, EOFError):
        return

    choice = raw.strip().lower()[:1]
    rating = _FEEDBACK_CHOICES.get(choice)
    if rating is None:
        return

    record = {
        'timestamp': (
            datetime.datetime.now(
                tz=datetime.timezone.utc
            ).isoformat()
        ),
        'sketch_id': result.sketch_id,
        'question': result.question,
        'is_complete': (
            result.assessment.is_complete
            if result.assessment
            else False
        ),
        'confidence': (
            result.assessment.confidence
            if result.assessment
            else 0.0
        ),
        'findings_count': len(result.findings),
        'iterations_used': result.iterations_used,
        'user_rating': rating,
    }

    try:
        path = feedback_path()
        with open(
            path, 'a', encoding='utf-8',
        ) as fh:
            fh.write(json.dumps(record, default=str))
            fh.write('\n')
    except OSError:
        pass
