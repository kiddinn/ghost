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
"""Analyst hints for a running investigation.

A hint is one line in ``hints.txt`` in the run's session directory.
``ghost --hint`` writes it: at the start of a run, or into
the latest running session for the sketch. The run reads new lines
before planning and at each iteration boundary.

Hints are trusted analyst input (not ``untrusted.mark``ed). They
join the analyst guidance every planning and assessment call sees,
and a hint that arrives mid-run becomes a missing aspect, so the
follow-up planner acts on it while iterations remain.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

HINTS_FILENAME = 'hints.txt'
DECISION_POINT = 'analyst_hint'
_MAX_HINT_CHARS = 500
_MAX_HINTS = 20


def append(session_dir: Path, texts: list[str]) -> list[str]:
    """Append hints to ``session_dir``'s hints file; return them."""
    lines = [
        ' '.join(text.split())[:_MAX_HINT_CHARS] for text in texts
    ]
    lines = [line for line in lines if line]
    if lines:
        with open(Path(session_dir) / HINTS_FILENAME, 'a',
                  encoding='utf-8') as handle:
            handle.writelines(line + '\n' for line in lines)
    return lines


def read(session_dir: Path | None) -> list[str]:
    """Hints in ``session_dir``, in order, without blanks or comments."""
    if session_dir is None:
        return []
    try:
        text = (Path(session_dir) / HINTS_FILENAME).read_text(
            encoding='utf-8')
    except OSError:
        return []
    return [
        line.strip()[:_MAX_HINT_CHARS] for line in text.splitlines()
        if line.strip() and not line.lstrip().startswith('#')
    ][:_MAX_HINTS]


def _build_guidance_summary(guidance: list[dict]) -> str:
    """Compact summary of analyst guidance entries."""
    lines = []
    for entry in guidance:
        response = str(entry.get('response') or '').strip()
        if not response:
            continue
        point = str(entry.get('decision_point') or '').strip()
        if point:
            lines.append('At {0:s}: {1:s}'.format(point, response))
        else:
            lines.append(response)
    return '\n'.join(lines)


def ingest(state: Any, session_dir: Path | None) -> list[str]:
    """Record hints the state has not seen; return the new ones.

    Args:
        state: ``InvestigationState`` or ``GraphState`` (both carry
            ``analyst_guidance`` and ``analyst_guidance_summary``).
        session_dir: The run's session directory.
    """
    seen = {
        record.get('response') for record in state.analyst_guidance
        if record.get('decision_point') == DECISION_POINT
    }
    new = [hint for hint in dict.fromkeys(read(session_dir))
           if hint not in seen]
    if not new:
        return []
    guidance = list(state.analyst_guidance) + [
        {'decision_point': DECISION_POINT, 'question': '',
         'response': hint}
        for hint in new
    ]
    state.analyst_guidance = guidance
    state.analyst_guidance_summary = _build_guidance_summary(guidance)
    logger.info('Read %d analyst hint(s).', len(new))
    return new


def as_trigger(assessment: Any, new_hints: list[str]) -> Any:
    """Keep the run going and put new hints first among missing aspects."""
    if not new_hints:
        return assessment
    return assessment.model_copy(update={
        'is_complete': False,
        'missing_aspects': [
            'Analyst hint: ' + hint for hint in new_hints
        ] + list(assessment.missing_aspects),
    })

