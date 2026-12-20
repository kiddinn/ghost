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
"""Answer a side question about a running investigation.

"What are you doing and why?" is answered in one LLM call from the
run's latest saved state (Burr's ``graph_state.db`` in the session
directory), opened read-only. The run itself is never touched.
"""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Any

import dspy

from ghost_investigator import module_factory
from ghost_investigator import untrusted
from ghost_investigator import usage
from ghost_investigator.paths import SESSION_STATE_FILENAME

_TABLE = 'graph_state'
_MAX_FINDINGS = 6
_MAX_PENDING = 6
_MAX_QUERIES = 5
_SUMMARY_CHARS = 300


class AnswerSideQuestion(dspy.Signature):
    """Answer an analyst's question about an investigation in progress.

    Use only the snapshot. Say what the investigation is doing now,
    what it has found and what it plans next, as the question asks.
    Be brief and concrete; if the snapshot does not say, say so.
    """

    snapshot: str = dspy.InputField(
        desc='The investigation state when it last saved.')
    question: str = dspy.InputField()
    answer: str = dspy.OutputField(desc='A few sentences.')


def load_snapshot(session_dir: Path) -> tuple[dict, str, int] | None:
    """Latest saved state, the step that saved it, and its sequence id.

    Returns:
        ``(graph_state dict, step name, sequence id)`` or None when
        nothing has been saved yet.
    """
    db_path = Path(session_dir) / SESSION_STATE_FILENAME
    try:
        connection = sqlite3.connect(
            'file:{0:s}?mode=ro'.format(str(db_path)), uri=True)
    except sqlite3.Error:
        return None
    try:
        row = connection.execute(
            'SELECT state, position, sequence_id FROM {0:s} '
            'ORDER BY created_at DESC, sequence_id DESC LIMIT 1'
            .format(_TABLE)).fetchone()
    except sqlite3.Error:
        return None
    finally:
        connection.close()
    if row is None:
        return None
    state = json.loads(row[0]).get(_TABLE) or {}
    return state, str(row[1] or ''), int(row[2] or 0)


def _short(text: Any) -> str:
    return ' '.join(str(text or '').split())[:_SUMMARY_CHARS]


def snapshot_text(state: dict, step: str) -> str:
    """Render a compact, capped view of a saved investigation state.

    Finding summaries derive from sketch events, so they are marked
    untrusted.
    """
    lines = [
        'Question: {0:s}'.format(_short(state.get('question'))),
        'Iteration: {0:d}; last completed step: {1:s}; complete: {2!s}'
        .format(int(state.get('iteration') or 0), step or '?',
                bool(state.get('is_complete'))),
    ]
    if state.get('analyst_guidance_summary'):
        lines.append('Analyst guidance and hints:\n' + _short(
            state['analyst_guidance_summary']))
    hypotheses = state.get('hypotheses') or []
    if hypotheses:
        lines.append('Hypotheses:')
        lines += [
            '- [{0}] {1}'.format(h.get('outcome', '?'),
                                 _short(h.get('statement')))
            for h in hypotheses[:_MAX_PENDING]
        ]
    findings = state.get('findings') or []
    if findings:
        lines.append('Latest findings ({0:d} in all):'.format(
            len(findings)))
        lines += [
            '- [{0}, {1:.0%}] {2} -> {3}'.format(
                f.get('status', '?'), float(f.get('confidence') or 0),
                _short(f.get('sub_question')),
                untrusted.mark(_short(f.get('evidence_summary'))))
            for f in findings[-_MAX_FINDINGS:]
        ]
    pending = state.get('pending') or []
    if pending:
        lines.append('Next sub-questions:')
        lines += ['- ' + _short(q.get('question'))
                  for q in pending[:_MAX_PENDING]]
    queries = state.get('queries_executed') or []
    if queries:
        lines.append('Latest queries ({0:d} in all):'.format(len(queries)))
        lines += ['- {0}: {1}'.format(_short(q.get('sub_question')),
                                     _short(q.get('rationale')))
                  for q in queries[-_MAX_QUERIES:]]
    return '\n'.join(lines)


def answer(session_dir: Path, question: str, lm: Any) -> str:
    """Answer ``question`` from the session's latest saved state."""
    loaded = load_snapshot(session_dir)
    if loaded is None:
        return 'The investigation has not saved any state yet.'
    state, step, _ = loaded
    with dspy.context(lm=lm), usage.module_call('AnswerSideQuestion'):
        predictor = module_factory.add_untrusted_clause(
            dspy.Predict(AnswerSideQuestion))
        prediction = predictor(
            snapshot=snapshot_text(state, step), question=question)
    return str(prediction.answer)
