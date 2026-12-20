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
"""``markdown`` formatter -- standalone three-section markdown.

Emits the same three-section body as the Story content
(``render_three_section_markdown``) plus an "Evidence" subsection
under each finding that inlines a sample of the actual events
via ``event_fetch.fetch_events_for_ref``. The result is a
self-contained markdown report that can be read offline without
Timesketch access.
"""

from __future__ import annotations

import logging

import click

from ghost_investigator.agents.action_agent import (
    ActionResult,
)
from ghost_investigator.agents.reporter import (
    render_three_section_markdown,
)
from ghost_investigator.graph.state import (
    QuickAnswerResult,
)

from .event_fetch import fetch_events_for_ref
from .registry import register

logger = logging.getLogger(__name__)


# Allowlist of event fields to surface in inline tables, ordered
# by display priority. Forensic events have wildly varying schema;
# picking from a fixed allowlist keeps tables predictable and
# avoids dumping 30-column rows. Falls back to ``message`` only
# when no allowlisted field is present.
_PREFERRED_FIELDS: tuple[str, ...] = (
    'datetime',
    'timestamp_desc',
    'computer_name',
    'hostname',
    'username',
    'user',
    'source',
    'source_short',
    'event_id',
    'data_type',
    'process_name',
    'image',
    'parent_image',
    'command_line',
    'message',
)


@register
class MarkdownFormatter:
    """Standalone three-section markdown with inline event tables."""

    name = 'markdown'
    description = (
        'Standalone markdown report with inline event tables.'
    )
    requires_sketch = False
    requires_ts_tools = True
    supports_path = True
    requires_path = False

    def accepts(self, result: object) -> bool:
        if isinstance(
            result, (QuickAnswerResult, ActionResult),
        ):
            return False
        return getattr(result, 'report', None) is not None

    def render(
        self,
        result: object,
        *,
        sketch: object | None = None,
        ts_tools: object | None = None,
        path: str | None = None,
        event_sample_size: int = 20,
    ) -> None:
        del sketch  # not used by markdown
        body = _build_markdown(
            result, ts_tools, event_sample_size,
        )
        if path:
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(body)
                if not body.endswith('\n'):
                    fh.write('\n')
            click.echo(
                'Wrote markdown report to {0!s}'.format(path),
                err=True,
            )
            return
        click.echo(body)


def _build_markdown(
    result: object,
    ts_tools: object | None,
    sample_size: int,
) -> str:
    """Assemble the three-section body + inline evidence tables."""
    body = render_three_section_markdown(
        question=result.question,
        executive_summary=result.report.executive_summary,
        overall_confidence=getattr(
            result.report, 'confidence', 0.0,
        ),
        findings=result.findings or [],
        hypotheses=getattr(result, 'hypotheses', None),
        verification_outcome=getattr(
            result, 'verification_outcome', None,
        ),
        entities=getattr(result, 'entities', None),
        contradictions=getattr(
            result, 'contradictions', None,
        ),
        tampering_signals=getattr(
            result, 'tampering_signals', None,
        ),
        correlation_narrative=getattr(
            result, 'correlation_narrative', '',
        ),
    )

    evidence_block = _build_evidence_block(
        result, ts_tools, sample_size,
    )
    if evidence_block:
        return body.rstrip() + '\n\n' + evidence_block + '\n'
    return body


def _build_evidence_block(
    result: object,
    ts_tools: object | None,
    sample_size: int,
) -> str:
    """Build a ``## Evidence`` section with one table per ref.

    Returns an empty string when there are no findings with
    evidence_refs, or when ``ts_tools`` is None and the caller
    cannot re-query (degraded mode: emit the counts but no
    tables).
    """
    findings = result.findings or []
    if not findings:
        return ''

    lines: list[str] = ['## Evidence', '']
    saw_any_ref = False
    for idx, finding in enumerate(findings, start=1):
        refs = list(finding.evidence_refs or [])
        if not refs:
            continue
        saw_any_ref = True
        lines.append(
            '### Sub-question {0:d}: {1!s}'.format(
                idx, finding.sub_question,
            ),
        )
        lines.append('')
        for ref in refs:
            lines.extend(
                _render_ref_table(ref, ts_tools, sample_size),
            )
            lines.append('')

    if not saw_any_ref:
        return ''
    return '\n'.join(lines).rstrip()


def _render_ref_table(
    ref,
    ts_tools: object | None,
    sample_size: int,
) -> list[str]:
    """Render one ``EvidenceRef`` as a header + markdown table."""
    out: list[str] = []
    out.append(
        '#### {0!s}'.format(
            ref.view_name or '(unnamed view)',
        ),
    )
    out.append(
        '`tag:{0!s}` · {1:d} match(es)'.format(
            ref.tag, ref.event_count,
        ),
    )

    if ts_tools is None:
        out.append('')
        out.append(
            '_No Timesketch tools available; events not '
            'inlined._',
        )
        return out
    if sample_size <= 0:
        out.append('')
        out.append('_Event inlining disabled._')
        return out

    events, error = fetch_events_for_ref(
        ts_tools, ref, sample_size,
    )
    if error:
        out.append('')
        out.append('> ⚠ {0!s}'.format(error))
        return out
    if not events:
        out.append('')
        out.append('_(No events returned by re-query.)_')
        return out

    out.append(
        '_Showing {0:d} of {1:d} match(es)._'.format(
            len(events), ref.event_count,
        ),
    )
    out.append('')
    columns = _select_columns(events)
    out.append(
        '| {0:s} |'.format(' | '.join(columns)),
    )
    out.append(
        '| {0:s} |'.format(
            ' | '.join(['---'] * len(columns)),
        ),
    )
    for event in events:
        cells = [
            _cell(event.get(col, ''))
            for col in columns
        ]
        out.append('| {0:s} |'.format(' | '.join(cells)))
    return out


def _select_columns(events: list[dict]) -> list[str]:
    """Pick allowlisted fields present in at least one event."""
    seen: set[str] = set()
    for event in events:
        seen.update(event.keys())
    picked = [f for f in _PREFERRED_FIELDS if f in seen]
    if picked:
        return picked
    # Fallback when the event shape doesn't match the allowlist:
    # surface a single message-like field so the table isn't
    # empty.
    for fallback in ('message', '_source', '_id'):
        if fallback in seen:
            return [fallback]
    # Last-resort fallback: arbitrary first three keys.
    sample_keys = sorted(seen)[:3]
    return sample_keys or ['(empty)']


def _cell(value: object) -> str:
    """Format one cell, escaping the markdown table separators."""
    if value is None:
        return ''
    text = str(value)
    # Pipe characters break markdown table rendering; backslash-
    # escape. Newlines collapse to single spaces.
    return (
        text.replace('|', '\\|')
        .replace('\n', ' ')
        .replace('\r', '')
    )
