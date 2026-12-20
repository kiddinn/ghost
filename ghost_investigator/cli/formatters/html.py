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
"""``html`` formatter -- single self-contained HTML report.

Writes a Plotly-powered HTML file with embedded ``plotly.js``
(``include_plotlyjs='inline'``) so the report is fully
self-contained -- no CDN, no companion files. Charts at the top
(per-finding event counts; hypothesis outcome pie), then the
three-section markdown body rendered to HTML, then inline event
tables per ``EvidenceRef``.

A timeline-strip chart is sketched as a TODO -- it'd be easy to
add once findings carry per-finding time_window metadata.
"""

from __future__ import annotations

import html as html_lib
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
from ghost_investigator.sigs.assessment import (
    HypothesisOutcome,
)
from ghost_investigator.sigs.common_models import (
    FindingStatus,
)

from .event_fetch import fetch_events_for_ref
from .registry import register

logger = logging.getLogger(__name__)


_STATUS_COLOR: dict[str, str] = {
    FindingStatus.ANSWERED.value: '#2ca02c',
    FindingStatus.PARTIAL.value: '#ff7f0e',
    FindingStatus.NEGATIVE.value: '#7f7f7f',
    FindingStatus.UNANSWERED.value: '#7f7f7f',
    FindingStatus.INSUFFICIENT_DATA.value: '#bcbd22',
}

_OUTCOME_COLOR: dict[str, str] = {
    HypothesisOutcome.PROVED.value: '#2ca02c',
    HypothesisOutcome.DISPROVED.value: '#d62728',
    HypothesisOutcome.INCONCLUSIVE.value: '#bcbd22',
    HypothesisOutcome.OPEN.value: '#1f77b4',
}


@register
class HtmlFormatter:
    """Self-contained HTML report with Plotly charts."""

    name = 'html'
    description = (
        'Self-contained HTML report with embedded Plotly '
        'charts and inline event tables.'
    )
    requires_sketch = False
    requires_ts_tools = True
    supports_path = True
    requires_path = True  # HTML to stdout is unusable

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
        del sketch
        if not path:
            click.echo(
                'html: --output PATH is required.',
                err=True,
            )
            return
        html = _build_html(
            result, ts_tools, event_sample_size,
        )
        with open(path, 'w', encoding='utf-8') as fh:
            fh.write(html)
        click.echo(
            'Wrote HTML report to {0!s}'.format(path),
            err=True,
        )


def _build_html(
    result: object,
    ts_tools: object | None,
    sample_size: int,
) -> str:
    # Local import so ``plotly`` is only required when ``html``
    # is actually invoked.
    import plotly.graph_objects as go
    import plotly.io as pio
    import markdown as md_lib

    findings = list(result.findings or [])
    hypotheses = list(getattr(result, 'hypotheses', None) or [])

    # ── Chart 1: per-finding event-count bar ────────────────
    bar_chart_html = ''
    if findings:
        labels = [
            'Q{0:d}'.format(i + 1)
            for i in range(len(findings))
        ]
        counts = [
            sum(
                ref.event_count
                for ref in (f.evidence_refs or [])
            )
            for f in findings
        ]
        colors = [
            _STATUS_COLOR.get(
                _status_value(f.status), '#7f7f7f',
            )
            for f in findings
        ]
        hover = [
            f.sub_question for f in findings
        ]
        fig_bar = go.Figure(
            go.Bar(
                x=labels,
                y=counts,
                marker_color=colors,
                hovertext=hover,
                hoverinfo='text+y',
            ),
        )
        fig_bar.update_layout(
            title='Events per sub-question',
            xaxis_title='Sub-question',
            yaxis_title='Total events',
            template='simple_white',
        )
        bar_chart_html = pio.to_html(
            fig_bar,
            full_html=False,
            include_plotlyjs=False,
        )

    # ── Chart 2: hypothesis outcome pie ─────────────────────
    pie_chart_html = ''
    if hypotheses:
        counts: dict[str, int] = {}
        for hyp in hypotheses:
            key = _outcome_value(hyp.outcome)
            counts[key] = counts.get(key, 0) + 1
        labels = list(counts)
        values = [counts[k] for k in labels]
        colors = [
            _OUTCOME_COLOR.get(k, '#7f7f7f')
            for k in labels
        ]
        fig_pie = go.Figure(
            go.Pie(
                labels=labels,
                values=values,
                marker={'colors': colors},
                hole=0.35,
            ),
        )
        fig_pie.update_layout(
            title='Hypothesis outcomes',
            template='simple_white',
        )
        pie_chart_html = pio.to_html(
            fig_pie,
            full_html=False,
            include_plotlyjs=False,
        )

    # ── Body: three-section markdown -> HTML ────────────────
    body_md = render_three_section_markdown(
        question=result.question,
        executive_summary=result.report.executive_summary,
        overall_confidence=getattr(
            result.report, 'confidence', 0.0,
        ),
        findings=findings,
        hypotheses=hypotheses,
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
    body_html = md_lib.markdown(
        body_md,
        extensions=['tables', 'fenced_code'],
    )

    # ── Evidence tables -----------------------------------
    evidence_html = _render_evidence_section(
        findings, ts_tools, sample_size,
    )

    # ── Inline plotly.js once at the top ─────────────────────
    plotly_js = pio.to_html(
        go.Figure(),
        full_html=False,
        include_plotlyjs='inline',
    )
    # ``pio.to_html`` with an empty figure still wraps the
    # included JS inside an empty <div>; strip the empty div so
    # the page only carries the actual script tag.
    plotly_js = plotly_js.split('<div', 1)[0]

    title = html_lib.escape(
        _safe_title(result),
    )
    charts_block = (
        bar_chart_html + pie_chart_html
        if (bar_chart_html or pie_chart_html)
        else ''
    )
    return _HTML_SHELL.format(
        title=title,
        plotly_js=plotly_js,
        charts=charts_block,
        body=body_html,
        evidence=evidence_html,
    )


def _render_evidence_section(
    findings,
    ts_tools,
    sample_size: int,
) -> str:
    """Build the per-finding evidence section with HTML tables."""
    if not findings:
        return ''
    parts = ['<h2>Evidence</h2>']
    saw_any_ref = False
    for idx, finding in enumerate(findings, start=1):
        refs = list(finding.evidence_refs or [])
        if not refs:
            continue
        saw_any_ref = True
        parts.append(
            '<h3>Sub-question {0:d}: {1:s}</h3>'.format(
                idx,
                html_lib.escape(finding.sub_question),
            ),
        )
        for ref in refs:
            parts.append(
                _render_ref_block(
                    ref, ts_tools, sample_size,
                ),
            )
    if not saw_any_ref:
        return ''
    return '\n'.join(parts)


def _render_ref_block(
    ref, ts_tools, sample_size: int,
) -> str:
    """Render one EvidenceRef as a heading + table."""
    header = (
        '<h4>{0:s}</h4>'
        '<p><code>tag:{1:s}</code> · {2:d} match(es)</p>'
    ).format(
        html_lib.escape(ref.view_name or '(unnamed view)'),
        html_lib.escape(ref.tag),
        ref.event_count,
    )
    if ts_tools is None:
        return header + (
            '<p><em>No Timesketch tools available;'
            ' events not inlined.</em></p>'
        )
    if sample_size <= 0:
        return header + (
            '<p><em>Event inlining disabled.</em></p>'
        )
    events, error = fetch_events_for_ref(
        ts_tools, ref, sample_size,
    )
    if error:
        return header + (
            '<p>⚠ {0:s}</p>'.format(html_lib.escape(error))
        )
    if not events:
        return header + (
            '<p><em>(No events returned by re-query.)</em></p>'
        )
    columns = _select_columns(events)
    rows = ['<tr>'] + [
        '<th>{0:s}</th>'.format(html_lib.escape(c))
        for c in columns
    ] + ['</tr>']
    body_rows = []
    for event in events:
        cells = [
            '<td>{0:s}</td>'.format(
                html_lib.escape(str(event.get(c, '')))
                .replace('\n', '<br>'),
            )
            for c in columns
        ]
        body_rows.append('<tr>{0:s}</tr>'.format(''.join(cells)))
    sample_note = (
        '<p><em>Showing {0:d} of {1:d} match(es).</em></p>'
    ).format(len(events), ref.event_count)
    table_html = (
        '<table>'
        '<thead>{0:s}</thead>'
        '<tbody>{1:s}</tbody>'
        '</table>'
    ).format(''.join(rows), ''.join(body_rows))
    return header + sample_note + table_html


def _select_columns(events: list[dict]) -> list[str]:
    """Pick the same allowlist used by the markdown formatter."""
    # Local import to avoid a circular dependency on .markdown
    # (which imports from this package).
    from .markdown import _PREFERRED_FIELDS
    seen: set[str] = set()
    for event in events:
        seen.update(event.keys())
    picked = [f for f in _PREFERRED_FIELDS if f in seen]
    if picked:
        return picked
    for fallback in ('message', '_source', '_id'):
        if fallback in seen:
            return [fallback]
    return sorted(seen)[:3] or ['(empty)']


def _status_value(status: object) -> str:
    return status.value if hasattr(status, 'value') else str(status)


def _outcome_value(outcome: object) -> str:
    return outcome.value if hasattr(outcome, 'value') else str(outcome)


def _safe_title(result: object) -> str:
    return (
        getattr(result, 'question', None)
        or 'Investigation report'
    )


# TODO: timeline-strip chart -- emit when findings gain
# per-finding time_window metadata (start/end). Skeleton:
#   fig_tl = go.Figure(
#       go.Bar(x=durations, y=labels, base=starts,
#              orientation='h'),
#   )


_HTML_SHELL = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{title}</title>
<style>
  body {{ font-family: -apple-system, BlinkMacSystemFont,
          'Segoe UI', Roboto, sans-serif;
          max-width: 1080px; margin: 2rem auto;
          padding: 0 1rem; line-height: 1.5;
          color: #1f2933; }}
  h1, h2, h3, h4 {{ color: #102a43; margin-top: 1.6em; }}
  code {{ background: #f0f4f8; padding: 0.1em 0.3em;
          border-radius: 3px; font-size: 0.9em; }}
  table {{ border-collapse: collapse; width: 100%;
           margin: 0.8em 0; font-size: 0.85em; }}
  th, td {{ border: 1px solid #d9e2ec; padding: 0.4em 0.6em;
            text-align: left; vertical-align: top; }}
  th {{ background: #f0f4f8; }}
  blockquote {{ border-left: 4px solid #d9e2ec;
                margin: 1em 0; padding: 0.2em 0.8em;
                color: #486581; }}
  .chart {{ margin: 1.5em 0; }}
</style>
{plotly_js}
</head>
<body>
<h1>{title}</h1>
<div class="charts">{charts}</div>
{body}
{evidence}
</body>
</html>
"""
