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
"""``json`` formatter -- structured payload with inline events.

Extends ``cli/json_payload._emit_json_result`` by adding inline
events under each ``details[].evidence_refs[]``. Schema delta:

    "evidence_refs": [
      {
        "view_name": ..., "tag": ..., "event_count": ...,
        "query_description": ...,
        "events": [{...}, ...],        // NEW (capped)
        "events_sampled": N,           // NEW (== len(events))
        "re_query_error": null | str   // NEW
      }
    ]

Quick-answer and Action results bypass this enrichment -- they
flow through their existing ``result.to_dict()`` shape, which
has no evidence_refs to enrich.

Module is named ``json_format`` to avoid shadowing the stdlib
``json`` module that the payload builder imports.
"""

from __future__ import annotations

import json
import logging

import click

from ghost_investigator.cli.json_payload import (
    _build_three_section_payload,
)

from .event_fetch import fetch_events_for_ref
from .registry import register

logger = logging.getLogger(__name__)


@register
class JsonFormatter:
    """Structured JSON output with inline event samples."""

    name = 'json'
    description = (
        'Structured JSON payload (three-section + inline '
        'events under each evidence_ref).'
    )
    requires_sketch = False
    requires_ts_tools = True  # for event re-query
    supports_path = True
    requires_path = False

    def accepts(self, result: object) -> bool:
        # Handles all three result kinds; Quick / Action results
        # bypass the three-section enrichment in render().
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
        del sketch
        if hasattr(result, 'to_dict') and getattr(
            result, 'kind', None,
        ) in {'quick_answer', 'action'}:
            payload = result.to_dict()
        else:
            payload = _build_three_section_payload(result)
            _enrich_with_events(
                payload, result, ts_tools, event_sample_size,
            )
        text = json.dumps(payload, default=str, indent=2)
        if path:
            with open(path, 'w', encoding='utf-8') as fh:
                fh.write(text)
                fh.write('\n')
            click.echo(
                'Wrote JSON report to {0!s}'.format(path),
                err=True,
            )
            return
        click.echo(text)


def _enrich_with_events(
    payload: dict,
    result: object,
    ts_tools: object | None,
    sample_size: int,
) -> None:
    """Add ``events`` / ``events_sampled`` / ``re_query_error`` to refs.

    Mutates ``payload['details'][i]['evidence_refs'][j]`` in
    place. When ``ts_tools`` is None, the new fields are still
    emitted (``events: []``, ``events_sampled: 0``,
    ``re_query_error: "no ts_tools available"``) so the JSON
    schema is stable regardless of environment.
    """
    findings = result.findings or []
    details = payload.get('details', [])
    for finding_idx, detail in enumerate(details):
        if finding_idx >= len(findings):
            continue
        finding = findings[finding_idx]
        ref_payloads = detail.get('evidence_refs', [])
        finding_refs = list(finding.evidence_refs or [])
        for ref_idx, ref_payload in enumerate(ref_payloads):
            if ref_idx >= len(finding_refs):
                ref_payload['events'] = []
                ref_payload['events_sampled'] = 0
                ref_payload['re_query_error'] = (
                    'EvidenceRef index mismatch.'
                )
                continue
            ref = finding_refs[ref_idx]
            if ts_tools is None:
                ref_payload['events'] = []
                ref_payload['events_sampled'] = 0
                ref_payload['re_query_error'] = (
                    'No Timesketch tools; events not '
                    'inlined.'
                )
                continue
            events, error = fetch_events_for_ref(
                ts_tools, ref, sample_size,
            )
            ref_payload['events'] = events
            ref_payload['events_sampled'] = len(events)
            ref_payload['re_query_error'] = error
