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
"""Three-section JSON output for the ghost CLI."""
from __future__ import annotations

import json

import click

from ghost_investigator import untrusted
from ghost_investigator.cli.print import _verdict_lookup



def _usage_dict(result: object) -> dict:
    """Token/cost accounting, empty for results without it."""
    usage = getattr(result, 'usage', None)
    return usage.model_dump() if usage is not None else {}

def _emit_json_result(
    result,
    output_path: str | None,
) -> None:
    """Serialise an InvestigationResult as three-section JSON.

    Schema (top-level):
        {
          "sketch_id": int,
          "is_complete": bool,
          "iterations_used": int,
          "usage": {"total": {...}, "by_node": {...},
                    "by_signature": {...}, "by_model": {...}},
          "overview": {
            "question": str,
            "executive_summary": str,
            "overall_confidence": float,
            "overall_outcome": str  # proved/disproved/inconclusive/open
          },
          "investigation": [
            {
              "sub_question": str,
              "hypothesis": str,
              "outcome": str,
              "confidence": float,
              "rationale": str,
              "verifier_verdict": str | null,
              "evidence_finding_idx": int | null
            },
            ...
          ],
          "details": [
            {
              "sub_question": str,
              "status": str,
              "confidence": float,
              "evidence_summary": str,
              "attempted_queries": [str, ...],
              "data_gap_notes": str,
              "data_gap_reason": str,
              "evidence_refs": [{view_name, tag, event_count}, ...],
              "tampering_risk": {kind, evidence_summary} | null
            },
            ...
          ],
          "recommendations": [str, ...],
          "unanswered_aspects": [str, ...],
          "report": {executive_summary, recommendations, ...,
                     detailed_findings_markdown}
        }

    Writes to ``output_path`` when provided, otherwise
    prints to stdout. Progress messages are routed to stderr
    so the stdout stream stays clean for the Claude Code
    skill.

    Args:
        result: InvestigationResult to serialise.
        output_path (str | None): Filesystem path to write
            the JSON to, or None to emit on stdout.
    """
    # Quick-answer and action results carry their own ``to_dict``
    # discriminator; only the investigation result needs the
    # three-section assembly below.
    if hasattr(result, 'to_dict') and getattr(
        result, 'kind', None,
    ) in {'quick_answer', 'action'}:
        payload = result.to_dict()
    else:
        payload = _build_three_section_payload(result)
    text = json.dumps(payload, default=str, indent=2)
    if output_path:
        with open(output_path, 'w', encoding='utf-8') as fh:
            fh.write(text)
            fh.write('\n')
        click.echo(
            'Wrote investigation result to {0!s}'.format(
                output_path,
            ),
            err=True,
        )
        return
    click.echo(text)


def _build_three_section_payload(result) -> dict:
    """Assemble the new three-section JSON schema.

    Computes the deterministic aggregate outcome inline so the
    JSON consumer doesn't have to walk the hypothesis list
    itself.
    """
    from ghost_investigator.hypothesis_tracker import (
        aggregate_outcome,
    )

    findings = result.findings or []
    hypotheses = getattr(result, 'hypotheses', None) or []
    overall_outcome, overall_confidence = aggregate_outcome(
        hypotheses,
    )
    verdicts = _verdict_lookup(result)

    investigation = []
    rendered_finding_idxs: set[int] = set()
    for hyp in hypotheses:
        sub_q = ''
        if hyp.evidence_finding_idx is not None and (
            0 <= hyp.evidence_finding_idx < len(findings)
        ):
            sub_q = findings[
                hyp.evidence_finding_idx
            ].sub_question
            rendered_finding_idxs.add(
                hyp.evidence_finding_idx,
            )
        verdict = verdicts.get(sub_q)
        verdict_value = (
            verdict.value if verdict is not None else None
        )
        investigation.append({
            'sub_question': sub_q,
            'hypothesis': hyp.statement,
            'outcome': hyp.outcome.value,
            'confidence': hyp.confidence,
            'rationale': hyp.rationale,
            'verifier_verdict': verdict_value,
            'evidence_finding_idx': (
                hyp.evidence_finding_idx
            ),
        })

    details = []
    for idx, finding in enumerate(findings):
        details.append(_finding_to_details_dict(finding, idx))

    payload = {
        'sketch_id': result.sketch_id,
        'is_complete': (
            result.assessment.is_complete
            if result.assessment is not None
            else False
        ),
        'iterations_used': result.iterations_used,
        'usage': _usage_dict(result),
        'overview': {
            'question': result.question,
            'executive_summary': (
                result.report.executive_summary
            ),
            'answer': getattr(result.report, 'answer', ''),
            'answer_confidence': getattr(
                result.report, 'answer_confidence', None,
            ),
            'answer_citations': list(
                getattr(result.report, 'answer_citations', []) or [],
            ),
            'answer_downgrade_reason': getattr(
                result.report, 'answer_downgrade_reason', '',
            ),
            'overall_confidence': overall_confidence,
            'overall_outcome': overall_outcome.value,
        },
        'investigation': investigation,
        'details': details,
        'recommendations': list(
            result.report.recommendations or [],
        ),
        'unanswered_aspects': list(
            result.report.unanswered_aspects or [],
        ),
        'report': result.report.model_dump(),
    }
    if result.correlation_narrative:
        payload['correlation_narrative'] = (
            result.correlation_narrative
        )
    return payload


def _finding_to_details_dict(
    finding, finding_idx: int,
) -> dict:
    status = (
        finding.status.value
        if hasattr(finding.status, 'value')
        else str(finding.status)
    )
    risk = getattr(finding, 'tampering_risk', None)
    risk_dict = None
    if risk is not None:
        risk_dict = {
            'kind': risk.kind.value,
            'evidence_summary': risk.evidence_summary,
            'detector': risk.detector,
            'confidence': risk.confidence,
        }
    gap_reason = getattr(finding, 'data_gap_reason', None)
    return {
        'sub_question_idx': finding_idx,
        'sub_question': finding.sub_question,
        'status': status,
        'confidence': finding.confidence,
        'confidence_explanation': (
            finding.confidence_explanation or ''
        ),
        'evidence_summary': untrusted.unmark(finding.evidence_summary),
        'attempted_queries': list(
            finding.attempted_queries or [],
        ),
        'data_gap_notes': finding.data_gap_notes or '',
        'data_gap_reason': (
            gap_reason.value
            if gap_reason is not None
            else ''
        ),
        'evidence_refs': [
            {
                'view_name': ref.view_name,
                'tag': ref.tag,
                'event_count': ref.event_count,
                'query_description': (
                    ref.query_description
                ),
            }
            for ref in finding.evidence_refs
        ],
        'tampering_risk': risk_dict,
    }
