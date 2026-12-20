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
"""Pretty-printing helpers for InvestigationResult."""
from __future__ import annotations

import click

from ghost_investigator import untrusted
from ghost_investigator.agents.action_agent import (
    ActionResult,
)
from ghost_investigator.sigs.assessment import (
    HypothesisOutcome,
)
from ghost_investigator.sigs.verification import (
    FindingVerdict,
)


_OUTCOME_LABEL = {
    HypothesisOutcome.PROVED: 'PROVED',
    HypothesisOutcome.DISPROVED: 'DISPROVED',
    HypothesisOutcome.INCONCLUSIVE: 'INCONCLUSIVE',
    HypothesisOutcome.OPEN: 'OPEN',
}


_VERDICT_LABEL = {
    FindingVerdict.GROUNDED: 'GROUNDED',
    FindingVerdict.UNSUPPORTED: 'UNSUPPORTED',
    FindingVerdict.CONTRADICTED: 'CONTRADICTED',
}


def _confidence_band(confidence: float) -> str:
    """Map a 0-1 confidence to a qualitative label."""
    if confidence >= 0.8:
        return 'high'
    if confidence >= 0.5:
        return 'moderate'
    if confidence > 0.0:
        return 'low'
    return 'none'


def _aggregate_confidence_for_result(result) -> float:
    """Compute the orchestrator's overall confidence.

    Mirrors ``hypothesis_tracker.aggregate_outcome`` so the CLI
    stays consistent with the report metadata when a result was
    produced before the renderer cached it.
    """
    hypotheses = getattr(result, 'hypotheses', None) or []
    if not hypotheses:
        return result.report.confidence
    from ghost_investigator.hypothesis_tracker import (
        aggregate_outcome,
    )
    _, confidence = aggregate_outcome(hypotheses)
    return confidence


def _verdict_lookup(result) -> dict:
    """Map sub-question text to verifier verdict (latest round)."""
    verifications = getattr(result, 'verifications', None)
    if not verifications:
        return {}
    final = verifications[-1]
    return {
        v.sub_question: v.verdict
        for v in final.verifications
    }


def _print_overview(result, overall_confidence: float) -> None:
    click.echo('\n## Overview\n')
    click.echo('Question  : {0!s}'.format(result.question))
    click.echo('Sketch    : {0!s}'.format(result.sketch_id))
    if result.assessment:
        click.echo(
            'Complete  : {0!s}   Iterations : {1!s}'.format(
                result.assessment.is_complete,
                result.iterations_used,
            ),
        )
    band = _confidence_band(overall_confidence)
    click.echo(
        'Confidence: {0:.0%} ({1})'.format(
            overall_confidence, band,
        ),
    )
    verifications = getattr(result, 'verifications', None)
    if verifications:
        final = verifications[-1]
        rounds = len(verifications)
        plural = '' if rounds == 1 else 's'
        if final.passed:
            click.echo(
                'Verifier  : passed in {0:d} '
                'round{1:s}'.format(rounds, plural),
            )
        else:
            click.echo(
                'Verifier  : {0:d} unresolved after {1:d} '
                'round{2:s}'.format(
                    len(final.unresolved), rounds, plural,
                ),
            )
    summary = (
        result.report.executive_summary or ''
    ).strip()
    if summary:
        click.echo()
        click.echo(summary)


def _print_investigation(result) -> None:
    click.echo('\n## Investigation\n')
    hypotheses = getattr(result, 'hypotheses', None) or []
    if not hypotheses:
        click.echo(
            '(no hypotheses tracked for this investigation)',
        )
        return
    verdicts = _verdict_lookup(result)
    findings = result.findings or []
    for idx, hyp in enumerate(hypotheses, start=1):
        sub_q = ''
        if hyp.evidence_finding_idx is not None and (
            0 <= hyp.evidence_finding_idx < len(findings)
        ):
            sub_q = findings[
                hyp.evidence_finding_idx
            ].sub_question
        verdict_badge = ''
        verdict = verdicts.get(sub_q)
        if verdict in _VERDICT_LABEL:
            verdict_badge = ' [{0}]'.format(
                _VERDICT_LABEL[verdict],
            )
        outcome_label = _OUTCOME_LABEL.get(
            hyp.outcome, hyp.outcome.value.upper(),
        )
        click.echo(
            'Q{0}: {1}'.format(
                idx,
                sub_q or '(sub-question text missing)',
            ),
        )
        click.echo(
            '  Hypothesis : {0}'.format(hyp.statement.strip()),
        )
        click.echo(
            '  Outcome    : {0}{1} (confidence {2:.0%})'.format(
                outcome_label, verdict_badge, hyp.confidence,
            ),
        )
        if hyp.rationale.strip():
            click.echo(
                '  Rationale  : {0}'.format(
                    hyp.rationale.strip(),
                ),
            )
        click.echo()
    correlation = getattr(result, 'correlation_narrative', '')
    if correlation:
        click.echo('Cross-finding timeline:')
        click.echo(correlation.strip())
        click.echo()


def _print_details(result) -> None:
    click.echo('\n## Details\n')
    findings = result.findings or []
    hypotheses = getattr(result, 'hypotheses', None) or []
    rendered_finding_idxs: set[int] = set()
    queries_by_sq: dict[str, dict] = {}
    for query in result.queries_executed or []:
        sub_q = query.get('sub_question', '')
        if sub_q and sub_q not in queries_by_sq:
            queries_by_sq[sub_q] = query

    if hypotheses:
        for idx, hyp in enumerate(hypotheses, start=1):
            finding_idx = hyp.evidence_finding_idx
            if finding_idx is None or not (
                0 <= finding_idx < len(findings)
            ):
                click.echo(
                    'Q{0}: (no finding recorded)'.format(idx),
                )
                click.echo()
                continue
            rendered_finding_idxs.add(finding_idx)
            _print_finding_block(
                idx, findings[finding_idx], queries_by_sq,
            )

    leftover = [
        (i, f)
        for i, f in enumerate(findings)
        if i not in rendered_finding_idxs
    ]
    if leftover:
        offset_start = (
            len(hypotheses) + 1 if hypotheses else 1
        )
        for offset, (_, finding) in enumerate(
            leftover, start=offset_start,
        ):
            _print_finding_block(
                offset, finding, queries_by_sq,
            )

    if result.report.recommendations:
        click.echo('### Recommendations\n')
        for rec in result.report.recommendations:
            click.echo('  • {0!s}'.format(rec))
        click.echo()

    if result.report.unanswered_aspects:
        click.echo('### Unanswered Aspects\n')
        for aspect in result.report.unanswered_aspects:
            click.echo('  • {0!s}'.format(aspect))
        click.echo()

    guidance = getattr(result, 'analyst_guidance', None)
    if guidance:
        click.echo('### Analyst Guidance (applied)\n')
        for entry in guidance:
            click.echo(
                '  At {0!s}: {1!s}'.format(
                    entry.get('decision_point', 'unknown'),
                    entry.get('question', ''),
                ),
            )
            response = (
                entry.get('response') or '(no response)'
            )
            click.echo(
                '    Response: {0!s}'.format(response),
            )
            if entry.get('error'):
                click.echo(
                    '    Error   : {0!s}'.format(
                        entry['error'],
                    ),
                )
            click.echo()


def _print_finding_block(
    qnum: int,
    finding: object,
    queries_by_sq: dict[str, dict],
) -> None:
    status = (
        finding.status.value
        if hasattr(finding.status, 'value')
        else str(finding.status)
    )
    click.echo(
        'Q{0}: {1!s}'.format(qnum, finding.sub_question),
    )
    click.echo(
        '  Status     : {0:s} (confidence {1:.0%})'.format(
            status.upper(), finding.confidence,
        ),
    )
    summary = untrusted.unmark(finding.evidence_summary or '').strip()
    if summary:
        if len(summary) > 400:
            summary = summary[:400] + '…'
        click.echo(
            '  Evidence   : {0!s}'.format(summary),
        )
    if finding.confidence_explanation:
        click.echo(
            '  Confidence : {0!s}'.format(
                finding.confidence_explanation.strip(),
            ),
        )
    attempted = (
        getattr(finding, 'attempted_queries', None) or []
    )
    if attempted:
        click.echo('  Attempted queries:')
        for entry in attempted[:5]:
            click.echo('    - {0!s}'.format(entry))
    gap = getattr(finding, 'data_gap_notes', '') or ''
    if gap:
        click.echo('  Data gap   : {0!s}'.format(gap))
    gap_reason = getattr(finding, 'data_gap_reason', None)
    if gap_reason is not None and getattr(
        gap_reason, 'value', '',
    ):
        click.echo(
            '  Gap reason : {0!s}'.format(gap_reason.value),
        )
    risk = getattr(finding, 'tampering_risk', None)
    if risk is not None:
        click.echo(
            '  Tampering  : {0:s} — {1:s}'.format(
                risk.kind.value, risk.evidence_summary,
            ),
        )
    query = queries_by_sq.get(finding.sub_question)
    if query and query.get('rationale'):
        click.echo(
            '  Query      : {0!s}'.format(query['rationale']),
        )
    saved_views = [
        ref for ref in finding.evidence_refs
        if ref.view_name and ref.event_count > 0
    ]
    if saved_views:
        click.echo('  Saved searches:')
        for ref in saved_views:
            click.echo(
                '    - {0!s} ({1:d} event(s))'.format(
                    ref.view_name, ref.event_count,
                ),
            )
    click.echo()


def _print_report(result) -> None:
    """Print the three-section investigation report.

    Sections (always in this order):
        ## Overview      Question, complete/iterations,
                         confidence, executive summary.
        ## Investigation One block per hypothesis with
                         outcome, confidence, rationale,
                         and inline verifier verdict.
        ## Details       Per-sub-question evidence with
                         saved-search names, attempted
                         queries, data gaps, recommendations,
                         and analyst guidance.
    """
    sep = '─' * 72
    overall_confidence = _aggregate_confidence_for_result(
        result,
    )
    click.echo('\n{0:s}'.format(sep))
    click.echo('INVESTIGATION REPORT')
    click.echo(sep)
    _print_overview(result, overall_confidence)
    _print_investigation(result)
    _print_details(result)
    click.echo('\n{0:s}\n'.format(sep))


def _print_quick_answer(result) -> None:
    """Print a :class:`QuickAnswerResult` in compact Q/A form."""
    sep = '─' * 72
    click.echo('\n{0:s}'.format(sep))
    click.echo('QUICK ANSWER')
    click.echo(sep)
    click.echo('Q : {0!s}'.format(result.question))
    click.echo('A : {0!s}'.format(result.answer))
    band = _confidence_band(result.confidence)
    click.echo(
        'Confidence : {0:.0%} ({1:s})'.format(
            result.confidence, band,
        ),
    )
    if result.evidence_refs:
        click.echo(
            'Evidence   : {0!s}'.format(
                ', '.join(result.evidence_refs),
            ),
        )
    if result.cached_only:
        click.echo('Source     : cached facts (no query run)')
    elif result.queries_executed:
        q = result.queries_executed[0]
        click.echo(
            'Query      : {0!s}'.format(
                q.get('query_string') or q.get('query_type'),
            ),
        )
    if result.escalation_recommended:
        click.echo(
            'Escalate   : {0!s}'.format(
                result.escalation_reason
                or 'Confidence below threshold; re-run with '
                   '--full for a full investigation.',
            ),
        )
    click.echo('\n{0:s}\n'.format(sep))


def _print_action_result(result: ActionResult) -> None:
    """Print action execution result to the console.

    Args:
        result (ActionResult): The action result to display.
    """
    sep = '=' * 60
    click.echo('\n{0:s}'.format(sep))
    click.echo('ACTION RESULT')
    click.echo(sep)
    click.echo(
        'Command : {0:s}'.format(result.command)
    )
    click.echo(
        'Action  : {0:s}'.format(result.action_type)
    )
    click.echo(
        'Status  : {0:s}'.format(
            'Success' if result.success else 'Failed'
        )
    )
    if result.error:
        click.echo(
            'Error   : {0:s}'.format(result.error)
        )
    click.echo(
        '\n{0:s}'.format(result.description)
    )
    click.echo(
        'Events affected: {0:d}'.format(
            result.events_affected
        )
    )
    click.echo('\n{0:s}\n'.format(sep))
