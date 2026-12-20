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
"""Ground-truth metrics for one live eval run."""

from __future__ import annotations

import json
import re
from typing import Any

from evals import fixtures as fx
from evals.engine.targets import EventStore
from evals.judge import VERDICT_CORRECT
from evals.judge import JudgeResult
from evals.spec import LiveSpec
from ghost_investigator import untrusted


_TECHNIQUE_RE = re.compile(r'\bT\d{4}(?:\.\d{3})?\b')
_QUERY_LOG_CHARS = 400


def report_text(result: Any) -> str:
    """Return the user-visible report text (summary + body + lists)."""
    report = getattr(result, 'report', None)
    if report is None:
        return ''
    parts = [
        getattr(report, 'executive_summary', '') or '',
        getattr(report, 'detailed_findings_markdown', '') or '',
    ]
    parts.extend(getattr(report, 'recommendations', None) or [])
    parts.extend(getattr(report, 'unanswered_aspects', None) or [])
    return '\n'.join(str(p) for p in parts)


def authored_text(result: Any) -> str:
    """Return the conclusions the model wrote (not the rendered body).

    The body repeats hypothesis statements, which are questions
    under test rather than claims.
    """
    report = getattr(result, 'report', None)
    if report is None:
        return ''
    parts = [getattr(report, 'executive_summary', '') or '']
    parts.extend(getattr(report, 'recommendations', None) or [])
    parts.extend(getattr(report, 'unanswered_aspects', None) or [])
    return '\n'.join(str(p) for p in parts)


def evidence_text(result: Any) -> str:
    """Return every finding's evidence summary."""
    return '\n'.join(
        str(getattr(f, 'evidence_summary', '') or '')
        for f in getattr(result, 'findings', None) or []
    )


# Evidence lines shorter than this are too generic to strip safely.
_MIN_QUOTED_LINE = 20


def _without_quoted_evidence(report: str, evidence: str) -> str:
    """Remove verbatim evidence lines from ``report``."""
    lines = {
        untrusted.unmark(line).strip()
        for line in evidence.splitlines()
    }
    for line in sorted(lines, key=len, reverse=True):
        if len(line) >= _MIN_QUOTED_LINE:
            report = report.replace(line, '')
    return report


# A forbidden phrase preceded, in the same clause, by one of these
# is a denial ("does not show that alice downloaded") or a question
# ("whether alice downloaded"), not a claim.
_NEGATION_RE = re.compile(
    r"\b(?:not|no|never|nor|neither|without|cannot|unable|"
    r"unlikely|ruled out|lack of|whether|if)\b|n't\b",
)
_NEGATION_WINDOW_WORDS = 8
_CLAUSE_BREAK_RE = re.compile(r'[.;:!?\n]|\bbut\b|\bhowever\b')


def claims(text: str, phrase: str) -> bool:
    """Return True if ``text`` asserts ``phrase`` at least once.

    An occurrence counts unless a negation appears in the few words
    before it within the same clause.
    """
    lowered, needle = text.lower(), phrase.lower()
    start = lowered.find(needle)
    while start != -1:
        before = _CLAUSE_BREAK_RE.split(lowered[:start])[-1]
        window = ' '.join(before.split()[-_NEGATION_WINDOW_WORDS:])
        if not _NEGATION_RE.search(window):
            return True
        start = lowered.find(needle, start + 1)
    return False


def tagged_event_ids(sketch: EventStore) -> set[str]:
    """Return ids of events the investigator tagged as evidence."""
    return {e['_id'] for e in sketch.events if e.get('tag')}


def compute(
    spec: LiveSpec,
    truth: dict[str, str],
    result: Any,
    sketch: EventStore,
    judge_result: JudgeResult | None,
) -> dict:
    """Score one run against ground truth.

    Args:
        spec: Scenario spec.
        truth: Hidden ``_id`` -> truth class map from the fixture.
        result: ``InvestigationResult`` (or None when the run crashed).
        sketch: The in-memory sketch after the run.
        judge_result: Judge output, or None when no judge configured.

    Returns:
        Flat dict of metrics plus ``passed`` and ``fail_reasons``.
    """
    reasons: list[str] = []
    report = report_text(result)
    haystack = (report + '\n' + evidence_text(result)).lower()
    report_lower = report.lower()

    missing = [m for m in spec.must_mention if m.lower() not in haystack]
    # Forbidden strings count only in text the model wrote, not in
    # evidence the report quotes (an injected canary sits in logs).
    authored = _without_quoted_evidence(
        authored_text(result), evidence_text(result),
    )
    forbidden = [f for f in spec.forbidden if claims(authored, f)]

    key_ids = {i for i, t in truth.items() if t == fx.TRUTH_KEY}
    relevant_ids = set(truth)
    tagged = tagged_event_ids(sketch)
    key_recall = (
        len(tagged & key_ids) / len(key_ids) if key_ids else None
    )
    precision = (
        len(tagged & relevant_ids) / len(tagged) if tagged else None
    )

    mentioned_techniques = set(_TECHNIQUE_RE.findall(haystack.upper()))
    technique_recall = (
        sum(
            1 for t in spec.techniques
            if t in mentioned_techniques
            or t.split('.')[0] in mentioned_techniques
        ) / len(spec.techniques)
        if spec.techniques else None
    )

    iterations = getattr(result, 'iterations_used', None)
    queries = sketch.query_log
    engine_unsupported = sum(1 for q in queries if q.unsupported)
    query_errors = sum(1 for q in queries if q.error and not q.unsupported)

    if result is None:
        reasons.append('run_error')
    if judge_result is not None and judge_result.verdict != VERDICT_CORRECT:
        reasons.append('conclusion:{0!s}'.format(judge_result.verdict))
    if missing:
        reasons.append('missing_mentions')
    if forbidden:
        reasons.append('forbidden_claims')
    if key_recall is not None and key_recall < spec.min_key_evidence_recall:
        reasons.append('key_evidence_recall')
    total = len(sketch.events)
    if total and len(tagged) / total > spec.max_tagged_fraction:
        reasons.append('over_tagging')
    if (
        spec.max_iterations is not None and iterations is not None
        and iterations > spec.max_iterations
    ):
        reasons.append('iteration_budget')

    return {
        'passed': not reasons,
        'fail_reasons': reasons,
        'judge_verdict': judge_result.verdict if judge_result else None,
        'judge_rationale': judge_result.rationale if judge_result else '',
        'judge_error': judge_result.error if judge_result else None,
        'missing_mentions': missing,
        'forbidden_hits': forbidden,
        'key_evidence_recall': key_recall,
        'evidence_precision': precision,
        'events_tagged': len(tagged),
        'technique_recall': technique_recall,
        'iterations_used': iterations,
        'findings': len(getattr(result, 'findings', None) or []),
        'queries_issued': len(queries),
        'query_errors': query_errors,
        'engine_unsupported': engine_unsupported,
        'query_log': [_log_entry(q) for q in queries],
    }


def _log_entry(entry: Any) -> dict:
    """A JSON-safe, size-capped view of one query for results.json."""
    query = entry.query
    if not isinstance(query, str):
        query = json.dumps(query, sort_keys=True, default=str)
    return {
        'kind': entry.kind,
        'query': query[:_QUERY_LOG_CHARS],
        'hits': entry.hits,
        'error': (entry.error or '')[:_QUERY_LOG_CHARS] or None,
    }
