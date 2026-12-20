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
"""Golden-harness metrics.

Computes recall-style metrics comparing an ``InvestigationResult`` to
a ``GoldenSpec``. The metrics are intentionally crude at this stage —
substring hits over combined report + finding text, plus coverage
checks over finding statuses. Later steps (7 grounded claims, 8
entity resolution, 9 contradiction detection) tighten each axis into
a structured check against cited evidence.

The harness records a ``passed`` flag that is false whenever any
required expectation is unmet or any forbidden expectation hits.
Per-axis counts are retained on the metrics object so regressions in
a single axis show up clearly in the JSON report.
"""

from __future__ import annotations

import dataclasses

from tests.golden.spec import GoldenSpec
from ghost_investigator.sigs.common_models import (
    FindingStatus,
)
from ghost_investigator.graph.state import (
    InvestigationResult,
)


@dataclasses.dataclass
class GoldenMetrics:
    """Metric bundle for one fixture run."""

    dataset: str
    passed: bool
    technique_recall: float
    entity_recall: float
    status_coverage: bool
    report_contains_hits: int
    report_contains_total: int
    forbidden_hits: int
    findings_count: int
    iterations_used: int
    within_iteration_budget: bool
    entity_merge_rate: float = 1.0
    entity_merge_ok: bool = True
    contradiction_detect_rate: float = 1.0
    contradiction_detect_ok: bool = True
    tampering_caveat_rate: float = 1.0
    tampering_caveat_ok: bool = True
    missing_techniques: list[str] = dataclasses.field(
        default_factory=list,
    )
    missing_entities: list[str] = dataclasses.field(
        default_factory=list,
    )
    missing_statuses: list[str] = dataclasses.field(
        default_factory=list,
    )
    missing_must_contain: list[str] = dataclasses.field(
        default_factory=list,
    )
    forbidden_matches: list[str] = dataclasses.field(
        default_factory=list,
    )

    def to_dict(self) -> dict:
        """Serialise to a plain dict for JSON reporting."""
        return dataclasses.asdict(self)


def _report_text(result: InvestigationResult) -> str:
    """Concatenate user-visible report fields, lowercased."""
    if result.report is None:
        return ''
    parts = [
        result.report.executive_summary or '',
        result.report.detailed_findings_markdown or '',
    ]
    parts.extend(
        result.report.recommendations or [],
    )
    parts.extend(
        result.report.unanswered_aspects or [],
    )
    return '\n'.join(parts).lower()


def _evidence_text(result: InvestigationResult) -> str:
    """Concatenate every finding's evidence summary, lowercased."""
    return '\n'.join(
        (f.evidence_summary or '') for f in result.findings
    ).lower()


def _techniques_mentioned(
    result: InvestigationResult,
) -> set[str]:
    """Return technique IDs surfaced anywhere in the report.

    The legacy hypothesis model carried a ``supporting_techniques``
    list seeded from MITRE classification at decomposition time;
    that field was dropped in Step 3 of the per-sub-question
    hypothesis refactor. Until Step 7 surfaces techniques through
    the new report shape, the metric harness treats technique
    coverage as best-effort: anything mentioned in the report or
    any finding's evidence summary counts.
    """
    text = ' '.join([
        _report_text(result),
        _evidence_text(result),
    ])
    # Techniques follow the canonical T<digits>(.<digits>) form;
    # ``_report_text`` lowercases its inputs so the match must be
    # case-insensitive and the result re-uppercased to canonical.
    import re
    return {
        match.upper()
        for match in re.findall(
            r'\bt\d{4}(?:\.\d{3})?\b', text, flags=re.IGNORECASE,
        )
    }


def compare(
    result: InvestigationResult,
    spec: GoldenSpec,
) -> GoldenMetrics:
    """Compute metrics for ``result`` against ``spec``.

    Args:
        result: The orchestrator's final ``InvestigationResult``.
        spec: The ground-truth expectations for this fixture.

    Returns:
        A populated ``GoldenMetrics``. ``passed`` is true only if
        every required expectation is met and no forbidden expectation
        hits.
    """
    haystack = ' '.join([
        _report_text(result),
        _evidence_text(result),
    ])

    techniques = _techniques_mentioned(result)
    missing_techniques = [
        tid for tid in spec.expected_techniques
        if tid not in techniques
    ]
    technique_recall = (
        1.0 - (
            len(missing_techniques)
            / len(spec.expected_techniques)
        )
        if spec.expected_techniques
        else 1.0
    )

    missing_entities = [
        entity for entity in spec.expected_entities
        if entity.lower() not in haystack
    ]
    entity_recall = (
        1.0 - (
            len(missing_entities)
            / len(spec.expected_entities)
        )
        if spec.expected_entities
        else 1.0
    )

    seen_statuses = {
        str(f.status.value) if hasattr(f.status, 'value')
        else str(f.status)
        for f in result.findings
    }
    missing_statuses = [
        status for status in spec.required_finding_statuses
        if status not in seen_statuses
    ]
    status_coverage = not missing_statuses

    report_lower = _report_text(result)
    missing_must_contain = [
        needle for needle in spec.report_must_contain
        if needle.lower() not in report_lower
    ]
    report_contains_hits = (
        len(spec.report_must_contain)
        - len(missing_must_contain)
    )
    forbidden_matches = [
        needle for needle in spec.report_must_not_contain
        if needle.lower() in report_lower
    ]

    findings_count = len(result.findings)
    iterations_used = result.iterations_used
    within_iteration_budget = (
        spec.max_iterations is None
        or iterations_used <= spec.max_iterations
    )

    entity_merge_rate = _entity_merge_rate(result)
    entity_merge_ok = (
        entity_merge_rate >= spec.min_entity_merge_rate
    )

    contradiction_detect_rate = (
        _contradiction_detect_rate(result)
    )
    contradiction_detect_ok = (
        contradiction_detect_rate
        >= spec.min_contradiction_detect_rate
    )

    tampering_caveat_rate = _tampering_caveat_rate(result)
    tampering_caveat_ok = (
        tampering_caveat_rate
        >= spec.min_tampering_caveat_rate
    )

    passed = all([
        not missing_techniques,
        not missing_entities,
        status_coverage,
        not missing_must_contain,
        not forbidden_matches,
        findings_count >= spec.min_findings,
        within_iteration_budget,
        entity_merge_ok,
        contradiction_detect_ok,
        tampering_caveat_ok,
    ])

    return GoldenMetrics(
        dataset=spec.dataset,
        passed=passed,
        technique_recall=technique_recall,
        entity_recall=entity_recall,
        status_coverage=status_coverage,
        report_contains_hits=report_contains_hits,
        report_contains_total=len(
            spec.report_must_contain,
        ),
        forbidden_hits=len(forbidden_matches),
        findings_count=findings_count,
        iterations_used=iterations_used,
        within_iteration_budget=within_iteration_budget,
        missing_techniques=missing_techniques,
        missing_entities=missing_entities,
        missing_statuses=missing_statuses,
        missing_must_contain=missing_must_contain,
        forbidden_matches=forbidden_matches,
        entity_merge_rate=entity_merge_rate,
        entity_merge_ok=entity_merge_ok,
        contradiction_detect_rate=contradiction_detect_rate,
        contradiction_detect_ok=contradiction_detect_ok,
        tampering_caveat_rate=tampering_caveat_rate,
        tampering_caveat_ok=tampering_caveat_ok,
    )


def _entity_merge_rate(
    result: InvestigationResult,
) -> float:
    """Fraction of discovered entities that merged multiple forms.

    An entity with at least one alias beyond its canonical form
    represents a successful identity resolution — the extractor
    saw ``CORP\\jdoe`` and ``S-1-5-21-…-1104`` and folded them
    into one ``EntityRef``. Fixtures without resolvable aliases
    (e.g. a single-form actor) score 1.0 because there is nothing
    to merge, so the metric only fails when the harness knows
    aliases *should* have been seen (``min_entity_merge_rate``
    raised above the default 1.0 implicit-pass — via the default
    it is a no-op).
    """
    entities = result.entities_discovered or []
    if not entities:
        return 1.0
    merged = sum(1 for ref in entities if ref.aliases)
    return merged / len(entities)


def _tampering_caveat_rate(
    result: InvestigationResult,
) -> float:
    """Fraction of NEGATIVE findings that carry a tampering caveat.

    When the anti-forensics scanner produced no signals, the gate
    has nothing to attach and the metric returns 1.0 (vacuous).
    When signals exist but no NEGATIVE findings landed, the metric
    is also 1.0 — there is nothing the gate could have caveated.
    Otherwise the metric is the share of NEGATIVE findings that
    carry ``tampering_risk``; a fixture with active signals where
    the gate failed to wire the caveat scores 0.0 and trips the
    spec.
    """
    signals = result.tampering_signals or []
    if not signals:
        return 1.0
    negatives = [
        f for f in result.findings
        if f.status == FindingStatus.NEGATIVE
    ]
    if not negatives:
        return 1.0
    caveated = sum(
        1 for f in negatives if f.tampering_risk is not None
    )
    return caveated / len(negatives)


def _contradiction_detect_rate(
    result: InvestigationResult,
) -> float:
    """Fraction of tracked contradictions that reached the arbiter.

    The scanner records every candidate it flags on
    ``state.contradictions`` (including ``NOT_A_CONTRADICTION``
    verdicts the arbiter rejected). Fixtures that expect a
    contradiction to be detected raise
    ``min_contradiction_detect_rate`` above 0.0; runs with no
    recorded contradictions score 0.0 and fail the gate, while
    runs with at least one flagged pair score 1.0.
    """
    contradictions = result.contradictions or []
    if not contradictions:
        return 0.0
    return 1.0
