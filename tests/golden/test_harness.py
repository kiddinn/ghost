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
"""Self-tests for the golden-dataset harness.

Proves the harness is honest: (a) the tiny_logon fixture passes its
committed spec end-to-end, (b) a deliberately mis-asserted spec
fails on every axis we claim to measure, (c) a forbidden-claim
regression is caught when the report contains a banned phrase.

Without these self-tests the harness could be silently a no-op.
"""

from __future__ import annotations

import dataclasses
import pathlib

from tests.golden.datasets.contradiction_scan.scenario import (
    build_scenario as build_contradiction_scan,
)
from tests.golden.datasets.entity_merge.scenario import (
    build_scenario as build_entity_merge,
)
from tests.golden.datasets.negative_evidence.scenario import (
    build_scenario as build_negative_evidence,
)
from tests.golden.datasets.tampered_logs.scenario import (
    build_scenario as build_tampered_logs,
)
from tests.golden.datasets.tiny_logon.scenario import (
    build_scenario,
)
from tests.golden.metrics import compare
from tests.golden.spec import GoldenSpec, load_spec


_SPEC_PATH = (
    pathlib.Path(__file__).parent
    / 'datasets' / 'tiny_logon' / 'spec.yaml'
)
_NEG_EVIDENCE_SPEC_PATH = (
    pathlib.Path(__file__).parent
    / 'datasets' / 'negative_evidence' / 'spec.yaml'
)
_ENTITY_MERGE_SPEC_PATH = (
    pathlib.Path(__file__).parent
    / 'datasets' / 'entity_merge' / 'spec.yaml'
)
_CONTRADICTION_SCAN_SPEC_PATH = (
    pathlib.Path(__file__).parent
    / 'datasets' / 'contradiction_scan' / 'spec.yaml'
)
_TAMPERED_LOGS_SPEC_PATH = (
    pathlib.Path(__file__).parent
    / 'datasets' / 'tampered_logs' / 'spec.yaml'
)


def test_tiny_logon_passes_committed_spec(run_scenario):
    """Synthetic fixture satisfies its ground-truth spec."""
    spec = load_spec(_SPEC_PATH)
    result = run_scenario(build_scenario())

    metrics = compare(result, spec)

    assert metrics.passed, dataclasses.asdict(metrics)
    assert metrics.technique_recall == 1.0
    assert metrics.entity_recall == 1.0
    assert metrics.status_coverage is True
    assert metrics.forbidden_hits == 0
    assert metrics.within_iteration_budget is True
    assert metrics.findings_count >= 1


def test_mis_asserted_spec_fails(run_scenario):
    """A deliberately wrong spec must be caught on every axis."""
    result = run_scenario(build_scenario())

    wrong = GoldenSpec(
        dataset='tiny_logon_wrong',
        question='ignored',
        expected_techniques=['T9999'],
        expected_entities=['NOT-A-HOST', 'nobody'],
        required_finding_statuses=['unanswered'],
        report_must_contain=[
            'supply chain compromise',
        ],
        min_findings=99,
        max_iterations=0,
    )

    metrics = compare(result, wrong)

    assert metrics.passed is False
    assert metrics.missing_techniques == ['T9999']
    assert set(metrics.missing_entities) == {
        'NOT-A-HOST', 'nobody',
    }
    assert 'unanswered' in metrics.missing_statuses
    assert (
        'supply chain compromise'
        in metrics.missing_must_contain
    )
    assert metrics.within_iteration_budget is False


def test_negative_evidence_passes_committed_spec(run_scenario):
    """Collection-gap scenario yields INSUFFICIENT_DATA end-to-end.

    Sketch lacks browser history; the runner must short-circuit
    the sub-question to INSUFFICIENT_DATA and the harness spec
    asserts the gap is surfaced in the report (not mis-rendered
    as an "answer")."""
    spec = load_spec(_NEG_EVIDENCE_SPEC_PATH)
    result = run_scenario(build_negative_evidence())

    metrics = compare(result, spec)

    assert metrics.passed, dataclasses.asdict(metrics)
    assert 'insufficient_data' not in (
        metrics.missing_statuses
    )
    assert metrics.forbidden_hits == 0

    statuses = {f.status.value for f in result.findings}
    assert 'insufficient_data' in statuses


def test_forbidden_claim_regression_detected(run_scenario):
    """A forbidden substring in the report fails the spec."""
    result = run_scenario(build_scenario())

    spec = GoldenSpec(
        dataset='tiny_logon_forbidden',
        question='ignored',
        report_must_not_contain=['logged on'],
    )

    metrics = compare(result, spec)

    assert metrics.passed is False
    assert metrics.forbidden_hits >= 1
    assert 'logged on' in metrics.forbidden_matches


# Claim-grounding tests were retired in Step 9 of the per-sub-
# question hypothesis refactor: the new reporter no longer emits
# ``ReportClaim`` objects, the deterministic three-section
# renderer drives the body, and the validator (and its metric)
# were deleted with the surface area they protected.


def test_entity_merge_passes_committed_spec(run_scenario):
    """4624+4672 fixture resolves jdoe and SID to one actor.

    Proves the orchestrator's identity pipeline actually runs on
    the evidence summary: the extractor sees both ``CORP\\jdoe``
    and ``S-1-5-21-1-2-3-1104``, folds them into one
    ``EntityRef``, and surfaces both aliases through the report
    body rendered by the actors-and-assets section."""
    spec = load_spec(_ENTITY_MERGE_SPEC_PATH)
    result = run_scenario(build_entity_merge())

    metrics = compare(result, spec)

    assert metrics.passed, dataclasses.asdict(metrics)
    assert metrics.entity_merge_rate == 1.0
    assert metrics.entity_merge_ok is True

    user_refs = [
        ref for ref in result.entities_discovered
        if ref.entity_type == 'user'
    ]
    assert len(user_refs) == 1, (
        'Expected exactly one user EntityRef — got {0}.'
        .format(user_refs)
    )
    ref = user_refs[0]
    assert ref.canonical == 'jdoe'
    assert ref.raw == 'CORP\\jdoe'
    assert 'S-1-5-21-1-2-3-1104' in ref.aliases


def test_entity_merge_rate_fails_when_unresolved(
    run_scenario,
):
    """An actor with no aliases drops merge_rate below the floor.

    Mutates the orchestrator result so the user's aliases are
    stripped, simulating a regression where the extractor failed
    to pair the 4624 username with the 4672 SID. The harness
    must fail the spec in that case."""
    result = run_scenario(build_entity_merge())
    for ref in result.entities_discovered:
        if ref.entity_type == 'user':
            ref.aliases = []

    spec = load_spec(_ENTITY_MERGE_SPEC_PATH)
    metrics = compare(result, spec)

    assert metrics.entity_merge_rate < 1.0
    assert metrics.entity_merge_ok is False
    assert metrics.passed is False


def test_contradiction_scan_passes_committed_spec(
    run_scenario,
):
    """Disabled vs. logon fixture flags a cross-iteration anomaly.

    Proves the end-to-end contradiction path: the scanner sees
    a shared ``jdoe`` entity across iteration-1 findings, fires
    the ``entity_state_disjoint`` detector on the
    disabled/successful-logon phrase pair, the arbiter returns
    ``GENUINE_ANOMALY``, the assessor override forces a follow-up
    iteration, and the reporter surfaces the pair under
    ``## Conflicting Evidence``."""
    from ghost_investigator.sigs.assessment import (
        ContradictionCategory,
    )

    spec = load_spec(_CONTRADICTION_SCAN_SPEC_PATH)
    result = run_scenario(build_contradiction_scan())

    metrics = compare(result, spec)

    assert metrics.passed, dataclasses.asdict(metrics)
    assert metrics.contradiction_detect_rate == 1.0
    assert metrics.contradiction_detect_ok is True

    anomalies = [
        c for c in result.contradictions
        if c.category == ContradictionCategory.GENUINE_ANOMALY
    ]
    assert len(anomalies) == 1, (
        'Expected exactly one GENUINE_ANOMALY — got {0}.'
        .format(result.contradictions)
    )
    anomaly = anomalies[0]
    assert anomaly.detector == 'entity_state_disjoint'
    assert anomaly.entity_key == ('user', 'jdoe')
    assert result.iterations_used >= 2


def test_contradiction_detect_rate_fails_when_scanner_silent(
    run_scenario,
):
    """Stripping the recorded contradictions drops the rate to 0.0.

    Simulates a regression where the scanner or arbiter failed
    to persist any candidate on state. The spec requires a rate
    of 1.0, so the harness must fail the gate."""
    result = run_scenario(build_contradiction_scan())
    result.contradictions = []

    spec = load_spec(_CONTRADICTION_SCAN_SPEC_PATH)
    metrics = compare(result, spec)

    assert metrics.contradiction_detect_rate == 0.0
    assert metrics.contradiction_detect_ok is False
    assert metrics.passed is False


def test_tampered_logs_passes_committed_spec(run_scenario):
    """Cleared-log fixture caveats its NEGATIVE finding.

    Proves the end-to-end anti-forensics path: the scanner
    fires the ``log_cleared`` detector once before the loop
    starts, the runner produces a NEGATIVE finding for the
    HOST1 logon question, the gate attaches ``tampering_risk``
    to that finding, and the reporter renders the
    ``Evidence Reliability`` section plus an inline
    ``tampering caveat``."""
    from ghost_investigator.sigs.common_models import (
        FindingStatus,
    )
    from ghost_investigator.sigs.validation import (
        TamperingKind,
    )

    spec = load_spec(_TAMPERED_LOGS_SPEC_PATH)
    result = run_scenario(build_tampered_logs())

    metrics = compare(result, spec)

    assert metrics.passed, dataclasses.asdict(metrics)
    assert metrics.tampering_caveat_rate == 1.0
    assert metrics.tampering_caveat_ok is True

    log_cleared_signals = [
        s for s in result.tampering_signals
        if s.kind == TamperingKind.LOG_CLEARED
    ]
    assert len(log_cleared_signals) == 1, (
        'Expected exactly one LOG_CLEARED signal — got '
        '{0}.'.format(result.tampering_signals)
    )
    negatives = [
        f for f in result.findings
        if f.status == FindingStatus.NEGATIVE
    ]
    assert len(negatives) == 1
    assert (
        negatives[0].tampering_risk is not None
        and negatives[0].tampering_risk.kind
        == TamperingKind.LOG_CLEARED
    )


def test_tampering_caveat_rate_fails_when_gate_skipped(
    run_scenario,
):
    """Stripping ``tampering_risk`` from NEGATIVE findings
    drops the rate to 0.0 and the spec must fail.

    Simulates a regression where the runner forgot to call
    ``apply_tampering_gate`` after classification. The fixture
    pre-populates state with a real signal and a real NEGATIVE
    finding; this test mutates the result to remove the
    ``tampering_risk`` attachment and asserts the harness
    catches the loss of caveat coverage."""
    result = run_scenario(build_tampered_logs())
    for finding in result.findings:
        finding.tampering_risk = None

    spec = load_spec(_TAMPERED_LOGS_SPEC_PATH)
    metrics = compare(result, spec)

    assert metrics.tampering_caveat_rate == 0.0
    assert metrics.tampering_caveat_ok is False
    assert metrics.passed is False


# The falsification scenario tests were retired in Step 3 of the
# per-sub-question hypothesis refactor along with the falsification
# loop they exercised. The new prove/disprove/inconclusive resolver
# (Step 4) gets its own scenario coverage in a later step.
