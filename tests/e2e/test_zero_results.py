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
"""End-to-end test: zero-results graceful handling."""

from tests.e2e.scenarios.zero_results import build_scenario
from ghost_investigator.sigs.common_models import (
    DataGapReason,
    FindingStatus,
)


def test_zero_results_graceful_handling(run_scenario):
    """The orchestrator completes without crashing when every
    sub-question targets an absent data type: findings are
    INSUFFICIENT_DATA (coverage-blocking gap), each carries
    ``data_gap_notes`` and a resolved ``data_gap_reason``,
    the assessment marks the investigation complete, and the
    report acknowledges the data gap."""
    scenario = build_scenario()
    result = run_scenario(scenario)

    assert result.schema is not None
    assert result.schema.total_events == 20000

    assert result.plan is not None
    assert len(result.plan.sub_questions) == 2

    assert len(result.findings) == 2
    assert all(
        f.status == FindingStatus.INSUFFICIENT_DATA
        for f in result.findings
    ), [f.status for f in result.findings]

    assert all(
        f.data_gap_notes.strip()
        for f in result.findings
    ), [f.data_gap_notes for f in result.findings]

    assert all(
        f.data_gap_reason != DataGapReason.UNSPECIFIED
        for f in result.findings
    ), [f.data_gap_reason for f in result.findings]

    assert result.assessment is not None
    assert result.assessment.is_complete is True

    assert result.iterations_used == 1

    assert result.report is not None
    assert result.report.executive_summary.strip()
