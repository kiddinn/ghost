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
"""End-to-end test: Windows lateral-movement happy path."""

from tests.e2e.scenarios.lateral_movement import build_scenario
from ghost_investigator.sigs.common_models import FindingStatus


def test_lateral_movement_happy_path(run_scenario):
    """The orchestrator completes in one iteration when the plan,
    queries, and assessment all agree the question is answered."""
    scenario = build_scenario()
    result = run_scenario(scenario)

    assert result.schema is not None
    assert result.schema.total_events == 50000

    assert result.plan is not None
    assert len(result.plan.sub_questions) == 3

    assert result.findings, 'expected at least one finding'
    assert all(
        f.status == FindingStatus.ANSWERED
        for f in result.findings
    ), [f.status for f in result.findings]

    assert result.assessment is not None
    assert result.assessment.is_complete is True

    assert result.iterations_used == 1

    assert result.report is not None
    assert result.report.executive_summary.strip()

    assert result.hypotheses, 'expected hypotheses to be tracked'
