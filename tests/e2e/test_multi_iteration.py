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
"""End-to-end test: multi-iteration with follow-ups."""

from tests.e2e.scenarios.multi_iteration import build_scenario
from ghost_investigator.sigs.common_models import FindingStatus


def test_multi_iteration_with_followups(run_scenario):
    """End-to-end smoke for the multi-iteration scenario.

    Under the per-sub-question hypothesis design the loop now
    exits as soon as every hypothesis has resolved past OPEN
    and the aggregate confidence clears the threshold -- so a
    scenario whose iter-1 findings both land high-confidence
    completes in a single iteration. The follow-up generation
    flow itself stays exercised by ``tests/test_loop_driver.py``
    and the ``extend_hypotheses_for_followups`` unit tests.
    Here we just check the iter-1 outputs round-trip end-to-end.
    """
    scenario = build_scenario()
    result = run_scenario(scenario)

    assert result.iterations_used >= 1
    assert len(result.findings) >= 2, (
        'expected at least the two iter-1 findings, got '
        '{0:d}'.format(len(result.findings))
    )

    non_answered = [
        f for f in result.findings
        if f.status in (
            FindingStatus.UNANSWERED,
            FindingStatus.PARTIAL,
            FindingStatus.NEGATIVE,
            FindingStatus.INSUFFICIENT_DATA,
        )
    ]
    assert non_answered, (
        'expected at least one non-ANSWERED finding '
        'from the zero-result sub-question'
    )

    assert result.assessment is not None

    assert result.report is not None
    assert result.report.executive_summary.strip()
