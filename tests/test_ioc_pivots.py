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
"""Unit tests for ``ioc_pivots``."""

from unittest import mock

import pandas as pd

from ghost_investigator.ioc_pivots import run_ioc_pivots
from ghost_investigator.sigs.common_models import (
    EntityRef,
    FindingStatus,
)
from ghost_investigator.sigs.validation import SubQuestionFinding


def _finding(
    question='What happened?',
    summary='Summary.',
    status=FindingStatus.ANSWERED,
    confidence=0.8,
):
    return SubQuestionFinding(
        sub_question=question,
        evidence_summary=summary,
        status=status,
        confidence=confidence,
        query_string='*',
    )


class FakeState:
    """Minimal fake InvestigationState."""

    def __init__(self):
        self.schema = None
        self.question = 'Was there lateral movement?'
        self.findings = []
        self.entities_discovered = []
        self.tactic_ids = ['TA0008']
        self.final_assessment = None


class TestRunIocPivots:

    def test_noop_no_sketch_context(self):
        state = FakeState()
        finding = _finding()
        run_ioc_pivots(state, finding, mock.MagicMock(), None)

    def test_noop_no_entities(self):
        state = FakeState()
        state.schema = mock.MagicMock()
        finding = _finding()
        ts = mock.MagicMock()
        run_ioc_pivots(state, finding, ts, mock.MagicMock())
        ts.execute_query_raw.assert_not_called()

    def test_pivot_appends_to_summary(self):
        state = FakeState()
        state.schema = mock.MagicMock()
        state.entities_discovered = [
            EntityRef(
                entity_type='ip_address',
                canonical='1.2.3.4',
                raw='1.2.3.4',
            ),
        ]
        finding = _finding(summary='Initial finding.')
        result_df = pd.DataFrame({
            'message': ['match'],
            'data_type': ['windows:evtx:security'],
        })
        ts = mock.MagicMock()
        ts.execute_query_raw.return_value = (
            result_df, None,
        )
        run_ioc_pivots(
            state, finding, ts, mock.MagicMock(),
        )
        assert 'IOC Pivots' in finding.evidence_summary
        assert '1.2.3.4' in finding.evidence_summary

    def test_extractor_ip_type_pivots_once(self):
        state = FakeState()
        state.schema = mock.MagicMock()
        state.entities_discovered = [
            EntityRef(entity_type=etype, canonical='1.2.3.4',
                      raw='1.2.3.4')
            for etype in ('ip', 'ip_address')
        ]
        ts = mock.MagicMock()
        ts.execute_query_raw.return_value = (pd.DataFrame(), None)
        run_ioc_pivots(state, _finding(), ts, mock.MagicMock())
        assert ts.execute_query_raw.call_count == 1

    def test_non_ioc_entities_skipped(self):
        state = FakeState()
        state.schema = mock.MagicMock()
        state.entities_discovered = [
            EntityRef(
                entity_type='user',
                canonical='admin',
                raw='admin',
            ),
        ]
        finding = _finding()
        ts = mock.MagicMock()
        run_ioc_pivots(
            state, finding, ts, mock.MagicMock(),
        )
        ts.execute_query_raw.assert_not_called()
