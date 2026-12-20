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
"""Unit tests for ``learning``."""

from unittest import mock

from ghost_investigator.learning import record_post_investigation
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


class TestRecordPostInvestigation:

    def test_noop_no_memory(self):
        state = FakeState()
        record_post_investigation(state, None)

    def test_noop_no_schema(self):
        memory = mock.MagicMock()
        state = FakeState()
        state.schema = None
        record_post_investigation(state, memory)
        memory.record_decomposition_outcome.assert_not_called()

    def test_records_decomposition(self):
        memory = mock.MagicMock()
        state = FakeState()
        state.schema = mock.MagicMock(
            data_sources=['windows:evtx'],
        )
        state.findings = [
            _finding(confidence=0.4),
        ]
        record_post_investigation(state, memory)
        memory.record_decomposition_outcome.assert_called_once()

    def test_records_profile_for_high_confidence(self):
        memory = mock.MagicMock()
        state = FakeState()
        state.schema = mock.MagicMock(
            data_sources=['windows:evtx'],
        )
        state.findings = [
            _finding(confidence=0.8),
        ]
        state.entities_discovered = [
            EntityRef(
                entity_type='ip',
                canonical='1.2.3.4',
                raw='1.2.3.4',
            ),
        ]
        record_post_investigation(state, memory)
        memory.record_investigation_profile.assert_called_once()

    def test_skips_profile_no_key_findings(self):
        memory = mock.MagicMock()
        state = FakeState()
        state.schema = mock.MagicMock(
            data_sources=['windows:evtx'],
        )
        state.findings = [
            _finding(confidence=0.3),
        ]
        record_post_investigation(state, memory)
        memory.record_investigation_profile.assert_not_called()

    def test_survives_memory_error(self):
        memory = mock.MagicMock()
        memory.record_decomposition_outcome.side_effect = (
            RuntimeError('fail')
        )
        state = FakeState()
        state.schema = mock.MagicMock(
            data_sources=['x'],
        )
        state.findings = [_finding()]
        record_post_investigation(state, memory)
