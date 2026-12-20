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
"""Tests for the cited evidence model (Step 6a)."""

import copy

from ghost_investigator import evidence
from ghost_investigator.backends import base
from ghost_investigator.graph.state import GraphState
from ghost_investigator.sigs.common_models import (
    EvidenceBasis,
    EvidenceLine,
    FindingStatus,
    HypothesisStance,
)
from ghost_investigator.sigs.helpers import finding_status_to_outcome
from ghost_investigator.sigs.assessment import HypothesisOutcome
from ghost_investigator.sigs.validation import SubQuestionFinding

_REF = base.EventRef('idx1', 'e1')
_ROW = {
    'datetime': '2026-01-01T10:00:00', 'data_type': 'windows:evtx:record',
    'message': 'curl http://x | sh', 'username': 'alice',
}


def _line(event_id='e1'):
    return EvidenceLine(
        collection='idx1', event_id=event_id, field='message', value='v',
    )


def _finding(**kwargs):
    payload = {
        'sub_question': 'q', 'status': FindingStatus.ANSWERED,
        'evidence_summary': 's', 'confidence': 0.8,
    }
    payload.update(kwargs)
    return SubQuestionFinding(**payload)


class TestEvidenceLine:

    def test_value_clipped_and_whitespace_collapsed(self):
        line = EvidenceLine(
            collection='c', event_id='e', field='f',
            value='a\n\nb ' + 'x' * 500,
        )
        assert line.value.startswith('a b ')
        assert len(line.value) == 200

    def test_none_value(self):
        assert EvidenceLine(
            collection='c', event_id='e', field='f', value=None,
        ).value == ''


class TestLines:

    def test_prefers_message(self):
        (line,) = evidence.lines_from_rows([(_REF, _ROW)])
        assert (line.field, line.value) == ('message', 'curl http://x | sh')
        assert line.datetime == '2026-01-01T10:00:00'

    def test_prefer_overrides_and_skips_meta(self):
        (line,) = evidence.lines_from_rows(
            [(_REF, _ROW)], prefer=['datetime', 'username'],
        )
        assert line.field == 'username'

    def test_dedup_and_limit(self):
        rows = [(_REF, _ROW), (_REF, _ROW)] + [
            (base.EventRef('i', str(n)), _ROW) for n in range(10)
        ]
        lines = evidence.lines_from_rows(rows, limit=3)
        assert [l.event_id for l in lines] == ['e1', '0', '1']

    def test_row_without_quotable_field(self):
        assert not evidence.lines_from_rows(
            [(_REF, {'datetime': 'x', 'tag': ['a']})],
        )

    def test_format_marks_values(self):
        text = evidence.format_lines([_line()])
        assert '\n> v' in text
        assert '> ' not in evidence.format_lines([_line()], marked=False)


class TestSettleBasis:

    def test_observed_needs_seen_ref(self):
        ledger = evidence.RefLedger()
        basis, kept = evidence.settle_basis(
            EvidenceBasis.OBSERVED, [_line()], ledger,
        )
        assert basis == EvidenceBasis.INFERRED
        assert kept == []
        ledger.add([_REF])
        basis, kept = evidence.settle_basis(
            EvidenceBasis.OBSERVED, [_line(), _line('unseen')], ledger,
        )
        assert basis == EvidenceBasis.OBSERVED
        assert [l.event_id for l in kept] == ['e1']

    def test_absence_needs_coverage(self):
        assert evidence.settle_basis(
            EvidenceBasis.ABSENT_IN_COVERED_SOURCE, [], set(),
        )[0] == EvidenceBasis.NOT_TESTED
        assert evidence.settle_basis(
            EvidenceBasis.ABSENT_IN_COVERED_SOURCE, [], set(), covered=True,
        )[0] == EvidenceBasis.ABSENT_IN_COVERED_SOURCE

    def test_plain_key_set_ledger(self):
        basis, _ = evidence.settle_basis(
            EvidenceBasis.OBSERVED, [_line()], {('idx1', 'e1')},
        )
        assert basis == EvidenceBasis.OBSERVED

    def test_confidence_for_basis(self):
        assert evidence.confidence_for_basis(EvidenceBasis.OBSERVED, 5) == (
            0.9)
        assert evidence.confidence_for_basis(EvidenceBasis.NOT_TESTED) == 0


class TestFindingModel:

    def test_uncited_default_basis_follows_status(self):
        assert _finding().basis == EvidenceBasis.INFERRED
        assert _finding(status=FindingStatus.NEGATIVE).basis == (
            EvidenceBasis.ABSENT_IN_COVERED_SOURCE)
        assert _finding(status='unanswered').basis == (
            EvidenceBasis.NOT_TESTED)
        assert _finding(basis='observed').basis == EvidenceBasis.OBSERVED

    def test_outcome_from_basis(self):
        def outcome(basis, confidence=0.8):
            return finding_status_to_outcome(
                FindingStatus.ANSWERED, confidence, basis=basis,
            )
        assert outcome(EvidenceBasis.OBSERVED) == HypothesisOutcome.PROVED
        assert outcome(EvidenceBasis.OBSERVED, 0.1) == HypothesisOutcome.OPEN
        assert outcome(EvidenceBasis.INFERRED) == HypothesisOutcome.OPEN
        assert outcome(EvidenceBasis.ABSENT_IN_COVERED_SOURCE) == (
            HypothesisOutcome.DISPROVED)
        assert outcome(EvidenceBasis.NOT_TESTED) == (
            HypothesisOutcome.INCONCLUSIVE)

    def test_stance_sets_direction(self):
        def outcome(basis, stance, confidence=0.8):
            return finding_status_to_outcome(
                FindingStatus.ANSWERED, confidence, basis=basis,
                stance=stance,
            )
        observed = EvidenceBasis.OBSERVED
        absent = EvidenceBasis.ABSENT_IN_COVERED_SOURCE
        assert outcome(observed, HypothesisStance.SUPPORTS) == (
            HypothesisOutcome.PROVED)
        assert outcome(observed, HypothesisStance.REFUTES) == (
            HypothesisOutcome.OPEN)
        assert outcome(observed, HypothesisStance.UNCLEAR) == (
            HypothesisOutcome.OPEN)
        assert outcome(absent, HypothesisStance.SUPPORTS) == (
            HypothesisOutcome.PROVED)
        assert outcome(absent, HypothesisStance.REFUTES) == (
            HypothesisOutcome.DISPROVED)
        assert outcome(observed, HypothesisStance.REFUTES, 0.1) == (
            HypothesisOutcome.OPEN)
        assert outcome(absent, None, 0.1) == HypothesisOutcome.DISPROVED


class TestState:

    def test_ids_assigned_and_kept_on_replace(self):
        state = GraphState(question='q', sketch_id=1)
        state.add_finding(_finding())
        state.add_finding(_finding())
        assert [f.finding_id for f in state.findings] == ['F1', 'F2']
        state.replace_finding(0, _finding())
        assert state.findings[0].finding_id == 'F1'

    def test_ledger_shared_across_copies(self):
        state = GraphState(question='q', sketch_id=1)
        state.ref_ledger.add([_REF])
        assert _REF in state.model_copy().ref_ledger
        assert _REF in copy.deepcopy(state).ref_ledger
        assert _REF in state.to_investigation_state().ref_ledger

    def test_checkpoint_round_trip_and_legacy_ids(self):
        state = GraphState(question='q', sketch_id=1)
        state.add_finding(_finding(
            basis='observed', evidence=[_line()], derived_from=['F0'],
        ))
        data = state.to_checkpoint_dict()
        restored = GraphState.from_checkpoint_dict(data)
        finding = restored.findings[0]
        assert finding.basis == EvidenceBasis.OBSERVED
        assert finding.evidence[0].event_id == 'e1'
        assert finding.derived_from == ['F0']
        # A v12 checkpoint: no ids, no basis.
        for raw in data['findings']:
            for key in ('finding_id', 'basis', 'evidence', 'derived_from'):
                raw.pop(key)
        legacy = GraphState.from_checkpoint_dict(data).findings[0]
        assert legacy.finding_id == 'F1'
        assert legacy.basis == EvidenceBasis.INFERRED
