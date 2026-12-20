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
"""Tests for the per-sub-question hypothesis tracker.

The legacy tactic-keyed update_hypotheses / refine_hypotheses /
falsification helpers were removed in Step 3 of the per-sub-question
hypothesis refactor. Step 4 wires the deterministic resolver and
Step 5 adds aggregation helpers; tests for those land alongside the
code.
"""

from __future__ import annotations

from unittest import mock

import pytest

from ghost_investigator.hypothesis_tracker import (
    aggregate_outcome,
    coverage_complete,
    extend_hypotheses_for_followups,
    init_hypotheses_from_subquestions,
    resolve_hypothesis,
)
from ghost_investigator.sigs.helpers import (
    finding_status_to_outcome,
)
from ghost_investigator.sigs.assessment import (
    Hypothesis,
    HypothesisOutcome,
)
from ghost_investigator.sigs.common_models import (
    EvidenceBasis,
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.graph.state import InvestigationState


def _sq(question: str, hypothesis: str) -> SubQuestion:
    return SubQuestion(
        question=question,
        hypothesis=hypothesis,
        data_requirements='auth events',
        priority=1,
    )


class TestInitHypothesesFromSubquestions:
    """``init_hypotheses_from_subquestions`` 1:1 mapping."""

    def test_one_hypothesis_per_subquestion(self):
        plan = InvestigationPlan(
            sub_questions=[
                _sq(
                    'Did X happen?',
                    'X occurred within the incident window.',
                ),
                _sq(
                    'Did Y happen?',
                    'Y followed X within 30 minutes.',
                ),
            ],
            reasoning='test',
        )

        result = init_hypotheses_from_subquestions(plan, [])

        assert len(result) == 2
        assert all(
            isinstance(h, Hypothesis) for h in result
        )
        assert result[0].sub_question_idx == 0
        assert result[1].sub_question_idx == 1
        assert result[0].statement == (
            'X occurred within the incident window.'
        )
        assert all(
            h.outcome == HypothesisOutcome.OPEN
            for h in result
        )
        assert all(h.confidence == 0.0 for h in result)

    def test_idempotent_when_existing(self):
        plan = InvestigationPlan(
            sub_questions=[_sq('q?', 'h.')],
            reasoning='test',
        )
        existing = [Hypothesis(statement='already here')]

        result = init_hypotheses_from_subquestions(
            plan, existing,
        )

        assert result is existing

    def test_no_plan_returns_empty(self):
        assert (
            init_hypotheses_from_subquestions(None, []) == []
        )

    def test_empty_plan_returns_empty(self):
        plan = InvestigationPlan(
            sub_questions=[], reasoning='',
        )
        assert (
            init_hypotheses_from_subquestions(plan, []) == []
        )


class TestSubQuestionHypothesisValidator:
    """Strict non-empty hypothesis validator on SubQuestion."""

    def test_empty_hypothesis_rejected(self):
        with pytest.raises(ValueError):
            SubQuestion(
                question='Did X happen?',
                hypothesis='',
                data_requirements='x',
                priority=1,
            )

    def test_whitespace_hypothesis_rejected(self):
        with pytest.raises(ValueError):
            SubQuestion(
                question='Did X happen?',
                hypothesis='   ',
                data_requirements='x',
                priority=1,
            )

    def test_non_empty_hypothesis_accepted(self):
        sq = SubQuestion(
            question='Did X happen?',
            hypothesis='X happened in window W.',
            data_requirements='x',
            priority=1,
        )
        assert sq.hypothesis == 'X happened in window W.'


def _seeded_state() -> InvestigationState:
    state = InvestigationState(question='q?', sketch_id=1)
    state.plan = InvestigationPlan(
        sub_questions=[
            _sq(
                'Did X happen?',
                'X occurred within the incident window.',
            ),
            _sq(
                'Was data exfiltrated?',
                'Outbound transfer >50MB followed C2.',
            ),
        ],
        reasoning='test',
    )
    state.set_hypotheses(
        init_hypotheses_from_subquestions(state.plan, []),
    )
    return state


def _finding(status, confidence, **kwargs) -> SubQuestionFinding:
    payload = {
        'sub_question': 'Did X happen?',
        'status': status,
        'evidence_summary': 'evidence summary',
        'confidence': confidence,
        'confidence_explanation': 'two events matched',
        'attempted_queries': [],
    }
    payload.update(kwargs)
    return SubQuestionFinding(**payload)


class TestExtendHypothesesForFollowups:

    def test_no_change_when_plan_already_covered(self):
        state = _seeded_state()
        added = extend_hypotheses_for_followups(state)
        assert added == 0
        assert len(state.hypotheses) == 2

    def test_appends_one_per_new_subquestion(self):
        state = _seeded_state()
        state.plan = state.plan.model_copy(update={
            'sub_questions': (
                list(state.plan.sub_questions) + [
                    _sq(
                        'Was lateral movement attempted?',
                        'SMB enumeration followed RDP.',
                    ),
                ]
            ),
        })

        added = extend_hypotheses_for_followups(state)

        assert added == 1
        assert len(state.hypotheses) == 3
        assert state.hypotheses[-1].sub_question_idx == 2
        assert (
            state.hypotheses[-1].outcome
            == HypothesisOutcome.OPEN
        )


class TestResolveHypothesisDeterministic:
    """Mapping deterministic FindingStatus -> HypothesisOutcome."""

    def _resolve(self, status, confidence, **kwargs):
        state = _seeded_state()
        finding = _finding(status, confidence, **kwargs)
        state.add_finding(finding)
        # ``evaluate_module`` is a sentinel: deterministic paths
        # must NOT call it.
        sentinel = mock.MagicMock(
            side_effect=AssertionError(
                'LLM must not be called for deterministic '
                'outcomes',
            ),
        )
        return state, resolve_hypothesis(
            state, state.plan.sub_questions[0], finding,
            sentinel, config=None,
        )

    def test_high_confidence_answered_proves(self):
        state, resolved = self._resolve(
            FindingStatus.ANSWERED, 0.85, basis=EvidenceBasis.OBSERVED,
        )
        assert resolved.outcome == HypothesisOutcome.PROVED
        assert resolved.confidence == 0.85
        assert resolved.evidence_finding_idx == 0
        assert state.hypotheses[0] is resolved

    def test_partial_above_threshold_proves(self):
        _, resolved = self._resolve(
            FindingStatus.PARTIAL, 0.6, basis=EvidenceBasis.OBSERVED,
        )
        assert resolved.outcome == HypothesisOutcome.PROVED

    def test_uncited_answer_is_not_proved_deterministically(self):
        # No cited event: basis is inferred, so the LLM must judge.
        finding = _finding(FindingStatus.ANSWERED, 0.85)
        assert finding.basis == EvidenceBasis.INFERRED
        assert finding_status_to_outcome(
            finding.status, finding.confidence, basis=finding.basis,
        ) == HypothesisOutcome.OPEN

    def test_negative_disproves(self):
        _, resolved = self._resolve(
            FindingStatus.NEGATIVE, 0.7,
        )
        assert resolved.outcome == HypothesisOutcome.DISPROVED
        assert 'absence of evidence' in resolved.rationale.lower()

    def test_unanswered_is_inconclusive(self):
        _, resolved = self._resolve(
            FindingStatus.UNANSWERED, 0.0,
        )
        assert resolved.outcome == HypothesisOutcome.INCONCLUSIVE

    def test_insufficient_data_inconclusive(self):
        _, resolved = self._resolve(
            FindingStatus.INSUFFICIENT_DATA, 0.0,
        )
        assert (
            resolved.outcome
            == HypothesisOutcome.INCONCLUSIVE
        )

    def test_no_matching_hypothesis_returns_none(self):
        state = _seeded_state()
        # Drop every hypothesis so locate cannot resolve.
        state.set_hypotheses([])
        finding = _finding(FindingStatus.ANSWERED, 0.85)
        state.add_finding(finding)

        result = resolve_hypothesis(
            state, state.plan.sub_questions[0], finding,
            mock.MagicMock(), config=None,
        )

        assert result is None


class TestResolveHypothesisLLMFallback:
    """Mid-confidence ANSWERED/PARTIAL falls through to LLM."""

    def _state_and_finding(self):
        state = _seeded_state()
        finding = _finding(
            FindingStatus.ANSWERED, 0.2,
        )
        state.add_finding(finding)
        return state, finding

    def test_llm_proved_outcome_applied(self):
        state, finding = self._state_and_finding()
        evaluate_module = mock.MagicMock(
            return_value=mock.MagicMock(
                outcome=HypothesisOutcome.PROVED,
                confidence=0.55,
                rationale='LLM judged sufficient.',
            ),
        )

        with mock.patch(
            'ghost_investigator'
            '.hypothesis_tracker.get_agent_lm',
            return_value=mock.MagicMock(),
        ), mock.patch('dspy.context'):
            resolved = resolve_hypothesis(
                state, state.plan.sub_questions[0],
                finding, evaluate_module, config=mock.MagicMock(),
            )

        assert resolved.outcome == HypothesisOutcome.PROVED
        assert resolved.confidence == pytest.approx(0.55)
        assert resolved.rationale == 'LLM judged sufficient.'
        evaluate_module.assert_called_once()

    def test_llm_failure_falls_back_to_disproved(self):
        state, finding = self._state_and_finding()
        evaluate_module = mock.MagicMock(
            side_effect=RuntimeError('boom'),
        )

        with mock.patch(
            'ghost_investigator'
            '.hypothesis_tracker.get_agent_lm',
            return_value=mock.MagicMock(),
        ), mock.patch('dspy.context'):
            resolved = resolve_hypothesis(
                state, state.plan.sub_questions[0],
                finding, evaluate_module, config=mock.MagicMock(),
            )

        assert resolved.outcome == HypothesisOutcome.DISPROVED
        assert resolved.confidence == finding.confidence

    def test_llm_returns_open_falls_back_to_disproved(self):
        state, finding = self._state_and_finding()
        evaluate_module = mock.MagicMock(
            return_value=mock.MagicMock(
                outcome=HypothesisOutcome.OPEN,
                confidence=0.3,
                rationale='cant decide',
            ),
        )

        with mock.patch(
            'ghost_investigator'
            '.hypothesis_tracker.get_agent_lm',
            return_value=mock.MagicMock(),
        ), mock.patch('dspy.context'):
            resolved = resolve_hypothesis(
                state, state.plan.sub_questions[0],
                finding, evaluate_module, config=mock.MagicMock(),
            )

        assert resolved.outcome == HypothesisOutcome.DISPROVED


def _hyp(outcome, confidence=0.7, idx=0, statement='h.'):
    return Hypothesis(
        statement=statement,
        outcome=outcome,
        sub_question_idx=idx,
        confidence=confidence,
    )


class TestCoverageComplete:

    def test_empty_is_incomplete(self):
        assert coverage_complete([]) is False

    def test_any_open_is_incomplete(self):
        hyps = [
            _hyp(HypothesisOutcome.PROVED),
            _hyp(HypothesisOutcome.OPEN, idx=1),
        ]
        assert coverage_complete(hyps) is False

    def test_all_resolved_is_complete(self):
        hyps = [
            _hyp(HypothesisOutcome.PROVED),
            _hyp(HypothesisOutcome.DISPROVED, idx=1),
            _hyp(HypothesisOutcome.INCONCLUSIVE, idx=2),
        ]
        assert coverage_complete(hyps) is True


class TestAggregateOutcome:

    def test_empty_returns_open_zero(self):
        assert aggregate_outcome([]) == (
            HypothesisOutcome.OPEN, 0.0,
        )

    def test_open_dominates_to_open(self):
        hyps = [
            _hyp(HypothesisOutcome.PROVED, confidence=0.9),
            _hyp(HypothesisOutcome.OPEN, idx=1),
        ]
        outcome, confidence = aggregate_outcome(hyps)
        assert outcome == HypothesisOutcome.OPEN
        assert confidence == 0.0

    def test_proved_majority_wins(self):
        hyps = [
            _hyp(HypothesisOutcome.PROVED, confidence=0.9),
            _hyp(
                HypothesisOutcome.PROVED, confidence=0.7, idx=1,
            ),
            _hyp(
                HypothesisOutcome.DISPROVED, confidence=0.5,
                idx=2,
            ),
        ]
        outcome, confidence = aggregate_outcome(hyps)
        assert outcome == HypothesisOutcome.PROVED
        assert confidence == pytest.approx(0.8)

    def test_disproved_majority_wins(self):
        hyps = [
            _hyp(HypothesisOutcome.DISPROVED, confidence=0.6),
            _hyp(
                HypothesisOutcome.DISPROVED, confidence=0.8, idx=1,
            ),
        ]
        outcome, confidence = aggregate_outcome(hyps)
        assert outcome == HypothesisOutcome.DISPROVED
        assert confidence == pytest.approx(0.7)

    def test_all_inconclusive_yields_inconclusive(self):
        hyps = [
            _hyp(
                HypothesisOutcome.INCONCLUSIVE, confidence=0.0,
            ),
            _hyp(
                HypothesisOutcome.INCONCLUSIVE, confidence=0.0,
                idx=1,
            ),
        ]
        outcome, confidence = aggregate_outcome(hyps)
        assert outcome == HypothesisOutcome.INCONCLUSIVE
        assert confidence == 0.0


class TestStateOverallProperties:

    def test_overall_outcome_proxies_aggregate(self):
        state = _seeded_state()
        state.set_hypotheses([
            _hyp(HypothesisOutcome.PROVED, confidence=0.85),
            _hyp(
                HypothesisOutcome.PROVED, confidence=0.65, idx=1,
            ),
        ])
        outcome, confidence = state.overall_outcome
        assert outcome == HypothesisOutcome.PROVED
        assert confidence == pytest.approx(0.75)
        assert state.overall_confidence == pytest.approx(0.75)
        assert state.hypothesis_coverage_complete is True

    def test_open_blocks_coverage_property(self):
        state = _seeded_state()
        state.hypotheses[0] = _hyp(
            HypothesisOutcome.OPEN, idx=0, confidence=0.0,
        )
        assert state.hypothesis_coverage_complete is False
        assert state.overall_confidence == 0.0


class TestApplyHypothesisCoverageOverride:

    def _assessment(self, *, is_complete, missing_aspects=None):
        from ghost_investigator.sigs.assessment import (
            InvestigationAssessment,
        )
        from ghost_investigator.sigs.common_models import (
            CompletionReason,
        )
        return InvestigationAssessment(
            is_complete=is_complete,
            missing_aspects=list(missing_aspects or []),
            conclusion='c',
            confidence=0.6,
            completion_reason=(
                CompletionReason.QUESTION_ANSWERED
                if is_complete
                else CompletionReason.UNSPECIFIED
            ),
        )

    def test_no_hypotheses_passthrough(self):
        from ghost_investigator.agents.investigator_agent import (
            _apply_hypothesis_coverage_override,
        )
        a = self._assessment(is_complete=True)
        out = _apply_hypothesis_coverage_override(a, [])
        assert out is a

    def test_open_forces_incomplete(self):
        from ghost_investigator.agents.investigator_agent import (
            _apply_hypothesis_coverage_override,
        )
        a = self._assessment(is_complete=True)
        hyps = [
            _hyp(
                HypothesisOutcome.PROVED,
                statement='proved one',
            ),
            _hyp(
                HypothesisOutcome.OPEN,
                statement='still open',
                idx=1, confidence=0.0,
            ),
        ]
        out = _apply_hypothesis_coverage_override(a, hyps)
        assert out.is_complete is False
        assert any(
            'still open' in aspect
            for aspect in out.missing_aspects
        )

    def test_all_resolved_passthrough(self):
        from ghost_investigator.agents.investigator_agent import (
            _apply_hypothesis_coverage_override,
        )
        a = self._assessment(is_complete=True)
        hyps = [
            _hyp(HypothesisOutcome.PROVED),
            _hyp(HypothesisOutcome.DISPROVED, idx=1),
        ]
        out = _apply_hypothesis_coverage_override(a, hyps)
        assert out.is_complete is True
        assert out.missing_aspects == []


class TestFindingStatusToOutcomeBand:
    """Pin the deterministic mapping and the LLM fall-through band.

    The Step 4 audit instrumentation labels a resolution ``'llm'``
    iff ``finding_status_to_outcome`` returns ``OPEN`` (the band
    that ``resolve_hypothesis`` routes to ``EvaluateHypothesis``).
    These tests pin exactly which (status, confidence) pairs land
    in that band so the label cannot silently drift.
    """

    def test_insufficient_data_is_inconclusive(self):
        assert finding_status_to_outcome(
            FindingStatus.INSUFFICIENT_DATA, 0.9,
        ) == HypothesisOutcome.INCONCLUSIVE

    def test_negative_is_disproved(self):
        assert finding_status_to_outcome(
            FindingStatus.NEGATIVE, 0.9,
        ) == HypothesisOutcome.DISPROVED

    def test_unanswered_is_inconclusive(self):
        # Zero hits are not a disproof (plan finding 7).
        assert finding_status_to_outcome(
            FindingStatus.UNANSWERED, 0.9,
        ) == HypothesisOutcome.INCONCLUSIVE

    @pytest.mark.parametrize('status', [
        FindingStatus.ANSWERED, FindingStatus.PARTIAL,
    ])
    def test_at_or_above_threshold_proves(self, status):
        # 0.4 default proved_threshold: >= proves deterministically.
        assert finding_status_to_outcome(
            status, 0.4,
        ) == HypothesisOutcome.PROVED
        assert finding_status_to_outcome(
            status, 0.85,
        ) == HypothesisOutcome.PROVED

    @pytest.mark.parametrize('status', [
        FindingStatus.ANSWERED, FindingStatus.PARTIAL,
    ])
    def test_below_threshold_is_open_band(self, status):
        # The ONLY band that falls through to the LLM call.
        assert finding_status_to_outcome(
            status, 0.39,
        ) == HypothesisOutcome.OPEN
        assert finding_status_to_outcome(
            status, 0.0,
        ) == HypothesisOutcome.OPEN

    def test_custom_threshold_respected(self):
        assert finding_status_to_outcome(
            FindingStatus.ANSWERED, 0.5, proved_threshold=0.7,
        ) == HypothesisOutcome.OPEN
        assert finding_status_to_outcome(
            FindingStatus.ANSWERED, 0.7, proved_threshold=0.7,
        ) == HypothesisOutcome.PROVED
