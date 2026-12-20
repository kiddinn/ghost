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
"""Per-edge unit tests for ``ghost_investigator/graph/edges.py``.

For every conditional edge in the graph: feed crafted ``GraphState``
fixtures, assert the predicate's bool value and target choice. The
stop-guard reflection tests at the bottom re-exercise the *post*-state
that LoopDriver Guards A/B/C leave behind (independent of
``tests/test_loop_driver.py`` which tests the firing logic itself).
"""

import pytest

from ghost_investigator.graph import edges
from ghost_investigator.graph.state import GraphState
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    CompletionReason,
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.sigs.verification import (
    FindingVerdict,
    FindingVerification,
    VerificationOutcome,
)


# ── Fixtures ────────────────────────────────────────────────────


def _state(**kw) -> GraphState:
    """Build a minimal GraphState with overrides."""
    base = {'question': 'q', 'sketch_id': 1}
    base.update(kw)
    return GraphState(**base)


def _schema() -> SchemaSummary:
    return SchemaSummary(
        total_events=1000,
        time_range_start='2024-01-01',
        time_range_end='2024-03-15',
        data_sources=['windows:evtx:record'],
        key_fields=[],
        description='Windows.',
    )


def _sub_question(text: str = 'sq1', priority: int = 1) -> SubQuestion:
    return SubQuestion(
        hypothesis='test hypothesis.', question=text,
        data_requirements='evt',
        priority=priority,
    )


def _finding(sub_q: str = 'sq1') -> SubQuestionFinding:
    return SubQuestionFinding(
        sub_question=sub_q,
        status=FindingStatus.ANSWERED,
        evidence_summary='ok',
        confidence=0.7,
        confidence_explanation='10 hits',
    )


def _assessment(
    is_complete: bool = False,
    completion_reason: CompletionReason | None = None,
    confidence: float = 0.5,
) -> InvestigationAssessment:
    fields = {
        'is_complete': is_complete,
        'missing_aspects': [] if is_complete else ['something'],
        'conclusion': 'c',
        'confidence': confidence,
    }
    if completion_reason is not None:
        fields['completion_reason'] = completion_reason
    return InvestigationAssessment(**fields)


def _outcome(
    passed: bool,
    round_number: int = 0,
    unresolved: list[str] | None = None,
    flagged_count: int = 0,
) -> VerificationOutcome:
    verifications = []
    for i in range(flagged_count):
        verifications.append(FindingVerification(
            sub_question='sq{0:d}'.format(i),
            verdict=FindingVerdict.UNSUPPORTED,
            rationale='r',
            remediation_directive=None,
        ))
    if passed and not verifications:
        # passed with empty verifications validates fine
        pass
    return VerificationOutcome(
        verifications=verifications,
        passed=passed,
        round_number=round_number,
        unresolved=unresolved if unresolved is not None else [],
    )


# ── Lifecycle edges ─────────────────────────────────────────────


class TestShouldResumeFromCheckpoint:

    def test_true_when_resumed(self):
        assert edges.should_resume_from_checkpoint(
            _state(resumed_from_checkpoint=True),
        ) is True

    def test_false_for_fresh_run(self):
        assert edges.should_resume_from_checkpoint(_state()) is False


class TestShouldTakeFastPath:

    def test_true_when_flag_set(self):
        assert edges.should_take_fast_path(
            _state(fast_path_taken=True),
        ) is True

    def test_false_default(self):
        assert edges.should_take_fast_path(_state()) is False


class TestShouldConsultPostDecomposition:

    def test_true_when_pending_and_human_fn(self):
        state = _state(pending=[_sub_question()])
        assert edges.should_consult_post_decomposition(
            state, has_human_query_fn=True,
        ) is True

    def test_false_without_human_fn(self):
        state = _state(pending=[_sub_question()])
        assert edges.should_consult_post_decomposition(
            state, has_human_query_fn=False,
        ) is False

    def test_false_without_pending(self):
        assert edges.should_consult_post_decomposition(
            _state(), has_human_query_fn=True,
        ) is False


class TestHasPendingSubquestions:

    def test_true_when_pending(self):
        assert edges.has_pending_subquestions(
            _state(pending=[_sub_question()]),
        ) is True

    def test_false_when_empty(self):
        assert edges.has_pending_subquestions(_state()) is False


# ── Iteration loop edges ────────────────────────────────────────


class TestShouldLoopIteration:

    def test_loops_when_below_cap_with_pending(self):
        state = _state(
            pending=[_sub_question()],
            iteration=2,
            is_complete=False,
        )
        assert edges.should_loop_iteration(
            state, max_iterations=5,
        ) is True

    def test_stops_when_complete(self):
        state = _state(
            pending=[_sub_question()],
            iteration=2,
            is_complete=True,
        )
        assert edges.should_loop_iteration(
            state, max_iterations=5,
        ) is False

    def test_stops_at_iteration_cap(self):
        state = _state(
            pending=[_sub_question()],
            iteration=5,
            is_complete=False,
        )
        assert edges.should_loop_iteration(
            state, max_iterations=5,
        ) is False

    def test_stops_when_no_pending(self):
        state = _state(pending=[], iteration=2, is_complete=False)
        assert edges.should_loop_iteration(
            state, max_iterations=5,
        ) is False


class TestIsIterationCapHit:

    def test_true_when_cap_hit_and_assessment_incomplete(self):
        state = _state(
            iteration=5,
            final_assessment=_assessment(is_complete=False),
        )
        assert edges.is_iteration_cap_hit(
            state, max_iterations=5,
        ) is True

    def test_false_when_assessment_already_complete(self):
        state = _state(
            iteration=5,
            final_assessment=_assessment(is_complete=True),
        )
        assert edges.is_iteration_cap_hit(
            state, max_iterations=5,
        ) is False

    def test_false_when_below_cap(self):
        state = _state(
            iteration=2,
            final_assessment=_assessment(is_complete=False),
        )
        assert edges.is_iteration_cap_hit(
            state, max_iterations=5,
        ) is False

    def test_false_without_assessment(self):
        state = _state(iteration=5, final_assessment=None)
        assert edges.is_iteration_cap_hit(
            state, max_iterations=5,
        ) is False


class TestHasNoFinalAssessment:

    def test_true_when_none(self):
        assert edges.has_no_final_assessment(_state()) is True

    def test_false_when_present(self):
        assert edges.has_no_final_assessment(
            _state(final_assessment=_assessment()),
        ) is False


# ── Verification chain edges ────────────────────────────────────


class TestShouldRemediateFlagged:

    def test_true_when_failed_under_budget(self):
        state = _state(verification_rounds=[
            _outcome(passed=False, round_number=0, flagged_count=1),
        ])
        assert edges.should_remediate_flagged(
            state, max_remediation_rounds=2,
        ) is True

    def test_false_when_passed(self):
        state = _state(verification_rounds=[
            _outcome(passed=True, round_number=0),
        ])
        assert edges.should_remediate_flagged(
            state, max_remediation_rounds=2,
        ) is False

    def test_false_at_budget(self):
        state = _state(verification_rounds=[
            _outcome(passed=False, round_number=2, flagged_count=1),
        ])
        assert edges.should_remediate_flagged(
            state, max_remediation_rounds=2,
        ) is False

    def test_false_without_rounds(self):
        assert edges.should_remediate_flagged(
            _state(), max_remediation_rounds=2,
        ) is False


class TestShouldConsultPostVerification:

    def test_true_when_all_conditions_met(self):
        state = _state(verification_rounds=[
            _outcome(
                passed=False,
                round_number=2,
                unresolved=['sq1'],
                flagged_count=1,
            ),
        ])
        assert edges.should_consult_post_verification(
            state,
            has_human_query_fn=True,
            hitl_on_failure=True,
        ) is True

    def test_false_when_passed(self):
        state = _state(verification_rounds=[
            _outcome(passed=True, round_number=2),
        ])
        assert edges.should_consult_post_verification(
            state,
            has_human_query_fn=True,
            hitl_on_failure=True,
        ) is False

    def test_false_without_unresolved(self):
        state = _state(verification_rounds=[
            _outcome(
                passed=False, round_number=2,
                unresolved=[], flagged_count=1,
            ),
        ])
        # passed=False with unresolved=[] is a niche but legal state;
        # the gate should not fire because there's nothing for the
        # analyst to adjudicate.
        assert edges.should_consult_post_verification(
            state,
            has_human_query_fn=True,
            hitl_on_failure=True,
        ) is False

    def test_false_without_human_fn(self):
        state = _state(verification_rounds=[
            _outcome(
                passed=False,
                round_number=2,
                unresolved=['sq1'],
                flagged_count=1,
            ),
        ])
        assert edges.should_consult_post_verification(
            state,
            has_human_query_fn=False,
            hitl_on_failure=True,
        ) is False

    def test_false_when_hitl_disabled(self):
        state = _state(verification_rounds=[
            _outcome(
                passed=False,
                round_number=2,
                unresolved=['sq1'],
                flagged_count=1,
            ),
        ])
        assert edges.should_consult_post_verification(
            state,
            has_human_query_fn=True,
            hitl_on_failure=False,
        ) is False


class TestAnalystRequestedMoreRemediation:

    def test_true_when_response_starts_with_more(self):
        state = _state(analyst_guidance=[
            {'response': 'more: check SMB shares'},
        ])
        assert edges.analyst_requested_more_remediation(state) is True

    def test_case_insensitive(self):
        state = _state(analyst_guidance=[
            {'response': 'MORE: try again'},
        ])
        assert edges.analyst_requested_more_remediation(state) is True

    def test_false_for_accept_response(self):
        state = _state(analyst_guidance=[
            {'response': 'accept'},
        ])
        assert edges.analyst_requested_more_remediation(state) is False

    def test_false_when_no_guidance(self):
        assert edges.analyst_requested_more_remediation(
            _state(),
        ) is False

    def test_false_while_hitl_pending(self):
        # Gate not yet resolved: caller should be halting, not asking.
        state = _state(
            pending_hitl={'gate_name': 'consult_post_verification'},
            analyst_guidance=[{'response': 'more: try again'}],
        )
        assert edges.analyst_requested_more_remediation(state) is False


# ── Report and learning ─────────────────────────────────────────


class TestShouldRecordLearning:

    def test_true_when_all_conditions_met(self):
        state = _state(
            findings=[_finding()],
            schema=_schema(),
        )
        assert edges.should_record_learning(
            state, learn_enabled=True, has_memory_agent=True,
        ) is True

    def test_false_when_learning_disabled(self):
        state = _state(findings=[_finding()], schema=_schema())
        assert edges.should_record_learning(
            state, learn_enabled=False, has_memory_agent=True,
        ) is False

    def test_false_without_memory_agent(self):
        state = _state(findings=[_finding()], schema=_schema())
        assert edges.should_record_learning(
            state, learn_enabled=True, has_memory_agent=False,
        ) is False

    def test_false_without_findings(self):
        assert edges.should_record_learning(
            _state(schema=_schema()),
            learn_enabled=True, has_memory_agent=True,
        ) is False

    def test_false_without_schema(self):
        assert edges.should_record_learning(
            _state(findings=[_finding()]),
            learn_enabled=True, has_memory_agent=True,
        ) is False


# ── HITL pause edge ─────────────────────────────────────────────


class TestIsHitlPending:

    def test_true_when_payload_set(self):
        state = _state(pending_hitl={'gate_name': 'foo'})
        assert edges.is_hitl_pending(state) is True

    def test_false_default(self):
        assert edges.is_hitl_pending(_state()) is False


# ── Stop-guard reflection ───────────────────────────────────────


class TestStopGuardReflection:
    """Re-exercise the *post*-state shape that LoopDriver guards leave.

    These tests don't fire the guards (LoopDriver does that). They
    assert that once a guard has flipped the relevant fields, the
    edge predicates correctly route the resulting state -- so a
    wiring bug at the edge layer would surface here even though
    LoopDriver's own tests don't cover the graph.
    """

    def test_guard_a_terminal_findings_stops_loop(self):
        # Guard A: all answered + tactics covered + avg_conf high.
        # LoopDriver flips ``state.is_complete = True``. The loop
        # predicate must short-circuit even with pending and budget
        # remaining.
        state = _state(
            pending=[_sub_question()],
            iteration=1,
            is_complete=True,
            final_assessment=_assessment(
                is_complete=True, confidence=0.8,
            ),
        )
        assert edges.should_loop_iteration(
            state, max_iterations=5,
        ) is False

    def test_guard_b_stagnation_stops_loop_and_is_recognised(self):
        # Guard B: two consecutive zero substantive counts.
        # LoopDriver sets is_complete=True with completion_reason
        # = STAGNATION.
        state = _state(
            pending=[_sub_question()],
            iteration=2,
            is_complete=True,
            iteration_substantive_counts=[2, 0, 0],
            final_assessment=_assessment(
                is_complete=True,
                completion_reason=CompletionReason.STAGNATION,
            ),
        )
        assert edges.should_loop_iteration(
            state, max_iterations=5,
        ) is False
        assert edges.loop_terminated_by_stagnation(state) is True
        assert edges.loop_terminated_by_query_budget(state) is False

    def test_guard_c_query_budget_stops_loop_and_is_recognised(self):
        # Guard C: queries_executed >= max_total_queries.
        # LoopDriver sets is_complete=True with completion_reason
        # = QUERY_BUDGET_EXHAUSTED.
        state = _state(
            pending=[_sub_question()],
            iteration=3,
            is_complete=True,
            queries_executed=[{} for _ in range(80)],
            final_assessment=_assessment(
                is_complete=True,
                completion_reason=(
                    CompletionReason.QUERY_BUDGET_EXHAUSTED
                ),
            ),
        )
        assert edges.should_loop_iteration(
            state, max_iterations=5,
        ) is False
        assert edges.loop_terminated_by_query_budget(state) is True
        assert edges.loop_terminated_by_stagnation(state) is False

    def test_iteration_cap_is_distinct_from_soft_stops(self):
        # The iteration cap is separate from Guards A/B/C -- it
        # fires when the loop simply ran out of iterations without
        # any guard firing. The post-loop ``label_iteration_cap``
        # node stamps the assessment in this case.
        state = _state(
            iteration=5,
            is_complete=False,
            final_assessment=_assessment(is_complete=False),
        )
        assert edges.is_iteration_cap_hit(
            state, max_iterations=5,
        ) is True
        assert edges.loop_terminated_by_iteration_cap(
            state, max_iterations=5,
        ) is True


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
