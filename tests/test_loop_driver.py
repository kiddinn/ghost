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
"""Unit tests for the LoopDriver."""

from unittest import mock

import pytest

from ghost_investigator.loop_driver import (
    LoopDriver,
    _maybe_force_query_budget,
    _maybe_force_stagnation,
)
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    CompletionReason,
    EvidenceRef,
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


def _assessment(
    is_complete=False,
    confidence=0.5,
    missing_aspects=None,
    conclusion='conclusion',
):
    return InvestigationAssessment(
        is_complete=is_complete,
        confidence=confidence,
        missing_aspects=missing_aspects or [],
        conclusion=conclusion,
    )


def _finding(
    question='What happened?',
    status=FindingStatus.ANSWERED,
    confidence=0.8,
    summary='Summary.',
):
    return SubQuestionFinding(
        sub_question=question,
        status=status,
        evidence_summary=summary,
        confidence=confidence,
        query_string='*',
        evidence_refs=[
            EvidenceRef(
                view_name='v', tag='t', event_count=5,
            ),
        ],
    )


def _sub_q(question='What processes ran?', priority=1):
    return SubQuestion(
        hypothesis='test hypothesis.', question=question,
        data_requirements='',
        priority=priority,
    )


def _make_state(question='Was there lateral movement?'):
    state = InvestigationState(
        question=question, sketch_id=1,
    )
    return state


class _Investigator:
    def __init__(
        self,
        assessment=None,
        followup_subqs=None,
    ):
        self._assessment = assessment or _assessment()
        self._followup = followup_subqs or []
        self.assess = mock.MagicMock(
            return_value=self._assessment,
        )
        self.generate_followup = mock.MagicMock(
            return_value=self._followup,
        )


class _Config:
    """Minimal config stub exposing the knobs the driver reads."""

    class _Investigation:
        completeness_confidence_threshold = 0.85
        # Set high so the budget guard never fires by default
        # in tests that don't exercise it. Tests that do
        # exercise it override this on a per-instance basis.
        max_total_queries = 10_000

    investigation = _Investigation()


class _FakeDeps:
    """Structural ``LoopDriverDeps`` for testing.

    Each delegated method is a ``mock.MagicMock`` so tests can
    introspect call counts and arguments.  Defaults are wired
    so a one-iteration ``step`` succeeds end-to-end without
    setting anything else.
    """

    def __init__(
        self,
        assessment=None,
        followup_subqs=None,
        skip=False,
        finding=None,
    ):
        self._config = _Config()
        self._investigator = _Investigator(
            assessment=assessment,
            followup_subqs=followup_subqs,
        )
        self._notify_fn = mock.MagicMock()
        self._skip = skip
        self._finding = finding or _finding()
        self._should_skip_sub_question = mock.MagicMock(
            return_value=skip,
        )

        def _investigate(state, sub_q, fields_json=''):
            state.add_finding(self._finding)

        self._investigate_sub_question = mock.MagicMock(
            side_effect=_investigate,
        )
        self._promote_related = mock.MagicMock()
        self._refresh_discovered_entities = mock.MagicMock()
        self._run_ioc_pivots = mock.MagicMock()
        self._maybe_consult_post_finding = mock.MagicMock()
        self._maybe_correlate_mid_iteration = (
            mock.MagicMock()
        )
        self._correlate_findings = mock.MagicMock(
            return_value='timeline',
        )
        self._detect_contradictions = mock.MagicMock()
        self._blocking_anomalies = mock.MagicMock(
            return_value=[],
        )
        self._audit = mock.MagicMock()
        self._save_checkpoint = mock.MagicMock()
        self._maybe_summarise_iteration = mock.MagicMock()
        self._maybe_consult_pre_followup = mock.MagicMock()
        self._dedup_followups = mock.MagicMock(
            side_effect=lambda raw, all_q: list(raw),
        )


# -----------------------------------------------------------------
# Core iteration mechanics
# -----------------------------------------------------------------


class TestStepBasics:

    def test_one_iteration_advances_state_and_checkpoints(
        self,
    ):
        deps = _FakeDeps()
        driver = LoopDriver(deps)
        state = _make_state()
        pending = [_sub_q()]

        driver.step(
            state, pending, '', [], 8, None,
        )

        assert state.iteration == 1
        assert deps._save_checkpoint.call_count == 1
        # advance happens before checkpoint, so log_ctx
        # iteration was set as well.
        assert deps._maybe_summarise_iteration.called

    def test_skip_path_appends_unanswered_without_investigating(
        self,
    ):
        deps = _FakeDeps(skip=True)
        driver = LoopDriver(deps)
        state = _make_state()
        pending = [_sub_q()]

        driver.step(
            state, pending, '', [], 8, None,
        )

        deps._investigate_sub_question.assert_not_called()
        assert len(state.findings) == 1
        assert (
            state.findings[0].status
            == FindingStatus.UNANSWERED
        )

    def test_answered_high_conf_runs_ioc_pivots(self):
        deps = _FakeDeps(
            finding=_finding(confidence=0.9),
        )
        driver = LoopDriver(deps)
        state = _make_state()

        driver.step(
            state, [_sub_q()], '', [], 8, None,
        )

        deps._run_ioc_pivots.assert_called_once()
        deps._refresh_discovered_entities.assert_called()

    def test_low_conf_answered_skips_ioc_pivots(self):
        deps = _FakeDeps(
            finding=_finding(confidence=0.5),
        )
        driver = LoopDriver(deps)
        state = _make_state()

        driver.step(
            state, [_sub_q()], '', [], 8, None,
        )

        deps._run_ioc_pivots.assert_not_called()


# -----------------------------------------------------------------
# Followup generation
# -----------------------------------------------------------------


class TestFollowupGeneration:

    def test_followups_returned_when_assessment_incomplete(
        self,
    ):
        followup = _sub_q(question='Refined question?')
        deps = _FakeDeps(
            assessment=_assessment(
                is_complete=False,
                missing_aspects=['unanswered aspect'],
            ),
            followup_subqs=[followup],
        )
        driver = LoopDriver(deps)
        state = _make_state()
        all_asked = ['What processes ran?']

        new_pending = driver.step(
            state, [_sub_q()], '', all_asked, 8, None,
        )

        assert len(new_pending) == 1
        assert (
            new_pending[0].question == 'Refined question?'
        )
        # The new question is appended to all_asked.
        assert 'Refined question?' in all_asked
        deps._investigator.generate_followup.assert_called_once()

    @pytest.mark.parametrize('anomalies, complete', [
        ([], True),
        (['open anomaly'], False),
    ])
    def test_coverage_override_waits_for_open_anomalies(
        self, anomalies, complete,
    ):
        deps = _FakeDeps(
            assessment=_assessment(
                is_complete=False,
                missing_aspects=['resolve the anomaly'],
            ),
            followup_subqs=[_sub_q(question='Explain it?')],
        )
        deps._blocking_anomalies.return_value = anomalies
        state = _make_state()
        cls = type(state)
        with mock.patch.object(
            cls, 'hypothesis_coverage_complete',
            new_callable=mock.PropertyMock, return_value=True,
        ), mock.patch.object(
            cls, 'overall_confidence',
            new_callable=mock.PropertyMock, return_value=0.95,
        ):
            new_pending = LoopDriver(deps).step(
                state, [_sub_q()], '', ['Q?'], 8, None,
            )
        assert state.is_complete is complete
        assert bool(new_pending) is not complete

    def test_lineage_dedup_before_keyword_dedup(self):
        from ghost_investigator.sigs.decomposition import (
            InvestigationPlan,
        )
        asked = _sub_q(question='What did deploy run?')
        asked.entities = ['user=deploy']
        asked.intent = 'execution'
        repeat = _sub_q(question='Commands run by deploy?')
        repeat.entities = ['user=DEPLOY']
        repeat.intent = 'execution'
        pivot = _sub_q(question='Where did deploy log in from?')
        pivot.entities = ['user=deploy']
        pivot.intent = 'authentication'
        plain = _sub_q(question='Any cron jobs?')
        deps = _FakeDeps(
            assessment=_assessment(
                is_complete=False, missing_aspects=['gap'],
            ),
            followup_subqs=[repeat, pivot, plain],
        )
        state = _make_state()
        state.plan = InvestigationPlan(sub_questions=[asked], reasoning='r')

        new_pending = LoopDriver(deps).step(
            state, [_sub_q()], '', [], 8, None,
        )

        assert [q.question for q in new_pending] == [
            'Where did deploy log in from?', 'Any cron jobs?',
        ]
        deps._dedup_followups.assert_called_once()
        assert [q.question for q in deps._dedup_followups.call_args[0][0]] == [
            'Any cron jobs?']

    def test_no_followups_when_assessment_complete(self):
        deps = _FakeDeps(
            assessment=_assessment(
                is_complete=True,
                missing_aspects=[],
            ),
        )
        driver = LoopDriver(deps)
        state = _make_state()

        new_pending = driver.step(
            state, [_sub_q()], '', [], 8, None,
        )

        assert new_pending == []
        deps._investigator.generate_followup.assert_not_called()

    def test_new_hint_reopens_a_complete_assessment(self, tmp_path):
        from ghost_investigator import hints
        deps = _FakeDeps(
            assessment=_assessment(is_complete=True, missing_aspects=[]),
            followup_subqs=[_sub_q('Did support_svc join a group?')],
        )
        deps._ingest_hints = lambda state: hints.ingest(state, tmp_path)
        hints.append(tmp_path, ['Check support_svc group changes'])
        state = _make_state()

        new_pending = LoopDriver(deps).step(
            state, [_sub_q()], '', [], 8, None,
        )

        assert not state.is_complete
        assert [q.question for q in new_pending] == [
            'Did support_svc join a group?']
        missing = deps._investigator.generate_followup.call_args.args[1]
        assert missing[0] == (
            'Analyst hint: Check support_svc group changes')
        assert 'support_svc' in state.analyst_guidance_summary
        # A hint already read does not reopen the next assessment.
        LoopDriver(deps).step(state, [_sub_q()], '', [], 8, None)
        assert state.is_complete

    def test_no_followups_when_at_iteration_cap(self):
        deps = _FakeDeps(
            assessment=_assessment(
                is_complete=False,
                missing_aspects=['gap'],
            ),
            followup_subqs=[_sub_q()],
        )
        driver = LoopDriver(deps)
        state = _make_state()
        # Driver advances iteration to 1; with cap=1, the
        # post-step check `state.iteration < max_iterations`
        # is false → no followup generation.
        new_pending = driver.step(
            state, [_sub_q()], '', [], 1, None,
        )

        assert new_pending == []
        deps._investigator.generate_followup.assert_not_called()


# -----------------------------------------------------------------
# Programmatic completeness override
# -----------------------------------------------------------------


# The tactic-coverage early-exit gate was retired in Step 3 of the
# per-sub-question hypothesis refactor. Step 6 will reintroduce a
# hypothesis-coverage early-exit gate; the tests for it land with
# that step.


# -----------------------------------------------------------------
# Notify event sequence
# -----------------------------------------------------------------


class TestNotifySequence:

    def test_iteration_assess_done_events_fire_in_order(
        self,
    ):
        deps = _FakeDeps()
        driver = LoopDriver(deps)
        state = _make_state()

        driver.step(
            state, [_sub_q()], '', [], 8, None,
        )

        events = [
            call.args[0]
            for call in deps._notify_fn.call_args_list
        ]
        # Ordering invariants: iteration_start first;
        # assess_start before assess_done; both present.
        assert events[0] == 'iteration_start'
        assert 'assess_start' in events
        assert 'assess_done' in events
        assert (
            events.index('assess_start')
            < events.index('assess_done')
        )


# The falsification enqueue → plan update path was removed in
# Step 3 of the per-sub-question hypothesis refactor.


# -----------------------------------------------------------------
# Stagnation detector
# -----------------------------------------------------------------


class TestStagnationGuard:
    """Two consecutive zero-progress iterations force complete.

    Below the threshold, or when no prior iteration has made
    progress, the guard is a no-op. The reason recorded is
    ``CompletionReason.STAGNATION`` so the report can show why
    the loop stopped.
    """

    def _state_with_counts(self, counts):
        state = _make_state()
        state.iteration_substantive_counts = list(counts)
        return state

    def test_below_threshold_is_noop(self):
        state = self._state_with_counts([3])
        original = _assessment(is_complete=False)
        result = _maybe_force_stagnation(state, original)
        assert result is original
        assert state.is_complete is False

    def test_two_consecutive_zeros_force_complete(self):
        # iter 0=3 (progress), iter 1=0, iter 2=0 -- stagnation.
        state = self._state_with_counts([3, 0, 0])
        original = _assessment(is_complete=False)
        result = _maybe_force_stagnation(state, original)
        assert result.is_complete is True
        assert (
            result.completion_reason
            == CompletionReason.STAGNATION
        )
        assert state.is_complete is True
        assert state.final_assessment is result

    def test_zero_zero_with_no_prior_progress_is_noop(self):
        # No earlier iteration with progress -- might just be
        # a slow start, do not converge yet.
        state = self._state_with_counts([0, 0])
        original = _assessment(is_complete=False)
        result = _maybe_force_stagnation(state, original)
        assert result is original
        assert state.is_complete is False

    def test_progress_in_trailing_window_is_noop(self):
        # iter 0=3, iter 1=0, iter 2=2 -- still making progress.
        state = self._state_with_counts([3, 0, 2])
        original = _assessment(is_complete=False)
        result = _maybe_force_stagnation(state, original)
        assert result is original


# -----------------------------------------------------------------
# Query budget guard
# -----------------------------------------------------------------


class TestQueryBudgetGuard:

    def _config_with_cap(self, cap):
        cfg = _Config()
        cfg.investigation.max_total_queries = cap
        return cfg

    def test_under_cap_is_noop(self):
        state = _make_state()
        for _ in range(5):
            state.queries_executed.append({'q': 1})
        original = _assessment(is_complete=False)
        result = _maybe_force_query_budget(
            state, original,
            self._config_with_cap(80),
        )
        assert result is original

    def test_at_cap_forces_complete(self):
        state = _make_state()
        for _ in range(80):
            state.queries_executed.append({'q': 1})
        original = _assessment(is_complete=False)
        result = _maybe_force_query_budget(
            state, original,
            self._config_with_cap(80),
        )
        assert result.is_complete is True
        assert (
            result.completion_reason
            == CompletionReason.QUERY_BUDGET_EXHAUSTED
        )
        assert state.is_complete is True

    def test_zero_cap_disables_guard(self):
        # cap=0 means "off" (the assessor still owns
        # completion); never force-complete on this path.
        state = _make_state()
        for _ in range(1000):
            state.queries_executed.append({'q': 1})
        original = _assessment(is_complete=False)
        result = _maybe_force_query_budget(
            state, original,
            self._config_with_cap(0),
        )
        assert result is original
