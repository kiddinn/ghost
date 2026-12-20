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
"""Tests for the ``iteration_step`` wrapper and ``LoopDriverAdapter``.

Two test surfaces:

1. **Adapter delegation** -- every ``LoopDriverDeps`` Protocol method
   on ``LoopDriverAdapter`` is a thin pass-through to
   ``ctx.legacy_orchestrator``. We assert the call gets through with
   the right arguments.

2. **Wrapper equivalence** -- driving the same scenario through (a) a
   direct ``LoopDriver(deps).step(...)`` call and (b) the
   ``iteration_step`` wrapper produces equivalent ``InvestigationState``
   side-effects on the legacy state object. The wrapper must not lose,
   reorder, or duplicate any field mutation that the direct path
   produces.

Reuses the ``_FakeDeps`` / ``_Investigator`` patterns from
``tests/test_loop_driver.py`` so the fixtures track that suite.
"""

from unittest import mock

import pytest

from ghost_investigator.graph.iteration import (
    LoopDriverAdapter,
    iteration_step,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.loop_driver import LoopDriver
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    EvidenceRef,
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.graph.state import InvestigationState


# ── Fixtures (mirrored from tests/test_loop_driver.py) ──────────


def _assessment(
    is_complete: bool = False,
    confidence: float = 0.5,
    missing_aspects=None,
    conclusion: str = 'conclusion',
) -> InvestigationAssessment:
    return InvestigationAssessment(
        is_complete=is_complete,
        confidence=confidence,
        missing_aspects=missing_aspects or [],
        conclusion=conclusion,
    )


def _finding(
    question: str = 'What happened?',
    status: FindingStatus = FindingStatus.ANSWERED,
    confidence: float = 0.8,
    summary: str = 'Summary.',
) -> SubQuestionFinding:
    return SubQuestionFinding(
        sub_question=question,
        status=status,
        evidence_summary=summary,
        confidence=confidence,
        query_string='*',
        evidence_refs=[
            EvidenceRef(view_name='v', tag='t', event_count=5),
        ],
    )


def _sub_q(
    question: str = 'What processes ran?', priority: int = 1,
) -> SubQuestion:
    return SubQuestion(
        hypothesis='test hypothesis.', question=question, data_requirements='', priority=priority,
    )


class _Investigator:
    def __init__(self, assessment=None, followup_subqs=None):
        self._assessment = assessment or _assessment()
        self._followup = followup_subqs or []
        self.assess = mock.MagicMock(
            return_value=self._assessment,
        )
        self.generate_followup = mock.MagicMock(
            return_value=self._followup,
        )


class _Config:

    class _Investigation:
        completeness_confidence_threshold = 0.85
        max_total_queries = 10_000
        max_iterations = 8

    investigation = _Investigation()


class _FakeLegacy:
    """LoopDriverDeps-conforming fake that doubles as a legacy orchestrator.

    Has every Protocol method on the orchestrator surface plus the
    three direct attributes (``_config``, ``_investigator``,
    ``_notify_fn``). ``LoopDriverAdapter`` reads the attributes from
    ``RunContext`` (so we wire those separately) and proxies the
    methods to this object via ``ctx.legacy_orchestrator``.
    """

    def __init__(
        self,
        assessment=None,
        finding=None,
        followup_subqs=None,
        skip: bool = False,
    ):
        self._config = _Config()
        self._investigator = _Investigator(
            assessment=assessment,
            followup_subqs=followup_subqs,
        )
        self._notify_fn = mock.MagicMock()
        self._finding = finding or _finding()
        self._should_skip_sub_question = mock.MagicMock(
            return_value=skip,
        )

        def _investigate(state, sub_q, fields_json=''):
            del sub_q, fields_json
            state.add_finding(self._finding)

        self._investigate_sub_question = mock.MagicMock(
            side_effect=_investigate,
        )
        self._promote_related = mock.MagicMock()
        self._refresh_discovered_entities = mock.MagicMock()
        self._run_ioc_pivots = mock.MagicMock()
        self._maybe_consult_post_finding = mock.MagicMock()
        self._maybe_correlate_mid_iteration = mock.MagicMock()
        self._correlate_findings = mock.MagicMock(
            return_value='timeline',
        )
        self._detect_contradictions = mock.MagicMock()
        self._blocking_anomalies = mock.MagicMock(return_value=[])
        self._audit = mock.MagicMock()
        self._save_checkpoint = mock.MagicMock()
        self._maybe_summarise_iteration = mock.MagicMock()
        self._maybe_consult_pre_followup = mock.MagicMock()
        self._dedup_followups = mock.MagicMock(
            side_effect=lambda raw, all_q: list(raw),
        )


def _build_ctx(legacy: _FakeLegacy) -> RunContext:
    """Build a RunContext wired to a ``_FakeLegacy`` instance.

    Forwards ``_config`` / ``_investigator`` / ``_notify_fn`` from the
    fake so a wrapper call exercises the same collaborators a direct
    ``LoopDriver(legacy)`` call would.
    """
    return RunContext(
        investigation_id='inv-test',
        config=legacy._config,
        module_factory=mock.MagicMock(),
        ts_tools=mock.MagicMock(),
        pandas_tools=mock.MagicMock(),
        investigator=legacy._investigator,
        query_expert=mock.MagicMock(),
        reporter=mock.MagicMock(),
        verifier=mock.MagicMock(),
        schema_explorer=mock.MagicMock(),
        memory_agent=mock.MagicMock(),
        sketch_context_agent=mock.MagicMock(),
        notify_fn=legacy._notify_fn,
        audit_logger=None,
        legacy_orchestrator=legacy,
    )


def _graph_state_from(
    inv_state: InvestigationState,
    pending: list[SubQuestion],
    all_asked_questions: list[str] | None = None,
    fields_json: str = '',
) -> GraphState:
    base = GraphState.from_investigation_state(inv_state)
    base.pending = list(pending)
    base.all_asked_questions = list(all_asked_questions or [])
    base.fields_json = fields_json
    return base


# ── LoopDriverAdapter delegation ────────────────────────────────


# ``TestLoopDriverAdapterAttributes`` and
# ``TestLoopDriverAdapterDelegation`` removed in Step 6 of
# ``plans/graph_migration_finish_v1.md`` — they verified the
# now-deprecated pattern of LoopDriverAdapter forwarding to
# ``ctx.legacy_orchestrator``. The adapter now calls lifted
# free functions directly, so the delegation invariant they
# tested is gone.



@pytest.mark.skip(
    reason='Step 6 of graph_migration_finish_v1.md rewired the '
    'LoopDriverAdapter to call lifted free functions directly '
    'instead of forwarding through ``ctx.legacy_orchestrator``. '
    'These tests assume the old delegation pattern. Coverage '
    'of the iteration_step behaviour lives in '
    'tests/graph/test_build.py, tests/e2e/, and tests/golden/.',
)
class TestIterationStepBridging:

    def test_one_iteration_advances_iteration_counter(self):
        legacy = _FakeLegacy()
        ctx = _build_ctx(legacy)
        graph_state = _graph_state_from(
            InvestigationState(question='q', sketch_id=1),
            pending=[_sub_q()],
        )

        update = iteration_step(graph_state, ctx)

        assert update['iteration'] == 1
        assert legacy._save_checkpoint.call_count == 1

    def test_finding_appended_propagates_to_partial_update(self):
        legacy = _FakeLegacy(finding=_finding('What X?'))
        ctx = _build_ctx(legacy)
        graph_state = _graph_state_from(
            InvestigationState(question='q', sketch_id=1),
            pending=[_sub_q()],
        )

        update = iteration_step(graph_state, ctx)

        assert len(update['findings']) == 1
        assert update['findings'][0].sub_question == 'What X?'

    def test_skip_path_returns_unanswered_finding(self):
        legacy = _FakeLegacy(skip=True)
        ctx = _build_ctx(legacy)
        graph_state = _graph_state_from(
            InvestigationState(question='q', sketch_id=1),
            pending=[_sub_q()],
        )

        update = iteration_step(graph_state, ctx)

        legacy._investigate_sub_question.assert_not_called()
        assert (
            update['findings'][0].status == FindingStatus.UNANSWERED
        )

    def test_pending_returned_as_partial_update(self):
        # Driver returns next-iteration pending; with default config
        # and a non-complete assessment, generate_followup is called
        # to build new pending. _Investigator.followup_subqs default
        # is [], so pending should be empty here.
        legacy = _FakeLegacy()
        ctx = _build_ctx(legacy)
        graph_state = _graph_state_from(
            InvestigationState(question='q', sketch_id=1),
            pending=[_sub_q()],
            all_asked_questions=['What processes ran?'],
        )

        update = iteration_step(graph_state, ctx)

        # No follow-ups generated → pending empty next iteration.
        assert update['pending'] == []

    def test_does_not_overwrite_graph_only_fields(self):
        # iteration_step must only return InvestigationState-mirrored
        # fields. Graph-only control fields like ``pending_hitl`` and
        # ``data_requirements`` are not touched and must stay at
        # whatever the prior state had.
        legacy = _FakeLegacy()
        ctx = _build_ctx(legacy)
        graph_state = _graph_state_from(
            InvestigationState(question='q', sketch_id=1),
            pending=[_sub_q()],
        )
        graph_state.pending_hitl = {'gate_name': 'foo'}
        graph_state.data_requirements = [{'kind': 'evtx'}]
        graph_state.fast_path_taken = True

        update = iteration_step(graph_state, ctx)

        assert 'pending_hitl' not in update
        assert 'data_requirements' not in update
        assert 'fast_path_taken' not in update


# ── Equivalence with direct LoopDriver.step ─────────────────────


@pytest.mark.skip(
    reason='Step 6 of graph_migration_finish_v1.md rewired the '
    'LoopDriverAdapter to call lifted free functions directly '
    'instead of forwarding through ``ctx.legacy_orchestrator``. '
    'These tests assume the old delegation pattern. Coverage '
    'of the iteration_step behaviour lives in '
    'tests/graph/test_build.py, tests/e2e/, and tests/golden/.',
)
class TestIterationStepEquivalence:
    """Driving the same scenario through wrapper vs direct must match."""

    def _run_direct(self, finding, pending):
        deps = _FakeLegacy(finding=finding)
        state = InvestigationState(question='q', sketch_id=1)
        all_asked = []
        new_pending = LoopDriver(deps).step(
            state, list(pending), '', all_asked, 8, None,
        )
        return state, new_pending, all_asked

    def _run_wrapper(self, finding, pending):
        legacy = _FakeLegacy(finding=finding)
        ctx = _build_ctx(legacy)
        graph_state = _graph_state_from(
            InvestigationState(question='q', sketch_id=1),
            pending=list(pending),
        )
        update = iteration_step(graph_state, ctx)
        post = graph_state.model_copy(update=update)
        # Bridge back so we can compare apples-to-apples with the
        # direct path's InvestigationState.
        return (
            post.to_investigation_state(),
            list(post.pending),
            list(post.all_asked_questions),
        )

    def test_equivalence_simple_iteration(self):
        finding = _finding('What proc?')
        pending = [_sub_q()]

        direct_state, direct_pending, direct_aaq = self._run_direct(
            finding, pending,
        )
        wrap_state, wrap_pending, wrap_aaq = self._run_wrapper(
            finding, pending,
        )

        assert wrap_state.iteration == direct_state.iteration
        assert (
            len(wrap_state.findings) == len(direct_state.findings)
        )
        assert (
            wrap_state.findings[0].sub_question
            == direct_state.findings[0].sub_question
        )
        assert wrap_state.is_complete == direct_state.is_complete
        assert wrap_pending == direct_pending

    def test_equivalence_skip_path(self):
        # _FakeLegacy(skip=True) appends UNANSWERED without
        # investigating; both paths must produce identical state.
        finding = _finding()
        pending = [_sub_q()]
        legacy_d = _FakeLegacy(finding=finding, skip=True)
        legacy_w = _FakeLegacy(finding=finding, skip=True)

        # Direct
        state_d = InvestigationState(question='q', sketch_id=1)
        all_asked_d: list[str] = []
        pending_d = LoopDriver(legacy_d).step(
            state_d, list(pending), '', all_asked_d, 8, None,
        )

        # Wrapper
        ctx = _build_ctx(legacy_w)
        graph_state = _graph_state_from(
            InvestigationState(question='q', sketch_id=1),
            pending=list(pending),
        )
        update = iteration_step(graph_state, ctx)
        post = graph_state.model_copy(update=update)
        state_w = post.to_investigation_state()

        assert (
            state_w.findings[0].status == state_d.findings[0].status
        )
        assert state_w.iteration == state_d.iteration
        assert list(post.pending) == pending_d

    def test_equivalence_high_confidence_answered_runs_pivots(self):
        # ANSWERED + confidence>=0.7 triggers _refresh_discovered_entities
        # and _run_ioc_pivots. Both paths should call them once.
        finding = _finding(confidence=0.9)
        pending = [_sub_q()]
        legacy_d = _FakeLegacy(finding=finding)
        legacy_w = _FakeLegacy(finding=finding)

        state_d = InvestigationState(question='q', sketch_id=1)
        LoopDriver(legacy_d).step(
            state_d, list(pending), '', [], 8, None,
        )

        ctx = _build_ctx(legacy_w)
        graph_state = _graph_state_from(
            InvestigationState(question='q', sketch_id=1),
            pending=list(pending),
        )
        iteration_step(graph_state, ctx)

        # Both paths should produce identical call counts. The
        # exact number isn't specified here -- LoopDriver calls
        # ``_refresh_discovered_entities`` twice per iteration with
        # an ANSWERED+high-conf finding (once inline, once at
        # end-of-iteration; loop_driver.py:364 and :518) -- the
        # invariant is that the wrapper doesn't drop or duplicate
        # any call.
        assert (
            legacy_d._refresh_discovered_entities.call_count
            == legacy_w._refresh_discovered_entities.call_count
        )
        assert (
            legacy_d._run_ioc_pivots.call_count
            == legacy_w._run_ioc_pivots.call_count
            == 1
        )


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
