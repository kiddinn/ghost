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
"""Tests for HITL pause/resume helpers and the host loop.

Two surfaces:

1. Unit tests for the pure helpers in ``graph/hitl.py``: payload
   builders, response folding, audit-log repair.
2. End-to-end pause/resume tests that build a Burr application,
   run it through a HITL gate, simulate the analyst response, and
   assert the post-resume state routes correctly. One test per
   outer gate: ``consult_post_decomposition`` and
   ``consult_post_verification``.
"""

from pathlib import Path
from unittest import mock

import pytest

from ghost_investigator.graph.build_burr import (
    DEFAULT_HALT_AFTER,
    GRAPH_STATE_KEY,
    build_burr_app,
)
from ghost_investigator.graph.hitl import (
    build_post_decomposition_payload,
    build_post_verification_payload,
    fold_analyst_response,
    repair_audit_log,
    run_with_hitl,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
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


def _schema(total_events: int = 100000) -> SchemaSummary:
    return SchemaSummary(
        total_events=total_events,
        time_range_start='2024-01-01',
        time_range_end='2024-03-15',
        data_sources=['windows:evtx:record'],
        key_fields=[],
        description='Sketch.',
    )


def _sub_q(text: str = 'sq1', priority: int = 1) -> SubQuestion:
    return SubQuestion(
        hypothesis='test hypothesis.', question=text, data_requirements='evt', priority=priority,
    )


def _state_with_pending() -> GraphState:
    # Three sub-questions so the post-decomposition gate fires.
    # Narrow plans (<3) skip the consult by design (Phase 7 follow-on).
    plan = InvestigationPlan(
        sub_questions=[
            _sub_q('Were there RDP sessions?'),
            _sub_q('Was credential dumping observed?'),
            _sub_q('Did exfil happen via SMB?'),
        ],
        reasoning='Focus on lateral movement.',
    )
    return GraphState(
        question='Was there lateral movement?',
        sketch_id=42,
        schema=_schema(),
        plan=plan,
        pending=list(plan.sub_questions),
        all_asked_questions=[
            'Were there RDP sessions?',
            'Was credential dumping observed?',
            'Did exfil happen via SMB?',
        ],
    )


def _state_with_failed_verification() -> GraphState:
    outcome = VerificationOutcome(
        verifications=[
            FindingVerification(
                sub_question='sq1',
                verdict=FindingVerdict.UNSUPPORTED,
                rationale='Evidence overreaches the claim.',
                remediation_directive='Tighten the time window.',
            ),
        ],
        passed=False,
        round_number=1,
        unresolved=['sq1'],
    )
    return GraphState(
        question='Was there lateral movement?',
        sketch_id=42,
        schema=_schema(),
        findings=[
            SubQuestionFinding(
                sub_question='sq1',
                status=FindingStatus.ANSWERED,
                evidence_summary='claim',
                confidence=0.8,
                confidence_explanation='10 hits',
            ),
        ],
        verification_rounds=[outcome],
        verification_round=1,
        final_assessment=InvestigationAssessment(
            is_complete=True,
            missing_aspects=[],
            conclusion='c',
            confidence=0.7,
        ),
    )


# ── Payload builders ────────────────────────────────────────────


class TestBuildPostDecompositionPayload:

    def test_payload_contains_question_reasoning_and_sub_questions(
        self,
    ):
        state = _state_with_pending()

        payload = build_post_decomposition_payload(state)

        assert payload['gate_name'] == 'consult_post_decomposition'
        assert (
            payload['decision_point'] == 'post_decomposition'
        )
        assert state.question in payload['situation']
        assert (
            'Focus on lateral movement.' in payload['situation']
        )
        assert (
            'Were there RDP sessions?' in payload['situation']
        )
        assert payload['options'] is None
        assert payload['payload']['pending_count'] == 3


class TestBuildPostVerificationPayload:

    def test_payload_includes_round_and_flagged_summary(self):
        state = _state_with_failed_verification()

        payload = build_post_verification_payload(state)

        assert payload['gate_name'] == 'consult_post_verification'
        assert (
            'unsupported' in payload['situation'].lower()
        )
        assert (
            'Evidence overreaches' in payload['situation']
        )
        assert payload['options'] == [
            'accept', 'override:<text>', 'more:<text>',
        ]
        assert payload['payload']['round_number'] == 1
        assert payload['payload']['unresolved_count'] == 1

    def test_raises_without_verification_rounds(self):
        state = GraphState(question='q', sketch_id=1)

        with pytest.raises(ValueError, match='no verification'):
            build_post_verification_payload(state)


# ── Fold analyst response ───────────────────────────────────────


class TestFoldAnalystResponse:

    def test_clears_pending_hitl_and_appends_guidance(self):
        state = _state_with_pending()
        state.pending_hitl = build_post_decomposition_payload(state)

        update = fold_analyst_response(state, 'narrow to RDP only')

        assert update['pending_hitl'] is None
        assert len(update['analyst_guidance']) == 1
        entry = update['analyst_guidance'][0]
        assert entry['gate_name'] == 'consult_post_decomposition'
        assert entry['response'] == 'narrow to RDP only'

    def test_preserves_existing_guidance_entries(self):
        state = _state_with_pending()
        state.analyst_guidance = [
            {'gate_name': 'prior', 'response': 'previous'},
        ]
        state.pending_hitl = build_post_decomposition_payload(state)

        update = fold_analyst_response(state, 'new response')

        assert len(update['analyst_guidance']) == 2
        assert (
            update['analyst_guidance'][0]['response'] == 'previous'
        )

    def test_raises_without_active_gate(self):
        state = GraphState(question='q', sketch_id=1)

        with pytest.raises(ValueError, match='active HITL gate'):
            fold_analyst_response(state, 'response')


# ── Audit log repair ────────────────────────────────────────────


class TestRepairAuditLog:

    def test_no_op_for_missing_file(self, tmp_path: Path):
        dropped = repair_audit_log(tmp_path / 'no.jsonl')
        assert dropped == 0

    def test_no_op_for_clean_file(self, tmp_path: Path):
        path = tmp_path / 'audit.jsonl'
        path.write_text('{"a": 1}\n{"b": 2}\n')

        dropped = repair_audit_log(path)

        assert dropped == 0
        assert path.read_text() == '{"a": 1}\n{"b": 2}\n'

    def test_truncates_incomplete_trailing_line(
        self, tmp_path: Path,
    ):
        path = tmp_path / 'audit.jsonl'
        path.write_text('{"a": 1}\n{"b": 2}\n{"c":')

        dropped = repair_audit_log(path)

        assert dropped == len('{"c":')
        assert path.read_text() == '{"a": 1}\n{"b": 2}\n'

    def test_drops_entire_file_when_no_newlines(
        self, tmp_path: Path,
    ):
        path = tmp_path / 'audit.jsonl'
        path.write_text('partial-no-newline')

        dropped = repair_audit_log(path)

        assert dropped == len('partial-no-newline')
        assert path.read_text() == ''

    def test_no_op_for_empty_file(self, tmp_path: Path):
        path = tmp_path / 'audit.jsonl'
        path.write_text('')

        dropped = repair_audit_log(path)

        assert dropped == 0


# ── End-to-end pause/resume ─────────────────────────────────────


def _build_minimal_ctx(
    *, human_query_fn=None,
    legacy_orchestrator=None,
) -> RunContext:
    """RunContext for HITL e2e tests; tunes config for short paths."""
    config = mock.MagicMock()
    config.investigation.fast_path_threshold = 100
    config.investigation.max_iterations = 3
    config.investigation.max_sub_questions = 3
    config.verifier.enabled = False
    config.verifier.max_remediation_rounds = 0
    config.verifier.hitl_on_failure = False
    config.falsification.enabled = False
    config.anti_forensics = None

    ctx = RunContext(
        investigation_id='inv-hitl',
        config=config,
        module_factory=mock.MagicMock(),
        ts_tools=mock.MagicMock(),
        pandas_tools=mock.MagicMock(),
        investigator=mock.MagicMock(),
        query_expert=mock.MagicMock(),
        reporter=mock.MagicMock(),
        verifier=mock.MagicMock(),
        schema_explorer=mock.MagicMock(),
        memory_agent=None,
        sketch_context_agent=mock.MagicMock(),
        notify_fn=mock.MagicMock(),
        audit_logger=None,
        human_query_fn=human_query_fn,
        learn_enabled=False,
        cache_dir=None,
        legacy_orchestrator=(
            legacy_orchestrator or mock.MagicMock()
        ),
    )
    # Wire the optional library/module/runner fields so node bodies
    # that reach for them via getattr don't trip over None.
    ctx.playbook_library = mock.MagicMock()
    ctx.template_library = mock.MagicMock()
    ctx.baseline_library = mock.MagicMock()
    ctx.interpret_negative_module = mock.MagicMock()
    ctx.validate_finding_module = mock.MagicMock()
    ctx.sub_question_runner = mock.MagicMock()
    return ctx


class TestPostDecompositionPauseResume:

    def test_run_halts_at_consult_post_decomposition_when_human_fn_set(
        self,
    ):
        prompts_seen = []

        def fake_human(prompt, options):
            prompts_seen.append(prompt)
            return 'looks good, proceed'

        ctx = _build_minimal_ctx(human_query_fn=fake_human)
        # Pre-populate state with a decomposed plan + pending so
        # data_sufficiency_check routes to the HITL gate.
        state = _state_with_pending()
        # Skip explore_schema by setting resumed_from_checkpoint?
        # Cleaner: pre-populate so explore_schema is a no-op (schema
        # is set) and try_fast_path falls through (above threshold).
        state.fast_path_taken = False
        state.fields_json = '{}'
        # Tune ctx.investigator.assess so iteration_step doesn't run
        # forever -- make pending empty after the gate so we route to
        # synthesise_empty_assessment then compile_report.
        ctx.investigator.assess.return_value = (
            InvestigationAssessment(
                is_complete=True,
                missing_aspects=[],
                conclusion='done',
                confidence=0.9,
            )
        )
        ctx.reporter.compile_report.return_value = mock.MagicMock(
            name='report',
        )
        # Stub legacy orchestrator pieces that explore/scan/fast_path
        # would call so they're inert no-ops.
        ctx.legacy_orchestrator._explore_schema = mock.MagicMock()
        ctx.legacy_orchestrator._scan_anti_forensics = mock.MagicMock()
        ctx.legacy_orchestrator._try_fast_path = mock.MagicMock(
            return_value=False,
        )
        # decompose_question replaces the plan with the same one we
        # pre-populated.
        ctx.investigator.decompose.return_value = (
            state.plan, ['TA0008'],
        )
        ctx.playbook_library.match.return_value = None

        with mock.patch(
            'ghost_investigator.platform_detection.detect_all_platforms',
            return_value=['windows'],
        ):
            app = build_burr_app(ctx, state, db_path=None)
            # First halt should be at consult_post_decomposition.
            action_obj, _result, halted_state = app.run(
                halt_after=list(DEFAULT_HALT_AFTER),
            )

        assert action_obj.name == 'consult_post_decomposition'
        gs: GraphState = halted_state[GRAPH_STATE_KEY]
        assert gs.pending_hitl is not None
        assert (
            gs.pending_hitl['gate_name']
            == 'consult_post_decomposition'
        )

    def test_host_loop_resumes_after_analyst_response(self):
        prompts_seen = []

        def fake_human(prompt, options):
            prompts_seen.append(prompt)
            return 'looks good'

        ctx = _build_minimal_ctx(human_query_fn=fake_human)
        state = _state_with_pending()
        state.fast_path_taken = False
        state.fields_json = '{}'

        ctx.investigator.assess.return_value = (
            InvestigationAssessment(
                is_complete=True,
                missing_aspects=[],
                conclusion='done',
                confidence=0.9,
            )
        )
        sentinel_report = mock.MagicMock(name='report')
        ctx.reporter.compile_report.return_value = sentinel_report
        ctx.legacy_orchestrator._explore_schema = mock.MagicMock()
        ctx.legacy_orchestrator._scan_anti_forensics = mock.MagicMock()
        ctx.legacy_orchestrator._try_fast_path = mock.MagicMock(
            return_value=False,
        )
        ctx.investigator.decompose.return_value = (
            state.plan, ['TA0008'],
        )
        ctx.playbook_library.match.return_value = None

        # Make iteration_step a no-op that marks complete so the run
        # finishes without LoopDriver internals firing.
        def _fake_step(*args, **kwargs):
            inv_state = args[0]
            inv_state.advance_iteration()
            inv_state.mark_complete(InvestigationAssessment(
                is_complete=True,
                missing_aspects=[],
                conclusion='c',
                confidence=0.9,
            ))
            return []
        ctx.legacy_orchestrator._loop_driver = mock.MagicMock()
        with mock.patch(
            'ghost_investigator.platform_detection.detect_all_platforms',
            return_value=['windows'],
        ), mock.patch(
            'ghost_investigator.graph.iteration.LoopDriver',
        ) as mock_driver_cls:
            mock_driver_cls.return_value.step.side_effect = (
                _fake_step
            )

            app = build_burr_app(ctx, state, db_path=None)
            result = run_with_hitl(app, ctx)

        # Analyst was prompted exactly once.
        assert len(prompts_seen) == 1
        assert (
            'Were there RDP sessions?' in prompts_seen[0]
        )
        # Run reached the terminal node and produced a result.
        assert result is not None
        # Final state has pending_hitl cleared and analyst response
        # appended.
        gs: GraphState = app.state[GRAPH_STATE_KEY]
        assert gs.pending_hitl is None
        assert gs.analyst_guidance[-1]['response'] == 'looks good'


class TestPostVerificationPauseResume:

    def _ctx_for_verifier(self, human_query_fn):
        ctx = _build_minimal_ctx(human_query_fn=human_query_fn)
        ctx.config.verifier.enabled = True
        ctx.config.verifier.max_remediation_rounds = 0
        ctx.config.verifier.hitl_on_failure = True
        return ctx

    def _state_for_verifier_gate(self):
        # Pre-populated so we skip schema/decompose/iteration and
        # go straight to verify_findings -> consult_post_verification.
        state = GraphState(
            question='q',
            sketch_id=42,
            schema=_schema(),
            findings=[
                SubQuestionFinding(
                    sub_question='sq1',
                    status=FindingStatus.ANSWERED,
                    evidence_summary='claim',
                    confidence=0.8,
                    confidence_explanation='hits',
                ),
            ],
            final_assessment=InvestigationAssessment(
                is_complete=True,
                missing_aspects=[],
                conclusion='c',
                confidence=0.8,
            ),
            is_complete=True,
            resumed_from_checkpoint=True,
            verification_round=0,
        )
        return state

    def test_halts_at_consult_post_verification(self):
        prompts_seen = []

        def fake_human(prompt, options):
            prompts_seen.append((prompt, options))
            return 'accept'

        ctx = self._ctx_for_verifier(fake_human)
        state = self._state_for_verifier_gate()

        # When resumed_from_checkpoint=True and pending=[], the
        # init -> iteration_step transition fires; then iteration_step
        # exits because pending=[]. is_iteration_cap_hit is True
        # (iteration=0 >= 0... no). Actually is_iteration_cap_hit
        # needs iteration >= max_iterations. 0 < 3 so it's False.
        # has_no_final_assessment is False (we set one). So routes
        # to verify_findings.
        outcome = VerificationOutcome(
            verifications=[
                FindingVerification(
                    sub_question='sq1',
                    verdict=FindingVerdict.UNSUPPORTED,
                    rationale='r',
                    remediation_directive=None,
                ),
            ],
            passed=False,
            round_number=0,
            unresolved=['sq1'],
        )
        ctx.verifier.verify_findings.return_value = outcome

        # Stub iteration_step's LoopDriver so it doesn't actually
        # iterate -- just exits immediately.
        with mock.patch(
            'ghost_investigator.graph.iteration.LoopDriver',
        ) as mock_driver_cls:
            mock_driver_cls.return_value.step.return_value = []

            app = build_burr_app(ctx, state, db_path=None)
            action_obj, _result, halted_state = app.run(
                halt_after=list(DEFAULT_HALT_AFTER),
            )

        assert action_obj.name == 'consult_post_verification'
        gs: GraphState = halted_state[GRAPH_STATE_KEY]
        assert gs.pending_hitl is not None
        assert (
            gs.pending_hitl['gate_name']
            == 'consult_post_verification'
        )
        assert gs.analyst_consulted_in_verify is True

    def test_more_response_routes_to_remediate(self):
        # Verify the post-resume edge predicate (analyst_requested_more_remediation)
        # routes correctly when analyst replies 'more:'.
        responses = iter(['more: tighten time window'])

        def fake_human(prompt, options):
            return next(responses)

        ctx = self._ctx_for_verifier(fake_human)
        state = self._state_for_verifier_gate()

        outcome = VerificationOutcome(
            verifications=[
                FindingVerification(
                    sub_question='sq1',
                    verdict=FindingVerdict.UNSUPPORTED,
                    rationale='r',
                    remediation_directive=None,
                ),
            ],
            passed=False,
            round_number=0,
            unresolved=['sq1'],
        )
        passed_outcome = VerificationOutcome(
            verifications=[],
            passed=True,
            round_number=1,
            unresolved=[],
        )
        # First verify_findings returns failing outcome; second
        # (after remediation) returns passing.
        ctx.verifier.verify_findings.side_effect = [
            outcome, passed_outcome,
        ]
        # remediate_flagged calls the runner; stub it to do nothing.
        ctx.sub_question_runner.run = mock.MagicMock()
        ctx.investigator.assess.return_value = (
            InvestigationAssessment(
                is_complete=True,
                missing_aspects=[],
                conclusion='c',
                confidence=0.8,
            )
        )
        ctx.reporter.compile_report.return_value = mock.MagicMock(
            name='report',
        )

        with mock.patch(
            'ghost_investigator.graph.iteration.LoopDriver',
        ) as mock_driver_cls:
            mock_driver_cls.return_value.step.return_value = []

            app = build_burr_app(ctx, state, db_path=None)
            result = run_with_hitl(app, ctx)

        # The host loop saw the 'more:' response, folded it, and
        # the post-resume edge routed to remediate_flagged → second
        # verify_findings round → exits cleanly.
        assert result is not None
        gs: GraphState = app.state[GRAPH_STATE_KEY]
        assert gs.pending_hitl is None
        assert (
            gs.analyst_guidance[-1]['response']
            == 'more: tighten time window'
        )
        # Two verification rounds recorded (initial + after-remediate).
        assert len(gs.verification_rounds) == 2


# ── Host loop sanity ────────────────────────────────────────────


class TestHostLoopErrors:

    def test_auto_defaults_when_hitl_fires_without_human_query_fn(self):
        # Previously: ``run_with_hitl`` raised RuntimeError when a
        # gate fired without a human channel. New behaviour: log a
        # warning, synthesise an empty response (every gate parser
        # treats this as the safe non-destructive default), and
        # continue. The fold loops back through and the next halt
        # is the terminal package_result.
        ctx = _build_minimal_ctx(human_query_fn=None)
        state = _state_with_pending()
        state.pending_hitl = build_post_decomposition_payload(state)

        from burr.core.action import FunctionRepresentingAction
        mock_app = mock.MagicMock()
        # First halt: HITL gate. Second halt: terminal.
        hitl_action = mock.MagicMock(
            spec=FunctionRepresentingAction,
        )
        hitl_action.name = 'consult_post_decomposition'
        hitl_state_obj = mock.MagicMock()
        hitl_state_obj.__getitem__ = (
            lambda self, k: state if k == GRAPH_STATE_KEY else None
        )
        hitl_state_obj.update = lambda **kw: hitl_state_obj

        terminal_action = mock.MagicMock(
            spec=FunctionRepresentingAction,
        )
        terminal_action.name = 'package_result'

        mock_app.run.side_effect = [
            (hitl_action, {}, hitl_state_obj),
            (
                terminal_action,
                {'_investigation_result': 'OK'},
                hitl_state_obj,
            ),
        ]

        result = run_with_hitl(mock_app, ctx)
        assert result == 'OK'
        # The auto-default notify event fired.
        events = [
            c.args[0]
            for c in ctx.notify_fn.call_args_list
            if c.args
        ]
        assert 'hitl_auto_default' in events

    def test_raises_on_unexpected_halt(self):
        ctx = _build_minimal_ctx(human_query_fn=lambda *_: 'ok')

        # Halt on an action that's neither HITL nor terminal --
        # state.pending_hitl is None.
        clean_state = GraphState(question='q', sketch_id=1)
        from burr.core.action import FunctionRepresentingAction
        mock_app = mock.MagicMock()
        mock_action = mock.MagicMock(spec=FunctionRepresentingAction)
        mock_action.name = 'init'
        mock_state_obj = mock.MagicMock()
        mock_state_obj.__getitem__ = (
            lambda self, k: clean_state
            if k == GRAPH_STATE_KEY else None
        )
        mock_app.run.return_value = (
            mock_action, {}, mock_state_obj,
        )

        with pytest.raises(RuntimeError, match='wiring bug'):
            run_with_hitl(mock_app, ctx)


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
