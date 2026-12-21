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
"""Per-node unit tests for ``ghost_investigator/graph/nodes.py``.

For each node, assert (i) it returns the documented partial-state
update, (ii) it calls only the documented ``ctx`` collaborators, and
(iii) it emits the documented ``notify_fn`` events. Collaborators
(agents, tools, libraries, the sub-question runner) are mocked at the
``ctx`` boundary; their underlying behaviour is covered by their own
test suites.
"""

from unittest import mock

import pandas as pd
import pytest

from ghost_investigator.graph.data_sufficiency import (
    data_sufficiency_check,
)
from ghost_investigator.graph.nodes import (
    apply_verification_demotions,
    compile_report,
    consult_post_decomposition,
    consult_post_verification,
    decompose_question,
    explore_schema,
    init,
    label_iteration_cap,
    package_result,
    record_post_investigation,
    remediate_flagged,
    scan_anti_forensics,
    synthesise_empty_assessment,
    try_fast_path,
    verify_findings,
)
from ghost_investigator.graph.state import GraphState
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    CompletionReason,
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


# ── Test helpers ────────────────────────────────────────────────


def _mock_ctx(
    human_query_fn=None,
    audit_logger=None,
    fast_path_threshold=5000,
    max_sub_questions=5,
):
    """Build a ``RunContext``-shaped mock for node tests.

    Returns a ``MagicMock`` with attribute access for every field
    nodes read on ``ctx``. ``notify_fn`` is a mock so we can assert
    on emitted events; ``config`` is configured with the knobs nodes
    actually read so callers can override per test.
    """
    ctx = mock.MagicMock()
    ctx.investigation_id = 'inv-test'
    ctx.notify_fn = mock.MagicMock()
    ctx.human_query_fn = human_query_fn
    ctx.audit_logger = audit_logger
    ctx.learn_enabled = True
    ctx.config.investigation.fast_path_threshold = fast_path_threshold
    ctx.config.investigation.max_sub_questions = max_sub_questions
    return ctx


def _populated_schema(total_events: int = 100000) -> SchemaSummary:
    return SchemaSummary(
        total_events=total_events,
        time_range_start='2024-01-01',
        time_range_end='2024-03-15',
        data_sources=['windows:evtx:record'],
        key_fields=[],
        description='Windows.',
    )


# ── Lifecycle nodes ─────────────────────────────────────────────


class TestInit:

    def test_init_emits_starting_event_for_fresh_run(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx()

        update = init(state, ctx)

        assert update == {}
        assert not any(
            call.args[0] == 'checkpoint_resumed'
            for call in ctx.notify_fn.call_args_list
        )

    def test_init_emits_resumed_event_when_resumed(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            iteration=3,
            resumed_from_checkpoint=True,
        )
        ctx = _mock_ctx()

        update = init(state, ctx)

        assert update == {}
        ctx.notify_fn.assert_any_call('checkpoint_resumed', {
            'iteration': 3,
            'findings': 0,
        })


class TestPackageResult:

    def test_package_result_builds_investigation_result(self):
        state = GraphState(
            question='q',
            sketch_id=42,
            iteration=2,
            findings=[
                SubQuestionFinding(
                    sub_question='sq1',
                    status=FindingStatus.ANSWERED,
                    evidence_summary='ok',
                    confidence=0.7,
                    confidence_explanation='1 hit',
                ),
            ],
            final_assessment=InvestigationAssessment(
                is_complete=True,
                missing_aspects=[],
                conclusion='c',
                confidence=0.9,
            ),
        )
        ctx = _mock_ctx()

        update = package_result(state, ctx)

        result = update['_investigation_result']
        assert result.sketch_id == '42'
        assert result.iterations_used == 2
        assert len(result.findings) == 1
        ctx.notify_fn.assert_any_call(
            'investigation_complete',
            {
                'iterations_used': 2,
                'finding_count': 1,
                'is_complete': True,
            },
        )


# ── Data-sufficiency seam ───────────────────────────────────────


class TestDataSufficiencyNoOp:

    def test_data_sufficiency_check_is_no_op_in_v1(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx()

        update = data_sufficiency_check(state, ctx)

        assert update == {}
        ctx.notify_fn.assert_not_called()


# ── Schema and anti-forensics ───────────────────────────────────


class TestExploreSchema:

    def test_explore_schema_skips_when_already_populated(self):
        schema = _populated_schema()
        state = GraphState(question='q', sketch_id=1, schema=schema)
        ctx = _mock_ctx()

        update = explore_schema(state, ctx)

        assert update == {}
        ctx.ts_tools.discover_fields.assert_not_called()
        ctx.schema_explorer.explore.assert_not_called()

    def test_explore_schema_populates_via_explorer(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx()
        target_schema = _populated_schema()
        ctx.ts_tools.discover_fields.return_value = {
            'total_events': 100000,
            'fields': [{'name': 'data_type'}],
        }
        ctx.schema_explorer.explore.return_value = target_schema

        update = explore_schema(state, ctx)

        assert update['schema'] == target_schema
        ctx.ts_tools.discover_fields.assert_called_once()
        ctx.schema_explorer.explore.assert_called_once()
        ctx.notify_fn.assert_any_call('schema_discovery_start', {})
        ctx.notify_fn.assert_any_call(
            'schema_discovery_done', {'total_events': 100000},
        )

    def test_explore_schema_handles_value_error_gracefully(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx()
        ctx.ts_tools.discover_fields.side_effect = ValueError('boom')

        update = explore_schema(state, ctx)

        assert update['schema'].total_events == 0
        assert (
            'Schema discovery failed'
            in update['schema'].description
        )


class TestScanAntiForensics:

    def test_scan_anti_forensics_calls_scanner(self):
        state = GraphState(
            question='q', sketch_id=1, schema=_populated_schema(),
        )
        ctx = _mock_ctx()
        with mock.patch(
            'ghost_investigator.anti_forensics.scan_for_tampering',
            return_value=[],
        ) as scanner:
            update = scan_anti_forensics(state, ctx)

        assert update.get('tampering_signals') == []
        scanner.assert_called_once()

    def test_scan_anti_forensics_skips_without_config(self):
        state = GraphState(
            question='q', sketch_id=1, schema=_populated_schema(),
        )
        ctx = _mock_ctx()
        ctx.config.anti_forensics = None

        with mock.patch(
            'ghost_investigator.anti_forensics.scan_for_tampering',
        ) as scanner:
            update = scan_anti_forensics(state, ctx)

        assert update == {}
        scanner.assert_not_called()

    def test_scan_anti_forensics_skips_without_schema(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx()

        with mock.patch(
            'ghost_investigator.anti_forensics.scan_for_tampering',
        ) as scanner:
            update = scan_anti_forensics(state, ctx)

        assert update == {}
        scanner.assert_not_called()


# ── Fast path / decomposition / hypotheses ──────────────────────


class TestTryFastPath:

    def test_try_fast_path_skips_when_above_threshold(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            schema=_populated_schema(total_events=100000),
        )
        ctx = _mock_ctx(fast_path_threshold=1000)

        update = try_fast_path(state, ctx)

        assert update == {'fast_path_taken': False}
        ctx.ts_tools.execute_query.assert_not_called()

    def test_try_fast_path_takes_path_when_assessment_complete(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            schema=_populated_schema(total_events=10),
        )
        ctx = _mock_ctx(fast_path_threshold=1000)
        ctx.ts_tools.execute_query.return_value = pd.DataFrame(
            [{'message': 'evt'}],
        )
        ctx.pandas_tools.summarize_results.return_value = 'one event'
        ctx.investigator.assess.return_value = InvestigationAssessment(
            is_complete=True,
            missing_aspects=[],
            conclusion='c',
            confidence=0.7,
        )

        update = try_fast_path(state, ctx)

        assert update['fast_path_taken'] is True
        assert update['is_complete'] is True
        assert len(update['findings']) == 1
        assert update['iteration'] == 1
        ctx.notify_fn.assert_any_call(
            'fast_path_complete', {'confidence': 0.7},
        )

    def test_try_fast_path_falls_through_when_assessment_incomplete(
        self,
    ):
        state = GraphState(
            question='q',
            sketch_id=1,
            schema=_populated_schema(total_events=10),
        )
        ctx = _mock_ctx(fast_path_threshold=1000)
        ctx.ts_tools.execute_query.return_value = pd.DataFrame(
            [{'message': 'evt'}],
        )
        ctx.pandas_tools.summarize_results.return_value = 'one'
        ctx.investigator.assess.return_value = InvestigationAssessment(
            is_complete=False,
            missing_aspects=['more'],
            conclusion='c',
            confidence=0.4,
        )

        update = try_fast_path(state, ctx)

        assert update['fast_path_taken'] is False
        assert update['iteration'] == 1
        assert len(update['findings']) == 1


class TestDecomposeQuestion:

    def test_decompose_question_returns_pending_and_plan(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            schema=_populated_schema(total_events=100000),
        )
        ctx = _mock_ctx(
            fast_path_threshold=1000, max_sub_questions=5,
        )
        plan = InvestigationPlan(
            sub_questions=[
                SubQuestion(
                    hypothesis='test hypothesis.', question='sq1',
                    data_requirements='evt',
                    priority=1,
                ),
                SubQuestion(
                    hypothesis='test hypothesis.', question='sq2',
                    data_requirements='evt',
                    priority=2,
                ),
            ],
            reasoning='r',
        )
        ctx.investigator.decompose.return_value = (
            plan, ['TA0001'],
        )
        ctx.playbook_library.match.return_value = None

        with mock.patch(
            'ghost_investigator.platform_detection.detect_all_platforms',
            return_value=['windows'],
        ):
            update = decompose_question(state, ctx)

        assert update['plan'] is plan
        assert update['tactic_ids'] == ['TA0001']
        assert len(update['pending']) == 2
        assert update['all_asked_questions'] == ['sq1', 'sq2']

    def test_small_sketch_keeps_every_sub_question(self):
        # The agentic worker has its own caps; small sketches are not
        # cut to three sub-questions.
        state = GraphState(
            question='q',
            sketch_id=1,
            schema=_populated_schema(total_events=10),
        )
        ctx = _mock_ctx(
            fast_path_threshold=1000, max_sub_questions=10,
        )
        sub_qs = [
            SubQuestion(
                hypothesis='test hypothesis.', question='sq{0:d}'.format(i),
                data_requirements='evt',
                priority=(i % 5) + 1,
            )
            for i in range(10)
        ]
        ctx.investigator.decompose.return_value = (
            InvestigationPlan(
                sub_questions=sub_qs, reasoning='r',
            ),
            ['TA0001'],
        )
        ctx.playbook_library.match.return_value = None

        with mock.patch(
            'ghost_investigator.platform_detection.detect_all_platforms',
            return_value=['windows'],
        ):
            update = decompose_question(state, ctx)

        assert len(update['pending']) == 10

    def test_decompose_question_skips_without_schema(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx()

        update = decompose_question(state, ctx)

        assert update == {}
        ctx.investigator.decompose.assert_not_called()


# ── HITL gates ──────────────────────────────────────────────────


class TestConsultPostDecomposition:

    def _three_subq(self):
        # Narrow plans (<3) skip the gate by design; tests that
        # exercise the gate firing need >=3 sub-questions.
        return [
            SubQuestion(
                hypothesis='test hypothesis.', question=q,
                data_requirements='evt', priority=1,
            )
            for q in ('sq1', 'sq2', 'sq3')
        ]

    def test_consult_post_decomposition_builds_payload(self):
        pending = self._three_subq()
        state = GraphState(
            question='q',
            sketch_id=1,
            plan=InvestigationPlan(
                sub_questions=list(pending),
                reasoning='r',
            ),
            pending=pending,
        )
        ctx = _mock_ctx(human_query_fn=lambda *_: 'ok')

        update = consult_post_decomposition(state, ctx)

        payload = update['pending_hitl']
        assert payload['gate_name'] == 'consult_post_decomposition'
        assert 'sq1' in payload['situation']
        ctx.notify_fn.assert_any_call(
            'hitl_gate_pending',
            {'gate_name': 'consult_post_decomposition'},
        )

    def test_consult_post_decomposition_skips_narrow_plan(self):
        # 2 sub-questions = narrow. No prompt fires even with
        # human_query_fn bound -- the decomposer already capped
        # the work and re-asking the analyst is theatre.
        pending = self._three_subq()[:2]
        state = GraphState(
            question='q',
            sketch_id=1,
            plan=InvestigationPlan(
                sub_questions=list(pending),
                reasoning='r',
            ),
            pending=pending,
        )
        ctx = _mock_ctx(human_query_fn=lambda *_: 'ok')

        update = consult_post_decomposition(state, ctx)

        assert update == {}

    def test_consult_post_decomposition_skips_without_human_fn(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            pending=[
                SubQuestion(
                    hypothesis='test hypothesis.', question='sq1',
                    data_requirements='evt',
                    priority=1,
                ),
            ],
        )
        ctx = _mock_ctx(human_query_fn=None)

        update = consult_post_decomposition(state, ctx)

        assert update == {}


class TestConsultPostVerification:

    def test_consult_post_verification_builds_payload(self):
        outcome = VerificationOutcome(
            verifications=[
                FindingVerification(
                    sub_question='sq1',
                    verdict=FindingVerdict.UNSUPPORTED,
                    rationale='overreach',
                    remediation_directive=None,
                ),
            ],
            passed=False,
            round_number=0,
            unresolved=['sq1'],
        )
        state = GraphState(
            question='q',
            sketch_id=1,
            verification_rounds=[outcome],
        )
        ctx = _mock_ctx(human_query_fn=lambda *_: 'accept')

        update = consult_post_verification(state, ctx)

        payload = update['pending_hitl']
        assert payload['gate_name'] == 'consult_post_verification'
        assert 'overreach' in payload['situation']
        assert update['analyst_consulted_in_verify'] is True

    def test_consult_post_verification_skips_without_rounds(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx(human_query_fn=lambda *_: 'accept')

        update = consult_post_verification(state, ctx)

        assert update == {}


# ── Loop bookkeeping ────────────────────────────────────────────


class TestLabelIterationCap:

    def test_label_iteration_cap_stamps_assessment(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            iteration=3,
            final_assessment=InvestigationAssessment(
                is_complete=False,
                missing_aspects=['something'],
                conclusion='partial',
                confidence=0.4,
            ),
        )
        ctx = _mock_ctx()

        update = label_iteration_cap(state, ctx)

        assert update['is_complete'] is True
        assert (
            update['final_assessment'].completion_reason
            == CompletionReason.ITERATION_CAP
        )

    def test_label_iteration_cap_no_op_when_already_complete(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            final_assessment=InvestigationAssessment(
                is_complete=True,
                missing_aspects=[],
                conclusion='c',
                confidence=0.9,
            ),
        )
        ctx = _mock_ctx()

        update = label_iteration_cap(state, ctx)

        assert update == {}


class TestSynthesiseEmptyAssessment:

    def test_synthesise_empty_assessment_seeds_default(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx()

        update = synthesise_empty_assessment(state, ctx)

        assert update['final_assessment'].is_complete is False
        assert update['final_assessment'].confidence == 0.0

    def test_synthesise_empty_assessment_skips_when_present(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            final_assessment=InvestigationAssessment(
                is_complete=False,
                missing_aspects=['something'],
                conclusion='c',
                confidence=0.4,
            ),
        )
        ctx = _mock_ctx()

        update = synthesise_empty_assessment(state, ctx)

        assert update == {}


# ── Verification chain ──────────────────────────────────────────


class TestVerifyFindings:

    def test_verify_findings_appends_outcome(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            findings=[
                SubQuestionFinding(
                    sub_question='sq1',
                    status=FindingStatus.ANSWERED,
                    evidence_summary='ok',
                    confidence=0.8,
                    confidence_explanation='10 hits',
                ),
            ],
        )
        ctx = _mock_ctx()
        outcome = VerificationOutcome(
            verifications=[],
            passed=True,
            round_number=0,
            unresolved=[],
        )
        ctx.verifier.verify_findings.return_value = outcome

        update = verify_findings(state, ctx)

        assert update['verification_rounds'] == [outcome]
        ctx.verifier.verify_findings.assert_called_once_with(
            list(state.findings), round_number=0,
        )


class TestRemediateFlagged:

    def test_remediate_flagged_skips_when_no_rounds(self):
        state = GraphState(question='q', sketch_id=1)
        ctx = _mock_ctx()

        update = remediate_flagged(state, ctx)

        assert update == {}

    def test_remediate_flagged_increments_round_when_no_flagged(self):
        outcome = VerificationOutcome(
            verifications=[],
            passed=True,
            round_number=0,
            unresolved=[],
        )
        state = GraphState(
            question='q',
            sketch_id=1,
            verification_rounds=[outcome],
            verification_round=0,
        )
        ctx = _mock_ctx()

        update = remediate_flagged(state, ctx)

        assert update == {'verification_round': 1}

    def test_remediate_flagged_reruns_via_runner_and_assesses(self):
        flagged_finding = SubQuestionFinding(
            sub_question='sq1',
            status=FindingStatus.ANSWERED,
            evidence_summary='claim',
            confidence=0.8,
            confidence_explanation='10 hits',
        )
        flagged_verif = FindingVerification(
            sub_question='sq1',
            verdict=FindingVerdict.UNSUPPORTED,
            rationale='r',
            remediation_directive=None,
        )
        outcome = VerificationOutcome(
            verifications=[flagged_verif],
            passed=False,
            round_number=0,
            unresolved=['sq1'],
        )
        state = GraphState(
            question='q',
            sketch_id=1,
            findings=[flagged_finding],
            verification_rounds=[outcome],
            verification_round=0,
            fields_json='{}',
        )
        ctx = _mock_ctx()
        # Fake runner: append a replacement finding for sq1.
        replacement = SubQuestionFinding(
            sub_question='ignored-overwritten',
            status=FindingStatus.ANSWERED,
            evidence_summary='better',
            confidence=0.6,
            confidence_explanation='re-checked',
        )

        def _fake_run(legacy_state, sub_q, fields_json):
            del sub_q, fields_json
            legacy_state.add_finding(replacement)

        ctx.sub_question_runner.run.side_effect = _fake_run
        ctx.investigator.assess.return_value = InvestigationAssessment(
            is_complete=True,
            missing_aspects=[],
            conclusion='c',
            confidence=0.8,
        )

        update = remediate_flagged(state, ctx)

        ctx.sub_question_runner.run.assert_called_once()
        ctx.investigator.assess.assert_called_once()
        assert update['verification_round'] == 1
        # Replacement folded back under original sub_question name.
        assert (
            update['findings'][0].evidence_summary == 'better'
        )
        assert (
            update['findings'][0].sub_question == 'sq1'
        )
        assert update['is_complete'] is True


class TestApplyVerificationDemotions:

    def test_apply_demotions_skips_when_passed(self):
        outcome = VerificationOutcome(
            verifications=[], passed=True,
            round_number=1, unresolved=[],
        )
        state = GraphState(
            question='q', sketch_id=1,
            verification_rounds=[outcome],
        )
        ctx = _mock_ctx()

        update = apply_verification_demotions(state, ctx)

        assert update == {}

    def test_apply_demotions_lowers_confidence_and_status(self):
        # Build a real flagged scenario so the lifted helper runs
        # end-to-end; assert the demotion side-effects on findings.
        original = SubQuestionFinding(
            sub_question='sq1',
            status=FindingStatus.ANSWERED,
            evidence_summary='claim',
            confidence=0.8,
            confidence_explanation='10 hits',
        )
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
            round_number=1,
            unresolved=['sq1'],
        )
        state = GraphState(
            question='q', sketch_id=1,
            findings=[original],
            verification_rounds=[outcome],
        )
        ctx = _mock_ctx()

        update = apply_verification_demotions(state, ctx)

        assert update['verifier_demoted_count'] == 1
        assert (
            update['findings'][0].status
            == FindingStatus.UNANSWERED
        )
        # UNSUPPORTED cap is 0.3
        assert update['findings'][0].confidence <= 0.3


# ── Report and learning ─────────────────────────────────────────


class TestCompileReport:

    def test_compile_report_calls_reporter(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            findings=[],
            final_assessment=InvestigationAssessment(
                is_complete=True,
                missing_aspects=[],
                conclusion='c',
                confidence=0.8,
            ),
        )
        ctx = _mock_ctx()
        sentinel_report = mock.MagicMock(name='report')
        ctx.reporter.compile_report.return_value = sentinel_report

        update = compile_report(state, ctx)

        assert update['report'] is sentinel_report
        ctx.reporter.compile_report.assert_called_once()
        ctx.notify_fn.assert_any_call('compile_report_start', {})
        ctx.notify_fn.assert_any_call('compile_report_done', {})


class TestRecordPostInvestigation:

    def test_record_post_investigation_calls_free_function(self):
        state = GraphState(
            question='q', sketch_id=1,
            findings=[
                SubQuestionFinding(
                    sub_question='sq1',
                    status=FindingStatus.ANSWERED,
                    evidence_summary='ok',
                    confidence=0.8,
                    confidence_explanation='10 hits',
                ),
            ],
            schema=_populated_schema(),
        )
        ctx = _mock_ctx()

        with mock.patch(
            'ghost_investigator.learning.record_post_investigation',
        ) as recorder:
            update = record_post_investigation(state, ctx)

        assert update == {}
        recorder.assert_called_once()


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
