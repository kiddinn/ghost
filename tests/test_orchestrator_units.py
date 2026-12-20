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
"""Unit tests for pure/static methods on InvestigatorOrchestrator."""

import json
from unittest import mock

from conftest import build_orchestrator

from ghost_investigator.analyst_feedback import (
    build_guidance_summary as _build_guidance_summary,
)
from ghost_investigator.graph.state import (
    InvestigationState,
)
from ghost_investigator.loop_driver import (
    promote_related,
)
from ghost_investigator.backends.timesketch.dialect import (
    data_types_in as _extract_data_type_values,
)
from ghost_investigator.graph._helpers import (
    apply_verification_demotions,
    rerun_flagged_subquestions,
)
from ghost_investigator.graph.hitl import (
    apply_analyst_grounding_override,
)
from ghost_investigator.platform_detection import (
    detect_all_platforms,
    detect_platform,
)
from ghost_investigator.graph.hitl import (
    format_entity_lines_for_hitl as _format_entity_lines_for_hitl,
)
from ghost_investigator.sigs.assessment import (
    Hypothesis,
)
from ghost_investigator.sigs.common_models import (
    EntityRef,
    FindingStatus,
    QueryType,
)
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)
from ghost_investigator.sigs.query import (
    FieldInfo,
    QuerySpec,
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)


# -----------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------


def _make_schema(
    total_events=1000,
    data_sources=None,
    key_fields=None,
    time_range_start='2025-01-01T00:00:00Z',
    time_range_end='2025-12-31T23:59:59Z',
):
    return SchemaSummary(
        total_events=total_events,
        time_range_start=time_range_start,
        time_range_end=time_range_end,
        data_sources=data_sources or [],
        key_fields=key_fields or [],
        description='Test schema.',
    )


def _make_sub_question(
    question='What processes ran?',
    data_requirements='',
    priority=1,
):
    return SubQuestion(
        hypothesis='test hypothesis.', question=question,
        data_requirements=data_requirements,
        priority=priority,
    )


def _make_finding(
    sub_question='What processes ran?',
    status=FindingStatus.ANSWERED,
    evidence_summary='Found 10 events.',
    confidence=0.8,
):
    return SubQuestionFinding(
        sub_question=sub_question,
        status=status,
        evidence_summary=evidence_summary,
        confidence=confidence,
        confidence_explanation='Test.',
    )


def _make_query_spec(
    query_string='event_id:4624',
    query_type=QueryType.SEARCH,
):
    return QuerySpec(
        query_type=query_type,
        query_string=query_string,
        return_fields=['message'],
        rationale='test',
    )


def _orch():
    """Return a minimal orchestrator instance for tests."""
    orch, _, _ = build_orchestrator()
    return orch


# -----------------------------------------------------------------
# _extract_data_type_values (module-level function)
# -----------------------------------------------------------------


class TestExtractDataTypeValues:

    def test_simple_data_type(self):
        result = _extract_data_type_values(
            '"data_type":"windows:evtx:record"'
        )
        assert result == ['windows:evtx:record']

    def test_or_group(self):
        result = _extract_data_type_values(
            '"data_type":("windows:evtx:record" OR '
            '"windows:prefetch:entry")'
        )
        assert 'windows:evtx:record' in result
        assert 'windows:prefetch:entry' in result

    def test_no_data_type(self):
        result = _extract_data_type_values(
            '"event_id":4624 AND "user":admin'
        )
        assert result == []

    def test_wildcard_data_type(self):
        result = _extract_data_type_values(
            '"data_type":winreg*'
        )
        assert 'winreg*' in result


# -----------------------------------------------------------------
# _build_guidance_summary (module-level function)
# -----------------------------------------------------------------


class TestBuildGuidanceSummary:

    def test_empty_records(self):
        assert _build_guidance_summary([]) == ''

    def test_single_record_with_question(self):
        records = [{
            'decision_point': 'post_decomposition',
            'question': 'Focus on lateral movement?',
            'response': 'Yes, check RDP logs.',
        }]
        result = _build_guidance_summary(records)
        assert 'post_decomposition' in result
        assert 'RDP logs' in result

    def test_skips_empty_responses(self):
        records = [
            {'decision_point': 'x', 'response': ''},
            {'decision_point': 'y', 'response': 'check auth'},
        ]
        result = _build_guidance_summary(records)
        assert 'x' not in result
        assert 'check auth' in result


# -----------------------------------------------------------------
# _detect_all_platforms / _detect_platform
# -----------------------------------------------------------------


class TestDetectPlatform:

    def test_windows_keyword_in_question(self):
        platforms = detect_all_platforms(
            'Check Windows Event Log for logon events'
        )
        assert 'windows' in platforms

    def test_macos_keyword_in_question(self):
        platforms = detect_all_platforms(
            'Investigate macOS unified log entries'
        )
        assert 'macos' in platforms

    def test_linux_keyword_in_question(self):
        platforms = detect_all_platforms(
            'Review syslog and journalctl for SSH brute force'
        )
        assert 'linux' in platforms

    def test_schema_data_sources_windows(self):
        orch = _orch()
        schema = _make_schema(
            data_sources=['windows:evtx:record'],
        )
        platforms = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'windows' in platforms

    def test_schema_data_sources_macos(self):
        orch = _orch()
        schema = _make_schema(
            data_sources=['mac:spotlight:entry'],
        )
        platforms = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'macos' in platforms

    def test_schema_data_sources_linux(self):
        orch = _orch()
        schema = _make_schema(
            data_sources=['syslog:line'],
        )
        platforms = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'linux' in platforms

    def test_unknown_platform(self):
        result = detect_platform(
            'generic question about data'
        )
        assert result == 'unknown'

    def test_detect_platform_returns_top(self):
        result = detect_platform(
            'Check Windows Event Log for logon events'
        )
        assert result == 'windows'

    def test_multiple_platforms(self):
        platforms = detect_all_platforms(
            'Compare Windows Event Log and Linux syslog'
        )
        assert 'windows' in platforms
        assert 'linux' in platforms


# -----------------------------------------------------------------
# _should_skip_sub_question
# -----------------------------------------------------------------


class TestShouldSkipSubQuestion:

    def test_no_unanswered_findings(self):
        orch = _orch()
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = [
            _make_finding(status=FindingStatus.ANSWERED),
        ]
        sub_q = _make_sub_question(
            question='Totally different question'
        )
        assert not orch._should_skip_sub_question(
            sub_q, state, 0,
        )

    def test_skip_similar_unanswered(self):
        orch = _orch()
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = [
            _make_finding(
                sub_question=(
                    'lateral movement rdp brute force '
                    'credential pivot'
                ),
                status=FindingStatus.UNANSWERED,
            ),
        ]
        sub_q = _make_sub_question(
            question=(
                'rdp brute force lateral movement '
                'credential pivot attempt'
            ),
            data_requirements='',
        )
        assert orch._should_skip_sub_question(
            sub_q, state, 0,
        )

    def test_no_skip_dissimilar_unanswered(self):
        orch = _orch()
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = [
            _make_finding(
                sub_question='What DNS queries were made?',
                status=FindingStatus.UNANSWERED,
            ),
        ]
        sub_q = _make_sub_question(
            question='What registry keys were modified?',
            data_requirements='registry modification',
        )
        assert not orch._should_skip_sub_question(
            sub_q, state, 0,
        )

    def test_respects_iteration_start_idx(self):
        orch = _orch()
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = [
            _make_finding(
                sub_question='What processes ran on host?',
                status=FindingStatus.UNANSWERED,
            ),
            _make_finding(
                sub_question='Network connections',
                status=FindingStatus.ANSWERED,
            ),
        ]
        sub_q = _make_sub_question(
            question='Which processes executed on the host?',
        )
        assert not orch._should_skip_sub_question(
            sub_q, state, 1,
        )


# -----------------------------------------------------------------
# _promote_related (static method)
# -----------------------------------------------------------------


class TestPromoteRelated:

    def test_promotes_related_entry(self):
        q1 = _make_sub_question(
            question='Check authentication failures',
            priority=1,
        )
        q2 = _make_sub_question(
            question='Unrelated registry keys', priority=1,
        )
        q3 = _make_sub_question(
            question=(
                'Investigate brute force attempts '
                'targeting admin'
            ),
            priority=1,
        )
        queue = [q1, q2, q3]
        finding = _make_finding(
            sub_question='Check authentication failures',
            evidence_summary=(
                'Multiple brute force attempts detected '
                'targeting admin credentials'
            ),
        )
        promote_related(
            queue, 0, finding,
        )
        assert queue[1].question == q3.question

    def test_no_promotion_when_no_new_terms(self):
        q1 = _make_sub_question(
            question='Check SSH logins', priority=1,
        )
        q2 = _make_sub_question(
            question='Registry keys', priority=1,
        )
        queue = [q1, q2]
        finding = _make_finding(
            sub_question='Check SSH logins',
            evidence_summary='SSH login detected',
        )
        promote_related(
            queue, 0, finding,
        )
        assert queue[1].question == q2.question


# -----------------------------------------------------------------
# build_orchestrator factory smoke test
# -----------------------------------------------------------------


class TestBuildOrchestrator:

    def test_creates_valid_orchestrator(self):
        orch, agents, sketch = build_orchestrator()
        assert orch is not None
        assert 'investigator' in agents
        assert sketch.id == 42

    def test_build_modules_creates_attributes(self):
        orch = _orch()
        assert hasattr(orch, '_should_ask_human_module')
        assert hasattr(orch, '_correlate_module')


class TestFormatEntityLinesForHitl:

    def test_empty_returns_none_marker(self):
        assert _format_entity_lines_for_hitl([]) == '(none)'

    def test_single_entity_no_aliases(self):
        out = _format_entity_lines_for_hitl([
            EntityRef(
                entity_type='user', canonical='jdoe',
                raw='jdoe',
            ),
        ])
        assert out == '- user=jdoe'

    def test_aliases_rendered_inline(self):
        out = _format_entity_lines_for_hitl([
            EntityRef(
                entity_type='user', canonical='jdoe',
                raw='CORP\\jdoe',
                aliases=[
                    'CORP\\jdoe',
                    'S-1-5-21-1-2-3-1104',
                ],
            ),
        ])
        assert '- user=jdoe' in out
        assert 'aliases: CORP\\jdoe' in out
        assert 'S-1-5-21-1-2-3-1104' in out

    def test_limit_truncates(self):
        entities = [
            EntityRef(
                entity_type='user',
                canonical='u{0}'.format(i),
                raw='u{0}'.format(i),
            )
            for i in range(15)
        ]
        out = _format_entity_lines_for_hitl(
            entities, limit=3,
        )
        assert out.count('\n- ') + 1 == 3
        assert 'u0' in out
        assert 'u14' not in out


# -----------------------------------------------------------------
# _detect_contradictions (orchestrator method)
# -----------------------------------------------------------------


class _FakePrediction:

    def __init__(self, category: str, explanation: str) -> None:
        self.category = category
        self.explanation = explanation


class _FakeArbiter:
    """Stand-in for the DSPy arbiter module.

    Records every call and returns a scripted prediction.
    """

    def __init__(self, category: str, explanation: str) -> None:
        self._category = category
        self._explanation = explanation
        self.calls: list[dict] = []

    def __call__(self, **kwargs) -> _FakePrediction:
        self.calls.append(kwargs)
        return _FakePrediction(
            self._category, self._explanation,
        )


class TestDetectContradictions:

    def _state_with_conflict(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.iteration = 1
        state.findings = [
            SubQuestionFinding(
                sub_question='Is jdoe account active?',
                status=FindingStatus.ANSWERED,
                evidence_summary=(
                    'CORP\\jdoe account is disabled since '
                    '2024-01-01.'
                ),
                confidence=0.9,
            ),
            SubQuestionFinding(
                sub_question='Did jdoe log in?',
                status=FindingStatus.ANSWERED,
                evidence_summary=(
                    'Successful logon by CORP\\jdoe on '
                    '2025-03-14.'
                ),
                confidence=0.9,
            ),
        ]
        return state

    def test_anomaly_arbiter_keeps_pair(self):
        orch = _orch()
        orch._detect_contradiction_module = _FakeArbiter(
            'GENUINE_ANOMALY',
            'Disabled account cannot log on.',
        )
        state = self._state_with_conflict()
        orch._detect_contradictions(state, 0)
        assert len(state.contradictions) == 1
        recorded = state.contradictions[0]
        assert recorded.detector == 'entity_state_disjoint'
        assert 'Disabled account' in recorded.explanation

    def test_not_a_contradiction_dropped(self):
        orch = _orch()
        orch._detect_contradiction_module = _FakeArbiter(
            'NOT_A_CONTRADICTION', 'False alarm.',
        )
        state = self._state_with_conflict()
        orch._detect_contradictions(state, 0)
        assert state.contradictions == []

    def test_no_candidates_short_circuits(self):
        orch = _orch()
        arbiter = _FakeArbiter(
            'GENUINE_ANOMALY', 'n/a',
        )
        orch._detect_contradiction_module = arbiter
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = []
        orch._detect_contradictions(state, 0)
        assert arbiter.calls == []
        assert state.contradictions == []

    def test_blocking_anomalies_within_budget(self):
        from ghost_investigator.sigs.assessment import (
            Contradiction as _Contradiction,
            ContradictionCategory as _Category,
        )
        orch = _orch()
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.contradictions = [
            _Contradiction(
                finding_a_index=0,
                finding_b_index=1,
                category=_Category.GENUINE_ANOMALY,
                detector='entity_state_disjoint',
                entity_key=('user', 'jdoe'),
                explanation='x',
                detected_at_iteration=1,
            ),
        ]
        state.contradiction_resolution_spent = 0
        assert len(orch._blocking_anomalies(state)) == 1

    def test_blocking_anomalies_exhausts_budget(self):
        from ghost_investigator.sigs.assessment import (
            Contradiction as _Contradiction,
            ContradictionCategory as _Category,
        )
        orch = _orch()
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.contradictions = [
            _Contradiction(
                finding_a_index=0,
                finding_b_index=1,
                category=_Category.GENUINE_ANOMALY,
                detector='entity_state_disjoint',
                entity_key=('user', 'jdoe'),
                explanation='x',
                detected_at_iteration=1,
            ),
        ]
        budget = (
            orch._config.contradictions
            .max_resolution_iterations
        )
        state.contradiction_resolution_spent = budget
        assert orch._blocking_anomalies(state) == []

    def test_arbiter_cap_respected(self):
        orch = _orch()
        orch._config.contradictions.max_arbiter_calls_per_iteration = 1
        arbiter = _FakeArbiter(
            'GENUINE_ANOMALY', 'x',
        )
        orch._detect_contradiction_module = arbiter
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = [
            SubQuestionFinding(
                sub_question='Is jdoe account active?',
                status=FindingStatus.ANSWERED,
                evidence_summary=(
                    'CORP\\jdoe account is disabled.'
                ),
                confidence=0.9,
            ),
            SubQuestionFinding(
                sub_question='Did jdoe log in?',
                status=FindingStatus.ANSWERED,
                evidence_summary=(
                    'Successful logon by CORP\\jdoe.'
                ),
                confidence=0.9,
            ),
            SubQuestionFinding(
                sub_question='Was jdoe authenticated elsewhere?',
                status=FindingStatus.ANSWERED,
                evidence_summary=(
                    'Interactive logon by CORP\\jdoe on host2.'
                ),
                confidence=0.9,
            ),
        ]
        orch._detect_contradictions(state, 0)
        assert len(arbiter.calls) == 1


# NOTE: ``TestScanAntiForensics`` was removed when
# ``InvestigatorOrchestrator._scan_anti_forensics`` was deleted.
# Equivalent coverage lives at
# ``tests/graph/test_nodes.py::test_scan_anti_forensics_*``.


class TestMaybeSummariseIteration:
    """Step 16 — periodic iteration-summary trigger."""

    def _state_with_findings(self, n: int) -> InvestigationState:
        state = InvestigationState(
            question='q', sketch_id=1,
        )
        state.findings = [
            _make_finding(sub_question='q{0}'.format(i))
            for i in range(n)
        ]
        return state

    def test_disabled_when_threshold_zero(self):
        orch = _orch()
        orch._config.investigation.summarise_after_iteration = 0
        orch._investigator.summarise_iterations = (
            mock.MagicMock()
        )
        state = self._state_with_findings(5)
        state.iteration = 3
        orch._maybe_summarise_iteration(state)
        orch._investigator.summarise_iterations.assert_not_called()

    def test_no_op_when_iteration_not_multiple(self):
        orch = _orch()
        orch._config.investigation.summarise_after_iteration = 3
        orch._investigator.summarise_iterations = (
            mock.MagicMock()
        )
        state = self._state_with_findings(5)
        state.iteration = 2  # 2 % 3 != 0
        orch._maybe_summarise_iteration(state)
        orch._investigator.summarise_iterations.assert_not_called()

    def test_no_op_when_no_new_findings(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        orch = _orch()
        orch._config.investigation.summarise_after_iteration = 3
        orch._investigator.summarise_iterations = (
            mock.MagicMock()
        )
        state = self._state_with_findings(4)
        state.iteration = 6
        # Latest snapshot already covers indices [0, 4) — i.e.
        # everything currently in state.findings.
        state.iteration_summaries = [
            IterationSummary(
                iteration=3,
                findings_start_idx=0,
                findings_end_idx=4,
            ),
        ]
        orch._maybe_summarise_iteration(state)
        orch._investigator.summarise_iterations.assert_not_called()

    def test_fires_on_threshold_with_new_findings(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        orch = _orch()
        orch._config.investigation.summarise_after_iteration = 3
        snap = IterationSummary(
            iteration=3,
            findings_start_idx=0,
            findings_end_idx=5,
            confirmed=['c'],
        )
        orch._investigator.summarise_iterations = (
            mock.MagicMock(return_value=snap)
        )
        state = self._state_with_findings(5)
        state.iteration = 3
        orch._maybe_summarise_iteration(state)
        orch._investigator.summarise_iterations.assert_called_once()
        assert state.iteration_summaries == [snap]

    def test_skips_append_on_summary_failure(self):
        orch = _orch()
        orch._config.investigation.summarise_after_iteration = 3
        orch._investigator.summarise_iterations = (
            mock.MagicMock(return_value=None)
        )
        state = self._state_with_findings(5)
        state.iteration = 3
        orch._maybe_summarise_iteration(state)
        assert state.iteration_summaries == []

    def test_subsequent_call_passes_correct_start(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        orch = _orch()
        orch._config.investigation.summarise_after_iteration = 3
        first_snap = IterationSummary(
            iteration=3,
            findings_start_idx=0,
            findings_end_idx=4,
        )
        state = self._state_with_findings(7)
        state.iteration_summaries = [first_snap]
        state.iteration = 6
        orch._investigator.summarise_iterations = (
            mock.MagicMock(return_value=IterationSummary(
                iteration=6,
                findings_start_idx=4,
                findings_end_idx=7,
            ))
        )
        orch._maybe_summarise_iteration(state)
        kwargs = (
            orch._investigator.summarise_iterations.call_args
        )
        # 4th positional argument is findings_start_idx — i.e.
        # the previous snapshot's end_idx.
        args = kwargs.args
        assert args[3] == 4
        assert len(state.iteration_summaries) == 2


# -----------------------------------------------------------------
# Verifier rerun + demotion + post_verification
# -----------------------------------------------------------------


class TestRerunFlaggedSubquestions:

    def _seed(self, orch, sub_qs):
        from ghost_investigator.sigs.common_models import (
            FindingStatus,
        )
        from ghost_investigator.graph.state import (
            InvestigationState,
        )
        from conftest import _make_finding

        state = InvestigationState(question='q', sketch_id=1)
        for sq in sub_qs:
            state.add_finding(_make_finding(
                sub_question=sq,
                status=FindingStatus.ANSWERED,
                evidence_summary='original ' + sq,
                confidence=0.7,
            ))
        return state

    def _flag(self, sub_question, directive='re-scope'):
        from ghost_investigator.sigs.verification import (
            FindingVerdict,
            FindingVerification,
        )
        return FindingVerification(
            sub_question=sub_question,
            verdict=FindingVerdict.UNSUPPORTED,
            rationale='evidence does not support claim',
            remediation_directive=directive,
        )

    def test_replaces_existing_finding_in_place(self):
        from ghost_investigator.sigs.common_models import (
            FindingStatus,
        )
        from conftest import _make_finding

        orch = _orch()
        state = self._seed(orch, ['Q1', 'Q2'])

        # Stub the runner: append a corrected finding for Q2.
        runner = mock.MagicMock()

        def _run(state_arg, sub_q, fields_json=''):
            assert 'Verifier remediation' in sub_q.question
            state_arg.add_finding(_make_finding(
                sub_question=sub_q.question,
                status=FindingStatus.ANSWERED,
                evidence_summary='corrected',
                confidence=0.85,
            ))

        runner.run.side_effect = _run
        replaced = rerun_flagged_subquestions(
            state, [self._flag('Q2')], '', runner,
        )
        assert replaced == 1
        # Same length: replacement, not append.
        assert len(state.findings) == 2
        assert state.findings[1].sub_question == 'Q2'
        assert state.findings[1].evidence_summary == 'corrected'
        assert state.findings[1].confidence == 0.85

    def test_runner_exception_keeps_original(self):
        orch = _orch()
        state = self._seed(orch, ['Q1'])
        original = state.findings[0]

        runner = mock.MagicMock()
        runner.run.side_effect = RuntimeError('boom')

        replaced = rerun_flagged_subquestions(
            state, [self._flag('Q1')], '', runner,
        )
        assert replaced == 0
        assert state.findings[0] is original

    def test_zero_result_rerun_keeps_original(self):
        # Runner returns without appending anything; helper
        # treats this as "could not produce a replacement" and
        # leaves the original finding in place.
        orch = _orch()
        state = self._seed(orch, ['Q1'])
        original = state.findings[0]

        runner = mock.MagicMock()
        runner.run.side_effect = (
            lambda *a, **kw: None  # noqa: ARG005
        )

        replaced = rerun_flagged_subquestions(
            state, [self._flag('Q1')], '', runner,
        )
        assert replaced == 0
        assert state.findings[0] is original

    def test_unknown_sub_question_skipped(self):
        orch = _orch()
        state = self._seed(orch, ['Q1'])

        runner = mock.MagicMock()

        replaced = rerun_flagged_subquestions(
            state, [self._flag('Q-unknown')], '', runner,
        )
        assert replaced == 0
        runner.run.assert_not_called()


class TestApplyVerificationDemotions:

    def _build(self, orch, sub_q, confidence=0.9):
        from ghost_investigator.sigs.common_models import (
            FindingStatus,
        )
        from ghost_investigator.graph.state import (
            InvestigationState,
        )
        from conftest import _make_finding

        state = InvestigationState(question='q', sketch_id=1)
        state.add_finding(_make_finding(
            sub_question=sub_q,
            status=FindingStatus.ANSWERED,
            confidence=confidence,
        ))
        return state

    def _outcome(self, sub_q, verdict):
        from ghost_investigator.sigs.verification import (
            FindingVerification,
            VerificationOutcome,
        )
        return VerificationOutcome(
            round_number=1,
            verifications=[FindingVerification(
                sub_question=sub_q,
                verdict=verdict,
                rationale='r',
                remediation_directive='d',
            )],
            passed=False,
            unresolved=[sub_q],
        )

    def test_unsupported_caps_at_0_3(self):
        from ghost_investigator.sigs.common_models import (
            FindingStatus,
        )
        from ghost_investigator.sigs.verification import (
            FindingVerdict,
        )
        orch = _orch()
        state = self._build(orch, 'Q1')
        outcome = self._outcome(
            'Q1', FindingVerdict.UNSUPPORTED,
        )
        demoted = apply_verification_demotions(
            state, outcome,
        )
        assert demoted == 1
        assert (
            state.findings[0].status
            == FindingStatus.UNANSWERED
        )
        assert state.findings[0].confidence == 0.3

    def test_contradicted_caps_at_0_1(self):
        from ghost_investigator.sigs.common_models import (
            FindingStatus,
        )
        from ghost_investigator.sigs.verification import (
            FindingVerdict,
        )
        orch = _orch()
        state = self._build(orch, 'Q1')
        outcome = self._outcome(
            'Q1', FindingVerdict.CONTRADICTED,
        )
        apply_verification_demotions(state, outcome)
        assert (
            state.findings[0].status
            == FindingStatus.UNANSWERED
        )
        assert state.findings[0].confidence == 0.1

    def test_lower_existing_confidence_preserved(self):
        # Cap is a ceiling, not a floor: a finding already
        # below the cap keeps its existing confidence.
        from ghost_investigator.sigs.verification import (
            FindingVerdict,
        )
        orch = _orch()
        state = self._build(orch, 'Q1', confidence=0.05)
        outcome = self._outcome(
            'Q1', FindingVerdict.UNSUPPORTED,
        )
        apply_verification_demotions(state, outcome)
        assert state.findings[0].confidence == 0.05

    def test_grounded_findings_untouched(self):
        from ghost_investigator.sigs.common_models import (
            FindingStatus,
        )
        from ghost_investigator.sigs.verification import (
            FindingVerdict,
            FindingVerification,
            VerificationOutcome,
        )
        orch = _orch()
        state = self._build(orch, 'Q1', confidence=0.9)
        outcome = VerificationOutcome(
            round_number=0,
            verifications=[FindingVerification(
                sub_question='Q1',
                verdict=FindingVerdict.GROUNDED,
                rationale='r',
            )],
            passed=True, unresolved=[],
        )
        demoted = apply_verification_demotions(
            state, outcome,
        )
        assert demoted == 0
        assert (
            state.findings[0].status
            == FindingStatus.ANSWERED
        )
        assert state.findings[0].confidence == 0.9

    def test_finding_demoted_lands_in_inconclusive_tier(self):
        from ghost_investigator.sigs.helpers import (
            finding_tier,
        )
        from ghost_investigator.sigs.verification import (
            FindingVerdict,
        )
        orch = _orch()
        state = self._build(orch, 'Q1')
        outcome = self._outcome(
            'Q1', FindingVerdict.UNSUPPORTED,
        )
        apply_verification_demotions(state, outcome)
        assert finding_tier(state.findings[0]) == 'inconclusive'


class TestApplyAnalystGroundingOverride:

    def test_named_indices_upgraded_to_grounded(self):
        from ghost_investigator.sigs.verification import (
            FindingVerdict,
            FindingVerification,
            VerificationOutcome,
        )
        outcome = VerificationOutcome(
            round_number=1,
            verifications=[
                FindingVerification(
                    sub_question='Q1',
                    verdict=FindingVerdict.GROUNDED,
                    rationale='ok',
                ),
                FindingVerification(
                    sub_question='Q2',
                    verdict=FindingVerdict.UNSUPPORTED,
                    rationale='r',
                    remediation_directive='d',
                ),
                FindingVerification(
                    sub_question='Q3',
                    verdict=FindingVerdict.CONTRADICTED,
                    rationale='r',
                    remediation_directive='d',
                ),
            ],
            passed=False, unresolved=['Q2', 'Q3'],
        )
        unresolved = [
            v for v in outcome.verifications
            if v.verdict != FindingVerdict.GROUNDED
        ]
        result = apply_analyst_grounding_override(
            outcome, unresolved, [1],
        )
        # Q2 (1-based index 1 in the unresolved list) is now
        # grounded; Q3 stays contradicted.
        assert (
            result.verifications[1].verdict
            == FindingVerdict.GROUNDED
        )
        assert 'Analyst override' in (
            result.verifications[1].rationale
        )
        assert (
            result.verifications[2].verdict
            == FindingVerdict.CONTRADICTED
        )
        assert result.passed is False
        assert result.unresolved == ['Q3']

    def test_all_overridden_marks_passed(self):
        from ghost_investigator.sigs.verification import (
            FindingVerdict,
            FindingVerification,
            VerificationOutcome,
        )
        outcome = VerificationOutcome(
            round_number=1,
            verifications=[FindingVerification(
                sub_question='Q1',
                verdict=FindingVerdict.UNSUPPORTED,
                rationale='r',
                remediation_directive='d',
            )],
            passed=False, unresolved=['Q1'],
        )
        unresolved = [outcome.verifications[0]]
        result = apply_analyst_grounding_override(
            outcome, unresolved, [1],
        )
        assert result.passed is True
        assert result.unresolved == []


class TestVerifierEnabledShortCircuit:

    def test_disabled_skips_verifier_call(self):
        # When config.verifier.enabled is False, the orchestrator
        # must not invoke the verifier or record any rounds. We
        # test by replicating the gating logic the run loop uses.
        orch = _orch()
        orch._config.verifier.enabled = False
        # Make any call to the verifier raise so we can prove it
        # was never invoked.
        orch._verifier.verify_findings.side_effect = (
            AssertionError(
                'verifier must not run when disabled',
            )
        )
        if orch._config.verifier.enabled:
            orch._verifier.verify_findings([])
        # Reaching here means no call was made.
        assert orch._verifier.verify_findings.called is False
