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
"""Regression tests for InvestigatorAgent LLM-input compaction.

Locks in the invariant that ``assess()`` and
``generate_followup()`` always route findings through
``compact_finding_for_llm`` before JSON-serialising them into
the prompt, so a noisy multi-KB ``evidence_summary`` cannot
blow the model's input budget.
"""

import json
from unittest import mock

import pytest

from ghost_investigator.agents.investigator_agent import (
    InvestigatorAgent,
    _NARROW_SCOPE_HINT,
    _apply_bounded_by_data_override,
    _apply_open_anomaly_override,
    _filter_gap_blocked_aspects,
    _format_learned_context,
    _is_narrow_artefact_lookup,
)
from ghost_investigator.sigs.assessment import (
    Contradiction,
    ContradictionCategory,
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    CompletionReason,
    FindingStatus,
)
from ghost_investigator.sigs.helpers import (
    compact_finding_for_llm,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)

# Mirrors the module-private constant in ``signatures.py``.
# Kept here to assert the caller-visible contract without
# importing a private symbol.
_EVIDENCE_SUMMARY_LLM_LIMIT = 600


def _make_finding(
    evidence_summary: str,
    sub_question: str = 'What processes ran?',
    status: FindingStatus = FindingStatus.ANSWERED,
    confidence: float = 0.8,
) -> SubQuestionFinding:
    return SubQuestionFinding(
        sub_question=sub_question,
        status=status,
        evidence_summary=evidence_summary,
        confidence=confidence,
        confidence_explanation='Test.',
    )


def _build_agent() -> InvestigatorAgent:
    """Return an ``InvestigatorAgent`` with mocked DSPy modules.

    Bypasses ``__init__`` so no real config / LM is needed;
    every LLM module the agent reads is a ``MagicMock``.
    """
    from ghost_investigator.config import (
        InvestigationConfig,
        InvestigatorConfig,
        ModelConfig,
    )
    agent = object.__new__(InvestigatorAgent)
    agent._config = InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test',
        ),
        investigation=InvestigationConfig(),
    )
    agent._lm = mock.MagicMock()
    agent._classify_attack_module = mock.MagicMock()
    agent._decompose_module = mock.MagicMock()
    agent._assess_module = mock.MagicMock()
    agent._followup_module = mock.MagicMock()
    agent._summarise_module = mock.MagicMock()
    return agent


class TestCompactFindingForLlm:

    def test_truncates_large_evidence_summary(self):
        large = 'x' * 50_000
        finding = _make_finding(evidence_summary=large)

        compacted = compact_finding_for_llm(finding)

        assert len(compacted['evidence_summary']) == (
            _EVIDENCE_SUMMARY_LLM_LIMIT
        )

    def test_logging_gap_shown_when_tampered(self):
        from ghost_investigator.sigs.validation import (
            TamperingKind,
            TamperingSignal,
        )
        finding = _make_finding(evidence_summary='No logons.')
        assert 'logging_gap' not in compact_finding_for_llm(finding)
        finding.tampering_risk = TamperingSignal(
            kind=TamperingKind.LOG_CLEARED,
            evidence_summary='Security log cleared on HOST1.',
            detector='event_log_cleared', confidence=0.95,
        )
        assert compact_finding_for_llm(finding)['logging_gap'] == (
            'Security log cleared on HOST1.')

    def test_preserves_short_evidence_summary(self):
        finding = _make_finding(
            evidence_summary='Short answer.',
        )

        compacted = compact_finding_for_llm(finding)

        assert compacted['evidence_summary'] == (
            'Short answer.'
        )

    def test_strips_evidence_refs(self):
        finding = _make_finding(evidence_summary='x')

        compacted = compact_finding_for_llm(finding)

        assert 'evidence_refs' not in compacted


class TestAssessCompactsFindings:
    """assess() must never send raw evidence_summary to the LLM."""

    def test_assess_caps_evidence_summary_per_finding(self):
        agent = _build_agent()
        huge = 'A' * 50_000
        findings = [
            _make_finding(
                sub_question='q{0}'.format(i),
                evidence_summary=huge,
            )
            for i in range(3)
        ]

        with mock.patch('dspy.context'):
            agent.assess(
                question='Was there lateral movement?',
                all_findings=findings,
            )

        agent._assess_module.assert_called_once()
        payload = agent._assess_module.call_args.kwargs[
            'findings'
        ]
        parsed = json.loads(payload)
        assert len(parsed) == 3
        for entry in parsed:
            assert len(entry['evidence_summary']) == (
                _EVIDENCE_SUMMARY_LLM_LIMIT
            )
            assert 'evidence_refs' not in entry

    def test_assess_prompt_bounded_for_many_findings(self):
        agent = _build_agent()
        huge = 'B' * 50_000
        findings = [
            _make_finding(
                sub_question='q{0}'.format(i),
                evidence_summary=huge,
            )
            for i in range(30)
        ]

        with mock.patch('dspy.context'):
            agent.assess(
                question='Summarise.',
                all_findings=findings,
            )

        payload = agent._assess_module.call_args.kwargs[
            'findings'
        ]
        # 24 findings cap × (~600 evidence + small fields +
        # JSON overhead) must stay well under a single-call
        # input budget. 50 KB is a comfortable ceiling well
        # below any realistic model limit.
        assert len(payload) < 50_000


class TestAssessIterationSummaries:
    """Step 16 — assess() partitions on iteration_summaries."""

    def test_empty_summaries_passthrough(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        agent = _build_agent()
        findings = [
            _make_finding(
                sub_question='q{0}'.format(i),
                evidence_summary='filler',
            )
            for i in range(3)
        ]
        with mock.patch('dspy.context'):
            agent.assess(
                question='Main question.',
                all_findings=findings,
                iteration_summaries=[],
            )
        kwargs = agent._assess_module.call_args.kwargs
        assert kwargs['prior_iteration_summaries'] == ''
        parsed = json.loads(kwargs['findings'])
        assert len(parsed) == 3

    def test_summary_trims_prior_findings_from_payload(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        agent = _build_agent()
        findings = [
            _make_finding(
                sub_question='q{0}'.format(i),
                evidence_summary='filler',
            )
            for i in range(5)
        ]
        snapshot = IterationSummary(
            iteration=2,
            findings_start_idx=0,
            findings_end_idx=3,
            confirmed=['conf-A'],
            refuted=['ref-B'],
            pivots=[],
            unresolved=[],
        )
        with mock.patch('dspy.context'):
            agent.assess(
                question='Main question.',
                all_findings=findings,
                iteration_summaries=[snapshot],
            )
        kwargs = agent._assess_module.call_args.kwargs
        # Only the recent slice (indices 3..5) reaches the LLM.
        parsed_findings = json.loads(kwargs['findings'])
        assert len(parsed_findings) == 2
        assert {entry['sub_question'] for entry in parsed_findings} == {
            'q3', 'q4',
        }
        # Snapshot is serialised as JSON in its own input.
        parsed_summaries = json.loads(
            kwargs['prior_iteration_summaries']
        )
        assert len(parsed_summaries) == 1
        assert parsed_summaries[0]['confirmed'] == ['conf-A']
        assert parsed_summaries[0]['findings_end_idx'] == 3

    def test_current_iteration_start_remapped(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        agent = _build_agent()
        findings = [
            _make_finding(
                sub_question='q{0}'.format(i),
                evidence_summary='filler',
            )
            for i in range(6)
        ]
        snapshot = IterationSummary(
            iteration=2,
            findings_start_idx=0,
            findings_end_idx=4,
        )
        with mock.patch('dspy.context'):
            agent.assess(
                question='Main question.',
                all_findings=findings,
                # Caller-side absolute start is index 5.
                current_iteration_start=5,
                iteration_summaries=[snapshot],
            )
        kwargs = agent._assess_module.call_args.kwargs
        # cutoff=4 ⇒ remapped start = 5 - 4 = 1 within the
        # 2-element trimmed slice.
        assert kwargs['current_iteration_start'] == 1


class TestSummariseIterations:
    """Step 16 — summariser builds snapshots, never invents indices."""

    def test_returns_none_when_no_new_findings(self):
        agent = _build_agent()
        findings = [
            _make_finding(
                sub_question='q0', evidence_summary='x',
            ),
        ]
        # start_idx == len(findings) → empty slice → None.
        out = agent.summarise_iterations(
            question='q', findings=findings,
            iteration=3, findings_start_idx=1,
        )
        assert out is None
        agent._summarise_module.assert_not_called()

    def test_returns_summary_with_caller_indices(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        agent = _build_agent()
        # Mock the LLM output — it returns its own (untrusted)
        # indices that the agent must overwrite.
        agent._summarise_module.return_value = mock.MagicMock(
            summary=IterationSummary(
                iteration=99,
                findings_start_idx=999,
                findings_end_idx=1234,
                confirmed=['c1'],
                refuted=['r1'],
                pivots=['p1'],
                unresolved=['u1'],
            ),
        )
        findings = [
            _make_finding(
                sub_question='q{0}'.format(i),
                evidence_summary='x',
            )
            for i in range(4)
        ]
        with mock.patch('dspy.context'):
            out = agent.summarise_iterations(
                question='q', findings=findings,
                iteration=3, findings_start_idx=1,
            )
        assert isinstance(out, IterationSummary)
        # Caller-supplied indices are authoritative.
        assert out.iteration == 3
        assert out.findings_start_idx == 1
        assert out.findings_end_idx == 4
        assert out.confirmed == ['c1']
        assert out.refuted == ['r1']
        assert out.pivots == ['p1']
        assert out.unresolved == ['u1']

    def test_returns_none_on_module_failure(self):
        agent = _build_agent()
        agent._summarise_module.side_effect = RuntimeError(
            'boom',
        )
        findings = [
            _make_finding(
                sub_question='q0', evidence_summary='x',
            ),
        ]
        with mock.patch('dspy.context'):
            out = agent.summarise_iterations(
                question='q', findings=findings,
                iteration=3, findings_start_idx=0,
            )
        assert out is None

    def test_returns_none_when_summary_wrong_type(self):
        agent = _build_agent()
        agent._summarise_module.return_value = mock.MagicMock(
            summary='not a model',
        )
        findings = [
            _make_finding(
                sub_question='q0', evidence_summary='x',
            ),
        ]
        with mock.patch('dspy.context'):
            out = agent.summarise_iterations(
                question='q', findings=findings,
                iteration=3, findings_start_idx=0,
            )
        assert out is None


class TestGenerateFollowupCompactsFindings:
    """generate_followup() must compact current_findings."""

    def test_followup_caps_evidence_summary_per_finding(self):
        agent = _build_agent()
        agent._followup_module.return_value = (
            mock.MagicMock(followup_questions=[])
        )
        huge = 'C' * 50_000
        findings = [
            _make_finding(
                sub_question='q{0}'.format(i),
                evidence_summary=huge,
            )
            for i in range(2)
        ]
        schema = SchemaSummary(
            total_events=1,
            time_range_start='2025-01-01T00:00:00Z',
            time_range_end='2025-12-31T23:59:59Z',
            data_sources=[],
            key_fields=[],
            description='Test.',
        )

        with mock.patch('dspy.context'):
            agent.generate_followup(
                question='Main question.',
                missing_aspects=['gap-1'],
                schema=schema,
                current_findings=findings,
            )

        agent._followup_module.assert_called_once()
        payload = agent._followup_module.call_args.kwargs[
            'current_findings'
        ]
        parsed = json.loads(payload)
        assert len(parsed) == 2
        for entry in parsed:
            assert len(entry['evidence_summary']) == (
                _EVIDENCE_SUMMARY_LLM_LIMIT
            )


class TestBoundedByDataOverride:
    """Assessor promotes to ``is_complete`` when every gap is a
    collection blocker."""

    @staticmethod
    def _assessment(is_complete: bool):
        return InvestigationAssessment(
            is_complete=is_complete,
            missing_aspects=['gap-1'],
            conclusion='',
            confidence=0.5,
        )

    def test_complete_passthrough(self):
        assessment = self._assessment(is_complete=True)
        out = _apply_bounded_by_data_override(
            assessment, [_make_finding('x')],
        )
        assert out.is_complete is True
        # Completion reason left as-is (LLM sets it explicitly
        # when it declares completion).
        assert out.completion_reason == (
            CompletionReason.UNSPECIFIED
        )

    def test_no_findings_passthrough(self):
        assessment = self._assessment(is_complete=False)
        out = _apply_bounded_by_data_override(
            assessment, [],
        )
        assert out.is_complete is False

    def test_forces_complete_when_only_gap_and_substantive(
        self,
    ):
        assessment = self._assessment(is_complete=False)
        findings = [
            _make_finding(
                'hit', status=FindingStatus.ANSWERED,
            ),
            _make_finding(
                'gap', status=FindingStatus.INSUFFICIENT_DATA,
            ),
        ]
        out = _apply_bounded_by_data_override(
            assessment, findings,
        )
        assert out.is_complete is True
        assert out.completion_reason == (
            CompletionReason.BOUNDED_BY_DATA
        )

    def test_unanswered_blocks_override(self):
        assessment = self._assessment(is_complete=False)
        findings = [
            _make_finding(
                'hit', status=FindingStatus.UNANSWERED,
            ),
            _make_finding(
                'gap', status=FindingStatus.INSUFFICIENT_DATA,
            ),
        ]
        out = _apply_bounded_by_data_override(
            assessment, findings,
        )
        assert out.is_complete is False

    def test_requires_at_least_one_gap(self):
        # Pure ANSWERED with the LLM saying incomplete is
        # unusual; defer to the LLM rather than force-override.
        assessment = self._assessment(is_complete=False)
        findings = [
            _make_finding(
                'hit', status=FindingStatus.ANSWERED,
            ),
        ]
        out = _apply_bounded_by_data_override(
            assessment, findings,
        )
        assert out.is_complete is False

    def test_all_negative_forces_cannot_answer(self):
        # Every finding is NEGATIVE (we have data and the data
        # says no). This is a valid terminal state distinct
        # from BOUNDED_BY_DATA, and the override must fire.
        assessment = self._assessment(is_complete=False)
        findings = [
            _make_finding(
                'q1', status=FindingStatus.NEGATIVE,
            ),
            _make_finding(
                'q2', status=FindingStatus.NEGATIVE,
            ),
        ]
        out = _apply_bounded_by_data_override(
            assessment, findings,
        )
        assert out.is_complete is True
        assert out.completion_reason == (
            CompletionReason.CANNOT_ANSWER
        )

    def test_negative_with_answered_no_unanswered_cannot_answer(
        self,
    ):
        # NEGATIVE alongside ANSWERED, no UNANSWERED,
        # no INSUFFICIENT_DATA -> CANNOT_ANSWER.
        assessment = self._assessment(is_complete=False)
        findings = [
            _make_finding(
                'q1', status=FindingStatus.ANSWERED,
            ),
            _make_finding(
                'q2', status=FindingStatus.NEGATIVE,
            ),
        ]
        out = _apply_bounded_by_data_override(
            assessment, findings,
        )
        assert out.is_complete is True
        assert out.completion_reason == (
            CompletionReason.CANNOT_ANSWER
        )

    def test_insufficient_takes_priority_over_negative(self):
        # Mix of INSUFFICIENT_DATA and NEGATIVE -> BOUNDED_BY_DATA
        # (collection-bound description wins; further data
        # could resolve the gap-blocked questions).
        assessment = self._assessment(is_complete=False)
        findings = [
            _make_finding(
                'q1', status=FindingStatus.NEGATIVE,
            ),
            _make_finding(
                'q2',
                status=FindingStatus.INSUFFICIENT_DATA,
            ),
        ]
        out = _apply_bounded_by_data_override(
            assessment, findings,
        )
        assert out.is_complete is True
        assert out.completion_reason == (
            CompletionReason.BOUNDED_BY_DATA
        )


class TestFilterGapBlockedAspects:
    """Follow-up generator drops aspects already proven gap-blocked."""

    def test_no_findings_returns_all(self):
        aspects = ['Did kerberoasting occur?']
        kept = _filter_gap_blocked_aspects(aspects, [])
        assert kept == aspects

    def test_no_gap_findings_returns_all(self):
        aspects = ['Did kerberoasting occur?']
        findings = [
            _make_finding(
                'some answer',
                sub_question='kerberoasting evidence?',
                status=FindingStatus.ANSWERED,
            ),
        ]
        kept = _filter_gap_blocked_aspects(
            aspects, findings,
        )
        assert kept == aspects

    def test_drops_gap_matching_aspect(self):
        findings = [
            _make_finding(
                '',
                sub_question=(
                    'Did kerberoasting activity target '
                    'domain controllers?'
                ),
                status=FindingStatus.INSUFFICIENT_DATA,
            ),
        ]
        aspects = [
            'Did kerberoasting activity hit domain '
            'controllers?',
            'Was there lateral movement via RDP?',
        ]
        kept = _filter_gap_blocked_aspects(
            aspects, findings,
        )
        assert kept == [
            'Was there lateral movement via RDP?',
        ]

    def test_returns_empty_when_all_aspects_blocked(self):
        findings = [
            _make_finding(
                '',
                sub_question=(
                    'kerberoasting activity domain '
                    'controllers?'
                ),
                status=FindingStatus.INSUFFICIENT_DATA,
            ),
        ]
        aspects = [
            'Did kerberoasting target domain '
            'controllers?',
        ]
        kept = _filter_gap_blocked_aspects(
            aspects, findings,
        )
        assert kept == []


class TestOpenAnomalyOverride:
    """Assessor is forced to ``is_complete=False`` when an
    unresolved ``GENUINE_ANOMALY`` is in flight."""

    @staticmethod
    def _assessment():
        return InvestigationAssessment(
            is_complete=True,
            missing_aspects=['follow-up-existing'],
            conclusion='',
            confidence=0.9,
            completion_reason=(
                CompletionReason.QUESTION_ANSWERED
            ),
        )

    @staticmethod
    def _anomaly(
        detector: str = 'entity_state_disjoint',
        explanation: str = 'Disabled account logged on.',
        entity_key=('user', 'jdoe'),
    ):
        return Contradiction(
            finding_a_index=0,
            finding_b_index=1,
            category=(
                ContradictionCategory.GENUINE_ANOMALY
            ),
            detector=detector,
            entity_key=entity_key,
            explanation=explanation,
            detected_at_iteration=2,
        )

    def test_empty_anomalies_passthrough(self):
        assessment = self._assessment()
        out = _apply_open_anomaly_override(assessment, [])
        assert out.is_complete is True

    def test_forces_incomplete_and_injects_aspect(self):
        assessment = self._assessment()
        anomaly = self._anomaly()
        out = _apply_open_anomaly_override(
            assessment, [anomaly],
        )
        assert out.is_complete is False
        assert out.completion_reason == (
            CompletionReason.UNSPECIFIED
        )
        assert any(
            'user=jdoe' in a and 'Disabled' in a
            for a in out.missing_aspects
        )
        # Anomaly aspect is prepended before prior aspects.
        assert out.missing_aspects[0].startswith(
            'Resolve conflicting evidence',
        )
        assert 'follow-up-existing' in out.missing_aspects

    def test_duplicate_aspects_not_re_added(self):
        anomaly = self._anomaly()
        synthesised = (
            'Resolve conflicting evidence (user=jdoe): '
            'Disabled account logged on.'
        )
        assessment = InvestigationAssessment(
            is_complete=True,
            missing_aspects=[synthesised],
            conclusion='',
            confidence=0.5,
        )
        out = _apply_open_anomaly_override(
            assessment, [anomaly],
        )
        # Appears exactly once after merging.
        assert out.missing_aspects.count(synthesised) == 1

    def test_no_entity_key_yields_fallback(self):
        anomaly = self._anomaly(
            detector='event_count_conflict',
            explanation='',
            entity_key=None,
        )
        out = _apply_open_anomaly_override(
            self._assessment(), [anomaly],
        )
        assert out.is_complete is False
        joined = '\n'.join(out.missing_aspects)
        assert 'event_count_conflict' in joined


class TestNarrowArtefactHeuristic:
    """Drives the Step 4 / Phase 2 scope-hint emitter."""

    @pytest.mark.parametrize('question', [
        'What timezone offset is in 447018D5-00000006.eml?',
        'What command line did payload.exe execute with?',
        'What SHA-256 is 9f86d081884c7d659a2feaa0c55ad015a3bf'
        '4f1b2b0b822cd15d6c15b0f00a08?',
        "What user-agent downloaded 'tools.zip'?",
        'Which CN appears in cert.pem?',
    ])
    def test_narrow_artefact_questions_match(self, question):
        assert _is_narrow_artefact_lookup(question) is True

    @pytest.mark.parametrize('question', [
        # Open-ended forensic — no artefact name.
        'Did the user pivot from email to lateral movement?',
        # Has artefact-name shape but no what/which/how word.
        'Tag every event with payload.exe.',
        # Too long for a narrow lookup.
        (
            'What user is responsible for the activity that '
            'culminated in the suspicious shell payload.exe '
            'execution observed at 03:47, given all the other '
            'sub-questions we tracked through the morning?'
        ),
        # No artefact-shaped token.
        'What user logged into the domain controller?',
    ])
    def test_open_ended_questions_do_not_match(self, question):
        assert _is_narrow_artefact_lookup(question) is False


class TestDecomposeForwardsScopeHint:
    """When the heuristic fires, ``decompose`` plumbs the hint."""

    def _stub_classify(self, agent):
        agent._classify_attack_module.return_value = (
            mock.MagicMock(tactic_ids=[])
        )

    def _schema(self):
        return SchemaSummary(
            total_events=10, data_sources=['windows:evtx'],
            key_fields=[],
            description='test sketch',
        )

    def _capture_call(self, agent):
        from ghost_investigator.sigs.decomposition import (
            InvestigationPlan,
        )
        plan = InvestigationPlan(
            sub_questions=[], reasoning='stub',
        )
        agent._decompose_module.return_value = mock.MagicMock(
            investigation_plan=plan,
        )

    def test_narrow_question_emits_scope_hint_and_caps_max(self):
        agent = _build_agent()
        self._stub_classify(agent)
        self._capture_call(agent)
        agent.decompose(
            question=(
                'What timezone offset is in '
                '447018D5-00000006.eml?'
            ),
            schema=self._schema(),
        )
        call = agent._decompose_module.call_args
        assert call.kwargs['scope_hint'] == _NARROW_SCOPE_HINT
        # v4 Phase 9.6: narrow lookups cap at EXACTLY 1 sub-question.
        # The Phase 8 extraction pipeline answers directly from the
        # artefact, making a parallel Timesketch sub-question
        # redundant.
        assert call.kwargs['max_sub_questions'] == 1

    def test_narrow_lookup_truncates_extra_sub_questions(self):
        """Belt-and-suspenders: even if the LLM ignores the cap, we
        keep only the highest-priority sub-question for narrow lookups.
        """
        from ghost_investigator.sigs.decomposition import (
            InvestigationPlan,
            SubQuestion,
        )

        agent = _build_agent()
        self._stub_classify(agent)
        # Planner returns two sub-questions despite the 1-cap.
        plan = InvestigationPlan(
            sub_questions=[
                SubQuestion(
                    question=(
                        'What is the destination timezone of '
                        '447018D5-00000006.eml?'
                    ),
                    hypothesis='The artefact has a Date header.',
                    data_requirements='email artefact',
                    priority=1,
                ),
                SubQuestion(
                    question=(
                        'Are there timeline events for '
                        '447018D5-00000006.eml?'
                    ),
                    hypothesis='Timeline references exist.',
                    data_requirements='timeline events',
                    priority=2,
                ),
            ],
            reasoning='stub',
        )
        agent._decompose_module.return_value = mock.MagicMock(
            investigation_plan=plan,
        )

        out_plan, _ = agent.decompose(
            question=(
                'What timezone offset is in '
                '447018D5-00000006.eml?'
            ),
            schema=self._schema(),
        )
        assert len(out_plan.sub_questions) == 1
        assert (
            'destination timezone'
            in out_plan.sub_questions[0].question
        )

    def test_open_ended_question_emits_empty_hint(self):
        agent = _build_agent()
        self._stub_classify(agent)
        self._capture_call(agent)
        agent.decompose(
            question='Did the user pivot to lateral movement?',
            schema=self._schema(),
        )
        call = agent._decompose_module.call_args
        assert call.kwargs['scope_hint'] == ''
        assert (
            call.kwargs['max_sub_questions']
            == agent._config.investigation.max_sub_questions
        )


# v4 Phase 9.6: deterministic narrow-lookup dedup (field-family
# aware). Direct tests on the helper avoid the full
# ``decompose()`` LLM-mock setup.

class TestNarrowLookupDedup:

    def _mk(self, q, p=1):
        from ghost_investigator.sigs.decomposition import (
            SubQuestion,
        )
        return SubQuestion(
            question=q,
            hypothesis='x',
            data_requirements='x',
            priority=p,
        )

    def test_same_artefact_same_family_collapses(self):
        """The email-offset live-run case: collapse to one."""
        from ghost_investigator.agents.investigator_agent import (
            _dedupe_narrow_lookups,
        )
        a = self._mk(
            'What are the header fields in 447018D5.eml?', p=1,
        )
        b = self._mk(
            'Are there timeline events referencing '
            '447018D5.eml header UTC offset?', p=2,
        )
        out = _dedupe_narrow_lookups([a, b])
        assert len(out) == 1
        # Highest-priority survives.
        assert out[0].priority == 1

    def test_same_artefact_distinct_families_preserved(self):
        """Headers vs content+structure on the same artefact stay."""
        from ghost_investigator.agents.investigator_agent import (
            _dedupe_narrow_lookups,
        )
        a = self._mk(
            'What is the sender in mail.eml?', p=1,
        )
        b = self._mk(
            'What are the attachment filenames in mail.eml?',
            p=2,
        )
        out = _dedupe_narrow_lookups([a, b])
        assert len(out) == 2

    def test_different_artefacts_preserved(self):
        from ghost_investigator.agents.investigator_agent import (
            _dedupe_narrow_lookups,
        )
        a = self._mk('What headers are in foo.eml?')
        b = self._mk('What timestamp is in bar.evtx?')
        assert len(_dedupe_narrow_lookups([a, b])) == 2

    def test_no_artefact_passes_through(self):
        from ghost_investigator.agents.investigator_agent import (
            _dedupe_narrow_lookups,
        )
        a = self._mk('What happened?')
        b = self._mk('Who was involved?')
        assert len(_dedupe_narrow_lookups([a, b])) == 2

    def test_mixed_three_collapses_two_keeps_distinct_one(self):
        from ghost_investigator.agents.investigator_agent import (
            _dedupe_narrow_lookups,
        )
        a = self._mk(
            'What is the sender in mail.eml?', p=1,
        )
        b = self._mk(
            'What recipient is in mail.eml?', p=2,
        )
        c = self._mk(
            'What attachments are in mail.eml?', p=3,
        )
        out = _dedupe_narrow_lookups([a, b, c])
        # a+b both 'headers' family → collapse; c 'content' stands.
        assert len(out) == 2
        kept_questions = {s.question for s in out}
        assert (
            'What is the sender in mail.eml?' in kept_questions
        )
        assert (
            'What attachments are in mail.eml?' in kept_questions
        )

    def test_same_artefact_one_unclassified_collapses(self):
        """Unclassified narrow lookups are treated as duplicates."""
        from ghost_investigator.agents.investigator_agent import (
            _dedupe_narrow_lookups,
        )
        a = self._mk('What headers are in foo.eml?', p=1)
        b = self._mk('What about foo.eml?', p=2)  # no family
        out = _dedupe_narrow_lookups([a, b])
        assert len(out) == 1
        assert out[0].priority == 1

    def test_priority_winner_with_ties(self):
        from ghost_investigator.agents.investigator_agent import (
            _dedupe_narrow_lookups,
        )
        a = self._mk('What headers in foo.eml?', p=3)
        b = self._mk('What sender in foo.eml?', p=2)
        c = self._mk('What recipient in foo.eml?', p=1)
        out = _dedupe_narrow_lookups([a, b, c])
        assert len(out) == 1
        assert out[0].priority == 1


def _memory_with_learning(
    decomps=None, profiles=None, sources=None,
):
    """A fake MemoryAgent exposing the three Step-5 readers."""
    mem = mock.MagicMock()
    mem.get_similar_decompositions.return_value = (
        decomps if decomps is not None else []
    )
    mem.get_similar_profiles.return_value = (
        profiles if profiles is not None else []
    )
    mem.get_effective_data_sources.return_value = (
        sources if sources is not None else []
    )
    return mem


class TestFormatLearnedContext:
    """Step 5: assembling the three wired learning loops."""

    def test_empty_when_no_memory(self):
        assert _format_learned_context(None, ['TA0008']) == ''

    def test_empty_when_no_tactics(self):
        mem = _memory_with_learning(
            decomps=[{'sub_questions': ['x'],
                      'overall_confidence': 0.9}],
        )
        assert _format_learned_context(mem, []) == ''
        mem.get_similar_decompositions.assert_not_called()

    def test_empty_when_nothing_recorded(self):
        mem = _memory_with_learning()
        assert _format_learned_context(mem, ['TA0008']) == ''

    def test_includes_all_three_sections(self):
        mem = _memory_with_learning(
            decomps=[{
                'sub_questions': ['Did RDP occur?',
                                  'Which host?'],
                'overall_confidence': 0.8,
            }],
            profiles=[{
                'key_findings_summary': 'svc-acct hit DC.',
                'techniques_confirmed': 'T1021.001',
            }],
            sources=[('windows:evtx:record', 0.9)],
        )
        out = _format_learned_context(mem, ['TA0008'])
        assert 'Sub-question patterns' in out
        assert 'Did RDP occur?' in out
        assert 'Key findings' in out
        assert 'svc-acct hit DC.' in out
        assert 'Data sources that proved effective' in out
        assert 'windows:evtx:record' in out
        # Readers consulted with the classified tactics.
        mem.get_similar_decompositions.assert_called_once_with(
            ['TA0008'],
        )
        mem.get_effective_data_sources.assert_called_once_with(
            'TA0008',
        )

    def test_bounds_are_enforced(self):
        mem = _memory_with_learning(
            decomps=[
                {'sub_questions': ['q'] * 10,
                 'overall_confidence': 0.7}
                for _ in range(10)
            ],
        )
        out = _format_learned_context(mem, ['TA0008'])
        # At most _LEARNED_MAX_DECOMPOSITIONS lines, each with at
        # most _LEARNED_MAX_SUBQS_EACH sub-questions.
        decomp_lines = [
            ln for ln in out.splitlines()
            if ln.startswith('- (')
        ]
        assert len(decomp_lines) == 2
        assert decomp_lines[0].count(';') == 2

    def test_reader_exception_is_swallowed(self):
        mem = _memory_with_learning(
            profiles=[{'key_findings_summary': 'kept.'}],
        )
        mem.get_similar_decompositions.side_effect = (
            RuntimeError('db gone')
        )
        out = _format_learned_context(mem, ['TA0008'])
        # The failing reader is skipped; the others still render.
        assert 'kept.' in out


class TestDecomposeWiresLearnedContext:
    """decompose() consumes memory and forwards learned_context."""

    def _plan(self):
        sq = SubQuestion(
            question='Did RDP occur?',
            hypothesis='RDP occurred in window.',
            data_requirements='', priority=1,
        )
        return InvestigationPlan(
            sub_questions=[sq], reasoning='r',
        )

    def _schema(self):
        return SchemaSummary(
            total_events=10,
            data_sources=['windows:evtx:record'],
            key_fields=[],
            description='windows evtx',
        )

    def test_learned_context_reaches_module(self):
        agent = _build_agent()
        agent._classify_attack_module.return_value = (
            mock.MagicMock(tactic_ids=['TA0008'])
        )
        agent._decompose_module.return_value = (
            mock.MagicMock(investigation_plan=self._plan())
        )
        mem = _memory_with_learning(
            sources=[('windows:evtx:record', 0.9)],
        )

        agent.decompose(
            question='Was there lateral movement?',
            schema=self._schema(),
            memory_agent=mem,
        )

        mem.get_effective_data_sources.assert_called_with(
            'TA0008',
        )
        kwargs = agent._decompose_module.call_args.kwargs
        assert 'learned_context' in kwargs
        assert 'windows:evtx:record' in kwargs['learned_context']

    def test_no_memory_passes_empty_context(self):
        agent = _build_agent()
        agent._classify_attack_module.return_value = (
            mock.MagicMock(tactic_ids=['TA0008'])
        )
        agent._decompose_module.return_value = (
            mock.MagicMock(investigation_plan=self._plan())
        )
        agent.decompose(
            question='Was there lateral movement?',
            schema=self._schema(),
        )
        kwargs = agent._decompose_module.call_args.kwargs
        assert kwargs['learned_context'] == ''

    def test_case_anchors_reach_module(self):
        agent = _build_agent()
        agent._classify_attack_module.return_value = (
            mock.MagicMock(tactic_ids=['TA0008'])
        )
        agent._decompose_module.return_value = (
            mock.MagicMock(investigation_plan=self._plan())
        )
        agent.decompose(
            question='Was there lateral movement?',
            schema=self._schema(),
            case_anchors='Incident: alert. Known indicators: '
                         'account=svc-backup',
        )
        kwargs = agent._decompose_module.call_args.kwargs
        assert 'svc-backup' in kwargs['case_anchors']

    def test_case_anchors_default_empty(self):
        agent = _build_agent()
        agent._classify_attack_module.return_value = (
            mock.MagicMock(tactic_ids=['TA0008'])
        )
        agent._decompose_module.return_value = (
            mock.MagicMock(investigation_plan=self._plan())
        )
        agent.decompose(
            question='q', schema=self._schema(),
        )
        kwargs = agent._decompose_module.call_args.kwargs
        assert kwargs['case_anchors'] == ''


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
