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
"""Tests for the 10b data-sufficiency assess/check/consult layer.

Covers:

- ``DataRequirement`` / ``DataGap`` Pydantic round-trip and four-bucket
  invariants.
- ``assess_data_requirements`` node skip + failure + happy paths.
- ``check_data_availability`` node + four ``gap_kind`` outcomes.
- ``consult_data_gathering`` HITL gate #5 payload shape and
  :func:`parse_data_gathering_response` parser semantics.
- Edge predicates (``should_assess_data_requirements``,
  ``has_gatherable_gaps``, ``analyst_accepted_gathering``).

The submit/poll/route/ingest pipeline is exercised in
``tests/graph/test_collection_flow.py``.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest import mock

import pytest

from ghost_investigator.graph import edges
from ghost_investigator.graph.data_sufficiency import (
    _build_submit_params,
    _reroute_psort_to_image_export,
    assess_data_requirements,
    check_data_availability,
    consult_data_gathering,
    parse_data_gathering_response,
)
from ghost_investigator.graph.state import GraphState
from ghost_investigator.sigs.data_requirements import (
    DataGap,
    DataGapKind,
    DataRequirement,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.tools.openrelik_tools import (
    OpenRelikCapability,
)


# ── Fixtures ────────────────────────────────────────────────────


def _collection_cap(
    name: str = 'collect_proxy_logs',
) -> OpenRelikCapability:
    return OpenRelikCapability(
        name=name,
        category='collection',
        input_kind='host_target',
        output_kind='events',
        description='Gather {0:s}.'.format(name),
        estimated_runtime_s=120,
        cost_class='medium',
        input_schema={},
    )


def _analysis_cap() -> OpenRelikCapability:
    return OpenRelikCapability(
        name='yara_scan',
        category='analysis',
        input_kind='file_path',
        output_kind='report',
        description='Run yara rules.',
        estimated_runtime_s=10,
        cost_class='cheap',
        input_schema={},
    )


def _populated_state(**kw) -> GraphState:
    base = {
        'question': 'Did the user exfiltrate data?',
        'sketch_id': 1,
        'plan': InvestigationPlan(
            sub_questions=[
                SubQuestion(
                    question='Were there RDP sessions?',
                    hypothesis='hyp',
                    data_requirements='RDP events',
                    priority=2,
                ),
            ],
            reasoning='Plan reasoning',
        ),
        'pending': [
            SubQuestion(
                question='Were there RDP sessions?',
                hypothesis='hyp',
                data_requirements='RDP events',
                priority=2,
            ),
        ],
        'schema': SchemaSummary(
            total_events=100,
            data_sources=['windows:evtx:record'],
            key_fields=[],
            description='Windows.',
        ),
        'openrelik_capabilities': (_collection_cap(),),
    }
    base.update(kw)
    return GraphState(**base)


def _mock_ctx():
    ctx = mock.MagicMock()
    ctx.investigation_id = 'inv-test'
    ctx.notify_fn = mock.MagicMock()
    ctx.audit_logger = None
    return ctx


@pytest.fixture(autouse=True)
def _stub_data_sufficiency_lm(monkeypatch):
    """Patch ``get_agent_lm`` so DSPy module calls do not build a real LM.

    The production code wraps every ``module_factory.*`` call in
    ``dspy.context(lm=get_agent_lm(ctx.config, 'investigator'))`` so the
    DSPy machinery has an LM bound. The tests mock the factory's
    return value directly; they don't need a real LM, just any sentinel
    that doesn't crash ``build_lm``.
    """
    monkeypatch.setattr(
        'ghost_investigator.graph.data_sufficiency'
        '.get_agent_lm',
        lambda config, name: mock.MagicMock(name='stub_lm'),
    )


# ── DataRequirement / DataGap shape ────────────────────────────


class TestDataRequirementModel:
    """Pydantic constraints on ``DataRequirement``."""

    def test_priority_clamped_to_1_5(self):
        with pytest.raises(Exception):
            DataRequirement(
                requirement_id='req-1',
                data_type='dns logs',
                rationale='r',
                priority=0,
            )
        with pytest.raises(Exception):
            DataRequirement(
                requirement_id='req-1',
                data_type='dns logs',
                rationale='r',
                priority=6,
            )

    def test_round_trip_through_model_dump(self):
        original = DataRequirement(
            requirement_id='req-1',
            data_type='dns logs',
            required_fields=['query', 'response'],
            rationale='need DNS',
            priority=2,
            suggested_capability_name='collect_dns',
        )
        clone = DataRequirement(**original.model_dump())
        assert clone == original

    def test_source_artefact_paths_round_trips(self):
        original = DataRequirement(
            requirement_id='req-1',
            data_type='email metadata',
            rationale='need .eml',
            priority=2,
            source_artefact_paths=[
                r'S:\\USERS\\Jimmy\\Inbox\\msg.eml',
            ],
        )
        clone = DataRequirement(**original.model_dump())
        assert clone == original
        assert clone.source_artefact_paths == [
            r'S:\\USERS\\Jimmy\\Inbox\\msg.eml',
        ]

    def test_source_artefact_paths_defaults_empty(self):
        req = DataRequirement(
            requirement_id='req-1',
            data_type='dns logs',
            rationale='r',
            priority=2,
        )
        assert req.source_artefact_paths == []


class TestDataGapModel:
    """``DataGap`` carries the four-bucket invariant + selected cap."""

    def test_gatherable_with_capability_round_trips(self):
        req = DataRequirement(
            requirement_id='req-1',
            data_type='dns logs',
            rationale='r',
            priority=2,
        )
        gap = DataGap(
            requirement=req,
            gap_kind=DataGapKind.ABSENT_BUT_GATHERABLE,
            justification='Tool installed.',
            selected_capability_name='collect_dns',
        )
        clone = DataGap(**gap.model_dump())
        assert clone == gap
        assert clone.gathered is False

    def test_default_gathered_is_false(self):
        req = DataRequirement(
            requirement_id='req-1',
            data_type='dns logs',
            rationale='r',
            priority=2,
        )
        gap = DataGap(
            requirement=req,
            gap_kind=DataGapKind.PRESENT,
            justification='Already in sketch.',
        )
        assert gap.gathered is False


# ── assess_data_requirements ───────────────────────────────────


class TestAssessDataRequirementsSkip:
    """Three skip conditions return empty updates."""

    def test_skipped_when_no_capabilities(self):
        state = _populated_state(openrelik_capabilities=())
        ctx = _mock_ctx()

        assert assess_data_requirements(state, ctx) == {}

    def test_skipped_when_already_assessed(self):
        existing = DataRequirement(
            requirement_id='req-1',
            data_type='x',
            rationale='r',
            priority=2,
        )
        state = _populated_state(data_requirements=[existing])
        ctx = _mock_ctx()

        assert assess_data_requirements(state, ctx) == {}

    def test_skipped_when_no_plan(self):
        state = _populated_state(plan=None)
        ctx = _mock_ctx()

        assert assess_data_requirements(state, ctx) == {}


class TestAssessDataRequirementsHappyPath:
    """LLM returns requirements; node writes them onto state."""

    def test_returns_requirements_from_module(self):
        req = DataRequirement(
            requirement_id='req-1',
            data_type='dns logs',
            rationale='r',
            priority=2,
            suggested_capability_name='collect_dns',
        )
        ctx = _mock_ctx()
        ctx.module_factory.assess_data_requirements.return_value = (
            SimpleNamespace(requirements=[req])
        )

        update = assess_data_requirements(_populated_state(), ctx)

        assert update['data_requirements'] == [req]

    def test_renumbers_missing_requirement_ids(self):
        """The node assigns stable ``req-N`` ids when LLM leaves them blank."""
        req = DataRequirement(
            requirement_id='',
            data_type='dns logs',
            rationale='r',
            priority=2,
        )
        ctx = _mock_ctx()
        ctx.module_factory.assess_data_requirements.return_value = (
            SimpleNamespace(requirements=[req])
        )

        update = assess_data_requirements(_populated_state(), ctx)

        assert update['data_requirements'][0].requirement_id == 'req-1'

    def test_renumbers_duplicate_requirement_ids(self):
        req_a = DataRequirement(
            requirement_id='req-X',
            data_type='dns logs',
            rationale='r',
            priority=2,
        )
        req_b = DataRequirement(
            requirement_id='req-X',
            data_type='proxy logs',
            rationale='r',
            priority=3,
        )
        ctx = _mock_ctx()
        ctx.module_factory.assess_data_requirements.return_value = (
            SimpleNamespace(requirements=[req_a, req_b])
        )

        update = assess_data_requirements(_populated_state(), ctx)

        ids = [r.requirement_id for r in update['data_requirements']]
        assert ids[0] == 'req-X'
        assert ids[1] == 'req-2'

    def test_populates_source_paths_from_findings(self):
        from ghost_investigator.sigs.common_models import (
            FindingStatus,
        )
        from ghost_investigator.sigs.validation import (
            SubQuestionFinding,
        )
        # Finding text mentions a concrete disk path; the node
        # should harvest it onto every requirement that has none.
        finding = SubQuestionFinding(
            sub_question='Where is the email?',
            status=FindingStatus.ANSWERED,
            evidence_summary=(
                r'The email is at S:\\USERS\\Jimmy'
                r'\\Inbox\\msg.eml on disk.'
            ),
            confidence=0.8,
        )
        req = DataRequirement(
            requirement_id='req-1',
            data_type='email body',
            rationale='need header',
            priority=2,
        )
        ctx = _mock_ctx()
        ctx.module_factory.assess_data_requirements.return_value = (
            SimpleNamespace(requirements=[req])
        )
        state = _populated_state(findings=[finding])

        update = assess_data_requirements(state, ctx)

        emitted = update['data_requirements'][0]
        assert emitted.source_artefact_paths
        assert any(
            'msg.eml' in p for p in emitted.source_artefact_paths
        )

    def test_populates_source_paths_from_question_when_no_findings(self):
        # At iteration 0 there are no findings yet, but the
        # analyst's question often names the artefact directly.
        # The harvester picks up bare filenames from the question
        # so submission has a usable ``params['path']``.
        req = DataRequirement(
            requirement_id='req-1',
            data_type='email body',
            rationale='need header',
            priority=2,
        )
        ctx = _mock_ctx()
        ctx.module_factory.assess_data_requirements.return_value = (
            SimpleNamespace(requirements=[req])
        )
        state = _populated_state(
            question=(
                "What is the destination time zone offset from "
                "UTC for email '447018D5-00000006.eml' "
                'received by Jimmy Wilson?'
            ),
        )

        update = assess_data_requirements(state, ctx)

        emitted = update['data_requirements'][0]
        assert emitted.source_artefact_paths
        assert any(
            '447018D5-00000006.eml' in p
            for p in emitted.source_artefact_paths
        )

    def test_does_not_overwrite_existing_source_paths(self):
        # If the LLM already supplied paths, the node leaves them.
        req = DataRequirement(
            requirement_id='req-1',
            data_type='email body',
            rationale='need header',
            priority=2,
            source_artefact_paths=['/explicit/path/from/llm'],
        )
        ctx = _mock_ctx()
        ctx.module_factory.assess_data_requirements.return_value = (
            SimpleNamespace(requirements=[req])
        )

        update = assess_data_requirements(_populated_state(), ctx)

        emitted = update['data_requirements'][0]
        assert emitted.source_artefact_paths == [
            '/explicit/path/from/llm',
        ]


class TestAssessDataRequirementsFailure:
    """LLM failure degrades to empty requirements, not a raise."""

    def test_llm_error_returns_empty_list(self):
        ctx = _mock_ctx()
        ctx.module_factory.assess_data_requirements.side_effect = (
            RuntimeError('LLM unreachable')
        )

        update = assess_data_requirements(_populated_state(), ctx)

        assert update == {'data_requirements': []}


# ── check_data_availability ────────────────────────────────────


def _req(**kw) -> DataRequirement:
    base = {
        'requirement_id': 'req-1',
        'data_type': 'dns logs',
        'rationale': 'r',
        'priority': 2,
    }
    base.update(kw)
    return DataRequirement(**base)


class TestCheckDataAvailabilitySkip:

    def test_skipped_when_no_requirements(self):
        state = _populated_state()
        ctx = _mock_ctx()

        assert check_data_availability(state, ctx) == {}

    def test_skipped_when_already_classified(self):
        req = _req()
        gap = DataGap(
            requirement=req,
            gap_kind=DataGapKind.PRESENT,
            justification='already in sketch',
        )
        state = _populated_state(
            data_requirements=[req], data_gaps=[gap],
        )
        ctx = _mock_ctx()

        assert check_data_availability(state, ctx) == {}


class TestCheckDataAvailabilityHappyPath:
    """One requirement -> one classified gap, per LLM verdict."""

    def _ctx_with_classifier(self, verdicts):
        ctx = _mock_ctx()
        ctx.module_factory.classify_data_gap.side_effect = (
            verdicts
        )
        return ctx

    def test_classifies_present(self):
        req = _req()
        ctx = self._ctx_with_classifier([SimpleNamespace(
            gap_kind=DataGapKind.PRESENT,
            selected_capability_name=None,
            justification='in sketch',
        )])
        state = _populated_state(data_requirements=[req])

        update = check_data_availability(state, ctx)

        gap = update['data_gaps'][0]
        assert gap.gap_kind is DataGapKind.PRESENT
        assert gap.selected_capability_name is None

    def test_classifies_absent_but_gatherable_with_selected_cap(self):
        req = _req()
        ctx = self._ctx_with_classifier([SimpleNamespace(
            gap_kind=DataGapKind.ABSENT_BUT_GATHERABLE,
            selected_capability_name='collect_proxy_logs',
            justification='match',
        )])
        state = _populated_state(data_requirements=[req])

        update = check_data_availability(state, ctx)

        gap = update['data_gaps'][0]
        assert gap.gap_kind is DataGapKind.ABSENT_BUT_GATHERABLE
        assert gap.selected_capability_name == 'collect_proxy_logs'

    def test_classifies_absent_capability_missing(self):
        req = _req()
        ctx = self._ctx_with_classifier([SimpleNamespace(
            gap_kind=DataGapKind.ABSENT_CAPABILITY_MISSING,
            selected_capability_name='hallucinated_cap',
            justification='no DNS collector',
        )])
        state = _populated_state(data_requirements=[req])

        update = check_data_availability(state, ctx)

        gap = update['data_gaps'][0]
        assert gap.gap_kind is DataGapKind.ABSENT_CAPABILITY_MISSING
        # Defensive: non-gatherable kinds clear selected_capability_name.
        assert gap.selected_capability_name is None

    def test_classifies_absent_ungatherable(self):
        req = _req()
        ctx = self._ctx_with_classifier([SimpleNamespace(
            gap_kind=DataGapKind.ABSENT_UNGATHERABLE,
            selected_capability_name=None,
            justification='destroyed',
        )])
        state = _populated_state(data_requirements=[req])

        update = check_data_availability(state, ctx)

        gap = update['data_gaps'][0]
        assert gap.gap_kind is DataGapKind.ABSENT_UNGATHERABLE
        assert gap.selected_capability_name is None

    def test_per_requirement_llm_failure_is_non_fatal(self):
        req_a = _req(requirement_id='req-1')
        req_b = _req(requirement_id='req-2')
        ctx = _mock_ctx()
        # First raises, second succeeds.
        ctx.module_factory.classify_data_gap.side_effect = [
            RuntimeError('boom'),
            SimpleNamespace(
                gap_kind=DataGapKind.PRESENT,
                selected_capability_name=None,
                justification='ok',
            ),
        ]
        state = _populated_state(
            data_requirements=[req_a, req_b],
        )

        update = check_data_availability(state, ctx)

        assert len(update['data_gaps']) == 2
        # Failed classification defaults to capability_missing.
        assert update['data_gaps'][0].gap_kind is (
            DataGapKind.ABSENT_CAPABILITY_MISSING
        )
        assert update['data_gaps'][1].gap_kind is DataGapKind.PRESENT


# ── consult_data_gathering + HITL parser ───────────────────────


def _gatherable_gap(rid: str = 'req-1') -> DataGap:
    return DataGap(
        requirement=_req(requirement_id=rid),
        gap_kind=DataGapKind.ABSENT_BUT_GATHERABLE,
        justification='match',
        selected_capability_name='collect_proxy_logs',
    )


class TestConsultDataGathering:
    """HITL gate #5 payload + skip-when-no-gaps."""

    def test_sets_pending_hitl_with_payload(self):
        state = _populated_state(
            data_gaps=[_gatherable_gap('req-1')],
        )
        ctx = _mock_ctx()

        update = consult_data_gathering(state, ctx)

        assert 'pending_hitl' in update
        payload = update['pending_hitl']
        assert payload['gate_name'] == 'consult_data_gathering'
        assert payload['decision_point'] == 'data_gathering'
        assert payload['payload']['gatherable_count'] == 1
        assert 'req-1' in payload['payload']['requirement_ids']

    def test_skips_when_no_gatherable_gaps(self):
        present_gap = DataGap(
            requirement=_req(),
            gap_kind=DataGapKind.PRESENT,
            justification='in sketch',
        )
        state = _populated_state(data_gaps=[present_gap])
        ctx = _mock_ctx()

        assert consult_data_gathering(state, ctx) == {}

    def test_payload_aggregates_runtime_and_expensive_count(self):
        gap = _gatherable_gap('req-1')
        state = _populated_state(
            data_gaps=[gap],
            openrelik_capabilities=(
                OpenRelikCapability(
                    name='collect_proxy_logs',
                    category='collection',
                    input_kind='host_target',
                    output_kind='events',
                    description='c',
                    estimated_runtime_s=600,
                    cost_class='expensive',
                    input_schema={},
                ),
            ),
        )
        ctx = _mock_ctx()

        update = consult_data_gathering(state, ctx)

        payload = update['pending_hitl']['payload']
        assert payload['estimated_total_runtime_s'] == 600
        assert payload['expensive_count'] == 1


class TestParseDataGatheringResponse:
    """Liberal parser for the analyst's HITL #5 reply."""

    def _gaps(self, *ids):
        return [_gatherable_gap(rid) for rid in ids]

    def test_proceed_bare_accepts_all(self):
        gaps = self._gaps('req-1', 'req-2')
        parsed = parse_data_gathering_response('proceed', gaps)

        assert parsed['decision'] == 'proceed'
        assert set(parsed['accepted_requirement_ids']) == {
            'req-1', 'req-2',
        }

    def test_proceed_with_subset(self):
        gaps = self._gaps('req-1', 'req-2', 'req-3')
        parsed = parse_data_gathering_response(
            'proceed:req-1,req-3', gaps,
        )

        assert parsed['decision'] == 'proceed'
        assert parsed['accepted_requirement_ids'] == [
            'req-1', 'req-3',
        ]

    def test_proceed_ignores_unknown_ids(self):
        gaps = self._gaps('req-1')
        parsed = parse_data_gathering_response(
            'proceed:req-1,bogus', gaps,
        )

        assert parsed['accepted_requirement_ids'] == ['req-1']

    def test_proceed_handles_whitespace_and_case(self):
        gaps = self._gaps('req-1', 'req-2')
        parsed = parse_data_gathering_response(
            ' PROCEED : req-1 , req-2 ', gaps,
        )

        assert parsed['decision'] == 'proceed'
        assert set(parsed['accepted_requirement_ids']) == {
            'req-1', 'req-2',
        }

    def test_skip_returns_empty_acceptance(self):
        gaps = self._gaps('req-1')
        parsed = parse_data_gathering_response('skip', gaps)

        assert parsed['decision'] == 'skip'
        assert parsed['accepted_requirement_ids'] == []

    def test_modify_returns_empty_acceptance(self):
        gaps = self._gaps('req-1')
        parsed = parse_data_gathering_response(
            'modify: too expensive', gaps,
        )

        assert parsed['decision'] == 'modify'
        assert parsed['accepted_requirement_ids'] == []

    def test_unknown_response_defaults_to_skip(self):
        gaps = self._gaps('req-1')
        parsed = parse_data_gathering_response('huh?', gaps)

        assert parsed['decision'] == 'skip'

    def test_empty_response_defaults_to_skip(self):
        gaps = self._gaps('req-1')
        parsed = parse_data_gathering_response('', gaps)

        assert parsed['decision'] == 'skip'


# ── Edge predicates ────────────────────────────────────────────


class TestShouldAssessDataRequirements:

    def test_true_when_collection_cap_pinned(self):
        state = _populated_state()
        assert edges.should_assess_data_requirements(state)

    def test_false_when_no_capabilities(self):
        state = _populated_state(openrelik_capabilities=())
        assert not edges.should_assess_data_requirements(state)

    def test_false_when_only_non_collection_caps(self):
        state = _populated_state(
            openrelik_capabilities=(_analysis_cap(),),
        )
        assert not edges.should_assess_data_requirements(state)

    def test_false_when_already_assessed(self):
        state = _populated_state(data_requirements=[_req()])
        assert not edges.should_assess_data_requirements(state)


class TestReroutePsortToImageExport:
    """Deterministic post-LLM correction (Path 2 lite)."""

    def _req(self, suggested):
        return DataRequirement(
            requirement_id='req-1',
            data_type='email content',
            rationale='need .eml body',
            priority=1,
            suggested_capability_name=suggested,
        )

    def test_reroutes_psort_when_filename_discovered(self):
        result = _reroute_psort_to_image_export(
            self._req('psort'),
            available_caps={'psort', 'image_export'},
            discovered_paths=['447018D5-00000006.eml'],
        )
        assert result == 'image_export'

    def test_reroutes_log2timeline_when_filename_discovered(self):
        result = _reroute_psort_to_image_export(
            self._req('log2timeline'),
            available_caps={'log2timeline', 'image_export'},
            discovered_paths=[r'\\Inbox\\msg.eml'],
        )
        assert result == 'image_export'

    def test_no_reroute_when_image_export_unavailable(self):
        result = _reroute_psort_to_image_export(
            self._req('psort'),
            available_caps={'psort'},
            discovered_paths=['msg.eml'],
        )
        assert result is None

    def test_no_reroute_when_no_filename_in_paths(self):
        # Only folder fragments -> nothing to feed image_export.
        result = _reroute_psort_to_image_export(
            self._req('psort'),
            available_caps={'psort', 'image_export'},
            discovered_paths=[r'\\USERS\\Jimmy'],
        )
        assert result is None

    def test_no_reroute_for_other_workers(self):
        result = _reroute_psort_to_image_export(
            self._req('strings'),
            available_caps={'strings', 'image_export'},
            discovered_paths=['msg.eml'],
        )
        assert result is None

    def test_no_reroute_when_suggestion_already_image_export(self):
        result = _reroute_psort_to_image_export(
            self._req('image_export'),
            available_caps={'image_export'},
            discovered_paths=['msg.eml'],
        )
        assert result is None


class TestBuildSubmitParamsPath:
    """``_build_submit_params`` carries ``path`` when the requirement has it."""

    def _cap(self, name='collect_email'):
        from ghost_investigator.graph.openrelik_capabilities import (
            OpenRelikCapability,
        )
        return OpenRelikCapability(
            name=name,
            category='collection',
            input_kind='file_path',
            output_kind='events',
            description='collect',
            estimated_runtime_s=120,
            cost_class='medium',
            input_schema={},
        )

    def test_emits_path_when_requirement_has_one(self):
        req = DataRequirement(
            requirement_id='req-1',
            data_type='email body',
            rationale='need header',
            priority=2,
            source_artefact_paths=[r'S:\\USERS\\Jimmy\\msg.eml'],
        )
        gap = DataGap(
            requirement=req,
            gap_kind=DataGapKind.ABSENT_BUT_GATHERABLE,
            justification='match',
            selected_capability_name='collect_email',
        )
        params = _build_submit_params(gap, self._cap('collect_email'))
        assert params['path'] == r'S:\\USERS\\Jimmy\\msg.eml'

    def test_omits_path_when_requirement_has_none(self):
        req = DataRequirement(
            requirement_id='req-1',
            data_type='email body',
            rationale='need header',
            priority=2,
        )
        gap = DataGap(
            requirement=req,
            gap_kind=DataGapKind.ABSENT_BUT_GATHERABLE,
            justification='match',
            selected_capability_name='collect_email',
        )
        params = _build_submit_params(gap, self._cap('collect_email'))
        assert 'path' not in params


class TestHasGatherableGaps:

    def test_true_when_any_gatherable(self):
        state = _populated_state(
            data_gaps=[_gatherable_gap()],
        )
        assert edges.has_gatherable_gaps(state)

    def test_false_when_only_non_gatherable(self):
        gap = DataGap(
            requirement=_req(),
            gap_kind=DataGapKind.ABSENT_UNGATHERABLE,
            justification='destroyed',
        )
        state = _populated_state(data_gaps=[gap])
        assert not edges.has_gatherable_gaps(state)

    def test_false_when_empty(self):
        state = _populated_state()
        assert not edges.has_gatherable_gaps(state)


class TestAnalystAcceptedGathering:

    def test_true_when_proceed_with_accepted_ids(self):
        state = _populated_state(
            analyst_guidance=[{
                'gate_name': 'consult_data_gathering',
                'decision': 'proceed',
                'accepted_requirement_ids': ['req-1'],
            }],
        )
        assert edges.analyst_accepted_gathering(state)

    def test_false_when_skip(self):
        state = _populated_state(
            analyst_guidance=[{
                'gate_name': 'consult_data_gathering',
                'decision': 'skip',
                'accepted_requirement_ids': [],
            }],
        )
        assert not edges.analyst_accepted_gathering(state)

    def test_false_when_proceed_but_no_accepted_ids(self):
        state = _populated_state(
            analyst_guidance=[{
                'gate_name': 'consult_data_gathering',
                'decision': 'proceed',
                'accepted_requirement_ids': [],
            }],
        )
        assert not edges.analyst_accepted_gathering(state)

    def test_false_when_pending_hitl_still_active(self):
        state = _populated_state(
            pending_hitl={'gate_name': 'consult_data_gathering'},
        )
        assert not edges.analyst_accepted_gathering(state)

    def test_false_when_most_recent_entry_is_different_gate(self):
        state = _populated_state(
            analyst_guidance=[{
                'gate_name': 'consult_post_verification',
                'response': 'accept',
            }],
        )
        assert not edges.analyst_accepted_gathering(state)
