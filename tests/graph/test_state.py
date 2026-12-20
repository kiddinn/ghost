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
"""Round-trip and bridge tests for ``GraphState``.

Mirrors ``tests/test_checkpoint.py`` so the graph-state schema is
validated against the same fixture shapes that exercise the legacy
``InvestigationState`` checkpoint format. Two key invariants:

1. ``GraphState <-> InvestigationState`` bridges cleanly for every
   field on the legacy state -- so Step 7's checkpoint adapter can
   migrate in-flight investigations without losing data.
2. v10 (legacy) checkpoint dicts load via
   ``GraphState.from_checkpoint_dict``, and v11 round-trips preserve
   the new control + OpenRelik reservation fields.

The shared ``timesketch_api_client`` mock bootstrap in
``tests/conftest.py`` is auto-loaded for every test under ``tests/``,
so this file does not re-register it.
"""

import pytest

from ghost_investigator.graph.state import (
    GraphState,
    RunContext,
)
from ghost_investigator.tools.openrelik_tools import (
    OpenRelikCapability,
)
from ghost_investigator.sigs.assessment import (
    Hypothesis,
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    EntityRef,
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.query import (
    FieldInfo,
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.graph.state import InvestigationState


def _make_legacy_state() -> InvestigationState:
    """Build a populated ``InvestigationState`` for round-trip tests.

    Mirrors ``tests/test_checkpoint.py:_make_state`` so any drift
    between the two suites is intentional.
    """
    state = InvestigationState(
        question='Were there lateral movement events?',
        sketch_id=42,
    )
    state.schema = SchemaSummary(
        total_events=100000,
        time_range_start='2024-01-01',
        time_range_end='2024-03-15',
        data_sources=['windows:evtx:record', 'winreg:key'],
        key_fields=[
            FieldInfo(
                name='data_type',
                field_type='keyword',
                sample_values=['windows:evtx:record'],
            ),
        ],
        description='Windows system with 100K events.',
    )
    state.plan = InvestigationPlan(
        sub_questions=[
            SubQuestion(
                hypothesis='test hypothesis.', question='Were there RDP sessions?',
                data_requirements='RDP logon events',
                priority=1,
            ),
        ],
        reasoning='Focused on lateral movement indicators.',
    )
    state.findings = [
        SubQuestionFinding(
            sub_question='Were there RDP sessions?',
            status=FindingStatus.ANSWERED,
            evidence_summary='Found 5 RDP sessions.',
            confidence=0.8,
            confidence_explanation='10+ events matched.',
        ),
    ]
    state.iteration = 1
    state.final_assessment = InvestigationAssessment(
        is_complete=False,
        missing_aspects=['SMB lateral movement not checked'],
        conclusion='RDP confirmed, SMB unknown.',
        confidence=0.6,
    )
    state.platform_context_cache = {
        'windows': 'Platform: windows\nData types: evtx',
    }
    state.correlation_narrative = 'Timeline: RDP at 14:00.'
    from ghost_investigator.sigs.assessment import (
        HypothesisOutcome,
    )
    state.hypotheses = [
        Hypothesis(
            statement='RDP used for lateral movement.',
            outcome=HypothesisOutcome.PROVED,
            sub_question_idx=0,
            confidence=0.85,
        ),
    ]
    state.tactic_ids = ['TA0008']
    state.entities_discovered = [
        EntityRef(
            entity_type='user',
            canonical='alice',
            raw='Alice',
        ),
    ]
    state.iteration_substantive_counts = [3, 1]
    return state


class TestBridgeWithInvestigationState:
    """``GraphState`` round-trips with ``InvestigationState``."""

    def test_from_investigation_state_copies_all_fields(self):
        legacy = _make_legacy_state()

        graph_state = GraphState.from_investigation_state(legacy)

        assert graph_state.question == legacy.question
        assert graph_state.sketch_id == legacy.sketch_id
        assert graph_state.iteration == legacy.iteration
        assert graph_state.is_complete == legacy.is_complete
        assert graph_state.schema is not None
        assert (
            graph_state.schema.total_events
            == legacy.schema.total_events
        )
        assert len(graph_state.findings) == len(legacy.findings)
        assert (
            graph_state.findings[0].status
            == legacy.findings[0].status
        )
        assert graph_state.hypotheses[0].statement == (
            'RDP used for lateral movement.'
        )
        assert graph_state.tactic_ids == ['TA0008']
        assert graph_state.entities_discovered[0].canonical == (
            'alice'
        )
        assert graph_state.iteration_substantive_counts == [3, 1]
        assert graph_state.correlation_narrative == (
            'Timeline: RDP at 14:00.'
        )

    def test_to_investigation_state_round_trips(self):
        legacy = _make_legacy_state()

        graph_state = GraphState.from_investigation_state(legacy)
        restored = graph_state.to_investigation_state()

        assert restored.question == legacy.question
        assert restored.iteration == legacy.iteration
        assert (
            restored.findings[0].evidence_summary
            == legacy.findings[0].evidence_summary
        )
        assert (
            restored.final_assessment.missing_aspects
            == legacy.final_assessment.missing_aspects
        )
        # Checkpoint dicts must match -- this is the strongest
        # guarantee Step 7's migration adapter relies on.
        assert (
            restored.to_checkpoint_dict()
            == legacy.to_checkpoint_dict()
        )

    def test_new_control_fields_default_empty(self):
        legacy = _make_legacy_state()
        graph_state = GraphState.from_investigation_state(legacy)

        assert graph_state.pending == []
        assert graph_state.all_asked_questions == []
        assert graph_state.fields_json == ''
        assert graph_state.fast_path_taken is False
        assert graph_state.verification_round == 0
        assert graph_state.verifier_demoted_count == 0
        assert graph_state.analyst_consulted_in_verify is False
        assert graph_state.pending_hitl is None
        assert graph_state.resumed_from_checkpoint is False
        assert graph_state.report is None

    def test_openrelik_fields_default_empty(self):
        """Step 10+ reservations stay empty in the v1 graph."""
        legacy = _make_legacy_state()
        graph_state = GraphState.from_investigation_state(legacy)

        assert graph_state.openrelik_capabilities == ()
        assert graph_state.data_requirements == []
        assert graph_state.data_gaps == []
        assert graph_state.openrelik_jobs == []
        assert graph_state.openrelik_artifacts == []
        assert graph_state.deferred_openrelik_requests == []


class TestCheckpointRoundTrip:
    """v11 checkpoints round-trip through ``GraphState``."""

    def test_v13_round_trip(self):
        legacy = _make_legacy_state()
        original = GraphState.from_investigation_state(legacy)
        original.pending = [
            SubQuestion(
                hypothesis='test hypothesis.', question='Were there SMB sessions?',
                data_requirements='SMB events',
                priority=2,
            ),
        ]
        original.all_asked_questions = [
            'Were there RDP sessions?',
        ]
        original.fields_json = '{"foo": "bar"}'
        original.fast_path_taken = False
        original.verification_round = 1
        original.verifier_demoted_count = 0
        original.analyst_consulted_in_verify = False
        original.resumed_from_checkpoint = False

        data = original.to_checkpoint_dict()
        assert data['schema_version'] == 13

        restored = GraphState.from_checkpoint_dict(data)
        assert restored.question == original.question
        assert restored.iteration == original.iteration
        assert len(restored.pending) == 1
        assert restored.pending[0].question == (
            'Were there SMB sessions?'
        )
        assert restored.all_asked_questions == [
            'Were there RDP sessions?',
        ]
        assert restored.fields_json == '{"foo": "bar"}'
        assert restored.verification_round == 1

    @pytest.mark.skip(
        reason='v10 legacy migration removed in Step 5 (clean break '
        'per Decision 3 of graph_migration_finish_v1.md).',
    )
    def test_v10_legacy_dict_loads(self):
        """A hand-built v10 checkpoint dict migrates to v11 cleanly.

        ``to_checkpoint_dict`` now emits v11, so we hand-build a
        v10 dict to keep the migration chain covered. v10 -> v11
        drops legacy tactic-keyed hypotheses; everything else
        round-trips.
        """
        v10_dict = {
            'schema_version': 10,
            'question': 'old investigation',
            'sketch_id': 5,
            'schema': None,
            'plan': None,
            'findings': [],
            'queries_executed': [],
            'iteration': 2,
            'is_complete': False,
            'final_assessment': None,
            'platform_context_cache': {},
            'correlation_narrative': '',
            'entities_discovered': [],
            'analyst_guidance': [],
            'hypotheses': [
                {
                    'statement': 'pre-refactor hypothesis',
                    'status': 'open',
                    'confidence': 0.5,
                },
            ],
            'tactic_ids': ['TA0001'],
            'last_correlation_finding_count': 0,
            'contradictions': [],
            'contradiction_resolution_spent': 0,
            'tampering_signals': [],
            'iteration_summaries': [],
            'verification_rounds': [],
            'iteration_substantive_counts': [],
        }

        graph_state = GraphState.from_checkpoint_dict(v10_dict)

        assert graph_state.question == 'old investigation'
        assert graph_state.iteration == 2
        # Legacy tactic-keyed hypotheses are dropped on v10 -> v11.
        assert graph_state.hypotheses == []
        # Graph-only fields default cleanly because the v10 dict
        # carries none of them.
        assert graph_state.pending == []
        assert graph_state.fast_path_taken is False
        assert graph_state.report is None
        assert graph_state.data_requirements == []

    def test_v1_legacy_dict_loads_via_migration_chain(self):
        """A v1 checkpoint flows through state.py's migrations."""
        v1_data = {
            'question': 'old investigation',
            'sketch_id': 5,
            'schema': None,
            'plan': None,
            'findings': [],
            'queries_executed': [],
            'iteration': 2,
            'is_complete': False,
            'final_assessment': None,
            'platform_context_cache': {},
            'correlation_narrative': '',
            'entities_discovered': [],
        }

        graph_state = GraphState.from_checkpoint_dict(v1_data)

        assert graph_state.question == 'old investigation'
        assert graph_state.iteration == 2
        assert graph_state.hypotheses == []
        assert graph_state.tactic_ids == []
        assert graph_state.data_gaps == []

    def test_empty_state_round_trip(self):
        """A near-empty ``GraphState`` round-trips."""
        original = GraphState(
            question='test',
            sketch_id=1,
        )

        data = original.to_checkpoint_dict()
        restored = GraphState.from_checkpoint_dict(data)

        assert restored.question == 'test'
        assert restored.sketch_id == '1'  # Int ids load as text.
        assert restored.schema is None
        assert restored.plan is None
        assert restored.findings == []
        assert restored.iteration == 0
        assert restored.pending == []

    def test_pending_hitl_round_trips(self):
        """``pending_hitl`` payload is serialised through unchanged."""
        original = GraphState(question='q', sketch_id=1)
        original.pending_hitl = {
            'gate_name': 'consult_post_decomposition',
            'prompt': 'Approve plan?',
            'options': ['yes', 'no'],
            'payload': {'iteration': 0},
        }

        data = original.to_checkpoint_dict()
        restored = GraphState.from_checkpoint_dict(data)

        assert restored.pending_hitl == original.pending_hitl

    def test_openrelik_capabilities_round_trip(self):
        """Pinned ``OpenRelikCapability`` records survive checkpointing.

        Resume reads the manifest from checkpoint instead of
        re-discovering, so the persistence path must reconstruct
        ``OpenRelikCapability`` instances bit-for-bit.
        """
        original = GraphState(question='q', sketch_id=1)
        original.openrelik_capabilities = (
            OpenRelikCapability(
                name='extract_file',
                category='retrieval',
                input_kind='file_path',
                output_kind='file_bytes',
                description='Pull file bytes for a path.',
                estimated_runtime_s=5,
                cost_class='cheap',
                input_schema={'path': 'string'},
            ),
            OpenRelikCapability(
                name='capa_decompile',
                category='analysis',
                input_kind='file_path',
                output_kind='structured',
                description='Run capa decompiler on a binary.',
                estimated_runtime_s=900,
                cost_class='expensive',
                input_schema={'path': 'string'},
            ),
        )

        data = original.to_checkpoint_dict()
        restored = GraphState.from_checkpoint_dict(data)

        assert restored.openrelik_capabilities == (
            original.openrelik_capabilities
        )
        # Tuple-shape preserved, not list.
        assert isinstance(restored.openrelik_capabilities, tuple)


class TestRunContextShape:
    """``RunContext`` is constructible and the OpenRelik field defaults to None."""

    def test_run_context_openrelik_defaults_none(self):
        ctx = RunContext(
            investigation_id='inv-1',
            config=None,  # type: ignore[arg-type]
            module_factory=None,  # type: ignore[arg-type]
            ts_tools=None,  # type: ignore[arg-type]
            pandas_tools=None,  # type: ignore[arg-type]
            investigator=None,
            query_expert=None,
            reporter=None,
            verifier=None,
            schema_explorer=None,
            memory_agent=None,
            sketch_context_agent=None,
            notify_fn=lambda _event, _data: None,
            audit_logger=None,
        )

        assert ctx.openrelik_tools is None
        assert ctx.human_query_fn is None
        assert ctx.learn_enabled is True
        assert ctx.cache_dir is None


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
