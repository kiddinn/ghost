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
"""Tests for investigation state checkpoint round-trip."""

import json
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search'
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch'
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config'
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config
)

from ghost_investigator.graph.state import (  # noqa: E402
    InvestigationState,
    _GRAPH_CHECKPOINT_SCHEMA_VERSION as _CHECKPOINT_SCHEMA_VERSION,
)
from ghost_investigator.sigs.assessment import (  # noqa: E402
    Hypothesis,
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    EntityRef,
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (  # noqa: E402
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.query import (  # noqa: E402
    FieldInfo,
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (  # noqa: E402
    SubQuestionFinding,
)


def _make_state() -> InvestigationState:
    """Build a realistic InvestigationState for testing."""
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
    return state


class TestCheckpointRoundTrip:
    """Verify serialization and deserialization."""

    def test_checkpoint_round_trip(self):
        original = _make_state()
        data = original.to_checkpoint_dict()
        restored = InvestigationState.from_checkpoint_dict(data)

        assert restored.question == original.question
        assert restored.sketch_id == original.sketch_id
        assert restored.iteration == original.iteration
        assert restored.is_complete == original.is_complete
        assert (
            restored.correlation_narrative
            == original.correlation_narrative
        )

    def test_schema_preserved(self):
        original = _make_state()
        data = original.to_checkpoint_dict()
        restored = InvestigationState.from_checkpoint_dict(data)

        assert restored.schema is not None
        assert (
            restored.schema.total_events
            == original.schema.total_events
        )
        assert (
            restored.schema.data_sources
            == original.schema.data_sources
        )

    def test_findings_preserved(self):
        original = _make_state()
        data = original.to_checkpoint_dict()
        restored = InvestigationState.from_checkpoint_dict(data)

        assert len(restored.findings) == 1
        assert (
            restored.findings[0].status
            == FindingStatus.ANSWERED
        )
        assert restored.findings[0].confidence == 0.8

    def test_assessment_preserved(self):
        original = _make_state()
        data = original.to_checkpoint_dict()
        restored = InvestigationState.from_checkpoint_dict(data)

        assert restored.final_assessment is not None
        assert (
            restored.final_assessment.missing_aspects
            == ['SMB lateral movement not checked']
        )

    def test_platform_cache_preserved(self):
        original = _make_state()
        data = original.to_checkpoint_dict()
        restored = InvestigationState.from_checkpoint_dict(data)

        assert 'windows' in restored.platform_context_cache

    def test_json_round_trip(self, tmp_path):
        """Full JSON file round-trip via the model API directly.

        Step 5 of ``plans/graph_migration_finish_v1.md`` removed
        the legacy ``InvestigatorOrchestrator.load_checkpoint``
        static method (Burr's ``SQLitePersister`` is now the only
        persistence). This test now exercises the same JSON
        round-trip through the public ``to_checkpoint_dict`` /
        ``from_checkpoint_dict`` API.
        """
        original = _make_state()
        path = tmp_path / 'checkpoint.json'

        with open(path, 'w') as fh:
            json.dump(
                original.to_checkpoint_dict(), fh, default=str,
            )
        with open(path) as fh:
            data = json.load(fh)
        restored = InvestigationState.from_checkpoint_dict(data)

        assert restored is not None
        assert restored.question == original.question
        assert restored.iteration == 1
        assert len(restored.findings) == 1

    def test_empty_state_round_trip(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        data = state.to_checkpoint_dict()
        restored = InvestigationState.from_checkpoint_dict(data)

        assert restored.question == 'test'
        assert restored.schema is None
        assert restored.plan is None
        assert restored.findings == []
        assert restored.iteration == 0

    def test_schema_version_present(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        data = state.to_checkpoint_dict()
        assert data['schema_version'] == (
            _CHECKPOINT_SCHEMA_VERSION
        )


# ``TestCheckpointVersioning`` removed in Step 5 of
# ``plans/graph_migration_finish_v1.md`` (clean break
# per Decision 3 — v1..v10 legacy checkpoint migration
# tests are obsolete; only v11+ round-trip is supported).


class TestStateMutationMethods:

    def test_add_finding(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        finding = SubQuestionFinding(
            sub_question='q1',
            status=FindingStatus.ANSWERED,
            evidence_summary='Found it.',
            confidence=0.8,
        )
        state.add_finding(finding)
        assert len(state.findings) == 1
        assert state.findings[0].sub_question == 'q1'

    def test_record_query(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.record_query({
            'sub_question': 'q1',
            'query_type': 'search',
        })
        assert len(state.queries_executed) == 1

    def test_advance_iteration(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        assert state.iteration == 0
        state.advance_iteration()
        assert state.iteration == 1
        state.advance_iteration()
        assert state.iteration == 2

    def test_mark_complete(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        assessment = InvestigationAssessment(
            is_complete=True,
            missing_aspects=[],
            conclusion='Done.',
            confidence=0.9,
        )
        state.mark_complete(assessment)
        assert state.is_complete is True
        assert state.final_assessment is assessment

    def test_mark_complete_not_complete(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        assessment = InvestigationAssessment(
            is_complete=False,
            missing_aspects=['more data'],
            conclusion='Incomplete.',
            confidence=0.3,
        )
        state.mark_complete(assessment)
        assert state.is_complete is False

    def test_set_schema(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        schema = SchemaSummary(
            total_events=100,
            data_sources=['evtx'],
            key_fields=[],
            description='Test.',
        )
        state.set_schema(schema)
        assert state.schema is schema

    def test_set_plan(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        plan = InvestigationPlan(
            sub_questions=[
                SubQuestion(
                    hypothesis='test hypothesis.', question='q1',
                    data_requirements='dr1',
                    priority=1,
                ),
            ],
            reasoning='Because.',
        )
        state.set_plan(plan, ['TA0001'])
        assert state.plan is plan
        assert state.tactic_ids == ['TA0001']

    def test_set_plan_without_tactics(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.tactic_ids = ['TA0001']
        plan = InvestigationPlan(
            sub_questions=[],
            reasoning='Trim.',
        )
        state.set_plan(plan)
        assert state.tactic_ids == ['TA0001']

    def test_set_hypotheses(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        hyps = [
            Hypothesis(
                statement='Initial access via phishing.',
                status='open',
            ),
        ]
        state.set_hypotheses(hyps)
        assert state.hypotheses == hyps

    def test_record_analyst_guidance(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        guidance = [{'response': 'focus on RDP'}]
        state.record_analyst_guidance(
            guidance, 'Focus on RDP.',
        )
        assert state.analyst_guidance == guidance
        assert (
            state.analyst_guidance_summary
            == 'Focus on RDP.'
        )

    def test_set_correlation(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.set_correlation('Timeline: A then B.', 5)
        assert (
            state.correlation_narrative
            == 'Timeline: A then B.'
        )
        assert (
            state.last_correlation_finding_count == 5
        )

    def test_set_entities_from_tuples(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        entities = [
            ('ip', '10.0.0.1'),
            ('host', 'DC01.corp.local'),
        ]
        state.set_entities(entities)
        assert len(state.entities_discovered) == 2
        assert (
            state.entities_discovered[0].entity_type
            == 'ip'
        )
        assert (
            state.entities_discovered[0].canonical
            == '10.0.0.1'
        )
        assert (
            state.entities_discovered[1].canonical
            == 'dc01.corp.local'
        )

    def test_set_entities_deduplicates(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.set_entities([
            ('user', 'CORP\\jdoe'),
            ('user', 'jdoe'),
        ])
        assert len(state.entities_discovered) == 1
        assert (
            state.entities_discovered[0].canonical
            == 'jdoe'
        )

    def test_set_entities_from_entityrefs(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        refs = [
            EntityRef(
                entity_type='ip',
                canonical='10.0.0.1',
                raw='10.0.0.1',
            ),
        ]
        state.set_entities(refs)
        assert state.entities_discovered == refs


# ``TestCheckpointV7ToV8`` removed in Step 5 (legacy migration).



class TestCheckpointV8ToV9:
    """Step 16 iteration summaries default cleanly on v8 load."""

    def test_iteration_summary_round_trip(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        state = InvestigationState(question='q', sketch_id=1)
        state.iteration_summaries = [
            IterationSummary(
                iteration=3,
                findings_start_idx=0,
                findings_end_idx=4,
                confirmed=['RDP confirmed'],
                refuted=['SMB ruled out'],
                pivots=['Pivot to lateral creds'],
                unresolved=['Source host unknown'],
            ),
        ]
        data = state.to_checkpoint_dict()
        restored = InvestigationState.from_checkpoint_dict(
            data,
        )
        assert len(restored.iteration_summaries) == 1
        snap = restored.iteration_summaries[0]
        assert snap.iteration == 3
        assert snap.findings_start_idx == 0
        assert snap.findings_end_idx == 4
        assert snap.confirmed == ['RDP confirmed']
        assert snap.refuted == ['SMB ruled out']
        assert snap.pivots == ['Pivot to lateral creds']
        assert snap.unresolved == ['Source host unknown']

    def test_add_iteration_summary_appends(self):
        from ghost_investigator.sigs.assessment import (
            IterationSummary,
        )
        state = InvestigationState(question='q', sketch_id=1)
        snap = IterationSummary(
            iteration=3,
            findings_start_idx=0,
            findings_end_idx=2,
        )
        state.add_iteration_summary(snap)
        assert state.iteration_summaries == [snap]
