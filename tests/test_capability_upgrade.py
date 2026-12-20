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
"""Tests for capability upgrade steps 7-12.

Covers: build_tactic_checklist, QueryTemplateLibrary,
InvestigatorAgent._classify_tactics, and orchestrator
hypothesis / mid-iteration correlation methods.
"""

import json
import logging
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

# ----------------------------------------------------------
# Bootstrap: mock timesketch_api_client so the package
# __init__ can import without the real library installed.
# ----------------------------------------------------------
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

from ghost_investigator.forensic_knowledge import (  # noqa: E402
    TACTIC_TO_ARTEFACTS,
    QueryTemplate,
    QueryTemplateLibrary,
    build_tactic_checklist,
)
from ghost_investigator.agents.investigator_agent import (  # noqa: E402
    InvestigatorAgent,
)
from ghost_investigator.graph.state import (  # noqa: E402
    InvestigationState,
)
from ghost_investigator.sigs.assessment import (  # noqa: E402
    Hypothesis,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    FindingStatus,
)
from ghost_investigator.sigs.query import (  # noqa: E402
    FieldInfo,
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (  # noqa: E402
    SubQuestionFinding,
)


# ----------------------------------------------------------
# Helpers
# ----------------------------------------------------------

def _make_schema(
    data_sources: list[str] | None = None,
) -> SchemaSummary:
    """Build a minimal SchemaSummary for testing."""
    return SchemaSummary(
        total_events=1000,
        data_sources=data_sources or [],
        key_fields=[
            FieldInfo(
                name='event_id',
                field_type='keyword',
            ),
        ],
        description='Test schema.',
    )


def _make_finding(
    question: str = 'test?',
    status: FindingStatus = FindingStatus.ANSWERED,
    confidence: float = 0.8,
) -> SubQuestionFinding:
    """Build a minimal SubQuestionFinding."""
    return SubQuestionFinding(
        sub_question=question,
        status=status,
        confidence=confidence,
        confidence_explanation='test',
        evidence_summary='Found stuff.',
        attempted_queries=[],
    )


def _make_state(
    data_sources: list[str] | None = None,
    hypotheses: list[Hypothesis] | None = None,
    findings: list[SubQuestionFinding] | None = None,
) -> InvestigationState:
    """Build a minimal InvestigationState."""
    state = InvestigationState(
        question='Test question?',
        sketch_id=1,
    )
    state.schema = _make_schema(data_sources)
    if hypotheses is not None:
        state.hypotheses = list(hypotheses)
    if findings is not None:
        state.findings = list(findings)
    return state


def _make_hypothesis(
    statement: str = 'Evidence of Execution activity',
    status: str = 'open',
    confidence: float = 0.5,
) -> Hypothesis:
    """Build a minimal Hypothesis."""
    return Hypothesis(
        statement=statement,
        supporting_techniques=[],
        status=status,
        confidence=confidence,
    )


# ==========================================================
# 1. TestBuildTacticChecklist
# ==========================================================

class TestBuildTacticChecklist:
    """Tests for build_tactic_checklist()."""

    def test_valid_tactics_with_matching_schema(self):
        """Valid tactic IDs with matching data types."""
        result = build_tactic_checklist(
            ['TA0002'],
            schema_data_types=[
                'windows:evtx:record',
            ],
        )
        assert result
        assert 'Execution' in result
        assert 'TA0002' in result

    def test_unknown_tactic_ids_return_empty(self):
        """Unknown tactic IDs produce empty string."""
        result = build_tactic_checklist(
            ['TA9999', 'INVALID'],
        )
        assert result == ''

    def test_schema_filters_out_all_artefacts(self):
        """Schema data types that match no tactic data."""
        result = build_tactic_checklist(
            ['TA0001'],
            schema_data_types=[
                'completely:unrelated:type',
            ],
        )
        assert result == ''

    def test_no_schema_data_types_includes_all(self):
        """No schema_data_types includes all artefacts."""
        result = build_tactic_checklist(
            ['TA0002', 'TA0008'],
            schema_data_types=None,
        )
        assert 'Execution' in result
        assert 'Lateral Movement' in result


# ==========================================================
# 2. TestQueryTemplateLibrary
# ==========================================================

class TestQueryTemplateLibrary:
    """Tests for QueryTemplateLibrary."""

    def test_recall_matching_keywords(self):
        """recall() with matching keywords returns results."""
        lib = QueryTemplateLibrary()
        results = lib.recall(
            'PowerShell encoded command execution',
        )
        assert len(results) > 0
        names = [t.name for t in results]
        assert any(
            'powershell' in n for n in names
        )

    def test_recall_no_match_returns_empty(self):
        """recall() with no keyword overlap returns empty."""
        lib = QueryTemplateLibrary()
        results = lib.recall(
            'xyzzy_gibberish_nonsense_foobarbaz',
        )
        assert results == []

    def test_recall_filters_by_schema_data_types(self):
        """recall() excludes templates missing from schema."""
        lib = QueryTemplateLibrary()
        results = lib.recall(
            'PowerShell encoded command execution',
            schema_data_types=[
                'completely:unrelated:type',
            ],
        )
        assert results == []

    def test_recall_by_technique_matching(self):
        """recall_by_technique() returns matching templates."""
        lib = QueryTemplateLibrary()
        results = lib.recall_by_technique('T1566.001')
        assert len(results) > 0
        for tmpl in results:
            assert 'T1566.001' in tmpl.mitre_techniques

    def test_recall_by_technique_unknown(self):
        """recall_by_technique() with unknown ID returns empty."""
        lib = QueryTemplateLibrary()
        results = lib.recall_by_technique(
            'T9999.999',
        )
        assert results == []

    def test_missing_yaml_returns_empty(self, tmp_path):
        """Missing YAML file returns empty results."""
        missing = tmp_path / 'nonexistent.yaml'
        lib = QueryTemplateLibrary(yaml_path=missing)
        results = lib.recall('PowerShell execution')
        assert results == []
        technique_results = lib.recall_by_technique(
            'T1059.001',
        )
        assert technique_results == []

    def test_recall_with_scores_parity(self):
        """recall_with_scores returns same templates in same order."""
        lib = QueryTemplateLibrary()
        question = 'PowerShell encoded command execution'
        plain = lib.recall(question)
        scored = lib.recall_with_scores(question)
        assert [t for _, t in scored] == plain
        # All overlaps positive and sorted descending.
        overlaps = [n for n, _ in scored]
        assert all(n > 0 for n in overlaps)
        assert overlaps == sorted(overlaps, reverse=True)

    def test_recall_with_scores_no_match(self):
        lib = QueryTemplateLibrary()
        assert (
            lib.recall_with_scores(
                'xyzzy_gibberish_nonsense_foobarbaz',
            )
            == []
        )

    def test_recall_with_scores_schema_filter(self):
        lib = QueryTemplateLibrary()
        scored = lib.recall_with_scores(
            'PowerShell encoded command execution',
            schema_data_types=['completely:unrelated:type'],
        )
        assert scored == []


# ==========================================================
# 3. TestClassifyTactics
# ==========================================================

class TestClassifyTactics:
    """Tests for InvestigatorAgent._classify_tactics."""

    def _make_agent(self):
        """Build a minimal InvestigatorAgent stub."""
        agent = object.__new__(InvestigatorAgent)
        agent._config = mock.MagicMock()
        agent._lm = mock.MagicMock()
        agent._classify_attack_module = mock.MagicMock()
        return agent

    def test_valid_tactic_ids_returned(self):
        """Valid TA-prefixed IDs pass through."""
        agent = self._make_agent()
        result_mock = mock.MagicMock()
        result_mock.tactic_ids = [
            'TA0001', 'TA0002', 'TA0008',
        ]
        agent._classify_attack_module.return_value = (
            result_mock
        )
        with mock.patch.object(
            agent, '_use_lm', return_value=(
                mock.MagicMock(
                    __enter__=mock.MagicMock(),
                    __exit__=mock.MagicMock(
                        return_value=False,
                    ),
                )
            ),
        ):
            result = agent._classify_tactics(
                'Were there lateral movement events?',
            )
        assert result == [
            'TA0001', 'TA0002', 'TA0008',
        ]

    def test_invalid_ids_filtered_out(self):
        """IDs without TA prefix are filtered."""
        agent = self._make_agent()
        result_mock = mock.MagicMock()
        result_mock.tactic_ids = [
            'TA0001', 'INVALID', 'T1059', '',
        ]
        agent._classify_attack_module.return_value = (
            result_mock
        )
        with mock.patch.object(
            agent, '_use_lm', return_value=(
                mock.MagicMock(
                    __enter__=mock.MagicMock(),
                    __exit__=mock.MagicMock(
                        return_value=False,
                    ),
                )
            ),
        ):
            result = agent._classify_tactics(
                'test question',
            )
        assert result == ['TA0001']

    def test_exception_returns_empty(self):
        """Exception in LLM call returns empty list."""
        agent = self._make_agent()
        agent._classify_attack_module.side_effect = (
            RuntimeError('LLM unavailable')
        )
        with mock.patch.object(
            agent, '_use_lm', return_value=(
                mock.MagicMock(
                    __enter__=mock.MagicMock(),
                    __exit__=mock.MagicMock(
                        return_value=False,
                    ),
                )
            ),
        ):
            result = agent._classify_tactics(
                'test question',
            )
        assert result == []


# ==========================================================
# 4. TestInitHypotheses
# ==========================================================

class TestInitHypotheses:
    """Tests for hypothesis seeding from sub-questions.

    Ports the prior ``orch._init_hypotheses`` tests onto the
    free function ``init_hypotheses_from_subquestions``. The
    orchestrator method was a two-line delegator and was
    deleted; the seeding logic lives in
    ``hypothesis_tracker``.
    """

    def _make_plan(self, sub_qs):
        from ghost_investigator.sigs.decomposition import (
            InvestigationPlan,
        )
        return InvestigationPlan(
            sub_questions=list(sub_qs),
            reasoning='test',
        )

    def _sub_q(self, question, hypothesis=''):
        from ghost_investigator.sigs.decomposition import (
            SubQuestion,
        )
        return SubQuestion(
            question=question,
            hypothesis=hypothesis,
            data_requirements='test',
            priority=1,
        )

    def _seed(self, state):
        from ghost_investigator.hypothesis_tracker import (
            init_hypotheses_from_subquestions,
        )
        state.set_hypotheses(
            init_hypotheses_from_subquestions(
                state.plan, state.hypotheses,
            ),
        )

    def test_seeds_one_hypothesis_per_subquestion(self):
        """Per-sub-question seeding produces 1:1 hypotheses."""
        state = _make_state(data_sources=['windows:evtx:record'])
        state.plan = self._make_plan([
            self._sub_q(
                'Did user X RDP into HOST-A?',
                hypothesis=(
                    'User X authenticated to HOST-A via '
                    'RDP within the incident window.'
                ),
            ),
            self._sub_q(
                'Were SMB shares accessed?',
                hypothesis=(
                    'SMB share enumeration occurred from '
                    'HOST-A within 30m of RDP login.'
                ),
            ),
        ])

        self._seed(state)

        assert len(state.hypotheses) == 2
        assert state.hypotheses[0].sub_question_idx == 0
        assert state.hypotheses[1].sub_question_idx == 1
        assert (
            'RDP' in state.hypotheses[0].statement
        )

    def test_backfills_missing_hypothesis_text(self):
        """Empty hypothesis triggers fallback statement.

        SubQuestion's strict validator rejects empty strings, so this
        only happens when something bypasses validation (e.g.
        legacy checkpoint resume). We exercise that path with
        ``model_construct``.
        """
        from ghost_investigator.sigs.decomposition import (
            SubQuestion,
        )
        state = _make_state(data_sources=['syslog'])
        state.plan = self._make_plan([
            SubQuestion.model_construct(
                question='Did privilege escalation occur?',
                hypothesis='',
                data_requirements='test',
                priority=1,
                suggested_query_type='search',
            ),
        ])

        self._seed(state)

        assert len(state.hypotheses) == 1
        assert state.hypotheses[0].statement.startswith(
            'Evidence answering this sub-question is present',
        )

    def test_idempotent_when_hypotheses_exist(self):
        """Does nothing if hypotheses already populated."""
        existing = _make_hypothesis('Already here')
        state = _make_state(
            data_sources=['windows:evtx:record'],
            hypotheses=[existing],
        )
        state.plan = self._make_plan([
            self._sub_q('q?', hypothesis='ignored'),
        ])

        self._seed(state)

        assert len(state.hypotheses) == 1
        assert (
            state.hypotheses[0].statement
            == 'Already here'
        )

    def test_no_plan_yields_no_hypotheses(self):
        """Init is a no-op when there is no plan yet."""
        state = _make_state(data_sources=['macos:quarantine'])
        # state.plan is None by default

        self._seed(state)

        assert state.hypotheses == []


# ==========================================================
# 5. TestUpdateHypotheses
# ==========================================================

# ``_update_hypotheses`` was removed in Step 3 of the per-sub-question
# hypothesis refactor; per-sub-question resolution happens inside the
# sub-question runner (Step 4).


# ==========================================================
# 6. TestMaybeCorrelateMidIteration
# ==========================================================

class TestMaybeCorrelateMidIteration:
    """Tests for ``correlation.maybe_correlate_mid_iteration``.

    Ports the prior ``orch._maybe_correlate_mid_iteration``
    tests onto the free function. The orchestrator method is a
    forwarder; the trigger logic lives in ``correlation``.
    """

    def _invoke(self, state, notify_fn, narrative='Timeline narrative.'):
        from ghost_investigator import correlation as corr_mod
        with mock.patch.object(
            corr_mod, 'correlate_findings',
            return_value=narrative,
        ) as mock_cf:
            corr_mod.maybe_correlate_mid_iteration(
                state,
                correlate_module=mock.MagicMock(),
                config=mock.MagicMock(),
                notify_fn=notify_fn,
            )
        return mock_cf

    def test_below_threshold_noop(self):
        """Below threshold: no correlation runs."""
        findings = [_make_finding() for _ in range(2)]
        state = _make_state(findings=findings)
        state.last_correlation_finding_count = 0
        notify_fn = mock.MagicMock()
        mock_cf = self._invoke(state, notify_fn)
        mock_cf.assert_not_called()

    def test_at_threshold_runs_correlation(self):
        """At threshold: correlation runs, counter updated."""
        from ghost_investigator.correlation import (
            MID_ITERATION_CORRELATION_THRESHOLD,
        )
        threshold = MID_ITERATION_CORRELATION_THRESHOLD
        findings = [
            _make_finding() for _ in range(threshold)
        ]
        state = _make_state(findings=findings)
        state.last_correlation_finding_count = 0
        notify_fn = mock.MagicMock()
        mock_cf = self._invoke(state, notify_fn)
        mock_cf.assert_called_once()
        assert (
            state.last_correlation_finding_count
            == threshold
        )
        assert (
            state.correlation_narrative
            == 'Timeline narrative.'
        )
        notify_fn.assert_called_once()

    def test_counter_resets_after_correlation(self):
        """Counter tracks properly across calls."""
        from ghost_investigator.correlation import (
            MID_ITERATION_CORRELATION_THRESHOLD,
        )
        threshold = MID_ITERATION_CORRELATION_THRESHOLD
        findings = [
            _make_finding()
            for _ in range(threshold * 2)
        ]
        state = _make_state(findings=findings)
        state.last_correlation_finding_count = 0
        notify_fn = mock.MagicMock()

        self._invoke(state, notify_fn)
        assert (
            state.last_correlation_finding_count
            == threshold * 2
        )

        notify_fn.reset_mock()
        mock_cf = self._invoke(state, notify_fn)
        mock_cf.assert_not_called()

        for _ in range(threshold):
            state.findings.append(_make_finding())
        mock_cf = self._invoke(state, notify_fn)
        mock_cf.assert_called_once()
