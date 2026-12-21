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
"""Smoke tests for the Burr graph build factory.

Step 5's approval gate: confirm one canned scenario runs end-to-end
on the new graph before HITL is wired. We run a fast-path scenario
(tiny sketch, single broad query) so the graph routes through:

    init -> explore_schema (no-op, schema pre-populated)
         -> scan_anti_forensics (no-op, no af_config)
         -> try_fast_path (assessment.is_complete=True)
         -> compile_report -> package_result

Full equivalence against the legacy ``InvestigatorOrchestrator`` is
Step 8's territory; this file just proves the wiring is correct.
"""

from pathlib import Path
from unittest import mock

import pandas as pd
import pytest

from ghost_investigator.graph.build import build_graph
from ghost_investigator.graph.build_burr import (
    DEFAULT_HALT_AFTER,
    GRAPH_STATE_KEY,
    build_burr_app,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.graph.state import InvestigationResult


# ── Fixtures ────────────────────────────────────────────────────


def _schema(total_events: int = 5) -> SchemaSummary:
    return SchemaSummary(
        total_events=total_events,
        time_range_start='2024-01-01',
        time_range_end='2024-03-15',
        data_sources=['windows:evtx:record'],
        key_fields=[],
        description='Tiny sketch.',
    )


def _build_ctx() -> RunContext:
    """Build a RunContext with mocks tuned for the fast-path smoke test."""
    config = mock.MagicMock()
    config.investigation.fast_path_threshold = 100
    config.investigation.max_iterations = 3
    config.investigation.max_sub_questions = 3
    config.verifier.enabled = False
    config.verifier.max_remediation_rounds = 0
    config.verifier.hitl_on_failure = False
    config.falsification.enabled = False
    # Keep anti-forensics off so scan_anti_forensics short-circuits.
    config.anti_forensics = None

    ts_tools = mock.MagicMock()
    ts_tools.execute_query.return_value = pd.DataFrame(
        [{'message': 'evt1'}],
    )
    pandas_tools = mock.MagicMock()
    pandas_tools.summarize_results.return_value = '1 event observed.'

    investigator = mock.MagicMock()
    investigator.assess.return_value = InvestigationAssessment(
        is_complete=True,
        missing_aspects=[],
        conclusion='Fast-path complete.',
        confidence=0.9,
    )

    reporter = mock.MagicMock()
    sentinel_report = mock.MagicMock(name='compiled_report')
    reporter.compile_report.return_value = sentinel_report

    return RunContext(
        investigation_id='inv-smoke',
        config=config,
        module_factory=mock.MagicMock(),
        ts_tools=ts_tools,
        pandas_tools=pandas_tools,
        investigator=investigator,
        query_expert=mock.MagicMock(),
        reporter=reporter,
        verifier=mock.MagicMock(),
        schema_explorer=mock.MagicMock(),
        memory_agent=None,  # disable record_post_investigation
        sketch_context_agent=mock.MagicMock(),
        notify_fn=mock.MagicMock(),
        audit_logger=None,
        learn_enabled=False,
        cache_dir=None,
        legacy_orchestrator=mock.MagicMock(),
    )


def _initial_state() -> GraphState:
    """Pre-populated state that skips schema discovery."""
    return GraphState(
        question='What ran on the host?',
        sketch_id=42,
        schema=_schema(total_events=5),
    )


# ── Build factory dispatch ──────────────────────────────────────


class TestBuildGraphFactory:

    def test_dispatches_to_burr(self):
        ctx = _build_ctx()
        app = build_graph('burr', ctx, _initial_state())
        # Burr Application has a ``run`` method; sanity-check.
        assert hasattr(app, 'run')

    def test_unknown_framework_raises(self):
        ctx = _build_ctx()
        with pytest.raises(ValueError, match='Unknown framework'):
            build_graph('foo', ctx, _initial_state())  # type: ignore[arg-type]


# ── Burr graph structure ────────────────────────────────────────


class TestBurrGraphStructure:

    def test_app_builds_with_no_persister(self):
        ctx = _build_ctx()
        app = build_burr_app(ctx, _initial_state(), db_path=None)

        # Initial state has the GraphState under the agreed key.
        assert GRAPH_STATE_KEY in app.state.get_all()
        gs = app.state[GRAPH_STATE_KEY]
        assert gs.question == 'What ran on the host?'
        assert gs.sketch_id == '42'

    def test_default_halt_after_includes_hitl_and_terminal(self):
        # Sanity-check the documented halt set the host loop will
        # use when calling app.run.
        assert (
            'consult_post_decomposition' in DEFAULT_HALT_AFTER
        )
        assert (
            'consult_post_verification' in DEFAULT_HALT_AFTER
        )
        assert 'package_result' in DEFAULT_HALT_AFTER

    def test_app_persists_to_sqlite_when_path_provided(
        self, tmp_path: Path,
    ):
        ctx = _build_ctx()
        db = tmp_path / 'graph_state.db'

        app = build_burr_app(ctx, _initial_state(), db_path=db)

        assert db.exists()
        # Application carries the persister via its identifiers.
        assert app is not None


# ── End-to-end fast-path smoke run ──────────────────────────────


class TestFastPathSmokeRun:

    def test_fast_path_run_produces_investigation_result(self):
        ctx = _build_ctx()
        app = build_burr_app(ctx, _initial_state(), db_path=None)

        action_obj, _result, final_state = app.run(
            halt_after=list(DEFAULT_HALT_AFTER),
        )

        # Halt at the terminal node.
        assert action_obj.name == 'package_result'

        gs: GraphState = final_state[GRAPH_STATE_KEY]
        # Fast-path triggered, finding appended, complete=True,
        # report compiled.
        assert gs.fast_path_taken is True
        assert len(gs.findings) == 1
        assert gs.is_complete is True
        assert gs.report is not None

        # The reporter and investigator were both called once.
        assert ctx.investigator.assess.call_count == 1
        assert ctx.reporter.compile_report.call_count == 1

        # explore_schema short-circuited because schema was already
        # set; no discover_fields call should have happened.
        ctx.ts_tools.discover_fields.assert_not_called()

    def test_notify_events_fire_in_expected_order(self):
        ctx = _build_ctx()
        app = build_burr_app(ctx, _initial_state(), db_path=None)

        app.run(halt_after=list(DEFAULT_HALT_AFTER))

        emitted = [
            call.args[0] for call in ctx.notify_fn.call_args_list
        ]
        # Spot-check a few expected events without prescribing the
        # full order so future graph wiring is free to add new
        # events.
        assert 'fast_path_check' in emitted
        assert 'fast_path_complete' in emitted
        assert 'compile_report_start' in emitted
        assert 'compile_report_done' in emitted
        assert 'investigation_complete' in emitted


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
