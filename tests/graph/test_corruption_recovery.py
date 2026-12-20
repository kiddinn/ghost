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
"""Tests for corruption recovery and the Burr audit hook.

Two surfaces:

1. ``_initialize_persister_with_recovery`` -- given a corrupt SQLite
   file at the persister's path, rename it to
   ``<name>.corrupt.<timestamp>`` and create a fresh DB. Recovery is
   silent at the API surface so a corrupt checkpoint never blocks a
   new run.

2. ``GraphAuditHook`` -- emits exactly one
   ``graph_action_complete`` audit record per Burr action transition,
   wired through the project's :class:`AuditLogger`. Run a fast-path
   smoke scenario end-to-end and inspect the JSONL audit file.
"""

import json
from pathlib import Path
from unittest import mock

import pandas as pd
import pytest

from ghost_investigator.audit import AuditLogger
from ghost_investigator.graph.audit_hook import GraphAuditHook
from ghost_investigator.graph.build_burr import (
    DEFAULT_HALT_AFTER,
    _initialize_persister_with_recovery,
    build_burr_app,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)


# ── Corruption recovery ─────────────────────────────────────────


class TestInitializePersisterWithRecovery:

    def test_no_op_when_path_does_not_exist(
        self, tmp_path: Path,
    ):
        """Fresh DB path -> normal initialize, no rename."""
        db = tmp_path / 'graph_state.db'

        persister = _initialize_persister_with_recovery(
            db, partition_key='inv-1',
        )

        assert persister is not None
        assert db.exists()
        # No corrupt sibling file.
        siblings = list(tmp_path.glob('graph_state.db.corrupt.*'))
        assert siblings == []

    def test_clean_db_passes_through(self, tmp_path: Path):
        """An existing valid DB is reused, not renamed."""
        db = tmp_path / 'graph_state.db'
        # Initialize once to create a clean DB.
        first = _initialize_persister_with_recovery(
            db, partition_key='inv-1',
        )
        del first

        second = _initialize_persister_with_recovery(
            db, partition_key='inv-1',
        )

        assert second is not None
        siblings = list(tmp_path.glob('graph_state.db.corrupt.*'))
        assert siblings == []

    def test_corrupt_db_is_renamed_and_fresh_db_created(
        self, tmp_path: Path,
    ):
        """Garbage bytes at the path -> rename + fresh init."""
        db = tmp_path / 'graph_state.db'
        db.write_bytes(b'this is not a SQLite database')

        persister = _initialize_persister_with_recovery(
            db, partition_key='inv-1',
        )

        # Fresh DB at the original path.
        assert persister is not None
        assert db.exists()
        # Corrupt file moved aside with a timestamped suffix.
        siblings = list(tmp_path.glob('graph_state.db.corrupt.*'))
        assert len(siblings) == 1
        # Original bytes preserved on the renamed file -- analyst can
        # forensic on it later if they want.
        assert (
            siblings[0].read_bytes()
            == b'this is not a SQLite database'
        )

    def test_recovered_persister_is_usable(self, tmp_path: Path):
        """After recovery, persister can save and list app_ids."""
        from burr.core import State

        db = tmp_path / 'graph_state.db'
        db.write_bytes(b'\x00\x01\x02 garbage')

        persister = _initialize_persister_with_recovery(
            db, partition_key='inv-2',
        )
        # Empty after recovery.
        assert persister.list_app_ids('inv-2') == []

        # Save round-trips cleanly.
        gs = GraphState(question='q', sketch_id=1)
        burr_state = State({'graph_state': gs})
        persister.save(
            partition_key='inv-2',
            app_id='inv-2:0',
            sequence_id=0,
            position='init',
            state=burr_state,
            status='completed',
        )
        assert 'inv-2:0' in persister.list_app_ids('inv-2')


# ── Audit hook fixtures ─────────────────────────────────────────


def _populated_schema() -> SchemaSummary:
    return SchemaSummary(
        total_events=5,
        time_range_start='2024-01-01',
        time_range_end='2024-03-15',
        data_sources=['windows:evtx:record'],
        key_fields=[],
        description='Tiny.',
    )


def _ctx_for_audit(audit_path: Path) -> RunContext:
    """Build a RunContext tuned for the audit-hook smoke test."""
    config = mock.MagicMock()
    config.investigation.fast_path_threshold = 100
    config.investigation.max_iterations = 3
    config.investigation.max_sub_questions = 3
    config.verifier.enabled = False
    config.verifier.max_remediation_rounds = 0
    config.verifier.hitl_on_failure = False
    config.falsification.enabled = False
    config.anti_forensics = None

    ts_tools = mock.MagicMock()
    ts_tools.execute_query.return_value = pd.DataFrame(
        [{'message': 'evt1'}],
    )
    pandas_tools = mock.MagicMock()
    pandas_tools.summarize_results.return_value = '1 evt.'

    investigator = mock.MagicMock()
    investigator.assess.return_value = InvestigationAssessment(
        is_complete=True,
        missing_aspects=[],
        conclusion='Done.',
        confidence=0.9,
    )

    reporter = mock.MagicMock()
    reporter.compile_report.return_value = mock.MagicMock(
        name='report',
    )

    return RunContext(
        investigation_id='inv-audit',
        config=config,
        module_factory=mock.MagicMock(),
        ts_tools=ts_tools,
        pandas_tools=pandas_tools,
        investigator=investigator,
        query_expert=mock.MagicMock(),
        reporter=reporter,
        verifier=mock.MagicMock(),
        schema_explorer=mock.MagicMock(),
        memory_agent=None,
        sketch_context_agent=mock.MagicMock(),
        notify_fn=mock.MagicMock(),
        audit_logger=AuditLogger(audit_path),
        learn_enabled=False,
        cache_dir=None,
        legacy_orchestrator=mock.MagicMock(),
    )


def _initial_state() -> GraphState:
    return GraphState(
        question='what ran?',
        sketch_id=42,
        schema=_populated_schema(),
    )


# ── Audit hook unit tests ───────────────────────────────────────


class TestGraphAuditHook:

    def test_hook_emits_one_record_per_action(
        self, tmp_path: Path,
    ):
        """Per-action transition produces exactly one audit record."""
        audit_path = tmp_path / 'audit_log.jsonl'
        ctx = _ctx_for_audit(audit_path)

        app = build_burr_app(ctx, _initial_state(), db_path=None)
        action_obj, _result, _state = app.run(
            halt_after=list(DEFAULT_HALT_AFTER),
        )

        assert action_obj.name == 'package_result'
        assert audit_path.exists()
        with audit_path.open('r') as fh:
            records = [json.loads(line) for line in fh]

        # At least one record per node we know fired on the fast-path
        # route: init, explore_schema, scan_anti_forensics,
        # try_fast_path, compile_report, package_result.
        action_records = [
            r for r in records
            if r.get('step') == 'graph_action_complete'
        ]
        action_names = [r['agent'] for r in action_records]
        assert 'init' in action_names
        assert 'try_fast_path' in action_names
        assert 'compile_report' in action_names
        assert 'package_result' in action_names

    def test_hook_records_no_duplicates_for_one_run(
        self, tmp_path: Path,
    ):
        """Each action name shows up once per ``app.run`` halt."""
        audit_path = tmp_path / 'audit_log.jsonl'
        ctx = _ctx_for_audit(audit_path)

        app = build_burr_app(ctx, _initial_state(), db_path=None)
        app.run(halt_after=list(DEFAULT_HALT_AFTER))

        with audit_path.open('r') as fh:
            records = [json.loads(line) for line in fh]
        action_records = [
            r for r in records
            if r.get('step') == 'graph_action_complete'
        ]
        # Burr fires post_run_step exactly once per action
        # invocation. On the fast-path route every action runs at
        # most once, so the count should equal the unique-name set.
        names = [r['agent'] for r in action_records]
        assert len(names) == len(set(names))

    def test_hook_strips_private_result_keys_from_outputs(
        self, tmp_path: Path,
    ):
        """``_investigation_result`` is recorded as a key flag, not a value."""
        audit_path = tmp_path / 'audit_log.jsonl'
        ctx = _ctx_for_audit(audit_path)

        app = build_burr_app(ctx, _initial_state(), db_path=None)
        app.run(halt_after=list(DEFAULT_HALT_AFTER))

        with audit_path.open('r') as fh:
            records = [json.loads(line) for line in fh]
        package_records = [
            r for r in records
            if r.get('step') == 'graph_action_complete'
            and r['agent'] == 'package_result'
        ]
        assert len(package_records) == 1
        outputs = package_records[0]['outputs']
        assert (
            '_investigation_result'
            in outputs.get('result_keys_private', [])
        )
        # No direct InvestigationResult repr in the audit log.
        assert (
            '_investigation_result'
            not in outputs.get('result_keys', [])
        )

    def test_hook_no_op_when_audit_logger_path_is_none(
        self, tmp_path: Path,
    ):
        """``AuditLogger(None)`` -> hook fires but writes nothing."""
        ctx = _ctx_for_audit(tmp_path / 'audit_log.jsonl')
        # Override audit_logger to be a no-op writer.
        ctx.audit_logger = AuditLogger(None)

        app = build_burr_app(ctx, _initial_state(), db_path=None)
        app.run(halt_after=list(DEFAULT_HALT_AFTER))

        # No file written.
        assert not (tmp_path / 'audit_log.jsonl').exists()

    def test_hook_emission_failure_does_not_break_run(
        self, tmp_path: Path,
    ):
        """A broken AuditLogger swallows errors inside the hook."""
        audit_path = tmp_path / 'audit_log.jsonl'
        ctx = _ctx_for_audit(audit_path)
        # Replace the audit_logger with one that raises on every call.
        ctx.audit_logger = mock.MagicMock(
            side_effect=OSError('disk full'),
        )

        app = build_burr_app(ctx, _initial_state(), db_path=None)
        # Should not raise -- run completes despite audit failure.
        action_obj, _r, _s = app.run(
            halt_after=list(DEFAULT_HALT_AFTER),
        )

        assert action_obj.name == 'package_result'


# ── End-to-end recovery via build_burr_app ──────────────────────


class TestBuildAppWithCorruptDb:

    def test_build_recovers_from_pre_corrupted_db(
        self, tmp_path: Path,
    ):
        """A corrupt graph_state.db at cache_dir doesn't block a fresh run."""
        cache_dir = tmp_path / 'cache'
        cache_dir.mkdir()
        db_path = cache_dir / 'graph_state.db'
        db_path.write_bytes(b'corrupt corrupted corrupting')

        ctx = _ctx_for_audit(cache_dir / 'audit_log.jsonl')
        ctx.cache_dir = cache_dir

        # Should not raise -- recovery handles the corrupt DB.
        app = build_burr_app(ctx, _initial_state(), db_path=db_path)
        action_obj, _r, _s = app.run(
            halt_after=list(DEFAULT_HALT_AFTER),
        )

        assert action_obj.name == 'package_result'
        # Original corrupt bytes preserved at a sibling location.
        siblings = list(cache_dir.glob('graph_state.db.corrupt.*'))
        assert len(siblings) == 1


if __name__ == '__main__':
    pytest.main([__file__, '-v'])
