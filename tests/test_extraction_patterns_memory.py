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
"""Tests for the learned extraction-pattern store (v4 Phase 9.10)."""

import sqlite3

import pytest

from ghost_investigator.memory import extraction_patterns


@pytest.fixture
def conn():
    c = sqlite3.connect(':memory:')
    extraction_patterns.init_db(c)
    yield c
    c.close()


class TestInitDb:

    def test_creates_table(self, conn):
        rows = conn.execute(
            "SELECT name FROM sqlite_master "
            "WHERE type='table' AND name='extraction_patterns'",
        ).fetchall()
        assert rows  # table exists

    def test_init_db_idempotent(self, conn):
        # Re-initialising must not raise even when the table already exists.
        extraction_patterns.init_db(conn)
        extraction_patterns.init_db(conn)


class TestRecord:

    def test_first_write_returns_true(self, conn):
        ok = extraction_patterns.record(
            conn,
            artefact_profile='email',
            question_keywords='timezone offset',
            worker='grep',
            pattern='^Date:',
        )
        assert ok is True

    def test_second_write_increments_count(self, conn):
        for _ in range(3):
            extraction_patterns.record(
                conn,
                artefact_profile='email',
                question_keywords='timezone offset',
                worker='grep',
                pattern='^Date:',
            )
        row = conn.execute(
            'SELECT success_count FROM extraction_patterns '
            'WHERE artefact_profile = ? AND pattern = ?',
            ('email', '^Date:'),
        ).fetchone()
        assert row[0] == 3

    def test_missing_required_field_returns_false(self, conn):
        # Empty artefact_profile -> False (no write).
        ok = extraction_patterns.record(
            conn,
            artefact_profile='',
            question_keywords='x',
            worker='grep',
            pattern='^x',
        )
        assert ok is False
        assert conn.execute(
            'SELECT COUNT(*) FROM extraction_patterns',
        ).fetchone()[0] == 0

    def test_none_conn_is_safe(self):
        # Used by the agent when DB open failed: must not raise.
        assert extraction_patterns.record(
            None,
            artefact_profile='email',
            question_keywords='x',
            worker='grep',
            pattern='^x',
        ) is False


class TestRecall:

    def test_recall_returns_patterns_sorted_by_count(self, conn):
        # ``^Date:`` succeeds 3x, ``^Received:`` once.
        for _ in range(3):
            extraction_patterns.record(
                conn,
                artefact_profile='email',
                question_keywords='timezone',
                worker='grep',
                pattern='^Date:',
            )
        extraction_patterns.record(
            conn,
            artefact_profile='email',
            question_keywords='timezone',
            worker='grep',
            pattern='^Received:',
        )

        results = extraction_patterns.recall(
            conn,
            artefact_profile='email',
            question_keywords='timezone',
        )
        assert len(results) == 2
        # Most-successful first.
        assert results[0]['pattern'] == '^Date:'
        assert results[0]['success_count'] == 3
        assert results[1]['pattern'] == '^Received:'

    def test_recall_filters_by_profile(self, conn):
        extraction_patterns.record(
            conn,
            artefact_profile='email',
            question_keywords='timezone',
            worker='grep',
            pattern='^Date:',
        )
        extraction_patterns.record(
            conn,
            artefact_profile='pe_binary',
            question_keywords='signer',
            worker='pe',
            pattern='authenticode_signer',
        )

        results = extraction_patterns.recall(
            conn,
            artefact_profile='pe_binary',
            question_keywords='signer',
        )
        assert len(results) == 1
        assert results[0]['worker'] == 'pe'

    def test_recall_empty_keywords_matches_all(self, conn):
        extraction_patterns.record(
            conn,
            artefact_profile='email',
            question_keywords='timezone',
            worker='grep',
            pattern='^Date:',
        )
        extraction_patterns.record(
            conn,
            artefact_profile='email',
            question_keywords='sender',
            worker='grep',
            pattern='^From:',
        )

        # ``question_keywords=''`` recalls ANY keyword within the
        # profile (useful when the caller has no good keyword to
        # match).
        results = extraction_patterns.recall(
            conn,
            artefact_profile='email',
            question_keywords='',
        )
        assert len(results) == 2

    def test_recall_returns_empty_on_no_match(self, conn):
        assert extraction_patterns.recall(
            conn,
            artefact_profile='unknown',
            question_keywords='x',
        ) == []

    def test_recall_respects_limit(self, conn):
        for i in range(10):
            extraction_patterns.record(
                conn,
                artefact_profile='email',
                question_keywords='k',
                worker='grep',
                pattern='^P{0}:'.format(i),
            )
        results = extraction_patterns.recall(
            conn, artefact_profile='email',
            question_keywords='k', limit=3,
        )
        assert len(results) == 3


class TestMemoryAgentIntegration:
    """The agent forwards the public methods correctly."""

    def test_record_via_agent(self, tmp_path):
        from unittest import mock

        from ghost_investigator.agents.memory_agent import (
            MemoryAgent,
        )

        config = mock.MagicMock()
        config.persistence.memory_db_path = str(
            tmp_path / 'memory.db',
        )
        config.learn_enabled = True
        factory = mock.MagicMock()
        with mock.patch(
            'ghost_investigator.base_agent.get_agent_lm',
            return_value=None,
        ):
            agent = MemoryAgent(config, factory)
        try:
            ok = agent.record_extraction_success(
                artefact_profile='email',
                question_keywords='timezone',
                worker='grep',
                pattern='^Date:',
            )
            assert ok is True
            patterns = agent.recall_extraction_patterns(
                artefact_profile='email',
                question_keywords='timezone',
            )
            assert any(
                p['pattern'] == '^Date:' for p in patterns
            )
        finally:
            agent.close()


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
