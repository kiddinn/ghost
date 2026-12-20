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
"""Tests for MemoryAgent schema migration and learning guards."""

import sqlite3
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

from ghost_investigator.agents.memory_agent import (  # noqa: E402
    _CREATE_TABLE_SQL,
    MemoryAgent,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    EntityRef,
    FindingStatus,
)
from ghost_investigator.sigs.validation import (  # noqa: E402
    ForensicMemoryEntry,
    SubQuestionFinding,
)


_LEGACY_CREATE_TABLE_SQL = '''
CREATE TABLE IF NOT EXISTS forensic_memories (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    platform         TEXT    NOT NULL DEFAULT 'any',
    category         TEXT    NOT NULL,
    artifact_name    TEXT    NOT NULL UNIQUE,
    artifact_type    TEXT    NOT NULL,
    description      TEXT    NOT NULL,
    opensearch_query TEXT    NOT NULL DEFAULT '',
    tags             TEXT    NOT NULL DEFAULT '',
    source           TEXT    NOT NULL DEFAULT 'builtin',
    confidence       REAL    NOT NULL DEFAULT 0.8,
    times_consulted  INTEGER NOT NULL DEFAULT 0,
    created_at       TEXT    NOT NULL
)
'''


def _make_agent() -> MemoryAgent:
    """Build a MemoryAgent without invoking BaseInvestigatorAgent.

    Returns:
        A bare MemoryAgent instance with no DB connection set.
    """
    agent = MemoryAgent.__new__(MemoryAgent)
    agent._conn = None
    agent._lm = None
    agent._extract_module = mock.MagicMock()
    return agent


def _sample_entry(
    artifact_name: str = 'generic_persistence_run_key',
    description: str = (
        'Registry Run key abused for persistence across '
        'Windows hosts — attackers write a binary path here '
        'to survive reboots.'
    ),
    opensearch_query: str = 'registry_path:*\\Run\\*',
) -> ForensicMemoryEntry:
    """Construct a minimal ForensicMemoryEntry for tests."""
    return ForensicMemoryEntry(
        platform='windows',
        category='persistence',
        artifact_name=artifact_name,
        artifact_type='registry_key',
        description=description,
        opensearch_query=opensearch_query,
        tags=['persistence', 'registry'],
        confidence=0.85,
    )


def _sample_finding() -> SubQuestionFinding:
    """Construct a SubQuestionFinding that qualifies for learning."""
    return SubQuestionFinding(
        sub_question='Is there Run-key persistence?',
        status=FindingStatus.ANSWERED,
        evidence_summary=(
            'Registry Run key entries observed across multiple '
            'hosts with binaries dropped to user profile '
            'directories. Strong indicator of persistence.'
        ),
        confidence=0.9,
    )


class TestSchemaMigration:
    """Tests for _migrate_schema on legacy databases."""

    def test_adds_times_seen_column(self, tmp_path):
        db_path = tmp_path / 'legacy.db'
        conn = sqlite3.connect(db_path)
        conn.execute(_LEGACY_CREATE_TABLE_SQL)
        conn.commit()
        conn.close()

        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        agent = _make_agent()
        agent._conn = conn
        agent._migrate_schema()
        conn.commit()

        cols = {
            row['name']
            for row in conn.execute(
                'PRAGMA table_info(forensic_memories)'
            )
        }
        conn.close()
        assert 'times_seen' in cols

    def test_is_idempotent(self, tmp_path):
        db_path = tmp_path / 'fresh.db'
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute(_CREATE_TABLE_SQL)
        conn.commit()

        agent = _make_agent()
        agent._conn = conn
        agent._migrate_schema()
        agent._migrate_schema()
        conn.commit()

        cols = [
            row['name']
            for row in conn.execute(
                'PRAGMA table_info(forensic_memories)'
            )
        ]
        conn.close()
        assert cols.count('times_seen') == 1


    def test_drops_legacy_query_rewrites_table(self):
        from ghost_investigator.memory import query_memory
        conn = sqlite3.connect(':memory:')
        conn.execute(
            'CREATE TABLE query_rewrites (id INTEGER PRIMARY KEY)')
        query_memory.init_db(conn)
        query_memory.init_db(conn)  # Idempotent.
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        conn.close()
        assert 'query_rewrites' not in tables
        assert 'query_outcomes' in tables


class TestStoreMemoryDuplicate:
    """Tests for _store_memory duplicate-bump behaviour."""

    def _fresh_agent(self, tmp_path) -> MemoryAgent:
        db_path = tmp_path / 'memory.db'
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute(_CREATE_TABLE_SQL)
        conn.commit()
        agent = _make_agent()
        agent._conn = conn
        return agent

    def test_first_insert_returns_true(self, tmp_path):
        agent = self._fresh_agent(tmp_path)
        assert agent._store_memory(
            _sample_entry(), source='learned'
        ) is True

    def test_duplicate_bumps_times_seen(self, tmp_path):
        agent = self._fresh_agent(tmp_path)
        entry = _sample_entry()
        agent._store_memory(entry, source='learned')
        agent._store_memory(entry, source='learned')
        agent._store_memory(entry, source='learned')

        row = agent._conn.execute(
            'SELECT times_seen FROM forensic_memories '
            'WHERE artifact_name = ?',
            (entry.artifact_name,),
        ).fetchone()
        assert row['times_seen'] == 3

    def test_duplicate_returns_false(self, tmp_path):
        agent = self._fresh_agent(tmp_path)
        entry = _sample_entry()
        agent._store_memory(entry, source='learned')
        assert agent._store_memory(
            entry, source='learned'
        ) is False


class TestLearnFromFindingEntityFilter:
    """Tests for the case-specific entity rejection guard."""

    def _prime(
        self, tmp_path, extracted: ForensicMemoryEntry,
    ) -> MemoryAgent:
        db_path = tmp_path / 'memory.db'
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        conn.execute(_CREATE_TABLE_SQL)
        conn.commit()
        agent = _make_agent()
        agent._conn = conn

        extract_result = mock.MagicMock()
        extract_result.is_novel = True
        extract_result.memory_entry = extracted
        agent._extract_module = mock.MagicMock(
            return_value=extract_result
        )
        agent._use_lm = mock.MagicMock()
        agent._use_lm.return_value.__enter__ = (
            mock.MagicMock()
        )
        agent._use_lm.return_value.__exit__ = (
            mock.MagicMock(return_value=False)
        )
        agent._already_well_covered = mock.MagicMock(
            return_value=False
        )
        return agent

    def test_rejects_entry_with_leaked_username(
        self, tmp_path
    ):
        leaky = _sample_entry(
            description=(
                'Registry Run key under user ADMIN used '
                'for persistence across the environment.'
            ),
        )
        agent = self._prime(tmp_path, leaky)
        stored = agent.learn_from_finding(
            sub_question='How did the attacker persist?',
            finding=_sample_finding(),
            platform='windows',
            discovered_entities=[
                EntityRef(
                    entity_type='username',
                    canonical='admin',
                    raw='ADMIN',
                ),
            ],
        )
        assert stored is False
        count = agent._conn.execute(
            'SELECT COUNT(*) FROM forensic_memories '
            "WHERE source = 'learned'"
        ).fetchone()[0]
        assert count == 0

    def test_accepts_generic_entry(self, tmp_path):
        generic = _sample_entry()
        agent = self._prime(tmp_path, generic)
        stored = agent.learn_from_finding(
            sub_question='How did the attacker persist?',
            finding=_sample_finding(),
            platform='windows',
            discovered_entities=[
                EntityRef(
                    entity_type='username',
                    canonical='admin',
                    raw='ADMIN',
                ),
                EntityRef(
                    entity_type='hostname',
                    canonical='workstation-07',
                    raw='WORKSTATION-07',
                ),
            ],
        )
        assert stored is True

    def test_short_entity_value_ignored(self, tmp_path):
        generic = _sample_entry(
            description=(
                'Registry Run key persistence observed on '
                'C: drives across multiple hosts.'
            ),
        )
        agent = self._prime(tmp_path, generic)
        stored = agent.learn_from_finding(
            sub_question='Any persistence signals?',
            finding=_sample_finding(),
            platform='windows',
            discovered_entities=[
                EntityRef(
                    entity_type='path',
                    canonical='c:',
                    raw='C:',
                ),
            ],
        )
        assert stored is True

    def test_no_entities_allows_storage(self, tmp_path):
        generic = _sample_entry()
        agent = self._prime(tmp_path, generic)
        stored = agent.learn_from_finding(
            sub_question='How did the attacker persist?',
            finding=_sample_finding(),
            platform='windows',
            discovered_entities=None,
        )
        assert stored is True


if __name__ == '__main__':
    sys.exit(pytest.main([__file__, '-v']))
