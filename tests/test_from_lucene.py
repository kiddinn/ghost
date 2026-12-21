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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Tests for Lucene -> TSQ translation and the TSQ knowledge base."""

import pathlib
import sqlite3

import pytest
import yaml

from ghost_investigator.backends.timesketch import dialect
from ghost_investigator.backends.timesketch import from_lucene
from ghost_investigator.memory import artifact_store

TRANSLATIONS = [
    ('*', '*'),
    ('svchost', 'svchost'),
    ('data_type:windows\\:evtx\\:record AND event_identifier:(4624 OR 4625)',
     '"data_type":"windows:evtx:record" AND ("event_identifier":4624 OR '
     '"event_identifier":4625)'),
    # Text fields were token-matched: a term means "contains".
    ('message:mimikatz', '"message":*mimikatz*'),
    ('message:"net user"', '"message":/net user/i'),
    ('username:SYSTEM', '"username":*SYSTEM*'),
    ('body:*sshd*', '"body":*sshd*'),
    ('filename:*systemd/system/*.service',
     '"filename":*systemd/system/*.service*'),
    ('user:j?oe', '"user":*j?oe*'),
    # Mistakes the old server misread.
    ('data_type:windows:prefetch', '"data_type":"windows:prefetch"'),
    ('filename:/Library/LaunchAgents*', '"filename":*/Library/LaunchAgents*'),
    ('message:/[a-z0-9]{30,}/', '"message":/[a-z0-9]{30,}/'),
    # Lucene-only syntax.
    ('_exists_:src_ip', '"src_ip":*'),
    ('a~2 b^3 "x y"~4', 'a AND b AND "x y"'),
    ('-foo +bar', 'NOT foo AND bar'),
    ('size:{1 TO 5]', '"size":{1 TO 5]'),
    ('datetime:[2026-01-01T00:00:00 TO *]',
     '"datetime":["2026-01-01T00:00:00" TO *]'),
    ('_id:abc', '"event_id":"abc"'),
    ('tag:suspicious', 'tag:"suspicious"'),
    ('label:__ts_star', 'is:starred'),
]


@pytest.mark.parametrize('lucene,tsq', TRANSLATIONS)
def test_translate(lucene, tsq):
    assert from_lucene.translate(lucene) == tsq


def test_untranslatable():
    with pytest.raises(from_lucene.Untranslatable):
        from_lucene.translate('a:(')


_DATA = pathlib.Path(artifact_store.__file__).parent.parent / 'data'


def _data_queries():
    queries = []
    for path in sorted(_DATA.rglob('*.yaml')):
        data = yaml.safe_load(path.read_text(encoding='utf-8'))

        def walk(node, where):
            if isinstance(node, dict):
                assert 'opensearch_query' not in node, where
                for key, value in node.items():
                    if key in ('query', 'query_string') and isinstance(
                            value, str):
                        queries.append((where, value))
                    else:
                        walk(value, where)
            elif isinstance(node, list):
                for item in node:
                    walk(item, where)
        walk(data, path.name)
    return queries


def test_knowledge_base_is_valid_tsq():
    queries = [(w, q) for w, q in _data_queries() if q.strip()]
    assert len(queries) > 400
    for where, query in queries:
        assert dialect.validate(query) == [], (where, query)
        # No field name may fall back to free text.
        for token in dialect.scan(query):
            if token.field and len(token.field) > 1 and token.field not in (
                    'tag', 'is'):
                raw = query[token.start:token.end]
                assert raw.lstrip('-!').startswith('"'), (where, query)


class TestArtifactStore:

    def _old_db(self, path):
        conn = sqlite3.connect(path)
        conn.execute('''CREATE TABLE forensic_memories (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            platform TEXT NOT NULL DEFAULT 'any', category TEXT NOT NULL,
            artifact_name TEXT NOT NULL UNIQUE, artifact_type TEXT NOT NULL,
            description TEXT NOT NULL,
            opensearch_query TEXT NOT NULL DEFAULT '',
            tags TEXT NOT NULL DEFAULT '', source TEXT NOT NULL DEFAULT
            'builtin', confidence REAL NOT NULL DEFAULT 0.8,
            times_consulted INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL)''')
        rows = [
            ('learned one', 'data_type:windows\\:evtx\\:record AND '
             'message:mimikatz', 'learned'),
            ('learned broken', 'a:(', 'learned'),
            ('Prefetch', 'data_type:windows:prefetch', 'builtin'),
        ]
        for name, query, source in rows:
            conn.execute(
                'INSERT INTO forensic_memories (category, artifact_name, '
                'artifact_type, description, opensearch_query, source, '
                "created_at) VALUES ('c', ?, 't', 'd', ?, ?, 'now')",
                (name, query, source))
        conn.commit()
        conn.close()

    def test_old_database_is_migrated_to_tsq(self, tmp_path):
        path = tmp_path / 'forensic_memory.db'
        self._old_db(path)
        conn = sqlite3.connect(path)
        conn.row_factory = sqlite3.Row
        artifact_store.init_db(conn)
        rows = {r['artifact_name']: r['query'] for r in conn.execute(
            'SELECT artifact_name, query FROM forensic_memories')}
        assert rows['learned one'] == (
            '"data_type":"windows:evtx:record" AND "message":*mimikatz*')
        assert rows['learned broken'] == ''
        # A second start is a no-op.
        artifact_store.init_db(conn)
        columns = {r['name'] for r in conn.execute(
            'PRAGMA table_info(forensic_memories)')}
        assert 'query' in columns and 'opensearch_query' not in columns

    def test_drop_in_with_legacy_key_is_translated(self, tmp_path):
        path = tmp_path / 'mine.yaml'
        path.write_text(
            'artifacts:\n- artifact_name: x\n'
            '  opensearch_query: data_type:a\\:b AND body:sshd\n',
            encoding='utf-8')
        # pylint: disable-next=protected-access
        entries = artifact_store._load_artifact_yaml(path)
        assert entries[0]['query'] == '"data_type":"a:b" AND "body":*sshd*'
        assert 'opensearch_query' not in entries[0]
