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
"""QueryMemory — per-schema query learning store.

Owns two tables — ``query_outcomes`` (template success
rates) and ``data_source_effectiveness`` (per-tactic data type
ranking).
All public functions take a ``sqlite3.Connection`` as their
first argument; the ``MemoryAgent`` façade owns the
connection lifecycle and forwards calls here.
"""

import datetime
import hashlib
import logging
import sqlite3

from ghost_investigator.memory import (
    artifact_store,
    schema_signature,
)

logger = logging.getLogger(
    'ghost_investigator.memory.query_memory'
)

CREATE_QUERY_OUTCOMES_SQL = '''
CREATE TABLE IF NOT EXISTS query_outcomes (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    template_name     TEXT    NOT NULL DEFAULT '',
    query_hash        TEXT    NOT NULL,
    schema_signature  TEXT    NOT NULL,
    result_count      INTEGER NOT NULL,
    was_relevant      INTEGER NOT NULL DEFAULT 1,
    tactic_id         TEXT    NOT NULL DEFAULT '',
    created_at        TEXT    NOT NULL
)
'''

CREATE_DATA_SOURCE_EFFECTIVENESS_SQL = '''
CREATE TABLE IF NOT EXISTS data_source_effectiveness (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    tactic_id       TEXT    NOT NULL,
    data_type       TEXT    NOT NULL,
    finding_status  TEXT    NOT NULL,
    confidence      REAL    NOT NULL DEFAULT 0.0,
    created_at      TEXT    NOT NULL
)
'''


def init_db(conn: sqlite3.Connection) -> None:
    """Create the query-memory tables.

    Also drops ``query_rewrites``: the classic runner, its only
    writer and reader, was removed (Step 7.3).
    """
    conn.execute(CREATE_QUERY_OUTCOMES_SQL)
    conn.execute(CREATE_DATA_SOURCE_EFFECTIVENESS_SQL)
    conn.execute('DROP TABLE IF EXISTS query_rewrites')


def record_query_outcome(
    conn: sqlite3.Connection,
    query_string: str,
    template_name: str,
    schema_data_types: list[str],
    result_count: int,
    was_relevant: bool,
    tactic_id: str = '',
) -> None:
    """Record the outcome of a query for future ranking."""
    if conn is None:
        return
    query_hash = hashlib.md5(
        query_string.encode(),
        usedforsecurity=False,
    ).hexdigest()[:12]
    sig = schema_signature(schema_data_types)
    now = datetime.datetime.now(
        tz=datetime.timezone.utc
    ).isoformat()
    try:
        conn.execute(
            'INSERT INTO query_outcomes '
            '(template_name, query_hash, '
            'schema_signature, result_count, '
            'was_relevant, tactic_id, created_at) '
            'VALUES (?, ?, ?, ?, ?, ?, ?)',
            (
                template_name, query_hash, sig,
                result_count, int(was_relevant),
                tactic_id, now,
            ),
        )
        conn.commit()
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to record query outcome: %s', exc,
        )


def get_template_success_rates(
    conn: sqlite3.Connection,
    schema_data_types: list[str],
) -> dict[str, float]:
    """Get success rates for templates on similar schemas."""
    if conn is None:
        return {}
    sig = schema_signature(schema_data_types)
    try:
        rows = conn.execute(
            'SELECT template_name, '
            'AVG(was_relevant) AS rate, '
            'COUNT(*) AS n '
            'FROM query_outcomes '
            'WHERE schema_signature = ? '
            'AND template_name != "" '
            'GROUP BY template_name '
            'HAVING n >= 3',
            (sig,),
        ).fetchall()
        return {
            row['template_name']: row['rate']
            for row in rows
        }
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to read query outcomes: %s', exc,
        )
        return {}


def record_data_source_effectiveness(
    conn: sqlite3.Connection,
    tactic_id: str,
    data_type: str,
    finding_status: str,
    confidence: float,
) -> None:
    """Record data source effectiveness for a tactic."""
    if conn is None or not tactic_id:
        return
    now = datetime.datetime.now(
        tz=datetime.timezone.utc
    ).isoformat()
    try:
        conn.execute(
            'INSERT INTO data_source_effectiveness '
            '(tactic_id, data_type, finding_status, '
            'confidence, created_at) '
            'VALUES (?, ?, ?, ?, ?)',
            (
                tactic_id,
                data_type,
                finding_status,
                confidence,
                now,
            ),
        )
        conn.commit()
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to record data source '
            'effectiveness: %s',
            exc,
        )


def get_effective_data_sources(
    conn: sqlite3.Connection,
    tactic_id: str,
) -> list[tuple[str, float]]:
    """Get ranked data sources for a tactic."""
    if conn is None or not tactic_id:
        return []
    try:
        rows = conn.execute(
            'SELECT data_type, '
            'AVG(CASE WHEN finding_status = '
            '"answered" THEN 1.0 ELSE 0.0 END) '
            'AS rate, '
            'COUNT(*) AS n '
            'FROM data_source_effectiveness '
            'WHERE tactic_id = ? '
            'GROUP BY data_type '
            'HAVING n >= 3 '
            'ORDER BY rate DESC',
            (tactic_id,),
        ).fetchall()
        return [
            (row['data_type'], row['rate'])
            for row in rows
        ]
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to read data source '
            'effectiveness: %s',
            exc,
        )
        return []
