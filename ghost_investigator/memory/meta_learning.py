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
"""MetaLearning — investigation-level pattern store.

Owns ``decomposition_outcomes`` (past sub-question
decompositions for tactic-similarity few-shotting) and
``investigation_profiles`` (post-mortem summaries used to
warn future runs about confirmed techniques).  All public
functions take a ``sqlite3.Connection`` as their first
argument; the ``MemoryAgent`` façade owns the connection
lifecycle and forwards calls here.
"""

import datetime
import json
import logging
import sqlite3

from ghost_investigator.memory import schema_signature

logger = logging.getLogger(
    'ghost_investigator.memory.meta_learning'
)

CREATE_DECOMPOSITION_OUTCOMES_SQL = '''
CREATE TABLE IF NOT EXISTS decomposition_outcomes (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    question_pattern    TEXT    NOT NULL,
    tactic_ids          TEXT    NOT NULL DEFAULT '',
    sub_questions       TEXT    NOT NULL,
    finding_statuses    TEXT    NOT NULL,
    overall_confidence  REAL    NOT NULL DEFAULT 0.0,
    schema_signature    TEXT    NOT NULL DEFAULT '',
    created_at          TEXT    NOT NULL
)
'''

CREATE_INVESTIGATION_PROFILES_SQL = '''
CREATE TABLE IF NOT EXISTS investigation_profiles (
    id                    INTEGER PRIMARY KEY AUTOINCREMENT,
    tactic_ids            TEXT    NOT NULL DEFAULT '',
    entity_types_found    TEXT    NOT NULL DEFAULT '',
    key_findings_summary  TEXT    NOT NULL,
    techniques_confirmed  TEXT    NOT NULL DEFAULT '',
    schema_signature      TEXT    NOT NULL DEFAULT '',
    created_at            TEXT    NOT NULL
)
'''


def init_db(conn: sqlite3.Connection) -> None:
    """Create the two meta-learning tables."""
    conn.execute(CREATE_DECOMPOSITION_OUTCOMES_SQL)
    conn.execute(CREATE_INVESTIGATION_PROFILES_SQL)


def record_decomposition_outcome(
    conn: sqlite3.Connection,
    question: str,
    tactic_ids: list[str],
    sub_questions: list[str],
    finding_statuses: list[str],
    overall_confidence: float,
    schema_data_types: list[str],
) -> None:
    """Record a decomposition outcome for future few-shot recall."""
    if conn is None:
        return
    sig = schema_signature(schema_data_types)
    now = datetime.datetime.now(
        tz=datetime.timezone.utc
    ).isoformat()
    try:
        conn.execute(
            'INSERT INTO decomposition_outcomes '
            '(question_pattern, tactic_ids, '
            'sub_questions, finding_statuses, '
            'overall_confidence, schema_signature, '
            'created_at) '
            'VALUES (?, ?, ?, ?, ?, ?, ?)',
            (
                question[:500],
                ','.join(tactic_ids),
                json.dumps(sub_questions),
                json.dumps(finding_statuses),
                overall_confidence,
                sig,
                now,
            ),
        )
        conn.commit()
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to record decomposition '
            'outcome: %s',
            exc,
        )


def get_similar_decompositions(
    conn: sqlite3.Connection,
    tactic_ids: list[str],
    limit: int = 3,
) -> list[dict]:
    """Find past decompositions with similar tactic profiles."""
    if conn is None or not tactic_ids:
        return []
    try:
        rows = conn.execute(
            'SELECT question_pattern, tactic_ids, '
            'sub_questions, overall_confidence '
            'FROM decomposition_outcomes '
            'WHERE overall_confidence >= 0.5 '
            'ORDER BY overall_confidence DESC '
            'LIMIT 20',
        ).fetchall()
        tid_set = set(tactic_ids)
        scored: list[tuple[float, dict]] = []
        for row in rows:
            row_tids = set(
                row['tactic_ids'].split(',')
            )
            overlap = len(tid_set & row_tids)
            if overlap == 0:
                continue
            score = overlap / max(
                len(tid_set | row_tids), 1
            )
            scored.append((
                score,
                {
                    'question_pattern': (
                        row['question_pattern']
                    ),
                    'sub_questions': json.loads(
                        row['sub_questions']
                    ),
                    'overall_confidence': (
                        row['overall_confidence']
                    ),
                },
            ))
        scored.sort(
            key=lambda x: x[0], reverse=True,
        )
        return [item[1] for item in scored[:limit]]
    except (
        sqlite3.DatabaseError,
        json.JSONDecodeError,
    ) as exc:
        logger.debug(
            'Failed to read decomposition outcomes: %s',
            exc,
        )
        return []


def record_investigation_profile(
    conn: sqlite3.Connection,
    tactic_ids: list[str],
    entity_types_found: list[str],
    key_findings_summary: str,
    techniques_confirmed: list[str],
    schema_data_types: list[str],
) -> None:
    """Store an investigation profile for future recall."""
    if conn is None:
        return
    sig = schema_signature(schema_data_types)
    now = datetime.datetime.now(
        tz=datetime.timezone.utc
    ).isoformat()
    try:
        conn.execute(
            'INSERT INTO investigation_profiles '
            '(tactic_ids, entity_types_found, '
            'key_findings_summary, '
            'techniques_confirmed, '
            'schema_signature, created_at) '
            'VALUES (?, ?, ?, ?, ?, ?)',
            (
                ','.join(tactic_ids),
                ','.join(entity_types_found),
                key_findings_summary[:2000],
                ','.join(techniques_confirmed),
                sig,
                now,
            ),
        )
        conn.commit()
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to record investigation profile: %s',
            exc,
        )


def get_similar_profiles(
    conn: sqlite3.Connection,
    tactic_ids: list[str],
    limit: int = 3,
) -> list[dict]:
    """Find past investigation profiles with similar tactics."""
    if conn is None or not tactic_ids:
        return []
    try:
        rows = conn.execute(
            'SELECT tactic_ids, '
            'key_findings_summary, '
            'techniques_confirmed '
            'FROM investigation_profiles '
            'ORDER BY created_at DESC LIMIT 30',
        ).fetchall()
        tid_set = set(tactic_ids)
        scored: list[tuple[float, dict]] = []
        for row in rows:
            row_tids = set(
                row['tactic_ids'].split(',')
            )
            overlap = len(tid_set & row_tids)
            if overlap == 0:
                continue
            score = overlap / max(
                len(tid_set | row_tids), 1
            )
            scored.append((
                score,
                {
                    'key_findings_summary': (
                        row['key_findings_summary']
                    ),
                    'techniques_confirmed': (
                        row['techniques_confirmed']
                    ),
                },
            ))
        scored.sort(
            key=lambda x: x[0], reverse=True,
        )
        return [item[1] for item in scored[:limit]]
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to read investigation profiles: %s',
            exc,
        )
        return []
