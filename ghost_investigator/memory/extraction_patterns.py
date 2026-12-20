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
"""v4 Phase 9.10 -- Learned extraction-pattern store.

Captures which ``(worker, pattern)`` combinations succeeded for
which ``(artefact_profile, sub_question_keywords)`` over time. The
forensic-memory database already has the right shape: SQLite,
agent-owned connection, per-feature submodule. This file follows
the existing pattern (see :mod:`query_memory` / :mod:`meta_learning`).

Recorded after every successful Phase 8 extraction call. Recall
(into the next investigation's prompt) is deliberately deferred --
the YAML profiles already cover the cases we know about, so the
write side is the only one with a clear value story today. The
read side is plumbed for future use.
"""

from __future__ import annotations

import datetime
import logging
import sqlite3


logger = logging.getLogger(
    'ghost_investigator.memory.extraction_patterns',
)


CREATE_EXTRACTION_PATTERNS_SQL = '''
CREATE TABLE IF NOT EXISTS extraction_patterns (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    artefact_profile  TEXT    NOT NULL,
    question_keywords TEXT    NOT NULL,
    worker            TEXT    NOT NULL,
    pattern           TEXT    NOT NULL,
    success_count     INTEGER NOT NULL DEFAULT 1,
    last_used_at      TEXT    NOT NULL,
    created_at        TEXT    NOT NULL,
    UNIQUE (artefact_profile, question_keywords, worker, pattern)
)
'''


def init_db(conn: sqlite3.Connection) -> None:
    """Create the extraction_patterns table if missing."""
    if conn is None:
        return
    conn.execute(CREATE_EXTRACTION_PATTERNS_SQL)


def record(
    conn: sqlite3.Connection,
    *,
    artefact_profile: str,
    question_keywords: str,
    worker: str,
    pattern: str,
) -> bool:
    """Record a successful extraction; increment count on re-hit.

    Returns True on a write, False on any failure (silent caching
    layer -- a failure here must never crash an investigation).
    """
    if conn is None:
        return False
    if not (artefact_profile and worker and pattern):
        return False
    now = datetime.datetime.now(
        datetime.timezone.utc,
    ).isoformat()
    try:
        # Insert-or-update; SQLite upsert via ON CONFLICT.
        conn.execute(
            'INSERT INTO extraction_patterns '
            '(artefact_profile, question_keywords, worker, '
            'pattern, success_count, last_used_at, created_at) '
            'VALUES (?, ?, ?, ?, 1, ?, ?) '
            'ON CONFLICT (artefact_profile, question_keywords, '
            'worker, pattern) DO UPDATE SET '
            'success_count = success_count + 1, '
            'last_used_at = excluded.last_used_at',
            (
                artefact_profile, question_keywords, worker,
                pattern, now, now,
            ),
        )
        return True
    except sqlite3.Error as exc:
        logger.warning(
            'extraction_patterns.record failed: %r', exc,
        )
        return False


def recall(
    conn: sqlite3.Connection,
    *,
    artefact_profile: str,
    question_keywords: str,
    limit: int = 5,
) -> list[dict]:
    """Return top-N learned patterns for this profile + keywords.

    Sorted by ``success_count DESC, last_used_at DESC``. Empty list
    when none found or on any failure.
    """
    if conn is None or not artefact_profile:
        return []
    try:
        cursor = conn.execute(
            'SELECT worker, pattern, success_count, last_used_at '
            'FROM extraction_patterns '
            'WHERE artefact_profile = ? '
            'AND (question_keywords = ? OR ? = "") '
            'ORDER BY success_count DESC, last_used_at DESC '
            'LIMIT ?',
            (
                artefact_profile, question_keywords,
                question_keywords, int(limit),
            ),
        )
        rows = cursor.fetchall()
    except sqlite3.Error as exc:
        logger.warning(
            'extraction_patterns.recall failed: %r', exc,
        )
        return []
    out: list[dict] = []
    for row in rows:
        out.append({
            'worker': row[0],
            'pattern': row[1],
            'success_count': int(row[2]),
            'last_used_at': row[3],
        })
    return out
