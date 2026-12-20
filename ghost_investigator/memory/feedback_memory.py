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
"""FeedbackMemory — analyst-feedback annotation store.

Owns the ``finding_annotations`` table.  Records analyst
verdicts on findings (``confirmed``, ``false_positive``,
``irrelevant``) and exposes a keyword-driven lookup of known
false-positive patterns to inject into validation prompts.
All public functions take a ``sqlite3.Connection`` as their
first argument; the ``MemoryAgent`` façade owns the
connection lifecycle and forwards calls here.
"""

import datetime
import logging
import sqlite3

from ghost_investigator.memory import (
    artifact_store,
    schema_signature,
)

logger = logging.getLogger(
    'ghost_investigator.memory.feedback_memory'
)

CREATE_FINDING_ANNOTATIONS_SQL = '''
CREATE TABLE IF NOT EXISTS finding_annotations (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    sub_question      TEXT    NOT NULL,
    query_string      TEXT    NOT NULL DEFAULT '',
    annotation        TEXT    NOT NULL,
    evidence_pattern  TEXT    NOT NULL DEFAULT '',
    schema_signature  TEXT    NOT NULL DEFAULT '',
    created_at        TEXT    NOT NULL
)
'''


def init_db(conn: sqlite3.Connection) -> None:
    """Create the finding_annotations table."""
    conn.execute(CREATE_FINDING_ANNOTATIONS_SQL)


def record_finding_annotation(
    conn: sqlite3.Connection,
    sub_question: str,
    query_string: str,
    annotation: str,
    evidence_pattern: str = '',
    schema_data_types: list[str] | None = None,
) -> None:
    """Record an analyst annotation on a finding."""
    if conn is None:
        return
    sig = ''
    if schema_data_types:
        sig = schema_signature(schema_data_types)
    now = datetime.datetime.now(
        tz=datetime.timezone.utc
    ).isoformat()
    try:
        conn.execute(
            'INSERT INTO finding_annotations '
            '(sub_question, query_string, '
            'annotation, evidence_pattern, '
            'schema_signature, created_at) '
            'VALUES (?, ?, ?, ?, ?, ?)',
            (
                sub_question[:500],
                query_string[:1000],
                annotation,
                evidence_pattern[:1000],
                sig,
                now,
            ),
        )
        conn.commit()
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to record finding annotation: %s',
            exc,
        )


def get_false_positive_patterns(
    conn: sqlite3.Connection,
    question: str,
    schema_data_types: list[str],
) -> str:
    """Get known false-positive patterns for validation."""
    if conn is None:
        return ''
    sig = schema_signature(schema_data_types)
    keywords = artifact_store.extract_keywords(question)
    if not keywords:
        return ''
    try:
        rows = conn.execute(
            'SELECT sub_question, query_string, '
            'evidence_pattern '
            'FROM finding_annotations '
            'WHERE annotation = "false_positive" '
            'AND (schema_signature = ? '
            'OR schema_signature = "") '
            'ORDER BY created_at DESC LIMIT 20',
            (sig,),
        ).fetchall()
        if not rows:
            return ''
        kw_set = set(keywords)
        matches: list[str] = []
        for row in rows:
            row_kws = set(
                artifact_store.extract_keywords(
                    row['sub_question']
                )
            )
            if len(kw_set & row_kws) >= 1:
                pattern = (
                    row['evidence_pattern']
                    or row['query_string']
                )
                matches.append(
                    'FP: {0} (query: {1})'.format(
                        pattern[:200],
                        row['query_string'][:100],
                    )
                )
            if len(matches) >= 5:
                break
        return '\n'.join(matches)
    except sqlite3.DatabaseError as exc:
        logger.debug(
            'Failed to read false positives: %s', exc,
        )
        return ''
