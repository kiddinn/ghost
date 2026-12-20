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
"""ArtifactStore — cross-case forensic knowledge SQLite store.

Owns the ``forensic_memories`` table.  Holds builtin
artefact knowledge (~60 entries) seeded on first run, and
the keyword-search recall path that the orchestrator
consults before every sub-question.

All public functions take a ``sqlite3.Connection`` as their
first argument; the ``MemoryAgent`` façade owns the
connection lifecycle and forwards calls here.
"""

import datetime
import logging
import re
import sqlite3
from typing import TYPE_CHECKING

from ghost_investigator import untrusted
from ghost_investigator.text_utils import (
    extract_keywords as _extract_keywords_impl,
)

if TYPE_CHECKING:
    from ghost_investigator.sigs.validation import (
        ForensicMemoryEntry,
    )

logger = logging.getLogger(
    'ghost_investigator.memory.artifact_store'
)

_MAX_RECALL_RESULTS = 8
_MIN_EVIDENCE_LENGTH = 100
_PII_PATTERN = re.compile(
    r'\b(?:\d{1,3}\.){3}\d{1,3}\b'  # IPv4
    r'|[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+'  # email-like
    r'|\b[0-9a-fA-F]{32,}\b'  # long hex
)
_MEMORY_EXTRA_STOP_WORDS = frozenset({
    'macos', 'find', 'look', 'check', 'investigate',
    'search', 'show', 'get', 'signs', 'evidence',
    'indicate', 'indicates', 'related', 'activity',
})

# Knowledge data lives in ``data/builtin_artifacts/{platform}.yaml``;
# analyst-curated overrides drop into ``data/artifacts.d/*.yaml``.
# The loader merges built-ins first, then the drop-ins.

from pathlib import Path

import yaml

# Prefer the libyaml-backed loader (~9x faster) for the artefact
# corpus, which is parsed once at import time; fall back to the
# pure-Python loader where libyaml is not compiled in.
try:
    from yaml import CSafeLoader as _ArtifactYamlLoader
except ImportError:  # pragma: no cover - platform dependent
    from yaml import SafeLoader as _ArtifactYamlLoader

_DATA_DIR = (
    Path(__file__).parent.parent / 'data'
)
_BUILTIN_ARTIFACTS_DIR = _DATA_DIR / 'builtin_artifacts'
_ARTIFACTS_DROP_IN_DIR = _DATA_DIR / 'artifacts.d'


def _load_artifact_yaml(
    path: Path, default_platform: str | None = None,
) -> list[dict]:
    """Load one artefact YAML file into a list of entry dicts.

    Args:
        path: Path to the YAML file.
        default_platform: When set, injected into entries that
            do not carry a ``platform`` key (the per-platform
            built-in files leave it implicit; analyst drop-ins
            must specify it).

    Returns:
        List of normalised entry dicts.  Returns an empty list
        on read or parse failure (logged at debug level).
    """
    try:
        with open(path, encoding='utf-8') as fh:
            data = yaml.load(
                fh, Loader=_ArtifactYamlLoader,
            ) or {}
    except (OSError, yaml.YAMLError) as exception:
        logger.debug(
            'Failed to read artefact YAML %r: %s',
            path, exception,
        )
        return []
    entries = data.get('artifacts', []) or []
    out: list[dict] = []
    for entry in entries:
        e = _upgrade_legacy_query(dict(entry))
        if 'platform' not in e and default_platform:
            e['platform'] = default_platform
        out.append(e)
    return out


def _upgrade_legacy_query(entry: dict) -> dict:
    """Accept a pre-TSQ entry: ``opensearch_query`` holding Lucene."""
    legacy = entry.pop('opensearch_query', None)
    if legacy and not entry.get('query'):
        entry['query'] = _lucene_to_tsq(legacy)
    return entry


def _lucene_to_tsq(text: str) -> str:
    """TSQ for a Lucene query, or '' when it cannot be translated."""
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.backends.timesketch import from_lucene
    try:
        return from_lucene.translate(text)
    except from_lucene.Untranslatable as exception:
        logger.debug('Dropping untranslatable query %r: %s', text,
                     exception)
        return ''


def _load_builtin_knowledge() -> list[dict]:
    """Load all built-in plus drop-in artefact entries.

    Returns:
        Merged list in load order: built-ins (windows, macos,
        linux) first, then any analyst drop-ins.  The seed is
        an upsert keyed on ``artifact_name``, so a drop-in with
        a builtin's name overrides it.
    """
    merged: list[dict] = []
    for platform in ('windows', 'macos', 'linux'):
        merged.extend(
            _load_artifact_yaml(
                _BUILTIN_ARTIFACTS_DIR / (
                    '{0}.yaml'.format(platform)
                ),
                default_platform=platform,
            )
        )
    if _ARTIFACTS_DROP_IN_DIR.is_dir():
        for path in sorted(
            _ARTIFACTS_DROP_IN_DIR.glob('*.yaml')
        ):
            merged.extend(_load_artifact_yaml(path))
    return merged


_BUILTIN_KNOWLEDGE = _load_builtin_knowledge()

CREATE_TABLE_SQL = '''
CREATE TABLE IF NOT EXISTS forensic_memories (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    platform         TEXT    NOT NULL DEFAULT 'any',
    category         TEXT    NOT NULL,
    artifact_name    TEXT    NOT NULL UNIQUE,
    artifact_type    TEXT    NOT NULL,
    description      TEXT    NOT NULL,
    query            TEXT    NOT NULL DEFAULT '',
    tags             TEXT    NOT NULL DEFAULT '',
    source           TEXT    NOT NULL DEFAULT 'builtin',
    confidence       REAL    NOT NULL DEFAULT 0.8,
    times_consulted  INTEGER NOT NULL DEFAULT 0,
    times_seen       INTEGER NOT NULL DEFAULT 1,
    created_at       TEXT    NOT NULL
)
'''


def init_db(conn: sqlite3.Connection) -> None:
    """Create the forensic_memories table, migrate, and seed."""
    conn.execute(CREATE_TABLE_SQL)
    migrate_schema(conn)
    conn.commit()
    seed_builtins(conn)


def migrate_schema(conn: sqlite3.Connection) -> None:
    """Add missing columns to pre-existing databases."""
    try:
        rows = conn.execute(
            "PRAGMA table_info(forensic_memories)"
        ).fetchall()
        columns = {row['name'] for row in rows}
        if 'opensearch_query' in columns and 'query' not in columns:
            _migrate_lucene_queries(conn)
        if 'times_seen' not in columns:
            conn.execute(
                'ALTER TABLE forensic_memories '
                'ADD COLUMN times_seen INTEGER '
                'NOT NULL DEFAULT 1'
            )
    except sqlite3.DatabaseError as exception:
        logger.debug(
            'Schema migration skipped: %s', exception,
        )


def _migrate_lucene_queries(conn: sqlite3.Connection) -> None:
    """Rename ``opensearch_query`` and translate learned rows to TSQ.

    Databases written before the move to the ClickHouse Timesketch
    hold Lucene. Builtins are refreshed by ``seed_builtins``; rows
    learned from earlier cases are translated once, here, so they can
    be shown to the query writer as TSQ examples.
    """
    conn.execute('ALTER TABLE forensic_memories '
                 'RENAME COLUMN opensearch_query TO query')
    rows = conn.execute(
        "SELECT id, query FROM forensic_memories "
        "WHERE source != 'builtin' AND query != ''"
    ).fetchall()
    for row in rows:
        conn.execute('UPDATE forensic_memories SET query = ? WHERE id = ?',
                     (_lucene_to_tsq(row['query']), row['id']))
    logger.info('Translated %d learned artefact queries to TSQ.',
                len(rows))


def seed_builtins(conn: sqlite3.Connection) -> None:
    """Insert builtin knowledge entries, refreshing stale builtins.

    Builtin rows take the shipped text on every start, so a fixed
    entry reaches existing databases. Learned rows that share an
    artefact name are left alone.
    """
    now = datetime.datetime.now(
        tz=datetime.timezone.utc
    ).isoformat()
    for entry in _BUILTIN_KNOWLEDGE:
        try:
            conn.execute(
                '''
                INSERT INTO forensic_memories
                    (platform, category, artifact_name,
                     artifact_type, description,
                     query, tags, source,
                     confidence, times_consulted,
                     created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?,
                        'builtin', ?, 0, ?)
                ON CONFLICT(artifact_name) DO UPDATE SET
                    platform = excluded.platform,
                    category = excluded.category,
                    artifact_type = excluded.artifact_type,
                    description = excluded.description,
                    query = excluded.query,
                    tags = excluded.tags,
                    confidence = excluded.confidence
                WHERE forensic_memories.source = 'builtin'
                ''',
                (
                    entry['platform'],
                    entry['category'],
                    entry['artifact_name'],
                    entry['artifact_type'],
                    entry['description'],
                    entry.get('query', ''),
                    entry.get('tags', ''),
                    entry.get('confidence', 0.8),
                    now,
                ),
            )
        except sqlite3.DatabaseError as exception:
            logger.debug(
                'Skipping builtin seed for %r: %s',
                entry.get('artifact_name', '?'),
                exception,
            )
    conn.commit()


def search_memories(
    conn: sqlite3.Connection,
    keyword: str,
    platform: str,
    limit: int = 10,
) -> list[dict]:
    """Search the database for entries matching a keyword.

    Args:
        conn: Open SQLite connection (or ``None``).
        keyword: Search term (case-insensitive).
        platform: Platform filter; matches platform = ?
            OR 'any'.
        limit: Maximum rows to return.

    Returns:
        List of row dicts.
    """
    if conn is None:
        return []
    pattern = '%{0:s}%'.format(keyword)
    try:
        rows = conn.execute(
            '''
            SELECT artifact_name, platform,
                   category, artifact_type,
                   description, query,
                   confidence, times_consulted, source
            FROM forensic_memories
            WHERE (platform = ?
                   OR platform = 'any')
              AND (artifact_name LIKE ?
                   OR description LIKE ?
                   OR tags LIKE ?)
            ORDER BY confidence DESC,
                     times_consulted DESC
            LIMIT ?
            ''',
            (
                platform, pattern, pattern,
                pattern, limit,
            ),
        ).fetchall()
    except sqlite3.DatabaseError as exception:
        logger.debug(
            'Memory search failed for %r: %s',
            keyword,
            exception,
        )
        return []
    return [dict(r) for r in rows]


def store_memory(
    conn: sqlite3.Connection,
    entry: 'ForensicMemoryEntry',
    source: str,
) -> bool:
    """Persist a ForensicMemoryEntry.

    Args:
        conn: Open SQLite connection.
        entry: The memory entry to store.
        source: Either 'builtin' or 'learned'.

    Returns:
        True if a new row was inserted, False if it was
        ignored due to artifact_name collision.
    """
    now = datetime.datetime.now(
        tz=datetime.timezone.utc
    ).isoformat()
    tags = (
        ','.join(entry.tags)
        if isinstance(entry.tags, list)
        else str(entry.tags)
    )
    try:
        cursor = conn.execute(
            '''
            INSERT OR IGNORE INTO forensic_memories
                (platform, category, artifact_name,
                 artifact_type, description,
                 query, tags, source,
                 confidence, times_consulted,
                 created_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?,
                    0, ?)
            ''',
            (
                entry.platform,
                entry.category,
                entry.artifact_name,
                entry.artifact_type,
                entry.description,
                entry.query,
                tags,
                source,
                entry.confidence,
                now,
            ),
        )
        if cursor.rowcount > 0:
            conn.commit()
            logger.info(
                'Memory: stored new %s learning: %r',
                source,
                entry.artifact_name,
            )
            return True
        conn.execute(
            'UPDATE forensic_memories '
            'SET times_seen = times_seen + 1 '
            'WHERE artifact_name = ?',
            (entry.artifact_name,),
        )
        conn.commit()
        logger.debug(
            'Memory: bumped times_seen for %r',
            entry.artifact_name,
        )
        return False
    except sqlite3.DatabaseError as exception:
        logger.warning(
            'Failed to store memory entry: %s',
            exception,
        )
        return False


def already_well_covered(
    conn: sqlite3.Connection,
    sub_question: str,
    platform: str,
) -> bool:
    """Return True when existing entries cover this topic.

    Skips the LLM learning call when the keyword search finds
    3 or more high-confidence entries, indicating the topic is
    already well represented in memory and a new entry would
    be redundant.

    Args:
        conn: Open SQLite connection.
        sub_question: The forensic sub-question text.
        platform: Detected OS platform.

    Returns:
        True if learning can be skipped.
    """
    keywords = extract_keywords(sub_question)
    if not keywords:
        return False

    high_conf: set[str] = set()
    for kw in keywords[:5]:
        for row in search_memories(conn, kw, platform):
            if row['confidence'] >= 0.85:
                high_conf.add(row['artifact_name'])
        if len(high_conf) >= 3:
            return True
    return False


def bump_consulted(
    conn: sqlite3.Connection,
    artifact_names: list[str],
) -> None:
    """Increment times_consulted for the given artifact names."""
    if not artifact_names or conn is None:
        return
    placeholders = ', '.join(
        '?' * len(artifact_names)
    )
    try:
        conn.execute(
            'UPDATE forensic_memories '
            'SET times_consulted = '
            'times_consulted + 1 '
            'WHERE artifact_name IN ({0:s})'.format(
                placeholders
            ),
            artifact_names,
        )
        conn.commit()
    except sqlite3.DatabaseError as exception:
        logger.debug(
            'Failed to bump consulted counts: %s',
            exception,
        )


def extract_keywords(text: str) -> list[str]:
    """Extract meaningful keywords from a question.

    Args:
        text: The question or phrase to tokenise.

    Returns:
        List of lowercase keywords, deduplicated, with
        memory-specific stop-words removed.
    """
    return _extract_keywords_impl(
        text,
        extra_stop_words=_MEMORY_EXTRA_STOP_WORDS,
    )


def recall(
    conn: sqlite3.Connection,
    sub_question: str,
    schema_description: str,
    platform: str = 'any',
) -> str:
    """Search memory for relevant forensic artifacts.

    Pure keyword search — no LLM call.  Returns a compact
    multi-line string suitable for inclusion in the
    query_expert prompt.  Returns an empty string when the
    database is unavailable or no matches are found.
    """
    if conn is None:
        return ''

    keywords = extract_keywords(sub_question)
    if not keywords:
        return ''

    seen: dict[str, dict] = {}
    for kw in keywords:
        for row in search_memories(conn, kw, platform):
            seen.setdefault(
                row['artifact_name'], row
            )
        if len(seen) >= _MAX_RECALL_RESULTS:
            break

    if not seen:
        return ''

    results = sorted(
        seen.values(),
        key=lambda r: (
            -r['confidence'], -r['times_consulted']
        ),
    )[:_MAX_RECALL_RESULTS]

    bump_consulted(
        conn, [r['artifact_name'] for r in results]
    )
    return format_recall(results)


def format_recall(memories: list[dict]) -> str:
    """Format memory rows into a compact LLM-readable string.

    Args:
        memories: List of row dicts from the database.

    Returns:
        Multi-line string with one entry per row. Entries learned
        from earlier cases were distilled from evidence, so they
        are marked untrusted; shipped builtins are not.
    """
    lines: list[str] = []
    for m in memories:
        desc = m['description'][:200].replace('\n', ' ')
        query = m['query'][:200]
        parts = [
            '[{0:s}/{1:s}] {2:s}'.format(
                m['category'],
                m['platform'],
                m['artifact_name'],
            ),
            '  {0:s}'.format(desc),
        ]
        if query:
            parts.append(
                '  Query: {0:s}'.format(query)
            )
        entry = '\n'.join(parts)
        if m.get('source', 'builtin') != 'builtin':
            entry = untrusted.mark(entry)
        lines.append(entry)
    return '\n\n'.join(lines)
