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
"""Pre-LLM retrieval filter over investigation findings.

Replaces the recency-cap selector (``select_findings_for_llm``)
with a query-aware FTS5 index. Falls back to the recency cap when
disabled, when the candidate pool is below the cap, or when the
query has no surviving keywords.

Key-tier findings (high-confidence answers / negatives) are
**always** included regardless of FTS rank, so the strongest
invariant of ``select_findings_for_llm`` is preserved.
"""

from __future__ import annotations

import logging
import sqlite3
from typing import TYPE_CHECKING

from ghost_investigator.sigs.helpers import (
    finding_tier,
    select_findings_for_llm,
)
from ghost_investigator.text_utils import (
    extract_keywords,
)

if TYPE_CHECKING:
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )


logger = logging.getLogger(
    'ghost_investigator.retrieval'
)

_OVERSAMPLE_FACTOR = 2


def _build_fts_query(text: str) -> str:
    """Return an FTS5 ``MATCH`` expression for ``text``.

    Tokens are lower-cased, stop-word filtered, and joined with
    ``OR`` so any one match is enough to pull a finding into the
    candidate pool. Each token is double-quoted so FTS5 treats it
    as a literal phrase, defusing operator characters such as
    ``-``, ``"``, ``*``, and ``:``.

    Args:
        text: Free-form query text.

    Returns:
        A MATCH expression, or ``''`` when no usable tokens
        remain.
    """
    tokens = extract_keywords(text)
    if not tokens:
        return ''
    return ' OR '.join(
        '"{0:s}"'.format(token.replace('"', '""'))
        for token in tokens
    )


class FindingRetrievalIndex:
    """In-memory SQLite + FTS5 index over investigation findings.

    The index is rebuilt per call to ``retrieve_findings_for_llm``
    rather than being persisted on the investigation state. The
    cost is O(n) per assessment, which is negligible compared to
    the LLM call the index is feeding.

    Args:
        db_path: SQLite path. Defaults to ``':memory:'``.
            Persistent paths are supported but not used by the
            current callers.
    """

    def __init__(self, db_path: str = ':memory:') -> None:
        self._conn = sqlite3.connect(
            db_path, isolation_level=None,
        )
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            'CREATE VIRTUAL TABLE IF NOT EXISTS '
            'findings_fts USING fts5(content, '
            'tokenize = "unicode61")'
        )

    def add(
        self,
        idx: int,
        finding: 'SubQuestionFinding',
    ) -> None:
        """Index one finding under the given row id.

        Args:
            idx: The finding's index in ``state.findings``.
                Used as the FTS row id so query results map
                directly back to the original list.
            finding: The finding to index.
        """
        content = ' '.join(
            part for part in (
                finding.sub_question,
                finding.evidence_summary,
                finding.confidence_explanation,
            ) if part
        )
        self._conn.execute(
            'INSERT INTO findings_fts (rowid, content) '
            'VALUES (?, ?)',
            (idx, content),
        )

    def query(self, text: str, k: int) -> list[int]:
        """Return up to ``k`` indices ordered by relevance.

        Args:
            text: Query text. Sanitised via ``_build_fts_query``.
            k: Maximum number of indices to return.

        Returns:
            A list of finding indices, most relevant first.
            Empty when the query has no usable tokens or no
            indexed finding matches.
        """
        match_expr = _build_fts_query(text)
        if not match_expr or k <= 0:
            return []
        try:
            rows = self._conn.execute(
                'SELECT rowid FROM findings_fts '
                'WHERE findings_fts MATCH ? '
                'ORDER BY bm25(findings_fts) ASC '
                'LIMIT ?',
                (match_expr, k),
            ).fetchall()
        except sqlite3.OperationalError as exception:
            logger.debug(
                'FTS query failed for %r: %s',
                text[:80], exception,
            )
            return []
        return [row[0] for row in rows]

    def close(self) -> None:
        """Close the underlying connection."""
        self._conn.close()


def retrieve_findings_for_llm(
    query_context: str,
    findings: list['SubQuestionFinding'],
    max_total: int,
    enabled: bool = True,
) -> list['SubQuestionFinding']:
    """Return the top-``max_total`` findings for an LLM call.

    Strategy:
      1. If retrieval is disabled or the pool is already at or
         below the cap, fall back to ``select_findings_for_llm``.
      2. Otherwise build an in-memory FTS5 index over every
         finding, query for up to ``max_total * 2`` candidates,
         and union them with every key-tier finding.
      3. If still short of the cap, top up with the most recent
         non-key, non-already-included findings.
      4. If retrieval yields nothing usable (no tokens, no
         matches), fall back to ``select_findings_for_llm`` so
         the caller always gets something sensible.

    Args:
        query_context: Free-form query text. Typically the
            top-level forensic question, optionally joined with
            currently open missing-aspect strings.
        findings: All accumulated findings.
        max_total: Maximum number of findings to return.
        enabled: When ``False`` short-circuits to the recency
            cap (used by tests and the config kill switch).

    Returns:
        Subset of ``findings`` in original order, length
        ``min(max_total, len(findings))``.
    """
    if not enabled or len(findings) <= max_total:
        return select_findings_for_llm(
            findings, max_total,
        )

    forced = {
        idx for idx, f in enumerate(findings)
        if finding_tier(f) == 'key'
    }

    index = FindingRetrievalIndex()
    try:
        for idx, finding in enumerate(findings):
            index.add(idx, finding)
        ranked = index.query(
            query_context, max_total * _OVERSAMPLE_FACTOR,
        )
    finally:
        index.close()

    if not ranked and not forced:
        return select_findings_for_llm(
            findings, max_total,
        )

    selected: set[int] = set()
    for idx in sorted(forced):
        if len(selected) >= max_total:
            break
        selected.add(idx)
    for idx in ranked:
        if len(selected) >= max_total:
            break
        selected.add(idx)
    if len(selected) < max_total:
        for idx in range(len(findings) - 1, -1, -1):
            if len(selected) >= max_total:
                break
            selected.add(idx)

    return [
        findings[i] for i in sorted(selected)
    ]
