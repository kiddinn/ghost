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
"""Sketch Context Agent: accumulates case-specific facts for a single sketch.

Stores concrete values discovered during investigation of a specific sketch —
usernames, hostnames, paths, processes, tools — so subsequent sub-questions
can benefit from already-known context without re-querying the API.

The database is per-sketch, stored under the platform user data directory.
Entries older than TTL_DAYS are pruned on each write.  Unlike the global
MemoryAgent which stores generalizable forensic patterns, this agent stores
case-specific facts that only make sense in the context of one investigation.
"""

import datetime
import logging
import os
import sqlite3
from pathlib import Path

from ghost_investigator import untrusted
from ghost_investigator.base_agent import BaseInvestigatorAgent
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.manager import AgentManager
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.paths import (
    resolve_persistence_path,
    user_data_dir,
)
from ghost_investigator.sigs.common_models import (
    EntityRef,
    FindingStatus,
)
from ghost_investigator.sigs.query import (
    CaseKnowledgeConsultResult,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)

logger = logging.getLogger('ghost_investigator.agents.sketch_context')

_TTL_ENV_VAR = 'SKETCH_CONTEXT_TTL_DAYS'
_DB_DIR_ENV_VAR = 'SKETCH_CONTEXT_DB_DIR'
_MIN_EVIDENCE_LENGTH = 80
_MAX_RECALL_PER_TYPE = 10


def _default_db_dir() -> Path:
    """Return the default sketch context database directory."""
    return user_data_dir() / 'sketch_context'


_SCHEMA = '''
CREATE TABLE IF NOT EXISTS sketch_facts (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    fact_type       TEXT    NOT NULL,
    value           TEXT    NOT NULL,
    context         TEXT    DEFAULT '',
    confidence      REAL    DEFAULT 0.8,
    source_question TEXT    DEFAULT '',
    created_at      TEXT    NOT NULL,
    last_seen_at    TEXT    NOT NULL,
    UNIQUE(fact_type, value)
)
'''

_IDENTITY_SCHEMA = '''
CREATE TABLE IF NOT EXISTS identity_map (
    id                   INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_type          TEXT    NOT NULL,
    canonical            TEXT    NOT NULL,
    alias                TEXT    NOT NULL DEFAULT '',
    source_finding_index INTEGER NOT NULL DEFAULT -1,
    view_name            TEXT    NOT NULL DEFAULT '',
    first_seen_at        TEXT    NOT NULL,
    last_seen_at         TEXT    NOT NULL,
    UNIQUE(entity_type, canonical, alias)
)
'''


class SketchContextAgent(BaseInvestigatorAgent):
    """Stores and recalls case-specific facts discovered during investigation.

    Each sketch gets its own SQLite database.  The agent uses an LLM call
    (ExtractSketchFacts) to distil concrete values from evidence summaries,
    then stores them.  Recall is purely text-based with no LLM call.
    """

    NAME = 'sketch_context'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        """Initialise the agent with its DSPy extraction module.

        Args:
            config (InvestigatorConfig): Top-level investigator
                configuration.
            factory: Shared module factory.  Required so
                DSPy modules are instantiated (and cached)
                exactly once per investigation.
        """
        super().__init__(config)
        self._extract_module = factory.extract_sketch_facts
        self._consult_module = (
            factory.consult_case_knowledge
        )
        self._ttl_days = int(
            os.environ.get(_TTL_ENV_VAR, '90')
        )
        self._db_dir = resolve_persistence_path(
            config.persistence.sketch_context_db_path,
            _DB_DIR_ENV_VAR,
            _default_db_dir(),
        )

    def _db_path(self, sketch_id: int) -> Path:
        """Return the database path for a specific sketch."""
        self._db_dir.mkdir(parents=True, exist_ok=True)
        return self._db_dir / 'sketch_{0:d}.db'.format(
            sketch_id
        )

    def _connect(self, sketch_id: int) -> sqlite3.Connection:
        """Open (or create) the per-sketch SQLite database."""
        conn = sqlite3.connect(str(self._db_path(sketch_id)))
        conn.execute(_SCHEMA)
        conn.execute(_IDENTITY_SCHEMA)
        conn.commit()
        return conn

    def _prune_old(self, conn: sqlite3.Connection) -> None:
        """Delete entries older than TTL_DAYS."""
        cutoff = (
            datetime.datetime.now(datetime.timezone.utc)
            - datetime.timedelta(days=self._ttl_days)
        ).isoformat()
        conn.execute(
            'DELETE FROM sketch_facts '
            'WHERE last_seen_at < ?',
            (cutoff,),
        )
        conn.commit()

    def learn_from_finding(
        self,
        sketch_id: int,
        sub_question: str,
        finding: SubQuestionFinding,
    ) -> bool:
        """Extract and store case-specific facts from a finding.

        Uses an LLM call to distil concrete values from the evidence_summary.
        Skips extraction when the finding is empty or the summary is too short.

        Args:
            sketch_id (int): The Timesketch sketch ID.
            sub_question (str): The sub-question that produced
                the finding.
            finding (SubQuestionFinding): The finding to
                extract facts from.

        Returns:
            True if at least one new fact was stored.
        """
        if finding.status == FindingStatus.UNANSWERED:
            return False
        if len(finding.evidence_summary) < _MIN_EVIDENCE_LENGTH:
            return False

        conn = None
        try:
            conn = self._connect(sketch_id)
            self._prune_old(conn)

            existing = self._get_all_values(conn)
            existing_str = ', '.join(
                sorted(existing)[:60]
            )

            with self._use_lm():
                result = self._extract_module(
                    sub_question=sub_question,
                    evidence_summary=(
                        finding.evidence_summary[:600]
                    ),
                    existing_values=existing_str,
                )

            if not result.has_new_facts or not result.facts:
                logger.debug(
                    'Sketch context: no new facts '
                    'for %r',
                    sub_question[:60],
                )
                return False

            now = (
                datetime.datetime.now(
                    datetime.timezone.utc
                ).isoformat()
            )
            stored = 0
            for fact in result.facts:
                if not fact.value or not fact.fact_type:
                    continue
                try:
                    conn.execute(
                        '''INSERT INTO sketch_facts
                           (fact_type, value, context,
                            source_question,
                            created_at, last_seen_at)
                           VALUES (?, ?, ?, ?, ?, ?)
                           ON CONFLICT(fact_type, value)
                           DO UPDATE SET
                               last_seen_at =
                                   excluded.last_seen_at,
                               context =
                                   excluded.context''',
                        (
                            fact.fact_type,
                            fact.value,
                            fact.context[:200],
                            sub_question[:200],
                            now,
                            now,
                        ),
                    )
                    stored += 1
                except sqlite3.Error as exception:
                    logger.debug(
                        'Sketch fact insert failed: %s',
                        exception,
                    )

            conn.commit()

            if stored:
                logger.debug(
                    'Sketch context: stored %d new '
                    'fact(s) from %r',
                    stored,
                    sub_question[:60],
                )
            return stored > 0

        except (
            sqlite3.Error,
            AttributeError,
            ValueError,
        ) as exception:
            logger.warning(
                'Sketch context learn failed: %s',
                exception,
            )
            return False
        finally:
            if conn is not None:
                conn.close()

    def recall(self, sketch_id: int, sub_question: str = '') -> str:
        """Return a compact string of known facts for the current sketch.

        No LLM call is made.  Returns all stored facts grouped by type,
        formatted for inclusion in the query expert prompt.

        Args:
            sketch_id (int): The Timesketch sketch ID.
            sub_question (str): Unused; kept for interface
                symmetry with MemoryAgent.

        Returns:
            Multi-line string of grouped facts, or empty
            string if none stored.
        """
        conn = None
        try:
            conn = self._connect(sketch_id)
            self._prune_old(conn)

            cursor = conn.execute(
                '''SELECT fact_type, value, context
                   FROM sketch_facts
                   ORDER BY fact_type,
                   last_seen_at DESC'''
            )
            rows = cursor.fetchall()

            if not rows:
                return ''

            grouped: dict[str, list[str]] = {}
            for fact_type, value, context in rows:
                entry = (
                    value if not context
                    else '{0:s} ({1:s})'.format(
                        value, context
                    )
                )
                grouped.setdefault(
                    fact_type, []
                ).append(entry)

            lines = [
                'Known facts from this investigation:'
            ]
            for ftype in sorted(grouped):
                values = (
                    grouped[ftype][:_MAX_RECALL_PER_TYPE]
                )
                # Fact values come from event content.
                lines.append(untrusted.mark(
                    '- {0:s}: {1:s}'.format(
                        ftype, ', '.join(values)
                    )
                ))
            return '\n'.join(lines)

        except sqlite3.Error as exception:
            logger.debug(
                'Sketch context recall failed: %s',
                exception,
            )
            return ''
        finally:
            if conn is not None:
                conn.close()

    def list_entities(
        self, sketch_id: int,
    ) -> list[tuple[str, str]]:
        """Return concrete (fact_type, value) pairs for a sketch.

        Provides a flat list of entity pairs that downstream
        agents can use to pivot follow-up questions on
        specific values.  Most-recently-seen entries come
        first within each type.

        Args:
            sketch_id (int): Sketch identifier.

        Returns:
            List of (fact_type, value) tuples.
        """
        conn = None
        try:
            conn = self._connect(sketch_id)
            self._prune_old(conn)

            cursor = conn.execute(
                '''SELECT fact_type, value
                   FROM sketch_facts
                   ORDER BY fact_type,
                   last_seen_at DESC'''
            )
            return [
                (fact_type, value)
                for fact_type, value in cursor.fetchall()
                if value
            ]
        except sqlite3.Error as exception:
            logger.debug(
                'Sketch context entity list failed: %s',
                exception,
            )
            return []
        finally:
            if conn is not None:
                conn.close()

    def persist_identity_map(
        self,
        sketch_id: int,
        refs: list[EntityRef],
    ) -> int:
        """Persist ``refs`` into the sketch's identity_map table.

        One row per (canonical, alias) pair so a single
        ``EntityRef`` with N aliases stores N+1 rows (the
        canonical itself is stored with ``alias=''``). Upserts
        bump ``last_seen_at`` without resetting ``first_seen_at``
        so the DB preserves when each alias was first observed
        across resumed sessions.

        Args:
            sketch_id: Per-sketch DB key.
            refs: The full ``state.entities_discovered`` list.

        Returns:
            Number of rows written/refreshed.
        """
        if not refs:
            return 0
        conn = None
        written = 0
        try:
            conn = self._connect(sketch_id)
            now = datetime.datetime.now(
                datetime.timezone.utc,
            ).isoformat()
            for ref in refs:
                rows = [
                    (
                        ref.entity_type,
                        ref.canonical,
                        '',
                        ref.first_finding_index,
                        ref.source_view_name or '',
                        now,
                        now,
                    ),
                ]
                for alias in ref.aliases:
                    if not alias:
                        continue
                    rows.append((
                        ref.entity_type,
                        ref.canonical,
                        alias,
                        ref.first_finding_index,
                        ref.source_view_name or '',
                        now,
                        now,
                    ))
                for row in rows:
                    try:
                        conn.execute(
                            '''INSERT INTO identity_map
                               (entity_type, canonical,
                                alias,
                                source_finding_index,
                                view_name,
                                first_seen_at,
                                last_seen_at)
                               VALUES (?, ?, ?, ?, ?, ?, ?)
                               ON CONFLICT(
                                   entity_type,
                                   canonical,
                                   alias
                               ) DO UPDATE SET
                                   last_seen_at =
                                       excluded.last_seen_at,
                                   view_name =
                                       CASE
                                           WHEN view_name = ''
                                           THEN
                                               excluded.view_name
                                           ELSE view_name
                                       END,
                                   source_finding_index =
                                       CASE
                                           WHEN
                                               source_finding_index < 0
                                           THEN
                                               excluded.source_finding_index
                                           ELSE
                                               source_finding_index
                                       END''',
                            row,
                        )
                        written += 1
                    except sqlite3.Error as exception:
                        logger.debug(
                            'identity_map insert '
                            'failed: %s',
                            exception,
                        )
            conn.commit()
            return written
        except (sqlite3.Error, AttributeError) as exception:
            logger.warning(
                'identity_map persist failed: %s',
                exception,
            )
            return written
        finally:
            if conn is not None:
                conn.close()

    def load_identity_map(
        self, sketch_id: int,
    ) -> list[EntityRef]:
        """Reload the identity map for a resumed investigation.

        Reconstructs ``EntityRef``s by grouping rows on
        ``(entity_type, canonical)``. Aliases are returned in
        first-seen order. ``first_finding_index`` and
        ``source_view_name`` are taken from the canonical row.
        """
        conn = None
        try:
            conn = self._connect(sketch_id)
            cursor = conn.execute(
                '''SELECT entity_type, canonical, alias,
                          source_finding_index, view_name
                   FROM identity_map
                   ORDER BY entity_type, canonical,
                   first_seen_at ASC''',
            )
            rows = cursor.fetchall()
        except sqlite3.Error as exception:
            logger.debug(
                'identity_map load failed: %s',
                exception,
            )
            return []
        finally:
            if conn is not None:
                conn.close()

        grouped: dict[
            tuple[str, str], dict,
        ] = {}
        for (
            entity_type, canonical, alias,
            source_finding_index, view_name,
        ) in rows:
            key = (entity_type, canonical)
            entry = grouped.setdefault(
                key,
                {
                    'aliases': [],
                    'first_finding_index': (
                        source_finding_index
                    ),
                    'source_view_name': view_name or '',
                },
            )
            if alias and alias not in entry['aliases']:
                entry['aliases'].append(alias)
        refs: list[EntityRef] = []
        for (entity_type, canonical), entry in (
            grouped.items()
        ):
            refs.append(EntityRef(
                entity_type=entity_type,
                canonical=canonical,
                raw=(
                    entry['aliases'][0]
                    if entry['aliases'] else canonical
                ),
                aliases=entry['aliases'],
                first_finding_index=(
                    entry['first_finding_index']
                ),
                source_view_name=(
                    entry['source_view_name']
                ),
            ))
        return refs

    def consult(
        self,
        sketch_id: int,
        sub_question: str,
    ) -> str:
        """Consult case knowledge for a specific sub-question.

        Uses an LLM call to select only the stored facts
        relevant to this sub-question and produce a targeted
        query refinement hint. Returns empty string when no
        facts are stored or none are relevant.

        Args:
            sketch_id (int): The Timesketch sketch ID.
            sub_question (str): The sub-question about to be
                investigated.

        Returns:
            Compact string with relevant facts and query
            hint, or empty string if nothing relevant.
        """
        all_facts = self.recall(sketch_id)
        if not all_facts:
            return ''

        fact_lines = [
            line for line in all_facts.splitlines()
            if untrusted.unmark(line).startswith('- ')
        ]
        if len(fact_lines) <= 2:
            return all_facts

        try:
            with self._use_lm():
                result = self._consult_module(
                    sub_question=sub_question,
                    stored_facts=all_facts,
                )

            consult_result: CaseKnowledgeConsultResult = (
                result.consult_result
            )
            if not consult_result.relevant_facts:
                return ''

            parts = [
                '[Case knowledge] {0:s}'.format(
                    consult_result.relevant_facts
                )
            ]
            if consult_result.query_refinement_hint:
                parts.append(
                    '[Query hint] {0:s}'.format(
                        consult_result.query_refinement_hint
                    )
                )
            # Restated from stored facts, so still evidence data.
            return untrusted.mark('\n'.join(parts))

        except (
            ValueError,
            AttributeError,
            RuntimeError,
        ) as exception:
            logger.debug(
                'Case knowledge consult failed for '
                '%r: %s',
                sub_question[:60],
                exception,
            )
            return all_facts

    def _get_all_values(self, conn: sqlite3.Connection) -> set:
        """Return all stored values for duplicate-checking."""
        try:
            cursor = conn.execute('SELECT value FROM sketch_facts')
            return {row[0] for row in cursor.fetchall()}
        except sqlite3.Error:
            return set()


AgentManager.register_agent(SketchContextAgent)
