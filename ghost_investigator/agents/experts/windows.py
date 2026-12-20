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
"""Windows platform plugin: detection signals + expert agent.

The agent combines a local SQLite database of Windows Event IDs with
broad LLM knowledge of Windows internals to provide targeted forensic
context for any Windows-related sub-question.

Build the event database once before use:

    python scripts/build_windows_event_db.py
"""

import logging
import os
import sqlite3
from pathlib import Path

from ghost_investigator.base_agent import BaseInvestigatorAgent
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.manager import AgentManager
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.paths import user_data_dir
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)
from ghost_investigator.sigs.platform import (
    PlatformContext,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.text_utils import extract_keywords

from .base import PlatformExpertBase
from .registry import register

logger = logging.getLogger(
    'ghost_investigator.agents.experts.windows'
)

_DB_ENV_VAR = 'WINDOWS_EVENTS_DB'
_DEFAULT_DB = (
    Path(os.environ[_DB_ENV_VAR])
    if os.environ.get(_DB_ENV_VAR)
    else (user_data_dir() / 'windows_events.db')
)
_MAX_EVENTS_IN_CONTEXT = 15
_WINDOWS_EXTRA_STOP_WORDS: frozenset[str] = frozenset()


# Question-side detection signals (formerly
# ``platform_detection.WINDOWS_KEYWORDS``).
_KEYWORDS: frozenset[str] = frozenset({
    'windows', 'win', 'ntfs', 'registry', 'regedit',
    'active directory', 'ad', 'domain', 'ldap',
    'kerberos', 'ntlm', 'sam', 'lsass', 'powershell',
    'event log', 'evtx', 'wmi', 'schtasks',
    'scheduled task', 'service', 'prefetch', 'shimcache',
    'amcache', 'usnjrnl', 'mft', 'lnk', 'jumplists',
    'userassist', 'runkey', 'hklm', 'hkcu',
    'security log', 'system log', 'application log',
    'logon', 'logoff', 'runas', 'smb', 'rdp', 'wfp',
})


# Schema-side detection signals (formerly the inline
# ``windows_hits += N`` blocks in
# ``platform_detection.detect_all_platforms``). Each tuple is an
# OR group whose weight is added once if any substring matches
# ``' '.join(schema.data_sources).lower()`` -- preserves the
# pre-plugin behaviour where a sketch containing both ``windows``
# and ``evtx`` data-source names scored +3 (not +6).
_DATA_SOURCE_SCORES: list[tuple[tuple[str, ...], int]] = [
    (('windows', 'evtx'), 3),
    (('winreg',), 2),
]


class WindowsExpertAgent(BaseInvestigatorAgent):
    """Provides Windows OS and Security Event Log expertise.

    Combines a local SQLite database of all known Windows Security
    Event IDs with LLM knowledge of Windows internals,
    authentication mechanisms, Active Directory, registry, process
    creation, and persistence techniques to produce actionable
    forensic context for investigation sub-questions.

    If the database file is not found the agent operates in
    LLM-only mode and logs a warning.
    """

    NAME = 'windows_expert'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        """Initialise the agent and open the event database.

        Args:
            config (InvestigatorConfig): Top-level investigator
                configuration.
            factory: Shared module factory.  Required so
                DSPy modules are instantiated (and cached)
                exactly once per investigation.
        """
        super().__init__(config)
        self._ask_module = factory.ask_windows_expert
        self._conn: sqlite3.Connection | None = None
        self._has_mitre: bool = False
        self._load_db()

    def _load_db(self) -> None:
        """Open the SQLite event database (read-only)."""
        db_path = Path(
            os.environ.get(_DB_ENV_VAR, str(_DEFAULT_DB))
        )
        if not db_path.exists():
            logger.warning(
                'Windows event database not found at %s. '
                'Run scripts/build_windows_event_db.py to '
                'build it. Operating in LLM-only mode.',
                db_path,
            )
            return
        try:
            self._conn = sqlite3.connect(
                'file:{0:s}?mode=ro'.format(str(db_path)),
                uri=True,
            )
            count = self._conn.execute(
                'SELECT COUNT(*) FROM windows_events'
            ).fetchone()[0]
            cols = {
                row[1]
                for row in self._conn.execute(
                    'PRAGMA table_info(windows_events)'
                )
            }
            self._has_mitre = (
                'mitre_techniques' in cols
            )
            if not self._has_mitre:
                logger.info(
                    'Windows event DB lacks '
                    'mitre_techniques column; '
                    'rebuild with '
                    'build_windows_event_db.py '
                    'to enable ATT&CK lookups.',
                )
            logger.info(
                'Windows event database loaded: '
                '%d events from %s',
                count,
                db_path,
            )
        except sqlite3.DatabaseError as exception:
            logger.warning(
                'Failed to open Windows event database '
                '%s: %s',
                db_path,
                exception,
            )
            self._conn = None

    def get_context(
        self, sub_question: SubQuestion, schema: SchemaSummary
    ) -> PlatformContext:
        """Return Windows-specific forensic context.

        Queries the event database for relevant event IDs, then
        calls the LLM to produce structured guidance for query
        crafting.

        Args:
            sub_question (SubQuestion): The forensic sub-question
                to provide context for.
            schema (SchemaSummary): Summary of data available in
                the sketch.

        Returns:
            PlatformContext with relevant event IDs, fields, data
            types, and investigation notes.
        """
        event_db_context = self._build_event_context(
            sub_question.question
        )

        with self._use_lm():
            result = self._ask_module(
                sub_question=sub_question.question,
                event_db_context=event_db_context,
                schema_description=schema.compact_summary(),
            )

        context: PlatformContext = result.platform_context
        logger.debug(
            'Windows expert context: %d event IDs, '
            '%d data types.',
            len(context.relevant_event_ids),
            len(context.data_types),
        )
        return context

    def _event_columns(self) -> str:
        """Return the SQL column list for event queries."""
        if self._has_mitre:
            return (
                'event_id, source, summary, '
                'description, mitre_techniques'
            )
        return 'event_id, source, summary, description'

    def _row_to_dict(self, row) -> dict:
        """Convert a query row to a standard event dict."""
        result = {
            'event_id': row[0],
            'source': row[1],
            'summary': row[2],
            'description': row[3],
        }
        if self._has_mitre and len(row) > 4:
            result['mitre_techniques'] = row[4] or ''
        else:
            result['mitre_techniques'] = ''
        return result

    def lookup_event(self, event_id: int) -> dict | None:
        """Return database record for a single event ID.

        Args:
            event_id (int): The Windows event ID to look up.

        Returns:
            Dict with keys event_id, source, summary,
            description, mitre_techniques -- or None if the
            event ID is not in the database or the database
            is absent.
        """
        if self._conn is None:
            return
        row = self._conn.execute(
            'SELECT {0} FROM windows_events '
            'WHERE event_id = ?'.format(
                self._event_columns()
            ),
            (event_id,),
        ).fetchone()
        if row is None:
            return
        return self._row_to_dict(row)

    def search_events(
        self, keyword: str, limit: int = 20
    ) -> list[dict]:
        """Search event summaries and descriptions for a keyword.

        Args:
            keyword (str): Text to search for (case-insensitive).
            limit (int): Maximum number of results.

        Returns:
            List of matching event dicts ordered by event ID.
        """
        if self._conn is None:
            return []
        pattern = '%{0:s}%'.format(keyword)
        rows = self._conn.execute(
            'SELECT {0} FROM windows_events '
            'WHERE summary LIKE ? OR description LIKE ? '
            'ORDER BY event_id LIMIT ?'.format(
                self._event_columns()
            ),
            (pattern, pattern, limit),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def lookup_technique(
        self,
        technique_id: str,
        limit: int = 20,
    ) -> list[dict]:
        """Return all events tagged with a MITRE technique.

        Args:
            technique_id (str): MITRE ATT&CK technique ID
                (e.g. 'T1059', 'T1053.005').
            limit (int): Maximum number of results.

        Returns:
            List of matching event dicts ordered by event ID.
            Empty if the database lacks the mitre_techniques
            column.
        """
        if self._conn is None or not self._has_mitre:
            return []
        pattern = '%{0:s}%'.format(technique_id)
        rows = self._conn.execute(
            'SELECT {0} FROM windows_events '
            'WHERE mitre_techniques LIKE ? '
            'ORDER BY event_id LIMIT ?'.format(
                self._event_columns()
            ),
            (pattern, limit),
        ).fetchall()
        return [self._row_to_dict(r) for r in rows]

    def _build_event_context(self, question: str) -> str:
        """Build a compact event-DB context string for the LLM.

        Extracts keywords from the question, searches the database,
        and returns a formatted summary of the most relevant event
        IDs.

        Args:
            question (str): The forensic sub-question text.

        Returns:
            Multi-line string of matching events, or a message if
            the database is unavailable.
        """
        if self._conn is None:
            return (
                'Windows event database not available. '
                'Use general knowledge.'
            )

        keywords = self._extract_keywords(question)
        seen: dict[int, dict] = {}

        for kw in keywords:
            for event in self.search_events(kw, limit=10):
                seen.setdefault(event['event_id'], event)
            if len(seen) >= _MAX_EVENTS_IN_CONTEXT:
                break

        if not seen:
            return (
                'No specific event IDs matched the question '
                'keywords.'
            )

        lines = []
        for e in sorted(
            seen.values(), key=lambda x: x['event_id']
        ):
            line = 'Event {0:d} [{1:s}]: {2:s}'.format(
                e['event_id'],
                e.get('source', ''),
                e['summary'],
            )
            if e['description']:
                line = '{0:s} — {1:s}'.format(
                    line, e['description'][:200]
                )
            techniques = e.get('mitre_techniques', '')
            if techniques:
                line = '{0:s} [ATT&CK: {1:s}]'.format(
                    line, techniques
                )
            lines.append(line)
        return '\n'.join(lines[:_MAX_EVENTS_IN_CONTEXT])

    def _extract_keywords(self, text: str) -> list[str]:
        """Extract meaningful keywords from a question.

        Args:
            text (str): Question or phrase to extract keywords
                from.

        Returns:
            List of lowercase keyword strings, most specific
            first.
        """
        return extract_keywords(
            text,
            extra_stop_words=_WINDOWS_EXTRA_STOP_WORDS,
        )

    def close(self) -> None:
        """Close the SQLite database connection."""
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            finally:
                self._conn = None

    def __enter__(self) -> 'WindowsExpertAgent':
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


AgentManager.register_agent(WindowsExpertAgent)


@register
class WindowsPlatform(PlatformExpertBase):
    """Plugin descriptor for the Windows platform."""

    name = 'windows'
    description = (
        'Windows / Active Directory forensics: registry, '
        'event log, NTFS, lateral movement.'
    )
    keywords = _KEYWORDS
    data_source_scores = _DATA_SOURCE_SCORES
    agent_class = WindowsExpertAgent
