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
"""Linux platform plugin: detection signals + expert agent.

Provides targeted forensic context for Linux-related
investigation sub-questions using a curated local artefact
database combined with LLM knowledge of Linux internals,
auditd, syslog, journald, systemd, PAM, cron, and common
forensic artefacts produced by Timesketch plaso ingestion.
"""

import logging
import os
import sqlite3
from pathlib import Path

from ghost_investigator.base_agent import (
    BaseInvestigatorAgent,
)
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
from ghost_investigator.text_utils import (
    extract_keywords,
)

from .base import PlatformExpertBase
from .registry import register

logger = logging.getLogger(
    'ghost_investigator.agents.experts.linux'
)

_DB_ENV_VAR = 'LINUX_ARTIFACTS_DB'
_DEFAULT_DB = user_data_dir() / 'linux_artifacts.db'
_MAX_ARTIFACTS_IN_CONTEXT = 12


# Question-side detection signals (formerly
# ``platform_detection.LINUX_KEYWORDS``).
_KEYWORDS: frozenset[str] = frozenset({
    'linux', 'ubuntu', 'debian', 'centos', 'rhel',
    'fedora', 'suse', 'arch linux', 'kali',
    'auditd', 'audit.log', 'syslog', 'rsyslog',
    'journald', 'journalctl', 'systemd',
    'auth.log', 'secure', 'wtmp', 'btmp', 'lastlog',
    'utmp', 'cron', 'crontab', 'anacron',
    'bash_history', 'dpkg', 'apt', 'yum', 'rpm',
    'iptables', 'nftables', 'pam',
    '/etc/passwd', '/etc/shadow', '/etc/cron',
    '/var/log/syslog', '/var/log/auth.log',
})


# Schema-side detection signals. OR-group semantics: see
# ``windows.py`` for the rationale.
_DATA_SOURCE_SCORES: list[tuple[tuple[str, ...], int]] = [
    (('syslog:', 'linux:'), 3),
    (('systemd:',), 2),
    (('utmp', 'audit:'), 2),
]


class LinuxExpertAgent(BaseInvestigatorAgent):
    """Provides Linux forensic expertise.

    Combines a curated SQLite artefact database with LLM
    knowledge of Linux internals. The database provides
    grounded artefact names, paths, descriptions, and
    MITRE ATT&CK technique tags; the LLM synthesises
    these into actionable forensic context.
    """

    NAME = 'linux_expert'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        """Initialise the agent and open the artefact database.

        Args:
            config (InvestigatorConfig): Top-level
                investigator configuration.
            factory: Shared module factory.  Required so
                DSPy modules are instantiated (and cached)
                exactly once per investigation.
        """
        super().__init__(config)
        self._ask_module = factory.ask_linux_expert
        self._conn: sqlite3.Connection | None = None
        self._load_db()

    def _load_db(self) -> None:
        """Open the Linux artefact database (read-only)."""
        db_path = Path(
            os.environ.get(_DB_ENV_VAR, str(_DEFAULT_DB))
        )
        if not db_path.exists():
            logger.info(
                'Linux artefact database not found at '
                '%s. Run scripts/'
                'build_platform_artifact_dbs.py to '
                'build it. Operating in LLM-only mode.',
                db_path,
            )
            return
        try:
            self._conn = sqlite3.connect(
                'file:{0:s}?mode=ro'.format(
                    str(db_path)
                ),
                uri=True,
            )
            count = self._conn.execute(
                'SELECT COUNT(*) '
                'FROM platform_artifacts'
            ).fetchone()[0]
            logger.info(
                'Linux artefact database loaded: '
                '%d artefacts from %s',
                count,
                db_path,
            )
        except sqlite3.DatabaseError as exception:
            logger.warning(
                'Failed to open Linux artefact database '
                '%s: %s',
                db_path,
                exception,
            )
            self._conn = None

    def _search_artifacts(
        self, keyword: str, limit: int = 10
    ) -> list[dict]:
        """Search artefacts by keyword.

        Args:
            keyword (str): Case-insensitive search term.
            limit (int): Maximum results.

        Returns:
            List of matching artefact dicts.
        """
        if self._conn is None:
            return []
        pattern = '%{0:s}%'.format(keyword)
        rows = self._conn.execute(
            'SELECT name, data_type, path, '
            'description, category, '
            'mitre_techniques '
            'FROM platform_artifacts '
            'WHERE name LIKE ? '
            'OR description LIKE ? '
            'OR category LIKE ? '
            'ORDER BY name LIMIT ?',
            (pattern, pattern, pattern, limit),
        ).fetchall()
        return [
            {
                'name': r[0],
                'data_type': r[1],
                'path': r[2],
                'description': r[3],
                'category': r[4],
                'mitre_techniques': r[5] or '',
            }
            for r in rows
        ]

    def _build_artifact_context(
        self, question: str
    ) -> str:
        """Build a compact artefact context string.

        Args:
            question (str): The forensic sub-question.

        Returns:
            Multi-line string of matching artefacts, or
            empty string if the database is unavailable.
        """
        if self._conn is None:
            return ''

        keywords = extract_keywords(
            question, max_keywords=10
        )
        seen: dict[str, dict] = {}

        for kw in keywords:
            for artifact in self._search_artifacts(
                kw, limit=8
            ):
                seen.setdefault(
                    artifact['name'], artifact
                )
            if len(seen) >= _MAX_ARTIFACTS_IN_CONTEXT:
                break

        if not seen:
            return ''

        lines = []
        for a in sorted(
            seen.values(), key=lambda x: x['name']
        ):
            line = '{0:s}: {1:s}'.format(
                a['name'],
                a['description'][:200],
            )
            if a['path']:
                line = '{0:s} [path: {1:s}]'.format(
                    line, a['path']
                )
            if a['mitre_techniques']:
                line = '{0:s} [ATT&CK: {1:s}]'.format(
                    line, a['mitre_techniques']
                )
            lines.append(line)
        return '\n'.join(
            lines[:_MAX_ARTIFACTS_IN_CONTEXT]
        )

    def get_context(
        self,
        sub_question: SubQuestion,
        schema: SchemaSummary,
    ) -> PlatformContext:
        """Return Linux-specific forensic context.

        Queries the artefact database for relevant entries,
        then calls the LLM to produce structured guidance.

        Args:
            sub_question (SubQuestion): The forensic
                sub-question to provide context for.
            schema (SchemaSummary): Summary of data
                available in the sketch.

        Returns:
            PlatformContext with relevant plaso data
            types, key fields, artifact paths, and
            investigation notes.
        """
        artifact_context = (
            self._build_artifact_context(
                sub_question.question
            )
        )

        with self._use_lm():
            result = self._ask_module(
                sub_question=sub_question.question,
                artifact_context=artifact_context,
                schema_description=(
                    schema.compact_summary()
                ),
            )

        context: PlatformContext = (
            result.platform_context
        )
        logger.debug(
            'Linux expert context: %d data types, '
            '%d key fields.',
            len(context.data_types),
            len(context.key_fields),
        )
        return context

    def close(self) -> None:
        """Close the SQLite database connection."""
        if self._conn is not None:
            try:
                self._conn.close()
            except sqlite3.Error:
                pass
            finally:
                self._conn = None

    def __enter__(self) -> 'LinuxExpertAgent':
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


AgentManager.register_agent(LinuxExpertAgent)


@register
class LinuxPlatform(PlatformExpertBase):
    """Plugin descriptor for the Linux platform."""

    name = 'linux'
    description = (
        'Linux forensics: auditd, syslog, journald, '
        'systemd, PAM, cron, shell history.'
    )
    keywords = _KEYWORDS
    data_source_scores = _DATA_SOURCE_SCORES
    agent_class = LinuxExpertAgent
