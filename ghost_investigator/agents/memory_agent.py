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
"""Memory Agent: cross-case forensic knowledge accumulation and retrieval.

Maintains a SQLite database of generalizable forensic artifacts,
detection patterns, and proven OpenSearch queries that apply
ACROSS investigations. The database is pre-seeded with curated
built-in knowledge and grows with every investigation as the
ExtractForensicLearning LLM call distils novel, reusable patterns.

This agent stores ONLY cross-case knowledge: artifact locations,
log sources, registry keys, detection patterns, and query templates
that would be useful on a completely different system with different
users. Case-specific facts (usernames, hostnames, IPs, paths found
in a particular investigation) belong in the SketchContextAgent.

Recall is purely keyword-based (no LLM) so it adds minimal latency
to every sub-question cycle.
"""

import logging
import sqlite3
from typing import TYPE_CHECKING

from ghost_investigator.base_agent import BaseInvestigatorAgent
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.manager import AgentManager
from ghost_investigator.memory import (
    artifact_store,
    feedback_memory,
    meta_learning,
    query_memory,
    schema_signature,
)
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.paths import (
    resolve_persistence_path,
    user_data_dir,
)
from ghost_investigator.sigs.common_models import (
    FindingStatus,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)

if TYPE_CHECKING:
    from ghost_investigator.sigs.common_models import EntityRef

logger = logging.getLogger(
    'ghost_investigator.agents.memory_agent'
)

_DB_ENV_VAR = 'FORENSIC_MEMORY_DB'
_DEFAULT_DB_FILENAME = 'forensic_memory.db'

# Back-compat re-export so callers can import the artifact-store
# CREATE TABLE statement from this module unchanged.
_CREATE_TABLE_SQL = artifact_store.CREATE_TABLE_SQL

class MemoryAgent(BaseInvestigatorAgent):
    """Cross-case forensic knowledge accumulation and retrieval.

    Stores ONLY knowledge that generalises across investigations:
    artifact locations, log sources, registry keys, detection
    patterns, and query templates. Case-specific facts (usernames,
    hostnames, IPs, file paths from a particular investigation)
    belong in the SketchContextAgent, not here.

    The agent maintains a SQLite database pre-seeded at first run
    and grows as ``learn_from_finding`` extracts novel,
    case-agnostic patterns from investigation findings.

    Recall (used before every sub-question) is a pure keyword
    search with no LLM call, keeping the hot path latency-free.
    Learning (called after findings) uses a
    ``ExtractForensicLearning`` call to
    distil generalizable knowledge and guard against storing
    case-specific details.
    """

    NAME = 'memory'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        """Initialise the agent and open the memory database.

        Args:
            config (InvestigatorConfig): Top-level investigator
                configuration.
            factory: Shared module factory.  Required so
                DSPy modules are instantiated (and cached)
                exactly once per investigation.
        """
        super().__init__(config)
        self._extract_module = factory.extract_learning
        self._db_path = resolve_persistence_path(
            config.persistence.memory_db_path,
            _DB_ENV_VAR,
            user_data_dir() / _DEFAULT_DB_FILENAME,
        )
        self._conn: sqlite3.Connection | None = None
        self._load_or_init_db()

    def recall(
        self,
        sub_question: str,
        schema_description: str,
        platform: str = 'any',
    ) -> str:
        """Search memory for relevant forensic artifacts.

        Forwards to ``artifact_store.recall``.
        """
        return artifact_store.recall(
            self._conn,
            sub_question,
            schema_description,
            platform,
        )

    def learn_from_finding(
        self,
        sub_question: str,
        finding: 'SubQuestionFinding',
        platform: str,
        discovered_entities: (
            list['EntityRef'] | None
        ) = None,
    ) -> bool:
        """Extract and persist a forensic learning from a finding.

        Skips trivially short evidence summaries and UNANSWERED
        findings. Uses LLM to distil case-agnostic knowledge
        before storing. Returns True if a new entry was written
        to the database.

        Args:
            sub_question (str): The forensic sub-question that
                was investigated.
            finding (SubQuestionFinding): The SubQuestionFinding
                to learn from.
            platform (str): Detected OS platform.
            discovered_entities (list[EntityRef] | None):
                Canonical ``EntityRef`` list from the current
                investigation. Extracted memory entries whose
                artifact name, description, or query contain any
                alias (canonical or raw form) of these entities
                are rejected to prevent case-specific data from
                leaking into cross-case memory.

        Returns:
            True if a new memory entry was stored, False
            otherwise.
        """
        if finding.status not in (
            FindingStatus.ANSWERED, FindingStatus.PARTIAL
        ):
            return False

        if (
            len(finding.evidence_summary)
            < artifact_store._MIN_EVIDENCE_LENGTH
        ):
            return False

        if self._conn is None:
            return False

        if self._already_well_covered(sub_question, platform):
            logger.debug(
                'Memory learning skipped for %r: '
                'sufficient existing coverage.',
                sub_question[:60],
            )
            return False

        try:
            with self._use_lm():
                result = self._extract_module(
                    sub_question=sub_question,
                    evidence_summary=(
                        finding.evidence_summary[:600]
                    ),
                    platform=platform,
                )
        except (
            ValueError,
            AttributeError,
            RuntimeError,
        ) as exception:
            logger.warning(
                'ExtractForensicLearning LLM call '
                'failed: %s',
                exception,
            )
            return False

        if not result.is_novel:
            return False

        entry = result.memory_entry
        if not entry.artifact_name or not entry.description:
            return False

        if artifact_store._PII_PATTERN.search(entry.description):
            logger.warning(
                'Memory learning for %r rejected: '
                'PII detected in description.',
                sub_question[:60],
            )
            return False

        if discovered_entities:
            combined = ' '.join(
                (
                    entry.artifact_name,
                    entry.description,
                    entry.opensearch_query or '',
                )
            ).lower()
            for ref in discovered_entities:
                for form in ref.all_forms():
                    if not form:
                        continue
                    needle = form.strip().lower()
                    if len(needle) < 3:
                        continue
                    if needle in combined:
                        logger.warning(
                            'Memory learning for %r '
                            'rejected: case-specific '
                            'entity %r leaked into '
                            'extracted knowledge.',
                            sub_question[:60], form,
                        )
                        return False

        return self._store_memory(entry, source='learned')

    def _load_or_init_db(self) -> None:
        """Open or create the memory database and seed builtins."""
        db_path = self._db_path
        try:
            self._conn = sqlite3.connect(db_path)
            self._conn.row_factory = sqlite3.Row
            artifact_store.init_db(self._conn)
            query_memory.init_db(self._conn)
            feedback_memory.init_db(self._conn)
            meta_learning.init_db(self._conn)
            # v4 Phase 9.10: learned extraction patterns.
            from ghost_investigator.memory import (
                extraction_patterns,
            )
            extraction_patterns.init_db(self._conn)
            self._conn.commit()
            count = self._conn.execute(
                'SELECT COUNT(*) FROM forensic_memories'
            ).fetchone()[0]
            logger.info(
                'Forensic memory database: '
                '%d entries at %s',
                count,
                db_path,
            )
        except sqlite3.DatabaseError as exception:
            logger.warning(
                'Failed to open forensic memory database '
                'at %s: %s',
                db_path,
                exception,
            )
            self._conn = None

    def _migrate_schema(self) -> None:
        """Forward to ``artifact_store.migrate_schema``."""
        artifact_store.migrate_schema(self._conn)

    def _seed_builtins(self) -> None:
        """Forward to ``artifact_store.seed_builtins``."""
        artifact_store.seed_builtins(self._conn)

    def _search_memories(
        self,
        keyword: str,
        platform: str,
        limit: int = 10,
    ) -> list[dict]:
        """Forward to ``artifact_store.search_memories``."""
        return artifact_store.search_memories(
            self._conn, keyword, platform, limit,
        )

    def _store_memory(
        self, entry: 'ForensicMemoryEntry', source: str
    ) -> bool:
        """Forward to ``artifact_store.store_memory``."""
        return artifact_store.store_memory(
            self._conn, entry, source,
        )

    def _already_well_covered(
        self, sub_question: str, platform: str
    ) -> bool:
        """Forward to ``artifact_store.already_well_covered``."""
        return artifact_store.already_well_covered(
            self._conn, sub_question, platform,
        )

    def _bump_consulted(
        self, artifact_names: list[str]
    ) -> None:
        """Forward to ``artifact_store.bump_consulted``."""
        artifact_store.bump_consulted(
            self._conn, artifact_names,
        )

    def _extract_keywords(self, text: str) -> list[str]:
        """Forward to ``artifact_store.extract_keywords``."""
        return artifact_store.extract_keywords(text)

    @staticmethod
    def _schema_signature(
        schema_data_types: list[str],
    ) -> str:
        """Forward to ``memory.schema_signature``."""
        return schema_signature(schema_data_types)

    def _format_recall(self, memories: list[dict]) -> str:
        """Forward to ``artifact_store.format_recall``."""
        return artifact_store.format_recall(memories)

    def record_query_outcome(
        self,
        query_string: str,
        template_name: str,
        schema_data_types: list[str],
        result_count: int,
        was_relevant: bool,
        tactic_id: str = '',
    ) -> None:
        """Forward to ``query_memory.record_query_outcome``."""
        query_memory.record_query_outcome(
            self._conn,
            query_string,
            template_name,
            schema_data_types,
            result_count,
            was_relevant,
            tactic_id,
        )

    def get_template_success_rates(
        self,
        schema_data_types: list[str],
    ) -> dict[str, float]:
        """Forward to ``query_memory.get_template_success_rates``."""
        return query_memory.get_template_success_rates(
            self._conn, schema_data_types,
        )

    def record_decomposition_outcome(
        self,
        question: str,
        tactic_ids: list[str],
        sub_questions: list[str],
        finding_statuses: list[str],
        overall_confidence: float,
        schema_data_types: list[str],
    ) -> None:
        """Forward to ``meta_learning.record_decomposition_outcome``."""
        meta_learning.record_decomposition_outcome(
            self._conn,
            question,
            tactic_ids,
            sub_questions,
            finding_statuses,
            overall_confidence,
            schema_data_types,
        )

    def get_similar_decompositions(
        self,
        tactic_ids: list[str],
        limit: int = 3,
    ) -> list[dict]:
        """Forward to ``meta_learning.get_similar_decompositions``."""
        return meta_learning.get_similar_decompositions(
            self._conn, tactic_ids, limit,
        )

    def record_finding_annotation(
        self,
        sub_question: str,
        query_string: str,
        annotation: str,
        evidence_pattern: str = '',
        schema_data_types: list[str] | None = None,
    ) -> None:
        """Forward to ``feedback_memory.record_finding_annotation``."""
        feedback_memory.record_finding_annotation(
            self._conn,
            sub_question,
            query_string,
            annotation,
            evidence_pattern,
            schema_data_types,
        )

    def get_false_positive_patterns(
        self,
        question: str,
        schema_data_types: list[str],
    ) -> str:
        """Forward to ``feedback_memory.get_false_positive_patterns``."""
        return feedback_memory.get_false_positive_patterns(
            self._conn, question, schema_data_types,
        )

    def record_data_source_effectiveness(
        self,
        tactic_id: str,
        data_type: str,
        finding_status: str,
        confidence: float,
    ) -> None:
        """Forward to ``query_memory.record_data_source_effectiveness``."""
        query_memory.record_data_source_effectiveness(
            self._conn,
            tactic_id,
            data_type,
            finding_status,
            confidence,
        )

    def get_effective_data_sources(
        self,
        tactic_id: str,
    ) -> list[tuple[str, float]]:
        """Forward to ``query_memory.get_effective_data_sources``."""
        return query_memory.get_effective_data_sources(
            self._conn, tactic_id,
        )

    def record_investigation_profile(
        self,
        tactic_ids: list[str],
        entity_types_found: list[str],
        key_findings_summary: str,
        techniques_confirmed: list[str],
        schema_data_types: list[str],
    ) -> None:
        """Forward to ``meta_learning.record_investigation_profile``."""
        meta_learning.record_investigation_profile(
            self._conn,
            tactic_ids,
            entity_types_found,
            key_findings_summary,
            techniques_confirmed,
            schema_data_types,
        )

    def get_similar_profiles(
        self,
        tactic_ids: list[str],
        limit: int = 3,
    ) -> list[dict]:
        """Forward to ``meta_learning.get_similar_profiles``."""
        return meta_learning.get_similar_profiles(
            self._conn, tactic_ids, limit,
        )

    def record_extraction_success(
        self,
        *,
        artefact_profile: str,
        question_keywords: str,
        worker: str,
        pattern: str,
    ) -> bool:
        """v4 Phase 9.10: record a successful Phase 8 extraction.

        Forwards to ``extraction_patterns.record``. Best-effort:
        never raises, returns False on any failure so an extraction
        win never depends on memory writes succeeding.
        """
        from ghost_investigator.memory import (
            extraction_patterns,
        )
        return extraction_patterns.record(
            self._conn,
            artefact_profile=artefact_profile,
            question_keywords=question_keywords,
            worker=worker,
            pattern=pattern,
        )

    def recall_extraction_patterns(
        self,
        *,
        artefact_profile: str,
        question_keywords: str,
        limit: int = 5,
    ) -> list[dict]:
        """v4 Phase 9.10: recall learned extraction patterns.

        Forwards to ``extraction_patterns.recall``. Empty list on
        any failure; callers fall back to YAML hints only.
        """
        from ghost_investigator.memory import (
            extraction_patterns,
        )
        return extraction_patterns.recall(
            self._conn,
            artefact_profile=artefact_profile,
            question_keywords=question_keywords,
            limit=limit,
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

    def __enter__(self) -> 'MemoryAgent':
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()


AgentManager.register_agent(MemoryAgent)
