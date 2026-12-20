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
"""Timesketch API client-based data access tools.

All communication with Timesketch goes through the
timesketch_api_client. No direct OpenSearch or database access is
performed here.
"""

import datetime
import logging
from pathlib import Path

import pandas as pd

from timesketch_api_client import search as ts_search
from timesketch_api_client import sketch as ts_sketch
from ghost_investigator.time_window import (  # noqa: F401 -- re-export
    fetch_time_window,
    window_bounds,
)
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.sigs.common_models import (
    EvidenceRef,
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
)
from ghost_investigator.backends.opensearch.ts.client import TimesketchClient
from ghost_investigator.backends.opensearch.ts.evidence import (
    EvidencePersister,
    PendingEvidence,
)
from ghost_investigator.backends.opensearch.ts.mutator import SketchMutator
from ghost_investigator.backends.opensearch.ts.query_executor import (
    QueryExecutor,
)
from ghost_investigator.backends.opensearch.ts.schema import SchemaDiscovery

logger = logging.getLogger(
    'ghost_investigator.backends.opensearch.tools'
)

_TAG_MAX_EVENTS_PER_BATCH_DEFAULT = 500
_TIMESKETCH_RESULTS_LIMIT_DEFAULT = 10_000
_SEARCH_MAX_DEPTH_DEFAULT = 4

# Re-exported for backwards compatibility with existing imports
# (`from ghost_investigator.backends.opensearch.tools import
# PendingEvidence`).
__all__ = [
    'PendingEvidence', 'TimesketchTools',
    'fetch_time_window', 'window_bounds',
]


class TimesketchTools(TimesketchClient):
    """Wraps Timesketch API client operations for Investigator agents.

    Composes the narrow ``ts/`` collaborators
    (``SchemaDiscovery``, ``QueryExecutor``, ``EvidencePersister``,
    ``SketchMutator``) into a single façade.  No LLM tokens are
    consumed by this class.
    """

    def __init__(
        self,
        config: InvestigatorConfig,
        sketch: ts_sketch.Sketch,
        cache_dir: Path | None = None,
        save_artifacts: bool = True,
    ):
        """Initialise with configuration and a sketch handle.

        Args:
            config (InvestigatorConfig): Top-level investigator
                configuration.
            sketch (ts_sketch.Sketch): A timesketch_api_client
                sketch instance.
            cache_dir (Path | None): Directory where raw API
                results are written for post-session analysis.
                Cleaned up by the pipeline on exit.
            save_artifacts (bool): Whether to persist views,
                labels, and stories to Timesketch. When False,
                queries still execute and return data but
                nothing is written to the sketch.
        """
        super().__init__(
            config, sketch, cache_dir, save_artifacts,
        )
        self._schema = SchemaDiscovery(client=self)
        self._executor = QueryExecutor(client=self)
        self._evidence = EvidencePersister(
            client=self, query_executor=self._executor,
        )
        self._mutator = SketchMutator(
            client=self, evidence_persister=self._evidence,
        )

    def execute_search_raw(
        self,
        query_spec: QuerySpec,
        start_dt: str | None = None,
        end_dt: str | None = None,
        depth: int = 0,
    ) -> tuple[
        pd.DataFrame,
        list[dict],
        ts_search.Search | None,
    ]:
        """Delegate to ``QueryExecutor.execute_search_raw``."""
        return self._executor.execute_search_raw(
            query_spec, start_dt, end_dt, depth,
        )

    def label_events(
        self, events: list[dict], label: str,
    ) -> None:
        """Delegate to ``SketchMutator.label_events``."""
        self._mutator.label_events(events, label)

    def save_view(
        self,
        name: str,
        query_spec: QuerySpec,
        search: ts_search.Search | None = None,
    ) -> str:
        """Delegate to ``EvidencePersister.save_view``."""
        return self._evidence.save_view(
            name, query_spec, search,
        )

    def discover_fields(self) -> dict:
        """Delegate to ``SchemaDiscovery.discover_fields``."""
        return self._schema.discover_fields()

    def discover_fields_basic(self) -> dict:
        """Delegate to ``SchemaDiscovery.discover_fields_basic``."""
        return self._schema.discover_fields_basic()

    def discover_field_samples(
        self, field_names: list[str],
    ) -> dict[str, dict]:
        """Delegate to ``SchemaDiscovery.discover_field_samples``."""
        return self._schema.discover_field_samples(
            field_names,
        )

    def execute_query_raw(
        self, query_spec: QuerySpec, sub_question: str,
    ) -> tuple[pd.DataFrame, PendingEvidence]:
        """Delegate to ``QueryExecutor.execute_query_raw``."""
        return self._executor.execute_query_raw(
            query_spec, sub_question,
        )

    def fetch_time_window(
        self,
        center: str,
        before_minutes: int,
        after_minutes: int,
        query: str = '*',
        return_fields: list[str] | None = None,
    ) -> pd.DataFrame:
        """Fetch every event in a window around an anchor time.

        Convenience method delegating to the module-level
        :func:`fetch_time_window`; see it for details.
        """
        return fetch_time_window(
            self, center, before_minutes, after_minutes,
            query, return_fields,
        )

    def save_evidence(
        self,
        pending: PendingEvidence,
        save_view: bool = True,
    ) -> EvidenceRef:
        """Delegate to ``EvidencePersister.save_evidence``."""
        return self._evidence.save_evidence(
            pending, save_view=save_view,
        )

    def execute_query_with_evidence(
        self, query_spec: QuerySpec, sub_question: str,
    ) -> tuple[pd.DataFrame, EvidenceRef]:
        """Delegate to ``EvidencePersister.execute_query_with_evidence``."""
        return self._evidence.execute_query_with_evidence(
            query_spec, sub_question,
        )

    def execute_query(
        self, query_spec: QuerySpec
    ) -> pd.DataFrame:
        """Delegate to ``QueryExecutor.execute_query``."""
        return self._executor.execute_query(query_spec)

    def tag_crucial_events(
        self, finding: object
    ) -> None:
        """Delegate to ``EvidencePersister.tag_crucial_events``."""
        self._evidence.tag_crucial_events(finding)

    def save_story(
        self, title: str, result: object
    ) -> None:
        """Delegate to ``SketchMutator.save_story``."""
        self._mutator.save_story(title, result)

    def save_attribute(
        self, name: str, value: str
    ) -> None:
        """Delegate to ``SketchMutator.save_attribute``."""
        self._mutator.save_attribute(name, value)
