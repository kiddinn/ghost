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
"""EvidencePersister: two-phase tag/view persistence for query results.

Materialises the deferred persistence work for query results
returned by ``QueryExecutor.execute_query_raw``.  Holds the
in-memory caches that feed the story builder
(``_saved_views``, ``_raw_events_by_view``).

``PendingEvidence`` lives here because it is the data carrier
between ``QueryExecutor.execute_query_raw`` and
``EvidencePersister.save_evidence`` -- both phases of the
two-phase API.
"""

import collections.abc
import logging
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

import pandas as pd

from timesketch_api_client import search as ts_search
from ghost_investigator.backends import base
from ghost_investigator.sigs.common_models import (
    EvidenceRef,
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
)
from ghost_investigator.backends.opensearch.ts.client import TimesketchClient

if TYPE_CHECKING:
    from ghost_investigator.backends.opensearch.ts.query_executor import (
        QueryExecutor,
    )

logger = logging.getLogger(
    'ghost_investigator.backends.opensearch.ts.evidence'
)

_TAG_CRUCIAL = 'ai-inv-crucial'


@dataclass
class PendingEvidence:
    """Deferred evidence persistence handle for a query result.

    Carries everything ``save_evidence`` needs to tag events,
    save a view, and update the cache manifest.  When
    ``cached_ref`` is set, the data came from a previous cache
    entry and ``save_evidence`` returns it unchanged.
    """

    query_spec: QuerySpec
    sub_question: str
    tag: str
    view_name: str
    event_count: int
    cache_key: str
    cache_name: str
    raw_events: list[dict] = field(default_factory=list)
    search_obj: ts_search.Search | None = None
    cached_ref: EvidenceRef | None = None

    def event_rows(self) -> list[tuple[base.EventRef, dict]]:
        """``(EventRef, fields)`` for each returned event."""
        rows = []
        for event in self.raw_events:
            if not isinstance(event, dict) or not event.get('_id'):
                continue
            ref = base.EventRef(
                str(event.get('_index') or ''), str(event['_id']),
            )
            rows.append((ref, dict(event.get('_source') or {})))
        return rows


class EvidencePersister:
    """Materialises ``PendingEvidence`` into tags, views, manifest."""

    def __init__(
        self,
        client: TimesketchClient,
        query_executor: 'QueryExecutor',
    ):
        """Initialise with shared client + executor.

        Args:
            client (TimesketchClient): Sketch handle and cache
                infrastructure.
            query_executor (QueryExecutor): Used by
                ``execute_query_with_evidence`` to compose the
                two-phase API into a one-shot call.
        """
        self._client = client
        self._executor = query_executor
        self._saved_views: dict[str, ts_search.Search] = {}
        self._raw_events_by_view: dict[
            str, list[dict]
        ] = {}

    def save_evidence(
        self,
        pending: PendingEvidence,
        save_view: bool = True,
    ) -> EvidenceRef:
        """Persist tags, view, and cache manifest for a query.

        Materialises the deferred persistence work for a query
        previously run via ``QueryExecutor.execute_query_raw``.
        When ``save_view`` is False, the events are not tagged
        and no view is saved -- the returned ``EvidenceRef``
        carries an empty ``view_name`` so the story builder
        skips it.

        Args:
            pending (PendingEvidence): Handle returned by
                ``execute_query_raw``.
            save_view (bool): When False, suppress labelling and
                view persistence (used for irrelevant findings).

        Returns:
            EvidenceRef pointing at the saved evidence.
        """
        if pending.cached_ref is not None:
            return pending.cached_ref

        client = self._client
        view_name = pending.view_name
        if pending.event_count <= 0:
            logger.info(
                'No results for %r -- skipping'
                ' view save and tagging.',
                pending.sub_question[:60],
            )
            view_name = ''
        elif not save_view:
            logger.info(
                'Skipping view save for %r:'
                ' finding gated as not relevant.',
                pending.sub_question[:60],
            )
            view_name = ''
        elif (
            pending.query_spec.query_type
            == QueryType.SEARCH
        ):
            if pending.raw_events:
                tag = pending.tag
                if self._too_many_to_tag(pending.raw_events):
                    # A broad result set is context, not evidence:
                    # keep the view on the query, tag nothing.
                    tag = None
                else:
                    self._tag_events(pending.raw_events, tag)
                    self._raw_events_by_view[
                        pending.view_name
                    ] = pending.raw_events
                view_name = self._save_view(
                    view_name,
                    pending.query_spec,
                    pending.search_obj,
                    tag=tag,
                )
        else:
            self._save_view(
                view_name, pending.query_spec,
            )

        query_description = (
            pending.query_spec.rationale[:300]
        )

        if client._cache_dir is not None:
            client._manifest[pending.cache_key] = {
                'sub_question': pending.sub_question,
                'file': pending.cache_name,
                'view_name': view_name,
                'tag': pending.tag,
                'event_count': pending.event_count,
                'query_description': query_description,
            }
            client._save_manifest()

        return EvidenceRef(
            view_name=view_name,
            tag=pending.tag,
            event_count=pending.event_count,
            query_description=query_description,
        )

    def execute_query_with_evidence(
        self, query_spec: QuerySpec, sub_question: str,
    ) -> tuple[pd.DataFrame, EvidenceRef]:
        """Execute a query and immediately persist evidence.

        Convenience wrapper that runs
        ``QueryExecutor.execute_query_raw`` followed by
        ``save_evidence`` with persistence enabled.  Prefer the
        two-phase API when callers need to gate view
        persistence on relevance validation.

        Args:
            query_spec (QuerySpec): Query specification.
            sub_question (str): Sub-question being investigated.

        Returns:
            Tuple of (result DataFrame, EvidenceRef).
        """
        result_df, pending = self._executor.execute_query_raw(
            query_spec, sub_question,
        )
        evidence_ref = self.save_evidence(pending)
        return result_df, evidence_ref

    def save_view(
        self,
        name: str,
        query_spec: QuerySpec,
        search: ts_search.Search | None = None,
    ) -> str:
        """Save a search as a named view.

        Args:
            name: Desired view name.
            query_spec: Query specification to save.
            search: Optional Search instance to reuse.

        Returns:
            The actual view name used.
        """
        return self._save_view(name, query_spec, search)

    def tag_crucial_events(
        self, finding: object
    ) -> None:
        """Apply the 'ai-inv-crucial' tag to crucial events.

        Uses the raw events cached at query time rather than
        reaching into private attributes of the Search object,
        which may be stale after ``.save()``.

        Args:
            finding (object): A SubQuestionFinding whose events
                should be marked crucial.
        """
        if not self._client._save_artifacts:
            return
        for ref in finding.evidence_refs:
            if ref.event_count <= 0:
                continue
            raw_events = self._raw_events_by_view.pop(
                ref.view_name, None
            )
            if not raw_events:
                logger.debug(
                    'No cached raw events for %r'
                    ' -- skipping crucial tag.',
                    ref.view_name,
                )
                continue
            self._tag_events(raw_events, _TAG_CRUCIAL)
            logger.info(
                'Tagged %d crucial events from %r.',
                len(raw_events),
                ref.view_name,
            )

    def _too_many_to_tag(self, events: list[dict]) -> bool:
        """Return True when ``events`` exceeds the per-query tag cap.

        Tagging every hit of a broad query buries the real evidence
        among hundreds of tagged events. Above the cap the events
        are left untagged; the saved view still shows them.
        """
        cap = self._client._max_tagged_events
        if cap <= 0 or len(events) <= cap:
            return False
        logger.info(
            'Not tagging %d events: over the per-query cap of %d.',
            len(events), cap,
        )
        return True

    def get_saved_view(
        self, view_name: str,
    ) -> ts_search.Search | None:
        """Return the Search instance for a previously-saved view.

        Used by the story builder (``SketchMutator``) to attach
        saved-search blocks under each finding.

        Args:
            view_name: View name as recorded by ``_save_view``.

        Returns:
            The cached ``ts_search.Search`` instance or None if
            no view by that name was saved.
        """
        return self._saved_views.get(view_name)

    def _batch_annotate(
        self,
        events: list[dict],
        api_fn: collections.abc.Callable,
        description: str,
    ) -> None:
        """Apply an annotation to events in batches.

        Args:
            events: Raw event dicts with '_id' and '_index'.
            api_fn: Callable that takes a single batch list.
            description: Human-readable verb for log messages
                (e.g. 'tag' or 'label').
        """
        client = self._client
        if not client._save_artifacts:
            return
        for i in range(
            0, len(events), client._tag_batch_size
        ):
            batch = events[
                i : i + client._tag_batch_size
            ]
            try:
                api_fn(batch)
            except (
                ValueError,
                RuntimeError,
            ) as exception:
                logger.warning(
                    'Failed to %s %d events: %s',
                    description,
                    len(batch),
                    exception,
                )

    def _tag_events(
        self, events: list[dict], tag: str
    ) -> None:
        """Apply a tag to events via the tagging API.

        Tags are stored in the event's ``tag`` field and are
        searchable via ``tag:<name>`` in the query bar.
        """
        sketch = self._client.sketch
        self._batch_annotate(
            events,
            lambda batch: sketch.tag_events(
                events=batch, tags=[tag]
            ),
            'tag {0!r}'.format(tag),
        )

    def _save_view(
        self,
        name: str,
        query_spec: QuerySpec,
        search: ts_search.Search | None = None,
        tag: str | None = None,
    ) -> str:
        """Save a search as a named view in Timesketch.

        Reuses an existing Search instance when provided so a
        second API call is not needed. Falls back to creating a
        new object when search is None.

        Args:
            name (str): Desired view name.
            query_spec (QuerySpec): Query specification to save.
            search (ts_search.Search | None): Optional
                already-executed Search instance to reuse.
            tag (str | None): When provided, the saved view's
                ``query_string`` is rewritten to
                ``tag:"<tag>"``.  The original query frequently
                comes back from the LLM as a long, unscoped
                phrase that Timesketch's UI rejects with "query
                too complex" when the analyst opens the saved
                view.  Since execution already tagged the
                matching events, a tag-scoped view always opens
                cleanly, shows exactly the cited evidence, and
                does not depend on the LLM producing
                UI-friendly query syntax.  The original query
                is preserved in the view's ``description``.

        Returns:
            The actual view name used (may be truncated).
        """
        if not self._client._save_artifacts:
            return name[:255]
        view_name = name[:255]
        try:
            tag_query = (
                'tag:"{0:s}"'.format(tag) if tag else None
            )
            if search is None:
                search = ts_search.Search(
                    sketch=self._client.sketch
                )
                if tag_query is not None:
                    search.query_string = tag_query
                elif query_spec.query_string:
                    search.query_string = (
                        query_spec.query_string
                    )
                else:
                    search.query_string = '*'
                fields = query_spec.return_fields
                search.return_fields = (
                    ','.join(fields)
                    if fields
                    else '*'
                )
            elif tag_query is not None:
                # Reuse the executed Search object but
                # overwrite its query so the persisted view is
                # the simple tag-scoped form, not the
                # potentially-too-complex original.
                search.query_string = tag_query
                search.query_dsl = ''
            search.name = view_name
            description_parts: list[str] = []
            if query_spec.rationale:
                description_parts.append(
                    query_spec.rationale[:400]
                )
            if (
                tag_query is not None
                and query_spec.query_string
            ):
                description_parts.append(
                    'Original query: {0:s}'.format(
                        query_spec.query_string[:400],
                    )
                )
            search.description = '\n\n'.join(
                description_parts
            )[:500]
            search.save()
            self._saved_views[view_name] = search
            logger.info(
                'Saved view: %r (query=%r)',
                view_name,
                search.query_string,
            )
        except (
            ValueError,
            RuntimeError,
        ) as exception:
            logger.warning(
                'Failed to save view %r: %s',
                view_name,
                exception,
            )
        return view_name
