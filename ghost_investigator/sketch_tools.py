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
"""Sketch access for the investigation loop, on any ``SearchBackend``.

``SketchTools`` is what agents and graph nodes hold. It runs a
``QuerySpec`` against the backend, keeps per-investigation dedup and
the on-disk session cache, and turns results into evidence (tags,
saved views or links). Nothing here knows which datastore or query
language is underneath.

Result frames keep Ghost's column convention whatever the backend:
event fields as columns plus ``_id`` (event id) and ``_index`` (the
event's collection, e.g. its timeline), so callers can cite events.
Aggregation frames have ``key`` and ``count`` columns.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import logging
import re
from pathlib import Path

import pandas as pd

from ghost_investigator.backends import base
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.sigs.common_models import EvidenceRef, QueryType
from ghost_investigator.sigs.query import QuerySpec

logger = logging.getLogger(__name__)

TAG_PREFIX = 'ai-inv'
TAG_CRUCIAL = 'ai-inv-crucial'
ID_COLUMN = '_id'
COLLECTION_COLUMN = '_index'

EventRow = tuple[base.EventRef, dict]


@dataclasses.dataclass
class PendingEvidence:
    """A query result whose evidence has not been written yet.

    ``save_evidence`` turns it into tags and a view (or link), so the
    caller can first decide whether the result is relevant. When
    ``cached_ref`` is set the result came from an earlier session's
    cache and ``save_evidence`` returns that ref unchanged.
    """

    query_spec: QuerySpec
    sub_question: str
    tag: str
    view_name: str
    event_count: int
    cache_key: str
    cache_name: str
    events: list[EventRow] = dataclasses.field(default_factory=list)
    cached_ref: EvidenceRef | None = None

    def event_rows(self) -> list[EventRow]:
        """``(EventRef, fields)`` for each returned event."""
        return list(self.events)


@dataclasses.dataclass
class _SeenResult:
    """A result kept for reuse within one investigation."""

    frame: pd.DataFrame
    event_count: int
    cache_name: str
    events: list[EventRow]


def make_tag(text: str) -> str:
    """A short, stable tag derived from ``text``.

    Args:
        text: Source text, e.g. a sub-question.

    Returns:
        Tag like ``ai-inv-lateral-movement-ab1c2d``.
    """
    slug = re.sub(r'[^a-z0-9]+', '-', text.lower())[:24].strip('-')
    suffix = hashlib.md5(text.encode()).hexdigest()[:6]
    return '{0:s}-{1:s}-{2:s}'.format(TAG_PREFIX, slug, suffix)


def frame_with_refs(
    frame: pd.DataFrame, refs: list[base.EventRef],
) -> pd.DataFrame:
    """Add ``_id``/``_index`` columns from ``refs`` to ``frame``."""
    frame = frame.reset_index(drop=True).copy()
    if not refs or len(refs) != len(frame):
        return frame
    frame[ID_COLUMN] = [r.event_id for r in refs]
    frame[COLLECTION_COLUMN] = [r.collection for r in refs]
    return frame


def refs_from_rows(rows: list[dict]) -> list[base.EventRef]:
    """``EventRef``s for rows carrying ``_id`` (and ``_index``)."""
    refs = []
    for row in rows:
        if not isinstance(row, dict) or not row.get(ID_COLUMN):
            continue
        refs.append(base.EventRef(
            str(row.get(COLLECTION_COLUMN) or ''), str(row[ID_COLUMN]),
        ))
    return refs


class SketchTools:
    """Runs queries and writes evidence through a ``SearchBackend``."""

    def __init__(
        self,
        backend: base.SearchBackend,
        config: InvestigatorConfig,
        cache_dir: Path | None = None,
        save_artifacts: bool = True,
    ):
        """Initialise.

        Args:
            backend: The sketch's backend.
            config: Investigator configuration.
            cache_dir: Session cache for raw results, or None.
            save_artifacts: When False, queries run but nothing is
                written to the sketch (tags, views, stories).
        """
        self._backend = backend
        self._config = config
        inv = config.investigation
        self._max_tagged_events = inv.max_tagged_events_per_query
        self._results_limit = inv.results_limit
        self._cache_dir = cache_dir
        self._save_artifacts = save_artifacts
        self._seen: dict[str, _SeenResult] = {}
        self._events_by_view: dict[str, list[EventRow]] = {}
        self._query_idx = 0
        self._unsupported_noted: set[str] = set()
        self.queries_deduplicated = 0
        self._manifest: dict = {}
        self._manifest_path = (
            cache_dir / 'query_manifest.json' if cache_dir else None
        )
        if self._manifest_path and self._manifest_path.exists():
            try:
                self._manifest = json.loads(
                    self._manifest_path.read_text(encoding='utf-8'),
                )
            except (OSError, json.JSONDecodeError) as exception:
                logger.debug('Cache manifest unreadable: %s', exception)

    # -- properties ---------------------------------------------------

    @property
    def backend(self) -> base.SearchBackend:
        """The backend queries run on."""
        return self._backend

    @property
    def dialect(self) -> base.QueryDialect:
        """The backend's query dialect."""
        return self._backend.dialect

    @property
    def cache_dir(self) -> Path | None:
        """The session cache directory, or None."""
        return self._cache_dir

    @property
    def save_artifacts(self) -> bool:
        """Whether evidence is written back to the sketch."""
        return self._save_artifacts

    # -- schema -------------------------------------------------------

    def discover_fields(self) -> dict:
        """Fields, event count, time range and data sources.

        Cached in the session directory as ``field_stats.json``.

        Returns:
            Dict with ``total_events``, ``time_range`` (``min``,
            ``max``), ``fields`` (``name``, ``type``,
            ``cardinality``, ``sample_values``) and ``data_sources``.
        """
        cached = self._read_json('field_stats.json')
        if cached is not None:
            return cached
        schema = self._backend.describe_schema()
        self._write_json('field_stats.json', schema)
        return schema

    # -- queries ------------------------------------------------------

    def search_events(
        self, query_spec: QuerySpec,
    ) -> tuple[pd.DataFrame, list[EventRow]]:
        """Run a search spec.

        Returns:
            The result frame (with ``_id``/``_index``) and one
            ``(EventRef, fields)`` per event.

        Raises:
            RuntimeError: When the backend rejects the query's
                syntax, so the caller can ask for a rewrite.
        """
        try:
            result = self._backend.search(
                query_spec.query_string or '',
                time_window=base.TimeWindow.parse(query_spec.time_window),
                return_fields=list(query_spec.return_fields) or None,
                limit=self._results_limit,
            )
        except Exception as exception:  # pylint: disable=broad-except
            kind = self.dialect.classify_error(exception)
            if kind == base.QueryErrorKind.SYNTAX:
                raise RuntimeError('Query syntax error: {0:s}'.format(
                    self.dialect.describe_error(exception),
                )) from exception
            logger.warning('Search query failed: %s', exception)
            return pd.DataFrame(), []
        frame = frame_with_refs(result.frame, result.refs)
        rows = [
            (ref, record) for ref, record in zip(
                result.refs, result.frame.to_dict('records'),
            )
        ]
        return frame, rows

    def aggregate(self, query_spec: QuerySpec) -> pd.DataFrame:
        """Run an aggregation spec.

        Returns:
            One row per bucket with ``key`` and ``count`` (a
            composite's ``key`` is a dict of its fields), or an empty
            frame when the request is incomplete or fails.
        """
        spec = query_spec.aggregation_spec()
        kind = base.AggregationKind(spec.kind)
        try:
            frame = self._backend.aggregate(spec)
        except ValueError as exception:
            logger.warning('Aggregation request is incomplete: %s',
                           exception)
            return pd.DataFrame()
        except Exception as exception:  # pylint: disable=broad-except
            if (self.dialect.classify_error(exception)
                    == base.QueryErrorKind.SYNTAX):
                raise RuntimeError('Query syntax error: {0:s}'.format(
                    self.dialect.describe_error(exception),
                )) from exception
            logger.warning('Aggregation failed: %s', exception)
            return pd.DataFrame()
        return _keyed_frame(kind, spec, frame)

    def execute_query(self, query_spec: QuerySpec) -> pd.DataFrame:
        """Run a spec of any type and return its frame."""
        if query_spec.query_type == QueryType.SEARCH:
            return self.search_events(query_spec)[0]
        return self.aggregate(query_spec)

    def execute_query_raw(
        self, query_spec: QuerySpec, sub_question: str,
    ) -> tuple[pd.DataFrame, PendingEvidence]:
        """Run a spec without writing evidence yet.

        An identical spec already run in this investigation is
        answered from memory; one run in an earlier session with the
        same cache directory is answered from its CSV.

        Args:
            query_spec: The spec from the query writer.
            sub_question: The sub-question it answers.

        Returns:
            The result frame and a ``PendingEvidence`` to pass to
            ``save_evidence``.
        """
        tag = make_tag(sub_question)
        view_name = 'AI: {0:s}'.format(sub_question[:80])
        cache_key = self.cache_key(query_spec)
        pending = _pending_builder(
            query_spec, sub_question, tag, view_name, cache_key,
        )

        seen = self._seen.get(cache_key)
        if seen is not None:
            self.queries_deduplicated += 1
            logger.info(
                'Identical query already run in this investigation; '
                'reusing its %d results for %r.',
                seen.event_count, sub_question[:80],
            )
            return seen.frame.copy(), pending(
                event_count=seen.event_count, cache_name=seen.cache_name,
                events=list(seen.events),
            )

        cached = self._from_disk_cache(cache_key)
        if cached is not None:
            frame, entry, ref = cached
            return frame, pending(
                view_name=ref.view_name, event_count=ref.event_count,
                cache_name=entry['file'], cached_ref=ref,
            )

        events: list[EventRow] = []
        if query_spec.query_type == QueryType.SEARCH:
            frame, events = self.search_events(query_spec)
            event_count = len(events)
        else:
            frame = self.aggregate(query_spec)
            if not frame.empty and 'count' in frame.columns:
                event_count = int(frame['count'].sum())
            else:
                event_count = len(frame)

        self._query_idx += 1
        slug = re.sub(r'[^a-z0-9]+', '_', sub_question.lower())
        cache_name = 'query_{0:03d}_{1:s}_{2:s}.csv'.format(
            self._query_idx, query_spec.query_type.value,
            slug[:40].strip('_'),
        )
        self._write_csv(cache_name, frame)
        self._seen[cache_key] = _SeenResult(
            frame=frame.copy(), event_count=event_count,
            cache_name=cache_name, events=events,
        )
        return frame, pending(
            event_count=event_count, cache_name=cache_name, events=events,
        )

    def fetch_time_window(
        self,
        center: str,
        before_minutes: int,
        after_minutes: int,
        query: str = '*',
        return_fields: list[str] | None = None,
    ) -> pd.DataFrame:
        """Every event in a window around an anchor time."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator import time_window
        return time_window.fetch_time_window(
            self, center, before_minutes, after_minutes, query,
            return_fields,
        )

    # -- evidence -----------------------------------------------------

    def save_evidence(
        self, pending: PendingEvidence, save_view: bool = True,
    ) -> EvidenceRef:
        """Tag a result's events and save a view (or link) for it.

        Args:
            pending: From ``execute_query_raw``.
            save_view: False for results judged irrelevant: nothing is
                tagged and the ref's ``view_name`` is empty.

        Returns:
            The evidence reference for the finding.
        """
        if pending.cached_ref is not None:
            return pending.cached_ref

        view_name = pending.view_name
        if pending.event_count <= 0:
            logger.info('No results for %r; nothing to save.',
                        pending.sub_question[:60])
            view_name = ''
        elif not save_view:
            logger.info('Not saving %r: finding gated as not relevant.',
                        pending.sub_question[:60])
            view_name = ''
        elif pending.query_spec.query_type == QueryType.SEARCH:
            if pending.events:
                if self._too_many_to_tag(len(pending.events)):
                    # A broad result is context, not evidence: keep
                    # the view on the query, tag nothing.
                    pass
                else:
                    self.tag_events(
                        [ref for ref, _ in pending.events], pending.tag,
                    )
                    self._events_by_view[view_name] = pending.events
                view_name = self.save_view(view_name, pending.query_spec)
        else:
            self.save_view(view_name, pending.query_spec)

        description = pending.query_spec.rationale[:300]
        if self._manifest_path is not None:
            self._manifest[pending.cache_key] = {
                'sub_question': pending.sub_question,
                'file': pending.cache_name,
                'view_name': view_name,
                'tag': pending.tag,
                'event_count': pending.event_count,
                'query_description': description,
            }
            self._write_json(self._manifest_path.name, self._manifest)
        return EvidenceRef(
            view_name=view_name, tag=pending.tag,
            event_count=pending.event_count,
            query_description=description,
        )

    def execute_query_with_evidence(
        self, query_spec: QuerySpec, sub_question: str,
    ) -> tuple[pd.DataFrame, EvidenceRef]:
        """``execute_query_raw`` then ``save_evidence``."""
        frame, pending = self.execute_query_raw(query_spec, sub_question)
        return frame, self.save_evidence(pending)

    def tag_crucial_events(self, finding: object) -> None:
        """Tag the events behind a finding's evidence as crucial.

        Args:
            finding: A ``SubQuestionFinding``.
        """
        if not self._save_artifacts:
            return
        for ref in getattr(finding, 'evidence_refs', []):
            if ref.event_count <= 0:
                continue
            events = self._events_by_view.pop(ref.view_name, None)
            if not events:
                continue
            self.tag_events([r for r, _ in events], TAG_CRUCIAL)
            logger.info('Tagged %d crucial events from %r.',
                        len(events), ref.view_name)

    # -- writes -------------------------------------------------------

    def tag_events(self, refs: list[base.EventRef], tag: str) -> None:
        """Tag events, unless writes are off."""
        if self._save_artifacts and refs and tag:
            self._write('tag events', self._backend.tag_events, refs, [tag])

    def untag_events(self, refs: list[base.EventRef], tag: str) -> None:
        """Remove a tag from events, unless writes are off."""
        if self._save_artifacts and refs and tag:
            self._write('remove tags', getattr(
                self._backend, 'untag_events', None), refs, [tag])

    def label_events(self, refs: list[base.EventRef], label: str) -> None:
        """Label events (a star on backends that have them)."""
        if self._save_artifacts and refs and label:
            self._write('label events', self._backend.label_events,
                        refs, label)

    def remove_label(self, refs: list[base.EventRef], label: str) -> None:
        """Remove a label from events."""
        if self._save_artifacts and refs and label:
            self._write('remove labels', getattr(
                self._backend, 'unlabel_events', None), refs, label)

    def save_view(self, name: str, query_spec: QuerySpec) -> str:
        """Save the spec's query as a named view.

        Returns:
            The stored view name, or ``name`` when nothing was saved.
        """
        if not self._save_artifacts or not name:
            return name
        query = query_spec.query_string or ''
        saved = self._write('save views', self._backend.save_view,
                            name, query, query_spec.rationale or '')
        return saved or name

    def save_story(self, title: str, result: object) -> None:
        """Write the investigation as a story, where supported."""
        if self._save_artifacts:
            self._write('save stories', getattr(
                self._backend, 'save_story', None), title, result)

    def save_attribute(self, name: str, value: str) -> None:
        """Set a sketch attribute, where supported."""
        if self._save_artifacts:
            self._write('save sketch attributes', getattr(
                self._backend, 'save_attribute', None), name, value)

    # -- errors -------------------------------------------------------

    def is_syntax_error(self, exception: Exception) -> bool:
        """Whether ``exception`` is a rejected query."""
        return (self.dialect.classify_error(exception)
                == base.QueryErrorKind.SYNTAX)

    def describe_error(self, exception: Exception) -> str:
        """An actionable explanation of a failed query."""
        return self.dialect.describe_error(exception)

    # -- helpers ------------------------------------------------------

    def cache_key(self, query_spec: QuerySpec) -> str:
        """Stable key for a spec (dialect-normalised query text)."""
        key = '|'.join((
            query_spec.query_type.value,
            self.dialect.normalize(query_spec.query_string or ''),
            json.dumps(
                query_spec.aggregation.model_dump()
                if query_spec.aggregation else {}, sort_keys=True,
            ),
            ','.join(sorted(query_spec.return_fields)),
            (query_spec.time_window or '').replace(' ', ''),
        ))
        return hashlib.md5(key.encode()).hexdigest()

    def _write(self, what: str, method, *args):
        """Call a backend write, noting once when it is unsupported."""
        if method is None:
            self._note_unsupported(what)
            return None
        try:
            return method(*args)
        except NotImplementedError:
            self._note_unsupported(what)
        except base.BackendError as exception:
            logger.warning('Could not %s: %s', what, exception)
        return None

    def _note_unsupported(self, what: str) -> None:
        if what in self._unsupported_noted:
            return
        self._unsupported_noted.add(what)
        logger.warning(
            'This Timesketch server cannot %s; that part of the '
            'evidence stays in the Ghost report only.', what,
        )

    def _too_many_to_tag(self, count: int) -> bool:
        cap = self._max_tagged_events
        if cap <= 0 or count <= cap:
            return False
        logger.info('Not tagging %d events: over the per-query cap of %d.',
                    count, cap)
        return True

    def _from_disk_cache(self, cache_key: str):
        if self._cache_dir is None or cache_key not in self._manifest:
            return None
        entry = self._manifest[cache_key]
        path = self._cache_dir / entry['file']
        if not path.exists():
            return None
        try:
            frame = pd.read_csv(path)
        except Exception as exception:  # pylint: disable=broad-except
            logger.debug('Cache CSV unreadable, re-fetching: %s', exception)
            return None
        ref = EvidenceRef(
            view_name=entry['view_name'], tag=entry['tag'],
            event_count=entry['event_count'],
            query_description=entry['query_description'],
        )
        return frame, entry, ref

    def _read_json(self, name: str):
        if self._cache_dir is None:
            return None
        path = self._cache_dir / name
        if not path.exists():
            return None
        try:
            return json.loads(path.read_text(encoding='utf-8'))
        except (OSError, json.JSONDecodeError) as exception:
            logger.debug('Cache read failed for %r: %s', name, exception)
            return None

    def _write_json(self, name: str, data: object) -> None:
        if self._cache_dir is None:
            return
        try:
            (self._cache_dir / name).write_text(
                json.dumps(data, default=str, indent=2), encoding='utf-8',
            )
        except OSError as exception:
            logger.debug('Cache write failed for %r: %s', name, exception)

    def _write_csv(self, name: str, frame: pd.DataFrame) -> None:
        if self._cache_dir is None or frame.empty:
            return
        try:
            frame.to_csv(self._cache_dir / name, index=False)
        except OSError as exception:
            logger.debug('Cache write failed for %r: %s', name, exception)


def _pending_builder(
    query_spec: QuerySpec, sub_question: str, tag: str, view_name: str,
    cache_key: str,
):
    """A ``PendingEvidence`` builder with the per-query parts bound."""
    def build(**kwargs) -> PendingEvidence:
        values = {'view_name': view_name, **kwargs}
        return PendingEvidence(
            query_spec=query_spec, sub_question=sub_question, tag=tag,
            cache_key=cache_key, **values,
        )
    return build


def _keyed_frame(
    kind: base.AggregationKind, spec: base.AggregationSpec,
    frame: pd.DataFrame,
) -> pd.DataFrame:
    """Backend aggregation frame -> ``key``/``count`` frame."""
    if frame is None or frame.empty:
        return pd.DataFrame()
    if kind == base.AggregationKind.DISTINCT_COUNT:
        return pd.DataFrame([{
            'key': 'distinct {0:s}'.format(', '.join(spec.fields)),
            'count': int(frame['count'].iloc[0]),
        }])
    if kind == base.AggregationKind.HISTOGRAM:
        return pd.DataFrame({'key': frame['bucket'], 'count': frame['count']})
    if kind == base.AggregationKind.COMPOSITE:
        keys = frame[list(spec.fields)].to_dict('records')
        return pd.DataFrame({'key': keys, 'count': frame['count']})
    return pd.DataFrame({
        'key': frame[spec.fields[0]], 'count': frame['count'],
    })
