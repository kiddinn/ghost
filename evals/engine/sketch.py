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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied. See the License for the specific language governing
# permissions and limitations under the License.
"""In-memory sketch plus drop-in ``Search``/``Aggregation`` fakes.

``patch_timesketch_api(sketch)`` swaps ``Search``, ``DateRangeChip`` and
``Aggregation`` on the ``timesketch_api_client`` modules for the
duration of a run, so the investigator's real ``tools/ts`` code
executes unchanged against fixture events.
"""

from __future__ import annotations

import collections.abc
import contextlib
import copy
import dataclasses
import json
from typing import Any

import pandas as pd

from evals.engine import dsl
from evals.engine import lucene
from evals.engine import matching


# timesketch_api_client.search.Search default max_entries.
DEFAULT_MAX_ENTRIES = 10000

# Fields Timesketch's explore endpoint always adds to return_fields.
_DEFAULT_SOURCE_FIELDS = (
    'datetime', 'timestamp', 'timestamp_desc', '__ts_timeline_id',
    'label', 'tag', 'message',
)

_TYPE_BY_PYTHON = {bool: 'boolean', int: 'long', float: 'double'}

_SEARCH_BODY_KEYS = frozenset({
    'query', 'size', 'from', 'sort', '_source', 'aggs', 'aggregations',
    'track_total_hits', 'highlight', 'post_filter',
})


@dataclasses.dataclass
class QueryLogEntry:
    """One query the investigator issued against the sketch."""

    kind: str
    query: Any
    hits: int | None = None
    error: str | None = None
    unsupported: bool = False


class InMemorySketch:
    """A sketch whose events live in a Python list.

    Exposes the subset of ``timesketch_api_client.sketch.Sketch`` the
    investigator uses (``id``, ``data``, ``tag_events``,
    ``label_events``, ``add_attribute``, ``create_story``) plus the
    engine entry points used by the fake ``Search``/``Aggregation``.
    """

    def __init__(
        self,
        events: collections.abc.Iterable[dict],
        sketch_id: int = 1,
        index_name: str = 'eval-index',
        field_types: dict[str, str] | None = None,
    ):
        """Initialise from fixture events.

        Args:
            events: Event ``_source`` dicts. ``_id`` is assigned when
                missing; ``tag``/``label`` default to empty lists.
            sketch_id: Sketch identifier.
            index_name: Value used for every event's ``_index``.
            field_types: Optional explicit mapping types; otherwise
                inferred from values (``datetime`` is ``date``).
        """
        self.id = sketch_id
        self._events: list[dict] = []
        for position, event in enumerate(events):
            stored = copy.deepcopy(event)
            stored.setdefault('_id', 'ev{0:06d}'.format(position))
            stored['_index'] = index_name
            stored['tag'] = list(stored.get('tag', []))
            stored['label'] = list(stored.get('label', []))
            self._events.append(stored)
        self._by_id = {e['_id']: e for e in self._events}
        self.data = {
            'meta': {'mappings': self._mappings(field_types or {})},
        }
        self.query_log: list[QueryLogEntry] = []
        self.saved_views: list[dict] = []
        self.stories: list[Any] = []
        self.attributes: list[dict] = []

    # -- Sketch API surface ------------------------------------------

    def tag_events(self, events: list[dict], tags: list[str]) -> None:
        """Add tags to the referenced events."""
        self._annotate(events, 'tag', tags)

    def label_events(self, events: list[dict], label_name: str) -> None:
        """Add a label to the referenced events."""
        self._annotate(events, 'label', [label_name])

    def add_attribute(self, *args: Any, **kwargs: Any) -> None:
        """Record a sketch attribute write."""
        self.attributes.append({'args': args, 'kwargs': kwargs})

    def create_story(self, title: str) -> Any:
        """Create a minimal story object that records blocks."""
        story = _InMemoryStory(title)
        self.stories.append(story)
        return story

    # -- Engine ------------------------------------------------------

    @property
    def events(self) -> list[dict]:
        """All stored events (live objects; do not mutate)."""
        return self._events

    def search(
        self,
        query_string: str | None,
        query_dsl: dict | str | None,
        chips: list[Any],
        max_entries: int,
    ) -> tuple[list[dict], int]:
        """Run a search and return (events, total matching count).

        Raises:
            matching.QueryParseError: On malformed queries.
            matching.UnsupportedQueryError: On unmodelled features.
        """
        entry = QueryLogEntry(
            kind='search', query=query_string or query_dsl,
        )
        self.query_log.append(entry)
        try:
            predicate = self._search_predicate(query_string, query_dsl)
            sort = None
            if isinstance(query_dsl, dict):
                sort = query_dsl.get('sort')
            hits = [e for e in self._events if predicate(e)]
            hits = [e for e in hits if _chips_allow(e, chips)]
        except ValueError as exception:
            entry.error = str(exception)
            entry.unsupported = isinstance(
                exception, matching.UnsupportedQueryError,
            )
            raise
        entry.hits = len(hits)
        ordered = dsl.sort_events(hits, sort)
        return ordered[:max_entries], len(hits)

    def aggregate(self, body: dict) -> dict:
        """Run an aggregation DSL body and return ``aggregations``."""
        entry = QueryLogEntry(kind='aggregation', query=body)
        self.query_log.append(entry)
        try:
            aggs = body.get('aggs', body.get('aggregations'))
            if not isinstance(aggs, dict) or not aggs:
                raise matching.QueryParseError(
                    'aggregation body has no aggs',
                )
            predicate = dsl.compile_query(body.get('query'))
            matched = [e for e in self._events if predicate(e)]
            result = dsl.run_aggregations(aggs, matched)
        except ValueError as exception:
            entry.error = str(exception)
            entry.unsupported = isinstance(
                exception, matching.UnsupportedQueryError,
            )
            raise
        entry.hits = len(matched)
        return result

    # -- Helpers -----------------------------------------------------

    @staticmethod
    def _search_predicate(
        query_string: str | None, query_dsl: dict | str | None,
    ) -> lucene.Predicate:
        if query_string:
            return lucene.compile_query_string(query_string)
        if query_dsl:
            body = query_dsl
            if isinstance(body, str):
                try:
                    body = json.loads(body)
                except json.JSONDecodeError as exception:
                    raise matching.QueryParseError(
                        'query_dsl is not valid JSON',
                    ) from exception
            unknown = set(body) - _SEARCH_BODY_KEYS
            if unknown:
                # OpenSearch rejects a bare clause as the body
                # (e.g. {"bool": ...} without a "query" wrapper).
                raise matching.QueryParseError(
                    'unknown key(s) {0!s} in search body'.format(
                        sorted(unknown),
                    ),
                )
            return dsl.compile_query(body.get('query'))
        return lambda event: True

    def _annotate(
        self, events: list[dict], field: str, values: list[str],
    ) -> None:
        for ref in events or []:
            event_id = ref.get('_id') if isinstance(ref, dict) else ref
            stored = self._by_id.get(event_id)
            if stored is None:
                continue
            for value in values:
                if value not in stored[field]:
                    stored[field].append(value)

    def _mappings(self, explicit: dict[str, str]) -> list[dict]:
        names: dict[str, str] = {}
        for event in self._events:
            for name, value in event.items():
                if name in ('_id', '_index') or name in names:
                    continue
                if name in explicit:
                    names[name] = explicit[name]
                elif name == 'datetime':
                    names[name] = 'date'
                else:
                    names[name] = _TYPE_BY_PYTHON.get(type(value), 'text')
        return [{'name': n, 'type': t} for n, t in sorted(names.items())]


def _chips_allow(event: dict, chips: list[Any]) -> bool:
    for chip in chips:
        start = getattr(chip, 'start_time', None)
        end = getattr(chip, 'end_time', None)
        if not matching.range_matches(event.get('datetime'), start, end):
            return False
    return True


class _InMemoryStory:
    """Records story blocks; enough for the Story formatter path."""

    def __init__(self, title: str):
        self.title = title
        self.blocks: list[tuple[str, Any]] = []

    def add_text(self, text: str, *args: Any, **kwargs: Any) -> None:
        self.blocks.append(('text', text))

    def add_saved_search(self, search: Any, *args: Any, **kwargs) -> None:
        self.blocks.append(('saved_search', getattr(search, 'name', '')))

    def __getattr__(self, name: str) -> Any:
        return lambda *args, **kwargs: self.blocks.append((name, args))


class DateRangeChip:
    """Stand-in for ``timesketch_api_client.search.DateRangeChip``."""

    def __init__(self) -> None:
        self.start_time: str | None = None
        self.end_time: str | None = None


class InMemorySearch:
    """Stand-in for ``timesketch_api_client.search.Search``."""

    def __init__(self, sketch: InMemorySketch, **kwargs: Any):
        if not isinstance(sketch, InMemorySketch):
            raise TypeError('InMemorySearch requires an InMemorySketch')
        self._sketch = sketch
        self.query_string: str | None = None
        self.query_dsl: dict | str | None = None
        self.return_fields: str = '*'
        self.max_entries = DEFAULT_MAX_ENTRIES
        self.name = ''
        self.description = ''
        self._chips: list[Any] = []
        self._raw_response: dict | None = None
        self._total: int | None = None

    def add_chip(self, chip: Any) -> None:
        """Attach a filter chip (only date ranges are modelled)."""
        self._chips.append(chip)

    def _run(self) -> list[dict]:
        hits, total = self._sketch.search(
            self.query_string, self.query_dsl, self._chips,
            self.max_entries,
        )
        self._total = total
        fields = self._selected_fields()
        objects = [
            {
                '_id': e['_id'],
                '_index': e['_index'],
                '_source': {
                    k: copy.deepcopy(v) for k, v in e.items()
                    if k not in ('_id', '_index')
                    and (fields is None or k in fields)
                },
            }
            for e in hits
        ]
        self._raw_response = {
            'objects': objects,
            'meta': {'es_total_count': total},
        }
        return objects

    def _selected_fields(self) -> set[str] | None:
        raw = (self.return_fields or '*').strip()
        if raw == '*':
            return None
        requested = {f.strip() for f in raw.split(',') if f.strip()}
        return requested | set(_DEFAULT_SOURCE_FIELDS)

    @property
    def table(self) -> pd.DataFrame:
        """Run the search and return results as a DataFrame."""
        objects = self._run()
        rows = [
            {'_id': o['_id'], '_index': o['_index'], **o['_source']}
            for o in objects
        ]
        return pd.DataFrame(rows)

    @property
    def expected_size(self) -> int:
        """Total number of matching events (not capped)."""
        if self._total is None:
            self._run()
        return int(self._total or 0)

    def to_dict(self) -> dict:
        """Run the search and return the raw response dict."""
        self._run()
        return self._raw_response or {}

    def save(self) -> 'InMemorySearch':
        """Record the view on the sketch."""
        self._sketch.saved_views.append({
            'name': self.name,
            'description': self.description,
            'query_string': self.query_string,
            'query_dsl': self.query_dsl,
        })
        return self


class InMemoryAggregation:
    """Stand-in for ``timesketch_api_client.aggregation.Aggregation``."""

    def __init__(self, sketch: InMemorySketch, **kwargs: Any):
        if not isinstance(sketch, InMemorySketch):
            raise TypeError(
                'InMemoryAggregation requires an InMemorySketch',
            )
        self._sketch = sketch
        self.resource_data: dict = {}

    def from_manual(self, aggregate_dsl: str | dict, **kwargs: Any):
        """Run a manual aggregation DSL against the sketch."""
        body = aggregate_dsl
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except json.JSONDecodeError as exception:
                raise matching.QueryParseError(
                    'aggregation DSL is not valid JSON',
                ) from exception
        result = self._sketch.aggregate(body)
        self.resource_data = {'objects': [result], 'meta': {}}
        return self


@contextlib.contextmanager
def patch_timesketch_api(
    sketch: InMemorySketch,
) -> collections.abc.Iterator[InMemorySketch]:
    """Route ``timesketch_api_client`` search/aggregation to ``sketch``.

    Patches attributes on the client's modules (not on investigator
    modules), so every ``ts_search.Search(...)`` call site resolves to
    the in-memory fakes regardless of how it imported the module.

    Args:
        sketch: The in-memory sketch the run targets.

    Yields:
        The same sketch, for convenience.
    """
    from timesketch_api_client import aggregation as ts_aggregation
    from timesketch_api_client import search as ts_search

    originals = {
        (ts_search, 'Search'): getattr(ts_search, 'Search', None),
        (ts_search, 'DateRangeChip'): getattr(
            ts_search, 'DateRangeChip', None,
        ),
        (ts_aggregation, 'Aggregation'): getattr(
            ts_aggregation, 'Aggregation', None,
        ),
    }
    ts_search.Search = InMemorySearch
    ts_search.DateRangeChip = DateRangeChip
    ts_aggregation.Aggregation = InMemoryAggregation
    try:
        yield sketch
    finally:
        for (module, name), original in originals.items():
            setattr(module, name, original)
