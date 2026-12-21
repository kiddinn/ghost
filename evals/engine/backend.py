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
"""A second, deliberately non-TSQ ``SearchBackend`` for tests.

``InMemoryBackend`` holds events in a list and speaks a dialect whose
native query text is a ``FilterExpr`` serialised as JSON. Nothing in
it knows TSQ, so code that works against it and against the Timesketch
backend is proven not to depend on one query language. It is what the
shared backend contract suite runs against alongside Timesketch.
"""

from __future__ import annotations

import collections.abc
import copy
import json

import pandas as pd

from ghost_investigator.backends import base
from ghost_investigator.backends import filters
from ghost_investigator.backends import registry


class FilterJsonDialect:
    """Native query text is ``filters.to_json`` output."""

    name = 'filter-json'

    def reference(self) -> str:
        return ('Queries are JSON FilterExpr objects, e.g. '
                '{"eq": {"field": "data_type", "value": "x"}}.')

    def parse(self, query: str) -> filters.FilterExpr:
        """Parse native text; ``''``/``'*'`` match everything."""
        if not query or query.strip() == '*':
            return filters.MatchAll()
        try:
            return filters.from_dict(json.loads(query))
        except json.JSONDecodeError as exception:
            raise ValueError('not a JSON filter: {0!s}'.format(
                exception)) from exception

    def validate(self, query: str) -> list[str]:
        try:
            self.parse(query)
        except ValueError as exception:
            return [str(exception)]
        return []

    def classify_error(self, exception: Exception) -> base.QueryErrorKind:
        if isinstance(exception, ValueError):
            return base.QueryErrorKind.SYNTAX
        return base.QueryErrorKind.OTHER

    def describe_error(self, exception: Exception) -> str:
        return 'Invalid filter: {0!s}'.format(exception)

    def normalize(self, query: str) -> str:
        try:
            return filters.to_json(self.parse(query))
        except ValueError:
            return query.strip()

    def compile(self, expr: filters.FilterExpr) -> str:
        return filters.to_json(expr)

    def preflight(self, query_spec, schema=None) -> base.PreflightResult:
        del schema
        problems = self.validate(query_spec.query_string or '')
        if problems:
            return base.PreflightResult(False, 'parse', problems[0])
        return base.PreflightResult(True, 'ok', '')

    def repair(self, query_spec, schema=None):
        del schema
        return query_spec

    def sanitize(self, query: str) -> str:
        return query

    def expand_aliases(self, query: str, entities) -> str:
        del entities
        return query

    def fields_in(self, query: str) -> list[str]:
        try:
            return sorted(filters.fields_of(self.parse(query)))
        except ValueError:
            return []

    def data_types_in(self, query: str) -> list[str]:
        try:
            expr = self.parse(query)
        except ValueError:
            return []
        found: list[str] = []

        def walk(node):
            if isinstance(node, (filters.And, filters.Or)):
                for item in node.items:
                    walk(item)
            elif isinstance(node, filters.Not):
                walk(node.item)
            elif isinstance(node, filters.Eq) and node.field == 'data_type':
                found.append(str(node.value))
            elif isinstance(node, filters.In) and node.field == 'data_type':
                found.extend(str(v) for v in node.values)

        walk(expr)
        return found

    def query_metrics(self, query_spec) -> dict:
        del query_spec
        return {'bloated': False}

    def diagnose(self, query_spec) -> str:
        del query_spec
        return ''


def _when(value) -> pd.Timestamp | None:
    if value in (None, ''):
        return None
    stamp = pd.to_datetime(value, utc=True, errors='coerce')
    return None if pd.isna(stamp) else stamp


_FIXED_UNITS = {'m': 'min', 'h': 'h', 'd': 'D'}
_PERIOD_UNITS = {'w': 'W', 'M': 'M', 'y': 'Y'}


def _floor(stamps: pd.Series, interval: str) -> pd.Series:
    """Bucket start per timestamp for ``'15m'``, ``'1h'``, ``'1w'``..."""
    number, unit = interval[:-1] or '1', interval[-1]
    if unit in _FIXED_UNITS:
        return stamps.dt.floor(number + _FIXED_UNITS[unit])
    if unit in _PERIOD_UNITS:
        naive = stamps.dt.tz_localize(None)
        starts = naive.dt.to_period(_PERIOD_UNITS[unit]).dt.start_time
        return starts.dt.tz_localize('UTC')
    raise ValueError('unsupported interval {0!r}'.format(interval))


@registry.register('memory')
class InMemoryBackend:
    """Events in a Python list; ``EventRef(collection, _id)``."""

    name = 'memory'
    dialect_class = FilterJsonDialect

    def __init__(
        self,
        events: collections.abc.Iterable[dict],
        collection: str = 'memory',
    ):
        self._collection = collection
        self._events: list[dict] = []
        for position, event in enumerate(events):
            stored = copy.deepcopy(event)
            stored.setdefault('_id', 'm{0:06d}'.format(position))
            stored['tag'] = list(stored.get('tag', []))
            stored['label'] = list(stored.get('label', []))
            self._events.append(stored)
        self._by_id = {e['_id']: e for e in self._events}
        self._dialect = FilterJsonDialect()
        self.saved_views: list[dict] = []
        self.searches = 0
        self.query_log: list[dict] = []

    @property
    def events(self) -> list[dict]:
        """Stored events, with their ``tag`` lists (``EventStore``)."""
        return self._events

    @property
    def dialect(self) -> FilterJsonDialect:
        return self._dialect

    @property
    def capabilities(self) -> base.Capabilities:
        return base.Capabilities()

    def _ref(self, event: dict) -> base.EventRef:
        return base.EventRef(self._collection, str(event['_id']))

    def _matching(
        self,
        query: str | filters.FilterExpr | None,
        window: base.TimeWindow | None,
    ) -> list[dict]:
        if query is None:
            expr = filters.MatchAll()
        elif isinstance(query, str):
            expr = self._dialect.parse(query)
        else:
            expr = query
        start = _when(window.start) if window else None
        end = _when(window.end) if window else None
        hits = []
        for event in self._events:
            if not filters.evaluate(expr, event):
                continue
            moment = _when(event.get('datetime'))
            if start is not None and (moment is None or moment < start):
                continue
            if end is not None and (moment is None or moment > end):
                continue
            hits.append(event)
        return sorted(hits, key=lambda e: str(e.get('datetime', '')))

    @staticmethod
    def _row(event: dict, fields: list[str] | None) -> dict:
        return {
            k: copy.deepcopy(v) for k, v in event.items()
            if k != '_id' and (not fields or k in fields)
        }

    def describe_schema(self) -> dict:
        names: dict[str, str] = {}
        for event in self._events:
            for key, value in event.items():
                if not key.startswith('_'):
                    names.setdefault(key, type(value).__name__)
        times = sorted(str(e['datetime']) for e in self._events
                       if e.get('datetime'))
        return {
            'total_events': len(self._events),
            'time_range': (
                {'min': times[0], 'max': times[-1]} if times else {}
            ),
            'fields': [
                {'name': n, 'type': t} for n, t in sorted(names.items())
            ],
            'data_sources': sorted({
                str(e['data_type']) for e in self._events
                if e.get('data_type')
            }),
        }

    def search(
        self,
        query: str | filters.FilterExpr,
        *,
        time_window: base.TimeWindow | None = None,
        return_fields: list[str] | None = None,
        limit: int | None = None,
    ) -> base.SearchResult:
        self.searches += 1
        hits = self._matching(query, time_window)
        self.query_log.append({
            'kind': 'search', 'hits': len(hits),
            'query': query if isinstance(query, str)
            else self._dialect.compile(query),
        })
        total = len(hits)
        if limit is not None:
            hits = hits[:limit]
        return base.SearchResult(
            frame=pd.DataFrame([self._row(e, return_fields) for e in hits]),
            refs=[self._ref(e) for e in hits],
            total=total,
            truncated=total > len(hits),
            native_query=(query if isinstance(query, str)
                          else self._dialect.compile(query)),
        )

    def aggregate(self, spec: base.AggregationSpec) -> pd.DataFrame:
        hits = self._matching(spec.where, spec.time_window)
        kind = base.AggregationKind(spec.kind)
        if kind == base.AggregationKind.DISTINCT_COUNT:
            values = {str(e.get(spec.fields[0])) for e in hits
                      if e.get(spec.fields[0]) not in (None, '')}
            return pd.DataFrame([{'count': len(values)}])
        if kind == base.AggregationKind.HISTOGRAM:
            field = spec.fields[0] if spec.fields else 'datetime'
            stamps = pd.Series([_when(e.get(field)) for e in hits]).dropna()
            if stamps.empty:
                return pd.DataFrame(columns=['bucket', 'count'])
            buckets = _floor(stamps, spec.interval or '1d')
            grouped = buckets.value_counts().sort_index()
            return pd.DataFrame({
                'bucket': [t.isoformat() for t in grouped.index],
                'count': grouped.values.astype(int),
            }).head(spec.limit)
        fields = list(spec.fields)
        rows = [
            tuple(e.get(f) for f in fields) for e in hits
            if all(e.get(f) not in (None, '') for f in fields)
        ]
        counter = collections.Counter(rows)
        ordered = sorted(counter.items(), key=lambda kv: (-kv[1], str(kv[0])))
        return pd.DataFrame(
            [{**dict(zip(fields, key)), 'count': n}
             for key, n in ordered[:spec.limit]],
            columns=[*fields, 'count'],
        )

    def fetch_events(
        self, refs: list[base.EventRef], fields: list[str] | None = None,
    ) -> pd.DataFrame:
        rows = [
            self._row(self._by_id[r.event_id], fields) for r in refs
            if r.collection == self._collection and r.event_id in self._by_id
        ]
        return pd.DataFrame(rows)

    def coverage(
        self,
        data_types: list[str],
        time_window: base.TimeWindow | None = None,
    ) -> dict[str, base.Coverage]:
        result = {}
        for data_type in data_types:
            hits = self._matching(filters.eq('data_type', data_type),
                                  time_window)
            if not hits:
                result[data_type] = base.Coverage(present=False)
                continue
            result[data_type] = base.Coverage(
                present=True, first=str(hits[0].get('datetime')),
                last=str(hits[-1].get('datetime')), count=len(hits),
            )
        return result

    def fetch_by_tag(
        self, tag: str, fields: list[str] | None = None,
    ) -> base.SearchResult:
        return self.search(filters.eq('tag', tag), return_fields=fields)

    def tag_events(self, refs: list[base.EventRef], tags: list[str]) -> None:
        for event in self._resolve(refs):
            event['tag'].extend(t for t in tags if t not in event['tag'])

    def label_events(self, refs: list[base.EventRef], label: str) -> None:
        for event in self._resolve(refs):
            if label not in event['label']:
                event['label'].append(label)

    def save_view(
        self, name: str, query: str, description: str = '',
    ) -> str:
        self.saved_views.append(
            {'name': name, 'query': query, 'description': description},
        )
        return name

    def _resolve(self, refs: list[base.EventRef]) -> list[dict]:
        return [
            self._by_id[r.event_id] for r in refs
            if r.collection == self._collection and r.event_id in self._by_id
        ]
