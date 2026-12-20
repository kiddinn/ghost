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
"""``SearchBackend`` for Timesketch on OpenSearch.

Adapts the existing ``tools/ts`` collaborators (retry policy, disk
cache, time-range splitting, batched annotation) to the backend
contract. Event identity is ``(_index, _id)``.
"""

from __future__ import annotations

import logging

import pandas as pd

from ghost_investigator.backends import base
from ghost_investigator.backends import filters
from ghost_investigator.backends import registry
from ghost_investigator.backends.opensearch import dialect

logger = logging.getLogger(__name__)

_ID_FIELDS = ('_id', '_index')
_FETCH_BATCH = 100
_HISTOGRAM_INTERVALS = {
    'm': 'minute', 'h': 'hour', 'd': 'day', 'w': 'week', 'M': 'month',
    'y': 'year',
}


def _interval(text: str) -> dict:
    """``'1h'`` -> calendar interval, ``'15m'`` -> fixed interval."""
    text = (text or '1d').strip()
    number, unit = text[:-1] or '1', text[-1:]
    if number == '1' and unit in _HISTOGRAM_INTERVALS:
        return {'calendar_interval': _HISTOGRAM_INTERVALS[unit]}
    return {'fixed_interval': text}


@registry.register('opensearch')
class OpenSearchBackend:
    """Timesketch's OpenSearch datastore, via ``timesketch_api_client``."""

    name = 'opensearch'
    dialect_class = dialect.LuceneDialect

    def __init__(self, tools):
        """Initialise.

        Args:
            tools: A ``TimesketchTools`` bound to the sketch.
        """
        self._tools = tools
        self._dialect = dialect.LuceneDialect()
        self._capabilities = base.Capabilities(
            regex=True, proximity=True, composite_paging=True,
            # pylint: disable-next=protected-access
            max_result_window=tools._results_limit,
        )

    @property
    def dialect(self) -> dialect.LuceneDialect:
        return self._dialect

    @property
    def capabilities(self) -> base.Capabilities:
        return self._capabilities

    # -- reading ------------------------------------------------------

    def describe_schema(self) -> dict:
        return self._tools.discover_fields()

    def _native(self, query: str | filters.FilterExpr | None) -> str:
        if query is None:
            return '*'
        if isinstance(query, str):
            return query.strip() or '*'
        return self._dialect.compile(query)

    def search(
        self,
        query: str | filters.FilterExpr,
        *,
        time_window: base.TimeWindow | None = None,
        return_fields: list[str] | None = None,
        limit: int | None = None,
    ) -> base.SearchResult:
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.sigs.common_models import QueryType
        from ghost_investigator.sigs.query import QuerySpec
        native = self._native(query)
        fields = list(return_fields or [])
        if fields:
            fields += [f for f in _ID_FIELDS if f not in fields]
        spec = QuerySpec(
            query_type=QueryType.SEARCH, query_string=native,
            return_fields=fields, rationale='backend search',
        )
        start = end = None
        if time_window is not None:
            start = time_window.start or '1970-01-01T00:00:00'
            end = time_window.end or '2100-01-01T00:00:00'
        frame, _, search = self._tools.execute_search_raw(
            spec, start, end,
        )
        total = len(frame)
        raw = getattr(search, '_raw_response', None) or {}
        meta_total = (raw.get('meta') or {}).get('es_total_count')
        if isinstance(meta_total, int):
            total = max(total, meta_total)
        frame, refs = _split_refs(frame)
        truncated = total > len(refs)
        if limit is not None and len(refs) > limit:
            frame, refs, truncated = frame.iloc[:limit], refs[:limit], True
        return base.SearchResult(
            frame=frame.reset_index(drop=True), refs=refs, total=total,
            truncated=truncated, native_query=native,
        )

    def aggregate(self, spec: base.AggregationSpec) -> pd.DataFrame:
        raw = self._tools.run_aggregation_dsl(aggregation_dsl(spec))
        return _agg_frame(base.AggregationKind(spec.kind), spec,
                          raw.get('agg') or {})

    def fetch_events(
        self, refs: list[base.EventRef], fields: list[str] | None = None,
    ) -> pd.DataFrame:
        if not refs:
            return pd.DataFrame()
        found: dict[base.EventRef, dict] = {}
        for i in range(0, len(refs), _FETCH_BATCH):
            batch = refs[i:i + _FETCH_BATCH]
            expr = filters.any_of('_id', [r.event_id for r in batch])
            result = self.search(expr, return_fields=fields)
            for ref, (_, row) in zip(result.refs, result.frame.iterrows()):
                found[ref] = row.to_dict()
        rows = [found[r] for r in refs if r in found]
        return pd.DataFrame(rows)

    def coverage(
        self,
        data_types: list[str],
        time_window: base.TimeWindow | None = None,
    ) -> dict[str, base.Coverage]:
        if not data_types:
            return {}
        query = _bool_query(
            self._dialect.compile(filters.any_of('data_type', data_types)),
            time_window,
        )
        aggs = {'by_type': {
            'terms': {'field': 'data_type', 'size': len(data_types)},
            'aggs': {
                'first': {'min': {'field': 'datetime'}},
                'last': {'max': {'field': 'datetime'}},
            },
        }}
        raw = self._tools.run_aggregation_dsl(
            {'query': query, 'size': 0, 'aggs': aggs},
        )
        buckets = {
            str(b.get('key')): b
            for b in (raw.get('by_type') or {}).get('buckets', [])
        }
        result = {}
        for data_type in data_types:
            bucket = buckets.get(data_type)
            if not bucket or not bucket.get('doc_count'):
                result[data_type] = base.Coverage(present=False)
                continue
            result[data_type] = base.Coverage(
                present=True,
                first=_metric_text(bucket.get('first')),
                last=_metric_text(bucket.get('last')),
                count=int(bucket['doc_count']),
            )
        return result

    def fetch_by_tag(
        self, tag: str, fields: list[str] | None = None,
    ) -> base.SearchResult:
        return self.search(filters.eq('tag', tag), return_fields=fields)

    # -- writing ------------------------------------------------------

    def tag_events(self, refs: list[base.EventRef], tags: list[str]) -> None:
        if not refs or not tags:
            return
        sketch = self._tools.sketch
        # pylint: disable-next=protected-access
        self._tools._evidence._batch_annotate(
            _ref_dicts(refs),
            lambda batch: sketch.tag_events(events=batch, tags=list(tags)),
            'tag {0!r}'.format(tags),
        )

    def label_events(self, refs: list[base.EventRef], label: str) -> None:
        if refs:
            self._tools.label_events(_ref_dicts(refs), label)

    def unlabel_events(
        self, refs: list[base.EventRef], label: str,
    ) -> None:
        if refs:
            # pylint: disable-next=protected-access
            self._tools._mutator.remove_label_from_events(
                _ref_dicts(refs), label,
            )

    def save_story(self, title: str, result: object) -> None:
        self._tools.save_story(title, result)

    def save_attribute(self, name: str, value: str) -> None:
        self._tools.save_attribute(name, value)

    def save_view(
        self, name: str, query: str, description: str = '',
    ) -> str:
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.sigs.common_models import QueryType
        from ghost_investigator.sigs.query import QuerySpec
        del description  # The Timesketch view carries the query only.
        return self._tools.save_view(name, QuerySpec(
            query_type=QueryType.SEARCH, query_string=query,
            return_fields=[], rationale=name,
        ))


def aggregation_dsl(spec: base.AggregationSpec) -> dict:
    """The OpenSearch request body for a neutral aggregation.

    The single aggregation is named ``agg``.
    """
    where = spec.where
    if where is not None and not isinstance(where, str):
        where = dialect.compile_lucene(where)
    query = _bool_query(where, spec.time_window)
    kind = base.AggregationKind(spec.kind)
    if kind == base.AggregationKind.HISTOGRAM:
        field = spec.fields[0] if spec.fields else 'datetime'
        body = {'date_histogram': {
            'field': field, 'min_doc_count': 1, **_interval(spec.interval),
        }}
    elif kind == base.AggregationKind.DISTINCT_COUNT:
        body = {'cardinality': {'field': _one_field(spec)}}
    elif kind == base.AggregationKind.COMPOSITE:
        if not spec.fields:
            raise ValueError('a composite aggregation needs fields')
        body = {'composite': {
            'size': spec.limit,
            'sources': [{f: {'terms': {'field': f}}} for f in spec.fields],
        }}
    else:
        body = {'terms': {'field': _one_field(spec), 'size': spec.limit}}
    return {'query': query, 'size': 0, 'aggs': {'agg': body}}


def _one_field(spec: base.AggregationSpec) -> str:
    if not spec.fields or not spec.fields[0]:
        raise ValueError('{0:s} needs a field'.format(
            base.AggregationKind(spec.kind).value))
    return spec.fields[0]


def _ref_dicts(refs: list[base.EventRef]) -> list[dict]:
    return [{'_id': r.event_id, '_index': r.collection} for r in refs]


def _split_refs(
    frame: pd.DataFrame,
) -> tuple[pd.DataFrame, list[base.EventRef]]:
    """Move ``_id``/``_index`` out of ``frame`` into ``EventRef``s."""
    if frame.empty or '_id' not in frame.columns:
        return frame, []
    if frame.columns.duplicated().any():
        frame = frame.loc[:, ~frame.columns.duplicated()]
    indexes = (
        frame['_index'] if '_index' in frame.columns
        else pd.Series([''] * len(frame), index=frame.index)
    )
    refs = [
        base.EventRef(str(index or ''), str(event_id))
        for index, event_id in zip(indexes, frame['_id'])
    ]
    frame = frame.drop(columns=[c for c in _ID_FIELDS if c in frame.columns])
    return frame, refs


def _bool_query(
    query_string: str | None, window: base.TimeWindow | None,
) -> dict:
    must: list[dict] = []
    if query_string and query_string.strip() != '*':
        must.append({'query_string': {'query': query_string}})
    if window is not None:
        bounds = {}
        if window.start:
            bounds['gte'] = window.start
        if window.end:
            bounds['lte'] = window.end
        must.append({'range': {'datetime': bounds}})
    if not must:
        return {'match_all': {}}
    return {'bool': {'must': must}}


def _metric_text(metric: dict | None) -> str | None:
    if not metric:
        return None
    text = metric.get('value_as_string')
    if text:
        return str(text)
    value = metric.get('value')
    if value is None:
        return None
    return pd.Timestamp(value, unit='ms', tz='UTC').isoformat()


def _agg_frame(
    kind: base.AggregationKind, spec: base.AggregationSpec, raw: dict,
) -> pd.DataFrame:
    if kind == base.AggregationKind.DISTINCT_COUNT:
        return pd.DataFrame([{'count': int(raw.get('value') or 0)}])
    rows = []
    for bucket in raw.get('buckets', []):
        count = int(bucket.get('doc_count', 0))
        if kind == base.AggregationKind.HISTOGRAM:
            key = bucket.get('key_as_string') or bucket.get('key')
            rows.append({'bucket': str(key), 'count': count})
        elif kind == base.AggregationKind.COMPOSITE:
            rows.append({**(bucket.get('key') or {}), 'count': count})
        else:
            rows.append({spec.fields[0]: bucket.get('key'), 'count': count})
    columns = (
        ['bucket', 'count'] if kind == base.AggregationKind.HISTOGRAM
        else [*spec.fields, 'count']
    )
    frame = pd.DataFrame(rows, columns=columns)
    return frame.head(spec.limit) if spec.limit else frame
