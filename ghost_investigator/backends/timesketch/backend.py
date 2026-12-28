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
"""``SearchBackend`` for the rewritten Timesketch server (ClickHouse).

Event identity is ``(timeline_id, event_id)``: ``EventRef.collection``
holds the timeline id. Server limits shape the read paths:

- A plain search pages with a cursor (500 per page) but returns only
  the built-in columns plus at most 8 requested ones. Searches asking
  for at most ``data_type`` + 7 attributes use it.
- Wider searches (or "all fields") project with ``| fields ...``,
  which returns at most 1,000 rows and cannot page.
- Aggregations are pipe stages (``| top``, ``| count by bucket``,
  ``| stats distinct``).

Writes use the event-annotations API (stars, tags and comments with
``by_agent``). Saved searches, stories and sketch attributes do not
exist; ``SketchTools`` reports those as kept in the Ghost report. A
server without the annotation endpoints answers 404 or 405, which
becomes ``NotImplementedError`` so the same notice applies.
"""

from __future__ import annotations

import logging
import threading
from urllib.parse import urlencode

import pandas as pd

from ghost_investigator import forensic_knowledge
from ghost_investigator.backends import base
from ghost_investigator.backends import filters
from ghost_investigator.backends import registry
from ghost_investigator.backends.timesketch import client as ts_client
from ghost_investigator.backends.timesketch import dialect

logger = logging.getLogger(__name__)

MAX_COLUMNS = 8
PIPE_ROWS = 1000
_BUILTIN = ('datetime', 'timestamp', 'message', 'data_type', 'timeline_id',
            'event_id')
_ID_COLUMNS = ('timeline_id', 'event_id')
_HISTOGRAM_UNITS = {'s', 'm', 'h', 'd'}

# High-value DFIR fields sampled first when a sketch has more than
# ``max_fields`` attributes, preventing alphabetical truncation from
# hiding network, execution, registry, and persistence fields past 'e...'.
_PRIORITY_FIELDS: tuple[str, ...] = (
    'hostname', 'computer_name', 'username', 'user', 'account_name',
    'source_ip', 'src_ip', 'dst_ip', 'dest_ip', 'ip_address',
    'src_port', 'dst_port', 'dest_port', 'proto', 'protocol',
    'event_identifier', 'event_id_num', 'source_name', 'channel',
    'filename', 'path', 'display_name', 'full_path',
    'command_line', 'commandline', 'executable', 'process_name',
    'image_path', 'launch_string', 'service_name', 'service_type',
    'registry_key', 'key_path', 'entry', 'entry_location', 'signer',
    'url', 'uri', 'host', 'domain', 'query', 'method', 'status_code',
    'user_agent', 'server_name', 'sni', 'ja3',
    'sha256', 'sha1', 'md5', 'imphash',
    'timestamp_desc', 'reason_flags', 'tag', 'source_short',
)


def _prioritize_fields(all_fields: list[str], limit: int) -> list[str]:
    """Select up to ``limit`` fields, favouring DFIR-relevant ones first.

    Returns the selected subset sorted alphabetically so downstream
    ``| stats`` queries stay deterministic and match existing order when
    ``len(all_fields) <= limit``.
    """
    if len(all_fields) <= limit:
        return list(all_fields)
    available = set(all_fields)
    chosen: list[str] = []
    for name in _PRIORITY_FIELDS:
        if name in available and name not in chosen:
            chosen.append(name)
            if len(chosen) >= limit:
                return sorted(chosen)
    chosen_set = set(chosen)
    for name in all_fields:
        if name not in chosen_set:
            chosen.append(name)
            if len(chosen) >= limit:
                break
    return sorted(chosen)


@registry.register('timesketch')
class TimesketchBackend:
    """A sketch on a Timesketch (ClickHouse) server."""

    name = 'timesketch'
    dialect_class = dialect.TsqDialect

    def __init__(
        self,
        client: ts_client.Client,
        sketch_id: str,
        *,
        max_fields: int = 50,
        top_values: int = 10,
        ui_url: str | None = None,
    ):
        """Initialise.

        Args:
            client: An authenticated API client.
            sketch_id: The sketch's public id.
            max_fields: Attribute fields described and fetched when a
                search asks for every field.
            top_values: Sample values per field in the schema.
            ui_url: Web UI base URL for evidence links (defaults to
                the API server's URL).
        """
        self._client = client
        self.sketch_id = sketch_id
        self._max_fields = max_fields
        self._top_values = top_values
        self._ui_url = (ui_url or client.server_url).rstrip('/')
        self._dialect = dialect.TsqDialect()
        self._capabilities = base.Capabilities(
            regex=True, wildcard_fields=True, direct_query=True,
            max_result_window=10000,
        )
        self._fields: list[str] | None = None
        self._fields_lock = threading.Lock()
        self._annotations = True

    @property
    def dialect(self) -> dialect.TsqDialect:
        return self._dialect

    @property
    def capabilities(self) -> base.Capabilities:
        return self._capabilities

    # -- schema -------------------------------------------------------

    def known_fields(self) -> list[str]:
        """Attribute names present in the sketch (cached)."""
        if self._fields is None:
            with self._fields_lock:
                if self._fields is None:
                    self._fields = self._client.fields(self.sketch_id)
        return self._fields

    def describe_schema(self) -> dict:
        all_fields = [f for f in self.known_fields() if f not in _BUILTIN]
        fields = _prioritize_fields(all_fields, self._max_fields)
        total = self._client.count(self.sketch_id, '')
        time_range = self._time_range()
        sources = self._table('| top {0:d} data_type'.format(
            max(self._top_values, 50)))
        stats = self._field_stats(fields)
        data_sources = (
            [str(v) for v in sources['data_type']]
            if 'data_type' in sources.columns else []
        )
        return {
            'total_events': total,
            'time_range': time_range,
            'fields': [
                {'name': 'data_type', 'type': 'keyword'},
                {'name': 'message', 'type': 'text'},
                *({'name': f, 'type': 'text', **stats.get(f, {})}
                  for f in fields),
            ],
            'all_fields': sorted(set(all_fields) | {'data_type', 'message'}),
            'data_sources': data_sources,
            'visibility': forensic_knowledge.assess_visibility(data_sources),
        }

    def describe_timelines(self) -> list[dict[str, object]]:
        """Per-timeline metadata and exact event timestamp bounds.

        Combines ``GET /timelines/`` metadata with a single
        ``| stats count(), min(timestamp), max(timestamp) by timeline_id``
        query so analysts see exact capture windows per timeline rather
        than conflating a single ``data_type`` span with a whole capture.
        """
        meta: dict[str, dict[str, object]] = {}
        try:
            raw_tls = self._client.timelines(self.sketch_id)
        except ts_client.ApiError as exception:
            if exception.status not in (404, 405):
                logger.warning('Timeline list failed: %s', exception)
            raw_tls = []
        for item in raw_tls or []:
            if not isinstance(item, dict):
                continue
            tl_id = str(item.get('id') or '').strip()
            if not tl_id:
                continue
            name = str(
                item.get('display_name') or item.get('name') or tl_id
            )
            meta[tl_id] = {
                'id': tl_id,
                'name': name,
                'count': int(item.get('num_events') or 0),
                'status': str(item.get('status') or ''),
                'first': '',
                'last': '',
            }
        try:
            bounds_df = self._table(
                '| stats count() as n, min(timestamp) as first, '
                'max(timestamp) as last by timeline_id'
            )
        except ts_client.ApiError as exception:
            logger.warning('Per-timeline bounds failed: %s', exception)
            bounds_df = pd.DataFrame()
        if not bounds_df.empty and 'timeline_id' in bounds_df.columns:
            for _, row in bounds_df.iterrows():
                tl_id = str(row.get('timeline_id') or '').strip()
                if not tl_id:
                    continue
                entry = meta.setdefault(tl_id, {
                    'id': tl_id,
                    'name': tl_id,
                    'count': 0,
                    'status': '',
                    'first': '',
                    'last': '',
                })
                count_val = row.get('n')
                if count_val is not None and not pd.isna(count_val):
                    entry['count'] = int(count_val)
                first_val = _text(row.get('first'))
                last_val = _text(row.get('last'))
                if first_val:
                    entry['first'] = first_val
                if last_val:
                    entry['last'] = last_val
        return sorted(
            meta.values(),
            key=lambda item: (-int(item.get('count') or 0), str(item['name'])),
        )

    def _time_range(self) -> dict[str, str]:
        """Earliest and latest event timestamps, or ``{}`` on an empty sketch."""
        try:
            bounds = self._client.bounds(self.sketch_id)
        except ts_client.ApiError as exception:
            if not (exception.status in (404, 405)
                    and _route_missing(exception)):
                raise
            span = self._table('| stats min(timestamp) as first, '
                               'max(timestamp) as last')
            if span.empty:
                return {}
            first = _text(span['first'].iloc[0])
            last = _text(span['last'].iloc[0])
        else:
            first = _text(bounds.get('first'))
            last = _text(bounds.get('last'))
        if first and last:
            return {'min': first, 'max': last}
        return {}

    def _field_stats(self, fields: list[str]) -> dict[str, dict]:
        """Cardinality and sample values per field, in one request.

        ``values()`` gives sorted distinct values (not the most
        frequent), which is enough for the query writer to see a
        field's vocabulary.
        """
        simple = [f for f in fields if dialect._SIMPLE_FIELD.match(f)]
        if not simple:
            return {}
        aggs = []
        for i, name in enumerate(simple):
            aggs.append('distinct({0:s}) as n{1:d}'.format(name, i))
            aggs.append('values({0:s}) as v{1:d}'.format(name, i))
        try:
            row = self._table('| stats ' + ', '.join(aggs))
        except ts_client.ApiError as exception:
            logger.warning('Field sampling failed: %s', exception)
            return {}
        if row.empty:
            return {}
        out = {}
        for i, name in enumerate(simple):
            values = row['v{0:d}'.format(i)].iloc[0] or []
            out[name] = {
                'cardinality': int(row['n{0:d}'.format(i)].iloc[0] or 0),
                'sample_values': [str(v) for v in list(values)
                                  [:self._top_values]],
            }
        return out

    # -- reading ------------------------------------------------------

    def native(self, query: str | filters.FilterExpr | None) -> str:
        """Native TSQ text for a query or ``FilterExpr``."""
        if query is None:
            return ''
        if isinstance(query, str):
            text = query.strip()
            return '' if text == '*' else text
        text = self._dialect.compile(query)
        return '' if text == '*' else text

    def search(
        self,
        query: str | filters.FilterExpr,
        *,
        time_window: base.TimeWindow | None = None,
        return_fields: list[str] | None = None,
        limit: int | None = None,
    ) -> base.SearchResult:
        text = self.native(query)
        start, end = _window_bounds(time_window)
        limit = limit or self._capabilities.max_result_window
        _, pipes = dialect.split_pipes(text)
        if pipes:
            return self._pipe_search(text, limit, start=start, end=end)
        wanted = self._wanted_fields(return_fields)
        if len(wanted) <= MAX_COLUMNS:
            return self._paged_search(text, wanted, limit,
                                      start=start, end=end)
        fields = ', '.join(
            ['timestamp', 'timeline_id', 'event_id', 'message']
            + [_pipe_field(f) for f in wanted])
        return self._pipe_search(
            '{0:s} | fields {1:s} | head {2:d}'.format(
                text or '*', fields, min(limit, PIPE_ROWS)),
            limit, count_query=text, start=start, end=end)

    def _wanted_fields(self, return_fields: list[str] | None) -> list[str]:
        """Extra columns to fetch: ``data_type`` first, no built-ins."""
        if not return_fields or return_fields == ['*']:
            names = self.known_fields()[:self._max_fields]
        else:
            names = return_fields
        extra = [f for f in dict.fromkeys(names)
                 if f not in _BUILTIN and not f.startswith('_')]
        return ['data_type', *extra]

    def _paged_search(
        self,
        query: str,
        columns: list[str],
        limit: int,
        *,
        start: str | None = None,
        end: str | None = None,
    ) -> base.SearchResult:
        rows, refs, total, total_capped, cursor = [], [], None, False, None
        while len(refs) < limit:
            page = self._client.search(
                self.sketch_id, query, columns=columns,
                limit=min(ts_client.PAGE_LIMIT, limit - len(refs)),
                cursor=cursor, with_total=total is None,
                start=start, end=end,
            )
            if total is None:
                total = page.get('total')
                total_capped = bool(page.get('total_capped'))
            for event in page.get('events') or []:
                refs.append(base.EventRef(str(event['timeline_id']),
                                          str(event['event_id'])))
                rows.append(_event_row(event))
            cursor = page.get('next_cursor')
            if not cursor or not page.get('events'):
                break
        total = int(total) if total is not None else len(refs)
        return base.SearchResult(
            frame=pd.DataFrame(rows), refs=refs, total=max(total, len(refs)),
            truncated=total_capped or total > len(refs), native_query=query,
        )

    def _pipe_search(
        self,
        query: str,
        limit: int,
        count_query: str | None = None,
        *,
        start: str | None = None,
        end: str | None = None,
    ) -> base.SearchResult:
        page = self._client.search(self.sketch_id, query,
                                   limit=ts_client.PAGE_LIMIT,
                                   start=start, end=end)
        pipeline = page.get('pipeline') or {}
        if pipeline.get('kind') == 'events':
            events = page.get('events') or []
            refs = [base.EventRef(str(e['timeline_id']), str(e['event_id']))
                    for e in events]
            frame = pd.DataFrame([_event_row(e) for e in events])
        else:
            frame = _table_frame(pipeline)
            refs = []
            if all(c in frame.columns for c in _ID_COLUMNS):
                refs = [base.EventRef(str(t), str(e)) for t, e in
                        zip(frame['timeline_id'], frame['event_id'])]
                frame = frame.drop(columns=list(_ID_COLUMNS))
            if 'timestamp' in frame.columns:
                frame = frame.rename(columns={'timestamp': 'datetime'})
        truncated = bool(pipeline.get('truncated'))
        total = len(frame)
        if count_query is not None:
            total = self._client.count(self.sketch_id, count_query,
                                       start=start, end=end)
            truncated = truncated or total > len(frame)
        if len(frame) > limit:
            frame, refs, truncated = frame.iloc[:limit], refs[:limit], True
        return base.SearchResult(
            frame=frame.reset_index(drop=True), refs=refs, total=total,
            truncated=truncated, native_query=query,
        )

    def _table(
        self,
        pipes: str,
        where: str = '',
        *,
        start: str | None = None,
        end: str | None = None,
    ) -> pd.DataFrame:
        """Run ``where | pipes`` and return the table."""
        page = self._client.search(
            self.sketch_id, '{0:s} {1:s}'.format(where, pipes).strip(),
            limit=ts_client.PAGE_LIMIT, start=start, end=end)
        return _table_frame(page.get('pipeline') or {})

    def aggregate(self, spec: base.AggregationSpec) -> pd.DataFrame:
        where = self.native(spec.where)
        start, end = _window_bounds(spec.time_window)
        kind = base.AggregationKind(spec.kind)
        if kind == base.AggregationKind.HISTOGRAM:
            field = spec.fields[0] if spec.fields else 'timestamp'
            if field == 'datetime':
                field = 'timestamp'
            table = self._table(
                '| count by bucket({0:s}, {1:s}) as bucket | sort bucket'
                .format(field, _interval(spec.interval)), where,
                start=start, end=end)
            if table.empty:
                return pd.DataFrame(columns=['bucket', 'count'])
            return pd.DataFrame({'bucket': table['bucket'].astype(str),
                                 'count': table['count'].astype(int)})
        if kind == base.AggregationKind.DISTINCT_COUNT:
            field = _one_field(spec)
            table = self._table('| stats distinct({0:s}) as count'.format(
                _pipe_field(field)), where, start=start, end=end)
            count = int(table['count'].iloc[0]) if not table.empty else 0
            return pd.DataFrame([{'count': count}])
        if kind == base.AggregationKind.COMPOSITE:
            if not spec.fields:
                raise ValueError('a composite aggregation needs fields')
            group = ', '.join(_pipe_field(f) for f in spec.fields)
            table = self._table('| count by {0:s} | sort -count | head {1:d}'
                                .format(group, spec.limit), where,
                                start=start, end=end)
            return _rename_groups(table, spec.fields)
        field = _one_field(spec)
        table = self._table('| top {0:d} {1:s}'.format(
            spec.limit, _pipe_field(field)), where, start=start, end=end)
        return _rename_groups(table, (field,))

    def fetch_events(
        self, refs: list[base.EventRef], fields: list[str] | None = None,
    ) -> pd.DataFrame:
        rows = []
        for ref in refs:
            try:
                detail = self._client.event(self.sketch_id, ref.collection,
                                            ref.event_id)
            except ts_client.ApiError as exception:
                if exception.status == 404:
                    continue
                raise
            row = {'datetime': detail.get('timestamp'),
                   'message': detail.get('message'),
                   'data_type': detail.get('data_type'),
                   **(detail.get('attributes') or {})}
            if fields:
                row = {k: row.get(k) for k in fields}
            rows.append(row)
        return pd.DataFrame(rows)

    def coverage(
        self,
        data_types: list[str],
        time_window: base.TimeWindow | None = None,
    ) -> dict[str, base.Coverage]:
        if not data_types:
            return {}
        where = self._dialect.compile(filters.any_of('data_type', data_types))
        start, end = _window_bounds(time_window)
        table = self._table('| stats count() as count, min(timestamp) as '
                            'first, max(timestamp) as last by data_type',
                            where, start=start, end=end)
        found = {}
        for record in table.to_dict('records'):
            found[str(record.get('data_type', '')).lower()] = record
        result = {}
        for data_type in data_types:
            record = found.get(data_type.lower())
            if not record or not record.get('count'):
                result[data_type] = base.Coverage(present=False)
                continue
            result[data_type] = base.Coverage(
                present=True, first=_text(record.get('first')),
                last=_text(record.get('last')), count=int(record['count']),
            )
        return result

    def fetch_by_tag(
        self, tag: str, fields: list[str] | None = None,
    ) -> base.SearchResult:
        # TSQ ``tag:`` matches annotation tags once the server has them.
        return self.search('tag:{0:s}'.format(dialect.quote(tag)),
                           return_fields=fields)

    # -- writing ------------------------------------------------------

    def tag_events(self, refs: list[base.EventRef], tags: list[str]) -> None:
        for ref in refs:
            for tag in tags:
                self._annotate(self._client.add_tag, ref, tag)

    def untag_events(self, refs: list[base.EventRef],
                     tags: list[str]) -> None:
        for ref in refs:
            for tag in tags:
                self._annotate(self._client.remove_tag, ref, tag)

    def comment_events(self, refs: list[base.EventRef], body: str) -> None:
        for ref in refs:
            self._annotate(self._client.add_comment, ref, body)

    def label_events(self, refs: list[base.EventRef], label: str) -> None:
        if label == dialect.STAR_LABEL:
            for ref in refs:
                self._annotate(self._client.star, ref)
            return
        # Other labels are stored as tags so analysts can filter on
        # them (``tag:label``).
        self.tag_events(refs, [label])

    def unlabel_events(self, refs: list[base.EventRef], label: str) -> None:
        if label == dialect.STAR_LABEL:
            for ref in refs:
                self._annotate(self._client.unstar, ref)
            return
        self.untag_events(refs, [label])

    def save_view(
        self, name: str, query: str, description: str = '',
    ) -> str:
        """No saved searches on this server: return a UI link instead."""
        del name, description
        return self.link_for(query)

    def link_for(self, query: str) -> str:
        """URL of the sketch's event view running ``query``."""
        return '{0:s}/sketch/{1:s}/events?{2:s}'.format(
            self._ui_url, self.sketch_id, urlencode({'q': query}))

    def _annotate(self, method, ref: base.EventRef, *args: str) -> None:
        if not self._annotations:
            raise NotImplementedError('event annotations')
        try:
            method(self.sketch_id, ref.collection, ref.event_id, *args)
        except ts_client.ApiError as exception:
            if exception.status in (404, 405) and _route_missing(exception):
                self._annotations = False
                raise NotImplementedError('event annotations') from exception
            if exception.status == 404:
                logger.debug('Not annotating %s: event not found.', ref)
                return
            raise


def _event_row(event: dict) -> dict:
    row = {'datetime': event.get('timestamp'),
           'message': event.get('message')}
    row.update(event.get('fields') or {})
    return row


def _table_frame(pipeline: dict) -> pd.DataFrame:
    columns = [c.get('name') for c in pipeline.get('columns') or []]
    return pd.DataFrame(pipeline.get('rows') or [], columns=columns)


def _rename_groups(table: pd.DataFrame, fields) -> pd.DataFrame:
    """``(group cols..., count)`` frame named after ``fields``."""
    columns = [*fields, 'count']
    if table.empty:
        return pd.DataFrame(columns=columns)
    table = table.iloc[:, :len(columns)].copy()
    table.columns = columns
    table['count'] = table['count'].astype(int)
    return table


def _pipe_field(name: str) -> str:
    """A field reference inside a pipe stage."""
    if name == 'datetime':
        return 'timestamp'
    return name if dialect._SIMPLE_FIELD.match(name) else dialect.quote(name)


def _one_field(spec: base.AggregationSpec) -> str:
    if not spec.fields or not spec.fields[0]:
        raise ValueError('{0:s} needs a field'.format(
            base.AggregationKind(spec.kind).value))
    return spec.fields[0]


def _interval(text: str) -> str:
    """``'1h'`` as TSQ wants it; weeks, months, years become days."""
    text = (text or '1d').strip()
    number, unit = text[:-1] or '1', text[-1:]
    if unit in _HISTOGRAM_UNITS and number.isdigit():
        return '{0:s}{1:s}'.format(number, unit)
    days = {'w': 7, 'M': 30, 'y': 365}.get(unit)
    if days and number.isdigit():
        return '{0:d}d'.format(int(number) * days)
    return '1d'


def _route_missing(exception: ts_client.ApiError) -> bool:
    """A 404/405 from routing (no such endpoint), not a missing event."""
    if exception.status == 405:
        return True
    return exception.message.strip().lower() in ('not found', '')


def _window_bounds(
    window: base.TimeWindow | None,
) -> tuple[str | None, str | None]:
    if window is None:
        return None, None
    return window.start or None, window.end or None


def _text(value) -> str | None:
    if value is None or value == '' or pd.isna(value):
        return None
    return str(value)
