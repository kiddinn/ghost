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
"""A fake of the Timesketch REST API at the ``requests.Session`` level.

Mirrors the response shapes of github.com/timesketch/timesketch
(``server/src/api/v1/schemas.py``) and the event-annotations spec.

Two modes:

* Scripted (default, for unit tests): plain searches return every
  stored event (or the events registered for that exact query), and
  pipe queries return whatever table was registered for the query.
* ``evaluate=True`` (for evals): queries run through the in-memory TSQ
  engine (``evals.engine.tsq``), and every query lands in
  ``query_log``.
"""

from __future__ import annotations

import dataclasses
import datetime
import json as jsonlib
import re
from typing import Any
from urllib.parse import unquote

from evals.engine import matching
from evals.engine import tsq

_DATE_ONLY = re.compile(r'^\d{4}-\d{2}-\d{2}$')

SKETCH = 'AB12CD34EF'
TIMELINE = 'tl-0000000000000000000001'
API_KEY = 'test-api-key'
ACCESS_TOKEN = 'access-1'


class FakeResponse:
    """The parts of ``requests.Response`` the client reads."""

    def __init__(self, status_code: int, body=None):
        self.status_code = status_code
        self._body = body
        self.content = b'' if body is None else jsonlib.dumps(body).encode()
        self.text = self.content.decode()
        self.reason = ''

    def json(self):
        if self._body is None:
            raise ValueError('no body')
        return self._body


@dataclasses.dataclass
class QueryLogEntry:
    """One query the investigator sent (evaluating mode)."""

    kind: str
    query: Any
    hits: int | None = None
    error: str | None = None
    unsupported: bool = False


def event(event_id: str, message: str, timestamp: str,
          data_type: str = 'test:event', **attributes) -> dict:
    """A stored event."""
    return {'event_id': event_id, 'timeline_id': TIMELINE,
            'timestamp': timestamp, 'message': message,
            'data_type': data_type, 'attributes': dict(attributes)}


class FakeServer:
    """In-memory Timesketch server; pass ``.session`` to ``Client``."""

    def __init__(self, events=None, *, annotations=True,
                 bounds=True, require_refresh=False, evaluate=False):
        self.events = list(events or [])
        self.evaluate = evaluate
        self.query_log: list[QueryLogEntry] = []
        self.annotations = annotations
        self.bounds = bounds
        self.total_capped = False
        self.require_refresh = require_refresh
        self.tables: dict[str, dict] = {}
        self.query_events: dict[str, list[str]] = {}
        self.errors: dict[str, tuple[int, dict]] = {}
        self.requests: list[tuple[str, str, dict, object]] = []
        self.stars: dict[tuple[str, str], dict] = {}
        self.tags: dict[tuple[str, str], list[dict]] = {}
        self.comments: list[dict] = []
        self.timeline_names: dict[str, str] = {}
        self.sketches_list: list[dict] | None = None
        self.session = _Session(self)

    # -- scenario setup -----------------------------------------------

    def table(self, query: str, columns: list[str], rows: list[list],
              truncated: bool = False) -> None:
        """Answer the pipe query ``query`` with a table."""
        self.tables[query] = {
            'kind': 'table',
            'columns': [{'name': c, 'type': 'String'} for c in columns],
            'rows': rows, 'drill_queries': [], 'truncated': truncated,
        }

    def error(self, query: str, message: str, span=None,
              status: int = 400) -> None:
        """Reject ``query`` like the server's query parser does."""
        self.errors[query] = (status, {'detail': {
            'message': message, 'span': list(span) if span else None}})

    def matching(self, query: str, event_ids: list[str]) -> None:
        """Plain search ``query`` returns only these events."""
        self.query_events[query] = event_ids

    def searches(self) -> list[dict]:
        """Params of every event search sent, in order."""
        return [p for m, path, p, _ in self.requests
                if m == 'GET' and path.endswith('/events/')]

    # -- dispatch -----------------------------------------------------

    def handle(self, method, url, params=None, json=None, headers=None):
        params = dict(params or {})
        path = url.split('://', 1)[-1].split('/', 1)[-1]
        path = '/' + path
        self.requests.append((method, path, params, json))
        if path == '/auth/refresh':
            if headers.get('x-timesketch-refresh-token') != API_KEY:
                return FakeResponse(401, {'detail': 'bad token'})
            return FakeResponse(200, {'new_access_token': ACCESS_TOKEN})
        if self.require_refresh and (
                headers.get('x-timesketch-access-token') != ACCESS_TOKEN):
            return FakeResponse(401, {'detail': 'Not authenticated'})
        if path == '/api/v1/sketches/' and method == 'GET':
            sketches = self.sketches_list
            if sketches is None:
                sketches = [{
                    'id': SKETCH, 'display_name': 'Test sketch',
                    'description': 'A sketch for tests',
                    'timelines': 1, 'events': len(self.events),
                    'user': {'username': 'analyst'}, 'role': 'owner',
                }]
            return FakeResponse(200, {'sketches': sketches})
        base = '/api/v1/sketches/' + SKETCH
        if path == base + '/' and method == 'GET':
            return FakeResponse(200, {
                'id': SKETCH, 'display_name': 'Test sketch',
                'description': 'A sketch for tests',
                'timelines': 1, 'events': len(self.events),
                'user': {'username': 'analyst'}, 'role': 'owner',
                'user_roles': None, 'group_roles': None,
            })
        if path.startswith('/api/v1/sketches/') and path.count('/') == 5:
            return FakeResponse(404, {'detail': 'Sketch not found'})
        if path == base + '/timelines/' and method == 'GET':
            counts: dict[str, int] = {}
            for ev in self.events:
                tl_id = str(ev.get('timeline_id') or TIMELINE)
                counts[tl_id] = counts.get(tl_id, 0) + 1
            timelines = [
                {
                    'id': tl_id,
                    'display_name': self.timeline_names.get(tl_id, tl_id),
                    'num_events': count,
                    'status': 'READY',
                }
                for tl_id, count in sorted(counts.items())
            ]
            return FakeResponse(200, {'timelines': timelines})
        if path == base + '/events/' and method == 'GET':
            return self._search(params)
        if path == base + '/events/count':
            try:
                total = len(self._matches(
                    params.get('q', ''),
                    start=params.get('start'), end=params.get('end')))
            except ValueError as exception:
                return _bad_query(exception)
            return FakeResponse(200, {'total': total, 'elapsed_ms': 1})
        if path == base + '/events/bounds':
            if not self.bounds:
                return FakeResponse(404, {'detail': 'Not Found'})
            timestamps = sorted(e['timestamp'] for e in self.events
                                if e.get('timestamp'))
            return FakeResponse(200, {
                'first': timestamps[0] if timestamps else None,
                'last': timestamps[-1] if timestamps else None,
                'first_dated': None, 'last_past': None, 'active_end': None,
                'busiest_day': None, 'busiest_day_count': None,
            })
        if path == base + '/events/fields':
            keys = sorted({k for e in self.events for k in e['attributes']})
            return FakeResponse(200, {'fields': keys})
        match = re.fullmatch(
            re.escape(base) + r'/events/([^/]+)/([^/]+)(/star|/tags(?:/(.+))?|'
            r'/comments)?', path)
        if match:
            return self._event_route(method, match, json)
        return FakeResponse(404, {'detail': 'Not Found'})

    def _matches(
        self,
        query: str,
        *,
        start: str | None = None,
        end: str | None = None,
    ) -> list[dict]:
        ids = self.query_events.get(query)
        if ids is not None:
            rows = [e for e in self.events if e['event_id'] in ids]
        elif not self.evaluate:
            rows = list(self.events)
        else:
            predicate = tsq.compile_search(query)
            rows = sorted((e for e in self.events
                           if predicate(self._view(e))),
                          key=lambda e: e['timestamp'])
        if start or end:
            rows = _filter_time_range(rows, start, end)
        return rows

    def _view(self, stored: dict) -> dict:
        """An event as the TSQ engine sees it (annotations included)."""
        key = (stored['timeline_id'], stored['event_id'])
        return {**stored,
                'starred': key in self.stars,
                'tags': [t['tag'] for t in self.tags.get(key, [])],
                'comments': [c for c in self.comments
                             if c['event'] == key]}

    def _logged(self, params) -> QueryLogEntry | None:
        """The log entry for this search (first page only)."""
        if not self.evaluate or params.get('cursor'):
            return None
        entry = QueryLogEntry(kind='search', query=params.get('q', ''))
        self.query_log.append(entry)
        return entry

    def _evaluate_search(self, query, params, base, entry) -> FakeResponse:
        try:
            search, stages = tsq.split(query)
            matches = self._matches(
                search, start=params.get('start'), end=params.get('end'))
            pipeline = (tsq.run_pipeline([self._view(e) for e in matches],
                                         stages) if stages else None)
        except ValueError as exception:
            if entry is not None:
                entry.error = str(exception)
                entry.unsupported = isinstance(
                    exception, matching.UnsupportedQueryError)
            return _bad_query(exception)
        if entry is not None:
            entry.kind = 'pipe' if stages else 'search'
            entry.hits = len(matches)
        if pipeline is None:
            return None
        events = [self._item(e, []) for e in pipeline.pop('events', [])]
        return FakeResponse(200, {**base, 'events': events,
                                  'total': len(pipeline['rows'] or events),
                                  'pipeline': pipeline})

    def _search(self, params) -> FakeResponse:
        query = params.get('q', '')
        if query in self.errors:
            status, body = self.errors[query]
            return FakeResponse(status, body)
        base = {'elapsed_ms': 1, 'language': 'tsq', 'order': 'asc',
                'prev_cursor': None, 'next_cursor': None, 'warnings': []}
        if self.evaluate and query not in self.tables:
            entry = self._logged(params)
            response = self._evaluate_search(query, params, base, entry)
            if response is not None:
                return response
        elif '|' in query:
            pipeline = self.tables.get(query)
            if pipeline is None:
                return FakeResponse(400, {'detail': {
                    'message': 'fake has no table for ' + query,
                    'span': None}})
            return FakeResponse(200, {**base, 'events': [],
                                      'total': len(pipeline['rows']),
                                      'pipeline': pipeline})
        matches = self._matches(
            query, start=params.get('start'), end=params.get('end'))
        start = int(params.get('cursor') or 0)
        limit = int(params.get('limit', 100))
        page = matches[start:start + limit]
        columns = params.get('columns') or []
        if isinstance(columns, str):
            columns = [columns]
        events = [self._item(e, columns) for e in page]
        nxt = start + limit if start + limit < len(matches) else None
        return FakeResponse(200, {
            **base, 'events': events,
            'total': (len(matches) if params.get('with_total') == 'true'
                      else None),
            'total_capped': (self.total_capped
                             if params.get('with_total') == 'true' else False),
            'next_cursor': str(nxt) if nxt is not None else None,
        })

    def _item(self, stored: dict, columns: list[str]) -> dict:
        fields = {}
        for col in columns:
            if col == 'data_type':
                fields[col] = stored['data_type']
            else:
                fields[col] = str(stored['attributes'].get(col, ''))
        key = (stored['timeline_id'], stored['event_id'])
        star = self.stars.get(key)
        return {'event_id': stored['event_id'],
                'timeline_id': stored['timeline_id'],
                'timestamp': stored['timestamp'],
                'message': stored['message'], 'timestamp_raw': None,
                'fields': fields, 'starred': star is not None,
                'starred_by_agent': bool(star and star.get('by_agent')),
                'tags': self.tags.get(key, []), 'comment_count': 0}

    def _event_route(self, method, match, body) -> FakeResponse:
        timeline_id, event_id, sub, tag = match.groups()
        stored = next((e for e in self.events
                       if e['event_id'] == event_id
                       and e['timeline_id'] == timeline_id), None)
        if sub is None and method == 'GET':
            if stored is None:
                return FakeResponse(404, {'detail': 'Event not found'})
            return FakeResponse(200, {
                **self._item(stored, []), 'data_type': stored['data_type'],
                'attributes': stored['attributes'], 'comments': []})
        if not self.annotations:
            return FakeResponse(404, {'detail': 'Not Found'})
        if stored is None:
            return FakeResponse(404, {'detail': 'Event not found'})
        key = (timeline_id, event_id)
        if sub == '/star' and method == 'PUT':
            by_agent = bool((body or {}).get('by_agent', False))
            self.stars[key] = {'by_agent': by_agent}
            return FakeResponse(200, {'starred': True, 'by_agent': by_agent,
                                      'author': None, 'created_at': None})
        if sub == '/star' and method == 'DELETE':
            self.stars.pop(key, None)
            return FakeResponse(200, {'starred': False, 'by_agent': False,
                                      'author': None, 'created_at': None})
        if sub == '/tags' and method == 'POST':
            tags = self.tags.setdefault(key, [])
            if not any(t['tag'] == body['tag'] for t in tags):
                tags.append({'tag': body['tag'],
                             'by_agent': body.get('by_agent', False)})
            return FakeResponse(200, {'tag': body['tag']})
        if sub and sub.startswith('/tags/') and method == 'DELETE':
            name = unquote(tag)
            self.tags[key] = [t for t in self.tags.get(key, [])
                              if t['tag'] != name]
            return FakeResponse(204)
        if sub == '/comments' and method == 'POST':
            self.comments.append({'event': key, **body})
            return FakeResponse(201, {'body': body['body']})
        return FakeResponse(405, {'detail': 'Method Not Allowed'})


def _filter_time_range(
    events: list[dict], start: str | None, end: str | None,
) -> list[dict]:
    """Filter ``events`` by ISO-8601 UTC ``start`` / ``end`` bounds."""
    start_dt = matching.to_datetime(start) if start else None
    end_dt = matching.to_datetime(end) if end else None
    end_exclusive = bool(end and _DATE_ONLY.match(end.strip()))
    if end_dt is not None and end_exclusive:
        end_dt = end_dt + datetime.timedelta(days=1)
    out = []
    for item in events:
        when = matching.to_datetime(item.get('timestamp'))
        if when is None:
            continue
        if start_dt is not None and when < start_dt:
            continue
        if end_dt is not None and (when >= end_dt if end_exclusive
                                   else when > end_dt):
            continue
        out.append(item)
    return out


def _bad_query(exception: Exception) -> FakeResponse:
    """A 400 like the server's query parser returns."""
    return FakeResponse(400, {'detail': {'message': str(exception),
                                         'span': None}})


def from_fixture(events, timeline_id: str = TIMELINE) -> list[dict]:
    """Stored events from eval fixture dicts (flat event dicts).

    ``_id`` becomes ``event_id`` and ``datetime`` the timestamp; other
    fields become attributes. Fixture ``tag``/``label`` lists are
    dropped (scenarios start untagged).
    """
    stored = []
    for position, source in enumerate(events):
        attributes = {
            k: v for k, v in source.items()
            if k not in ('_id', '_index', 'datetime', 'timestamp',
                         'message', 'data_type', 'tag', 'label')
        }
        stored.append({
            'event_id': str(source.get('_id') or
                            'ev{0:06d}'.format(position)),
            'timeline_id': timeline_id,
            'timestamp': str(source.get('datetime')
                             or source.get('timestamp') or ''),
            'message': str(source.get('message') or ''),
            'data_type': str(source.get('data_type') or ''),
            'attributes': attributes,
        })
    return stored


class _Session:
    """Stands in for ``requests.Session``."""

    def __init__(self, server: FakeServer):
        self._server = server
        self.headers: dict[str, str] = {}

    def request(self, method, url, params=None, json=None, timeout=None,
                verify=None):
        del timeout, verify
        return self._server.handle(method, url, params=params, json=json,
                                   headers=dict(self.headers))

    def close(self):
        pass
