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
(``server/src/api/v1/schemas.py``) and the event-annotations spec. It
does not evaluate TSQ: plain searches return every stored event (or
the events registered for that exact query), and pipe queries return
whatever table was registered for the exact query text.
"""

from __future__ import annotations

import json as jsonlib
import re
from urllib.parse import unquote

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


def event(event_id: str, message: str, timestamp: str,
          data_type: str = 'test:event', **attributes) -> dict:
    """A stored event."""
    return {'event_id': event_id, 'timeline_id': TIMELINE,
            'timestamp': timestamp, 'message': message,
            'data_type': data_type, 'attributes': dict(attributes)}


class FakeServer:
    """In-memory Timesketch server; pass ``.session`` to ``Client``."""

    def __init__(self, events=None, *, annotations=True,
                 require_refresh=False):
        self.events = list(events or [])
        self.annotations = annotations
        self.require_refresh = require_refresh
        self.tables: dict[str, dict] = {}
        self.query_events: dict[str, list[str]] = {}
        self.errors: dict[str, tuple[int, dict]] = {}
        self.requests: list[tuple[str, str, dict, object]] = []
        self.tags: dict[tuple[str, str], list[dict]] = {}
        self.comments: list[dict] = []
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
        if path == base + '/events/' and method == 'GET':
            return self._search(params)
        if path == base + '/events/count':
            return FakeResponse(200, {'total': len(self._matches(
                params.get('q', ''))), 'elapsed_ms': 1})
        if path == base + '/events/fields':
            keys = sorted({k for e in self.events for k in e['attributes']})
            return FakeResponse(200, {'fields': keys})
        match = re.fullmatch(
            re.escape(base) + r'/events/([^/]+)/([^/]+)(/tags(?:/(.+))?|'
            r'/comments)?', path)
        if match:
            return self._event_route(method, match, json)
        return FakeResponse(404, {'detail': 'Not Found'})

    def _matches(self, query: str) -> list[dict]:
        ids = self.query_events.get(query)
        if ids is None:
            return list(self.events)
        return [e for e in self.events if e['event_id'] in ids]

    def _search(self, params) -> FakeResponse:
        query = params.get('q', '')
        if query in self.errors:
            status, body = self.errors[query]
            return FakeResponse(status, body)
        base = {'elapsed_ms': 1, 'language': 'tsq', 'order': 'asc',
                'prev_cursor': None, 'next_cursor': None, 'warnings': []}
        if '|' in query:
            pipeline = self.tables.get(query)
            if pipeline is None:
                return FakeResponse(400, {'detail': {
                    'message': 'fake has no table for ' + query,
                    'span': None}})
            return FakeResponse(200, {**base, 'events': [],
                                      'total': len(pipeline['rows']),
                                      'pipeline': pipeline})
        matches = self._matches(query)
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
        return {'event_id': stored['event_id'],
                'timeline_id': stored['timeline_id'],
                'timestamp': stored['timestamp'],
                'message': stored['message'], 'timestamp_raw': None,
                'fields': fields, 'starred': False,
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
