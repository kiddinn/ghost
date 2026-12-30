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
"""HTTP client for the Timesketch REST API (``/api/v1``).

Targets the rewritten Timesketch server (FastAPI + ClickHouse).
Current Timesketch servers accept hashed ``tak_`` API keys and API
JWTs (for both local and Google OAuth users) via
``Authorization: Bearer <token>``. For backwards compatibility with
older servers that use refresh-token exchange, non-``tak_`` keys also
support ``x-timesketch-refresh-token`` and ``GET /auth/refresh`` on a
401 response.
"""

from __future__ import annotations

import logging
import threading
import time
from typing import Any
from urllib.parse import quote

import requests

from ghost_investigator.backends import base

logger = logging.getLogger(__name__)

API_KEY_PREFIX = 'tak_'
AUTH_HEADER = 'Authorization'
REFRESH_HEADER = 'x-timesketch-refresh-token'
ACCESS_HEADER = 'x-timesketch-access-token'
TIMECLICK_REFRESH_HEADER = 'x-timeclick-refresh-token'
TIMECLICK_ACCESS_HEADER = 'x-timeclick-access-token'
_REFRESH_PATHS = ('/auth/refresh', '/api/v1/auth/refresh')
PAGE_LIMIT = 500
_RETRY_STATUS = frozenset({429, 502, 503, 504})


class ApiError(base.BackendError):
    """A request the server answered with an error status.

    Attributes:
        status: HTTP status code.
        message: The server's ``detail.message`` (or the body text).
        span: ``(start, end)`` of a query syntax error, when given.
    """

    def __init__(
        self, status: int, message: str,
        span: tuple[int, int] | None = None,
    ):
        super().__init__('HTTP {0:d}: {1:s}'.format(status, message))
        self.status = status
        self.message = message
        self.span = span


class AuthError(ApiError):
    """The API key was rejected or has expired."""


class Client:
    """Thin wrapper over ``requests`` for one Timesketch server."""

    def __init__(
        self,
        server_url: str,
        api_key: str,
        *,
        session: requests.Session | None = None,
        timeout: float = 60.0,
        max_retries: int = 3,
        backoff: float = 1.0,
        verify: bool | str = True,
    ):
        """Initialise.

        Args:
            server_url: Base URL, e.g. ``https://timesketch.example``.
            api_key: A Timesketch API key.
            session: Session to use (tests pass a fake).
            timeout: Per-request timeout in seconds.
            max_retries: Retries on connection errors and 429/5xx.
            backoff: Base seconds for exponential backoff.
            verify: TLS verification, as for ``requests``.
        """
        self.server_url = server_url.rstrip('/')
        self.api_url = self.server_url + '/api/v1'
        self._session = session or requests.Session()
        token = (api_key or '').strip()
        self._uses_bearer_api_key = token.startswith(API_KEY_PREFIX)
        if token:
            self._session.headers[AUTH_HEADER] = 'Bearer ' + token
            if not self._uses_bearer_api_key:
                self._session.headers[REFRESH_HEADER] = token
                self._session.headers[TIMECLICK_REFRESH_HEADER] = token
        self._auth_lock = threading.Lock()
        self._timeout = timeout
        self._max_retries = max_retries
        self._backoff = backoff
        self._verify = verify

    # -- transport ----------------------------------------------------

    def request(
        self, method: str, path: str, *,
        params: dict | None = None, json: Any = None,
    ) -> Any:
        """Send a request to ``/api/v1<path>`` and return its JSON.

        Raises:
            AuthError: When the key is rejected.
            ApiError: On any other error status.
            base.BackendError: When the server cannot be reached.
        """
        url = self.api_url + path
        token_before = self._session.headers.get(ACCESS_HEADER)
        response = self._send(method, url, params=params, json=json)
        if response.status_code == 401 and not self._uses_bearer_api_key:
            self._refresh(previous_token=token_before)
            response = self._send(method, url, params=params, json=json)
        if response.status_code >= 400:
            raise _error(response)
        if response.status_code == 204 or not response.content:
            return None
        return _json(response)

    def _send(self, method, url, **kwargs) -> requests.Response:
        for attempt in range(self._max_retries + 1):
            try:
                response = self._session.request(
                    method, url, timeout=self._timeout,
                    verify=self._verify, **kwargs,
                )
            except (requests.ConnectionError, requests.Timeout) as exc:
                if attempt == self._max_retries:
                    raise base.BackendError(
                        'Timesketch unreachable: {0!s}'.format(exc),
                    ) from exc
                self._sleep(attempt, exc)
                continue
            if (response.status_code in _RETRY_STATUS
                    and attempt < self._max_retries):
                self._sleep(attempt, response.status_code)
                continue
            return response
        raise AssertionError('unreachable')

    def _sleep(self, attempt: int, reason: object) -> None:
        wait = self._backoff * (2 ** attempt)
        logger.warning('Timesketch request failed (%s); retrying in %.1fs.',
                       reason, wait)
        time.sleep(wait)

    def _refresh(self, previous_token: str | None = None) -> None:
        with self._auth_lock:
            current = self._session.headers.get(ACCESS_HEADER)
            if current and current != previous_token:
                return
            token = None
            last_error: base.BackendError | None = None
            saw_auth_rejection = False
            for path in _REFRESH_PATHS:
                response = self._send('GET', self.server_url + path)
                if response.status_code < 400:
                    try:
                        payload = _json(response)
                    except base.BackendError as exc:
                        last_error = exc
                        continue
                    if isinstance(payload, dict):
                        token = payload.get('new_access_token')
                    if token:
                        break
                elif response.status_code in (401, 403):
                    saw_auth_rejection = True
            if not token:
                if last_error is not None and not saw_auth_rejection:
                    raise last_error
                raise AuthError(401, 'Timesketch API key rejected or expired')
            self._session.headers[ACCESS_HEADER] = token
            self._session.headers[TIMECLICK_ACCESS_HEADER] = token

    # -- sketches -----------------------------------------------------

    def me(self) -> dict:
        """The authenticated user."""
        return self.request('GET', '/users/me/')

    def sketch(self, sketch_id: str) -> dict:
        """One sketch (``id`` is its 10-character public id)."""
        return self.request('GET', '/sketches/{0:s}/'.format(sketch_id))

    def sketches(self) -> list[dict]:
        """Sketches the user can open (first page)."""
        data = self.request('GET', '/sketches/')
        if isinstance(data, list):
            return data
        if isinstance(data, dict):
            return list(data.get('sketches') or [])
        return []

    def timelines(self, sketch_id: str) -> list[dict]:
        """A sketch's timelines."""
        data = self.request(
            'GET', '/sketches/{0:s}/timelines/'.format(sketch_id))
        return data if isinstance(data, list) else data.get('timelines', [])

    def query_languages(self) -> list[dict]:
        """Query languages the server accepts, with their help text."""
        return self.request('GET', '/query/languages')

    # -- events -------------------------------------------------------

    def search(
        self,
        sketch_id: str,
        query: str,
        *,
        columns: list[str] | None = None,
        limit: int = PAGE_LIMIT,
        cursor: str | None = None,
        order: str = 'asc',
        with_total: bool = False,
        start: str | None = None,
        end: str | None = None,
    ) -> dict:
        """One page of ``GET /events/`` (an ``EventSearchResponse``)."""
        params: dict[str, Any] = {
            'q': query, 'language': 'tsq', 'order': order,
            'limit': min(limit, PAGE_LIMIT),
        }
        if columns:
            params['columns'] = list(columns)
        if cursor:
            params['cursor'] = cursor
        if with_total:
            params['with_total'] = 'true'
        if start:
            params['start'] = start
        if end:
            params['end'] = end
        return self.request(
            'GET', '/sketches/{0:s}/events/'.format(sketch_id),
            params=params)

    def count(
        self,
        sketch_id: str,
        query: str,
        *,
        start: str | None = None,
        end: str | None = None,
    ) -> int:
        """Exact number of events matching a pipe-free query."""
        params: dict[str, Any] = {'q': query, 'language': 'tsq'}
        if start:
            params['start'] = start
        if end:
            params['end'] = end
        data = self.request(
            'GET', '/sketches/{0:s}/events/count'.format(sketch_id),
            params=params)
        return int(data.get('total') or 0)

    def bounds(self, sketch_id: str) -> dict:
        """Overall and filtered forensic timestamp bounds for the sketch."""
        return self.request(
            'GET', '/sketches/{0:s}/events/bounds'.format(sketch_id))

    def fields(self, sketch_id: str) -> list[str]:
        """Attribute names present in the sketch."""
        data = self.request(
            'GET', '/sketches/{0:s}/events/fields'.format(sketch_id))
        return list(data.get('fields') or [])

    def event(self, sketch_id: str, timeline_id: str, event_id: str) -> dict:
        """One event with all its attributes."""
        return self.request('GET', '/sketches/{0:s}/events/{1:s}/{2:s}'.format(
            sketch_id, timeline_id, event_id))

    # -- annotations (event-annotations feature) ----------------------

    def star(self, sketch_id: str, timeline_id: str, event_id: str) -> None:
        """Star an event as an agent (idempotent)."""
        self.request('PUT', _event_path(sketch_id, timeline_id, event_id)
                     + '/star', json={'by_agent': True})

    def unstar(self, sketch_id: str, timeline_id: str, event_id: str) -> None:
        """Remove an event's star (idempotent)."""
        self.request('DELETE', _event_path(sketch_id, timeline_id, event_id)
                     + '/star')

    def add_tag(self, sketch_id: str, timeline_id: str, event_id: str,
                tag: str) -> None:
        """Tag an event as an agent (idempotent)."""
        self.request('POST', _event_path(sketch_id, timeline_id, event_id)
                     + '/tags', json={'tag': tag, 'by_agent': True})

    def remove_tag(self, sketch_id: str, timeline_id: str, event_id: str,
                   tag: str) -> None:
        """Remove a tag from an event (idempotent)."""
        self.request('DELETE', _event_path(sketch_id, timeline_id, event_id)
                     + '/tags/' + quote(tag, safe='/'))

    def add_comment(self, sketch_id: str, timeline_id: str, event_id: str,
                    body: str) -> None:
        """Comment on an event as an agent."""
        self.request('POST', _event_path(sketch_id, timeline_id, event_id)
                     + '/comments', json={'body': body, 'by_agent': True})


def _event_path(sketch_id: str, timeline_id: str, event_id: str) -> str:
    return '/sketches/{0:s}/events/{1:s}/{2:s}'.format(
        sketch_id, timeline_id, event_id)


def _json(response: requests.Response) -> Any:
    """Decode a JSON response body or raise ``BackendError`` with context."""
    try:
        return response.json()
    except ValueError as exc:
        ctype = (response.headers or {}).get('content-type') or 'unknown'
        snippet = ' '.join((response.text or '').split())[:200]
        url = getattr(response, 'url', '') or ''
        raise base.BackendError(
            'Timesketch returned non-JSON response '
            '(HTTP {0:d} from {1:s}, content-type={2:s}): {3!r}'.format(
                response.status_code, url, ctype, snippet,
            )
        ) from exc


def _error(response: requests.Response) -> ApiError:
    """An ``ApiError`` from an error response's ``detail``."""
    message, span = response.text or response.reason or '', None
    try:
        detail = response.json().get('detail')
    except (ValueError, AttributeError):
        detail = None
    if isinstance(detail, dict):
        message = str(detail.get('message') or message)
        raw = detail.get('span')
        if isinstance(raw, (list, tuple)) and len(raw) == 2:
            span = (int(raw[0]), int(raw[1]))
    elif isinstance(detail, str):
        message = detail
    elif isinstance(detail, list) and detail:
        # FastAPI validation errors: [{loc, msg, type}, ...]
        message = '; '.join(str(d.get('msg', d)) for d in detail
                            if isinstance(d, dict)) or message
    # 403 is a permission refusal (e.g. a viewer tagging, an agent
    # starring), not a bad key, so it stays a plain ApiError.
    cls = AuthError if response.status_code == 401 else ApiError
    return cls(response.status_code, message, span)
