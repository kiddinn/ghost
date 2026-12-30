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
"""A sketch on the rewritten Timesketch server, and how to connect."""

from __future__ import annotations

import dataclasses
import os
import re

from ghost_investigator.backends.timesketch import client as ts_client

SERVER_ENV = 'TIMESKETCH_SERVER_URL'
API_KEY_ENV = 'TIMESKETCH_API_KEY'

# Sketch public ids are 10 Crockford Base32 characters.
_SKETCH_ID = re.compile(r'^[0-9A-HJKMNP-TV-Za-hjkmnp-tv-z]{10}$')


@dataclasses.dataclass
class Sketch:
    """One sketch the investigation runs against.

    Attributes:
        id: The sketch's 10-character public id.
        name: Display name.
        description: Description, possibly empty.
        events: Event count the server reported.
        client: The authenticated API client.
        ui_url: Web UI base URL for evidence links.
    """

    id: str
    name: str
    description: str
    events: int
    client: ts_client.Client
    ui_url: str | None = None

    def backend(self, **kwargs):
        """A ``TimesketchBackend`` for this sketch."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.timesketch.backend import (
            TimesketchBackend,
        )
        return TimesketchBackend(
            self.client, self.id, ui_url=self.ui_url, **kwargs)


def is_sketch_id(value: str) -> bool:
    """Whether ``value`` looks like a sketch public id."""
    return bool(_SKETCH_ID.match(value or ''))


def connect_client(
    server_url: str | None = None,
    api_key: str | None = None,
    *,
    verify: bool | str = True,
    session=None,
) -> ts_client.Client:
    """Create an authenticated ``Client`` for a Timesketch server.

    ``server_url`` and ``api_key`` fall back to the
    ``TIMESKETCH_SERVER_URL`` and ``TIMESKETCH_API_KEY`` environment
    variables.

    Raises:
        ValueError: When the server or API key is missing.
    """
    server_url = server_url or os.environ.get(SERVER_ENV)
    api_key = api_key or os.environ.get(API_KEY_ENV)
    if not server_url:
        raise ValueError(
            'no Timesketch server: pass --server, set {0:s} or '
            'timesketch.server_url in the config'.format(SERVER_ENV))
    if not api_key:
        raise ValueError(
            'no API key: set {0:s} (create one in the Timesketch '
            'UI under your profile)'.format(API_KEY_ENV))
    return ts_client.Client(
        server_url, api_key, verify=verify, session=session)


def connect(
    sketch_id: str,
    server_url: str | None = None,
    api_key: str | None = None,
    *,
    ui_url: str | None = None,
    verify: bool | str = True,
    session=None,
) -> Sketch:
    """Open ``sketch_id`` on a Timesketch server.

    ``server_url`` and ``api_key`` fall back to the
    ``TIMESKETCH_SERVER_URL`` and ``TIMESKETCH_API_KEY`` environment
    variables.

    Raises:
        ValueError: When the server, key or sketch id is missing or
            malformed.
        ts_client.AuthError: When the key is rejected.
        ts_client.ApiError: When the sketch cannot be opened.
        base.BackendError: When the server cannot be reached.
    """
    client = connect_client(
        server_url, api_key, verify=verify, session=session)
    sketch_id = (sketch_id or '').strip()
    if not is_sketch_id(sketch_id):
        raise ValueError(
            '{0!r} is not a sketch id; ids are the 10 characters after '
            '/sketch/ in the sketch URL'.format(sketch_id))
    data = client.sketch(sketch_id)
    return Sketch(
        id=str(data.get('id') or sketch_id),
        name=data.get('display_name') or data.get('name') or '',
        description=data.get('description') or '',
        events=int(data.get('events') or 0),
        client=client,
        ui_url=ui_url,
    )
