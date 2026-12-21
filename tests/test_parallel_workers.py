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
"""Tests for thread-safe shared backend and client components."""

from __future__ import annotations

import concurrent.futures
import threading

from ghost_investigator.backends import caching
from ghost_investigator.backends.timesketch import backend as ts_backend
from ghost_investigator.backends.timesketch import client as ts_client

from tests import timesketch_fake as fake


class TestThreadSafeSharedComponents:

    def test_deduping_backend_concurrent_search_and_coverage(self):
        server = fake.FakeServer([
            fake.event('e1', 'login', '2026-01-01T00:00:00.000000Z',
                       data_type='windows:evtx:record', username='alice'),
        ], evaluate=True)
        client = ts_client.Client('https://ts.example', fake.API_KEY,
                                  session=server.session, backoff=0)
        inner = ts_backend.TimesketchBackend(client, fake.SKETCH)
        dedup = caching.DedupingBackend(inner)

        def worker(i: int):
            res = dedup.search('"username":"alice"',
                               return_fields=['username'])
            cov = dedup.coverage(['windows:evtx:record'])
            return len(res.refs), cov['windows:evtx:record'].present, i

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(worker, range(12)))
        assert all(count == 1 and present for count, present, _ in results)
        assert dedup.queries_deduplicated >= 6

    def test_timesketch_client_refreshes_once_under_concurrent_401(self):
        server = fake.FakeServer([
            fake.event('e1', 'login', '2026-01-01T00:00:00.000000Z',
                       data_type='windows:evtx:record', username='alice'),
        ], require_refresh=True)
        client = ts_client.Client('https://ts.example', fake.API_KEY,
                                  session=server.session, backoff=0)
        barrier = threading.Barrier(4, timeout=2.0)

        def call(_: int):
            barrier.wait()
            return client.fields(fake.SKETCH)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(call, range(4)))
        assert all(r == ['username'] for r in results)
        refresh_calls = [p for _, p, _, _ in server.requests
                         if p == '/auth/refresh']
        assert len(refresh_calls) == 1
