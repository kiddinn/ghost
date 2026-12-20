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
"""Tests for ``ExtractionCache`` (v4 Phase 9.9)."""

import time
from pathlib import Path

import pytest

from ghost_investigator.tools.extraction_cache import (
    ExtractionCache,
)


@pytest.fixture
def artefact(tmp_path: Path) -> str:
    p = tmp_path / 'msg.eml'
    p.write_bytes(b'Date: Sun, 16 Feb 2014 12:55:09 -0500\n')
    return str(p)


@pytest.fixture
def cache(tmp_path: Path) -> ExtractionCache:
    return ExtractionCache(tmp_path / 'cache.db')


class TestRoundtrip:

    def test_put_then_get_returns_cached(self, cache, artefact):
        cache.put(
            local_path=artefact, worker='grep',
            pattern='^Date:', params={'case_insensitive': False},
            stdout='Date: Sun, 16 Feb 2014 12:55:09 -0500',
        )
        out = cache.get(
            local_path=artefact, worker='grep',
            pattern='^Date:', params={'case_insensitive': False},
        )
        assert out == 'Date: Sun, 16 Feb 2014 12:55:09 -0500'

    def test_miss_returns_none(self, cache, artefact):
        out = cache.get(
            local_path=artefact, worker='grep',
            pattern='^Never-Set:', params={},
        )
        assert out is None

    def test_different_pattern_different_key(self, cache, artefact):
        cache.put(
            local_path=artefact, worker='grep',
            pattern='^Date:', params={},
            stdout='one',
        )
        cache.put(
            local_path=artefact, worker='grep',
            pattern='^Received:', params={},
            stdout='two',
        )
        assert cache.get(
            local_path=artefact, worker='grep',
            pattern='^Date:', params={},
        ) == 'one'
        assert cache.get(
            local_path=artefact, worker='grep',
            pattern='^Received:', params={},
        ) == 'two'

    def test_param_dict_order_insensitive(self, cache, artefact):
        cache.put(
            local_path=artefact, worker='grep',
            pattern='^x', params={'a': 1, 'b': 2},
            stdout='hit',
        )
        out = cache.get(
            local_path=artefact, worker='grep',
            pattern='^x', params={'b': 2, 'a': 1},
        )
        assert out == 'hit'

    def test_different_artefact_different_key(
        self, cache, tmp_path,
    ):
        a = tmp_path / 'a.eml'
        a.write_bytes(b'Date: 2014 -0500\n')
        b = tmp_path / 'b.eml'
        b.write_bytes(b'Date: 2024 -0800\n')
        cache.put(
            local_path=str(a), worker='grep',
            pattern='^Date:', params={},
            stdout='A',
        )
        cache.put(
            local_path=str(b), worker='grep',
            pattern='^Date:', params={},
            stdout='B',
        )
        assert cache.get(
            local_path=str(a), worker='grep',
            pattern='^Date:', params={},
        ) == 'A'
        assert cache.get(
            local_path=str(b), worker='grep',
            pattern='^Date:', params={},
        ) == 'B'

    def test_empty_stdout_not_cached(self, cache, artefact):
        cache.put(
            local_path=artefact, worker='grep',
            pattern='^x', params={}, stdout='',
        )
        out = cache.get(
            local_path=artefact, worker='grep',
            pattern='^x', params={},
        )
        assert out is None


class TestTTL:

    def test_stale_entry_evicted(self, tmp_path, artefact):
        c = ExtractionCache(tmp_path / 'cache.db', ttl_seconds=1)
        c.put(
            local_path=artefact, worker='grep',
            pattern='^Date:', params={}, stdout='hit',
        )
        # Sleep past TTL.
        time.sleep(1.1)
        out = c.get(
            local_path=artefact, worker='grep',
            pattern='^Date:', params={},
        )
        assert out is None


class TestSafety:

    def test_missing_artefact_path_returns_none(self, cache, tmp_path):
        # Hashing failure → cache becomes a no-op for that artefact.
        out = cache.get(
            local_path=str(tmp_path / 'nope'),
            worker='grep', pattern='^x', params={},
        )
        assert out is None

    def test_put_with_missing_path_is_no_op(self, cache, tmp_path):
        # Should not raise; effectively skips the write.
        cache.put(
            local_path=str(tmp_path / 'nope'),
            worker='grep', pattern='^x', params={},
            stdout='ignored',
        )
        # Subsequent get returns None (write was skipped).
        assert cache.get(
            local_path=str(tmp_path / 'nope'),
            worker='grep', pattern='^x', params={},
        ) is None


class TestDispatcherIntegration:
    """``extract_from_artifact`` consults the cache when given."""

    def test_dispatcher_hits_cache(self, tmp_path, cache):
        # Seed the cache with a synthetic value, then call the
        # dispatcher with a path whose actual grep would return
        # something different. The cached value wins.
        artefact = tmp_path / 'msg.eml'
        artefact.write_bytes(b'Date: real value\n')
        cache.put(
            local_path=str(artefact), worker='grep',
            pattern='^Date:', params={'case_insensitive': False},
            stdout='CACHED VALUE',
        )

        from ghost_investigator.tools.openrelik_tools import (
            extract_from_artifact,
        )
        out = extract_from_artifact(
            local_path=str(artefact),
            worker='grep',
            params={
                'pattern': '^Date:',
                'case_insensitive': False,
            },
            cache=cache,
        )
        assert out == 'CACHED VALUE'

    def test_dispatcher_caches_on_miss(self, tmp_path, cache):
        # On a miss, the dispatcher should run the plugin AND write
        # the result into the cache for next time.
        artefact = tmp_path / 'msg.eml'
        artefact.write_bytes(
            b'Date: Sun, 16 Feb 2014 12:55:09 -0500\n',
        )
        from ghost_investigator.tools.openrelik_tools import (
            extract_from_artifact,
        )
        out_first = extract_from_artifact(
            local_path=str(artefact),
            worker='grep',
            params={'pattern': '^Date:'},
            cache=cache,
        )
        assert '-0500' in out_first
        # Second call should be served from cache (we can't easily
        # observe that without instrumentation, but the result is
        # deterministic anyway).
        out_second = extract_from_artifact(
            local_path=str(artefact),
            worker='grep',
            params={'pattern': '^Date:'},
            cache=cache,
        )
        assert out_first == out_second


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
