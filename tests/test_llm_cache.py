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
"""Tests for the wire-level LLM response cache."""

from unittest import mock

import pytest

from ghost_investigator.llm_cache import (
    CACHE_MODE_OFF,
    CACHE_MODE_READ,
    CACHE_MODE_READWRITE,
    CachedModule,
    LLMResponseCache,
    _derive_key,
    lm_fingerprint,
)


@pytest.fixture
def cache_path(tmp_path):
    return tmp_path / 'cache.db'


@pytest.fixture
def cache(cache_path):
    instance = LLMResponseCache(
        db_path=cache_path, ttl_seconds=3600,
    )
    yield instance
    instance.close()


class _FakePrediction:
    def __init__(self, value: str) -> None:
        self.value = value

    def __eq__(self, other: object) -> bool:
        return (
            isinstance(other, _FakePrediction)
            and self.value == other.value
        )


class _CountingModule:
    def __init__(
        self, return_value: object = None,
    ) -> None:
        self.calls = 0
        self.last_kwargs: dict = {}
        self._return_value = (
            return_value
            if return_value is not None
            else _FakePrediction('result')
        )

    def __call__(self, **kwargs: object) -> object:
        self.calls += 1
        self.last_kwargs = kwargs
        return self._return_value


class _FakeLM:
    def __init__(
        self, model: str, temperature: float,
    ) -> None:
        self.model = model
        self.kwargs = {'temperature': temperature}


class _RecordingAudit:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict, dict]] = []

    def __call__(
        self,
        step: str,
        agent: str,
        inputs: dict,
        outputs: dict,
    ) -> None:
        self.events.append((step, agent, inputs, outputs))


class TestDeriveKey:

    def test_stable_for_same_inputs(self):
        a = _derive_key('Sig', {'x': 1}, 'gpt|0.0')
        b = _derive_key('Sig', {'x': 1}, 'gpt|0.0')
        assert a == b

    def test_kwargs_order_invariant(self):
        a = _derive_key(
            'Sig', {'a': 1, 'b': 2}, 'gpt|0.0',
        )
        b = _derive_key(
            'Sig', {'b': 2, 'a': 1}, 'gpt|0.0',
        )
        assert a == b

    def test_signature_change_invalidates(self):
        a = _derive_key('SigA', {'x': 1}, 'gpt|0.0')
        b = _derive_key('SigB', {'x': 1}, 'gpt|0.0')
        assert a != b

    def test_kwarg_change_invalidates(self):
        a = _derive_key('Sig', {'x': 1}, 'gpt|0.0')
        b = _derive_key('Sig', {'x': 2}, 'gpt|0.0')
        assert a != b

    def test_lm_change_invalidates(self):
        a = _derive_key('Sig', {'x': 1}, 'gpt|0.0')
        b = _derive_key('Sig', {'x': 1}, 'claude|0.0')
        assert a != b


class TestLLMResponseCacheRoundtrip:

    def test_put_get_roundtrip(self, cache):
        key = _derive_key('Sig', {'q': 'hi'}, 'fp')
        cache.put(key, 'Sig', _FakePrediction('hello'))
        assert cache.get(key) == _FakePrediction('hello')

    def test_miss_returns_none(self, cache):
        assert cache.get('nonexistent') is None

    def test_get_after_reopen(self, cache_path):
        first = LLMResponseCache(
            db_path=cache_path, ttl_seconds=3600,
        )
        key = _derive_key('Sig', {'q': 'hi'}, 'fp')
        first.put(key, 'Sig', _FakePrediction('persisted'))
        first.close()
        second = LLMResponseCache(
            db_path=cache_path, ttl_seconds=3600,
        )
        try:
            assert second.get(key) == _FakePrediction(
                'persisted'
            )
        finally:
            second.close()

    def test_ttl_expiry(self, cache_path):
        instance = LLMResponseCache(
            db_path=cache_path, ttl_seconds=10,
        )
        try:
            key = _derive_key('Sig', {'q': 'hi'}, 'fp')
            with mock.patch(
                'ghost_investigator.llm_cache.time.time',
                return_value=1000,
            ):
                instance.put(
                    key, 'Sig', _FakePrediction('x'),
                )
            with mock.patch(
                'ghost_investigator.llm_cache.time.time',
                return_value=2000,
            ):
                assert instance.get(key) is None
        finally:
            instance.close()

    def test_corrupt_value_returns_none(
        self, cache, cache_path,
    ):
        import sqlite3
        key = _derive_key('Sig', {'q': 'hi'}, 'fp')
        cache.put(key, 'Sig', _FakePrediction('ok'))
        conn = sqlite3.connect(str(cache_path))
        try:
            conn.execute(
                'UPDATE cache SET value = ? WHERE key = ?',
                (b'not a pickle', key),
            )
            conn.commit()
        finally:
            conn.close()
        assert cache.get(key) is None


class TestLMFingerprint:

    def test_includes_model_and_temperature(self):
        fp = lm_fingerprint(_FakeLM('gpt-4o', 0.1))
        assert 'gpt-4o' in fp
        assert '0.1' in fp

    def test_handles_none(self):
        assert lm_fingerprint(None) == 'unknown'


class TestCachedModule:

    def test_off_mode_passthrough(self, cache):
        mod = _CountingModule()
        wrapped = CachedModule(
            wrapped=mod,
            signature='craft_query',
            cache=cache,
            mode=CACHE_MODE_OFF,
            lm_provider=lambda: _FakeLM('gpt', 0.0),
        )
        wrapped(x=1)
        wrapped(x=1)
        assert mod.calls == 2

    def test_readwrite_caches_on_second_call(self, cache):
        mod = _CountingModule()
        wrapped = CachedModule(
            wrapped=mod,
            signature='craft_query',
            cache=cache,
            mode=CACHE_MODE_READWRITE,
            lm_provider=lambda: _FakeLM('gpt', 0.0),
        )
        first = wrapped(x=1)
        second = wrapped(x=1)
        assert mod.calls == 1
        assert first == second

    def test_read_mode_does_not_persist_on_miss(self, cache):
        mod = _CountingModule()
        wrapped = CachedModule(
            wrapped=mod,
            signature='craft_query',
            cache=cache,
            mode=CACHE_MODE_READ,
            lm_provider=lambda: _FakeLM('gpt', 0.0),
        )
        wrapped(x=1)
        wrapped(x=1)
        assert mod.calls == 2

    def test_read_mode_uses_existing_entries(self, cache):
        mod = _CountingModule()
        rw = CachedModule(
            wrapped=mod,
            signature='craft_query',
            cache=cache,
            mode=CACHE_MODE_READWRITE,
            lm_provider=lambda: _FakeLM('gpt', 0.0),
        )
        rw(x=1)

        mod_read = _CountingModule(
            return_value=_FakePrediction('uncached'),
        )
        ro = CachedModule(
            wrapped=mod_read,
            signature='craft_query',
            cache=cache,
            mode=CACHE_MODE_READ,
            lm_provider=lambda: _FakeLM('gpt', 0.0),
        )
        ro(x=1)
        assert mod_read.calls == 0

    def test_bypass_cache_kwarg_skips_lookup(self, cache):
        mod = _CountingModule()
        wrapped = CachedModule(
            wrapped=mod,
            signature='craft_query',
            cache=cache,
            mode=CACHE_MODE_READWRITE,
            lm_provider=lambda: _FakeLM('gpt', 0.0),
        )
        wrapped(x=1)
        wrapped(x=1, bypass_cache=True)
        wrapped(x=1)
        assert mod.calls == 2
        assert 'bypass_cache' not in mod.last_kwargs

    def test_kwarg_change_misses(self, cache):
        mod = _CountingModule()
        wrapped = CachedModule(
            wrapped=mod,
            signature='craft_query',
            cache=cache,
            mode=CACHE_MODE_READWRITE,
            lm_provider=lambda: _FakeLM('gpt', 0.0),
        )
        wrapped(schema='A')
        wrapped(schema='B')
        assert mod.calls == 2

    def test_audit_events_emitted(self, cache_path):
        audit = _RecordingAudit()
        cache = LLMResponseCache(
            db_path=cache_path,
            ttl_seconds=3600,
            audit=audit,
        )
        try:
            mod = _CountingModule()
            wrapped = CachedModule(
                wrapped=mod,
                signature='craft_query',
                cache=cache,
                mode=CACHE_MODE_READWRITE,
                lm_provider=lambda: _FakeLM('gpt', 0.0),
            )
            wrapped(x=1)
            wrapped(x=1)
            steps = [event[0] for event in audit.events]
            assert steps == [
                'cache_miss', 'cache_write', 'cache_hit',
            ]
            for _, agent, _, outputs in audit.events:
                assert agent == 'llm_cache'
                assert outputs['signature'] == 'craft_query'
                assert 'key_prefix' in outputs
            write_event = audit.events[1]
            assert write_event[3]['bytes'] > 0
        finally:
            cache.close()

    def test_unknown_mode_raises(self, cache):
        with pytest.raises(ValueError, match='Unknown'):
            CachedModule(
                wrapped=_CountingModule(),
                signature='sig',
                cache=cache,
                mode='bogus',
            )
