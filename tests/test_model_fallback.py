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
"""Tests for the model fallback chain and its circuit breaker."""

from unittest import mock

import pytest

from ghost_investigator import config as inv_config
from ghost_investigator import llm_runtime as lm_errors
from ghost_investigator import model_fallback
from ghost_investigator import usage

_PRIMARY = 'anthropic/primary'
_BACKUP = 'anthropic/backup'


@pytest.fixture(autouse=True)
def _fresh_breakers():
    model_fallback.reset()
    yield
    model_fallback.reset()


def _lm(outcomes: dict[str, list]):
    """A FallbackLM whose calls pop the next outcome per model."""
    calls = []

    def fake_call(self, *args, **kwargs):
        del args, kwargs
        calls.append(self.model)
        outcome = outcomes[self.model].pop(0)
        if isinstance(outcome, BaseException):
            raise outcome
        return outcome

    patcher = mock.patch.object(
        usage.UsageRecordingLM, '__call__', autospec=True,
        side_effect=fake_call)
    patcher.start()
    lm = model_fallback.FallbackLM(
        _PRIMARY, [usage.UsageRecordingLM(_BACKUP)])
    return lm, calls, patcher


class TestFallbackLM:

    def test_primary_answers(self):
        lm, calls, patcher = _lm({_PRIMARY: ['ok']})
        try:
            assert lm(messages=[]) == 'ok'
            assert calls == [_PRIMARY]
        finally:
            patcher.stop()

    def test_billing_error_falls_back_and_stays_out(self):
        lm, calls, patcher = _lm({
            _PRIMARY: [lm_errors.LMBillingError('no credit')],
            _BACKUP: ['b1', 'b2'],
        })
        try:
            assert lm(messages=[]) == 'b1'
            # The primary is skipped for the rest of the process.
            assert lm(messages=[]) == 'b2'
            assert calls == [_PRIMARY, _BACKUP, _BACKUP]
        finally:
            patcher.stop()

    def test_transient_errors_open_breaker_after_threshold(self):
        rate = lm_errors.LMRateLimitError
        lm, calls, patcher = _lm({
            _PRIMARY: [rate('429'), rate('429'), rate('429')],
            _BACKUP: ['b1', 'b2', 'b3', 'b4'],
        })
        try:
            for _ in range(4):
                lm(messages=[])
            assert calls == [
                _PRIMARY, _BACKUP, _PRIMARY, _BACKUP,
                _PRIMARY, _BACKUP, _BACKUP,
            ]
        finally:
            patcher.stop()

    def test_request_error_propagates_without_fallback(self):
        lm, calls, patcher = _lm({
            _PRIMARY: [lm_errors.LMInvalidRequestError('bad input')],
            _BACKUP: ['unused'],
        })
        try:
            with pytest.raises(lm_errors.LMInvalidRequestError):
                lm(messages=[])
            assert calls == [_PRIMARY]
        finally:
            patcher.stop()

    def test_all_failing_raises_last_error(self):
        lm, _, patcher = _lm({
            _PRIMARY: [lm_errors.LMAuthError('bad key')],
            _BACKUP: [lm_errors.LMServerError('500')],
        })
        try:
            with pytest.raises(lm_errors.LMServerError):
                lm(messages=[])
        finally:
            patcher.stop()


class TestBreaker:

    def test_cooldown_expires_and_doubles(self):
        for _ in range(3):
            model_fallback.record_failure('m', model_fallback.TRANSIENT,
                                          now=100.0)
        assert not model_fallback.available('m', now=110.0)
        assert model_fallback.available('m', now=131.0)
        for _ in range(3):
            model_fallback.record_failure('m', model_fallback.TRANSIENT,
                                          now=200.0)
        assert not model_fallback.available('m', now=250.0)
        assert model_fallback.available('m', now=261.0)

    def test_success_resets_transient_count(self):
        transient = model_fallback.TRANSIENT
        model_fallback.record_failure('m', transient, now=0.0)
        model_fallback.record_failure('m', transient, now=0.0)
        model_fallback.record_success('m')
        model_fallback.record_failure('m', transient, now=0.0)
        assert model_fallback.available('m', now=0.0)


    def test_same_model_other_key_has_own_breaker(self):
        bad = usage.UsageRecordingLM(_PRIMARY, api_key='bad')
        good = usage.UsageRecordingLM(_PRIMARY, api_key='good')
        model_fallback.record_failure(
            model_fallback.breaker_key(bad), model_fallback.DETERMINISTIC)
        assert not model_fallback.available(model_fallback.breaker_key(bad))
        assert model_fallback.available(model_fallback.breaker_key(good))
        assert 'bad' not in model_fallback.breaker_key(bad)


class TestConfig:

    def test_fallback_models_parsed_and_built(self):
        model = inv_config._parse_model_config({
            'provider': 'anthropic', 'model': 'primary',
            'fallback_models': [
                {'provider': 'anthropic', 'model': 'backup'},
            ],
        })
        lm = inv_config.build_lm(model)
        assert isinstance(lm, model_fallback.FallbackLM)
        assert [f.model for f in lm.fallbacks] == [_BACKUP]

    def test_no_fallbacks_builds_plain_lm(self):
        model = inv_config._parse_model_config(
            {'provider': 'anthropic', 'model': 'primary'})
        lm = inv_config.build_lm(model)
        assert not isinstance(lm, model_fallback.FallbackLM)
