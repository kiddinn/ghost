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
"""Model fallback chain with a process-wide circuit breaker.

A model configured with ``fallback_models`` is built as a
``FallbackLM``: each call tries the primary, then each fallback in
order, skipping any model whose breaker is open.

The breaker is shared by every LM in the process and keyed by model,
endpoint and credential (``breaker_key``). A deterministic failure
(bad credentials, no credit, unknown model) opens it for the rest of
the process. A transient one (rate limit, server error, timeout)
opens it after ``_TRANSIENT_THRESHOLD`` consecutive failures, for a
cooldown that doubles on each re-open. A success closes it.

Usage accounting needs nothing extra: each call is recorded by the
LM that answered, under its own model name.
"""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import threading
import time
from collections.abc import Callable
from typing import Any

from ghost_investigator import llm_runtime as exceptions
from ghost_investigator import usage

logger = logging.getLogger(__name__)

_TRANSIENT_THRESHOLD = 3
_FIRST_COOLDOWN_SECONDS = 30.0
_MAX_COOLDOWN_SECONDS = 600.0


# DSPy re-raises engine errors as its own ``LM*`` classes.
# A retry cannot fix these; the model is out for this process.
_DETERMINISTIC = (
    exceptions.LMAuthError, exceptions.LMBillingError,
    exceptions.LMUnsupportedModelError, exceptions.LMNotConfiguredError,
)
# Outages and throttling: worth another model, and later a retry.
_TRANSIENT = (
    exceptions.LMRateLimitError, exceptions.LMServerError,
    exceptions.LMTimeoutError, exceptions.LMTransportError,
)

DETERMINISTIC = 'deterministic'
TRANSIENT = 'transient'


def classify(exception: BaseException) -> str | None:
    """``DETERMINISTIC``, ``TRANSIENT`` or None (not a model outage).

    None covers request errors (bad input, context too long): another
    model is unlikely to do better, so the error propagates.
    """
    if isinstance(exception, _DETERMINISTIC):
        return DETERMINISTIC
    if isinstance(exception, _TRANSIENT):
        return TRANSIENT
    return None


@dataclasses.dataclass
class _Breaker:
    dead: bool = False
    failures: int = 0
    open_until: float = 0.0
    cooldown: float = _FIRST_COOLDOWN_SECONDS


_LOCK = threading.Lock()
_BREAKERS: dict[str, _Breaker] = {}


def breaker_key(lm: Any) -> str:
    """Breaker identity: model, endpoint and a digest of the key.

    Two entries with the same model but other credentials or
    endpoints fail independently (a bad key is not a dead model).
    The key itself is never stored.
    """
    kwargs = getattr(lm, 'kwargs', {}) or {}
    secret = str(kwargs.get('api_key') or '')
    digest = hashlib.sha256(secret.encode()).hexdigest()[:8] if secret else ''
    return '{0}|{1}|{2}'.format(
        lm.model, kwargs.get('api_base') or '', digest)


def _breaker(model: str) -> _Breaker:
    return _BREAKERS.setdefault(model, _Breaker())


def available(model: str, now: float | None = None) -> bool:
    """Whether ``model``'s breaker lets a call through."""
    now = time.monotonic() if now is None else now
    with _LOCK:
        state = _breaker(model)
        return not state.dead and now >= state.open_until


def record_success(model: str) -> None:
    with _LOCK:
        state = _breaker(model)
        if not state.dead:
            _BREAKERS[model] = _Breaker()


def record_failure(
    model: str, kind: str, now: float | None = None,
) -> None:
    """Count a failure; open the breaker when it should open."""
    now = time.monotonic() if now is None else now
    with _LOCK:
        state = _breaker(model)
        if kind == DETERMINISTIC:
            state.dead = True
            return
        state.failures += 1
        if state.failures >= _TRANSIENT_THRESHOLD:
            state.open_until = now + state.cooldown
            state.cooldown = min(state.cooldown * 2, _MAX_COOLDOWN_SECONDS)
            state.failures = 0


def reset() -> None:
    """Close every breaker (tests, and a fresh run in one process)."""
    with _LOCK:
        _BREAKERS.clear()


class FallbackLM(usage.UsageRecordingLM):
    """An LM that falls back to other models when its provider fails.

    Args:
        model: The primary model string.
        fallbacks: LMs to try in order when the primary is out.
        **kwargs: ``dspy.LM`` arguments for the primary.
    """

    def __init__(
        self, model: str, fallbacks: list[Any], **kwargs: Any,
    ) -> None:
        super().__init__(model, **kwargs)
        self.fallbacks = list(fallbacks)

    def copy(self, **overrides: Any) -> 'FallbackLM':
        merged = dict(self.kwargs)
        merged.update(overrides)
        return FallbackLM(
            self.model,
            [fb.copy(**overrides) if hasattr(fb, 'copy') else fb
             for fb in self.fallbacks],
            **merged,
        )

    def _chain(self) -> list[Any]:
        return [self, *self.fallbacks]

    def _pick(self) -> list[Any]:
        """Candidates to try: open breakers skipped, unless all are.

        When every breaker is open, the first model not marked dead
        gets one probe call, so a cooled-down outage cannot stall
        the run.
        """
        ready = [lm for lm in self._chain() if available(breaker_key(lm))]
        if ready:
            return ready
        alive = [lm for lm in self._chain()
                 if not _breaker(breaker_key(lm)).dead]
        return alive[:1]

    def _run(self, call: Callable[[Any], Any]) -> Any:
        last: BaseException | None = None
        for lm in self._pick():
            try:
                result = call(lm)
            except Exception as exception:  # pylint: disable=broad-except
                kind = classify(exception)
                if kind is None:
                    raise
                record_failure(breaker_key(lm), kind)
                logger.warning(
                    'Model %s failed (%s: %s); trying the next one.',
                    lm.model, kind, type(exception).__name__)
                last = exception
                continue
            record_success(breaker_key(lm))
            if lm is not self:
                logger.info('Answered by fallback model %s.', lm.model)
            return result
        if last is not None:
            raise last
        raise RuntimeError(
            'No usable model: every configured model failed with a '
            'credential, billing or unknown-model error.')

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        primary = super().__call__
        return self._run(
            lambda lm: (primary if lm is self else lm)(*args, **kwargs))

    async def acall(self, *args: Any, **kwargs: Any) -> Any:
        primary = super().acall
        last: BaseException | None = None
        for lm in self._pick():
            try:
                result = await (
                    primary if lm is self else lm.acall)(*args, **kwargs)
            except Exception as exception:  # pylint: disable=broad-except
                kind = classify(exception)
                if kind is None:
                    raise
                record_failure(breaker_key(lm), kind)
                last = exception
                continue
            record_success(breaker_key(lm))
            return result
        if last is not None:
            raise last
        raise RuntimeError('No usable model.')
