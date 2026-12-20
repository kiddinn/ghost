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
"""Wire-level LLM response cache backed by SQLite.

Caches ``dspy.Prediction`` results keyed by a sha256 of the
signature qualname, canonicalised kwargs, and an LM fingerprint.

Schema invalidation is automatic: the schema description (or any
other input) is part of ``kwargs`` and therefore part of the key,
so any change in the input forces a miss.
"""

from __future__ import annotations

import hashlib
import json
import logging
import pickle
import sqlite3
import time
from pathlib import Path
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghost_investigator.audit import AuditLogger


logger = logging.getLogger('ghost_investigator.llm_cache')

CACHE_MODE_OFF = 'off'
CACHE_MODE_READ = 'read'
CACHE_MODE_READWRITE = 'readwrite'
_VALID_MODES = frozenset(
    {CACHE_MODE_OFF, CACHE_MODE_READ, CACHE_MODE_READWRITE}
)

_PICKLE_PROTOCOL = pickle.HIGHEST_PROTOCOL
_KEY_PREFIX_LENGTH = 12


def _derive_key(
    signature_qualname: str,
    kwargs: dict,
    lm_fingerprint: str,
) -> str:
    """Return a stable hex digest for a cache lookup.

    The key is the sha256 of three null-separated parts:
    the signature class qualname, a JSON dump of the kwargs
    with sorted keys, and an LM fingerprint string.

    Args:
        signature_qualname: The DSPy signature class
            ``__qualname__``.
        kwargs: The kwargs that would be passed to the
            wrapped DSPy module.
        lm_fingerprint: A stable identifier for the active
            language model.

    Returns:
        Hex sha256 digest.
    """
    canonical = json.dumps(
        kwargs,
        sort_keys=True,
        default=str,
        ensure_ascii=False,
    )
    payload = '\0'.join(
        (signature_qualname, canonical, lm_fingerprint)
    )
    return hashlib.sha256(payload.encode('utf-8')).hexdigest()


class LLMResponseCache:
    """SQLite-backed cache for DSPy prediction results.

    Args:
        db_path: Filesystem path to the cache SQLite file.
            Parent directories are created if missing.
        ttl_seconds: Maximum age of a cached entry before it
            is treated as a miss.
        audit: Optional audit logger; receives
            ``cache_hit`` / ``cache_miss`` / ``cache_write``
            events.
    """

    def __init__(
        self,
        db_path: Path,
        ttl_seconds: int,
        audit: 'AuditLogger | None' = None,
    ) -> None:
        self._db_path = Path(db_path)
        self._ttl = int(ttl_seconds)
        self._audit = audit
        self._db_path.parent.mkdir(
            parents=True, exist_ok=True,
        )
        self._conn = sqlite3.connect(
            str(self._db_path), isolation_level=None,
        )
        self._init_schema()

    def _init_schema(self) -> None:
        self._conn.execute(
            'CREATE TABLE IF NOT EXISTS cache ('
            'key TEXT PRIMARY KEY, '
            'signature TEXT NOT NULL, '
            'value BLOB NOT NULL, '
            'created_at INTEGER NOT NULL'
            ')'
        )
        self._conn.execute(
            'CREATE INDEX IF NOT EXISTS '
            'idx_cache_created_at ON cache(created_at)'
        )

    def derive_key(
        self,
        signature_qualname: str,
        kwargs: dict,
        lm_fingerprint: str,
    ) -> str:
        """Return the cache key for a given call."""
        return _derive_key(
            signature_qualname, kwargs, lm_fingerprint,
        )

    def get(self, key: str) -> object | None:
        """Return the cached prediction, or ``None`` on miss.

        A row that exceeds ``ttl_seconds`` is treated as a
        miss. A row whose payload fails to unpickle is also
        treated as a miss and silently skipped.

        Args:
            key: The cache key returned by ``derive_key``.

        Returns:
            The unpickled object, or ``None``.
        """
        row = self._conn.execute(
            'SELECT value, created_at FROM cache '
            'WHERE key = ?',
            (key,),
        ).fetchone()
        if row is None:
            return None
        value_blob, created_at = row
        if int(time.time()) - int(created_at) > self._ttl:
            return None
        try:
            return pickle.loads(value_blob)
        except (
            pickle.UnpicklingError,
            AttributeError,
            EOFError,
            TypeError,
        ) as exc:
            logger.debug(
                'Discarding corrupt cache row %s: %s',
                key[:_KEY_PREFIX_LENGTH], exc,
            )
            return None

    def put(
        self,
        key: str,
        signature: str,
        value: object,
    ) -> int:
        """Store a prediction under ``key``.

        Args:
            key: The cache key.
            signature: The signature qualname (for diagnostics).
            value: The object to pickle and persist.

        Returns:
            Number of bytes written for the value blob.
        """
        blob = pickle.dumps(value, protocol=_PICKLE_PROTOCOL)
        self._conn.execute(
            'INSERT OR REPLACE INTO cache '
            '(key, signature, value, created_at) '
            'VALUES (?, ?, ?, ?)',
            (key, signature, blob, int(time.time())),
        )
        return len(blob)

    def emit(
        self,
        event: str,
        signature: str,
        key: str,
        extra: dict | None = None,
    ) -> None:
        """Emit a cache audit event if an audit logger is set."""
        if self._audit is None:
            return
        outputs: dict = {
            'signature': signature,
            'key_prefix': key[:_KEY_PREFIX_LENGTH],
        }
        if extra:
            outputs.update(extra)
        self._audit(event, 'llm_cache', {}, outputs)

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        self._conn.close()


def lm_fingerprint(lm: object) -> str:
    """Return a stable identifier for an active DSPy LM.

    Includes the model name, temperature, and reasoning effort
    (which change the response) only — API key,
    base URL, and max-tokens are intentionally excluded
    because they can vary between deployments without
    affecting the response semantics.

    Args:
        lm: A ``dspy.LM``-like object, or ``None``.

    Returns:
        A short string identifier; ``'unknown'`` if the LM
        could not be inspected.
    """
    if lm is None:
        return 'unknown'
    model = getattr(lm, 'model', None) or 'unknown-model'
    kwargs = getattr(lm, 'kwargs', None) or {}
    temperature = kwargs.get('temperature', '')
    effort = kwargs.get('reasoning_effort')
    if effort is None:
        return '{0!s}|{1!s}'.format(model, temperature)
    return '{0!s}|{1!s}|{2!s}'.format(model, temperature, effort)


class CachedModule:
    """Callable wrapper around a DSPy module backed by a cache.

    On call, the wrapper:
      1. Pops ``bypass_cache`` from kwargs (default ``False``).
      2. If mode is ``off`` or ``bypass_cache`` is true,
         delegates to the wrapped module unconditionally.
      3. Otherwise derives a key from the signature qualname,
         the kwargs, and the active LM fingerprint; tries the
         cache; on hit, returns it. On miss, invokes the
         wrapped module and (if mode is ``readwrite``)
         persists the result.

    Args:
        wrapped: The underlying DSPy module (e.g.
            ``AdaptiveReasoning(CraftQuery)``).
        signature: A short identifier for the prompt template
            being cached. Used for cache-row tagging and
            audit events.
        cache: The shared ``LLMResponseCache`` instance.
        mode: One of ``off``, ``read``, ``readwrite``.
        lm_provider: Zero-argument callable returning the
            active ``dspy.LM`` (or ``None``). Defaults to a
            lookup of ``dspy.settings.lm`` so callers do not
            need to wire it explicitly.
    """

    def __init__(
        self,
        wrapped: object,
        signature: str,
        cache: LLMResponseCache,
        mode: str,
        lm_provider: object = None,
    ) -> None:
        if mode not in _VALID_MODES:
            raise ValueError(
                'Unknown cache mode {0!r}. '
                'Valid modes: {1!s}'.format(
                    mode, sorted(_VALID_MODES),
                )
            )
        self._wrapped = wrapped
        self._signature = signature
        self._cache = cache
        self._mode = mode
        self._lm_provider = lm_provider or _default_lm_provider

    @property
    def wrapped(self) -> object:
        """The underlying DSPy module."""
        return self._wrapped

    def __call__(self, **kwargs: object) -> object:
        bypass = bool(kwargs.pop('bypass_cache', False))
        if self._mode == CACHE_MODE_OFF or bypass:
            return self._wrapped(**kwargs)

        fingerprint = lm_fingerprint(self._lm_provider())
        key = self._cache.derive_key(
            self._signature, kwargs, fingerprint,
        )
        cached = self._cache.get(key)
        if cached is not None:
            self._cache.emit(
                'cache_hit', self._signature, key,
            )
            return cached

        self._cache.emit(
            'cache_miss', self._signature, key,
        )
        result = self._wrapped(**kwargs)
        if self._mode == CACHE_MODE_READWRITE:
            written = self._cache.put(
                key, self._signature, result,
            )
            self._cache.emit(
                'cache_write',
                self._signature,
                key,
                {'bytes': written},
            )
        return result


def _default_lm_provider() -> object:
    """Return the active ``dspy.settings.lm``, or ``None``."""
    try:
        import dspy
        return dspy.settings.lm
    except Exception:
        return None
