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
"""v4 Phase 9.9 -- Persistent cache for extraction plugin results.

When the same artefact bytes are re-investigated (case re-opens,
the same file appears in multiple sub-questions), the extraction
plugin would normally re-run from scratch. This module memoises
extraction stdouts keyed by ``(sha256(artefact), worker, pattern,
sorted_params_json)`` so a repeat call returns instantly.

The cache lives at ``user_data_dir() / 'extraction_cache.db'`` --
a SQLite store with the same per-OS conventions as
``forensic_memory.db``. Entries expire after
:data:`DEFAULT_TTL_SECONDS`; stale rows are evicted on read.

Used by :func:`tools.openrelik_tools.extract_from_artifact`. Tests
inject a ``tmp_path``-rooted cache via the constructor; production
code uses the default location.
"""

from __future__ import annotations

import hashlib
import json
import logging
import sqlite3
import time
from pathlib import Path
from typing import Any


logger = logging.getLogger(__name__)


DEFAULT_TTL_SECONDS = 7 * 24 * 60 * 60  # 7 days
_FILE_HASH_READ_CAP = 4 * 1024 * 1024  # 4 MiB; matches the plugin read cap


_SCHEMA = '''\
CREATE TABLE IF NOT EXISTS extraction_cache (
    artefact_sha256 TEXT NOT NULL,
    worker TEXT NOT NULL,
    pattern TEXT NOT NULL,
    params_json TEXT NOT NULL,
    stdout TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (artefact_sha256, worker, pattern, params_json)
);
CREATE INDEX IF NOT EXISTS idx_extraction_cache_created
    ON extraction_cache(created_at);
'''


def _hash_path(local_path: str) -> str | None:
    """SHA-256 over the first 4 MiB of ``local_path``.

    Matches the plugin read cap so the cache key reflects exactly
    the bytes the extractor would see. Returns ``None`` on any I/O
    failure (cache then becomes a no-op for that artefact).
    """
    try:
        h = hashlib.sha256()
        with open(local_path, 'rb') as fh:
            chunk = fh.read(_FILE_HASH_READ_CAP)
            h.update(chunk)
        return h.hexdigest()
    except OSError as exc:
        logger.debug(
            'extraction_cache: hash failed for %s: %r',
            local_path, exc,
        )
        return None


def _canonicalise_params(params: dict) -> str:
    """Serialise ``params`` to a stable JSON string.

    Sorted-key JSON so ``{'a': 1, 'b': 2}`` and ``{'b': 2, 'a': 1}``
    produce the same key. Unhashable values fall through ``default=str``.
    """
    try:
        return json.dumps(
            params or {}, sort_keys=True, default=str,
        )
    except (TypeError, ValueError):
        return repr(sorted((params or {}).items()))


class ExtractionCache:
    """SQLite-backed memoisation for plugin extraction stdouts."""

    def __init__(
        self,
        db_path: Path | str,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ):
        self._db_path = Path(db_path)
        self._ttl_seconds = int(ttl_seconds)
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(
            str(self._db_path),
            isolation_level=None,  # autocommit
            timeout=10.0,
        )
        self._conn.executescript(_SCHEMA)

    # ---- public API ----------------------------------------------

    def get(
        self,
        *,
        local_path: str,
        worker: str,
        pattern: str,
        params: dict,
    ) -> str | None:
        """Return the cached stdout for this key, or ``None`` on miss.

        On a cache hit older than ``ttl_seconds`` the row is evicted
        and a miss returned. Hash failures (unreadable artefact)
        produce a miss without raising.
        """
        sha256 = _hash_path(local_path)
        if sha256 is None:
            return None
        params_json = _canonicalise_params(params)
        row = self._conn.execute(
            'SELECT stdout, created_at FROM extraction_cache '
            'WHERE artefact_sha256 = ? AND worker = ? '
            'AND pattern = ? AND params_json = ?',
            (sha256, worker, pattern, params_json),
        ).fetchone()
        if row is None:
            return None
        stdout, created_at = row
        if (time.time() - int(created_at)) > self._ttl_seconds:
            self._conn.execute(
                'DELETE FROM extraction_cache '
                'WHERE artefact_sha256 = ? AND worker = ? '
                'AND pattern = ? AND params_json = ?',
                (sha256, worker, pattern, params_json),
            )
            return None
        return stdout

    def put(
        self,
        *,
        local_path: str,
        worker: str,
        pattern: str,
        params: dict,
        stdout: str,
    ) -> None:
        """Persist ``stdout`` for this key. Empty stdout is NOT cached."""
        if not stdout:
            return
        sha256 = _hash_path(local_path)
        if sha256 is None:
            return
        params_json = _canonicalise_params(params)
        self._conn.execute(
            'INSERT OR REPLACE INTO extraction_cache '
            '(artefact_sha256, worker, pattern, params_json, '
            'stdout, created_at) VALUES (?, ?, ?, ?, ?, ?)',
            (
                sha256, worker, pattern, params_json,
                stdout, int(time.time()),
            ),
        )

    def close(self) -> None:
        try:
            self._conn.close()
        except sqlite3.Error:
            pass


def default_cache_path() -> Path:
    """Production default location for the extraction cache."""
    from ghost_investigator.paths import user_data_dir
    return user_data_dir() / 'extraction_cache.db'


# Module-level singleton for the production path. Tests inject
# their own cache via ``ExtractionCache(tmp_path / 'cache.db')``.
_PRODUCTION_CACHE: ExtractionCache | None = None


def get_production_cache() -> ExtractionCache:
    """Lazy-init the production-default cache."""
    global _PRODUCTION_CACHE
    if _PRODUCTION_CACHE is None:
        _PRODUCTION_CACHE = ExtractionCache(default_cache_path())
    return _PRODUCTION_CACHE
