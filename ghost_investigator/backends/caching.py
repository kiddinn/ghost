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
"""Per-investigation query reuse, at the backend seam.

``DedupingBackend`` wraps any ``SearchBackend`` and answers a search
it has already run in this investigation from memory. The key is the
dialect's normalised query text plus the time window, fields and
limit, so equivalent spellings (``a AND b`` / ``b AND a``) share an
entry on every backend. Mutations pass straight through.
"""

from __future__ import annotations

import dataclasses
import threading

import pandas as pd

from ghost_investigator.backends import base
from ghost_investigator.backends import filters


class DedupingBackend:
    """A ``SearchBackend`` that reuses identical searches."""

    def __init__(self, inner: base.SearchBackend):
        self._inner = inner
        self._seen: dict[tuple, base.SearchResult] = {}
        self._coverage: dict[tuple, base.Coverage] = {}
        self._lock = threading.Lock()
        self.queries_deduplicated = 0

    def __getattr__(self, name: str):
        return getattr(self._inner, name)

    @property
    def name(self) -> str:
        return self._inner.name

    @property
    def dialect(self) -> base.QueryDialect:
        return self._inner.dialect

    @property
    def capabilities(self) -> base.Capabilities:
        return self._inner.capabilities

    def native(self, query: str | filters.FilterExpr) -> str:
        """Native query text for ``query``."""
        if isinstance(query, str):
            return query
        return self.dialect.compile(query)

    def search_key(
        self,
        query: str | filters.FilterExpr,
        time_window: base.TimeWindow | None = None,
        return_fields: list[str] | None = None,
        limit: int | None = None,
    ) -> tuple:
        """Cache key for a search."""
        return (
            self.dialect.normalize(self.native(query)),
            time_window.key() if time_window else '',
            tuple(sorted(return_fields or ())),
            limit,
        )

    def search(
        self,
        query: str | filters.FilterExpr,
        *,
        time_window: base.TimeWindow | None = None,
        return_fields: list[str] | None = None,
        limit: int | None = None,
    ) -> base.SearchResult:
        """Search, reusing an identical earlier search."""
        key = self.search_key(query, time_window, return_fields, limit)
        with self._lock:
            seen = self._seen.get(key)
            if seen is not None:
                self.queries_deduplicated += 1
                return dataclasses.replace(
                    seen, frame=seen.frame.copy(), refs=list(seen.refs),
                    reused=True,
                )
        result = self._inner.search(
            query, time_window=time_window, return_fields=return_fields,
            limit=limit,
        )
        with self._lock:
            self._seen[key] = dataclasses.replace(
                result, frame=result.frame.copy(), refs=list(result.refs),
            )
        return result

    def aggregate(self, spec: base.AggregationSpec) -> pd.DataFrame:
        return self._inner.aggregate(spec)

    def coverage(
        self,
        data_types: list[str],
        time_window: base.TimeWindow | None = None,
    ) -> dict[str, base.Coverage]:
        """Coverage per data type, each answered once per window."""
        window = time_window.key() if time_window else ''
        with self._lock:
            missing = [
                d for d in dict.fromkeys(data_types)
                if (d, window) not in self._coverage
            ]
        if missing:
            fetched = self._inner.coverage(missing, time_window)
            with self._lock:
                for data_type, cov in fetched.items():
                    self._coverage[(data_type, window)] = cov
        with self._lock:
            return {
                d: self._coverage.get(
                    (d, window), base.Coverage(present=False))
                for d in data_types
            }

    def invalidate(self) -> None:
        """Forget cached searches (e.g. after tagging changes ``tag:``)."""
        with self._lock:
            self._seen.clear()

    def tag_events(self, refs, tags) -> None:
        """Tag, then forget cached searches (tags are searchable)."""
        self._inner.tag_events(refs, tags)
        self.invalidate()

    def label_events(self, refs, label) -> None:
        """Label, then forget cached searches (labels are searchable)."""
        self._inner.label_events(refs, label)
        self.invalidate()
