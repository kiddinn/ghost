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
"""The search-backend contract.

Everything the investigator needs from a datastore, stated without
reference to any query language. Timesketch today stores events in
OpenSearch and is moving to ClickHouse; each store is a
``SearchBackend`` plugin under ``backends/<name>/``. Code outside a
plugin never imports a datastore client or writes a native query
string by hand: it builds a ``FilterExpr`` (``backends.filters``) and
asks the backend's dialect to compile it. Queries written by the LLM
are already in the backend's native dialect and pass through as text.
"""

from __future__ import annotations

import dataclasses
import enum
from typing import NamedTuple, Protocol, runtime_checkable

import pandas as pd

from ghost_investigator.backends import filters


@dataclasses.dataclass(frozen=True, order=True)
class EventRef:
    """Opaque, stable identity of one stored event.

    ``collection`` is where the event lives (an OpenSearch index, a
    ClickHouse table or partition) and ``event_id`` its id there.
    Neither is meaningful outside the backend that issued it.
    """

    collection: str
    event_id: str

    def __str__(self) -> str:
        return '{0:s}/{1:s}'.format(self.collection, self.event_id)


@dataclasses.dataclass(frozen=True)
class TimeWindow:
    """An inclusive ISO-8601 time range; ``None`` is open-ended."""

    start: str | None = None
    end: str | None = None

    @classmethod
    def parse(cls, text: str | None) -> 'TimeWindow | None':
        """Parse the ``"START,END"`` form used by ``QuerySpec``.

        Args:
            text: ``"START,END"`` with ``*`` for an open bound, or None.

        Returns:
            The window, or None when ``text`` is empty or unbounded.
        """
        if not text or ',' not in text:
            return None
        start, end = (part.strip() for part in text.split(',', 1))
        window = cls(
            start=None if start in ('', '*') else start,
            end=None if end in ('', '*') else end,
        )
        return window if (window.start or window.end) else None

    def key(self) -> str:
        """Canonical text for cache keys."""
        return '{0:s},{1:s}'.format(self.start or '*', self.end or '*')


@dataclasses.dataclass
class SearchResult:
    """Events matching a search.

    ``refs[i]`` identifies the event in row ``i`` of ``frame``.
    ``total`` is the number of matching events, which may exceed
    ``len(frame)`` when ``truncated`` is set.
    """

    frame: pd.DataFrame
    refs: list[EventRef]
    total: int
    truncated: bool = False
    native_query: str = ''
    reused: bool = False

    @property
    def count(self) -> int:
        """Number of events returned."""
        return len(self.refs)


class AggregationKind(str, enum.Enum):
    """Backend-neutral aggregation intents."""

    COUNT_BY = 'count_by'
    HISTOGRAM = 'histogram'
    DISTINCT_COUNT = 'distinct_count'
    COMPOSITE = 'composite'


@dataclasses.dataclass(frozen=True)
class AggregationSpec:
    """What to aggregate, independent of the query language.

    Attributes:
        kind: The aggregation intent.
        fields: Field(s) to group or count by. ``COMPOSITE`` takes
            several; the others take one (``HISTOGRAM`` buckets
            ``datetime`` when empty).
        where: Native-dialect filter text, or a ``FilterExpr``.
        interval: Histogram bucket, e.g. ``'1h'``, ``'1d'``.
        limit: Maximum number of buckets.
        time_window: Optional time range.
    """

    kind: AggregationKind
    fields: tuple[str, ...] = ()
    where: str | filters.FilterExpr | None = None
    interval: str = '1d'
    limit: int = 20
    time_window: TimeWindow | None = None


@dataclasses.dataclass(frozen=True)
class Coverage:
    """Whether a data type is stored, and over what period."""

    present: bool
    first: str | None = None
    last: str | None = None
    count: int = 0


@dataclasses.dataclass(frozen=True)
class Capabilities:
    """Optional features a backend (or a sketch on it) supports."""

    regex: bool = False
    proximity: bool = False
    wildcard_fields: bool = False
    direct_query: bool = False
    composite_paging: bool = False
    max_result_window: int = 10000


class PreflightResult(NamedTuple):
    """Outcome of checking a query before it is sent.

    Attributes:
        passed: True when the query may be sent.
        stage: Which check produced the result (backend-defined;
            ``'ok'`` on success).
        reason: Why it was rejected; fed back to the query writer.
    """

    passed: bool
    stage: str
    reason: str


class QueryErrorKind(str, enum.Enum):
    """How a failed query should be handled."""

    SYNTAX = 'syntax'
    TRANSIENT = 'transient'
    OTHER = 'other'


@runtime_checkable
class QueryDialect(Protocol):
    """A backend's native query language."""

    name: str

    def reference(self) -> str:
        """Prompt text that teaches the LLM this dialect.

        Static, so it can sit in a cached prompt prefix.
        """

    def validate(self, query: str) -> list[str]:
        """Return problems found without running the query."""

    def classify_error(self, exception: Exception) -> QueryErrorKind:
        """Classify a failed query's exception."""

    def describe_error(self, exception: Exception) -> str:
        """A short, actionable explanation for the query writer."""

    def normalize(self, query: str) -> str:
        """Canonical text for equivalent queries (cache keys)."""

    def compile(self, expr: filters.FilterExpr) -> str:
        """Render a ``FilterExpr`` as native query text."""

    def preflight(self, query_spec, schema=None) -> PreflightResult:
        """Check a ``QuerySpec`` before it is sent."""

    def repair(self, query_spec, schema=None):
        """Return the spec with deterministic fixes applied."""

    def sanitize(self, query: str) -> str:
        """Fix mechanical syntax slips in query text."""

    def expand_aliases(self, query: str, entities) -> str:
        """Widen entity mentions to their known aliases."""

    def fields_in(self, query: str) -> list[str]:
        """Field names the query references."""

    def data_types_in(self, query: str) -> list[str]:
        """``data_type`` values the query filters on."""

    def query_metrics(self, query_spec) -> dict:
        """Cost metrics for audit records; ``bloated`` flags outliers."""

    def diagnose(self, query_spec) -> str:
        """Why a rejected query failed, for the recraft prompt."""


@runtime_checkable
class SearchBackend(Protocol):
    """A datastore holding a sketch's events.

    Optional writes: ``SketchTools`` also calls these when a backend
    defines them, and otherwise notes once that the evidence stays in
    the Ghost report. A defined write that raises
    ``NotImplementedError`` (e.g. the server lacks the endpoint) is
    treated the same way.

    - ``untag_events(refs, tags)``
    - ``unlabel_events(refs, label)``
    - ``comment_events(refs, body)``
    - ``save_story(title, result)``
    - ``save_attribute(name, value)``
    """

    name: str

    @property
    def dialect(self) -> QueryDialect:
        """The dialect ``search`` accepts."""

    @property
    def capabilities(self) -> Capabilities:
        """Optional features available on this sketch."""

    def describe_schema(self) -> dict:
        """Fields, event count, time range and data types.

        Returns:
            Dict with ``total_events``, ``time_range`` (``min``,
            ``max``), ``fields`` (``name``, ``type``, ...) and
            ``data_sources``.
        """

    def search(
        self,
        query: str | filters.FilterExpr,
        *,
        time_window: TimeWindow | None = None,
        return_fields: list[str] | None = None,
        limit: int | None = None,
    ) -> SearchResult:
        """Run a search; raises on a query the backend rejects."""

    def aggregate(self, spec: AggregationSpec) -> pd.DataFrame:
        """Run an aggregation.

        Returns:
            One row per bucket: the grouping field column(s) (or
            ``bucket`` for a histogram) and ``count``. A
            ``DISTINCT_COUNT`` returns one row with ``count``.
        """

    def fetch_events(
        self, refs: list[EventRef], fields: list[str] | None = None,
    ) -> pd.DataFrame:
        """Read specific events back, in ``refs`` order.

        Unknown refs are skipped.
        """

    def coverage(
        self,
        data_types: list[str],
        time_window: TimeWindow | None = None,
    ) -> dict[str, Coverage]:
        """Presence, first/last time and count per data type."""

    def tag_events(self, refs: list[EventRef], tags: list[str]) -> None:
        """Attach tags to events."""

    def label_events(self, refs: list[EventRef], label: str) -> None:
        """Attach a label (e.g. star) to events."""

    def save_view(
        self, name: str, query: str, description: str = '',
    ) -> str:
        """Save a named search; returns the stored name."""

    def fetch_by_tag(
        self, tag: str, fields: list[str] | None = None,
    ) -> SearchResult:
        """Return the events carrying ``tag``."""


class BackendError(RuntimeError):
    """A backend could not complete a request."""
