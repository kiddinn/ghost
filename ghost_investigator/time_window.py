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
"""Fetch every event in a window around an anchor time.

The timeline-scrub primitive. Backend-neutral: it builds a
``QuerySpec`` with a match-all query and a ``time_window`` and runs
it through whatever executor the caller holds.
"""

import datetime

import pandas as pd

from ghost_investigator import backends
from ghost_investigator.backends import filters
from ghost_investigator.sigs.common_models import QueryType
from ghost_investigator.sigs.query import QuerySpec


def window_bounds(
    center: str,
    before_minutes: int,
    after_minutes: int,
) -> tuple[str, str]:
    """ISO start/end for a ±window around an anchor timestamp.

    Parses ``center`` (ISO-8601, ``Z`` accepted), subtracts /adds
    the minute deltas, and returns ``(start_iso, end_iso)`` for
    injection into a ``QuerySpec.time_window``. Raises
    ``ValueError`` when ``center`` is not parseable.
    """
    raw = center.strip().replace('Z', '+00:00')
    anchor = datetime.datetime.fromisoformat(raw)
    start = anchor - datetime.timedelta(
        minutes=max(0, before_minutes),
    )
    end = anchor + datetime.timedelta(
        minutes=max(0, after_minutes),
    )
    return start.isoformat(), end.isoformat()


def fetch_time_window(
    executor: object,
    center: str,
    before_minutes: int,
    after_minutes: int,
    query: str | None = None,
    return_fields: list[str] | None = None,
) -> pd.DataFrame:
    """Fetch every event in a window around an anchor time.

    The timeline-scrub primitive (analyst_methodology_v1 Step 2):
    pull all events in ``[center - before, center + after]`` across
    data types so the caller can read what happened *adjacent* to a
    high-confidence anchor -- the evidence no sub-question thought
    to query for. Reuses ``execute_query_raw``'s ``time_window``
    injection + backoff; the returned frame is summarised locally
    (raw events never leave PandasTools).

    Args:
        executor: Any object exposing
            ``execute_query_raw(query_spec, sub_question)`` (the
            ``QueryExecutor`` or the ``TimesketchTools`` facade).
        center: ISO-8601 anchor timestamp.
        before_minutes: Minutes of window before ``center``.
        after_minutes: Minutes of window after ``center``.
        query: Lucene filter (default ``*`` -- all events).
        return_fields: Fields to retrieve; defaults to
            ``datetime``/``message``/``data_type``.

    Returns:
        The events in the window as a DataFrame (possibly empty).
    """
    start, end = window_bounds(
        center, before_minutes, after_minutes,
    )
    spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=query or backends.compile_filter(filters.MatchAll()),
        return_fields=(
            return_fields
            or ['datetime', 'message', 'data_type']
        ),
        time_window='{0},{1}'.format(start, end),
        rationale='Timeline scrub around anchor.',
    )
    df, _pending = executor.execute_query_raw(
        spec, 'timeline scrub',
    )
    return df
