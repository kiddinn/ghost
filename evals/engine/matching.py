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
"""Value-level helpers for the in-memory TSQ engine (``tsq.py``).

Values may be lists (any element matches). Comparisons try numbers,
then timestamps, then strings.
"""

from __future__ import annotations

import datetime
from typing import Any


class QueryParseError(ValueError):
    """Raised for malformed queries.

    The fake server returns it as a 400 with ``detail.message``, as the
    real query parser does.
    """

    def __init__(self, detail: str):
        super().__init__(
            'parse_exception: failed to parse query: {0:s}'.format(
                detail,
            )
        )


class UnsupportedQueryError(ValueError):
    """Raised when a query uses a feature the engine does not model."""


def as_list(value: Any) -> list[Any]:
    """Return ``value`` as a list (lists pass through, None is empty)."""
    if value is None:
        return []
    if isinstance(value, (list, tuple, set)):
        return list(value)
    return [value]


def to_number(value: Any) -> float | None:
    """Parse a number, returning None when not numeric."""
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        return float(value)
    try:
        return float(str(value).strip())
    except ValueError:
        return None


def to_datetime(value: Any) -> datetime.datetime | None:
    """Parse an ISO-8601-ish timestamp into an aware UTC datetime.

    Accepts dates (``2024-01-01``), datetimes with or without ``T``,
    trailing ``Z``, offsets, and epoch milliseconds/microseconds.

    Args:
        value: Candidate timestamp.

    Returns:
        A timezone-aware datetime, or None when unparseable.
    """
    if isinstance(value, datetime.datetime):
        parsed = value
    elif isinstance(value, (int, float)) and not isinstance(value, bool):
        number = float(value)
        if number > 1e14:
            number /= 1e6
        elif number > 1e11:
            number /= 1e3
        parsed = datetime.datetime.fromtimestamp(
            number, tz=datetime.timezone.utc,
        )
    else:
        text = str(value).strip()
        if not text or text == '*':
            return None
        if text.endswith('Z'):
            text = text[:-1] + '+00:00'
        text = text.replace(' ', 'T', 1)
        try:
            parsed = datetime.datetime.fromisoformat(text)
        except ValueError:
            return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=datetime.timezone.utc)
    return parsed.astimezone(datetime.timezone.utc)


def compare_values(left: Any, right: Any) -> int | None:
    """Three-way compare numbers, then datetimes, then strings.

    Returns:
        -1, 0 or 1; None when the values are not comparable.
    """
    left_number, right_number = to_number(left), to_number(right)
    if left_number is not None and right_number is not None:
        return (left_number > right_number) - (left_number < right_number)
    left_dt, right_dt = to_datetime(left), to_datetime(right)
    if left_dt is not None and right_dt is not None:
        return (left_dt > right_dt) - (left_dt < right_dt)
    if isinstance(left, (int, float)) or isinstance(right, (int, float)):
        return None
    left_text, right_text = str(left), str(right)
    return (left_text > right_text) - (left_text < right_text)


def range_matches(
    field_value: Any,
    low: Any = None,
    high: Any = None,
    include_low: bool = True,
    include_high: bool = True,
) -> bool:
    """Return True when any element lies inside the (open) range."""
    for value in as_list(field_value):
        inside = True
        if low is not None:
            cmp = compare_values(value, low)
            if cmp is None or cmp < 0 or (cmp == 0 and not include_low):
                inside = False
        if inside and high is not None:
            cmp = compare_values(value, high)
            if cmp is None or cmp > 0 or (cmp == 0 and not include_high):
                inside = False
        if inside:
            return True
    return False


