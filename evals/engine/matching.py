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
"""Value-level matching primitives shared by Lucene and DSL evaluation.

Approximations of OpenSearch behaviour (deliberate, documented):

* Text analysis: values are lower-cased and split on runs of
  non-word characters (close to the standard analyzer). Matching is
  case-insensitive everywhere except ``term``/``terms`` against a
  ``.keyword`` sub-field, which is exact.
* A multi-token term (``alice.smith``) matches when its tokens occur
  contiguously in the value, or when it equals the whole value.
* Wildcards and regexes are tried against the whole value and against
  each token; regexes are anchored (full match), as in Lucene.
* Proximity (``"a b"~N``) requires all tokens in order within a span of
  ``len(tokens) + N``.
* List-valued fields (``tag``, ``label``) match if any element matches.
"""

from __future__ import annotations

import datetime
import fnmatch
import re
from typing import Any


_TOKEN_RE = re.compile(r'\w+', re.UNICODE)

# Fields that are not real event content and are skipped by unfielded
# (default-field) matching.
_NON_CONTENT_FIELDS = frozenset({'_id', '_index'})


class QueryParseError(ValueError):
    """Raised for malformed queries.

    The message carries ``failed to parse query`` so the investigator's
    ``_is_query_syntax_error`` treats it exactly like a real
    OpenSearch parse failure.
    """

    def __init__(self, detail: str):
        super().__init__(
            'parse_exception: failed to parse query: {0:s}'.format(
                detail,
            )
        )


class UnsupportedQueryError(ValueError):
    """Raised when a query uses a feature the engine does not model."""


def tokenize(value: Any) -> list[str]:
    """Lower-case and split a value into word tokens.

    Args:
        value: Any field value.

    Returns:
        List of lower-case tokens.
    """
    return _TOKEN_RE.findall(str(value).lower())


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


def _contains_sequence(haystack: list[str], needle: list[str]) -> bool:
    if not needle:
        return False
    width = len(needle)
    return any(
        haystack[i:i + width] == needle
        for i in range(len(haystack) - width + 1)
    )


def term_matches(
    field_value: Any, term: str, exact: bool = False,
) -> bool:
    """Return True when ``term`` matches a single field value.

    Args:
        field_value: The event's value for the field (may be a list).
        term: The query term (unquoted, no wildcards).
        exact: When True, require exact whole-value equality
            (``.keyword`` semantics).

    Returns:
        Whether any element of the value matches.
    """
    term_number = to_number(term)
    for value in as_list(field_value):
        if exact:
            if str(value) == term:
                return True
            continue
        if term_number is not None:
            value_number = to_number(value)
            if value_number is not None and value_number == term_number:
                return True
        if str(value).lower() == term.lower():
            return True
        if _contains_sequence(tokenize(value), tokenize(term)):
            return True
    return False


def phrase_matches(
    field_value: Any, phrase: str, slop: int = 0,
) -> bool:
    """Return True when the phrase tokens occur in order within the slop.

    Args:
        field_value: The event's value (may be a list).
        phrase: Phrase text without quotes.
        slop: Extra positions allowed between tokens.

    Returns:
        Whether any element of the value matches.
    """
    needle = tokenize(phrase)
    if not needle:
        return False
    for value in as_list(field_value):
        if str(value).lower() == phrase.lower():
            return True
        tokens = tokenize(value)
        if slop == 0:
            if _contains_sequence(tokens, needle):
                return True
            continue
        span = len(needle) + slop
        for start, token in enumerate(tokens):
            if token != needle[0]:
                continue
            position = start
            matched = True
            for wanted in needle[1:]:
                try:
                    position = tokens.index(wanted, position + 1)
                except ValueError:
                    matched = False
                    break
            if matched and position - start < span:
                return True
    return False


def wildcard_matches(field_value: Any, pattern: str) -> bool:
    """Return True when a ``*``/``?`` pattern matches value or a token."""
    lowered = pattern.lower()
    for value in as_list(field_value):
        text = str(value).lower()
        if fnmatch.fnmatchcase(text, lowered):
            return True
        if any(
            fnmatch.fnmatchcase(token, lowered)
            for token in tokenize(value)
        ):
            return True
    return False


def regex_matches(field_value: Any, pattern: str) -> bool:
    """Return True when an anchored regex matches value or a token.

    Raises:
        QueryParseError: If the regex does not compile.
    """
    try:
        compiled = re.compile(pattern, re.IGNORECASE)
    except re.error as exception:
        raise QueryParseError(
            'invalid regex {0!r}: {1!s}'.format(pattern, exception),
        ) from exception
    for value in as_list(field_value):
        if compiled.fullmatch(str(value)):
            return True
        if any(compiled.fullmatch(token) for token in tokenize(value)):
            return True
    return False


def _levenshtein(left: str, right: str) -> int:
    previous = list(range(len(right) + 1))
    for i, left_char in enumerate(left, 1):
        current = [i]
        for j, right_char in enumerate(right, 1):
            current.append(min(
                previous[j] + 1,
                current[j - 1] + 1,
                previous[j - 1] + (left_char != right_char),
            ))
        previous = current
    return previous[-1]


def fuzzy_matches(field_value: Any, term: str, distance: int) -> bool:
    """Return True when any token is within ``distance`` edits."""
    wanted = term.lower()
    for value in as_list(field_value):
        if any(
            _levenshtein(token, wanted) <= distance
            for token in tokenize(value)
        ):
            return True
    return False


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


def resolve_field(event: dict, field: str) -> tuple[Any, bool]:
    """Look up a field on an event, honouring ``.keyword`` sub-fields.

    Args:
        event: Event ``_source`` dict.
        field: Field name, optionally suffixed ``.keyword``.

    Returns:
        Tuple of (value or None, exact) where ``exact`` is True for a
        ``.keyword`` lookup.
    """
    exact = False
    if field.endswith('.keyword'):
        field = field[:-len('.keyword')]
        exact = True
    return event.get(field), exact


def content_fields(event: dict) -> list[str]:
    """Return the field names searched by an unfielded term."""
    return [name for name in event if name not in _NON_CONTENT_FIELDS]
