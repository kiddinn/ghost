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
"""A small query-language-neutral filter expression.

Python code that needs a query (anti-forensics checks, baselines,
IOC pivots, templates) builds one of these and lets the backend's
dialect compile it, instead of concatenating Lucene. Values are
plain Python; escaping is the compiler's job.

    expr = all_of(eq('data_type', 'windows:evtx:record'),
                  any_of('event_identifier', [4624, 4625]),
                  not_(eq('username', 'SYSTEM')))
    text = backend.dialect.compile(expr)
"""

from __future__ import annotations

import dataclasses
import json
from typing import Any, Union

Scalar = Union[str, int, float, bool]


@dataclasses.dataclass(frozen=True)
class Eq:
    """``field`` equals ``value`` (exact term)."""

    field: str
    value: Scalar


@dataclasses.dataclass(frozen=True)
class In:
    """``field`` equals any of ``values``."""

    field: str
    values: tuple[Scalar, ...]


@dataclasses.dataclass(frozen=True)
class Range:
    """``field`` within bounds; ``None`` leaves a side open."""

    field: str
    gte: Scalar | None = None
    lte: Scalar | None = None


@dataclasses.dataclass(frozen=True)
class Exists:
    """``field`` is present and non-empty."""

    field: str


@dataclasses.dataclass(frozen=True)
class Text:
    """``value`` occurs as a phrase, in ``field`` or in any field."""

    value: str
    field: str | None = None


@dataclasses.dataclass(frozen=True)
class Prefix:
    """``field`` starts with ``value``."""

    field: str
    value: str


@dataclasses.dataclass(frozen=True)
class MatchAll:
    """Every event."""


@dataclasses.dataclass(frozen=True)
class And:
    """All of ``items``."""

    items: tuple['FilterExpr', ...]


@dataclasses.dataclass(frozen=True)
class Or:
    """Any of ``items``."""

    items: tuple['FilterExpr', ...]


@dataclasses.dataclass(frozen=True)
class Not:
    """Not ``item``."""

    item: 'FilterExpr'


FilterExpr = Union[Eq, In, Range, Exists, Text, Prefix, MatchAll, And, Or, Not]

_LEAF_TYPES = (Eq, In, Range, Exists, Text, Prefix, MatchAll)


def eq(field: str, value: Scalar) -> Eq:
    """``field`` equals ``value``."""
    return Eq(field, value)


def any_of(field: str, values: list[Scalar] | tuple[Scalar, ...]) -> FilterExpr:
    """``field`` equals any of ``values``; ``Eq`` for a single value."""
    unique = tuple(dict.fromkeys(values))
    if not unique:
        raise ValueError('any_of() needs at least one value')
    if len(unique) == 1:
        return Eq(field, unique[0])
    return In(field, unique)


def text(value: str, field: str | None = None) -> Text:
    """``value`` occurs as a phrase."""
    return Text(value, field)


def _flatten(kind: type, items: tuple[FilterExpr, ...]) -> tuple:
    flat: list[FilterExpr] = []
    for item in items:
        if item is None:
            continue
        if isinstance(item, kind):
            flat.extend(item.items)
        else:
            flat.append(item)
    return tuple(flat)


def all_of(*items: FilterExpr | None) -> FilterExpr:
    """Conjunction; ``None`` items are dropped, nesting is flattened."""
    flat = tuple(
        i for i in _flatten(And, items) if not isinstance(i, MatchAll)
    )
    if not flat:
        return MatchAll()
    return flat[0] if len(flat) == 1 else And(flat)


def either(*items: FilterExpr | None) -> FilterExpr:
    """Disjunction; ``None`` items are dropped, nesting is flattened."""
    flat = _merge_equalities(_flatten(Or, items))
    if not flat:
        raise ValueError('either() needs at least one expression')
    if any(isinstance(i, MatchAll) for i in flat):
        return MatchAll()
    return flat[0] if len(flat) == 1 else Or(flat)


def _merge_equalities(items: tuple) -> tuple:
    """Fold ``a=1 OR a=2`` into ``a IN (1, 2)``, keeping order."""
    values: dict[str, list] = {}
    for item in items:
        if isinstance(item, (Eq, In)):
            values.setdefault(item.field, []).extend(
                [item.value] if isinstance(item, Eq) else item.values)
    merged, done = [], set()
    for item in items:
        if not isinstance(item, (Eq, In)):
            merged.append(item)
        elif item.field not in done:
            done.add(item.field)
            merged.append(any_of(item.field, values[item.field]))
    return tuple(merged)


def not_(item: FilterExpr) -> FilterExpr:
    """Negation; double negation cancels."""
    if isinstance(item, Not):
        return item.item
    return Not(item)


def fields_of(expr: FilterExpr) -> set[str]:
    """Field names an expression references."""
    if isinstance(expr, (And, Or)):
        return set().union(*(fields_of(i) for i in expr.items))
    if isinstance(expr, Not):
        return fields_of(expr.item)
    field = getattr(expr, 'field', None)
    return {field} if field else set()


def to_dict(expr: FilterExpr) -> dict:
    """JSON-safe form, for templates and checkpoints."""
    if isinstance(expr, (And, Or)):
        return {
            type(expr).__name__.lower(): [to_dict(i) for i in expr.items],
        }
    if isinstance(expr, Not):
        return {'not': to_dict(expr.item)}
    body = {
        k: (list(v) if isinstance(v, tuple) else v)
        for k, v in dataclasses.asdict(expr).items()
        if v is not None
    }
    return {type(expr).__name__.lower(): body}


_BY_NAME = {cls.__name__.lower(): cls for cls in _LEAF_TYPES}


def from_dict(data: dict) -> FilterExpr:
    """Inverse of ``to_dict``.

    Raises:
        ValueError: On an unknown or malformed node.
    """
    if not isinstance(data, dict) or len(data) != 1:
        raise ValueError('filter node must be a one-key object: {0!r}'
                         .format(data))
    (kind, body), = data.items()
    if kind in ('and', 'or'):
        items = tuple(from_dict(i) for i in body)
        return And(items) if kind == 'and' else Or(items)
    if kind == 'not':
        return Not(from_dict(body))
    cls = _BY_NAME.get(kind)
    if cls is None:
        raise ValueError('unknown filter node {0!r}'.format(kind))
    body = dict(body or {})
    if cls is In:
        body['values'] = tuple(body.get('values', ()))
    try:
        return cls(**body)
    except TypeError as exception:
        raise ValueError('bad {0!r} node: {1!s}'.format(
            kind, exception)) from exception


def to_json(expr: FilterExpr) -> str:
    """Canonical JSON text."""
    return json.dumps(to_dict(expr), sort_keys=True)


def evaluate(expr: FilterExpr, event: dict, lookup: Any = None) -> bool:
    """Evaluate against an event dict (for in-memory backends).

    Args:
        expr: The expression.
        event: Field name to value (lists match if any item does).
        lookup: Optional ``(event, field) -> value`` resolver.

    Returns:
        Whether the event matches. String comparison is
        case-insensitive, as on OpenSearch keyword-with-lowercase
        and ClickHouse ``ILIKE``-style matching.
    """
    get = lookup or (lambda e, f: e.get(f))
    if isinstance(expr, MatchAll):
        return True
    if isinstance(expr, And):
        return all(evaluate(i, event, lookup) for i in expr.items)
    if isinstance(expr, Or):
        return any(evaluate(i, event, lookup) for i in expr.items)
    if isinstance(expr, Not):
        return not evaluate(expr.item, event, lookup)
    if isinstance(expr, Text) and expr.field is None:
        needle = expr.value.lower()
        return any(
            needle in str(v).lower() for v in event.values()
            if not isinstance(v, (dict, list))
        )
    values = get(event, expr.field)
    values = values if isinstance(values, list) else [values]
    values = [v for v in values if v not in (None, '')]
    if isinstance(expr, Exists):
        return bool(values)
    return any(_leaf_match(expr, v) for v in values)


def _same(left: Any, right: Any) -> bool:
    if isinstance(left, str) or isinstance(right, str):
        return str(left).lower() == str(right).lower()
    return left == right


def _leaf_match(expr: FilterExpr, value: Any) -> bool:
    if isinstance(expr, Eq):
        return _same(value, expr.value)
    if isinstance(expr, In):
        return any(_same(value, v) for v in expr.values)
    if isinstance(expr, Text):
        return expr.value.lower() in str(value).lower()
    if isinstance(expr, Prefix):
        return str(value).lower().startswith(expr.value.lower())
    if isinstance(expr, Range):
        try:
            if expr.gte is not None and value < expr.gte:
                return False
            if expr.lte is not None and value > expr.lte:
                return False
        except TypeError:
            value = str(value)
            if expr.gte is not None and value < str(expr.gte):
                return False
            if expr.lte is not None and value > str(expr.lte):
                return False
        return True
    raise TypeError('not a filter leaf: {0!r}'.format(expr))
