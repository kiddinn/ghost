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
"""Compile Lucene query strings (via luqum) into event predicates."""

from __future__ import annotations

import collections.abc
import re
from typing import Any

from luqum import tree
from luqum.exceptions import ParseError
from luqum.parser import parser

from evals.engine import matching


Predicate = collections.abc.Callable[[dict], bool]

_EXISTS_FIELD = '_exists_'
_ESCAPE = re.compile(r'\\([^*?])')


def compile_query_string(
    query: str, default_operator: str = 'AND',
) -> Predicate:
    """Compile a Lucene query string into a predicate over events.

    Args:
        query: Lucene query string. Empty or ``*`` matches all.
        default_operator: ``AND`` or ``OR`` for implicit operators.

    Returns:
        Callable taking an event ``_source`` dict.

    Raises:
        matching.QueryParseError: On malformed queries, including an
            unquoted value containing a colon (``a:b:c``), which real
            Lucene rejects.
        matching.UnsupportedQueryError: On syntax the engine does not
            model.
    """
    text = (query or '').strip()
    if text in ('', '*', '*:*'):
        return lambda event: True
    try:
        parsed = parser.parse(text)
    except (ParseError, ValueError, TypeError) as exception:
        raise matching.QueryParseError(str(exception)) from exception
    return _Compiler(default_operator.upper()).compile(parsed, None)


class _Compiler:
    """Recursive translator from a luqum tree to closures."""

    def __init__(self, default_operator: str):
        self._default_and = default_operator != 'OR'

    def compile(self, node: Any, field: str | None) -> Predicate:
        """Compile ``node`` in the context of ``field`` (None = any)."""
        if isinstance(node, tree.SearchField):
            return self._search_field(node, field)
        if isinstance(node, (tree.Group, tree.FieldGroup)):
            return self.compile(node.expr, field)
        if isinstance(node, tree.AndOperation):
            return self._all([self.compile(c, field) for c in node.children])
        if isinstance(node, tree.OrOperation):
            return self._any([self.compile(c, field) for c in node.children])
        if isinstance(node, tree.UnknownOperation):
            children = [self.compile(c, field) for c in node.children]
            return (
                self._all(children) if self._default_and
                else self._any(children)
            )
        if isinstance(node, (tree.Not, tree.Prohibit)):
            inner = self.compile(node.a, field)
            return lambda event: not inner(event)
        if isinstance(node, tree.Plus):
            return self.compile(node.a, field)
        if isinstance(node, tree.Boost):
            return self.compile(node.expr, field)
        return self._leaf(node, field)

    @staticmethod
    def _all(predicates: list[Predicate]) -> Predicate:
        return lambda event: all(p(event) for p in predicates)

    @staticmethod
    def _any(predicates: list[Predicate]) -> Predicate:
        return lambda event: any(p(event) for p in predicates)

    def _search_field(
        self, node: tree.SearchField, field: str | None,
    ) -> Predicate:
        # A field inside a group overrides the outer field, as in Lucene
        # (``a:(b:c)``); only direct nesting (``a:b:c``) is invalid.
        del field
        if isinstance(node.expr, tree.SearchField):
            raise matching.QueryParseError(
                'unquoted value containing ":" for field {0!r}; quote '
                'the value'.format(node.name),
            )
        if node.name == _EXISTS_FIELD:
            return self._exists(node.expr)
        return self.compile(node.expr, node.name)

    @staticmethod
    def _exists(expr: Any) -> Predicate:
        if not isinstance(expr, (tree.Word, tree.Phrase)):
            raise matching.QueryParseError('_exists_ needs a field name')
        name = expr.value.strip('"')
        return lambda event: matching.resolve_field(event, name)[0] not in (
            None, '', [],
        )

    def _leaf(self, node: Any, field: str | None) -> Predicate:
        matcher = self._value_matcher(node)
        if field is None:
            return lambda event: any(
                matcher(event.get(name), False)
                for name in matching.content_fields(event)
            )

        def predicate(event: dict) -> bool:
            value, exact = matching.resolve_field(event, field)
            if value is None:
                return False
            return matcher(value, exact)
        return predicate

    def _value_matcher(
        self, node: Any,
    ) -> collections.abc.Callable[[Any, bool], bool]:
        if isinstance(node, tree.Word):
            # Lucene ``\x`` escapes a special character; keep ``\*``
            # and ``\?`` escaped so they stay literal in wildcards.
            word = _ESCAPE.sub(r'\1', node.value)
            if word == '*':
                return lambda value, exact: value not in (None, '', [])
            if node.has_wildcard():
                return lambda value, exact: matching.wildcard_matches(
                    value, word,
                )
            return lambda value, exact: matching.term_matches(
                value, word, exact,
            )
        if isinstance(node, tree.Phrase):
            phrase = node.value[1:-1]
            return lambda value, exact: (
                str(value) == phrase if exact
                else matching.phrase_matches(value, phrase)
            )
        if isinstance(node, tree.Proximity):
            if not isinstance(node.term, tree.Phrase):
                return self._value_matcher(node.term)
            phrase = node.term.value[1:-1]
            slop = int(node.degree or 0)
            return lambda value, exact: matching.phrase_matches(
                value, phrase, slop,
            )
        if isinstance(node, tree.Fuzzy):
            degree = float(node.degree if node.degree is not None else 2)
            distance = 2 if degree < 1 else int(degree)
            word = node.term.value
            return lambda value, exact: matching.fuzzy_matches(
                value, word, distance,
            )
        if isinstance(node, tree.Regex):
            pattern = node.value[1:-1]
            matching.regex_matches('', pattern)  # Validate at compile time.
            return lambda value, exact: matching.regex_matches(
                value, pattern,
            )
        if isinstance(node, tree.Range):
            low = _bound(node.low)
            high = _bound(node.high)
            include_low, include_high = node.include_low, node.include_high
            return lambda value, exact: matching.range_matches(
                value, low, high, include_low, include_high,
            )
        if isinstance(node, tree.From):
            low, include = _bound(node.a), node.include
            return lambda value, exact: matching.range_matches(
                value, low=low, include_low=include,
            )
        if isinstance(node, tree.To):
            high, include = _bound(node.a), node.include
            return lambda value, exact: matching.range_matches(
                value, high=high, include_high=include,
            )
        raise matching.UnsupportedQueryError(
            'unsupported Lucene node {0!s}'.format(type(node).__name__),
        )


def _bound(node: Any) -> str | None:
    value = getattr(node, 'value', None)
    if value is None or value == '*':
        return None
    return value.strip('"')
