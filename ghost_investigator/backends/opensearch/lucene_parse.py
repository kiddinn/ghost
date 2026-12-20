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
"""Parse Lucene ``query_string`` text into a ``FilterExpr``.

Used to move hand-written Lucene (query templates) into the neutral
form. Only the portable subset converts: field terms and phrases,
OR/AND/NOT, ranges, ``_exists_`` and trailing-``*`` prefixes.
Anything else (regex, fuzzy, proximity, inner wildcards, boosts)
raises ``Unconvertible`` so the caller keeps the native text.
"""

from __future__ import annotations

import re

from luqum import tree
from luqum.exceptions import ParseError
from luqum.parser import parser

from ghost_investigator.backends import filters

# Fields Timesketch maps as exact keywords; a bare term on them means
# equality. On analysed text fields a term means "contains this token",
# which the neutral form spells ``Text``.
KEYWORD_FIELDS = frozenset({
    'data_type', 'tag', 'label', '_id', '_index', '__ts_timeline_id',
    'event_identifier',
})

_NUMBER = re.compile(r'^-?\d+(\.\d+)?$')
_UNESCAPE = re.compile(r'\\(.)')


class Unconvertible(ValueError):
    """The query uses Lucene features the neutral form lacks."""


def parse(query: str) -> filters.FilterExpr:
    """Convert Lucene text to a ``FilterExpr``.

    Raises:
        Unconvertible: On syntax outside the portable subset or a
            parse error.
    """
    text = (query or '').strip()
    if text in ('', '*'):
        return filters.MatchAll()
    try:
        node = parser.parse(text)
    except (ParseError, TypeError, ValueError) as exception:
        raise Unconvertible('parse error: {0!s}'.format(exception)) from (
            exception)
    return _convert(node, None)


def _convert(node, field: str | None) -> filters.FilterExpr:
    if isinstance(node, tree.SearchField):
        if isinstance(node.expr, tree.SearchField):
            raise Unconvertible('unquoted ":" in a value')
        if node.name == '_exists_':
            return filters.Exists(_word(node.expr))
        return _convert(node.expr, node.name)
    if isinstance(node, (tree.Group, tree.FieldGroup)):
        return _convert(node.expr, field)
    if isinstance(node, (tree.AndOperation, tree.UnknownOperation)):
        return filters.all_of(*(_convert(c, field) for c in node.children))
    if isinstance(node, tree.OrOperation):
        return filters.either(*(_convert(c, field) for c in node.children))
    if isinstance(node, (tree.Not, tree.Prohibit)):
        return filters.not_(_convert(node.a, field))
    if isinstance(node, tree.Plus):
        return _convert(node.a, field)
    if isinstance(node, tree.Range):
        return _range(node, field)
    if isinstance(node, tree.Phrase):
        return _value(_unquote(node.value), field, phrase=True)
    if isinstance(node, tree.Word):
        return _term(node.value, field)
    raise Unconvertible('unsupported node {0!s}'.format(type(node).__name__))


def _unquote(text: str) -> str:
    return _UNESCAPE.sub(r'\1', text[1:-1])


def _word(node) -> str:
    if isinstance(node, tree.Phrase):
        return _unquote(node.value)
    if isinstance(node, tree.Word):
        return _UNESCAPE.sub(r'\1', node.value)
    raise Unconvertible('expected a field name')


def _term(raw: str, field: str | None) -> filters.FilterExpr:
    if raw == '*':
        if field is None:
            return filters.MatchAll()
        return filters.Exists(field)
    body = raw[:-1] if raw.endswith('*') and not raw.endswith('\\*') else raw
    if re.search(r'(?<!\\)[*?]', body):
        raise Unconvertible('inner wildcard in {0!r}'.format(raw))
    value = _UNESCAPE.sub(r'\1', body)
    if body is not raw:
        if field is None:
            raise Unconvertible('unscoped prefix {0!r}'.format(raw))
        return filters.Prefix(field, value)
    return _value(value, field, phrase=False)


def _scalar(value: str):
    if _NUMBER.match(value):
        return float(value) if '.' in value else int(value)
    if value.lower() in ('true', 'false'):
        return value.lower() == 'true'
    return value


def _value(value: str, field: str | None, phrase: bool):
    if field is None:
        return filters.text(value)
    scalar = _scalar(value) if not phrase else value
    if field in KEYWORD_FIELDS or not isinstance(scalar, str):
        return filters.eq(field, scalar)
    return filters.text(value, field=field)


def _range(node, field: str | None) -> filters.FilterExpr:
    if field is None:
        raise Unconvertible('range without a field')
    if not (node.include_low and node.include_high):
        raise Unconvertible('exclusive range bounds')

    def bound(item):
        text = str(item.value if hasattr(item, 'value') else item)
        if text == '*':
            return None
        if text.startswith('"'):
            return _unquote(text)
        return _scalar(text)

    return filters.Range(field, gte=bound(node.low), lte=bound(node.high))
