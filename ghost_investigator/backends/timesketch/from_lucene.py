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
"""Translate Lucene ``query_string`` text (old Timesketch) into TSQ.

For queries written before the move to TSQ: the knowledge base,
memories learned on OpenSearch, and Lucene habits in LLM output.

Lucene matched terms against analysed text fields token by token, so
on a text field any term means "contains". TSQ matches whole field
values, so text-field terms become substring wildcards (or a regex
when the text has spaces). Keyword fields (``data_type``,
``event_identifier``, ...) keep exact matching.

Also repairs two mistakes common in hand-written Lucene that the old
server misread: unescaped colons in values (``data_type:a:b``) and
unescaped paths (``filename:/Library/LaunchAgents*``, which Lucene
parses as a regex).
"""

from __future__ import annotations

import re

from luqum import tree
from luqum.exceptions import ParseError
from luqum.parser import parser

from ghost_investigator.backends.timesketch import dialect

# Fields Timesketch stored as exact keywords on OpenSearch.
KEYWORD_FIELDS = frozenset({
    'data_type', 'tag', 'label', 'event_identifier', 'event_id',
    'timeline_id',
})
_RENAMED = {
    '_id': 'event_id', '_index': 'timeline_id',
    '__ts_timeline_id': 'timeline_id', 'datetime': 'datetime',
    'timestamp': 'datetime',
}
_ANNOTATION_FIELDS = frozenset({'tag', 'label'})
_NUMBER = re.compile(r'^-?\d+(\.\d+)?$')
_UNESCAPE = re.compile(r'\\(.)')
# ``field:/a/b`` (text after the last slash) is a path, not a regex.
_PATH_VALUE = re.compile(r'(?<=:)(/[^\s()"]*[^\s()"/])(?=[\s()]|$)')


class Untranslatable(ValueError):
    """The text is not Lucene this translator can read."""


def translate(query: str) -> str:
    """TSQ text equivalent to Lucene ``query``.

    Raises:
        Untranslatable: On a parse error or unsupported syntax.
    """
    text = (query or '').strip()
    if text in ('', '*'):
        return '*'
    text = _escape_paths(text)
    try:
        node = parser.parse(text)
    except (ParseError, TypeError, ValueError) as exception:
        raise Untranslatable('parse error: {0!s}'.format(exception)) from (
            exception)
    return _emit(node, None)


def _escape_paths(text: str) -> str:
    def escape(match: re.Match) -> str:
        value = match.group(1)
        if value.count('/') >= 2 or not value.endswith('/'):
            return value.replace('/', '\\/')
        return value
    return _PATH_VALUE.sub(escape, text)


def _emit(node, field: str | None) -> str:
    if isinstance(node, tree.SearchField):
        name = node.name
        if isinstance(node.expr, tree.SearchField):
            # ``data_type:windows:prefetch`` -- the value held a colon.
            return _emit(_join_colon(node), None)
        if name == '_exists_':
            return '{0:s}:*'.format(dialect.field_name(_name(node.expr)))
        return _emit(node.expr, _RENAMED.get(name, name))
    if isinstance(node, tree.Group):
        return '({0:s})'.format(_emit(node.expr, field))
    if isinstance(node, tree.FieldGroup):
        return '({0:s})'.format(_emit(node.expr, field))
    if isinstance(node, tree.OrOperation):
        return ' OR '.join(_emit(c, field) for c in node.children)
    if isinstance(node, (tree.AndOperation, tree.UnknownOperation)):
        return ' AND '.join(_emit(c, field) for c in node.children)
    if isinstance(node, (tree.Not, tree.Prohibit)):
        return 'NOT {0:s}'.format(_emit(node.a, field))
    if isinstance(node, tree.Plus):
        return _emit(node.a, field)
    if isinstance(node, (tree.Fuzzy, tree.Boost, tree.Proximity)):
        # TSQ has no fuzziness, boosts or proximity: keep the term.
        return _emit(node.children[0], field)
    if isinstance(node, tree.Range):
        return _range(node, field)
    if isinstance(node, tree.Regex):
        if field is None:
            raise Untranslatable('regex without a field')
        return '{0:s}:{1:s}'.format(_field(field), node.value)
    if isinstance(node, tree.Phrase):
        return _phrase(_unquote(node.value), field)
    if isinstance(node, tree.Word):
        return _word(node.value, field)
    raise Untranslatable('unsupported {0:s}'.format(type(node).__name__))


def _join_colon(node: tree.SearchField):
    """``a:b:c`` (nested fields) -> field ``a`` with value ``b:c``."""
    parts, expr = [], node.expr
    while isinstance(expr, tree.SearchField):
        parts.append(expr.name)
        expr = expr.expr
    if not isinstance(expr, (tree.Word, tree.Phrase)):
        raise Untranslatable('unquoted ":" before {0!r}'.format(expr))
    tail = (_unquote(expr.value) if isinstance(expr, tree.Phrase)
            else _UNESCAPE.sub(r'\1', expr.value))
    value = ':'.join([*parts, tail])
    return tree.SearchField(node.name, tree.Phrase(dialect.quote(value)))


def _name(node) -> str:
    if isinstance(node, tree.Phrase):
        return _unquote(node.value)
    if isinstance(node, tree.Word):
        return _UNESCAPE.sub(r'\1', node.value)
    raise Untranslatable('expected a field name')


def _unquote(text: str) -> str:
    return _UNESCAPE.sub(r'\1', text[1:-1])


def _field(name: str) -> str:
    return dialect.field_name(name)


def _annotation(field: str, value: str) -> str:
    if field == 'label' and value == '__ts_star':
        return 'is:starred'
    return 'tag:{0:s}'.format(dialect.quote(value))


def _phrase(value: str, field: str | None) -> str:
    if field is None:
        return dialect.quote(value)
    if field in _ANNOTATION_FIELDS:
        return _annotation(field, value)
    if field in KEYWORD_FIELDS:
        return '{0:s}:{1:s}'.format(_field(field), dialect.quote(value))
    return dialect.compile_tsq(_text(value, field))


def _text(value: str, field: str):
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.backends import filters
    return filters.text(value, field)


def _word(raw: str, field: str | None) -> str:
    if raw == '*':
        return '*' if field is None else '{0:s}:*'.format(_field(field))
    wildcard = re.search(r'(?<!\\)[*?]', raw) is not None
    value = _UNESCAPE.sub(r'\1', raw)
    if field is None:
        if wildcard:
            return _bare_pattern(raw)
        return dialect.quote(value) if _needs_quotes(value) else value
    if field in _ANNOTATION_FIELDS:
        return _annotation(field, value)
    if not wildcard:
        if field in KEYWORD_FIELDS or _NUMBER.match(value):
            literal = value if _NUMBER.match(value) else dialect.quote(value)
            return '{0:s}:{1:s}'.format(_field(field), literal)
        return dialect.compile_tsq(_text(value, field))
    pattern = _tsq_pattern(raw)
    if field not in KEYWORD_FIELDS:
        pattern = '*' + pattern.lstrip('*')
        pattern = pattern.rstrip('*') + '*'
    return '{0:s}:{1:s}'.format(_field(field), pattern)


def _tsq_pattern(raw: str) -> str:
    """A Lucene wildcard term as a TSQ bare wildcard word.

    Lucene escapes become literal characters; only ``:`` keeps an
    escape in TSQ bare words. Characters TSQ bare words cannot hold
    (spaces, quotes, parentheses) cannot appear in a Lucene term.
    """
    out, i = [], 0
    while i < len(raw):
        char = raw[i]
        if char == '\\' and i + 1 < len(raw):
            nxt = raw[i + 1]
            if nxt in '*?':
                raise Untranslatable('escaped wildcard in {0!r}'.format(raw))
            out.append('\\:' if nxt == ':' else nxt)
            i += 2
            continue
        out.append('\\:' if char == ':' else char)
        i += 1
    return ''.join(out)


def _bare_pattern(raw: str) -> str:
    return _tsq_pattern(raw)


def _needs_quotes(value: str) -> bool:
    return (not value or any(c.isspace() or c in '"()|:\\' for c in value)
            or value.upper() in ('AND', 'OR', 'NOT'))


def _range(node: tree.Range, field: str | None) -> str:
    if field is None:
        raise Untranslatable('range without a field')

    def bound(item) -> str:
        text = str(item.value if hasattr(item, 'value') else item)
        if text == '*':
            return '*'
        if text.startswith('"'):
            text = _unquote(text)
        else:
            text = _UNESCAPE.sub(r'\1', text)
        return text if _NUMBER.match(text) else dialect.quote(text)

    return '{0:s}:{1:s}{2:s} TO {3:s}{4:s}'.format(
        _field(field), '[' if node.include_low else '{', bound(node.low),
        bound(node.high), ']' if node.include_high else '}',
    )
