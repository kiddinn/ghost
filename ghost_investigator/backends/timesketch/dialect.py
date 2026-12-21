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
"""TSQ, the query language of the rewritten Timesketch server.

Semantics that differ from Lucene and matter for compiled queries
(checked against upstream's parser and SQL compiler):

- ``field:value`` is a case-insensitive match on the *whole* field.
  Substrings need wildcards (``field:*x*``) or a regex.
- An unquoted field name the sketch does not have silently becomes a
  free-text search for ``name:value``. Quoted names (``"field":v``)
  are always fields, so ``compile`` quotes every field name.
- Bare words cannot hold spaces or quotes, and ``*``/``?`` are always
  wildcards, so substrings with those become ``field:/regex/i``.
- A bare or quoted term matches the message or any attribute value.
"""

from __future__ import annotations

import re

from ghost_investigator.backends import base
from ghost_investigator.backends import filters

NAME = 'tsq'

_SIMPLE_FIELD = re.compile(r'^[A-Za-z_][A-Za-z0-9_.-]*$')
_SIMPLE_VALUE = re.compile(r'^[A-Za-z0-9_.@-]+$')
_RE2_META = set('\\.+*?()|[]{}^$')
_KEYWORDS = frozenset({'AND', 'OR', 'NOT', 'TO'})
_TIME_SHORTCUTS = frozenset({'after', 'before'})


def quote(value: str) -> str:
    """A TSQ quoted string (only ``\\`` and ``"`` are escapes)."""
    return '"{0:s}"'.format(value.replace('\\', '\\\\').replace('"', '\\"'))


def field_name(name: str) -> str:
    """A field name that can never fall back to free text."""
    return quote(name)


def regex_escape(value: str) -> str:
    """``value`` as a literal inside ``/.../`` (RE2, ``/`` escaped)."""
    out = []
    for char in value:
        if char in _RE2_META:
            out.append('\\' + char)
        elif char == '/':
            out.append('\\/')
        else:
            out.append(char)
    return ''.join(out)


def _value(value: filters.Scalar) -> str:
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, (int, float)):
        return str(value)
    return quote(str(value))


def _bound(value: filters.Scalar | None) -> str:
    return '*' if value is None else _value(value)


def _contains(field: str, value: str) -> str:
    if _SIMPLE_VALUE.match(value):
        return '{0:s}:*{1:s}*'.format(field_name(field), value)
    return '{0:s}:/{1:s}/i'.format(field_name(field), regex_escape(value))


def _starts_with(field: str, value: str) -> str:
    if _SIMPLE_VALUE.match(value):
        return '{0:s}:{1:s}*'.format(field_name(field), value)
    return '{0:s}:/^{1:s}/i'.format(field_name(field), regex_escape(value))


def _group(expr: filters.FilterExpr) -> str:
    text = compile_tsq(expr)
    if isinstance(expr, (filters.And, filters.Or)):
        return '({0:s})'.format(text)
    return text


# Tags (and Ghost's labels, which this server stores as tags) are
# annotations, matched with the ``tag:`` keyword. A quoted ``"tag":``
# would look for an event attribute instead.
_ANNOTATIONS = frozenset({'tag', 'label'})
STAR_LABEL = '__ts_star'


def _annotation(value) -> str:
    if str(value) == STAR_LABEL:
        return 'is:starred'
    return 'tag:{0:s}'.format(quote(str(value)))


def compile_tsq(expr: filters.FilterExpr) -> str:
    """Render a ``FilterExpr`` as TSQ search text.

    Raises:
        TypeError: On an object that is not a ``FilterExpr``.
    """
    if isinstance(expr, filters.MatchAll):
        return '*'
    if isinstance(expr, filters.Eq):
        if expr.field in _ANNOTATIONS:
            return _annotation(expr.value)
        return '{0:s}:{1:s}'.format(field_name(expr.field), _value(expr.value))
    if isinstance(expr, filters.In):
        if expr.field in _ANNOTATIONS:
            return '({0:s})'.format(
                ' OR '.join(_annotation(v) for v in expr.values))
        return '{0:s}:({1:s})'.format(
            field_name(expr.field),
            ' OR '.join(_value(v) for v in expr.values),
        )
    if isinstance(expr, filters.Range):
        return '{0:s}:[{1:s} TO {2:s}]'.format(
            field_name(expr.field), _bound(expr.gte), _bound(expr.lte),
        )
    if isinstance(expr, filters.Exists):
        return '{0:s}:*'.format(field_name(expr.field))
    if isinstance(expr, filters.Text):
        if expr.field is None:
            return quote(expr.value)
        return _contains(expr.field, expr.value)
    if isinstance(expr, filters.Prefix):
        return _starts_with(expr.field, expr.value)
    if isinstance(expr, filters.And):
        return ' AND '.join(_group(i) for i in expr.items)
    if isinstance(expr, filters.Or):
        return ' OR '.join(_group(i) for i in expr.items)
    if isinstance(expr, filters.Not):
        return 'NOT {0:s}'.format(_group(expr.item))
    raise TypeError('not a FilterExpr: {0!r}'.format(expr))


def window_clause(window: base.TimeWindow | None) -> str:
    """A ``datetime:[start TO end]`` clause (inclusive), or ''."""
    if window is None or not (window.start or window.end):
        return ''
    return 'datetime:[{0:s} TO {1:s}]'.format(
        quote(window.start) if window.start else '*',
        quote(window.end) if window.end else '*',
    )


def split_pipes(query: str) -> tuple[str, str]:
    """``(search, pipes)``: the text before the first top-level ``|``."""
    for token in scan(query):
        if token.kind == 'pipe':
            return query[:token.start].strip(), query[token.start:].strip()
    return query.strip(), ''


def with_window(query: str, window: base.TimeWindow | None) -> str:
    """``query`` narrowed to ``window``, keeping any pipe stages."""
    clause = window_clause(window)
    if not clause:
        return query
    search, pipes = split_pipes(query)
    if search and search != '*':
        search = '({0:s}) AND {1:s}'.format(search, clause)
    else:
        search = clause
    return '{0:s} {1:s}'.format(search, pipes).strip()


class Token:
    """A lexical token of TSQ search text."""

    __slots__ = ('kind', 'text', 'start', 'end', 'field')

    def __init__(self, kind, text, start, end, field=None):
        self.kind = kind      # word | phrase | regex | lparen | rparen | pipe
        self.text = text      # decoded text (phrase/word)
        self.start = start
        self.end = end
        self.field = field    # field name when the token is ``name:``

    def __repr__(self):
        return 'Token({0!r}, {1!r}, field={2!r})'.format(
            self.kind, self.text, self.field)


class ScanError(ValueError):
    """Unbalanced quotes or regex delimiters."""

    def __init__(self, message: str, start: int):
        super().__init__(message)
        self.start = start


def _read_quoted(text: str, pos: int) -> tuple[str, int]:
    chars, at = [], pos + 1
    while at < len(text):
        char = text[at]
        if char == '\\' and at + 1 < len(text) and text[at + 1] in '"\\':
            chars.append(text[at + 1])
            at += 2
        elif char == '"':
            return ''.join(chars), at + 1
        else:
            chars.append(char)
            at += 1
    raise ScanError('Missing closing quote', pos)


def scan(text: str) -> list[Token]:
    """Tokens of the search part and pipe markers.

    Lenient: enough for field extraction, normalisation and catching
    unbalanced quotes/parentheses before the server does. The server
    remains the authority on syntax.

    Raises:
        ScanError: On an unclosed quote.
    """
    tokens: list[Token] = []
    pos, length = 0, len(text)
    while pos < length:
        char = text[pos]
        if char.isspace():
            pos += 1
        elif char == '|':
            tokens.append(Token('pipe', '|', pos, pos + 1))
            pos += 1
        elif char == '(':
            tokens.append(Token('lparen', '(', pos, pos + 1))
            pos += 1
        elif char == ')':
            tokens.append(Token('rparen', ')', pos, pos + 1))
            pos += 1
        elif char == '"':
            value, end = _read_quoted(text, pos)
            if end < length and text[end] == ':':
                tokens.append(Token('word', value + ':', pos, end + 1,
                                    field=value))
                end += 1
            else:
                tokens.append(Token('phrase', value, pos, end))
            pos = end
        elif char == '/' and tokens and tokens[-1].field:
            end = pos + 1
            while end < length and text[end] != '/':
                end += 2 if text[end] == '\\' else 1
            if end >= length:
                raise ScanError("Missing closing '/' in regular expression",
                                pos)
            end += 1
            while end < length and text[end].isalpha():
                end += 1
            tokens.append(Token('regex', text[pos:end], pos, end))
            pos = end
        else:
            end = pos
            while (end < length and not text[end].isspace()
                   and text[end] not in '"()|'):
                if text[end] == '\\' and end + 1 < length:
                    end += 2
                    continue
                if text[end] == ':' and end > pos:
                    break
                end += 1
            if end < length and text[end] == ':' and end > pos:
                name = text[pos:end]
                if _SIMPLE_FIELD.match(name.lstrip('@-!')):
                    tokens.append(Token('word', name + ':', pos, end + 1,
                                        field=name.lstrip('-!')))
                    pos = end + 1
                    continue
                end += 1
                while (end < length and not text[end].isspace()
                       and text[end] not in '"()|'):
                    end += 1
            word = text[pos:end]
            tokens.append(Token('word', word.replace('\\:', ':'), pos, end))
            pos = end
    return tokens


def _search_tokens(query: str) -> list[Token]:
    tokens = []
    for token in scan(query):
        if token.kind == 'pipe':
            break
        tokens.append(token)
    return tokens


def fields_in(query: str) -> list[str]:
    """Field names referenced in the search part, in order, unique."""
    seen: dict[str, None] = {}
    for token in _search_tokens(query):
        if token.field and token.field.lower() not in _TIME_SHORTCUTS:
            seen.setdefault(token.field, None)
    return list(seen)


def data_types_in(query: str) -> list[str]:
    """``data_type`` values the search part filters on."""
    tokens = _search_tokens(query)
    values: dict[str, None] = {}
    i = 0
    while i < len(tokens):
        token = tokens[i]
        if token.field == 'data_type' and i + 1 < len(tokens):
            nxt = tokens[i + 1]
            if nxt.kind == 'lparen':
                j = i + 2
                while j < len(tokens) and tokens[j].kind != 'rparen':
                    if (tokens[j].kind in ('word', 'phrase')
                            and tokens[j].text.upper() not in _KEYWORDS):
                        values.setdefault(tokens[j].text, None)
                    j += 1
                i = j
            elif nxt.kind in ('word', 'phrase') and not nxt.field:
                values.setdefault(nxt.text.lstrip('='), None)
                i += 1
        i += 1
    return list(values)


def validate(query: str) -> list[str]:
    """Problems found without asking the server."""
    try:
        tokens = scan(query)
    except ScanError as exception:
        return ['{0!s} at character {1:d}.'.format(exception,
                                                   exception.start + 1)]
    problems = []
    depth = 0
    for token in tokens:
        if token.kind == 'pipe':
            break
        if token.kind == 'lparen':
            depth += 1
        elif token.kind == 'rparen':
            depth -= 1
            if depth < 0:
                problems.append(
                    'Unmatched ")" at character {0:d}.'.format(token.start + 1))
                depth = 0
    if depth > 0:
        problems.append('Missing closing parenthesis.')
    return problems


def normalize(query: str) -> str:
    """Canonical text for equivalent queries: whitespace and case of
    the boolean keywords outside quotes and regexes."""
    try:
        tokens = scan(query)
    except ScanError:
        return ' '.join(query.split())
    parts = []
    for token in tokens:
        raw = query[token.start:token.end]
        if token.kind == 'word' and raw.upper() in _KEYWORDS:
            raw = raw.upper()
        parts.append(raw)
    text = ' '.join(parts)
    return text.replace('( ', '(').replace(' )', ')').replace(': ', ':')


class TsqDialect:
    """``base.QueryDialect`` for TSQ."""

    name = NAME

    def reference(self) -> str:
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.timesketch import reference
        return reference.TSQ_REFERENCE

    def validate(self, query: str) -> list[str]:
        return validate(query)

    def classify_error(self, exception: Exception) -> base.QueryErrorKind:
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.timesketch import client
        if isinstance(exception, client.ApiError):
            if exception.status == 400:
                return base.QueryErrorKind.SYNTAX
            if exception.status in (429, 502, 503, 504):
                return base.QueryErrorKind.TRANSIENT
            return base.QueryErrorKind.OTHER
        if isinstance(exception, ScanError):
            return base.QueryErrorKind.SYNTAX
        if isinstance(exception, base.BackendError):
            return base.QueryErrorKind.TRANSIENT
        return base.QueryErrorKind.OTHER

    def describe_error(self, exception: Exception) -> str:
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.timesketch import client
        if isinstance(exception, client.ApiError):
            if exception.span is not None:
                start, end = exception.span
                return '{0:s} (characters {1:d}-{2:d}).'.format(
                    exception.message.rstrip('.'), start + 1, end)
            return exception.message
        return str(exception)

    def normalize(self, query: str) -> str:
        return normalize(query)

    def compile(self, expr: filters.FilterExpr) -> str:
        return compile_tsq(expr)

    def preflight(self, query_spec, schema=None) -> base.PreflightResult:
        del schema
        problems = validate(query_spec.query_string or '')
        if problems:
            return base.PreflightResult(False, 'syntax', ' '.join(problems))
        return base.PreflightResult(True, 'ok', '')

    def repair(self, query_spec, schema=None):
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.timesketch import hygiene
        return hygiene.repair_spec(query_spec, schema)

    def sanitize(self, query: str) -> str:
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.timesketch import hygiene
        return hygiene.sanitize(query)

    def expand_aliases(self, query: str, entities) -> str:
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends import aliases
        return aliases.expand_aliases(query, entities)

    def fields_in(self, query: str) -> list[str]:
        return fields_in(query)

    def data_types_in(self, query: str) -> list[str]:
        return data_types_in(query)

    def query_metrics(self, query_spec) -> dict:
        search, pipes = split_pipes(query_spec.query_string or '')
        try:
            terms = sum(1 for t in scan(search)
                        if t.kind in ('word', 'phrase', 'regex')
                        and t.text.upper() not in _KEYWORDS)
        except ScanError:
            terms = 0
        stages = pipes.count('|') if pipes else 0
        return {'estimated_clauses': terms, 'pipe_stages': stages,
                'bloated': terms >= 60}

    def diagnose(self, query_spec) -> str:
        return ' '.join(validate(query_spec.query_string or ''))
