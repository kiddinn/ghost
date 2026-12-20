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
"""In-memory evaluation of TSQ, the rewritten Timesketch's query language.

Approximates the server (github.com/timesketch/timesketch, ``lib/query``)
closely enough for evals:

* ``"field":value`` matches the whole value, case-insensitively;
  ``*``/``?`` are wildcards over the whole value; ``"f":="X"`` is
  case-sensitive; ``"f":/re/i`` is an unanchored RE search;
  ``"f":*`` means present and non-empty.
* A bare term or phrase is a case-insensitive substring of the message
  or any attribute.
* ``tag:``, ``is:starred``, ``has:tag|comment``, ``after:``/``before:``
  are keywords; a quoted ``"tag":`` is an ordinary attribute.
* Pipes: ``top``, ``count [by]`` (with ``bucket()``), ``stats``
  (count, distinct, values, min, max, sum, avg), ``sort``, ``head``,
  ``fields`` and ``dedup``. Anything else raises
  ``UnsupportedQueryError``.

Events are dicts with ``event_id``, ``timeline_id``, ``timestamp``,
``message``, ``data_type``, ``attributes`` and ``tags`` (names).
"""

from __future__ import annotations

import collections.abc
import datetime
import fnmatch
import re
from typing import Any

from evals.engine import matching
from ghost_investigator.backends.timesketch import dialect

Predicate = collections.abc.Callable[[dict], bool]

MAX_PIPE_ROWS = 1000
_BUILTIN = {
    'datetime': 'timestamp', 'timestamp': 'timestamp', 'message': 'message',
    'data_type': 'data_type', 'timeline_id': 'timeline_id',
    'event_id': 'event_id',
}
_KEYWORDS = frozenset({'tag', 'is', 'has', 'by', 'after', 'before'})
_COMPARISON = re.compile(r'^"?([\w.@-]+)"?(>=|<=|!=|>|<)(.+)$')
_INTERVAL = re.compile(r'^(\d+)\s*([smhdw])$')
_INTERVAL_SECONDS = {'s': 1, 'm': 60, 'h': 3600, 'd': 86400, 'w': 604800}


def value_of(event: dict, name: str) -> Any:
    """An event's value for a field name (built-in or attribute)."""
    key = _BUILTIN.get(name)
    if key is not None:
        return event.get(key)
    return (event.get('attributes') or {}).get(name)


def _empty(value: Any) -> bool:
    return value is None or value == '' or value == []


# -- search --------------------------------------------------------------


def compile_search(text: str) -> Predicate:
    """A predicate for the search part of a TSQ query.

    Raises:
        matching.QueryParseError: On malformed queries.
        matching.UnsupportedQueryError: On syntax this engine skips.
    """
    text = (text or '').strip()
    if not text or text == '*':
        return lambda event: True
    try:
        tokens = dialect.scan(text)
    except dialect.ScanError as exception:
        raise matching.QueryParseError(str(exception)) from exception
    return _Parser(tokens, text).parse()


class _Parser:
    """Recursive descent over ``dialect.scan`` tokens."""

    def __init__(self, tokens, text: str):
        self._tokens = tokens
        self._text = text
        self._pos = 0

    def parse(self) -> Predicate:
        node = self._or()
        if self._peek() is not None:
            raise matching.QueryParseError('unexpected {0!r}'.format(
                self._peek().text))
        return node

    def _peek(self, offset: int = 0):
        index = self._pos + offset
        return self._tokens[index] if index < len(self._tokens) else None

    def _next(self):
        token = self._peek()
        self._pos += 1
        return token

    def _is_word(self, token, *words) -> bool:
        return (token is not None and token.kind == 'word'
                and not token.field and token.text.upper() in words)

    def _or(self) -> Predicate:
        items = [self._and()]
        while self._is_word(self._peek(), 'OR'):
            self._next()
            items.append(self._and())
        if len(items) == 1:
            return items[0]
        return lambda event: any(item(event) for item in items)

    def _and(self) -> Predicate:
        items = [self._unary()]
        while True:
            token = self._peek()
            if token is None or token.kind == 'rparen' or self._is_word(
                    token, 'OR'):
                break
            if self._is_word(token, 'AND'):
                self._next()
            items.append(self._unary())
        if len(items) == 1:
            return items[0]
        return lambda event: all(item(event) for item in items)

    def _unary(self) -> Predicate:
        token = self._peek()
        if token is None:
            raise matching.QueryParseError('expected a term')
        if self._is_word(token, 'NOT') or (
                token.kind == 'word' and token.text in ('-', '!')):
            self._next()
            inner = self._unary()
            return lambda event: not inner(event)
        if token.kind == 'lparen':
            self._next()
            node = self._or()
            if self._peek() is None or self._peek().kind != 'rparen':
                raise matching.QueryParseError('missing closing parenthesis')
            self._next()
            return node
        if token.kind == 'rparen':
            raise matching.QueryParseError('unmatched ")"')
        if token.field:
            return self._field_clause()
        self._next()
        if token.kind == 'regex':
            raise matching.QueryParseError('a regex needs a field')
        if token.kind == 'word' and token.text[:1] in '-!' and len(
                token.text) > 1:
            inner = _bare(token.text[1:], phrase=False)
            return lambda event: not inner(event)
        return _bare(token.text, phrase=token.kind == 'phrase')

    def _field_clause(self) -> Predicate:
        token = self._next()
        raw = self._text[token.start:token.end]
        negated = raw[:1] in '-!'
        quoted = raw.lstrip('-!').startswith('"')
        name = token.field
        value = self._peek()
        if value is None or value.start != token.end:
            raise matching.QueryParseError(
                'field {0!r} has no value'.format(name))
        if not quoted and name.lower() in _KEYWORDS:
            leaf = self._keyword(name.lower())
        else:
            leaf = self._field_value(name)
        if negated:
            return lambda event: not leaf(event)
        return leaf

    def _value_text(self) -> str:
        token = self._next()
        if token is None or token.kind not in ('word', 'phrase'):
            raise matching.QueryParseError('expected a value')
        return token.text

    def _keyword(self, name: str) -> Predicate:
        value = self._value_text()
        lowered = value.lower()
        if name == 'tag':
            return lambda event: lowered in {
                t.lower() for t in event.get('tags') or []}
        if name == 'is' and lowered == 'starred':
            return lambda event: bool(event.get('starred'))
        if name == 'has' and lowered in ('tag', 'tags'):
            return lambda event: bool(event.get('tags'))
        if name == 'has' and lowered in ('comment', 'comments'):
            return lambda event: bool(event.get('comments'))
        if name == 'by' and lowered == 'agent':
            return lambda event: bool(event.get('tags'))
        if name in ('after', 'before'):
            bound = matching.to_datetime(value)
            if bound is None:
                raise matching.QueryParseError(
                    'bad date {0!r}'.format(value))

            def in_window(event):
                when = matching.to_datetime(event.get('timestamp'))
                if when is None:
                    return False
                return when >= bound if name == 'after' else when < bound
            return in_window
        raise matching.UnsupportedQueryError(
            '{0:s}:{1:s}'.format(name, value))

    def _field_value(self, name: str) -> Predicate:
        token = self._peek()
        if token.kind == 'lparen':
            self._next()
            items, joiner = [self._single_value(name)], any
            while self._peek() is not None and self._peek().kind != 'rparen':
                if self._is_word(self._peek(), 'OR'):
                    self._next()
                elif self._is_word(self._peek(), 'AND'):
                    self._next()
                    joiner = all
                items.append(self._single_value(name))
            if self._peek() is None:
                raise matching.QueryParseError('missing closing parenthesis')
            self._next()
            return lambda event: joiner(item(event) for item in items)
        return self._single_value(name)

    def _single_value(self, name: str) -> Predicate:
        token = self._next()
        if token is None:
            raise matching.QueryParseError('expected a value')
        if token.kind == 'regex':
            return _regex(name, token.text)
        if token.kind == 'phrase':
            return _equals(name, token.text)
        if token.kind != 'word':
            raise matching.QueryParseError('expected a value')
        text = token.text
        if text[:1] in '[{':
            return self._range(name, token)
        if text == '*':
            return lambda event: not _empty(value_of(event, name))
        if text.startswith('='):
            exact = text[1:]
            if not exact and self._peek() is not None and (
                    self._peek().kind == 'phrase'):
                exact = self._next().text
            return lambda event: any(
                str(v) == exact
                for v in matching.as_list(value_of(event, name)))
        for op in ('>=', '<=', '>', '<'):
            if text.startswith(op):
                return _compare(name, op, text[len(op):])
        if '*' in text or '?' in text:
            return _glob(name, text)
        return _equals(name, text)

    def _range(self, name: str, first) -> Predicate:
        parts = [first.text]
        while not parts[-1].endswith((']', '}')):
            token = self._next()
            if token is None:
                raise matching.QueryParseError('unclosed range')
            parts.append(token.text)
        include_low = parts[0].startswith('[')
        include_high = parts[-1].endswith(']')
        parts[0], parts[-1] = parts[0][1:], parts[-1][:-1]
        pieces = [p for p in parts if p]
        if len(pieces) != 3 or pieces[1].upper() != 'TO':
            raise matching.QueryParseError('bad range')
        low = None if pieces[0] == '*' else pieces[0]
        high = None if pieces[2] == '*' else pieces[2]
        return lambda event: matching.range_matches(
            value_of(event, name), low, high, include_low, include_high)


def _bare(text: str, phrase: bool) -> Predicate:
    """Substring (or wildcard) match on the message or any attribute."""
    if not phrase:
        compared = _COMPARISON.match(text)
        if compared:
            name, op, value = compared.groups()
            if op == '!=':
                inner = _equals(name, value.strip('"'))
                return lambda event: not inner(event)
            return _compare(name, op, value.strip('"'))
    needle = text.lower()
    wildcard = not phrase and ('*' in text or '?' in text)

    def match(event):
        values = [event.get('message')]
        for value in (event.get('attributes') or {}).values():
            values.extend(matching.as_list(value))
        for value in values:
            if value is None:
                continue
            hay = str(value).lower()
            if wildcard:
                if fnmatch.fnmatchcase(hay, '*' + needle.strip('*') + '*'):
                    return True
            elif needle in hay:
                return True
        return False
    return match


def _equals(name: str, wanted: str) -> Predicate:
    lowered = wanted.lower()
    number = matching.to_number(wanted)

    def match(event):
        for value in matching.as_list(value_of(event, name)):
            if str(value).lower() == lowered:
                return True
            if number is not None and matching.to_number(value) == number:
                return True
        return False
    return match


def _glob(name: str, pattern: str) -> Predicate:
    lowered = pattern.lower()
    return lambda event: any(
        fnmatch.fnmatchcase(str(v).lower(), lowered)
        for v in matching.as_list(value_of(event, name)))


def _regex(name: str, text: str) -> Predicate:
    body, _, flags = text[1:].rpartition('/')
    try:
        compiled = re.compile(body.replace('\\/', '/'),
                              re.IGNORECASE if 'i' in flags else 0)
    except re.error as exception:
        raise matching.QueryParseError('invalid regex {0!r}: {1!s}'.format(
            body, exception)) from exception
    return lambda event: any(
        compiled.search(str(v))
        for v in matching.as_list(value_of(event, name)))


def _compare(name: str, op: str, bound: str) -> Predicate:
    def match(event):
        for value in matching.as_list(value_of(event, name)):
            cmp = matching.compare_values(value, bound)
            if cmp is None:
                continue
            if ((op == '>' and cmp > 0) or (op == '>=' and cmp >= 0)
                    or (op == '<' and cmp < 0) or (op == '<=' and cmp <= 0)):
                return True
        return False
    return match


# -- pipes ---------------------------------------------------------------


def split(query: str) -> tuple[str, list[str]]:
    """``(search, [stage, ...])`` of a TSQ query."""
    try:
        tokens = dialect.scan(query or '')
    except dialect.ScanError as exception:
        raise matching.QueryParseError(str(exception)) from exception
    cuts = [t.start for t in tokens if t.kind == 'pipe']
    if not cuts:
        return (query or '').strip(), []
    search = query[:cuts[0]].strip()
    bounds = cuts + [len(query)]
    stages = [query[bounds[i] + 1:bounds[i + 1]].strip()
              for i in range(len(cuts))]
    return search, stages


def run_pipeline(events: list[dict], stages: list[str]) -> dict:
    """Run pipe stages; returns the response's ``pipeline`` object."""
    state: Any = list(events)
    for stage in stages:
        verb, _, rest = stage.partition(' ')
        handler = _STAGES.get(verb.lower())
        if handler is None:
            raise matching.UnsupportedQueryError(
                'pipe stage {0!r}'.format(verb))
        state = handler(state, rest.strip())
    if isinstance(state, list):
        return {'kind': 'events', 'events': state[:MAX_PIPE_ROWS],
                'columns': [], 'rows': [],
                'truncated': len(state) > MAX_PIPE_ROWS}
    columns, rows = state
    return {
        'kind': 'table',
        'columns': [{'name': c, 'type': 'String'} for c in columns],
        'rows': rows[:MAX_PIPE_ROWS], 'drill_queries': [],
        'truncated': len(rows) > MAX_PIPE_ROWS,
    }


def _names(text: str) -> list[str]:
    return [_unquote(part) for part in _split_commas(text) if part.strip()]


def _unquote(text: str) -> str:
    text = text.strip()
    if len(text) >= 2 and text[0] == text[-1] == '"':
        return text[1:-1]
    return text


def _split_commas(text: str) -> list[str]:
    parts, depth, quoted, current = [], 0, False, ''
    for char in text:
        if char == '"':
            quoted = not quoted
        elif not quoted and char == '(':
            depth += 1
        elif not quoted and char == ')':
            depth -= 1
        if char == ',' and depth == 0 and not quoted:
            parts.append(current)
            current = ''
        else:
            current += char
    parts.append(current)
    return [p.strip() for p in parts]


def _alias(text: str) -> tuple[str, str]:
    """``(expression, output name)`` for ``expr [as name]``."""
    match = re.match(r'^(.*?)\s+as\s+("?[\w.@ -]+"?)$', text.strip(), re.I)
    if match:
        return match.group(1).strip(), _unquote(match.group(2))
    return text.strip(), _unquote(text.strip())


def _as_events(state) -> list[dict]:
    if not isinstance(state, list):
        raise matching.UnsupportedQueryError(
            'this stage needs events, got a table')
    return state


def _bucket(value: Any, interval: str) -> str | None:
    when = matching.to_datetime(value)
    match = _INTERVAL.match(interval.strip())
    if when is None or not match:
        if not match:
            raise matching.QueryParseError(
                'bad interval {0!r}'.format(interval))
        return None
    seconds = int(match.group(1)) * _INTERVAL_SECONDS[match.group(2)]
    epoch = int(when.timestamp()) // seconds * seconds
    return datetime.datetime.fromtimestamp(
        epoch, tz=datetime.timezone.utc).strftime('%Y-%m-%d %H:%M:%S')


def _group_key(group: str):
    """``(output name, function of event)`` for a ``by`` item."""
    expr, name = _alias(group)
    bucket = re.match(r'^bucket\((.+),\s*(\w+)\)$', expr, re.I)
    if bucket:
        field, interval = _unquote(bucket.group(1)), bucket.group(2)
        if name == expr:
            name = 'bucket'
        return name, lambda e: _bucket(value_of(e, field), interval)
    field = _unquote(expr)
    return name, lambda e: _scalar(value_of(e, field))


def _scalar(value: Any) -> Any:
    if isinstance(value, list):
        return ', '.join(str(v) for v in value)
    return value


def _top(state, rest: str):
    events = _as_events(state)
    parts = rest.split(None, 1)
    limit = 10
    if parts and parts[0].isdigit():
        limit = int(parts[0])
        rest = parts[1] if len(parts) > 1 else ''
    field = _unquote(rest)
    counts = collections.Counter(
        _scalar(value_of(e, field)) for e in events
        if not _empty(value_of(e, field)))
    rows = sorted(counts.items(), key=lambda kv: (-kv[1], str(kv[0])))
    return [field, 'count'], [[k, v] for k, v in rows[:limit]]


def _count(state, rest: str):
    events = _as_events(state)
    match = re.match(r'^(?:as\s+(\w+)\s*)?(?:by\s+(.+))?$', rest, re.I)
    if not match:
        raise matching.QueryParseError('bad count stage')
    label = match.group(1) or 'count'
    if not match.group(2):
        return [label], [[len(events)]]
    keys = [_group_key(g) for g in _split_commas(match.group(2))]
    counts = collections.Counter(
        tuple(fn(e) for _, fn in keys) for e in events)
    rows = [[*key, n] for key, n in counts.items()]
    return [name for name, _ in keys] + [label], rows


_AGGS = {
    'count': lambda values, events: len(events),
    'distinct': lambda values, events: len({
        str(v) for v in values if not _empty(v)}),
    'values': lambda values, events: sorted({
        str(v) for v in values if not _empty(v)}),
    'min': lambda values, events: min(
        (v for v in values if not _empty(v)), default=None,
        key=_sort_key),
    'max': lambda values, events: max(
        (v for v in values if not _empty(v)), default=None,
        key=_sort_key),
    'sum': lambda values, events: sum(
        matching.to_number(v) or 0 for v in values),
    'avg': lambda values, events: (
        sum(matching.to_number(v) or 0 for v in values) / len(values)
        if values else None),
}


def _sort_key(value: Any):
    number = matching.to_number(value)
    if number is not None:
        return (0, number, '')
    when = matching.to_datetime(value)
    if when is not None:
        return (1, when.timestamp(), '')
    return (2, 0, str(value))


def _stats(state, rest: str):
    events = _as_events(state)
    by = re.search(r'\s+by\s+(.+)$', rest, re.I)
    aggs_text = rest[:by.start()] if by else rest
    aggs = []
    for item in _split_commas(aggs_text):
        expr, name = _alias(item)
        call = re.match(r'^(\w+)\((.*)\)$', expr)
        if not call or call.group(1).lower() not in _AGGS:
            raise matching.UnsupportedQueryError(
                'stats function {0!r}'.format(expr))
        aggs.append((name, _AGGS[call.group(1).lower()],
                     _unquote(call.group(2)) or None))
    keys = [_group_key(g) for g in _split_commas(by.group(1))] if by else []
    groups: dict[tuple, list[dict]] = {}
    for event in events:
        groups.setdefault(tuple(fn(event) for _, fn in keys), []).append(
            event)
    if not keys:
        groups = {(): events}
    rows = []
    for key, members in groups.items():
        row = list(key)
        for _, func, field in aggs:
            values = ([] if field is None else
                      [v for e in members
                       for v in matching.as_list(value_of(e, field))])
            row.append(func(values, members))
        rows.append(row)
    return [n for n, _ in keys] + [n for n, _, _ in aggs], rows


def _sort(state, rest: str):
    specs = [(name.lstrip('-+'), name.startswith('-'))
             for name in _names(rest)]
    if isinstance(state, list):
        items = list(state)
        for name, desc in reversed(specs):
            items.sort(key=lambda e: _sort_key(value_of(e, name)),
                       reverse=desc)
        return items
    columns, rows = state
    rows = list(rows)
    for name, desc in reversed(specs):
        if name not in columns:
            raise matching.QueryParseError('no column {0!r}'.format(name))
        index = columns.index(name)
        rows.sort(key=lambda r: _sort_key(r[index]), reverse=desc)
    return columns, rows


def _head(state, rest: str):
    limit = int(rest or 10)
    if isinstance(state, list):
        return state[:limit]
    columns, rows = state
    return columns, rows[:limit]


def _fields(state, rest: str):
    names = _names(rest)
    if isinstance(state, list):
        return names, [[_scalar(value_of(e, n)) for n in names]
                       for e in state]
    columns, rows = state
    index = [columns.index(n) for n in names if n in columns]
    return [columns[i] for i in index], [[r[i] for i in index]
                                         for r in rows]


def _dedup(state, rest: str):
    names = _names(rest)
    seen, out = set(), []
    for event in _as_events(state):
        key = tuple(str(value_of(event, n)) for n in names)
        if key not in seen:
            seen.add(key)
            out.append(event)
    return out


_STAGES = {
    'top': _top, 'count': _count, 'stats': _stats, 'sort': _sort,
    'head': _head, 'fields': _fields, 'dedup': _dedup,
}
