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
"""Deterministic repair of LLM-written TSQ.

Models trained on years of Lucene write Lucene habits into TSQ. Some
fail loudly at the server; the dangerous ones run and match the wrong
events (see ``dialect``). ``sanitize`` rewrites those habits;
``repair`` also fixes the spec's structure and checks field names
against the sketch schema. Rewrites splice the original text, so
untouched parts stay byte-for-byte.
"""

from __future__ import annotations

import logging
import re

from ghost_investigator.backends import fields as field_names
from ghost_investigator.backends.timesketch import dialect

logger = logging.getLogger(__name__)

# Fields holding free text, where an exact whole-value match is almost
# never what the writer meant (``message:mimikatz``).
TEXT_FIELDS = frozenset({
    'message', 'body', 'message_body', 'text', 'strings', 'command_line',
    'commandline', 'cmdline', 'command', 'description', 'xml_string',
})
# Keywords TSQ parses itself; quoting them would make them attributes.
_RESERVED_NAMES = frozenset({
    'after', 'before', 'tag', 'is', 'has', 'by', 'starred',
})
BUILTIN_FIELDS = frozenset({
    'datetime', 'timestamp', 'message', 'data_type', 'timeline_id',
    'event_id',
})
_DANGLING_START = re.compile(r'^\s*(AND|OR)\b\s*', re.I)
_DANGLING_END = re.compile(r'\s*\b(AND|OR|NOT)\s*$', re.I)
_DOUBLED = re.compile(r'\b(AND|OR)\s+(AND|OR)\b', re.I)
_EMPTY_GROUP = re.compile(r'\(\s*\)')
_FUZZY_SUFFIX = re.compile(r'(?<=[\w"*])(~\d*|\^\d+(\.\d+)?)$')


def _splice(text: str, edits: list[tuple[int, int, str]]) -> str:
    for start, end, new in sorted(edits, reverse=True):
        text = text[:start] + new + text[end:]
    return text


def _outside(text: str, pattern: str, replacement: str) -> str:
    """Replace ``pattern`` outside quotes and regexes."""
    try:
        tokens = dialect.scan(text)
    except dialect.ScanError:
        return text
    protected = [(t.start, t.end) for t in tokens
                 if t.kind in ('phrase', 'regex')]
    edits = []
    for match in re.finditer(pattern, text):
        if not any(s <= match.start() < e for s, e in protected):
            edits.append((match.start(), match.end(), replacement))
    return _splice(text, edits)


def sanitize(query: str) -> str:
    """Rewrite Lucene habits in a TSQ query.

    - ``&&`` / ``||`` become ``AND`` / ``OR`` (``||`` is a pipe in TSQ).
    - ``_exists_:f`` becomes ``"f":*``.
    - Fuzzy (``~2``) and boost (``^3``) suffixes are dropped.
    - ``f:*two words*`` (split by the space) becomes ``"f":/two words/i``.
    - A bare or quoted value on a free-text field becomes a substring
      match (``message:mimikatz`` -> ``"message":*mimikatz*``).
    - Field names are quoted so an unknown one cannot turn into a
      free-text search.

    Only the search part is touched; pipe stages are left alone.
    """
    if not query or not query.strip():
        return query
    query = _outside(query, r'\s*&&\s*', ' AND ')
    query = _outside(query, r'\s*\|\|\s*', ' OR ')
    search, pipes = dialect.split_pipes(query)
    search = re.sub(r'(?<![\w"])_exists_:\s*', '_exists_:', search)
    try:
        tokens = dialect.scan(search)
    except dialect.ScanError:
        return query
    edits: list[tuple[int, int, str]] = []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        value = tokens[i + 1] if i + 1 < len(tokens) else None
        if token.kind == 'word' and not token.field:
            stripped = _FUZZY_SUFFIX.sub('', search[token.start:token.end])
            if stripped != search[token.start:token.end]:
                edits.append((token.start, token.end, stripped))
        elif token.kind == 'phrase':
            tail = search[token.end:token.end + 4]
            fuzzy = re.match(r'(~\d*|\^\d+(\.\d+)?)', tail)
            if fuzzy:
                edits.append((token.end, token.end + fuzzy.end(), ''))
        if not token.field:
            i += 1
            continue
        name = token.field
        raw_name = search[token.start:token.end - 1]
        if name == '_exists_' and value is not None and value.kind in (
                'word', 'phrase'):
            edits.append((token.start, value.end,
                          '{0:s}:*'.format(dialect.field_name(value.text))))
            i += 2
            continue
        consumed = 1
        if value is not None and value.start == token.end:
            consumed, replacement = _rewrite_value(
                search, tokens, i + 1, name)
            if replacement is not None:
                edits.append(replacement)
        if (name.lower() not in _RESERVED_NAMES and len(name) > 1
                and not raw_name.startswith(('"', '-"', '!"'))):
            prefix = raw_name[:len(raw_name) - len(raw_name.lstrip('-!'))]
            edits.append((token.start, token.end,
                          prefix + dialect.field_name(name) + ':'))
        i += 1 + consumed
    search = _splice(search, edits)
    return '{0:s} {1:s}'.format(search, pipes).strip() if pipes else search


def _rewrite_value(search, tokens, j, name):
    """Fix the value at ``tokens[j]`` for field ``name``.

    Returns:
        ``(tokens consumed, edit or None)``.
    """
    value = tokens[j]
    raw = search[value.start:value.end]
    if value.kind == 'word' and raw.startswith('*') and not (
            len(raw) > 1 and raw.endswith('*')):
        # ``f:*two words*`` -- find the word that closes the wildcard.
        for k in range(j + 1, min(j + 8, len(tokens))):
            nxt = tokens[k]
            if nxt.kind != 'word' or nxt.field:
                break
            if search[nxt.start:nxt.end].endswith('*'):
                inner = search[value.start + 1:nxt.end - 1]
                if '*' in inner or '?' in inner:
                    break
                return k - j + 1, (value.start, nxt.end, '/{0:s}/i'.format(
                    dialect.regex_escape(inner)))
        return 1, None
    if name.lower() not in TEXT_FIELDS:
        return 1, None
    if value.kind == 'word':
        if (raw.startswith(('=', '(', '[', '{', '<', '>'))
                or '*' in raw or '?' in raw or raw == '*'):
            return 1, None
        text = value.text
    elif value.kind == 'phrase':
        text = value.text
    else:
        return 1, None
    if not text:
        return 1, None
    contains = dialect.compile_tsq(_text(text, name)).split(':', 1)[1]
    return 1, (value.start, value.end, contains)


def _text(value, field):
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.backends import filters
    return filters.text(value, field)


def balance(query: str) -> str:
    """Strip dangling operators and balance parentheses."""
    search, pipes = dialect.split_pipes(query)
    before = None
    while before != search:
        before = search
        search = _DANGLING_START.sub('', search)
        search = _DANGLING_END.sub('', search)
        search = _DOUBLED.sub(lambda m: m.group(1).upper(), search)
        search = _outside(search, r'\(\s*\b(?:AND|OR)\b\s*', '(')
        search = _outside(search, r'\s*\b(?:AND|OR|NOT)\b\s*\)', ')')
        search = _EMPTY_GROUP.sub('', search).strip()
    try:
        tokens = dialect.scan(search)
    except dialect.ScanError:
        return query
    depth, drop = 0, []
    for token in tokens:
        if token.kind == 'lparen':
            depth += 1
        elif token.kind == 'rparen':
            if depth == 0:
                drop.append((token.start, token.end, ''))
            else:
                depth -= 1
    search = _splice(search, drop) + ')' * depth
    search = search.strip() or '*'
    return '{0:s} {1:s}'.format(search, pipes).strip() if pipes else search


def fix_fields(
    query: str, known: set[str],
) -> tuple[str, list[str]]:
    """Correct unknown field names, dropping clauses that cannot be.

    Args:
        query: TSQ text.
        known: Field names in the sketch.

    Returns:
        The query and the field names that were dropped.
    """
    search, pipes = dialect.split_pipes(query)
    try:
        tokens = dialect.scan(search)
    except dialect.ScanError:
        return query, []
    known = set(known) | BUILTIN_FIELDS
    edits, dropped = [], []
    i = 0
    while i < len(tokens):
        token = tokens[i]
        name = token.field
        if (not name or name in known or len(name) == 1
                or name.lower() in _RESERVED_NAMES):
            i += 1
            continue
        match = field_names.fuzzy_match_field(name, known)
        end_index = _value_end(tokens, i)
        if match:
            prefix = search[token.start:token.end - 1]
            prefix = prefix[:len(prefix) - len(prefix.lstrip('-!'))]
            edits.append((token.start, token.end,
                          prefix + dialect.field_name(match) + ':'))
        else:
            start = token.start
            if i > 0 and tokens[i - 1].kind == 'word' and tokens[
                    i - 1].text.upper() == 'NOT':
                start = tokens[i - 1].start
            edits.append((start, tokens[end_index].end, ''))
            dropped.append(name)
            logger.warning('field_drop: unknown=%r query=%r', name,
                           query[:300])
        i = end_index + 1
    if not edits:
        return query, []
    search = balance(_splice(search, edits))
    return ('{0:s} {1:s}'.format(search, pipes).strip() if pipes
            else search), dropped


def _value_end(tokens, i: int) -> int:
    """Index of the last token of the field clause starting at ``i``."""
    j = i + 1
    if j >= len(tokens):
        return i
    if tokens[j].kind == 'lparen':
        depth = 0
        for k in range(j, len(tokens)):
            if tokens[k].kind == 'lparen':
                depth += 1
            elif tokens[k].kind == 'rparen':
                depth -= 1
                if depth == 0:
                    return k
        return len(tokens) - 1
    if tokens[j].kind in ('word', 'phrase', 'regex') and not tokens[j].field:
        # Ranges are scanned as several words: ``[a TO b]``.
        if tokens[j].text.startswith(('[', '{')):
            for k in range(j, len(tokens)):
                if tokens[k].text.endswith((']', '}')):
                    return k
        return j
    return i


def repair_spec(query_spec, schema=None):
    """Return ``query_spec`` with structural and TSQ fixes applied."""
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.sigs.query import repair_structure
    query_spec = repair_structure(query_spec)
    text = query_spec.query_string
    if not text:
        return query_spec
    fixed = balance(sanitize(text))
    if schema is not None and getattr(schema, 'key_fields', None):
        known = {f.name for f in schema.key_fields}
        fixed, _ = fix_fields(fixed, known)
    if fixed != text:
        logger.debug('TSQ repaired: %r -> %r', text, fixed)
        query_spec = query_spec.model_copy(update={'query_string': fixed})
    return query_spec
