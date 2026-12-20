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
"""Lucene query hygiene: deterministic repair of LLM-written queries.

Moved from ``agents/query_expert.py`` behind the backend seam. The
Query Expert calls ``LuceneDialect.repair`` (``validate_query_spec``
here); a different backend supplies its own repair for its dialect.
"""

import logging
import re
from typing import TYPE_CHECKING

from ghost_investigator.sigs.common_models import QueryType
from ghost_investigator.sigs.query import (
    AggregationRequest,
    QuerySpec,
    SchemaSummary,
)

if TYPE_CHECKING:
    from ghost_investigator.sigs.common_models import EntityRef

logger = logging.getLogger(
    'ghost_investigator.agents.query_expert'
)


def _quote_colon_values(match: re.Match) -> str:
    """Quote colon-containing terms inside field groups.

    Args:
        match (re.Match): Regex match with field name in
            group 1 and inner values in group 2.

    Returns:
        Rewritten field:(value OR value) with colons quoted.
    """
    field = match.group(1)
    inner = match.group(2)
    parts = re.split(r'\s+(?i:OR)\s+', inner)
    quoted = []
    for part in parts:
        part = part.strip()
        if ':' in part and not part.startswith('"'):
            part = '"{0:s}"'.format(part)
        quoted.append(part)
    return '{0:s}:({1:s})'.format(
        field, ' OR '.join(quoted),
    )


_BARE_COLON_VALUE_RE = re.compile(
    r'(?<![\w."])'
    r'(\b[a-zA-Z_][\w.]*):'
    r'((?!")(?:[\w.*\-/\\$]+:)+[\w.*\-/\\$]+\*?)'
    r'(?![\w."])'
)


def _quote_bare_colon_value(match: re.Match) -> str:
    """Quote a bare ``field:value:with:colons`` token."""
    return '{0:s}:"{1:s}"'.format(
        match.group(1), match.group(2),
    )


def _sanitize_query_string(query: str) -> str:
    """Fix common Lucene query_string syntax errors.

    Handles three classes of LLM-generated errors:
    1. Leading wildcards -- OpenSearch disables them by
       default.
    2. Unquoted colon-containing values inside field:(...)
       groups -- colons in values confuse the parser unless
       quoted.
    3. Unquoted bare ``field:value:with:colons`` tokens
       (e.g. ``data_type:windows:recycle_bin``) -- the second
       colon is read as a field separator and aborts parsing.

    Args:
        query (str): Raw Lucene query string from the LLM.

    Returns:
        Sanitized query string.
    """
    if not query:
        return query

    query = re.sub(
        r'(?<=[(,\s])\*+(?=\S)', '', query,
    )
    if query.startswith('*'):
        query = query.lstrip('*')

    query = re.sub(
        r'(?<=:)\*+(?=[^*\s)]+)', '', query,
    )

    query = re.sub(
        r'(\w+):\(([^)]+)\)',
        _quote_colon_values,
        query,
    )

    query = _BARE_COLON_VALUE_RE.sub(
        _quote_bare_colon_value, query,
    )
    return query



_DANGLING_BOOL_START = re.compile(
    r'^\s*(?:AND|OR)\s+', re.IGNORECASE,
)
_DANGLING_BOOL_END = re.compile(
    r'\s+(?:AND|OR)\s*$', re.IGNORECASE,
)
_DOUBLE_BOOL = re.compile(
    r'\b(AND|OR)\s+(AND|OR)\b', re.IGNORECASE,
)

_QUOTED_STRING_RE = re.compile(r'"[^"]*"')
_FIELD_REF_RE = re.compile(
    r'(?<![\"\w])([a-zA-Z_][\w.]*)\s*:'
)
_LUCENE_KEYWORDS = frozenset({
    'and', 'or', 'not', 'to',
})

_RANGE_RE = re.compile(
    r'(\w[\w.]*)\s*:\s*\[([^\]]*)\s+TO\s+([^\]]*)\]'
)
_ISO_LOOSE_RE = re.compile(
    r'^\*$|^\d{4}-\d{2}-\d{2}'
)
_OR_CLAUSE_RE = re.compile(
    r'\(([^)]+)\)', re.IGNORECASE,
)
_OR_CLAUSE_SOFT_CAP = 8

_DATA_TYPE_VALUE_RE = re.compile(
    r'data_type:\s*(?:\(?\s*)?'
    r'"?([a-z][a-z0-9_:*]+)"?',
    re.IGNORECASE,
)
_DATA_TYPE_OR_RE = re.compile(
    r'"([a-z][a-z0-9_:*]+)"',
    re.IGNORECASE,
)


def _extract_query_fields(query_string: str) -> list[str]:
    """Extract field names referenced in a Lucene query.

    Strips quoted strings before matching so values like
    ``message:"user_name:foo"`` only return ``message``.
    Excludes Lucene boolean keywords (AND, OR, NOT, TO).

    Args:
        query_string (str): Lucene query string.

    Returns:
        Ordered list of unique field names found in the
        query.  Order matches first appearance.
    """
    if not query_string:
        return []
    cleaned = _QUOTED_STRING_RE.sub(' ', query_string)
    seen: dict[str, None] = {}
    for match in _FIELD_REF_RE.finditer(cleaned):
        name = match.group(1)
        if name.lower() in _LUCENE_KEYWORDS:
            continue
        if name not in seen:
            seen[name] = None
    return list(seen)


def _extract_data_type_values(
    query_string: str,
) -> list[str]:
    """Extract data_type values from a Lucene query.

    Handles forms like ``data_type:"windows:evtx:record"``
    and ``data_type:("a" OR "b")``.

    Args:
        query_string: Lucene query string.

    Returns:
        List of unique data_type values found.
    """
    seen: dict[str, None] = {}
    for match in _DATA_TYPE_VALUE_RE.finditer(
        query_string
    ):
        start = match.start()
        prefix = query_string[:start]
        dt_prefix_count = prefix.lower().count(
            'data_type'
        )
        if dt_prefix_count == 0 and start > 0:
            continue
        val = match.group(1).strip('"')
        if val and val not in seen:
            seen[val] = None

    dt_idx = query_string.lower().find('data_type:')
    if dt_idx >= 0:
        paren_start = query_string.find('(', dt_idx)
        if paren_start >= 0 and paren_start < dt_idx + 30:
            paren_end = query_string.find(
                ')', paren_start,
            )
            if paren_end > paren_start:
                segment = query_string[
                    paren_start:paren_end + 1
                ]
                for m in _DATA_TYPE_OR_RE.finditer(
                    segment
                ):
                    val = m.group(1)
                    if val and val not in seen:
                        seen[val] = None

    return list(seen)


def _fuzzy_match_field(
    name: str,
    known: set[str],
) -> str | None:
    """Find a likely match for an unknown field name.

    Tries exact match, case-insensitive match, underscore
    variations, and common Timesketch field prefixes
    (``event_data.``, ``xml_string.``).

    Args:
        name (str): Unknown field name from a query.
        known (set[str]): Schema field names.

    Returns:
        Matching known name, or None when no match found.
    """
    if name in known:
        return name

    lower_known = {k.lower(): k for k in known}
    if name.lower() in lower_known:
        return lower_known[name.lower()]

    candidate = name.lower().replace('-', '_')
    if candidate in lower_known:
        return lower_known[candidate]

    for prefix in ('event_data.', 'xml_string.'):
        prefixed = '{0:s}{1:s}'.format(prefix, name)
        if prefixed in known:
            return prefixed
        if prefixed.lower() in lower_known:
            return lower_known[prefixed.lower()]

    suffix = '.' + name.lower()
    for key, original in lower_known.items():
        if key.endswith(suffix):
            return original

    return None


def _outer_parens_wrap_whole_string(s: str) -> bool:
    """True iff the leading ``(`` closes only at the trailing ``)``.

    Distinguishes ``(a AND b)`` (wraps whole string) from
    ``(a) OR (b)`` (leading and trailing parens belong to
    different groups). The naive ``startswith('(') and
    endswith(')')`` check matches both, and stripping the second
    case eats the closing paren of group 1 and the opening paren
    of group 2.
    """
    if not (s.startswith('(') and s.endswith(')')):
        return False
    depth = 0
    in_quote = False
    last = len(s) - 1
    for i, ch in enumerate(s):
        if ch == '"':
            in_quote = not in_quote
            continue
        if in_quote:
            continue
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth == 0 and i != last:
                return False
    return depth == 0


def _drop_field_leaf(
    query_string: str, field_name: str,
) -> str:
    """Remove every ``field_name:value`` leaf from the query.

    Strips the leaf plus one adjacent boolean operator
    (``AND`` / ``OR``) so the remaining query stays syntactically
    valid. Handles four value shapes:

    - Parenthesised group: ``field:(v1 OR v2 OR ...)``
    - Bracket range: ``field:[start TO end]``
    - Quoted value: ``field:"some value"``
    - Unquoted single token: ``field:value`` (wildcards,
      hyphens, dots, etc. all welcome — but stops at structural
      ``)`` / ``(`` so we never eat the closing paren of an
      enclosing group)

    The drop runs in three passes per call (leading-operator,
    trailing-operator, bare leaf) and repeats until stable. As a
    safety net, after the regex passes finish, the result is
    checked for paren balance — if the drop produced an
    unbalanced query the function returns the **original** input
    unchanged, so unknown-field hallucinations get caught by
    preflight via Stage B's luqum parse (or the empty-query
    check) rather than shipping a corrupted leaf-stripped
    query. The bug-fix plan's contract is "never ship a query
    referencing an unknown field"; trading a regex miss for a
    Stage B parse rejection still honours that.

    Args:
        query_string: Lucene query string.
        field_name: Field name to remove.

    Returns:
        Query string with every occurrence of the named field
        leaf removed (and adjacent operators stripped). On
        regex-rewrite failure that would corrupt the query,
        returns ``query_string`` unchanged.
    """
    field_re = re.escape(field_name)
    # Structural shapes first so they win over the bare-token
    # fallback. The bare-token branch explicitly excludes ``)`` /
    # ``(`` so a ``field:bare)`` at the end of an enclosing group
    # cannot eat the group's closing paren (regression behind the
    # unbalanced parens in the post_migration_bugfixes log dump).
    value_pat = (
        r'(?:'
        r'\([^)]*\)'      # parens group
        r'|\[[^\]]*\]'    # bracket range
        r'|"[^"]*"'       # quoted value
        r'|[^\s)(]+'      # unquoted single token (no structural parens)
        r')'
    )
    leading = re.compile(
        r'\b{0:s}\s*:\s*{1:s}\s+(?:AND|OR)\s+'.format(
            field_re, value_pat,
        ),
        re.IGNORECASE,
    )
    trailing = re.compile(
        r'\s+(?:AND|OR)\s+\b{0:s}\s*:\s*{1:s}'.format(
            field_re, value_pat,
        ),
        re.IGNORECASE,
    )
    bare = re.compile(
        r'\b{0:s}\s*:\s*{1:s}'.format(
            field_re, value_pat,
        ),
        re.IGNORECASE,
    )
    # Empty-group cleanup so the loop reaches a fixed point when
    # the initial drop left ``()`` behind (e.g. ``(parser:usnjrnl)``
    # -> ``()``); leading/trailing variants eat one operator to
    # keep the surrounding bool valid.
    empty_leading = re.compile(
        r'\(\s*\)\s+(?:AND|OR)\s+',
        re.IGNORECASE,
    )
    empty_trailing = re.compile(
        r'\s+(?:AND|OR)\s+\(\s*\)',
        re.IGNORECASE,
    )
    empty_bare = re.compile(r'\(\s*\)')

    result = query_string
    for _ in range(8):  # bounded to avoid pathological inputs
        rewritten = leading.sub('', result)
        rewritten = trailing.sub('', rewritten)
        rewritten = bare.sub('', rewritten)
        rewritten = empty_leading.sub('', rewritten)
        rewritten = empty_trailing.sub('', rewritten)
        rewritten = empty_bare.sub('', rewritten)
        if rewritten == result:
            break
        result = rewritten
    result = re.sub(r'\s+', ' ', result).strip()
    while _outer_parens_wrap_whole_string(result):
        result = result[1:-1].strip()
    # Safety net: if the rewrite produced unbalanced parens
    # (regex miss on unusual quoting / nesting), return the
    # original so Stage B's luqum parse rejects it cleanly
    # rather than shipping a corrupted leaf-stripped query.
    if result.count('(') != result.count(')'):
        logger.warning(
            'field_drop: drop produced unbalanced parens for '
            'field=%r; reverting to original query. before=%r '
            'after=%r',
            field_name, query_string[:300], result[:300],
        )
        return query_string
    return result


def _validate_fields_against_schema(
    query_string: str,
    schema: SchemaSummary,
) -> tuple[str, list[str]]:
    """Auto-fix unknown field names, or drop leaves that can't be fixed.

    Three-tier policy (set by Step 2 of
    ``plans/post_migration_bugfixes_v1.md`` after the LLM was
    observed hallucinating fields like ``source_short`` /
    ``parser`` / ``filename`` against schemas that didn't have
    them):

    1. Known field: keep as-is.
    2. Unknown with a fuzzy match (typo of a real field): rewrite
       in place. This is the auto-fix path -- silent so the
       common LLM-typos case doesn't spam logs.
    3. Unknown with no fuzzy match: drop the entire leaf via
       :func:`_drop_field_leaf` and emit a structured warning so
       the hallucination is visible. Never invent fields, never
       silently let an unknown field reach the server (where it
       fans out across ``_all`` and contributes to the
       ``too_many_nested_clauses`` failures Step 3 addresses).

    Args:
        query_string: Lucene query string.
        schema: Sketch schema with ``key_fields``.

    Returns:
        Tuple of (possibly-rewritten query_string, list of
        unknown field names that were dropped). The empty
        list signals every field cleared validation.
    """
    fields = _extract_query_fields(query_string)
    if not fields:
        return query_string, []

    known = {f.name for f in schema.key_fields}
    known.update({
        'datetime', 'timestamp', 'timestamp_desc',
        'message', 'data_type', 'tag', 'label',
        '_index', '_id', '__ts_timeline_id',
    })

    rewritten = query_string
    dropped: list[str] = []
    for name in fields:
        if name in known:
            continue
        match = _fuzzy_match_field(name, known)
        if match:
            logger.debug(
                'Field validation: rewriting %r '
                '-> %r in query.',
                name, match,
            )
            rewritten = re.sub(
                r'(?<![\"\w]){0:s}\s*:'.format(
                    re.escape(name)
                ),
                '{0:s}:'.format(match),
                rewritten,
            )
            continue
        # Hallucinated field: drop the leaf entirely. Per Step 2
        # of the bug-fix plan we never ship unknown fields.
        before = rewritten
        rewritten = _drop_field_leaf(rewritten, name)
        dropped.append(name)
        logger.warning(
            'field_drop: unknown=%r known_count=%d '
            'fuzzy_match=None query_before=%r '
            'query_after=%r',
            name, len(known), before[:300], rewritten[:300],
        )

    return rewritten, dropped


def _validate_range_queries(
    query_string: str,
) -> None:
    """Log warnings for malformed Lucene range queries.

    Checks that ``datetime`` range bounds look like ISO
    dates or ``*``.  Non-datetime ranges are accepted
    without validation.

    Args:
        query_string (str): Lucene query string.
    """
    for match in _RANGE_RE.finditer(query_string):
        field = match.group(1)
        if field != 'datetime':
            continue
        lo = match.group(2).strip()
        hi = match.group(3).strip()
        for bound in (lo, hi):
            if not _ISO_LOOSE_RE.match(bound):
                logger.warning(
                    'Range query on datetime has '
                    'non-ISO bound %r — results may '
                    'be unexpected.',
                    bound,
                )


def _warn_or_clause_cap(
    query_string: str,
) -> None:
    """Log a warning when an OR clause exceeds the soft cap.

    Args:
        query_string (str): Lucene query string.
    """
    for match in _OR_CLAUSE_RE.finditer(query_string):
        inner = match.group(1)
        alternatives = re.split(
            r'\s+(?i:OR)\s+', inner,
        )
        if len(alternatives) > _OR_CLAUSE_SOFT_CAP:
            logger.warning(
                'OR clause has %d alternatives '
                '(soft cap is %d): %s',
                len(alternatives),
                _OR_CLAUSE_SOFT_CAP,
                match.group(0)[:80],
            )


def validate_query_spec(
    query_spec: QuerySpec,
    schema: SchemaSummary | None = None,
) -> QuerySpec:
    """Validate and fix a QuerySpec before execution.

    Catches common LLM-generated structural errors and
    repairs them deterministically.  No LLM call is made.

    Fixes applied:
      1. Aggregation on a SEARCH spec -- dropped.
      2. Aggregation type with no field to group by --
         falls back to a SEARCH (a histogram defaults to
         ``datetime``).
      3. Unbalanced parentheses in query_string — appends
         or strips to balance.
      4. Dangling boolean operators (leading/trailing
         AND/OR, doubled AND AND) — stripped.
      5. Unknown field names in query_string (when
         ``schema`` is provided) — auto-fixed via fuzzy
         match against ``key_fields``, or logged as a
         warning when no match is found.

    Args:
        query_spec (QuerySpec): Raw spec from the LLM.
        schema (SchemaSummary | None): Sketch schema for
            field name validation.  When omitted, field
            checks are skipped.

    Returns:
        Validated and possibly repaired QuerySpec.
    """
    qs = query_spec.query_string
    aggregation = query_spec.aggregation
    qtype = query_spec.query_type

    if qtype == QueryType.SEARCH and aggregation is not None:
        logger.debug(
            'Query validation: aggregation set on a search '
            '-- dropping it.'
        )
        aggregation = None

    if qtype != QueryType.SEARCH:
        fields = [f for f in (aggregation.fields if aggregation else [])
                  if f]
        needs_field = qtype != QueryType.DATE_HISTOGRAM
        if needs_field and not fields:
            logger.warning(
                'Query validation: %s without a field -- '
                'falling back to search.',
                qtype.value,
            )
            qtype = QueryType.SEARCH
            aggregation = None
            if not qs:
                qs = '*'
        elif aggregation is None:
            aggregation = AggregationRequest()

    if qs:
        original = qs
        qs = _DANGLING_BOOL_START.sub('', qs)
        qs = _DANGLING_BOOL_END.sub('', qs)
        qs = _DOUBLE_BOOL.sub(r'\1', qs)
        qs = qs.strip()
        if qs != original:
            logger.debug(
                'Query validation: stripped '
                'dangling boolean operators.'
            )

        open_count = qs.count('(')
        close_count = qs.count(')')
        if open_count > close_count:
            qs = qs + ')' * (
                open_count - close_count
            )
            logger.debug(
                'Query validation: appended %d '
                'closing paren(s).',
                open_count - close_count,
            )
        elif close_count > open_count:
            excess = close_count - open_count
            for _ in range(excess):
                idx = qs.rfind(')')
                if idx >= 0:
                    qs = qs[:idx] + qs[idx + 1:]
            logger.debug(
                'Query validation: stripped %d '
                'excess closing paren(s).',
                excess,
            )

    if qs and schema is not None:
        qs, _ = _validate_fields_against_schema(
            qs, schema,
        )

    if qs:
        _validate_range_queries(qs)
        _warn_or_clause_cap(qs)

    if (
        qtype != query_spec.query_type
        or qs != query_spec.query_string
        or aggregation != query_spec.aggregation
    ):
        return QuerySpec(
            query_type=qtype,
            query_string=qs,
            aggregation=aggregation,
            return_fields=query_spec.return_fields,
            rationale=query_spec.rationale,
            time_window=query_spec.time_window,
        )

    return query_spec
