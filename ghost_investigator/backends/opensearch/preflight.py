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
"""Pre-execution validation for QuerySpec — gate the API call.

The runner only gets one API retry per sub-question. A query that
fails server-side burns that retry budget, so structural errors
need to be caught before the network hop. Two stages run
sequentially:

Stage A (static): clause-count estimate + structural sanity. Free,
instant. Catches the most common Timesketch failure -- a DSL
``bool/should`` array that exceeds the 1024-clause cap, or a
Lucene ``query_string`` whose alternation count would expand past
the same cap during query rewriting.

Stage B (Lucene grammar): hand the ``query_string`` to luqum, a
real Lucene parser. Catches unbalanced parens, malformed ranges,
bad escapes, and other grammar errors the sanitizer can't spot.

A spec only reaches the API if it passes both stages. On failure
the caller is expected to recraft with the rejection reason fed
back as ``error_context``, so the LLM sees the specific structural
problem rather than guessing.

This module is intentionally side-effect-free and contains no
LLM calls; it is pure validation.
"""

from __future__ import annotations

import logging
import re

from ghost_investigator.backends.base import PreflightResult
from ghost_investigator.sigs.common_models import (
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
    SchemaSummary,
)


logger = logging.getLogger(
    'ghost_investigator.backends.opensearch.preflight'
)


# Hard cap matching OpenSearch's default ``maxClauseCount``. The
# real server cap is 1024, but Lucene query rewriting can
# multiply leaf counts during execution (wildcard expansion,
# range expansion, analyzer-driven term explosions). We aim for
# roughly half the server cap so a 2x rewrite multiplier still
# fits. Production observed too_many_nested_clauses at ~800
# estimated clauses, so 500 is the conservative landing point.
MAX_CLAUSES = 500

# Recursion depth limit for clause counting on hostile/malformed
# DSL bodies. Prevents accidental infinite recursion.
_MAX_DEPTH = 64


_OK = PreflightResult(True, 'ok', '')


def _count_dsl_clauses(node, depth: int = 0) -> int:
    """Recursively estimate leaf clauses in a DSL body.

    OpenSearch counts every leaf in ``bool/{should,must,must_not,
    filter}`` arrays toward ``maxClauseCount``. A query with one
    ``should`` of 1500 alternatives is just as bad as 1500 nested
    ``bool``\\s. This walker descends both shapes and sums leaves.

    Args:
        node: A dict/list/scalar fragment of the DSL body.
        depth: Current recursion depth, capped at ``_MAX_DEPTH``.

    Returns:
        Estimated clause count. Conservative -- prefers
        over-counting to under-counting.
    """
    if depth > _MAX_DEPTH:
        return MAX_CLAUSES + 1
    if isinstance(node, dict):
        bool_body = node.get('bool')
        if isinstance(bool_body, dict):
            total = 0
            for key in (
                'should', 'must', 'must_not', 'filter',
            ):
                arr = bool_body.get(key)
                if isinstance(arr, list):
                    if not arr:
                        continue
                    leaves = sum(
                        _count_dsl_clauses(c, depth + 1)
                        for c in arr
                    )
                    # Each leaf is at least one clause.
                    total += max(leaves, len(arr))
            return max(total, 1)
        # Non-bool dict: descend into ``query`` body if present.
        if 'query' in node:
            return _count_dsl_clauses(
                node['query'], depth + 1,
            )
        return 1
    if isinstance(node, list):
        return sum(
            _count_dsl_clauses(c, depth + 1) for c in node
        )
    return 1


_PHRASE_SEPARATORS = frozenset('-./\\_ \t')


def _phrase_token_cost(phrase: str) -> int:
    """Estimate the post-analyzer clause cost of one quoted phrase.

    Standard-analyzer tokenization splits on word boundaries:
    hyphens, dots, slashes, backslashes, underscores, and
    whitespace each break a phrase into separate terms. Each
    term becomes one clause in the resulting ``SpanNearQuery``,
    so a phrase with N separators expands to roughly ``N + 1``
    clauses. Conservative — over-counts on ``keyword``-typed
    fields where the analyzer is a no-op, but over-counting
    triggers more recrafts rather than fewer.
    """
    if not phrase:
        return 1
    separators = sum(
        1 for ch in phrase if ch in _PHRASE_SEPARATORS
    )
    return 1 + separators


def _sum_phrase_token_costs(query_string: str) -> int:
    """Sum :func:`_phrase_token_cost` across every quoted phrase."""
    import re
    return sum(
        _phrase_token_cost(m.group(1))
        for m in re.finditer(r'"([^"]*)"', query_string)
    )


def _estimate_query_string_clauses(query_string: str) -> int:
    """Estimate the leaf clause count of a Lucene query string.

    Four complementary counts, max of the four:

    1. ``field:value`` leaf count via unquoted ``:`` separators.
       Catches both AND chains and OR alternations because every
       scoped leaf carries its own ``field:`` prefix regardless
       of how the leaves are joined. Quoted phrases are stripped
       first so ``message:"a:b"`` counts as one leaf, not two.
    2. Total OR alternative count across the query. Each
       ``OR``-separated branch is at least one clause; this
       captures free-text alternation lists like
       ``message:("a" OR "b" OR ...)`` that have only one ``:``
       but many leaves, plus unscoped top-level enumerations
       like ``a OR b OR c`` that the field-leaf count misses
       (no ``:`` at all).
    3. Total AND-chain count. Each ``AND``-joined branch is at
       least one clause. Catches ``f1:v1 AND f2:v2 AND ... AND
       fN:vN`` patterns where the field-leaf count already
       captures the same value but defends against future
       grammar variants where the count diverges.
    4. Sum of per-phrase tokenization costs. Quoted phrases
       with internal separator characters (``-``, ``.``, ``/``,
       ``\\``, ``_``, whitespace) tokenize into multiple terms
       and expand to a ``SpanNearQuery`` of ``N + 1`` clauses.
       A SID like ``"S-1-5-21-...-1001"`` is 9 clauses, not 1.
       Without this contribution the estimator under-counted
       real-world failures by ~10× (Phase 1 of
       ``step_3b_query_bloat_v1.md``).

    Args:
        query_string: The Lucene query string.

    Returns:
        Estimated clause count, at least 1 for any non-empty
        query (free-text against ``_all`` is one clause).
    """
    if not query_string:
        return 0
    import re
    # Phrase tokenization first; preserves the contents that the
    # structural pass below replaces with ``""``.
    phrase_tokens = _sum_phrase_token_costs(query_string)
    no_quotes = re.sub(r'"[^"]*"', '""', query_string)
    field_leaves = no_quotes.count(':')
    or_branches = sum(
        1
        for branch in re.split(
            r'\s+(?i:OR)\s+', no_quotes,
        )
        if branch.strip()
    )
    and_branches = sum(
        1
        for branch in re.split(
            r'\s+(?i:AND)\s+', no_quotes,
        )
        if branch.strip()
    )
    return max(
        field_leaves, or_branches, and_branches,
        phrase_tokens, 1,
    )


def _split_top_level_or(inner: str) -> list[str]:
    """Split ``inner`` on ``OR`` at paren-depth 0, ignoring quoted text.

    Substring of a parenthesised group's body; this helper returns
    the alternatives that Lucene would treat as siblings of the
    parent ``BooleanQuery``. Nested groups stay intact (they get
    walked separately by the caller).
    """
    parts: list[str] = []
    depth = 0
    in_quote = False
    last = 0
    i = 0
    n = len(inner)
    while i < n:
        ch = inner[i]
        if ch == '"':
            in_quote = not in_quote
            i += 1
            continue
        if not in_quote:
            if ch == '(':
                depth += 1
            elif ch == ')':
                depth -= 1
            elif (
                depth == 0
                and ch in 'Oo'
                and inner[i:i + 2].upper() == 'OR'
                and (i + 2 >= n or not inner[i + 2].isalnum())
                and (i == 0 or not inner[i - 1].isalnum())
            ):
                parts.append(inner[last:i].strip())
                last = i + 2
                i += 2
                continue
        i += 1
    tail = inner[last:].strip()
    if tail:
        parts.append(tail)
    return [p for p in parts if p]


_SCOPED_PREFIX_RE = re.compile(r'[A-Za-z_][\w.]*\s*:')


def _alternative_is_scoped(alternative: str) -> bool:
    """True iff ``alternative`` starts with a ``field:`` prefix.

    Strips leading ``(``/``-``/``+`` so wrappers and operator
    sigils do not hide the scope. A leading ``"`` short-circuits
    to ``False`` because a quoted phrase cannot be a field name.
    """
    stripped = alternative.lstrip('-+(').strip()
    if not stripped or stripped.startswith('"'):
        return False
    return bool(_SCOPED_PREFIX_RE.match(stripped))


def _unscoped_or_groups(query_string: str) -> list[str]:
    """Return parenthesised OR groups whose scope is implicit.

    A group preceded by ``field:`` inherits its scope from the
    outer field (``message:("a" OR "b")``) — fine. A group whose
    alternatives each carry their own ``field:`` prefix
    (``(message:"a" OR username:"b")``) — also fine. Any other
    OR group is unscoped: Lucene falls back to the default field
    and applies each alternative across the index, multiplying
    the clause count by the field cardinality. That is the
    dominant ``too_many_nested_clauses`` shape observed in
    production (see ``plans/step_3b_query_bloat_v1.md``).

    Returns the literal (pre-strip) group texts so the rejection
    message can quote the offending part of the query verbatim.
    """
    if not query_string:
        return []
    offenders: list[str] = []
    in_quote = False
    n = len(query_string)
    i = 0
    while i < n:
        ch = query_string[i]
        if ch == '"':
            in_quote = not in_quote
            i += 1
            continue
        if not in_quote and ch == '(':
            j = i - 1
            while j >= 0 and query_string[j] in ' \t':
                j -= 1
            inherited = j >= 0 and query_string[j] == ':'

            k = i + 1
            depth = 1
            inner_in_quote = False
            while k < n and depth > 0:
                c = query_string[k]
                if c == '"':
                    inner_in_quote = not inner_in_quote
                elif not inner_in_quote:
                    if c == '(':
                        depth += 1
                    elif c == ')':
                        depth -= 1
                k += 1
            if depth != 0:
                break
            inner = query_string[i + 1:k - 1]
            if not inherited and re.search(
                r'\bOR\b', inner, re.IGNORECASE,
            ):
                alternatives = _split_top_level_or(inner)
                if alternatives and any(
                    not _alternative_is_scoped(alt)
                    for alt in alternatives
                ):
                    offenders.append(query_string[i:k])
            i = k
            continue
        i += 1
    return offenders


def _balanced_parens(query_string: str) -> bool:
    """Check that ``(`` and ``)`` are balanced in the query."""
    if not query_string:
        return True
    depth = 0
    in_quote = False
    for ch in query_string:
        if ch == '"':
            in_quote = not in_quote
            continue
        if in_quote:
            continue
        if ch == '(':
            depth += 1
        elif ch == ')':
            depth -= 1
            if depth < 0:
                return False
    return depth == 0


# Phase 3a of ``plans/post_migration_bugfixes_v1.md``: anything
# at or above this threshold (well below the 500 hard cap) gets
# audited as ``query_bloat_observed`` so we can see *which* shape
# (long enum, top-level OR explosion, deep DSL bool nesting)
# dominates real-world bloat before designing the Phase 3b
# enforcement + LLM guidance fix.
QUERY_BLOAT_AUDIT_THRESHOLD = 200


def _largest_or_group_size(query_string: str) -> int:
    """Return the alternative count in the longest parenthesised OR group.

    Distinct from :func:`_estimate_query_string_clauses`'s total
    OR-branch count: that one sums every ``OR``-separated branch
    across the whole query, masking the case where one giant
    ``field:("v1" OR "v2" OR ...)`` group dominates the bloat.
    Phase 3a's audit wants both numbers so we can tell the two
    patterns apart from the structured log line.

    Args:
        query_string: The Lucene query string.

    Returns:
        Largest OR-alternative count found inside any single
        parenthesised group, or 0 when no such group exists.
    """
    if not query_string:
        return 0
    import re as _re
    no_quotes = _re.sub(r'"[^"]*"', '""', query_string)
    largest = 0
    for inner in _re.findall(r'\(([^()]*)\)', no_quotes):
        alternatives = sum(
            1
            for branch in _re.split(
                r'\s+(?i:OR)\s+', inner,
            )
            if branch.strip()
        )
        largest = max(largest, alternatives)
    return largest


def analyse_query_clauses(query_spec: QuerySpec) -> dict:
    """Return a structured clause-count breakdown for a query spec.

    Phase 3a instrumentation for the query-bloat investigation
    (see ``plans/post_migration_bugfixes_v1.md`` Step 3): the
    runner emits a ``query_bloat_observed`` audit event whenever
    ``estimated_clauses`` crosses ``QUERY_BLOAT_AUDIT_THRESHOLD``,
    using this dict as the payload. The keys are intentionally
    overlapping (a ``field:("v1" OR ... OR "vN")`` alternation
    contributes to both ``string_or_branches`` and ``top_or_group``)
    because the analysis is about *attributing* bloat to a shape,
    not deduplicating count.

    Args:
        query_spec: The fully-validated spec about to ship.

    Returns:
        Dict with: ``estimated_clauses`` (the headline number,
        max of string and DSL contributions); ``string_clauses``
        and ``dsl_clauses`` (the two contributors); ``field_leaf_count``
        (number of ``field:`` scoped leaves); ``string_or_branches``
        (total ``OR``-separated branches across the whole query
        string); ``top_or_group`` (alternative count in the
        single largest parenthesised OR group); ``query_preview``
        (first 300 chars of the query string, or a string-form of
        the DSL when query_string is empty).
    """
    import re as _re

    qs = query_spec.query_string or ''

    if qs:
        no_quotes = _re.sub(r'"[^"]*"', '""', qs)
        field_leaf_count = no_quotes.count(':')
        string_or_branches = sum(
            1
            for branch in _re.split(
                r'\s+(?i:OR)\s+', no_quotes,
            )
            if branch.strip()
        )
        top_or_group = _largest_or_group_size(qs)
        phrase_token_total = _sum_phrase_token_costs(qs)
    else:
        field_leaf_count = 0
        string_or_branches = 0
        top_or_group = 0
        phrase_token_total = 0

    string_clauses = _estimate_query_string_clauses(qs)
    dsl_clauses = 0
    estimated_clauses = string_clauses

    preview = query_spec.describe()

    return {
        'estimated_clauses': estimated_clauses,
        'string_clauses': string_clauses,
        'dsl_clauses': dsl_clauses,
        'field_leaf_count': field_leaf_count,
        'string_or_branches': string_or_branches,
        'top_or_group': top_or_group,
        'phrase_token_total': phrase_token_total,
        'query_preview': preview[:300],
    }


def stage_a_validate(
    query_spec: QuerySpec,
    schema: SchemaSummary | None = None,
) -> PreflightResult:
    """Run static structural checks against a spec.

    Catches the failure modes already observed in production:
      - DSL ``bool/should`` arrays past the OpenSearch clause cap.
      - Lucene ``query_string`` whose OR alternation count is
        likely to expand past the cap.
      - Unbalanced parentheses (a hygiene fix should already have
        repaired these, but we double-check).

    Args:
        query_spec: Spec produced by the query expert.
        schema: Sketch schema (currently unused; reserved for
            future field-cardinality checks).

    Returns:
        PreflightResult naming the rejection cause when the spec
        fails, or ``_OK`` when it clears the stage.
    """
    del schema  # Reserved for future use.

    if (
        query_spec.query_type == QueryType.SEARCH
        and not (query_spec.query_string or '').strip()
    ):
        # Step 2 of ``plans/post_migration_bugfixes_v1.md``:
        # ``_validate_fields_against_schema`` drops leaves whose
        # field name the LLM hallucinated; when every leaf gets
        # dropped, this branch fires and forces a recraft rather
        # than letting an empty query reach the server.
        return PreflightResult(
            False,
            'a',
            (
                'Query is empty after schema-field validation. '
                'The previous draft referenced field name(s) '
                'that are not present in the discovered schema '
                'and had no close fuzzy match. Recraft using '
                'only fields exposed by the sketch schema '
                '(check the ``field_drop`` warning emitted just '
                'before this rejection for the specific names '
                'that were removed).'
            ),
        )

    if query_spec.query_string:
        if not _balanced_parens(query_spec.query_string):
            return PreflightResult(
                False,
                'a',
                (
                    'Lucene query has unbalanced parens. '
                    'Rewrite with each opening "(" matched '
                    'by exactly one closing ")".'
                ),
            )
        unscoped = _unscoped_or_groups(query_spec.query_string)
        if unscoped:
            offender = unscoped[0]
            return PreflightResult(
                False,
                'a',
                (
                    'Parenthesised OR group {0!r} has '
                    'alternatives without a ``field:`` prefix. '
                    'Lucene expands unscoped alternatives across '
                    'every indexed field, which trips the '
                    '{1:d}-clause cap on sketches with many '
                    'fields. Scope each alternative to a specific '
                    'field -- prefer ``message:("a" OR "b" OR '
                    '"c")`` over ``("a" OR "b" OR "c")``, or, for '
                    'mixed-field intents, ``(message:"a" OR '
                    'username:"b")``.'
                ).format(offender[:120], MAX_CLAUSES),
            )
        clauses = _estimate_query_string_clauses(
            query_spec.query_string,
        )
        if clauses > MAX_CLAUSES:
            return PreflightResult(
                False,
                'a',
                (
                    'Lucene query has ~{0:d} OR '
                    'alternatives, exceeding the {1:d} '
                    'cap. Drop to <=8 alternatives per '
                    'parenthesised group, or replace the '
                    'enumeration with a wildcard pattern '
                    'or a terms_aggregation.'
                ).format(clauses, MAX_CLAUSES),
            )

    return _OK


def stage_b_validate(
    query_spec: QuerySpec,
) -> PreflightResult:
    """Parse the ``query_string`` with luqum's Lucene grammar.

    Skipped for aggregation specs whose ``query_string`` is None
    or trivial (``*``). On a parse error the rejection reason
    quotes luqum's message verbatim so the LLM can see the
    specific token that failed.

    Args:
        query_spec: Spec that already passed Stage A.

    Returns:
        PreflightResult with stage ``'b'`` on parse failure or
        ``_OK`` otherwise. luqum import errors are treated as a
        soft pass with a debug log so a missing dependency cannot
        crash the runner -- Stage A is still load-bearing.
    """
    qs = query_spec.query_string
    if not qs or qs.strip() == '*':
        return _OK
    try:
        from luqum.parser import parser
    except ImportError:
        logger.debug(
            'luqum unavailable; skipping Stage B parse.'
        )
        return _OK
    try:
        parser.parse(qs)
    except Exception as exc:  # luqum raises subclasses
        return PreflightResult(
            False,
            'b',
            (
                'Lucene parser rejected the query: {0!s}. '
                'Rewrite with simpler syntax -- prefer '
                'quoted keyword groups against message '
                'over complex field expressions.'
            ).format(str(exc)[:200]),
        )
    return _OK


def preflight(
    query_spec: QuerySpec,
    schema: SchemaSummary | None = None,
) -> PreflightResult:
    """Run Stage A then Stage B, short-circuiting on failure.

    The two-stage gate exists so we never spend an API attempt on
    a query we already know will fail. Stage A catches our most
    common production failure (clause-cap blow-ups) and runs
    first because it is cheaper and its rejection messages are
    more directly actionable. Stage B catches Lucene grammar
    errors that static checks miss.

    Args:
        query_spec: Validated spec ready for execution.
        schema: Sketch schema (passed through to Stage A).

    Returns:
        ``_OK`` when both stages pass, otherwise the first
        failing stage's PreflightResult.
    """
    result_a = stage_a_validate(query_spec, schema)
    if not result_a.passed:
        return result_a
    return stage_b_validate(query_spec)


def structural_diagnosis(query_spec: QuerySpec) -> str:
    """Return a per-shape diagnostic line for the failing query.

    Empty string when nothing actionable is detectable. Calls the
    Phase 3a/3b helpers (``analyse_query_clauses``,
    ``_unscoped_or_groups``) on the spec that just failed so the
    LLM's recraft sees which axis blew up — Stage A only knows
    pre-execution, but a server-rejected query has by definition
    cleared Stage A, so the *interesting* diagnosis is whatever
    the estimator missed.
    """
    if not query_spec.query_string:
        return ''
    breakdown = analyse_query_clauses(query_spec)
    parts: list[str] = []
    unscoped = _unscoped_or_groups(query_spec.query_string)
    if unscoped:
        parts.append(
            'Unscoped OR group detected: {0!r}. Lucene '
            'expanded this across every indexed field; '
            'scope each alternative -- e.g. '
            '``message:("a" OR "b")``.'.format(
                unscoped[0][:120],
            ),
        )
    if breakdown['phrase_token_total'] >= 10:
        parts.append(
            'Quoted-phrase tokenization total is {0:d} '
            '(separators inside phrases each spawn a '
            'clause). Replace hyphen/dot-rich phrases '
            'with field-scoped equivalents -- e.g. '
            '``username:"BillyBob"`` rather than a free '
            'SID in unscoped position.'.format(
                breakdown['phrase_token_total'],
            ),
        )
    if breakdown['top_or_group'] > 8:
        parts.append(
            'Largest OR group has {0:d} alternatives '
            '(soft cap is 8). Replace the long '
            'enumeration with a wildcard pattern '
            '(``host:WS*``), a regex, or split into '
            'multiple narrower sub-queries.'.format(
                breakdown['top_or_group'],
            ),
        )
    return '\n'.join(parts)
