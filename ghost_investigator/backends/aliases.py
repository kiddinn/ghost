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
"""Alias-aware rewriting of query strings.

Works for any dialect whose quoted phrases and parenthesised ``OR``
groups look like Lucene's (Lucene and TSQ both do).

Once the identity map (see :mod:`entity_extraction`) knows that
``jdoe``, ``CORP\\jdoe``, and ``S-1-5-21-…-1104`` are three forms
of the same actor, a query written against one form should still
match events that were logged under any of the others. This
module performs that rewrite as a post-processing step on the
``QuerySpec.query_string`` returned by the query expert.

The expansion is intentionally conservative:

- Only entities with at least one alias are considered (expanding
  a single form back to itself is pointless noise).
- Matches are at token boundaries — inside a quoted literal, or
  bounded by non-identifier characters — so partial substrings
  like the ``jdoe`` in ``jdoe_service`` are not rewritten.
- If any alias is already present in the query, we skip that
  entity to avoid re-expanding an already-expanded clause on
  retry.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghost_investigator.sigs.common_models import EntityRef


def _escape_phrase(value: str) -> str:
    """Escape double quotes and backslashes for a quoted phrase."""
    return value.replace('\\', '\\\\').replace('"', '\\"')


def _build_or_clause(forms: list[str]) -> str:
    quoted = [
        '"{0}"'.format(_escape_phrase(f))
        for f in forms
        if f
    ]
    if len(quoted) <= 1:
        return quoted[0] if quoted else ''
    return '(' + ' OR '.join(quoted) + ')'


def expand_aliases(
    query_string: str,
    entities: list['EntityRef'],
) -> str:
    """Rewrite ``query_string`` to match every alias of each entity.

    For each ``EntityRef`` with aliases, finds occurrences of
    the canonical form in the query (either quoted or as a
    bare token with non-identifier boundaries) and replaces
    them with ``("canonical" OR "alias1" OR …)``. The original
    string is returned unchanged when there is nothing to
    expand, when an alias is already present in the query, or
    when the canonical form does not appear.

    Args:
        query_string: The query string to rewrite.
        entities: ``EntityRef`` list (typically
            ``state.entities_discovered``).

    Returns:
        The expanded query string.
    """
    if not query_string or not entities:
        return query_string

    result = query_string
    for ref in entities:
        if not ref.aliases:
            continue
        forms = ref.all_forms()
        if len(forms) <= 1:
            continue
        if any(
            alias and alias in result
            for alias in ref.aliases
        ):
            continue

        replacement = _build_or_clause(forms)
        if not replacement:
            continue
        canonical = ref.canonical
        if not canonical:
            continue

        quoted_pattern = re.compile(
            r'"' + re.escape(canonical) + r'"',
        )
        if quoted_pattern.search(result):
            result = quoted_pattern.sub(
                lambda _m, rep=replacement: rep,
                result,
            )
            continue

        bare_pattern = re.compile(
            r'(?<![\w@\\/.-])'
            + re.escape(canonical)
            + r'(?![\w@\\/.-])',
        )
        if bare_pattern.search(result):
            result = bare_pattern.sub(
                lambda _m, rep=replacement: rep,
                result,
            )
    return result
