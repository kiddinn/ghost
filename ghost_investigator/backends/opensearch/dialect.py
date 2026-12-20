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
"""The Lucene ``query_string`` dialect Timesketch uses on OpenSearch."""

from __future__ import annotations

from ghost_investigator.backends import base
from ghost_investigator.backends import filters

# Characters with meaning in Lucene query_string syntax outside quotes.
_RESERVED = set('+-=&|><!(){}[]^"~*?:\\/ ')


def escape_term(value: str) -> str:
    """Backslash-escape ``value`` for use as a bare term."""
    return ''.join('\\' + c if c in _RESERVED else c for c in value)


def quote(value: str) -> str:
    """Render ``value`` as a quoted phrase."""
    return '"{0:s}"'.format(value.replace('\\', '\\\\').replace('"', '\\"'))


def _value(value: filters.Scalar) -> str:
    if isinstance(value, bool):
        return 'true' if value else 'false'
    if isinstance(value, (int, float)):
        return str(value)
    return quote(str(value))


def _bound(value: filters.Scalar | None) -> str:
    return '*' if value is None else _value(value)


def _field(name: str) -> str:
    return escape_term(name)


def _group(expr: filters.FilterExpr) -> str:
    text = compile_lucene(expr)
    if isinstance(expr, (filters.And, filters.Or)):
        return '({0:s})'.format(text)
    return text


def compile_lucene(expr: filters.FilterExpr) -> str:
    """Render a ``FilterExpr`` as Lucene ``query_string`` text.

    Raises:
        TypeError: On an object that is not a ``FilterExpr``.
    """
    if isinstance(expr, filters.MatchAll):
        return '*'
    if isinstance(expr, filters.Eq):
        return '{0:s}:{1:s}'.format(_field(expr.field), _value(expr.value))
    if isinstance(expr, filters.In):
        return '{0:s}:({1:s})'.format(
            _field(expr.field), ' OR '.join(_value(v) for v in expr.values),
        )
    if isinstance(expr, filters.Range):
        return '{0:s}:[{1:s} TO {2:s}]'.format(
            _field(expr.field), _bound(expr.gte), _bound(expr.lte),
        )
    if isinstance(expr, filters.Exists):
        return '_exists_:{0:s}'.format(_field(expr.field))
    if isinstance(expr, filters.Text):
        if expr.field is None:
            return quote(expr.value)
        return '{0:s}:{1:s}'.format(_field(expr.field), quote(expr.value))
    if isinstance(expr, filters.Prefix):
        return '{0:s}:{1:s}*'.format(
            _field(expr.field), escape_term(expr.value),
        )
    if isinstance(expr, filters.And):
        return ' AND '.join(_group(i) for i in expr.items)
    if isinstance(expr, filters.Or):
        return ' OR '.join(_or_parts(expr.items))
    if isinstance(expr, filters.Not):
        return 'NOT {0:s}'.format(_group(expr.item))
    raise TypeError('not a FilterExpr: {0!r}'.format(expr))


def _or_parts(items: tuple) -> list[str]:
    """Render OR branches, folding same-field phrases into one group.

    ``message:"a" OR message:"b"`` becomes ``message:("a" OR "b")``.
    """
    parts: list[str] = []
    i = 0
    while i < len(items):
        item = items[i]
        if isinstance(item, filters.Text) and item.field is not None:
            run = [item]
            while (i + len(run) < len(items)
                   and isinstance(items[i + len(run)], filters.Text)
                   and items[i + len(run)].field == item.field):
                run.append(items[i + len(run)])
            if len(run) > 1:
                parts.append('{0:s}:({1:s})'.format(
                    _field(item.field),
                    ' OR '.join(quote(t.value) for t in run),
                ))
                i += len(run)
                continue
        parts.append(_group(item))
        i += 1
    return parts


class LuceneDialect:
    """``base.QueryDialect`` for OpenSearch ``query_string``."""

    name = 'lucene'

    def reference(self) -> str:
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.forensic_knowledge import (
            TIMESKETCH_QUERY_REFERENCE,
        )
        return TIMESKETCH_QUERY_REFERENCE

    def validate(self, query: str) -> list[str]:
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.sigs.common_models import QueryType
        from ghost_investigator.sigs.query import QuerySpec
        result = self.preflight(QuerySpec(
            query_type=QueryType.SEARCH, query_string=query,
            return_fields=[], rationale='validate',
        ))
        return [] if result.passed else [result.reason]

    def preflight(self, query_spec, schema=None):
        """Static and grammar checks before a query is sent."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch import preflight
        return preflight.preflight(query_spec, schema)

    def repair(self, query_spec, schema=None):
        """Deterministically fix common LLM mistakes in a spec."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch import hygiene
        return hygiene.validate_query_spec(query_spec, schema)

    def sanitize(self, query: str) -> str:
        """Fix leading wildcards and unquoted colon values."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch import hygiene
        # pylint: disable-next=protected-access
        return hygiene._sanitize_query_string(query)

    def expand_aliases(self, query: str, entities) -> str:
        """Add known aliases of entities named in ``query``."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch import aliases
        return aliases.expand_aliases(query, entities)

    def fields_in(self, query: str) -> list[str]:
        """Field names a query references."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch import hygiene
        # pylint: disable-next=protected-access
        return hygiene._extract_query_fields(query)

    def data_types_in(self, query: str) -> list[str]:
        """``data_type`` values a query filters on."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch import hygiene
        # pylint: disable-next=protected-access
        return hygiene._extract_data_type_values(query)

    def query_metrics(self, query_spec) -> dict:
        """Clause-count breakdown for audit records."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch import preflight
        metrics = preflight.analyse_query_clauses(query_spec)
        metrics['bloated'] = (
            metrics['estimated_clauses']
            >= preflight.QUERY_BLOAT_AUDIT_THRESHOLD
        )
        return metrics

    def diagnose(self, query_spec) -> str:
        """Why a server-rejected query failed, for the recraft prompt."""
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch import preflight
        return preflight.structural_diagnosis(query_spec)

    def classify_error(self, exception: Exception) -> base.QueryErrorKind:
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.backends.opensearch.ts import query_executor
        # pylint: disable-next=protected-access
        if query_executor._is_query_syntax_error(exception):
            return base.QueryErrorKind.SYNTAX
        message = str(exception).lower()
        if any(m in message for m in ('timeout', 'timed out', '503', '502',
                                      'connection')):
            return base.QueryErrorKind.TRANSIENT
        return base.QueryErrorKind.OTHER

    def describe_error(self, exception: Exception) -> str:
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.backends.opensearch.ts import query_executor
        return query_executor.diagnose_query_error(exception)

    def normalize(self, query: str) -> str:
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.backends.opensearch.ts.client import (
            normalize_query_string,
        )
        return normalize_query_string(query)

    def compile(self, expr: filters.FilterExpr) -> str:
        return compile_lucene(expr)
