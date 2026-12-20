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
"""Upgrade query specs written with raw OpenSearch DSL.

Before the backend seam, ``QuerySpec`` carried ``query_dsl`` (an
OpenSearch request body) for aggregations and some searches.
Checkpoints and cached LLM outputs still hold that shape; this
converts it to ``query_string`` plus a neutral ``aggregation``.
Lossy only for DSL the neutral form cannot express (nested
aggregations, scripts), which is logged and dropped.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from ghost_investigator.backends import filters
from ghost_investigator.backends.opensearch import dialect

logger = logging.getLogger(__name__)

_CALENDAR = {
    'minute': '1m', '1m': '1m', 'hour': '1h', '1h': '1h', 'day': '1d',
    '1d': '1d', 'week': '1w', '1w': '1w', 'month': '1M', '1M': '1M',
    'quarter': '3M', 'year': '1y', '1y': '1y',
}


def upgrade_query_spec(data: Any) -> Any:
    """Rewrite a raw ``QuerySpec`` dict that carries ``query_dsl``.

    Args:
        data: The raw input to ``QuerySpec`` validation.

    Returns:
        ``data`` unchanged when it has no ``query_dsl`` key,
        otherwise a copy with ``query_dsl`` replaced.
    """
    if not isinstance(data, dict) or 'query_dsl' not in data:
        return data
    data = dict(data)
    dsl = data.pop('query_dsl')
    if isinstance(dsl, str):
        try:
            dsl = json.loads(dsl) if dsl.strip() else None
        except json.JSONDecodeError:
            logger.warning('Dropping unparseable legacy query_dsl.')
            dsl = None
    if not isinstance(dsl, dict) or not dsl:
        return data
    if not data.get('query_string'):
        text = _query_text(dsl.get('query'))
        if text:
            data['query_string'] = text
    aggs = dsl.get('aggs') or dsl.get('aggregations')
    if isinstance(aggs, dict) and aggs:
        converted = _aggregation(next(iter(aggs.values())))
        if converted is not None:
            data['query_type'], data['aggregation'] = converted
    return data


def _query_text(query: Any) -> str | None:
    """Native query text for a DSL ``query`` clause, when expressible."""
    if not isinstance(query, dict) or not query:
        return None
    nested = query.get('query_string')
    if isinstance(nested, dict) and nested.get('query'):
        return str(nested['query'])
    try:
        expr = _expr(query)
    except ValueError as exception:
        logger.warning('Dropping legacy DSL query: %s', exception)
        return None
    if isinstance(expr, filters.MatchAll):
        return None
    return dialect.compile_lucene(expr)


def _expr(clause: dict) -> filters.FilterExpr:
    (kind, body), = clause.items()
    if kind == 'match_all':
        return filters.MatchAll()
    if kind == 'query_string':
        raise ValueError('nested query_string inside bool')
    if kind in ('term', 'match', 'match_phrase'):
        (field, value), = body.items()
        if isinstance(value, dict):
            value = value.get('value', value.get('query'))
        if kind == 'term':
            return filters.eq(field, value)
        return filters.text(str(value), field=field)
    if kind == 'terms':
        (field, values), = body.items()
        return filters.any_of(field, list(values))
    if kind == 'exists':
        return filters.Exists(body['field'])
    if kind == 'prefix':
        (field, value), = body.items()
        if isinstance(value, dict):
            value = value.get('value')
        return filters.Prefix(field, str(value))
    if kind == 'range':
        (field, bounds), = body.items()
        return filters.Range(
            field, gte=bounds.get('gte', bounds.get('gt')),
            lte=bounds.get('lte', bounds.get('lt')),
        )
    if kind == 'bool':
        must = [
            _expr(c) for key in ('must', 'filter')
            for c in _as_list(body.get(key))
        ]
        should = [_expr(c) for c in _as_list(body.get('should'))]
        must_not = [_expr(c) for c in _as_list(body.get('must_not'))]
        parts = must + [filters.not_(c) for c in must_not]
        if should:
            parts.append(filters.either(*should))
        return filters.all_of(*parts)
    raise ValueError('unsupported DSL clause {0!r}'.format(kind))


def _as_list(value: Any) -> list:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _aggregation(body: Any) -> tuple[str, dict] | None:
    """``(query_type, aggregation)`` for one DSL aggregation body."""
    if not isinstance(body, dict):
        return None
    if 'terms' in body:
        terms = body['terms']
        return 'terms_aggregation', {
            'fields': [terms.get('field', '')],
            'limit': int(terms.get('size', 20)),
        }
    if 'date_histogram' in body:
        hist = body['date_histogram']
        raw = (hist.get('calendar_interval') or hist.get('fixed_interval')
               or hist.get('interval') or '1d')
        field = hist.get('field', 'datetime')
        return 'date_histogram', {
            'fields': [] if field == 'datetime' else [field],
            'interval': _CALENDAR.get(str(raw), str(raw)),
            'limit': 1000,
        }
    if 'composite' in body:
        composite = body['composite']
        fields = []
        for source in composite.get('sources', []):
            for spec in source.values():
                inner = next(iter(spec.values()), {})
                if isinstance(inner, dict) and inner.get('field'):
                    fields.append(inner['field'])
        return 'composite_aggregation', {
            'fields': fields, 'limit': int(composite.get('size', 20)),
        }
    if 'cardinality' in body:
        return 'distinct_count', {
            'fields': [body['cardinality'].get('field', '')],
        }
    logger.warning('Dropping unsupported legacy aggregation: %s',
                   sorted(body))
    return None
