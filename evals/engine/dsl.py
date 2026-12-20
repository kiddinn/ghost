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
"""OpenSearch query-DSL and aggregation evaluation over event dicts."""

from __future__ import annotations

import collections
import datetime
import itertools
import re
from typing import Any

from evals.engine import lucene
from evals.engine import matching


# OpenSearch defaults: indices.query.bool.max_clause_count and
# search.max_buckets (kept lower; fixtures are small).
MAX_CLAUSE_COUNT = 1024
MAX_BUCKETS = 10000

_FIXED_INTERVAL_RE = re.compile(r'^(\d+)(ms|s|m|h|d)$')
_FIXED_UNITS = {
    'ms': datetime.timedelta(milliseconds=1),
    's': datetime.timedelta(seconds=1),
    'm': datetime.timedelta(minutes=1),
    'h': datetime.timedelta(hours=1),
    'd': datetime.timedelta(days=1),
}
_CALENDAR_ALIASES = {
    'minute': 'minute', '1m': 'minute',
    'hour': 'hour', '1h': 'hour',
    'day': 'day', '1d': 'day',
    'week': 'week', '1w': 'week',
    'month': 'month', '1M': 'month',
    'quarter': 'quarter', '1q': 'quarter',
    'year': 'year', '1y': 'year',
}
_METRIC_TYPES = frozenset({
    'cardinality', 'value_count', 'min', 'max', 'avg', 'sum',
})


# ---------------------------------------------------------------------
# Query clauses.
# ---------------------------------------------------------------------


def compile_query(query: dict | None) -> lucene.Predicate:
    """Compile an OpenSearch ``query`` clause into a predicate.

    Args:
        query: The value of a DSL body's ``query`` key, or None.

    Returns:
        Predicate over event ``_source`` dicts.

    Raises:
        matching.QueryParseError: Malformed clause or too many
            boolean clauses (``too_many_nested_clauses``).
        matching.UnsupportedQueryError: Clause type not modelled.
    """
    if not query:
        return lambda event: True
    count = _count_clauses(query)
    if count > MAX_CLAUSE_COUNT:
        raise ValueError(
            'too_many_nested_clauses: query contains {0:d} clauses '
            '(maxClauseCount is set to {1:d})'.format(
                count, MAX_CLAUSE_COUNT,
            )
        )
    return _compile_clause(query)


def _count_clauses(clause: Any) -> int:
    if isinstance(clause, list):
        return sum(_count_clauses(item) for item in clause)
    if not isinstance(clause, dict):
        return 0
    if 'bool' in clause and isinstance(clause['bool'], dict):
        return sum(
            _count_clauses(clause['bool'].get(key, []))
            for key in ('must', 'filter', 'should', 'must_not')
        ) or 1
    return 1


def _clause_list(value: Any) -> list[dict]:
    if value is None:
        return []
    if isinstance(value, dict):
        return [value]
    return list(value)


def _single_entry(clause: dict, kind: str) -> tuple[str, Any]:
    body = clause[kind]
    if not isinstance(body, dict) or not body:
        raise matching.QueryParseError('{0:s} needs a field'.format(kind))
    fields = [k for k in body if k not in ('boost', '_name')]
    if len(fields) != 1:
        raise matching.QueryParseError(
            '{0:s} expects exactly one field'.format(kind),
        )
    return fields[0], body[fields[0]]


def _compile_clause(clause: dict) -> lucene.Predicate:
    if not isinstance(clause, dict) or len(clause) != 1:
        raise matching.QueryParseError(
            'query clause must have exactly one key: {0!r}'.format(clause),
        )
    kind = next(iter(clause))
    handler = _CLAUSE_HANDLERS.get(kind)
    if handler is None:
        raise matching.UnsupportedQueryError(
            'unsupported query clause {0!r}'.format(kind),
        )
    return handler(clause)


def _bool(clause: dict) -> lucene.Predicate:
    body = clause['bool']
    must = [
        _compile_clause(c)
        for c in _clause_list(body.get('must'))
        + _clause_list(body.get('filter'))
    ]
    should = [_compile_clause(c) for c in _clause_list(body.get('should'))]
    must_not = [
        _compile_clause(c) for c in _clause_list(body.get('must_not'))
    ]
    minimum = body.get('minimum_should_match')
    if minimum is None:
        minimum = 0 if must else (1 if should else 0)
    minimum = int(str(minimum).rstrip('%')) if not isinstance(
        minimum, int,
    ) else minimum

    def predicate(event: dict) -> bool:
        if not all(p(event) for p in must):
            return False
        if any(p(event) for p in must_not):
            return False
        if minimum and sum(1 for p in should if p(event)) < minimum:
            return False
        return True
    return predicate


def _field_predicate(
    field: str, check: Any,
) -> lucene.Predicate:
    def predicate(event: dict) -> bool:
        value, exact = matching.resolve_field(event, field)
        if value is None:
            return False
        return check(value, exact)
    return predicate


def _query_text(spec: Any, key: str = 'query') -> tuple[str, dict]:
    if isinstance(spec, dict):
        return str(spec.get(key, '')), spec
    return str(spec), {}


def _match(clause: dict) -> lucene.Predicate:
    field, spec = _single_entry(clause, 'match')
    text, options = _query_text(spec)
    tokens = matching.tokenize(text)
    use_and = str(options.get('operator', 'or')).lower() == 'and'

    def check(value: Any, exact: bool) -> bool:
        if exact:
            return any(str(v) == text for v in matching.as_list(value))
        present = {
            token for v in matching.as_list(value)
            for token in matching.tokenize(v)
        }
        hits = [token in present for token in tokens]
        return all(hits) if use_and else any(hits)
    return _field_predicate(field, check)


def _match_phrase(clause: dict) -> lucene.Predicate:
    field, spec = _single_entry(clause, 'match_phrase')
    text, options = _query_text(spec)
    slop = int(options.get('slop', 0))
    return _field_predicate(
        field,
        lambda value, exact: matching.phrase_matches(value, text, slop),
    )


def _term(clause: dict) -> lucene.Predicate:
    field, spec = _single_entry(clause, 'term')
    text, options = _query_text(spec, 'value')
    insensitive = bool(options.get('case_insensitive'))
    return _field_predicate(
        field,
        lambda value, exact: matching.term_matches(
            value, text, exact and not insensitive,
        ),
    )


def _terms(clause: dict) -> lucene.Predicate:
    field, values = _single_entry(clause, 'terms')
    if not isinstance(values, list):
        raise matching.QueryParseError('terms expects a list of values')
    wanted = [str(v) for v in values]
    return _field_predicate(
        field,
        lambda value, exact: any(
            matching.term_matches(value, w, exact) for w in wanted
        ),
    )


def _range(clause: dict) -> lucene.Predicate:
    field, spec = _single_entry(clause, 'range')
    if not isinstance(spec, dict):
        raise matching.QueryParseError('range expects an object')
    low = spec.get('gte', spec.get('gt', spec.get('from')))
    high = spec.get('lte', spec.get('lt', spec.get('to')))
    include_low = 'gt' not in spec
    include_high = 'lt' not in spec
    return _field_predicate(
        field,
        lambda value, exact: matching.range_matches(
            value, low, high, include_low, include_high,
        ),
    )


def _exists(clause: dict) -> lucene.Predicate:
    field = clause['exists'].get('field')
    if not field:
        raise matching.QueryParseError('exists needs a field')
    return lambda event: matching.resolve_field(event, field)[0] not in (
        None, '', [],
    )


def _wildcard(clause: dict) -> lucene.Predicate:
    field, spec = _single_entry(clause, 'wildcard')
    pattern, _ = _query_text(spec, 'value')
    return _field_predicate(
        field,
        lambda value, exact: matching.wildcard_matches(value, pattern),
    )


def _prefix(clause: dict) -> lucene.Predicate:
    field, spec = _single_entry(clause, 'prefix')
    prefix, _ = _query_text(spec, 'value')
    return _field_predicate(
        field,
        lambda value, exact: matching.wildcard_matches(value, prefix + '*'),
    )


def _regexp(clause: dict) -> lucene.Predicate:
    field, spec = _single_entry(clause, 'regexp')
    pattern, _ = _query_text(spec, 'value')
    matching.regex_matches('', pattern)  # Validate at compile time.
    return _field_predicate(
        field,
        lambda value, exact: matching.regex_matches(value, pattern),
    )


def _query_string(clause: dict) -> lucene.Predicate:
    kind = next(iter(clause))
    body = clause[kind]
    if not isinstance(body, dict) or 'query' not in body:
        raise matching.QueryParseError('{0:s} needs a query'.format(kind))
    return lucene.compile_query_string(
        str(body['query']), body.get('default_operator', 'AND'),
    )


def _multi_match(clause: dict) -> lucene.Predicate:
    body = clause['multi_match']
    fields = [f.split('^')[0] for f in body.get('fields', [])]
    predicates = [
        _match({'match': {field: {
            'query': body.get('query', ''),
            'operator': body.get('operator', 'or'),
        }}})
        for field in fields
    ]
    if not predicates:
        return lucene.compile_query_string(str(body.get('query', '')), 'OR')
    return lambda event: any(p(event) for p in predicates)


_CLAUSE_HANDLERS = {
    'bool': _bool,
    'match_all': lambda clause: (lambda event: True),
    'match_none': lambda clause: (lambda event: False),
    'match': _match,
    'match_phrase': _match_phrase,
    'term': _term,
    'terms': _terms,
    'range': _range,
    'exists': _exists,
    'wildcard': _wildcard,
    'prefix': _prefix,
    'regexp': _regexp,
    'query_string': _query_string,
    'simple_query_string': _query_string,
    'multi_match': _multi_match,
}


# ---------------------------------------------------------------------
# Aggregations.
# ---------------------------------------------------------------------


def run_aggregations(aggs: dict, events: list[dict]) -> dict:
    """Evaluate an ``aggs`` block over pre-filtered events.

    Args:
        aggs: Mapping of aggregation name to aggregation spec.
        events: Event ``_source`` dicts matching the query.

    Returns:
        OpenSearch-shaped ``aggregations`` response dict.

    Raises:
        matching.QueryParseError: Malformed aggregation, or too many
            buckets (``too_many_buckets_exception``).
        matching.UnsupportedQueryError: Aggregation type not modelled.
    """
    result: dict = {}
    for name, spec in (aggs or {}).items():
        if not isinstance(spec, dict):
            raise matching.QueryParseError(
                'aggregation {0!r} must be an object'.format(name),
            )
        sub_aggs = spec.get('aggs', spec.get('aggregations'))
        kinds = [
            k for k in spec if k not in ('aggs', 'aggregations', 'meta')
        ]
        if len(kinds) != 1:
            raise matching.QueryParseError(
                'aggregation {0!r} must have exactly one type'.format(name),
            )
        kind = kinds[0]
        result[name] = _run_one(kind, spec[kind], sub_aggs, events)
    return result


def _run_one(
    kind: str, params: dict, sub_aggs: dict | None, events: list[dict],
) -> dict:
    if kind in _METRIC_TYPES:
        return _metric(kind, params, events)
    if kind == 'terms':
        return _terms_agg(params, sub_aggs, events)
    if kind == 'date_histogram':
        return _date_histogram(params, sub_aggs, events)
    if kind == 'histogram':
        return _histogram(params, sub_aggs, events)
    if kind == 'composite':
        return _composite(params, sub_aggs, events)
    if kind == 'filter':
        predicate = compile_query(params)
        subset = [e for e in events if predicate(e)]
        return _with_subs({'doc_count': len(subset)}, sub_aggs, subset)
    if kind == 'filters':
        buckets = {
            name: _with_subs(
                {'doc_count': len(subset)}, sub_aggs, subset,
            )
            for name, query in (params.get('filters') or {}).items()
            for subset in [[e for e in events if compile_query(query)(e)]]
        }
        return {'buckets': buckets}
    if kind == 'top_hits':
        size = int(params.get('size', 3))
        hits = _sort_events(events, params.get('sort'))[:size]
        return {'hits': {
            'total': {'value': len(events), 'relation': 'eq'},
            'hits': [
                {'_id': e.get('_id'), '_source': _strip_internal(e)}
                for e in hits
            ],
        }}
    raise matching.UnsupportedQueryError(
        'unsupported aggregation {0!r}'.format(kind),
    )


def _with_subs(
    bucket: dict, sub_aggs: dict | None, events: list[dict],
) -> dict:
    if sub_aggs:
        bucket.update(run_aggregations(sub_aggs, events))
    return bucket


def _field_values(event: dict, field: str) -> list[Any]:
    value, _ = matching.resolve_field(event, field)
    return [v for v in matching.as_list(value) if v not in (None, '')]


def _require_field(params: dict, kind: str) -> str:
    field = params.get('field') if isinstance(params, dict) else None
    if not field:
        if isinstance(params, dict) and 'script' in params:
            raise matching.UnsupportedQueryError(
                'script in {0:s} aggregation'.format(kind),
            )
        raise matching.QueryParseError(
            '{0:s} aggregation needs a field'.format(kind),
        )
    return field


def _metric(kind: str, params: dict, events: list[dict]) -> dict:
    field = _require_field(params, kind)
    values = [v for e in events for v in _field_values(e, field)]
    if kind == 'cardinality':
        return {'value': len({str(v) for v in values})}
    if kind == 'value_count':
        return {'value': len(values)}
    numbers = [matching.to_number(v) for v in values]
    if all(n is not None for n in numbers) and numbers:
        if kind == 'min':
            return {'value': min(numbers)}
        if kind == 'max':
            return {'value': max(numbers)}
        if kind == 'sum':
            return {'value': sum(numbers)}
        return {'value': sum(numbers) / len(numbers)}
    if kind in ('min', 'max'):
        dates = [matching.to_datetime(v) for v in values]
        dates = [d for d in dates if d is not None]
        if not dates:
            return {'value': None}
        chosen = min(dates) if kind == 'min' else max(dates)
        return {
            'value': chosen.timestamp() * 1000,
            'value_as_string': _iso(chosen),
        }
    return {'value': None if not numbers else 0}


def _bucket_key(value: Any) -> Any:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return value
    return str(value)


def _order_buckets(
    buckets: list[dict], order: Any, default: str,
) -> list[dict]:
    orders = order if isinstance(order, list) else [order or default]
    for item in reversed(orders):
        if isinstance(item, str):
            item = {item: 'desc'}
        key, direction = next(iter(item.items()))
        reverse = str(direction).lower() == 'desc'
        if key in ('_count', 'doc_count'):
            buckets.sort(key=lambda b: b['doc_count'], reverse=reverse)
        elif key in ('_key', '_term'):
            buckets.sort(key=lambda b: str(b['key']), reverse=reverse)
        else:
            metric = key.split('.')[0]
            buckets.sort(
                key=lambda b: (b.get(metric) or {}).get('value') or 0,
                reverse=reverse,
            )
    return buckets


def _terms_agg(
    params: dict, sub_aggs: dict | None, events: list[dict],
) -> dict:
    field = _require_field(params, 'terms')
    size = int(params.get('size', 10))
    min_doc_count = int(params.get('min_doc_count', 1))
    groups: dict[Any, list[dict]] = collections.defaultdict(list)
    for event in events:
        values = _field_values(event, field)
        if not values and 'missing' in params:
            values = [params['missing']]
        for value in {_bucket_key(v) for v in values}:
            groups[value].append(event)
    buckets = [
        {'key': key, 'doc_count': len(members), '_members': members}
        for key, members in groups.items()
        if len(members) >= min_doc_count
    ]
    for bucket in buckets:
        _with_subs(bucket, sub_aggs, bucket['_members'])
    buckets = _order_buckets(
        buckets, params.get('order'), '_count',
    )
    kept, dropped = buckets[:size], buckets[size:]
    for bucket in buckets:
        bucket.pop('_members')
    return {
        'doc_count_error_upper_bound': 0,
        'sum_other_doc_count': sum(b['doc_count'] for b in dropped),
        'buckets': kept,
    }


def _iso(moment: datetime.datetime) -> str:
    return moment.strftime('%Y-%m-%dT%H:%M:%S.') + '{0:03d}Z'.format(
        moment.microsecond // 1000,
    )


def _floor_calendar(
    moment: datetime.datetime, unit: str,
) -> datetime.datetime:
    moment = moment.replace(microsecond=0)
    if unit == 'minute':
        return moment.replace(second=0)
    if unit == 'hour':
        return moment.replace(minute=0, second=0)
    day = moment.replace(hour=0, minute=0, second=0)
    if unit == 'day':
        return day
    if unit == 'week':
        return day - datetime.timedelta(days=day.weekday())
    if unit == 'month':
        return day.replace(day=1)
    if unit == 'quarter':
        return day.replace(day=1, month=((day.month - 1) // 3) * 3 + 1)
    return day.replace(day=1, month=1)


def _next_calendar(
    moment: datetime.datetime, unit: str,
) -> datetime.datetime:
    if unit in ('minute', 'hour', 'day', 'week'):
        return moment + {
            'minute': datetime.timedelta(minutes=1),
            'hour': datetime.timedelta(hours=1),
            'day': datetime.timedelta(days=1),
            'week': datetime.timedelta(weeks=1),
        }[unit]
    months = {'month': 1, 'quarter': 3, 'year': 12}[unit]
    total = moment.month - 1 + months
    return moment.replace(
        year=moment.year + total // 12, month=total % 12 + 1,
    )


def _date_histogram(
    params: dict, sub_aggs: dict | None, events: list[dict],
) -> dict:
    field = _require_field(params, 'date_histogram')
    interval = (
        params.get('calendar_interval')
        or params.get('fixed_interval')
        or params.get('interval')
    )
    if not interval:
        raise matching.QueryParseError(
            'date_histogram needs calendar_interval or fixed_interval',
        )
    min_doc_count = int(params.get('min_doc_count', 0))
    calendar = _CALENDAR_ALIASES.get(str(interval))
    step = None
    if calendar is None:
        fixed = _FIXED_INTERVAL_RE.match(str(interval))
        if not fixed:
            raise matching.QueryParseError(
                'invalid interval {0!r}'.format(interval),
            )
        step = int(fixed.group(1)) * _FIXED_UNITS[fixed.group(2)]
        if step <= datetime.timedelta(0):
            raise matching.QueryParseError('interval must be positive')
    epoch = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)

    def floor(moment: datetime.datetime) -> datetime.datetime:
        if calendar:
            return _floor_calendar(moment, calendar)
        return epoch + ((moment - epoch) // step) * step

    def advance(moment: datetime.datetime) -> datetime.datetime:
        return _next_calendar(moment, calendar) if calendar else moment + step

    groups: dict[datetime.datetime, list[dict]] = collections.defaultdict(
        list,
    )
    for event in events:
        for value in _field_values(event, field):
            moment = matching.to_datetime(value)
            if moment is not None:
                groups[floor(moment)].append(event)
    keys: list[datetime.datetime] = sorted(groups)
    if keys and min_doc_count == 0:
        filled = []
        cursor = keys[0]
        while cursor <= keys[-1]:
            filled.append(cursor)
            if len(filled) > MAX_BUCKETS:
                raise ValueError(
                    'too_many_buckets_exception: more than {0:d} '
                    'buckets'.format(MAX_BUCKETS),
                )
            cursor = advance(cursor)
        keys = filled
    buckets = []
    for key in keys:
        members = groups.get(key, [])
        if len(members) < min_doc_count:
            continue
        bucket = {
            'key_as_string': _iso(key),
            'key': int(key.timestamp() * 1000),
            'doc_count': len(members),
        }
        buckets.append(_with_subs(bucket, sub_aggs, members))
    if len(buckets) > MAX_BUCKETS:
        raise ValueError('too_many_buckets_exception')
    return {'buckets': buckets}


def _histogram(
    params: dict, sub_aggs: dict | None, events: list[dict],
) -> dict:
    field = _require_field(params, 'histogram')
    interval = matching.to_number(params.get('interval'))
    if not interval or interval <= 0:
        raise matching.QueryParseError('histogram needs a positive interval')
    groups: dict[float, list[dict]] = collections.defaultdict(list)
    for event in events:
        for value in _field_values(event, field):
            number = matching.to_number(value)
            if number is not None:
                groups[(number // interval) * interval].append(event)
    return {'buckets': [
        _with_subs({'key': key, 'doc_count': len(groups[key])},
                   sub_aggs, groups[key])
        for key in sorted(groups)
    ]}


def _composite_source_values(
    source_kind: str, params: dict, event: dict,
) -> list[Any]:
    field = _require_field(params, source_kind)
    values = _field_values(event, field)
    if source_kind == 'terms':
        return [_bucket_key(v) for v in values]
    if source_kind == 'date_histogram':
        histogram = _date_histogram(params, None, [event])
        return [b['key'] for b in histogram['buckets']]
    raise matching.UnsupportedQueryError(
        'unsupported composite source {0!r}'.format(source_kind),
    )


def _composite(
    params: dict, sub_aggs: dict | None, events: list[dict],
) -> dict:
    sources = params.get('sources') or []
    if not sources:
        raise matching.QueryParseError('composite needs sources')
    names, specs = [], []
    for source in sources:
        (name, spec), = source.items()
        (kind, kind_params), = spec.items()
        names.append(name)
        specs.append((kind, kind_params))
    groups: dict[tuple, list[dict]] = collections.defaultdict(list)
    for event in events:
        per_source = [
            _composite_source_values(kind, kind_params, event)
            for kind, kind_params in specs
        ]
        if any(not values for values in per_source):
            continue
        for combo in itertools.product(*per_source):
            groups[combo].append(event)
    ordered = sorted(groups, key=lambda combo: [str(v) for v in combo])
    after = params.get('after')
    if after:
        after_tuple = [str(after.get(n)) for n in names]
        ordered = [
            combo for combo in ordered
            if [str(v) for v in combo] > after_tuple
        ]
    size = int(params.get('size', 10))
    page = ordered[:size]
    buckets = [
        _with_subs(
            {'key': dict(zip(names, combo)),
             'doc_count': len(groups[combo])},
            sub_aggs, groups[combo],
        )
        for combo in page
    ]
    result: dict = {'buckets': buckets}
    if buckets:
        result['after_key'] = buckets[-1]['key']
    return result


def _strip_internal(event: dict) -> dict:
    return {k: v for k, v in event.items() if k not in ('_id', '_index')}


def _sort_events(events: list[dict], sort: Any) -> list[dict]:
    """Sort events by an OpenSearch ``sort`` spec (default: datetime)."""
    specs = sort if isinstance(sort, list) else (
        [sort] if sort else [{'datetime': 'asc'}]
    )
    ordered = list(events)
    for spec in reversed(specs):
        if isinstance(spec, str):
            field, direction = spec, 'asc'
        else:
            field, direction = next(iter(spec.items()))
            if isinstance(direction, dict):
                direction = direction.get('order', 'asc')
        ordered.sort(
            key=lambda e: str(matching.resolve_field(e, field)[0] or ''),
            reverse=str(direction).lower() == 'desc',
        )
    return ordered


def sort_events(events: list[dict], sort: Any = None) -> list[dict]:
    """Public wrapper around the event sorter used by searches."""
    return _sort_events(events, sort)


def strip_internal(event: dict) -> dict:
    """Return the event without ``_id``/``_index`` bookkeeping keys."""
    return _strip_internal(event)
