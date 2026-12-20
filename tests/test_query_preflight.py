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
"""Unit tests for the query preflight gate.

Two-stage validator that runs between craft and execute. Stage A
(static checks: clause counts, paren balance) catches the most
common Timesketch failure modes without an API call. Stage B
(luqum Lucene parse) catches grammar errors Stage A misses.

Tests cover both the per-stage logic and the orchestrating
``preflight()`` function that runs A then B with short-circuit
on the first rejection.
"""

from ghost_investigator.sigs.common_models import (
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
)
from ghost_investigator.backends.opensearch.preflight import (
    MAX_CLAUSES,
    _count_dsl_clauses,
    _estimate_query_string_clauses,
    _balanced_parens,
    preflight,
    stage_a_validate,
    stage_b_validate,
)


_FIELDS = ['datetime', 'message', 'timestamp_desc']


def _spec(
    query_type=QueryType.SEARCH,
    query_string=None,
    query_dsl=None,
):
    return QuerySpec(
        query_type=query_type,
        query_string=query_string,
        query_dsl=query_dsl,
        return_fields=_FIELDS,
        rationale='test',
    )


# ------------------------------------------------------------------
# DSL clause counting
# ------------------------------------------------------------------


class TestCountDslClauses:

    def test_empty_dict_counts_one(self):
        assert _count_dsl_clauses({}) == 1

    def test_simple_bool_should_array(self):
        body = {
            'bool': {
                'should': [
                    {'term': {'x': 'a'}},
                    {'term': {'x': 'b'}},
                    {'term': {'x': 'c'}},
                ]
            }
        }
        assert _count_dsl_clauses(body) == 3

    def test_nested_bool_clauses_summed(self):
        body = {
            'bool': {
                'should': [
                    {'bool': {'must': [
                        {'term': {'a': 1}},
                        {'term': {'b': 2}},
                    ]}},
                    {'term': {'x': 'y'}},
                ]
            }
        }
        # nested must contributes 2; outer should contributes 2+1=3.
        assert _count_dsl_clauses(body) == 3

    def test_query_wrapper_descended(self):
        body = {
            'query': {
                'bool': {'should': [{'a': 1}, {'b': 2}]}
            }
        }
        assert _count_dsl_clauses(body) == 2

    def test_huge_should_exceeds_cap(self):
        body = {
            'bool': {
                'should': [
                    {'term': {'x': str(i)}}
                    for i in range(MAX_CLAUSES + 50)
                ]
            }
        }
        assert _count_dsl_clauses(body) > MAX_CLAUSES


# ------------------------------------------------------------------
# Lucene query_string clause counting
# ------------------------------------------------------------------


class TestEstimateQueryStringClauses:

    def test_no_or_returns_one(self):
        assert _estimate_query_string_clauses(
            'event_id:4624',
        ) == 1

    def test_top_level_or(self):
        assert _estimate_query_string_clauses(
            'a OR b OR c',
        ) == 3

    def test_parenthesised_group(self):
        # Group has 4 alternatives.
        assert _estimate_query_string_clauses(
            'message:("a" OR "b" OR "c" OR "d")',
        ) >= 4

    def test_empty_string_returns_zero(self):
        # Empty string has no clauses; the previous estimator
        # returned 1 but 0 is more accurate ("nothing to send").
        assert _estimate_query_string_clauses('') == 0

    def test_and_chain_counted(self):
        # AND-only queries were undercounted by the OR-only
        # estimator. Each ``field:value AND field:value`` leaf
        # is its own clause regardless of the boolean operator.
        n = _estimate_query_string_clauses(
            'f1:v1 AND f2:v2 AND f3:v3 AND f4:v4',
        )
        assert n >= 4

    def test_field_value_leaf_count_dominates(self):
        # Many field:value leaves -- one per ``:`` character.
        q = ' AND '.join(
            'field{0}:value{0}'.format(i)
            for i in range(50)
        )
        assert _estimate_query_string_clauses(q) >= 50

    def test_quoted_colons_do_not_inflate_count(self):
        # ``message:"a:b:c"`` is one leaf, not three.
        assert _estimate_query_string_clauses(
            'message:"a:b:c"',
        ) == 1

    def test_huge_alternation_blocks_at_max_clauses(self):
        # Stage A's whole purpose is to flag clause-count
        # blow-ups before they hit the API. A query with
        # MAX_CLAUSES+1 OR alternatives must trigger the cap.
        big_or = ' OR '.join(
            'term_{0}'.format(i)
            for i in range(MAX_CLAUSES + 50)
        )
        assert (
            _estimate_query_string_clauses(big_or)
            > MAX_CLAUSES
        )

    def test_hyphen_rich_phrase_counted_per_token(self):
        # SID-like phrase tokenizes on every ``-`` into one
        # clause per token. 7 hyphens -> 8 tokens.
        n = _estimate_query_string_clauses(
            '"S-1-5-21-1171287513-3642516788-2358256967-1001"',
        )
        assert n == 8

    def test_dotted_phrase_counted_per_token(self):
        # ``$RECYCLE.BIN`` has one ``.`` -> 2 tokens.
        assert _estimate_query_string_clauses(
            '"$RECYCLE.BIN"',
        ) == 2

    def test_plain_phrase_counts_as_one(self):
        # No separators -> single clause.
        assert _estimate_query_string_clauses(
            '"BillyBob"',
        ) == 1

    def test_phrase_dominates_when_structural_low(self):
        # The live diagnostic query: structural count is 3
        # (one field leaf + an OR group of 3), but phrase
        # tokenization sums to 13 (2 + 1 + 8 + 2). The
        # estimator must take the larger value.
        q = (
            'message:"$RECYCLE.BIN" AND '
            '("BillyBob" OR '
            '"S-1-5-21-1171287513-3642516788-2358256967-1001"'
            ' OR "-1001")'
        )
        assert _estimate_query_string_clauses(q) >= 13


# ------------------------------------------------------------------
# Paren balance
# ------------------------------------------------------------------


class TestBalancedParens:

    def test_balanced(self):
        assert _balanced_parens('(a OR b)') is True

    def test_unbalanced_open(self):
        assert _balanced_parens('((a OR b)') is False

    def test_unbalanced_close(self):
        assert _balanced_parens('a OR b))') is False

    def test_quoted_parens_ignored(self):
        # Parens inside a quoted phrase do not affect balance.
        assert _balanced_parens(
            'message:"foo (bar) baz"',
        ) is True


# ------------------------------------------------------------------
# Stage A: static checks
# ------------------------------------------------------------------


class TestStageAValidate:

    def test_simple_search_passes(self):
        result = stage_a_validate(
            _spec(query_string='event_id:4624'),
        )
        assert result.passed is True
        assert result.stage == 'ok'

    def test_unbalanced_parens_rejected(self):
        result = stage_a_validate(
            _spec(query_string='((event_id:4624'),
        )
        assert result.passed is False
        assert result.stage == 'a'
        assert 'unbalanced' in result.reason.lower()

    def test_huge_dsl_should_array_rejected(self):
        body = {
            'query': {
                'bool': {
                    'should': [
                        {'term': {'x': str(i)}}
                        for i in range(MAX_CLAUSES + 50)
                    ]
                }
            }
        }
        result = stage_a_validate(
            _spec(
                query_type=QueryType.TERMS_AGGREGATION,
                query_dsl=body,
            ),
        )
        assert result.passed is False
        assert result.stage == 'a'
        assert (
            'cap' in result.reason.lower()
            or 'clause' in result.reason.lower()
        )

    def test_huge_query_string_alternation_rejected(self):
        # Force the estimator to count many alternatives.
        alts = ' OR '.join(
            'term_{0}'.format(i)
            for i in range(MAX_CLAUSES + 50)
        )
        result = stage_a_validate(
            _spec(query_string=alts),
        )
        assert result.passed is False
        assert result.stage == 'a'

    def test_aggregation_with_small_dsl_passes(self):
        body = {
            'query': {'match_all': {}},
            'aggs': {
                'by_type': {
                    'terms': {'field': 'data_type'},
                },
            },
        }
        result = stage_a_validate(
            _spec(
                query_type=QueryType.TERMS_AGGREGATION,
                query_dsl=body,
            ),
        )
        assert result.passed is True

    def test_unscoped_or_group_rejected(self):
        # The dominant bloat shape from production: an
        # unscoped alternation expands across every indexed
        # field at server execution.
        result = stage_a_validate(
            _spec(
                query_string=(
                    'message:"$RECYCLE.BIN" AND '
                    '("BillyBob" OR "S-1-5" OR "-1001")'
                ),
            ),
        )
        assert result.passed is False
        assert result.stage == 'a'
        assert (
            'field:' in result.reason
            or 'unscoped' in result.reason.lower()
            or 'scope' in result.reason.lower()
        )

    def test_field_scoped_or_group_passes(self):
        # ``message:("a" OR "b")`` is fine -- the group
        # inherits scope from the outer field.
        result = stage_a_validate(
            _spec(
                query_string=(
                    'message:("a" OR "b" OR "c")'
                ),
            ),
        )
        assert result.passed is True

    def test_per_alternative_scoped_or_group_passes(self):
        # Each alternative carries its own ``field:`` prefix.
        result = stage_a_validate(
            _spec(
                query_string=(
                    '(message:"a" OR username:"b")'
                ),
            ),
        )
        assert result.passed is True


# ------------------------------------------------------------------
# Stage B: luqum Lucene parse
# ------------------------------------------------------------------


class TestStageBValidate:

    def test_well_formed_query_passes(self):
        result = stage_b_validate(
            _spec(query_string='event_id:4624 AND user:bob'),
        )
        assert result.passed is True

    def test_unbalanced_parens_rejected(self):
        result = stage_b_validate(
            _spec(query_string='((unbalanced'),
        )
        assert result.passed is False
        assert result.stage == 'b'
        assert 'parser' in result.reason.lower()

    def test_match_all_skipped(self):
        # ``*`` is a trivial pass-through; luqum is not invoked.
        assert (
            stage_b_validate(_spec(query_string='*'))
            .passed is True
        )

    def test_empty_query_string_skipped(self):
        # Aggregation specs may have query_string=None.
        assert (
            stage_b_validate(_spec()).passed is True
        )

    def test_quoted_colon_value_passes(self):
        # The sanitizer's output (quoted colon value) must
        # not be rejected by Stage B.
        result = stage_b_validate(
            _spec(
                query_string=(
                    'data_type:"windows:recycle_bin"'
                ),
            ),
        )
        assert result.passed is True


# ------------------------------------------------------------------
# preflight() orchestration
# ------------------------------------------------------------------


class TestPreflightOrchestration:

    def test_both_stages_pass(self):
        result = preflight(
            _spec(query_string='event_id:4624'),
        )
        assert result.passed is True
        assert result.stage == 'ok'

    def test_stage_a_short_circuits(self):
        # Stage A failure must not invoke Stage B; the result
        # carries stage='a'.
        result = preflight(
            _spec(query_string='((unbalanced'),
        )
        assert result.passed is False
        assert result.stage == 'a'

    def test_stage_b_runs_after_stage_a_passes(self):
        # Balanced parens but otherwise ill-formed -- Stage A
        # passes, Stage B catches it.
        result = preflight(
            _spec(query_string='field:[malformed'),
        )
        # The exact stage that catches it depends on luqum's
        # tolerance; either is acceptable as long as it is
        # rejected.
        assert result.passed is False
        assert result.stage in ('a', 'b')
