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
"""``FilterExpr`` construction, serialisation and Lucene compilation."""

import pytest

from ghost_investigator.backends import filters as f
from ghost_investigator.backends.opensearch import compile_lucene


@pytest.mark.parametrize('expr, expected', [
    (f.eq('event_identifier', 4624), 'event_identifier:4624'),
    (f.eq('data_type', 'windows:evtx:record'),
     'data_type:"windows:evtx:record"'),
    (f.eq('message', 'say "hi" \\ bye'), 'message:"say \\"hi\\" \\\\ bye"'),
    (f.eq('enabled', True), 'enabled:true'),
    (f.any_of('event_identifier', [4624, 4625, 4624]),
     'event_identifier:(4624 OR 4625)'),
    (f.any_of('username', ['bob']), 'username:"bob"'),
    (f.Range('timestamp', gte=1, lte=None), 'timestamp:[1 TO *]'),
    (f.Exists('xml_string'), '_exists_:xml_string'),
    (f.text('curl | sh'), '"curl | sh"'),
    (f.Prefix('filename', 'C:\\Windows\\'),
     'filename:C\\:\\\\Windows\\\\*'),
    (f.MatchAll(), '*'),
    (f.all_of(f.eq('a', 1), f.either(f.eq('b', 2), f.eq('c', 3))),
     'a:1 AND (b:2 OR c:3)'),
    (f.not_(f.all_of(f.eq('a', 1), f.eq('b', 2))), 'NOT (a:1 AND b:2)'),
])
def test_compile_lucene(expr, expected):
    assert compile_lucene(expr) == expected


def test_all_of_flattens_and_drops_none_and_match_all():
    expr = f.all_of(f.eq('a', 1), None, f.all_of(f.eq('b', 2)), f.MatchAll())
    assert expr == f.And((f.eq('a', 1), f.eq('b', 2)))
    assert f.all_of() == f.MatchAll()
    assert f.all_of(f.eq('a', 1)) == f.eq('a', 1)


def test_either_and_not_simplify():
    assert f.either(f.eq('a', 1), f.MatchAll()) == f.MatchAll()
    assert f.not_(f.not_(f.eq('a', 1))) == f.eq('a', 1)
    with pytest.raises(ValueError):
        f.either()
    with pytest.raises(ValueError):
        f.any_of('a', [])


def test_dict_round_trip():
    expr = f.all_of(
        f.any_of('event_identifier', [4624, 4625]),
        f.not_(f.text('SYSTEM', field='username')),
        f.Range('timestamp', gte=5), f.Exists('x'), f.Prefix('p', 'ab'),
    )
    assert f.from_dict(f.to_dict(expr)) == expr
    assert f.fields_of(expr) == {
        'event_identifier', 'username', 'timestamp', 'x', 'p'}


@pytest.mark.parametrize('bad', [
    {}, {'eq': {}, 'in': {}}, {'nope': {}}, {'eq': {'field': 'a'}},
])
def test_from_dict_rejects(bad):
    with pytest.raises(ValueError):
        f.from_dict(bad)


@pytest.mark.parametrize('expr, matches', [
    (f.eq('user', 'BOB'), True),
    (f.any_of('tags', ['x', 'y']), True),
    (f.Range('n', gte=3), False),
    (f.text('Logged'), True),
    (f.Exists('missing'), False),
    (f.not_(f.Prefix('user', 'al')), True),
])
def test_evaluate(expr, matches):
    event = {'user': 'bob', 'tags': ['y'], 'n': 2, 'msg': 'logged on'}
    assert f.evaluate(expr, event) is matches


def test_compiled_lucene_parses():
    from evals.engine import lucene  # pylint: disable=import-outside-toplevel
    for expr, _ in test_compile_lucene.pytestmark[0].args[1]:
        lucene.compile_query_string(compile_lucene(expr))
