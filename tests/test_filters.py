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
"""``FilterExpr`` construction, serialisation and evaluation.

TSQ compilation is tested in ``test_tsq_dialect.py``.
"""

import pytest

from ghost_investigator.backends import filters as f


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
