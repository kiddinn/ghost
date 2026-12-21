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
"""Tests for the TSQ dialect.

The compiled forms here were checked against upstream's own TSQ parser
and SQL compiler (github.com/timesketch/timesketch@f85e7f7); see
``test_tsq_upstream.py`` to re-run that check.
"""

import pytest

from ghost_investigator.backends import base
from ghost_investigator.backends import filters as f
from ghost_investigator.backends.timesketch import dialect as tsq

COMPILED = [
    (f.MatchAll(), '*'),
    # Tags are annotations (the tag: keyword), not attributes.
    (f.eq('tag', 'ai-inv-crucial'), 'tag:"ai-inv-crucial"'),
    (f.any_of('label', ['x', '__ts_star']), '(tag:"x" OR is:starred)'),
    (f.eq('data_type', 'windows:evtx:record'),
     '"data_type":"windows:evtx:record"'),
    (f.eq('event_identifier', 4624), '"event_identifier":4624'),
    (f.eq('flag', True), '"flag":true'),
    (f.any_of('event_identifier', [4624, 4625]),
     '"event_identifier":(4624 OR 4625)'),
    (f.Range('size', 10, None), '"size":[10 TO *]'),
    (f.Range('datetime', '2026-01-01', '2026-01-02'),
     '"datetime":["2026-01-01" TO "2026-01-02"]'),
    (f.Exists('src_ip'), '"src_ip":*'),
    (f.text('mimikatz', 'message'), '"message":*mimikatz*'),
    (f.text('net user /add', 'message'), '"message":/net user \\/add/i'),
    (f.text('a*b?', 'message'), '"message":/a\\*b\\?/i'),
    (f.text('two words'), '"two words"'),
    (f.text('say "hi"'), '"say \\"hi\\""'),
    (f.Prefix('host', 'dc0'), '"host":dc0*'),
    (f.Prefix('path', 'C:\\Windows'), '"path":/^C:\\\\Windows/i'),
    (f.eq('User Name', 'alice'), '"User Name":"alice"'),
    (f.not_(f.eq('username', 'SYSTEM')), 'NOT "username":"SYSTEM"'),
    (f.all_of(f.eq('a', 'x'), f.either(f.eq('b', 'y'), f.Exists('c'))),
     '"a":"x" AND ("b":"y" OR "c":*)'),
    (f.not_(f.either(f.eq('a', 'x'), f.Exists('c'))),
     'NOT ("a":"x" OR "c":*)'),
]


@pytest.mark.parametrize('expr,expected', COMPILED)
def test_compile(expr, expected):
    assert tsq.compile_tsq(expr) == expected


def test_compile_rejects_other_objects():
    with pytest.raises(TypeError):
        tsq.compile_tsq('data_type:x')


class TestWindows:

    def test_window_wraps_search_and_keeps_pipes(self):
        window = base.TimeWindow('2026-01-01T00:00:00', None)
        assert tsq.with_window('a OR b | top 5 user', window) == (
            '(a OR b) AND datetime:["2026-01-01T00:00:00" TO *] '
            '| top 5 user')

    def test_window_alone(self):
        window = base.TimeWindow(None, '2026-01-02')
        assert tsq.with_window('', window) == 'datetime:[* TO "2026-01-02"]'
        assert tsq.with_window('x', None) == 'x'

    def test_pipe_inside_quotes_is_not_a_stage(self):
        assert tsq.split_pipes('"a|b" | top 3 x') == ('"a|b"', '| top 3 x')


class TestScan:

    def test_fields(self):
        query = ('"data_type":"fs:stat" AND user:alice* AND NOT host:dc01 '
                 '-"User Name":x after:2026-01-01 svchost | top 5 other')
        assert tsq.fields_in(query) == ['data_type', 'user', 'host',
                                        'User Name']

    def test_escaped_colon_is_not_a_field(self):
        assert tsq.fields_in(r'NTFS\:\Windows') == []

    def test_data_types(self):
        query = ('data_type:"windows:evtx:record" OR '
                 '"data_type":("fs:stat" OR "shell:zsh:history") '
                 'OR data_type:syslog\\:line')
        assert tsq.data_types_in(query) == [
            'windows:evtx:record', 'fs:stat', 'shell:zsh:history',
            'syslog:line']

    def test_regex_value_is_one_token(self):
        tokens = tsq.scan('message:/a (b) "c"/i AND x')
        assert [t.kind for t in tokens] == ['word', 'regex', 'word', 'word']


class TestValidate:

    @pytest.mark.parametrize('query', [
        'a AND (b OR c)', '"x)":1', 'message:/(/i', '* | top 5 x',
    ])
    def test_valid(self, query):
        assert tsq.validate(query) == []

    @pytest.mark.parametrize('query,problem', [
        ('user:"alice', 'Missing closing quote at character 6.'),
        ('(a OR b', 'Missing closing parenthesis.'),
        ('a OR b)', 'Unmatched ")" at character 7.'),
        ('message:/abc', "Missing closing '/' in regular expression"),
    ])
    def test_problems(self, query, problem):
        assert any(p.startswith(problem) for p in tsq.validate(query))

    def test_preflight(self):
        class Spec:
            query_string = '(a'
        result = tsq.TsqDialect().preflight(Spec())
        assert not result.passed
        assert result.stage == 'syntax'


def test_normalize_ignores_spacing_and_keyword_case():
    assert tsq.normalize('a  and ( b or  c )') == tsq.normalize(
        'a AND (b OR c)')
    assert tsq.normalize('"a  b"') != tsq.normalize('"a b"')


def test_reference_mentions_the_traps():
    text = tsq.TsqDialect().reference()
    assert 'message:*mimikatz*' in text
    assert 'Quote field names' in text
