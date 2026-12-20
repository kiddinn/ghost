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
"""Tests for the repair of LLM-written TSQ."""

import pytest

from ghost_investigator.backends.timesketch import dialect
from ghost_investigator.backends.timesketch import hygiene
from ghost_investigator.sigs.common_models import EntityRef, QueryType
from ghost_investigator.sigs.query import (
    AggregationRequest,
    FieldInfo,
    QuerySpec,
    SchemaSummary,
)

SANITIZED = [
    # Runs, but matches only a message that is exactly the word.
    ('message:mimikatz', '"message":*mimikatz*'),
    ('message:"net user" AND data_type:"windows:evtx:record"',
     '"message":/net user/i AND "data_type":"windows:evtx:record"'),
    ('command_line:"powershell -enc"', '"command_line":/powershell -enc/i'),
    # Runs, but means message:*net AND user*.
    ('message:*net user* AND user:alice',
     '"message":/net user/i AND "user":alice'),
    # || would start a pipe stage.
    ('a && b || c | top 5 x', 'a AND b OR c | top 5 x'),
    ('message:"a||b" || x', '"message":/a\\|\\|b/i OR x'),
    ('_exists_:src_ip', '"src_ip":*'),
    ('foo~2 "x y"~3 bar^2', 'foo "x y" bar'),
    # Field names quoted; keywords, drive letters and exact forms kept.
    ('-host:dc01 NOT message:=exact', '-"host":dc01 NOT "message":=exact'),
    ('size:[10 TO *] after:2026-01-01 tag:x',
     '"size":[10 TO *] after:2026-01-01 tag:x'),
    ('C:\\Windows\\cmd.exe', 'C:\\Windows\\cmd.exe'),
    ('"already":"quoted" AND message:*x*',
     '"already":"quoted" AND "message":*x*'),
    ('message:/re gex/i | top 5 user', '"message":/re gex/i | top 5 user'),
    ('event_identifier:(4624 OR 4625)', '"event_identifier":(4624 OR 4625)'),
]


@pytest.mark.parametrize('query,expected', SANITIZED)
def test_sanitize(query, expected):
    assert hygiene.sanitize(query) == expected


def test_sanitize_is_idempotent():
    for _, expected in SANITIZED:
        assert hygiene.sanitize(expected) == expected


@pytest.mark.parametrize('query,expected', [
    ('AND a OR', 'a'),
    ('(a OR (b', '(a OR (b))'),
    ('a) OR b', 'a OR b'),
    ('a AND AND b', 'a AND b'),
    ('( ) AND x', 'x'),
    ('AND', '*'),
    ('( OR a) AND (b AND )', '(a) AND (b)'),
    ('"( OR a)" AND x', '"( OR a)" AND x'),
])
def test_balance(query, expected):
    assert hygiene.balance(query) == expected


@pytest.mark.parametrize('query,expected,dropped', [
    ('Username:bob', '"username":bob', []),
    ('usr:alice AND message:*x*', 'message:*x*', ['usr']),
    ('NOT parser:(a OR b) AND user:bob', 'user:bob', ['parser']),
    ('source_short:[1 TO 2] OR host:x', 'host:x', ['source_short']),
    ('C:\\Windows\\cmd.exe', 'C:\\Windows\\cmd.exe', []),
    ('tag:x AND after:2026-01-01', 'tag:x AND after:2026-01-01', []),
])
def test_fix_fields(query, expected, dropped):
    assert hygiene.fix_fields(query, {'user', 'host', 'username'}) == (
        expected, dropped)


def _schema(*names):
    return SchemaSummary(
        total_events=1, description='', data_sources=[],
        key_fields=[FieldInfo(name=n, field_type='text') for n in names],
    )


class TestRepair:

    def test_repair_sanitizes_balances_and_checks_fields(self):
        spec = QuerySpec(
            query_type=QueryType.SEARCH, return_fields=[], rationale='r',
            query_string='AND message:mimikatz && (usr:x OR user:alice',
        )
        fixed = dialect.TsqDialect().repair(spec, _schema('user'))
        assert fixed.query_string == '"message":*mimikatz* AND ("user":alice)'

    def test_aggregation_without_field_becomes_search(self):
        spec = QuerySpec(
            query_type=QueryType.TERMS_AGGREGATION, return_fields=[],
            rationale='r', aggregation=AggregationRequest(fields=[]),
        )
        fixed = dialect.TsqDialect().repair(spec)
        assert fixed.query_type == QueryType.SEARCH
        assert fixed.query_string == '*'

    def test_aggregation_on_search_is_dropped(self):
        spec = QuerySpec(
            query_type=QueryType.SEARCH, return_fields=[], rationale='r',
            query_string='x', aggregation=AggregationRequest(fields=['a']),
        )
        assert dialect.TsqDialect().repair(spec).aggregation is None


def test_expand_aliases():
    ref = EntityRef(entity_type='user', canonical='jdoe',
                    aliases=['CORP\\jdoe'])
    out = dialect.TsqDialect().expand_aliases('"user":"jdoe"', [ref])
    assert out == '"user":("jdoe" OR "CORP\\\\jdoe")'
