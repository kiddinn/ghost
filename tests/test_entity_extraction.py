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
"""Tests for entity_extraction."""

import sys
from pathlib import Path

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ghost_investigator.entity_extraction import (  # noqa: E402
    extract_entities_from_finding,
    merge_entity_refs,
    populate_identity_from_finding,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    EntityRef,
    FindingStatus,
)
from ghost_investigator.sigs.validation import (  # noqa: E402
    SubQuestionFinding,
)


def _finding(
    summary: str,
    question: str = 'What happened?',
    status: FindingStatus = FindingStatus.ANSWERED,
) -> SubQuestionFinding:
    return SubQuestionFinding(
        sub_question=question,
        status=status,
        evidence_summary=summary,
        confidence=0.8,
    )


class TestExtractEntities:

    def test_extracts_domain_user(self):
        f = _finding('User CORP\\JDoe logged on at 09:00.')
        refs = extract_entities_from_finding(f, 0)
        users = [r for r in refs if r.entity_type == 'user']
        assert len(users) == 1
        assert users[0].canonical == 'jdoe'
        assert users[0].raw == 'CORP\\JDoe'

    def test_extracts_ipv4(self):
        f = _finding('Connection from 192.168.1.55.')
        refs = extract_entities_from_finding(f, 2)
        ips = [r for r in refs if r.entity_type == 'ip']
        assert len(ips) == 1
        assert ips[0].canonical == '192.168.1.55'
        assert ips[0].first_finding_index == 2

    def test_drops_loopback(self):
        f = _finding('Loopback 127.0.0.1 seen.')
        refs = extract_entities_from_finding(f, 0)
        assert [r for r in refs if r.entity_type == 'ip'] == []

    def test_sid_merged_as_alias_when_single_user(self):
        f = _finding(
            'TargetUserName=CORP\\JDoe '
            'TargetUserSid=S-1-5-21-1-2-3-1104 '
            'LogonType=3'
        )
        refs = extract_entities_from_finding(f, 0)
        users = [r for r in refs if r.entity_type == 'user']
        assert len(users) == 1
        assert users[0].canonical == 'jdoe'
        assert 'S-1-5-21-1-2-3-1104' in users[0].aliases

    def test_cited_event_ref_is_not_a_user(self):
        f = _finding(
            'CORP\\JDoe logged on.\n\nCited events:\n'
            '[eval-index/3db3c967f388ec605cbe] 2026-04-10 message=\n'
            '> Logon S-1-5-21-1-2-3-1104'
        )
        refs = extract_entities_from_finding(f, 0)
        users = [r for r in refs if r.entity_type == 'user']
        assert [u.canonical for u in users] == ['jdoe']
        assert 'S-1-5-21-1-2-3-1104' in users[0].aliases

    def test_sid_surfaced_alone_when_no_user(self):
        f = _finding('Unresolved SID S-1-5-21-9-9-9-500.')
        refs = extract_entities_from_finding(f, 0)
        users = [r for r in refs if r.entity_type == 'user']
        assert len(users) == 1
        assert users[0].canonical == 'S-1-5-21-9-9-9-500'

    def test_skips_reserved_usernames(self):
        f = _finding(
            'NT AUTHORITY\\SYSTEM '
            'performed kernel action.'
        )
        refs = extract_entities_from_finding(f, 0)
        users = [r for r in refs if r.entity_type == 'user']
        assert users == []

    def test_unanswered_finding_produces_nothing(self):
        f = _finding(
            'nothing', status=FindingStatus.UNANSWERED,
        )
        assert extract_entities_from_finding(f, 0) == []

    def test_extracts_email(self):
        f = _finding('Phishing sent from Alice@Corp.Com.')
        refs = extract_entities_from_finding(f, 0)
        emails = [
            r for r in refs if r.entity_type == 'email'
        ]
        assert len(emails) == 1
        assert emails[0].canonical == 'alice@corp.com'

    def test_multiple_users_sid_not_attached(self):
        f = _finding(
            'Logons: CORP\\alice, CORP\\bob '
            'and one SID S-1-5-21-1-2-3-1104.'
        )
        refs = extract_entities_from_finding(f, 0)
        users = [r for r in refs if r.entity_type == 'user']
        assert len(users) == 3
        canonicals = {u.canonical for u in users}
        assert 'alice' in canonicals
        assert 'bob' in canonicals
        assert 'S-1-5-21-1-2-3-1104' in canonicals


class TestMergeEntityRefs:

    def test_merge_adds_new(self):
        existing = [
            EntityRef(
                entity_type='user',
                canonical='alice',
                raw='alice',
            ),
        ]
        incoming = [
            EntityRef(
                entity_type='ip',
                canonical='1.2.3.4',
                raw='1.2.3.4',
            ),
        ]
        merged = merge_entity_refs(existing, incoming)
        assert len(merged) == 2

    def test_merge_dedupes_by_canonical(self):
        existing = [
            EntityRef(
                entity_type='user',
                canonical='alice',
                raw='alice',
            ),
        ]
        incoming = [
            EntityRef(
                entity_type='user',
                canonical='alice',
                raw='CORP\\Alice',
            ),
        ]
        merged = merge_entity_refs(existing, incoming)
        assert len(merged) == 1
        assert 'CORP\\Alice' in merged[0].aliases

    def test_merge_preserves_first_finding_index(self):
        existing = [
            EntityRef(
                entity_type='user',
                canonical='alice',
                raw='alice',
                first_finding_index=2,
            ),
        ]
        incoming = [
            EntityRef(
                entity_type='user',
                canonical='alice',
                raw='alice',
                first_finding_index=7,
            ),
        ]
        merged = merge_entity_refs(existing, incoming)
        assert merged[0].first_finding_index == 2

    def test_merge_does_not_mutate_inputs(self):
        existing = [
            EntityRef(
                entity_type='user',
                canonical='alice',
                raw='alice',
            ),
        ]
        incoming = [
            EntityRef(
                entity_type='user',
                canonical='alice',
                raw='CORP\\Alice',
            ),
        ]
        merge_entity_refs(existing, incoming)
        assert existing[0].aliases == []
        assert incoming[0].raw == 'CORP\\Alice'


class _FakeState:

    def __init__(self):
        self.findings = []
        self.entities_discovered = []


class TestPopulateIdentityFromFinding:

    def test_adds_entities(self):
        state = _FakeState()
        state.findings.append(
            _finding(
                'CORP\\jdoe '
                '(S-1-5-21-1-2-3-1104) from 10.0.0.5.'
            )
        )
        added = populate_identity_from_finding(state, 0)
        assert added == 2
        canonicals = {
            (r.entity_type, r.canonical)
            for r in state.entities_discovered
        }
        assert ('user', 'jdoe') in canonicals
        assert ('ip', '10.0.0.5') in canonicals

    def test_subsequent_finding_merges_alias(self):
        state = _FakeState()
        state.findings.append(
            _finding('CORP\\jdoe connected.')
        )
        populate_identity_from_finding(state, 0)
        state.findings.append(
            _finding(
                'User CORP\\jdoe later paired with SID '
                'S-1-5-21-1-2-3-1104 in auth log.'
            )
        )
        added = populate_identity_from_finding(state, 1)
        assert added == 0
        assert len(state.entities_discovered) == 1
        user = state.entities_discovered[0]
        assert user.canonical == 'jdoe'
        assert 'S-1-5-21-1-2-3-1104' in user.aliases

    def test_out_of_range_is_safe(self):
        state = _FakeState()
        assert populate_identity_from_finding(state, 0) == 0


if __name__ == '__main__':
    sys.exit(pytest.main([__file__, '-v']))
