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
"""Unit tests for deterministic canonicalization rules."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from unittest import mock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search'
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch'
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config'
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config
)

from ghost_investigator.identity import (  # noqa: E402
    canonicalize,
    canonicalize_domain,
    canonicalize_email,
    canonicalize_host,
    canonicalize_ip,
    canonicalize_user,
    is_sid,
    merge_host_aliases,
)


class TestUserCanonicalization:

    def test_domain_prefix_stripped(self):
        assert canonicalize_user('CORP\\jdoe') == 'jdoe'
        assert canonicalize_user('CORP/jdoe') == 'jdoe'

    def test_case_insensitive(self):
        assert canonicalize_user('JDoe') == 'jdoe'
        assert (
            canonicalize_user('CORP\\JDOE')
            == 'jdoe'
        )

    def test_sid_preserved(self):
        sid = 'S-1-5-21-3623811015-3361044348-30300820-1104'
        assert canonicalize_user(sid) == sid
        assert canonicalize_user(sid.lower()) == sid

    def test_email_form_uses_local_part(self):
        assert (
            canonicalize_user('jdoe@corp.tld') == 'jdoe'
        )

    def test_empty_safe(self):
        assert canonicalize_user('') == ''
        assert canonicalize_user('   ') == ''

    def test_is_sid_recogniser(self):
        assert is_sid('S-1-5-18') is True
        assert is_sid('s-1-5-21-1-2-3-4') is True
        assert is_sid('jdoe') is False
        assert is_sid('') is False


class TestIpCanonicalization:

    def test_ipv6_mapped_collapses_to_ipv4(self):
        assert (
            canonicalize_ip('::ffff:10.0.1.42')
            == '10.0.1.42'
        )

    def test_ipv4_preserved(self):
        assert (
            canonicalize_ip('10.0.1.42') == '10.0.1.42'
        )

    def test_ipv6_compressed_lowercased(self):
        result = canonicalize_ip(
            '2001:0DB8:0000:0000:0000:0000:0000:0001',
        )
        assert result == '2001:db8::1'

    def test_invalid_returns_trimmed_lowercase(self):
        assert (
            canonicalize_ip(' NOT-AN-IP ')
            == 'not-an-ip'
        )


class TestHostCanonicalization:

    def test_lowercased_and_trailing_dot_stripped(self):
        assert (
            canonicalize_host('WEB-01.CORP.TLD.')
            == 'web-01.corp.tld'
        )

    def test_merge_prefers_fqdn(self):
        assert merge_host_aliases(
            'WEB-01', 'web-01.corp.tld',
        ) == 'web-01.corp.tld'
        assert merge_host_aliases(
            'web-01.corp.tld', 'WEB-01',
        ) == 'web-01.corp.tld'

    def test_merge_two_short_names_is_deterministic(self):
        assert merge_host_aliases(
            'web-02', 'web-01',
        ) == 'web-01'

    def test_merge_handles_empty(self):
        assert merge_host_aliases('', 'web-01') == 'web-01'
        assert merge_host_aliases('web-01', '') == 'web-01'


class TestEmailAndDomain:

    def test_email_lowercased(self):
        assert (
            canonicalize_email('Jane.Doe@Corp.TLD')
            == 'jane.doe@corp.tld'
        )

    def test_domain_trailing_dot_stripped(self):
        assert (
            canonicalize_domain('Corp.TLD.')
            == 'corp.tld'
        )


class TestDispatch:

    def test_known_types_dispatch(self):
        assert canonicalize('user', 'CORP\\Jane') == 'jane'
        assert canonicalize(
            'hostname', 'WEB-01',
        ) == 'web-01'
        assert canonicalize(
            'IP', '::ffff:10.0.1.42',
        ) == '10.0.1.42'
        assert canonicalize(
            'Email', 'A@B.TLD',
        ) == 'a@b.tld'

    def test_unknown_type_falls_back_to_lowercase(self):
        assert (
            canonicalize('Process', 'Powershell.exe')
            == 'powershell.exe'
        )
