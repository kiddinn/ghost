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
"""End-to-end tests for ``extract_from_artifact`` (Phase 8.2).

These tests drive the public dispatcher in
``ghost_investigator.tools.openrelik_tools``. They exercise
each registered plugin through the same entry point a real
extraction step would use. Per-plugin behavioural tests live next
to each plugin under ``tests/extractors/``.
"""

from pathlib import Path

import pytest

from ghost_investigator.tools import extractors as _extractors  # noqa: F401 -- side-effect import populates the registry
from ghost_investigator.tools.openrelik_tools import (
    extract_from_artifact,
)


_EML_HEADERS = b"""\
Received: from mail.example.com (mail.example.com. [10.0.0.1])
        by mx.google.com with ESMTPS id abc123
        for <jimmy.wilson@example.com>;
        Sun, 16 Feb 2014 09:55:13 -0800 (PST)
Return-Path: <alerts@bank.example>
Date: Sun, 16 Feb 2014 12:55:09 -0500
From: "Bank Alerts" <alerts@bank.example>
To: jimmy.wilson@example.com
Subject: Statement available
"""


@pytest.fixture
def eml_path(tmp_path: Path) -> str:
    p = tmp_path / '447018D5-00000006.eml'
    p.write_bytes(_EML_HEADERS)
    return str(p)


@pytest.fixture
def json_path(tmp_path: Path) -> str:
    p = tmp_path / 'event.json'
    p.write_text(
        '{"user": {"name": "alice", "id": 42}, '
        '"events": [{"ts": "2024-01-01"}, {"ts": "2024-01-02"}]}'
    )
    return str(p)


@pytest.fixture
def xml_path(tmp_path: Path) -> str:
    p = tmp_path / 'manifest.xml'
    p.write_text(
        '<?xml version="1.0"?>\n'
        '<root>\n'
        '  <user id="42">alice</user>\n'
        '  <user id="43">bob</user>\n'
        '</root>'
    )
    return str(p)


@pytest.fixture
def binary_path(tmp_path: Path) -> str:
    p = tmp_path / 'opaque.bin'
    p.write_bytes(
        b'\x00\x01\x02' * 20
        + b'EMBEDDED_SECRET_TOKEN_ABC123'
        + b'\xff\xfe\xfd' * 20
        + b'AnotherReadableString'
    )
    return str(p)


class TestUnknownWorker:

    def test_unknown_worker_returns_empty(self, eml_path):
        # Workers outside the registry are refused at the dispatcher.
        out = extract_from_artifact(
            local_path=eml_path,
            worker='image_export',
            params={'pattern': '.'},
        )
        assert out == ''


class TestGrep:

    def test_anchored_header_match(self, eml_path):
        out = extract_from_artifact(
            local_path=eml_path,
            worker='grep',
            params={'pattern': '^Date:'},
        )
        assert 'Date:' in out
        assert '-0500' in out
        assert '-0800' not in out  # Received-line, not Date-line

    def test_case_insensitive(self, eml_path):
        out = extract_from_artifact(
            local_path=eml_path,
            worker='grep',
            params={
                'pattern': '^date:',
                'case_insensitive': True,
            },
        )
        assert 'Date:' in out

    def test_no_match_returns_empty(self, eml_path):
        out = extract_from_artifact(
            local_path=eml_path,
            worker='grep',
            params={'pattern': '^X-Spam-Score:'},
        )
        assert out == ''


class TestStrings:

    def test_finds_embedded_token(self, binary_path):
        out = extract_from_artifact(
            local_path=binary_path,
            worker='strings',
            params={'pattern': 'EMBEDDED_SECRET'},
        )
        assert 'EMBEDDED_SECRET_TOKEN_ABC123' in out


class TestJson:

    def test_simple_dotted_path(self, json_path):
        out = extract_from_artifact(
            local_path=json_path,
            worker='json',
            params={'pattern': 'user.name'},
        )
        assert out == 'alice'

    def test_array_index(self, json_path):
        out = extract_from_artifact(
            local_path=json_path,
            worker='json',
            params={'pattern': 'events[1].ts'},
        )
        assert out == '2024-01-02'

    def test_missing_path_returns_empty(self, json_path):
        out = extract_from_artifact(
            local_path=json_path,
            worker='json',
            params={'pattern': 'user.nonexistent'},
        )
        assert out == ''


class TestXml:

    def test_element_text(self, xml_path):
        out = extract_from_artifact(
            local_path=xml_path,
            worker='xml',
            params={'pattern': '//user'},
        )
        assert 'alice' in out
        assert 'bob' in out

    def test_attribute_value(self, xml_path):
        out = extract_from_artifact(
            local_path=xml_path,
            worker='xml',
            params={'pattern': '//user/@id'},
        )
        assert '42' in out
        assert '43' in out


class TestNoLocalPath:

    def test_empty_path_returns_empty(self):
        out = extract_from_artifact(
            local_path='', worker='grep',
            params={'pattern': '.'},
        )
        assert out == ''


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
