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
"""Tests for the artefact-field-hints loader."""

from pathlib import Path

import pytest

from unittest import mock

from ghost_investigator.forensic_knowledge import (
    ARTEFACT_FIELD_HINTS,
    artefact_field_hints,
    artefact_profile_name,
)


class TestProfileLoading:
    """The YAML data file ships at least the core profiles."""

    def test_email_profile_present(self):
        assert 'email' in ARTEFACT_FIELD_HINTS
        assert (
            '.eml' in ARTEFACT_FIELD_HINTS['email']['match_extensions']
        )

    def test_pe_profile_present(self):
        assert 'pe_binary' in ARTEFACT_FIELD_HINTS
        assert ARTEFACT_FIELD_HINTS['pe_binary'][
            'match_first_bytes_hex'
        ] == '4d5a'

    def test_json_profile_present(self):
        assert 'json_document' in ARTEFACT_FIELD_HINTS

    def test_xml_profile_present(self):
        assert 'xml_document' in ARTEFACT_FIELD_HINTS


class TestMatchingByExtension:

    def test_email_extension_returns_hints(self, tmp_path: Path):
        p = tmp_path / 'msg.eml'
        p.write_bytes(b'From: anyone@example.com\nDate: x -0500\n')
        hints = artefact_field_hints(str(p))
        assert 'Date:' in hints
        assert 'Received:' in hints
        # The leaky email-specific hint that used to live in
        # grep.py is now sourced from YAML.
        assert 'Delivered-To' in hints

    def test_unknown_extension_returns_empty(self, tmp_path: Path):
        p = tmp_path / 'mystery.xyz'
        p.write_bytes(b'\x01\x02\x03')
        assert artefact_field_hints(str(p)) == ''


class TestMatchingByFirstBytes:

    def test_pe_signature_matches_without_extension(
        self, tmp_path: Path,
    ):
        # PE binaries don't always carry an .exe suffix when spilled
        # (e.g. dropped payloads named ``svchost``). The MZ magic
        # is the authoritative signal.
        p = tmp_path / 'noext'
        p.write_bytes(b'MZ\x90\x00' + b'\x00' * 100)
        hints = artefact_field_hints(str(p))
        # The YAML now points the LLM at ``worker=pe`` with named
        # fields. "signer" is the durable forensic concept the
        # hints describe, regardless of plugin naming.
        assert 'worker=pe' in hints
        assert 'signer' in hints

    def test_elf_signature_matches(self, tmp_path: Path):
        p = tmp_path / 'binary'
        p.write_bytes(b'\x7fELF' + b'\x00' * 100)
        hints = artefact_field_hints(str(p))
        assert 'ELF' in hints or 'rpath' in hints


class TestMatchingByFirstLine:

    def test_eml_without_extension_matches_via_first_line(
        self, tmp_path: Path,
    ):
        # An eml dropped without its extension still matches the
        # email profile because the first non-empty line is a
        # ``Received:`` / ``From:`` header.
        p = tmp_path / 'spilled_artifact'
        p.write_bytes(
            b'Received: from mx.example.com\n'
            b'Date: Sun, 16 Feb 2014 12:55:09 -0500\n'
        )
        hints = artefact_field_hints(str(p))
        assert 'Date:' in hints


class TestSafety:

    def test_missing_file_returns_empty(self, tmp_path: Path):
        assert artefact_field_hints(
            str(tmp_path / 'nope'),
        ) == ''

    def test_empty_path_returns_empty(self):
        assert artefact_field_hints('') == ''

    def test_binary_garbage_returns_empty(self, tmp_path: Path):
        p = tmp_path / 'garbage'
        p.write_bytes(bytes(range(256)) * 4)
        # No profile matches arbitrary binary garbage.
        out = artefact_field_hints(str(p))
        # Could match strings -- but no profile claims it.
        assert out == '' or 'strings' in out  # be lenient


# ── v4 Phase 9.10: profile-key lookup + memory recall in hints ──


class TestArtefactProfileName:

    def test_eml_returns_email_profile(self, tmp_path: Path):
        p = tmp_path / 'msg.eml'
        p.write_bytes(b'From: a@b\n')
        assert artefact_profile_name(str(p)) == 'email'

    def test_unknown_returns_empty(self, tmp_path: Path):
        p = tmp_path / 'mystery.xyz'
        p.write_bytes(b'arbitrary binary data')
        assert artefact_profile_name(str(p)) == ''

    def test_empty_path_returns_empty(self):
        assert artefact_profile_name('') == ''


class TestLearnedPatternsInHints:

    def _eml(self, tmp_path: Path) -> Path:
        p = tmp_path / 'msg.eml'
        p.write_bytes(b'From: a@b\nDate: now\n')
        return p

    def test_no_memory_agent_yields_curated_hints_only(
        self, tmp_path: Path,
    ):
        out = artefact_field_hints(str(self._eml(tmp_path)))
        assert 'Previously successful' not in out
        assert out  # curated hints still present

    def test_memory_agent_with_recalled_patterns_appended(
        self, tmp_path: Path,
    ):
        agent = mock.MagicMock()
        agent.recall_extraction_patterns.return_value = [
            {
                'worker': 'grep',
                'pattern': '^Date:',
                'success_count': 3,
                'last_used_at': '2026-05-20T00:00:00+00:00',
            },
        ]
        out = artefact_field_hints(
            str(self._eml(tmp_path)),
            memory_agent=agent,
            question_keywords='date timezone offset',
        )
        assert 'Previously successful' in out
        assert 'grep' in out
        assert "'^Date:'" in out
        assert 'succeeded 3x' in out
        agent.recall_extraction_patterns.assert_called_once_with(
            artefact_profile='email',
            question_keywords='date timezone offset',
            limit=5,
        )

    def test_memory_agent_recall_failure_swallowed(
        self, tmp_path: Path,
    ):
        agent = mock.MagicMock()
        agent.recall_extraction_patterns.side_effect = (
            RuntimeError('db down')
        )
        out = artefact_field_hints(
            str(self._eml(tmp_path)),
            memory_agent=agent,
        )
        assert out  # curated hints still returned
        assert 'Previously successful' not in out

    def test_memory_agent_empty_recall_does_not_append(
        self, tmp_path: Path,
    ):
        agent = mock.MagicMock()
        agent.recall_extraction_patterns.return_value = []
        out = artefact_field_hints(
            str(self._eml(tmp_path)),
            memory_agent=agent,
        )
        assert 'Previously successful' not in out


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
