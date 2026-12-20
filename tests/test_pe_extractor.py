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
"""Tests for the PE extractor plugin (v4 Phase 9.1).

Coverage strategy:
- ``applies_to`` exercised against synthetic byte sequences.
- The signer-subject regex tested against synthetic PKCS7-like
  blobs (no real cert needed -- the regex is a printable-ASCII
  scan).
- ``extract`` dispatch + error handling tested by mocking
  ``pefile.PE``; the actual pefile parsing of a real PE is exercised
  at Phase 9.12 (live verification).
"""

from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import pytest

from ghost_investigator.tools.extractors import pe_extractor
from ghost_investigator.tools.extractors.pe_extractor import (
    PeExtractor,
    _SIGNER_SUBJECT_RE,
)


def _write(tmp_path: Path, name: str, data: bytes) -> str:
    p = tmp_path / name
    p.write_bytes(data)
    return str(p)


# ── applies_to ───────────────────────────────────────────────


class TestAppliesTo:

    @pytest.fixture
    def ext(self):
        return PeExtractor()

    def test_empty_file_rejected(self, ext, tmp_path):
        path = _write(tmp_path, 'empty.bin', b'')
        assert ext.applies_to(path) is False

    def test_non_mz_rejected(self, ext, tmp_path):
        path = _write(tmp_path, 'elf.bin', b'\x7fELF' + b'\x00' * 100)
        assert ext.applies_to(path) is False

    def test_mz_without_pe_signature_rejected(self, ext, tmp_path):
        # MZ + e_lfanew pointing into the probe to a NON-PE marker.
        head = bytearray(b'\x00' * 0x100)
        head[0:2] = b'MZ'
        # e_lfanew at 0x3c -> 0x80 (within the 1 KiB probe).
        head[0x3c:0x40] = (0x80).to_bytes(4, 'little')
        # Put a non-PE marker at 0x80.
        head[0x80:0x84] = b'XYZW'
        path = _write(tmp_path, 'fake.bin', bytes(head))
        assert ext.applies_to(path) is False

    def test_mz_with_pe_signature_accepted(self, ext, tmp_path):
        head = bytearray(b'\x00' * 0x100)
        head[0:2] = b'MZ'
        head[0x3c:0x40] = (0x80).to_bytes(4, 'little')
        head[0x80:0x84] = b'PE\x00\x00'
        path = _write(tmp_path, 'minimal.bin', bytes(head))
        assert ext.applies_to(path) is True

    def test_mz_with_e_lfanew_beyond_probe_accepted(
        self, ext, tmp_path,
    ):
        # If the header is beyond the 1 KiB probe we trust ``MZ`` and
        # let pefile decide later.
        head = bytearray(b'\x00' * 0x100)
        head[0:2] = b'MZ'
        head[0x3c:0x40] = (0x10_0000).to_bytes(4, 'little')
        path = _write(tmp_path, 'big_lfanew.bin', bytes(head))
        assert ext.applies_to(path) is True

    def test_unreadable_path_rejected(self, ext, tmp_path):
        # Path that does not exist returns False without raising.
        assert ext.applies_to(
            str(tmp_path / 'nope.bin'),
        ) is False


# ── signer subject regex ─────────────────────────────────────


class TestSignerSubjectRegex:

    def test_matches_cn_rdn(self):
        blob = b'\x00garbage\x00CN=Example Vendor Inc.\x00more'
        matches = _SIGNER_SUBJECT_RE.findall(blob)
        assert matches
        assert b'CN=Example Vendor Inc.' in matches

    def test_matches_o_rdn(self):
        blob = b'\x00\x00O=Acme Corp\x00\x00C=US\x00'
        matches = _SIGNER_SUBJECT_RE.findall(blob)
        assert b'O=Acme Corp' in matches
        assert b'C=US' in matches

    def test_no_match_in_pure_binary(self):
        blob = b'\xde\xad\xbe\xef' * 64
        assert _SIGNER_SUBJECT_RE.findall(blob) == []


# ── extract dispatch + error handling ────────────────────────


class TestExtractDispatch:

    @pytest.fixture
    def ext(self):
        return PeExtractor()

    @pytest.fixture
    def fake_pe_file(self, tmp_path):
        # Bytes that pass applies_to but won't actually parse: tests
        # mock pefile.PE to control behaviour.
        head = bytearray(b'\x00' * 0x100)
        head[0:2] = b'MZ'
        head[0x3c:0x40] = (0x80).to_bytes(4, 'little')
        head[0x80:0x84] = b'PE\x00\x00'
        return _write(tmp_path, 'fake.exe', bytes(head))

    def test_empty_pattern_returns_empty(self, ext, fake_pe_file):
        assert ext.extract(
            local_path=fake_pe_file,
            pattern='',
            params={},
            max_output_chars=600,
        ) == ''

    def test_unknown_field_returns_empty(self, ext, fake_pe_file):
        # pefile.PE constructor mocked to return a stub so dispatch
        # is what we actually test.
        fake_pe = mock.MagicMock()
        with mock.patch(
            'pefile.PE', return_value=fake_pe,
        ):
            out = ext.extract(
                local_path=fake_pe_file,
                pattern='not_a_field',
                params={},
                max_output_chars=600,
            )
        assert out == ''

    def test_pefile_parse_failure_returns_empty(
        self, ext, fake_pe_file,
    ):
        import pefile

        with mock.patch(
            'pefile.PE',
            side_effect=pefile.PEFormatError('bogus'),
        ):
            out = ext.extract(
                local_path=fake_pe_file,
                pattern='timestamp',
                params={},
                max_output_chars=600,
            )
        assert out == ''

    def test_timestamp_returns_iso_8601(self, ext, fake_pe_file):
        # Stub the PE object with a known TimeDateStamp.
        fake_pe = mock.MagicMock()
        fake_pe.FILE_HEADER.TimeDateStamp = 1_700_000_000  # 2023-11-14
        with mock.patch(
            'pefile.PE', return_value=fake_pe,
        ):
            out = ext.extract(
                local_path=fake_pe_file,
                pattern='timestamp',
                params={},
                max_output_chars=600,
            )
        assert out.startswith('2023-11-14')
        assert '+00:00' in out

    def test_timestamp_zero_returns_epoch_iso(self, ext, fake_pe_file):
        fake_pe = mock.MagicMock()
        fake_pe.FILE_HEADER.TimeDateStamp = 0
        with mock.patch(
            'pefile.PE', return_value=fake_pe,
        ):
            out = ext.extract(
                local_path=fake_pe_file,
                pattern='timestamp',
                params={},
                max_output_chars=600,
            )
        assert out.startswith('1970-01-01')

    def test_sections_renders_table(self, ext, fake_pe_file):
        section = mock.MagicMock()
        section.Name = b'.text\x00\x00\x00'
        section.Misc_VirtualSize = 0x1234
        section.SizeOfRawData = 0x1000
        section.get_entropy.return_value = 6.42
        fake_pe = mock.MagicMock()
        fake_pe.sections = [section]
        with mock.patch(
            'pefile.PE', return_value=fake_pe,
        ):
            out = ext.extract(
                local_path=fake_pe_file,
                pattern='sections',
                params={},
                max_output_chars=600,
            )
        assert 'name=.text' in out
        assert 'vsize=4660' in out  # 0x1234
        assert 'entropy=6.42' in out

    def test_imports_renders_dll_bang_symbol(self, ext, fake_pe_file):
        imp = mock.MagicMock()
        imp.name = b'CreateFileW'
        imp.ordinal = 0
        module = mock.MagicMock()
        module.dll = b'kernel32.dll'
        module.imports = [imp]
        fake_pe = mock.MagicMock()
        fake_pe.DIRECTORY_ENTRY_IMPORT = [module]
        with mock.patch(
            'pefile.PE', return_value=fake_pe,
        ):
            out = ext.extract(
                local_path=fake_pe_file,
                pattern='imports',
                params={},
                max_output_chars=600,
            )
        assert 'kernel32.dll!CreateFileW' in out

    def test_imports_handles_ordinal_only(self, ext, fake_pe_file):
        imp = mock.MagicMock()
        imp.name = None
        imp.ordinal = 42
        module = mock.MagicMock()
        module.dll = b'mssetup.dll'
        module.imports = [imp]
        fake_pe = mock.MagicMock()
        fake_pe.DIRECTORY_ENTRY_IMPORT = [module]
        with mock.patch(
            'pefile.PE', return_value=fake_pe,
        ):
            out = ext.extract(
                local_path=fake_pe_file,
                pattern='imports',
                params={},
                max_output_chars=600,
            )
        assert 'mssetup.dll!ord_42' in out


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
