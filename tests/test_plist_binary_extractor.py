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
"""Tests for the plist binary extractor plugin (v4 Phase 9.3)."""

import datetime
import plistlib
from pathlib import Path

import pytest

from ghost_investigator.tools.extractors.plist_binary_extractor import (
    PlistBinaryExtractor,
)


@pytest.fixture
def app_info_plist(tmp_path: Path) -> str:
    """Realistic Info.plist with the most common forensic fields."""
    p = tmp_path / 'Info.plist'
    doc = {
        'CFBundleIdentifier': 'com.example.suspicious',
        'CFBundleName': 'Suspicious App',
        'CFBundleVersion': '1.2.3',
        'CFBundleExecutable': 'Suspicious',
        'LSEnvironment': {
            'PATH': '/usr/local/bin:/usr/bin',
            'DYLD_INSERT_LIBRARIES': '/tmp/evil.dylib',
        },
        'NSAppleScriptEnabled': True,
        'ProgramArguments': [
            '/Applications/Suspicious.app/Contents/MacOS/Suspicious',
            '--mode=daemon',
        ],
        'RunAtLoad': False,
    }
    p.write_bytes(
        plistlib.dumps(doc, fmt=plistlib.FMT_BINARY),
    )
    return str(p)


@pytest.fixture
def launchd_with_date(tmp_path: Path) -> str:
    p = tmp_path / 'agent.plist'
    doc = {
        'Label': 'com.evil.persistence',
        'LastInvocation': datetime.datetime(
            2024, 11, 14, 12, 34, 56,
        ),
    }
    p.write_bytes(
        plistlib.dumps(doc, fmt=plistlib.FMT_BINARY),
    )
    return str(p)


class TestAppliesTo:

    @pytest.fixture
    def ext(self):
        return PlistBinaryExtractor()

    def test_bplist_magic_accepted(self, ext, app_info_plist):
        assert ext.applies_to(app_info_plist) is True

    def test_xml_plist_rejected(self, ext, tmp_path):
        p = tmp_path / 'xml.plist'
        p.write_bytes(
            plistlib.dumps({'k': 'v'}, fmt=plistlib.FMT_XML),
        )
        assert ext.applies_to(str(p)) is False

    def test_empty_file_rejected(self, ext, tmp_path):
        p = tmp_path / 'empty'
        p.write_bytes(b'')
        assert ext.applies_to(str(p)) is False

    def test_nonexistent_rejected(self, ext, tmp_path):
        assert ext.applies_to(
            str(tmp_path / 'nope.plist'),
        ) is False


class TestExtract:

    @pytest.fixture
    def ext(self):
        return PlistBinaryExtractor()

    def test_top_level_string(self, ext, app_info_plist):
        out = ext.extract(
            local_path=app_info_plist,
            pattern='CFBundleIdentifier',
            params={},
            max_output_chars=600,
        )
        assert out == 'com.example.suspicious'

    def test_nested_string(self, ext, app_info_plist):
        out = ext.extract(
            local_path=app_info_plist,
            pattern='LSEnvironment.DYLD_INSERT_LIBRARIES',
            params={},
            max_output_chars=600,
        )
        assert out == '/tmp/evil.dylib'

    def test_array_index(self, ext, app_info_plist):
        out = ext.extract(
            local_path=app_info_plist,
            pattern='ProgramArguments[1]',
            params={},
            max_output_chars=600,
        )
        assert out == '--mode=daemon'

    def test_bool_value(self, ext, app_info_plist):
        out_true = ext.extract(
            local_path=app_info_plist,
            pattern='NSAppleScriptEnabled',
            params={},
            max_output_chars=600,
        )
        out_false = ext.extract(
            local_path=app_info_plist,
            pattern='RunAtLoad',
            params={},
            max_output_chars=600,
        )
        assert out_true == 'true'
        assert out_false == 'false'

    def test_datetime_value(self, ext, launchd_with_date):
        out = ext.extract(
            local_path=launchd_with_date,
            pattern='LastInvocation',
            params={},
            max_output_chars=600,
        )
        # ISO-8601 with at least year-month-day-time.
        assert out.startswith('2024-11-14T12:34:56')

    def test_missing_path_returns_empty(self, ext, app_info_plist):
        out = ext.extract(
            local_path=app_info_plist,
            pattern='NSUbiquitousContainers.SomethingMissing',
            params={},
            max_output_chars=600,
        )
        assert out == ''

    def test_empty_pattern_returns_empty(self, ext, app_info_plist):
        out = ext.extract(
            local_path=app_info_plist,
            pattern='',
            params={},
            max_output_chars=600,
        )
        assert out == ''

    def test_leading_dot_tolerated(self, ext, app_info_plist):
        out = ext.extract(
            local_path=app_info_plist,
            pattern='.CFBundleIdentifier',
            params={},
            max_output_chars=600,
        )
        assert out == 'com.example.suspicious'

    def test_nested_dict_rendered_as_json(self, ext, app_info_plist):
        out = ext.extract(
            local_path=app_info_plist,
            pattern='LSEnvironment',
            params={},
            max_output_chars=600,
        )
        # Container leaves render as pretty JSON. Both keys present.
        assert 'PATH' in out
        assert 'DYLD_INSERT_LIBRARIES' in out

    def test_truncates_to_max_chars(self, ext, app_info_plist):
        out = ext.extract(
            local_path=app_info_plist,
            pattern='LSEnvironment',
            params={},
            max_output_chars=20,
        )
        assert len(out) <= 20

    def test_malformed_plist_returns_empty(self, ext, tmp_path):
        # bplist00 magic but garbage body.
        p = tmp_path / 'broken.plist'
        p.write_bytes(b'bplist00' + b'\x00' * 32)
        out = ext.extract(
            local_path=str(p),
            pattern='anything',
            params={},
            max_output_chars=600,
        )
        assert out == ''


class TestRegistryIntegration:
    """The plugin participates in the dispatcher just like grep/json/etc."""

    def test_dispatcher_routes_to_plugin(
        self, app_info_plist,
    ):
        from ghost_investigator.tools.openrelik_tools import (
            extract_from_artifact,
        )
        out = extract_from_artifact(
            local_path=app_info_plist,
            worker='plist_binary',
            params={'pattern': 'CFBundleName'},
        )
        assert out == 'Suspicious App'


class TestForensicKnowledgeMatching:
    """The plist_apple YAML profile now matches binary plists too."""

    def test_binary_plist_gets_hints(self, app_info_plist):
        from ghost_investigator.forensic_knowledge import (
            artefact_field_hints,
        )
        hints = artefact_field_hints(app_info_plist)
        assert hints
        assert 'plist_binary' in hints

    def test_xml_plist_still_gets_hints(self, tmp_path):
        from ghost_investigator.forensic_knowledge import (
            artefact_field_hints,
        )
        p = tmp_path / 'app.plist'
        p.write_bytes(
            plistlib.dumps({'k': 'v'}, fmt=plistlib.FMT_XML),
        )
        hints = artefact_field_hints(str(p))
        assert hints
        # XML plists are routed to the xml plugin.
        assert 'worker=xml' in hints


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
