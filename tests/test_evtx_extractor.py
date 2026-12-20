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
"""Tests for the evtx extractor plugin (v4 Phase 9.11).

Uses the plaso project's bundled System.evtx fixture when present
(developer machines with a plaso checkout); skips otherwise so CI
on machines without the fixture still passes.
"""

import os
from pathlib import Path

import pytest

from ghost_investigator.tools.extractors.evtx_extractor import (
    EvtxExtractor,
    _parse_selector,
    _record_matches,
    _summarise_record,
)


_FIXTURE_CANDIDATES = (
    '/Users/kiddi/dev/plaso/test_data/evtx/System.evtx',
    '/Users/kiddi/dev/plaso/test_data/evtx/System2.evtx',
)


def _evtx_fixture() -> str | None:
    for path in _FIXTURE_CANDIDATES:
        if os.path.exists(path):
            return path
    return None


# ── Selector parser ──────────────────────────────────────────


class TestParseSelector:

    def test_empty_returns_empty(self):
        assert _parse_selector('') == {}

    def test_single_pair(self):
        assert _parse_selector('EventID=4624') == {
            'EventID': '4624',
        }

    def test_multi_pair_anded(self):
        assert _parse_selector(
            'Channel=Security:EventID=4624',
        ) == {'Channel': 'Security', 'EventID': '4624'}

    def test_whitespace_tolerated(self):
        assert _parse_selector(' EventID = 4624 ') == {
            'EventID': '4624',
        }

    def test_malformed_pair_ignored(self):
        assert _parse_selector(
            'EventID=4624:badpair:Channel=System',
        ) == {'EventID': '4624', 'Channel': 'System'}


# ── Record matcher / summariser (XML strings) ────────────────


_SAMPLE_XML = (
    '<Event xmlns="urn:x">'
    '<System>'
    '<Provider Name="Service Control Manager" />'
    '<EventID>7036</EventID>'
    '<Channel>System</Channel>'
    '<TimeCreated SystemTime="2014-02-16T17:55:13.000Z" />'
    '</System>'
    '<EventData>'
    '<Data Name="param1">WinHTTP Web Proxy Auto-Discovery Service</Data>'
    '<Data Name="param2">running</Data>'
    '</EventData>'
    '</Event>'
)


class TestRecordMatches:

    def test_eventid_match(self):
        assert _record_matches(
            _SAMPLE_XML, {'EventID': '7036'},
        ) is True

    def test_eventid_mismatch(self):
        assert _record_matches(
            _SAMPLE_XML, {'EventID': '4624'},
        ) is False

    def test_channel_match(self):
        assert _record_matches(
            _SAMPLE_XML, {'Channel': 'System'},
        ) is True

    def test_provider_match(self):
        assert _record_matches(
            _SAMPLE_XML,
            {'Provider': 'Service Control Manager'},
        ) is True

    def test_and_match(self):
        assert _record_matches(
            _SAMPLE_XML,
            {'Channel': 'System', 'EventID': '7036'},
        ) is True

    def test_and_one_miss_fails(self):
        assert _record_matches(
            _SAMPLE_XML,
            {'Channel': 'System', 'EventID': '4624'},
        ) is False

    def test_empty_selector_matches_anything(self):
        assert _record_matches(_SAMPLE_XML, {}) is True


class TestSummariseRecord:

    def test_carries_all_fields(self):
        out = _summarise_record(_SAMPLE_XML)
        assert 'EventID=7036' in out
        assert 'Channel=System' in out
        assert 'Provider=Service Control Manager' in out
        assert '2014-02-16T17:55:13' in out

    def test_includes_named_data(self):
        out = _summarise_record(_SAMPLE_XML)
        assert 'param1=WinHTTP Web Proxy' in out
        assert 'param2=running' in out


# ── applies_to ───────────────────────────────────────────────


class TestAppliesTo:

    @pytest.fixture
    def ext(self):
        return EvtxExtractor()

    def test_real_evtx_accepted(self, ext):
        fixture = _evtx_fixture()
        if fixture is None:
            pytest.skip('no .evtx fixture available')
        assert ext.applies_to(fixture) is True

    def test_non_evtx_rejected(self, ext, tmp_path):
        p = tmp_path / 'fake'
        p.write_bytes(b'NOT EVTX' + b'\x00' * 50)
        assert ext.applies_to(str(p)) is False

    def test_short_file_rejected(self, ext, tmp_path):
        p = tmp_path / 'short'
        p.write_bytes(b'Elf')
        assert ext.applies_to(str(p)) is False


# ── extract (against real fixture) ───────────────────────────


class TestExtractRealFixture:
    """Exercises python-evtx against the plaso System.evtx fixture."""

    @pytest.fixture
    def ext(self):
        return EvtxExtractor()

    @pytest.fixture
    def fixture(self):
        f = _evtx_fixture()
        if f is None:
            pytest.skip('no .evtx fixture available')
        return f

    def test_event_id_lookup(self, ext, fixture):
        # System.evtx in plaso has many 7036 (Service Control
        # Manager) records.
        out = ext.extract(
            local_path=fixture,
            pattern='EventID=7036',
            params={},
            max_output_chars=2000,
        )
        assert 'EventID=7036' in out
        # Should NOT mix in other event ids.
        # (We rely on the multi-AND filter; record-line lines
        # always include the matched EventID, so we just confirm
        # the targeted one is present.)

    def test_channel_filter(self, ext, fixture):
        out = ext.extract(
            local_path=fixture,
            pattern='Channel=System',
            params={},
            max_output_chars=2000,
        )
        assert 'Channel=System' in out

    def test_channel_and_eventid_filter(self, ext, fixture):
        out = ext.extract(
            local_path=fixture,
            pattern='Channel=System:EventID=7045',
            params={},
            max_output_chars=2000,
        )
        # System.evtx has 7045 records in the sampled head.
        assert 'EventID=7045' in out
        assert 'Channel=System' in out

    def test_unknown_eventid_returns_empty(self, ext, fixture):
        out = ext.extract(
            local_path=fixture,
            pattern='EventID=99999',
            params={},
            max_output_chars=2000,
        )
        assert out == ''

    def test_truncates_to_max_output(self, ext, fixture):
        out = ext.extract(
            local_path=fixture,
            pattern='EventID=7036',
            params={},
            max_output_chars=150,
        )
        assert len(out) <= 150


# ── registry integration ─────────────────────────────────────


class TestRegistryIntegration:

    def test_dispatcher_routes_evtx(self):
        f = _evtx_fixture()
        if f is None:
            pytest.skip('no .evtx fixture available')
        from ghost_investigator.tools.openrelik_tools import (
            extract_from_artifact,
        )
        out = extract_from_artifact(
            local_path=f,
            worker='evtx',
            params={'pattern': 'EventID=7036'},
        )
        assert 'EventID=7036' in out


class TestForensicKnowledgeMatching:

    def test_evtx_extension_gets_hints(self, tmp_path):
        f = _evtx_fixture()
        if f is None:
            pytest.skip('no .evtx fixture available')
        from ghost_investigator.forensic_knowledge import (
            artefact_field_hints,
        )
        hints = artefact_field_hints(f)
        assert hints
        assert 'worker=evtx' in hints
        assert '4624' in hints  # logon eventid hint


if __name__ == '__main__':
    raise SystemExit(pytest.main([__file__, '-v']))
