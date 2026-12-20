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
"""Unit tests for the platform_detection module."""

import pytest

from ghost_investigator.agents.experts import (
    lookup as lookup_platform,
)
from ghost_investigator.platform_detection import (
    detect_all_platforms,
    detect_platform,
)

WINDOWS_KEYWORDS = lookup_platform('windows').keywords
MACOS_KEYWORDS = lookup_platform('macos').keywords
LINUX_KEYWORDS = lookup_platform('linux').keywords
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)
from ghost_investigator.sigs.query import (
    FieldInfo,
    SchemaSummary,
)


# -----------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------


def _make_schema(
    data_sources=None,
    total_events=1000,
):
    return SchemaSummary(
        total_events=total_events,
        data_sources=data_sources or [],
        key_fields=[],
        description='Test.',
    )


def _make_sub_question(question='test question'):
    return SubQuestion(
        hypothesis='test hypothesis.', question=question,
        data_requirements='',
        priority=1,
    )


# -----------------------------------------------------------------
# detect_all_platforms
# -----------------------------------------------------------------


class TestDetectAllPlatforms:

    def test_windows_from_question(self):
        result = detect_all_platforms(
            'Check Windows Event Log for logon events'
        )
        assert 'windows' in result

    def test_macos_from_question(self):
        result = detect_all_platforms(
            'Look at macOS unified log entries'
        )
        assert 'macos' in result

    def test_linux_from_question(self):
        result = detect_all_platforms(
            'Review syslog and journalctl for anomalies'
        )
        assert 'linux' in result

    def test_empty_for_generic_question(self):
        result = detect_all_platforms(
            'What happened yesterday?'
        )
        assert result == []

    def test_windows_from_schema(self):
        schema = _make_schema(
            data_sources=['windows:evtx:record'],
        )
        result = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'windows' in result

    def test_macos_from_schema(self):
        schema = _make_schema(
            data_sources=['mac:spotlight:entry'],
        )
        result = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'macos' in result

    def test_linux_from_schema_syslog(self):
        schema = _make_schema(
            data_sources=['syslog:line'],
        )
        result = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'linux' in result

    def test_linux_from_schema_systemd(self):
        schema = _make_schema(
            data_sources=['systemd:journal'],
        )
        result = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'linux' in result

    def test_multiple_platforms(self):
        result = detect_all_platforms(
            'Compare Windows Event Log and Linux syslog'
        )
        assert 'windows' in result
        assert 'linux' in result

    def test_highest_signal_first(self):
        result = detect_all_platforms(
            'Windows evtx prefetch shimcache and one '
            'syslog mention'
        )
        assert result[0] == 'windows'

    def test_path_keywords_linux(self):
        result = detect_all_platforms(
            'Check /var/log/auth.log for failed logins'
        )
        assert 'linux' in result

    def test_path_keywords_macos(self):
        result = detect_all_platforms(
            'Look in ~/library for persistence'
        )
        assert 'macos' in result

    def test_winreg_schema_boost(self):
        schema = _make_schema(
            data_sources=['winreg:key'],
        )
        result = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'windows' in result

    def test_fsevents_schema_boost(self):
        schema = _make_schema(
            data_sources=['fsevents:entry'],
        )
        result = detect_all_platforms(
            'What happened?', schema,
        )
        assert 'macos' in result


# -----------------------------------------------------------------
# detect_platform
# -----------------------------------------------------------------


class TestDetectPlatform:

    def test_returns_top_platform(self):
        result = detect_platform(
            'Check Windows Event Log'
        )
        assert result == 'windows'

    def test_returns_unknown_when_empty(self):
        result = detect_platform(
            'Generic data question'
        )
        assert result == 'unknown'

    def test_with_schema(self):
        schema = _make_schema(
            data_sources=['syslog:line'],
        )
        result = detect_platform(
            'What happened?', schema,
        )
        assert result == 'linux'


# -----------------------------------------------------------------
# Keyword set sanity checks
# -----------------------------------------------------------------


class TestKeywordSets:

    def test_windows_keywords_not_empty(self):
        assert len(WINDOWS_KEYWORDS) > 20

    def test_macos_keywords_not_empty(self):
        assert len(MACOS_KEYWORDS) > 15

    def test_linux_keywords_not_empty(self):
        assert len(LINUX_KEYWORDS) > 15

    def test_no_overlap_windows_linux(self):
        overlap = WINDOWS_KEYWORDS & LINUX_KEYWORDS
        assert not overlap, (
            'Unexpected overlap: {0}'.format(overlap)
        )

    def test_bash_history_shared(self):
        assert 'bash_history' in MACOS_KEYWORDS
        assert 'bash_history' in LINUX_KEYWORDS
