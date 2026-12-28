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
"""Unit tests for the deterministic anti-forensics scanner."""

from __future__ import annotations

import dataclasses

import pandas as pd
import pytest

from ghost_investigator.anti_forensics import (
    apply_tampering_gate,
    detect_browser_private_mode,
    detect_log_cleared,
    detect_log_service_interrupted,
    detect_parser_errors,
    detect_temporal_cliff,
    detect_timestamp_anomalies,
    scan_for_tampering,
)
from ghost_investigator.config import (
    AntiForensicsConfig,
)
from ghost_investigator.sigs.common_models import (
    FindingStatus,
    QueryType,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
    TamperingKind,
    TamperingSignal,
)
from ghost_investigator.graph.state import InvestigationState


def _schema(
    sources=('windows:evtx:record',),
    start='2026-04-01T00:00:00',
    end='2026-04-15T23:59:59',
) -> SchemaSummary:
    return SchemaSummary(
        total_events=1000,
        time_range_start=start,
        time_range_end=end,
        data_sources=list(sources),
        key_fields=[],
        description='test',
    )


def _runner_from_map(
    table: dict[str, pd.DataFrame],
):
    """Build a query_runner that returns DataFrames keyed by query.

    Match key is either ``query_string`` (SEARCH) or
    ``data_type:<source>`` (DATE_HISTOGRAM aggs).
    """
    def runner(spec):
        if spec.query_type == QueryType.DATE_HISTOGRAM:
            source = (spec.query_string or '').split(':', 1)[-1]
            source = source.strip('"')
            return table.get(
                'agg:' + source, pd.DataFrame(),
            )
        return table.get(
            spec.query_string or '', pd.DataFrame(),
        )
    return runner


class TestLogCleared:

    def test_fires_on_event_1102(self):
        df = pd.DataFrame([{
            'datetime': '2026-04-10T01:55:32',
            'event_identifier': '1102',
            'data_type': 'windows:evtx:record',
            'username': 'CORP\\jdoe',
            'hostname': 'HOST-A',
            '_id': 'evt-1',
        }])
        runner = _runner_from_map({
            (
                '"event_identifier":(1102 OR 104) AND '
                '"data_type":"windows:evtx:record"'
            ): df,
        })
        signals = detect_log_cleared(
            _schema(), runner, AntiForensicsConfig(),
        )
        assert len(signals) == 1
        assert signals[0].kind == TamperingKind.LOG_CLEARED
        assert signals[0].host == 'HOST-A'
        assert signals[0].user_canonical == 'jdoe'
        assert signals[0].cited_event_ids == ['evt-1']

    def test_sketch_end_before_clear_uses_clear_time(self):
        # A wrong schema end (before the clear) used to fail signal
        # validation, so the clear was silently dropped.
        df = pd.DataFrame([{
            'datetime': '2026-04-10T23:47:12+00:00',
            'event_identifier': '1102',
            'data_type': 'windows:evtx:record',
            'hostname': 'HOST1',
        }])
        runner = _runner_from_map({
            (
                '"event_identifier":(1102 OR 104) AND '
                '"data_type":"windows:evtx:record"'
            ): df,
        })
        signals = detect_log_cleared(
            _schema(end='2026-01-01T00:00:00.000Z'), runner,
            AntiForensicsConfig(),
        )
        assert len(signals) == 1
        assert signals[0].time_range_end == '2026-04-10T23:47:12+00:00'

    def test_orphaned_logoff_before_clear_is_named(self):
        # tampered_logs: carol's logon was erased by the clear; her
        # logoff 14 s before it survives. bob's logoff has its logon,
        # and an old orphan is outside the lookback.
        clear = pd.DataFrame([{
            'datetime': '2026-04-10T23:47:12+00:00',
            'event_identifier': '1102', 'hostname': 'HOST1',
            '_id': 'clr',
        }])
        logoffs = pd.DataFrame([
            {'datetime': '2026-04-10T23:46:58+00:00', '_id': 'lo1',
             'message': ('An account was logged off. Account Name: carol '
                         'Account Domain: CORP Logon ID: 0x7F3A2')},
            {'datetime': '2026-04-10T20:00:00+00:00', '_id': 'lo2',
             'message': 'Account Name: bob Logon ID: 0x1100'},
            {'datetime': '2026-04-01T20:00:00+00:00', '_id': 'lo3',
             'message': 'Account Name: dave Logon ID: 0x9'},
        ])
        runner = _runner_from_map({
            '"event_identifier":(1102 OR 104) AND '
            '"data_type":"windows:evtx:record"': clear,
            '"event_identifier":(4634 OR 4647) AND "hostname":"HOST1"': logoffs,
            '"event_identifier":4624 AND "hostname":"HOST1" AND "0x1100"':
                pd.DataFrame([{'_id': 'lg'}]),
        })
        (signal,) = detect_log_cleared(
            _schema(), runner, AntiForensicsConfig(),
        )
        assert 'carol (logon ID 0x7f3a2)' in signal.evidence_summary
        assert 'bob' not in signal.evidence_summary
        assert 'dave' not in signal.evidence_summary
        assert signal.cited_event_ids == ['clr', 'lo1']

    def test_skips_when_no_windows_evtx_source(self):
        runner = _runner_from_map({})
        schema = _schema(sources=('linux:syslog',))
        assert detect_log_cleared(
            schema, runner, AntiForensicsConfig(),
        ) == []

    def test_no_signals_when_no_clear_records(self):
        runner = _runner_from_map({})
        assert detect_log_cleared(
            _schema(), runner, AntiForensicsConfig(),
        ) == []


class TestLogServiceInterrupted:

    def test_fires_on_event_1100(self):
        df = pd.DataFrame([{
            'datetime': '2026-04-10T02:00:00',
            'event_identifier': '1100',
            'hostname': 'HOST-A',
        }])
        runner = _runner_from_map({
            (
                '"event_identifier":(1100 OR 1101 OR 7034 OR '
                '7036) AND "data_type":"windows:evtx:record"'
            ): df,
        })
        signals = detect_log_service_interrupted(
            _schema(), runner, AntiForensicsConfig(),
        )
        assert len(signals) == 1
        assert signals[0].kind == (
            TamperingKind.LOG_SERVICE_INTERRUPTED
        )

    def test_7036_fires_only_for_event_log_service(self):
        df = pd.DataFrame([
            {'datetime': '2026-04-10T02:00:00',
             'event_identifier': '7036', 'hostname': 'HOST-A',
             'message': 'The BITS service entered the stopped state.'},
            {'datetime': '2026-04-10T03:00:00',
             'event_identifier': '7036', 'hostname': 'HOST-A',
             'message': ('The Windows Event Log service entered the '
                         'stopped state.')},
        ])
        runner = _runner_from_map({
            (
                '"event_identifier":(1100 OR 1101 OR 7034 OR '
                '7036) AND "data_type":"windows:evtx:record"'
            ): df,
        })
        signals = detect_log_service_interrupted(
            _schema(), runner, AntiForensicsConfig(),
        )
        assert [s.time_range_start for s in signals] == [
            '2026-04-10T03:00:00',
        ]


class TestTemporalCliff:

    def test_fires_on_24h_gap(self):
        df = pd.DataFrame([
            {'datetime': '2026-04-01T00:00:00'},
            {'datetime': '2026-04-01T01:00:00'},
            {'datetime': '2026-04-03T01:00:00'},
        ])
        runner = _runner_from_map({
            'agg:windows:evtx:record': df,
        })
        signals = detect_temporal_cliff(
            _schema(), runner, AntiForensicsConfig(),
        )
        assert len(signals) == 1
        assert signals[0].kind == (
            TamperingKind.TEMPORAL_CLIFF
        )

    def test_reads_histogram_bucket_keys(self):
        df = pd.DataFrame([
            {'key': '2026-04-01T00:00:00.000Z', 'count': 3},
            {'key': '2026-04-03T01:00:00.000Z', 'count': 1},
        ])
        runner = _runner_from_map({'agg:windows:evtx:record': df})
        signals = detect_temporal_cliff(
            _schema(), runner, AntiForensicsConfig(),
        )
        assert len(signals) == 1

    def test_no_gap_under_threshold(self):
        df = pd.DataFrame([
            {'datetime': '2026-04-01T00:00:00'},
            {'datetime': '2026-04-01T01:00:00'},
            {'datetime': '2026-04-01T05:00:00'},
        ])
        runner = _runner_from_map({
            'agg:windows:evtx:record': df,
        })
        assert detect_temporal_cliff(
            _schema(), runner, AntiForensicsConfig(),
        ) == []

    def test_no_signals_when_source_absent(self):
        runner = _runner_from_map({})
        schema = _schema(sources=('android:logcat',))
        assert detect_temporal_cliff(
            schema, runner, AntiForensicsConfig(),
        ) == []


class TestParserErrors:

    def test_fires_above_floor(self):
        df = pd.DataFrame([
            {'source_name': 'security.evtx'}
            for _ in range(8)
        ])
        runner = _runner_from_map({
            (
                '"data_type":("plaso:parser_error" OR '
                '"windows_event_log_warning")'
            ): df,
        })
        signals = detect_parser_errors(
            _schema(), runner, AntiForensicsConfig(),
        )
        assert len(signals) == 1
        assert (
            signals[0].kind == TamperingKind.PARSER_ERROR
        )

    def test_silent_below_floor(self):
        df = pd.DataFrame([
            {'source_name': 'security.evtx'}
            for _ in range(2)
        ])
        runner = _runner_from_map({
            (
                '"data_type":("plaso:parser_error" OR '
                '"windows_event_log_warning")'
            ): df,
        })
        assert detect_parser_errors(
            _schema(), runner, AntiForensicsConfig(),
        ) == []


class TestBrowserPrivateMode:

    def test_fires_on_incognito_marker(self):
        df = pd.DataFrame([{
            'datetime': '2026-04-10T13:00:00',
            'message': 'Browser opened in incognito mode',
            'username': 'jdoe',
            'hostname': 'HOST-A',
        }])
        runner = _runner_from_map({
            (
                # Substrings: TSQ field:value is a whole-value match.
                '"message":*incognito* OR '
                '"message":/private browsing/i OR '
                '"message":/private window/i OR "message":*inprivate*'
            ): df,
        })
        signals = detect_browser_private_mode(
            _schema(), runner, AntiForensicsConfig(),
        )
        assert len(signals) == 1
        assert signals[0].kind == (
            TamperingKind.BROWSER_PRIVATE_MODE
        )
        assert signals[0].user_canonical == 'jdoe'

    def test_no_signal_when_no_marker(self):
        runner = _runner_from_map({})
        assert detect_browser_private_mode(
            _schema(), runner, AntiForensicsConfig(),
        ) == []


class TestTimestampAnomalies:

    def test_fires_on_timestomp_pattern(self):
        df = pd.DataFrame([
            {'hostname': 'HOST-A', 'filename': 'a.exe'},
            {'hostname': 'HOST-A', 'filename': 'b.exe'},
        ])
        runner = _runner_from_map({
            (
                '"data_type":"fs:stat:ntfs" AND '
                '"attribute_type":"STANDARD_INFORMATION" AND '
                '"timestomp":true'
            ): df,
        })
        schema = _schema(sources=('fs:stat:ntfs',))
        signals = detect_timestamp_anomalies(
            schema, runner, AntiForensicsConfig(),
        )
        assert len(signals) == 1
        assert signals[0].kind == (
            TamperingKind.TIMESTAMP_ANOMALY
        )
        assert signals[0].host == 'HOST-A'

    def test_skips_when_ntfs_source_absent(self):
        runner = _runner_from_map({})
        assert detect_timestamp_anomalies(
            _schema(), runner, AntiForensicsConfig(),
        ) == []


class TestScanner:

    def test_disabled_detector_emits_nothing(self):
        df = pd.DataFrame([{
            'datetime': '2026-04-10T01:55:32',
            'event_identifier': '1102',
            'hostname': 'HOST-A',
        }])
        runner = _runner_from_map({
            (
                '"event_identifier":(1102 OR 104) AND '
                '"data_type":"windows:evtx:record"'
            ): df,
        })
        config = AntiForensicsConfig(
            enable_log_cleared=False,
            enable_log_service_interrupted=False,
            enable_temporal_cliff=False,
            enable_parser_errors=False,
            enable_browser_private_mode=False,
            enable_timestamp_anomalies=False,
        )
        assert scan_for_tampering(
            _schema(), runner, config,
        ) == []

    def test_per_kind_cap_drops_surplus(self):
        df = pd.DataFrame([
            {
                'datetime': (
                    '2026-04-10T01:5{0}:00'.format(i)
                ),
                'event_identifier': '1102',
                'hostname': 'HOST-' + str(i),
            }
            for i in range(5)
        ])
        runner = _runner_from_map({
            (
                '"event_identifier":(1102 OR 104) AND '
                '"data_type":"windows:evtx:record"'
            ): df,
        })
        config = AntiForensicsConfig(
            max_signals_per_kind=2,
            enable_log_service_interrupted=False,
            enable_temporal_cliff=False,
            enable_parser_errors=False,
            enable_browser_private_mode=False,
            enable_timestamp_anomalies=False,
        )
        signals = scan_for_tampering(
            _schema(), runner, config,
        )
        assert len(signals) == 2

    def test_scanner_returns_empty_on_clean_sketch(self):
        runner = _runner_from_map({})
        assert scan_for_tampering(
            _schema(), runner, AntiForensicsConfig(),
        ) == []


class TestApplyTamperingGate:

    def _state_with_signal(
        self,
        host=None,
        time_range_start='2026-04-09T00:00:00',
        time_range_end='2026-04-11T00:00:00',
        confidence=0.9,
    ) -> InvestigationState:
        state = InvestigationState(
            question='q', sketch_id=1,
        )
        state.tampering_signals = [TamperingSignal(
            kind=TamperingKind.LOG_CLEARED,
            evidence_summary='log cleared',
            detector='event_log_cleared',
            host=host,
            time_range_start=time_range_start,
            time_range_end=time_range_end,
            confidence=confidence,
        )]
        return state

    def _negative_finding(self) -> SubQuestionFinding:
        return SubQuestionFinding(
            sub_question='q',
            status=FindingStatus.NEGATIVE,
            evidence_summary='no logon found',
            confidence=0.8,
        )

    def test_finding_with_events_passes_through(self):
        state = self._state_with_signal()
        finding = SubQuestionFinding(
            sub_question='q',
            status=FindingStatus.ANSWERED,
            evidence_summary='Total results: 3\nfound it',
            confidence=0.9,
        )
        result = apply_tampering_gate(
            finding, state, AntiForensicsConfig(),
            time_range_start='2026-04-10T00:00:00',
            time_range_end='2026-04-10T01:00:00',
        )
        assert result.tampering_risk is None
        assert result.status == FindingStatus.ANSWERED

    def test_zero_hit_answered_finding_is_caveated(self):
        # A "no" can rest on an ANSWERED finding that found nothing.
        state = self._state_with_signal()
        finding = SubQuestionFinding(
            sub_question='q',
            status=FindingStatus.ANSWERED,
            evidence_summary='No type 10 logons were found.',
            confidence=0.0,
        )
        result = apply_tampering_gate(
            finding, state, AntiForensicsConfig(),
        )
        assert result.tampering_risk is not None
        assert result.status == FindingStatus.ANSWERED

    def test_caveat_mode_attaches_signal(self):
        state = self._state_with_signal()
        finding = self._negative_finding()
        result = apply_tampering_gate(
            finding, state, AntiForensicsConfig(),
            time_range_start='2026-04-10T00:00:00',
            time_range_end='2026-04-10T01:00:00',
        )
        assert result.status == FindingStatus.NEGATIVE
        assert result.tampering_risk is not None
        assert result.tampering_risk.kind == (
            TamperingKind.LOG_CLEARED
        )

    def test_downgrade_mode_changes_status(self):
        state = self._state_with_signal()
        finding = self._negative_finding()
        config = AntiForensicsConfig(gate_mode='downgrade')
        result = apply_tampering_gate(
            finding, state, config,
            time_range_start='2026-04-10T00:00:00',
            time_range_end='2026-04-10T01:00:00',
        )
        assert result.status == FindingStatus.UNANSWERED
        assert 'negative evidence unreliable' in (
            result.data_gap_notes
        )

    def test_no_overlap_passes_through(self):
        state = self._state_with_signal(host='HOST-B')
        finding = self._negative_finding()
        result = apply_tampering_gate(
            finding, state, AntiForensicsConfig(),
            host='HOST-A',
            time_range_start='2026-04-10T00:00:00',
            time_range_end='2026-04-10T01:00:00',
        )
        assert result.tampering_risk is None
        assert result.status == FindingStatus.NEGATIVE

    def test_highest_confidence_signal_wins(self):
        state = InvestigationState(
            question='q', sketch_id=1,
        )
        state.tampering_signals = [
            TamperingSignal(
                kind=TamperingKind.PARSER_ERROR,
                evidence_summary='low',
                detector='parser_errors',
                confidence=0.3,
            ),
            TamperingSignal(
                kind=TamperingKind.LOG_CLEARED,
                evidence_summary='high',
                detector='event_log_cleared',
                confidence=0.95,
            ),
        ]
        finding = self._negative_finding()
        result = apply_tampering_gate(
            finding, state, AntiForensicsConfig(),
        )
        assert result.tampering_risk is not None
        assert (
            result.tampering_risk.evidence_summary == 'high'
        )


class TestVisibilityAndClockSkew:

    def test_assess_visibility_classifies_present_and_missing_tiers(self):
        from ghost_investigator.forensic_knowledge import assess_visibility

        vis = assess_visibility([
            'windows:evtx:record', 'fs:ntfs:usn_change',
            'windows:autoruns:entry', 'network:conn',
        ])
        assert 'host_event_logs' in vis['present']
        assert 'filesystem_timeline' in vis['present']
        assert 'registry_and_persistence' in vis['present']
        assert 'network_metadata' in vis['present']
        assert 'memory_forensics' in vis['missing']
        assert 'packet_payloads_and_decryption' in vis['missing']
        assert 'file_contents' in vis['missing']
        assert any('memory' in c.lower() for c in vis['caveats'])

    def test_detect_clock_skew_aligned_clocks_reports_no_skew(self):
        from ghost_investigator import anti_forensics
        from ghost_investigator.backends.timesketch import (
            backend as ts_backend,
            client as ts_client,
        )
        from tests import timesketch_fake as fake

        host_ev = fake.event(
            'e001', 'NTFS CREATE tool.exe', '2020-09-19T02:24:07.200000Z',
            data_type='fs:ntfs:usn_change',
        )
        host_ev['timeline_id'] = 'tl-host'
        net_ev = fake.event(
            'e002', 'GET http://example.test/tool.exe',
            '2020-09-19T02:24:07.000000Z',
            data_type='network:http', uri='/tool.exe',
        )
        net_ev['timeline_id'] = 'tl-net'
        srv = fake.FakeServer([host_ev, net_ev], evaluate=True)
        client = ts_client.Client(
            'https://ts.example', fake.API_KEY, session=srv.session, backoff=0,
        )
        backend = ts_backend.TimesketchBackend(client, fake.SKETCH)
        report = anti_forensics.detect_clock_skew(backend)
        assert report.skew_detected is False
        assert report.median_offset_seconds is not None
        assert abs(report.median_offset_seconds) < 1.0
        assert anti_forensics.clock_skew_signals(backend) == []

    def test_clock_skew_signals_emits_timestamp_anomaly_when_skewed(self):
        from ghost_investigator import anti_forensics
        from ghost_investigator.backends.timesketch import (
            backend as ts_backend,
            client as ts_client,
        )
        from tests import timesketch_fake as fake

        tz_ev = fake.event(
            'e000',
            'ActiveTimeBias: 420 Bias: 480 TimeZoneKeyName: Pacific Standard Time',
            '2020-09-17T17:56:13.000000Z',
            data_type='windows:registry:key_value',
        )
        tz_ev['timeline_id'] = 'tl-host'
        host_ev = fake.event(
            'e001', 'NTFS CREATE tool.exe', '2020-09-19T03:24:07.000000Z',
            data_type='fs:ntfs:usn_change',
        )
        host_ev['timeline_id'] = 'tl-host'
        net_ev = fake.event(
            'e002', 'GET http://example.test/tool.exe',
            '2020-09-19T02:24:07.000000Z',
            data_type='network:http', uri='/tool.exe',
        )
        net_ev['timeline_id'] = 'tl-net'
        srv = fake.FakeServer([tz_ev, host_ev, net_ev], evaluate=True)
        client = ts_client.Client(
            'https://ts.example', fake.API_KEY, session=srv.session, backoff=0,
        )
        backend = ts_backend.TimesketchBackend(client, fake.SKETCH)
        signals = anti_forensics.clock_skew_signals(backend)
        assert len(signals) == 1
        assert signals[0].kind == TamperingKind.TIMESTAMP_ANOMALY
        assert signals[0].detector == 'clock_skew'
        assert 'Pacific Standard Time' in signals[0].evidence_summary
        assert '60.0 min' in signals[0].evidence_summary
