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
"""Anti-forensics detection (Step 10).

A curated checklist of deterministic Timesketch queries that fire
once per investigation, before the main loop. Each hit lands on
``InvestigationState.tampering_signals`` as a ``TamperingSignal``
with a host/user/time-window scope. The orchestrator's NEGATIVE
gate later intersects each negative finding's scope with the signal
list and either downgrades the finding to ``UNANSWERED`` or attaches
``tampering_risk`` so the reporter surfaces a caveat.

The scanner is deliberately conservative: false positives inflate
every NEGATIVE finding's caveats; missed signals silently allow
unsafe negatives. Each detector is independently toggleable via
``InvestigatorConfig.anti_forensics`` so an operator can silence
a noisy detector without disabling the rest.
"""

from __future__ import annotations

import dataclasses
import datetime
import email.utils
import logging
import re
import statistics
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

import pandas as pd

from ghost_investigator import backends
from ghost_investigator import evidence
from ghost_investigator import untrusted
from ghost_investigator.backends import base
from ghost_investigator.backends import filters
from ghost_investigator.identity import canonicalize
from ghost_investigator.sigs.common_models import (
    FindingStatus,
    QueryType,
)
from ghost_investigator.sigs.query import (
    AggregationRequest,
    QuerySpec,
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
    TamperingKind,
    TamperingSignal,
)

if TYPE_CHECKING:
    from ghost_investigator.config import (
        AntiForensicsConfig,
    )
    from ghost_investigator.graph.state import (
        InvestigationState,
    )

logger = logging.getLogger(
    'ghost_investigator.anti_forensics',
)

QueryRunner = Callable[[QuerySpec], pd.DataFrame]


_LOG_CLEARED_EVENT_IDS = (1102, 104)
_LOGOFF_EVENT_IDS = (4634, 4647)
_MAX_ORPHAN_CHECKS = 3
_LOGON_ID_RE = re.compile(r'Logon ID:\s*(0x[0-9a-fA-F]+)')
_HEX_ID_RE = re.compile(r'^0x[0-9a-fA-F]+$')
_ACCOUNT_RE = re.compile(r'Account Name:\s*(\S+)')
_LOG_SERVICE_EVENT_IDS = (
    1100, 1101, 7034, 7036,
)
# 7034/7036 are Service Control Manager records for every service;
# only those naming the Event Log service mean logging stopped.
_SCM_EVENT_IDS = ('7034', '7036')
_EVENT_LOG_SERVICE_NAMES = ('windows event log', 'eventlog')
_BROWSER_PRIVATE_KEYWORDS = (
    'incognito', 'private browsing', 'private window',
    'inprivate',
)


def _evtx_ids_query(event_ids: tuple[int, ...]) -> str:
    """Native query for Windows EVTX records with these event ids."""
    return backends.compile_filter(filters.all_of(
        filters.any_of('event_identifier', list(event_ids)),
        filters.eq('data_type', 'windows:evtx:record'),
    ))


def _coerce_str(value) -> str:
    """Return ``value`` as a stripped string (empty for NaN)."""
    if value is None:
        return ''
    if isinstance(value, float) and pd.isna(value):
        return ''
    return str(value).strip()


def _row_first(row: pd.Series, *names: str) -> str:
    """Return the first non-empty value among ``names`` on the row."""
    for name in names:
        if name not in row.index:
            continue
        value = _coerce_str(row[name])
        if value:
            return value
    return ''


def _shift_iso(
    iso_str: str, hours: float,
) -> str | None:
    """Return ``iso_str`` shifted by ``hours``; None on parse failure."""
    if not iso_str:
        return None
    try:
        when = datetime.datetime.fromisoformat(
            iso_str.replace('Z', '+00:00'),
        )
    except (ValueError, TypeError):
        return None
    shifted = when + datetime.timedelta(hours=hours)
    return shifted.isoformat()


def _later_iso(first: str | None, second: str) -> str:
    """Return the later of two ISO timestamps, or ``second``.

    The schema's time range can be wrong (it may come from the
    model), so a sketch end before the event itself is ignored.
    """
    first_dt, second_dt = _parse_iso(first or ''), _parse_iso(second)
    if first_dt is None or second_dt is None:
        return second
    try:
        return first if first_dt >= second_dt else second
    except TypeError:  # Naive vs aware timestamps.
        return second


def detect_log_cleared(
    schema: SchemaSummary,
    runner: QueryRunner,
    config: 'AntiForensicsConfig',
) -> list[TamperingSignal]:
    """Detect Windows Event Log clear records (event_id 1102/104).

    Each clear creates a signal whose window starts ``lookback_hours``
    before the clear and extends to the sketch end — anything that
    *would have been* logged before the clear is now gone, so any
    NEGATIVE claim about that window is unreliable.
    """
    if not _has_windows_evtx(schema):
        return []
    spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=_evtx_ids_query(_LOG_CLEARED_EVENT_IDS),
        return_fields=[
            'datetime', 'event_identifier',
            'data_type', 'message',
            'username', 'user', 'hostname', 'computer_name',
            'source_name', '_id',
        ],
        rationale=(
            'Anti-forensics: detect Windows Event Log clear '
            'records (1102, 104).'
        ),
    )
    df = _safe_run(runner, spec, 'log_cleared')
    if df.empty:
        return []
    sketch_end = schema.time_range_end
    signals: list[TamperingSignal] = []
    for _, row in df.iterrows():
        when = _row_first(row, 'datetime')
        if not when:
            continue
        user_raw = _row_first(row, 'username', 'user')
        user_canonical = (
            canonicalize('user', user_raw)
            if user_raw else None
        )
        host = _row_first(row, 'hostname', 'computer_name') or None
        eid = _row_first(row, 'event_identifier') or '?'
        signal = TamperingSignal(
            kind=TamperingKind.LOG_CLEARED,
            evidence_summary=(
                'Windows Event Log clear (event_id {0}) at '
                '{1} on host {2}{3}.'.format(
                    eid,
                    when,
                    host or 'sketch-wide',
                    ' by ' + user_raw if user_raw else '',
                )
            ),
            detector='event_log_cleared',
            host=host,
            user_canonical=user_canonical or None,
            time_range_start=_shift_iso(
                when, -float(config.log_cleared_lookback_hours),
            ),
            time_range_end=_later_iso(sketch_end, when),
            confidence=0.95,
            cited_event_ids=[
                _row_first(row, '_id')
            ] if _row_first(row, '_id') else [],
        )
        host_field = next((name for name in ('hostname', 'computer_name')
                           if _row_first(row, name)), None)
        if host_field:
            orphans = _orphaned_logoffs(
                runner, host_field, host, when,
                float(config.log_cleared_lookback_hours),
            )
            for summary, event_id in orphans:
                signal.evidence_summary += ' ' + summary
                if event_id:
                    signal.cited_event_ids.append(event_id)
        signals.append(signal)
    return signals


def _logon_id(row: pd.Series) -> str:
    """Return the logon id a logoff record names, or ''."""
    match = _LOGON_ID_RE.search(_row_first(row, 'message'))
    if match:
        return match.group(1).lower()
    strings = row.get('strings') if 'strings' in row.index else None
    if isinstance(strings, (list, tuple)):
        for value in reversed(strings):
            if _HEX_ID_RE.match(str(value).strip()):
                return str(value).strip().lower()
    return ''


def _orphaned_logoffs(
    runner: QueryRunner, host_field: str, host: str, clear_when: str,
    lookback_hours: float,
) -> list[tuple[str, str]]:
    """Find logoffs before a clear whose logon record is gone.

    A logoff without a 4624 is common on its own (the session began
    before collection), so only logoffs on the cleared host shortly
    before the clear count: the clear most likely erased the logon.

    Returns:
        (summary sentence, event _id) per orphaned logoff.
    """
    clear_dt = _parse_iso(clear_when)
    if clear_dt is None:
        return []
    df = _safe_run(runner, QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=backends.compile_filter(filters.all_of(
            filters.any_of('event_identifier', list(_LOGOFF_EVENT_IDS)),
            filters.eq(host_field, host),
        )),
        return_fields=['datetime', 'message', 'strings', 'username',
                       'user', '_id'],
        rationale='Anti-forensics: logoffs before a log clear.',
    ), 'orphaned_logoff')
    candidates = []
    for _, row in df.iterrows():
        when_dt = _parse_iso(_row_first(row, 'datetime'))
        logon_id = _logon_id(row)
        if when_dt is None or not logon_id:
            continue
        try:
            age = (clear_dt - when_dt).total_seconds() / 3600
        except TypeError:  # Naive vs aware timestamps.
            continue
        if 0 <= age <= lookback_hours:
            candidates.append((age, logon_id, row))
    out = []
    for _, logon_id, row in sorted(
            candidates, key=lambda c: c[0])[:_MAX_ORPHAN_CHECKS]:
        logons = _safe_run(runner, QuerySpec(
            query_type=QueryType.SEARCH,
            query_string=backends.compile_filter(filters.all_of(
                filters.eq('event_identifier', 4624),
                filters.eq(host_field, host),
                filters.text(logon_id),
            )),
            return_fields=['datetime', '_id'],
            rationale='Anti-forensics: logon for a logoff before a clear.',
        ), 'orphaned_logoff')
        if not logons.empty:
            continue
        match = _ACCOUNT_RE.search(_row_first(row, 'message'))
        user = _row_first(row, 'username', 'user') or (
            match.group(1) if match else 'unknown account')
        out.append((
            'Logoff of {0} (logon ID {1}) at {2} has no surviving logon '
            'record: the session began before the clear, which likely '
            'erased its logon.'.format(
                user, logon_id, _row_first(row, 'datetime')),
            _row_first(row, '_id'),
        ))
    return out


def detect_log_service_interrupted(
    schema: SchemaSummary,
    runner: QueryRunner,
    config: 'AntiForensicsConfig',
) -> list[TamperingSignal]:
    """Detect Windows Event Log service stop/start transitions."""
    del config  # No detector-specific knobs.
    if not _has_windows_evtx(schema):
        return []
    spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=_evtx_ids_query(_LOG_SERVICE_EVENT_IDS),
        return_fields=[
            'datetime', 'event_identifier',
            'data_type', 'message', 'hostname', 'computer_name',
            '_id',
        ],
        rationale=(
            'Anti-forensics: detect Windows Event Log '
            'service stop/start transitions.'
        ),
    )
    df = _safe_run(runner, spec, 'log_service_interrupted')
    if df.empty:
        return []
    signals: list[TamperingSignal] = []
    for _, row in df.iterrows():
        when = _row_first(row, 'datetime')
        if not when:
            continue
        host = _row_first(row, 'hostname', 'computer_name') or None
        eid = _row_first(row, 'event_identifier') or '?'
        if eid in _SCM_EVENT_IDS and not any(
                name in _row_first(row, 'message').lower()
                for name in _EVENT_LOG_SERVICE_NAMES):
            continue
        signals.append(TamperingSignal(
            kind=TamperingKind.LOG_SERVICE_INTERRUPTED,
            evidence_summary=(
                'Event Log service transition '
                '(event_id {0}) at {1} on {2}.'.format(
                    eid, when, host or 'sketch-wide',
                )
            ),
            detector='event_log_service',
            host=host,
            time_range_start=when,
            time_range_end=when,
            confidence=0.7,
            cited_event_ids=[
                _row_first(row, '_id')
            ] if _row_first(row, '_id') else [],
        ))
    return signals


def detect_temporal_cliff(
    schema: SchemaSummary,
    runner: QueryRunner,
    config: 'AntiForensicsConfig',
) -> list[TamperingSignal]:
    """Detect ≥N-hour gaps in continuous-by-policy log sources.

    For each configured continuous source present in the sketch,
    aggregate hits by hour and flag any gap ≥ ``temporal_cliff_hours``
    between successive buckets. A single gap on a source produces one
    signal whose window is the gap interval.
    """
    relevant = [
        src for src in config.continuous_sources
        if src in (schema.data_sources or [])
    ]
    if not relevant:
        return []
    signals: list[TamperingSignal] = []
    threshold = datetime.timedelta(
        hours=config.temporal_cliff_hours,
    )
    for source in relevant:
        spec = QuerySpec(
            query_type=QueryType.DATE_HISTOGRAM,
            query_string=backends.compile_filter(
                filters.eq('data_type', source),
            ),
            aggregation=AggregationRequest(interval='1h', limit=1000),
            return_fields=[],
            rationale=(
                'Anti-forensics: detect log gaps in '
                'continuous source {0}.'.format(source)
            ),
        )
        df = _safe_run(
            runner, spec, 'temporal_cliff:' + source,
        )
        # Histogram buckets come back as ``key`` (bucket start);
        # only non-empty buckets are returned, so a gap between
        # consecutive keys is a stretch with no events.
        column = next(
            (c for c in ('key', 'datetime') if c in df.columns), None,
        )
        if df.empty or column is None:
            continue
        timestamps = sorted(
            t for t in (
                _parse_iso(_coerce_str(v))
                for v in df[column]
            ) if t is not None
        )
        for prev, curr in zip(timestamps, timestamps[1:]):
            gap = curr - prev
            if gap < threshold:
                continue
            signals.append(TamperingSignal(
                kind=TamperingKind.TEMPORAL_CLIFF,
                evidence_summary=(
                    '{0:.1f}h gap in {1} between {2} '
                    'and {3}.'.format(
                        gap.total_seconds() / 3600.0,
                        source,
                        prev.isoformat(),
                        curr.isoformat(),
                    )
                ),
                detector='temporal_cliff',
                time_range_start=prev.isoformat(),
                time_range_end=curr.isoformat(),
                confidence=0.6,
            ))
    return signals


def detect_parser_errors(
    schema: SchemaSummary,
    runner: QueryRunner,
    config: 'AntiForensicsConfig',
) -> list[TamperingSignal]:
    """Detect Plaso parser-error clusters above a per-source floor."""
    del schema  # No filtering — we count globally.
    spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=backends.compile_filter(filters.any_of(
            'data_type',
            ['plaso:parser_error', 'windows_event_log_warning'],
        )),
        return_fields=[
            'datetime', 'data_type', 'source_name',
            'message',
        ],
        rationale=(
            'Anti-forensics: count Plaso parser errors / '
            'event-log warnings indicating corruption.'
        ),
    )
    df = _safe_run(runner, spec, 'parser_errors')
    if df.empty:
        return []
    if 'source_name' not in df.columns:
        df = df.assign(source_name='unknown')
    counts = df.fillna({'source_name': 'unknown'}) \
        .groupby('source_name').size()
    signals: list[TamperingSignal] = []
    floor = max(1, config.parser_error_min_per_source)
    for source, count in counts.items():
        if count < floor:
            continue
        signals.append(TamperingSignal(
            kind=TamperingKind.PARSER_ERROR,
            evidence_summary=(
                '{0} parser errors / event-log warnings '
                'on source {1}.'.format(int(count), source)
            ),
            detector='parser_errors',
            confidence=min(
                0.9, 0.4 + (count / (10 * floor)),
            ),
        ))
    return signals


def detect_browser_private_mode(
    schema: SchemaSummary,
    runner: QueryRunner,
    config: 'AntiForensicsConfig',
) -> list[TamperingSignal]:
    """Detect explicit incognito / private-browsing markers.

    Conservative: only fires on explicit "incognito" / "private
    window" / "InPrivate" keywords in browser history events. We
    do not infer private mode from a missing history record.
    """
    del schema, config  # No filtering / knobs.
    spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=backends.compile_filter(
            # Substring matches: the marker is part of a longer message.
            filters.either(*(filters.text(keyword, 'message')
                             for keyword in _BROWSER_PRIVATE_KEYWORDS)),
        ),
        return_fields=[
            'datetime', 'data_type', 'message',
            'username', 'user', 'hostname', 'computer_name',
            '_id',
        ],
        rationale=(
            'Anti-forensics: detect explicit private / '
            'incognito browsing markers.'
        ),
    )
    df = _safe_run(runner, spec, 'browser_private_mode')
    if df.empty:
        return []
    signals: list[TamperingSignal] = []
    for _, row in df.iterrows():
        when = _row_first(row, 'datetime')
        user_raw = _row_first(row, 'username', 'user')
        user_canonical = (
            canonicalize('user', user_raw)
            if user_raw else None
        )
        host = _row_first(row, 'hostname', 'computer_name') or None
        signals.append(TamperingSignal(
            kind=TamperingKind.BROWSER_PRIVATE_MODE,
            evidence_summary=(
                'Private / incognito browsing marker '
                'at {0} on {1}{2}.'.format(
                    when or 'unknown time',
                    host or 'sketch-wide',
                    ' for ' + user_raw if user_raw else '',
                )
            ),
            detector='browser_private_mode',
            host=host,
            user_canonical=user_canonical or None,
            time_range_start=when or None,
            time_range_end=when or None,
            confidence=0.85,
            cited_event_ids=[
                _row_first(row, '_id')
            ] if _row_first(row, '_id') else [],
        ))
    return signals


def detect_timestamp_anomalies(
    schema: SchemaSummary,
    runner: QueryRunner,
    config: 'AntiForensicsConfig',
) -> list[TamperingSignal]:
    """Detect NTFS $STANDARD_INFO < $FILE_NAME timestomp pattern.

    A single signal per host with the affected file count in the
    summary; we do not enumerate per-file because that would balloon
    the state for a sketch with thousands of MFT entries.
    """
    del config  # No detector-specific knobs.
    if 'fs:stat:ntfs' not in (schema.data_sources or []):
        return []
    spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=backends.compile_filter(filters.all_of(
            filters.eq('data_type', 'fs:stat:ntfs'),
            filters.eq('attribute_type', 'STANDARD_INFORMATION'),
            filters.eq('timestomp', True),
        )),
        return_fields=[
            'datetime', 'hostname', 'filename',
        ],
        rationale=(
            'Anti-forensics: detect NTFS timestomp pattern '
            '($SI < $FN).'
        ),
    )
    df = _safe_run(runner, spec, 'timestamp_anomalies')
    if df.empty:
        return []
    if 'hostname' not in df.columns:
        df = df.assign(hostname='sketch-wide')
    counts = df.fillna({'hostname': 'sketch-wide'}) \
        .groupby('hostname').size()
    signals: list[TamperingSignal] = []
    for host, count in counts.items():
        signals.append(TamperingSignal(
            kind=TamperingKind.TIMESTAMP_ANOMALY,
            evidence_summary=(
                '{0} NTFS files with $SI < $FN timestamps '
                'on {1} (timestomp pattern).'.format(
                    int(count), host,
                )
            ),
            detector='timestamp_anomalies',
            host=None if host == 'sketch-wide' else host,
            confidence=0.7,
        ))
    return signals


_DETECTORS: list[tuple[
    str, Callable[
        [SchemaSummary, QueryRunner, 'AntiForensicsConfig'],
        list[TamperingSignal],
    ],
]] = [
    ('enable_log_cleared', detect_log_cleared),
    (
        'enable_log_service_interrupted',
        detect_log_service_interrupted,
    ),
    ('enable_temporal_cliff', detect_temporal_cliff),
    ('enable_parser_errors', detect_parser_errors),
    (
        'enable_browser_private_mode',
        detect_browser_private_mode,
    ),
    (
        'enable_timestamp_anomalies',
        detect_timestamp_anomalies,
    ),
]


def scan_for_tampering(
    schema: SchemaSummary,
    runner: QueryRunner,
    config: 'AntiForensicsConfig',
) -> list[TamperingSignal]:
    """Run every enabled detector once and return all signals.

    Per-kind cap (``config.max_signals_per_kind``) is enforced
    here; surplus signals are dropped with a warning so a
    pathological sketch can't balloon the state.
    """
    all_signals: list[TamperingSignal] = []
    for flag, detector in _DETECTORS:
        if not getattr(config, flag, True):
            continue
        try:
            signals = detector(schema, runner, config)
        except (
            ValueError,
            RuntimeError,
            AttributeError,
        ) as exception:
            logger.warning(
                'Anti-forensics detector %s failed: %s',
                detector.__name__,
                exception,
            )
            continue
        all_signals.extend(signals)
    return _apply_per_kind_cap(all_signals, config)


def apply_tampering_gate(
    finding: SubQuestionFinding,
    state: 'InvestigationState',
    config: 'AntiForensicsConfig',
    host: str | None = None,
    user_canonical: str | None = None,
    time_range_start: str | None = None,
    time_range_end: str | None = None,
) -> SubQuestionFinding:
    """Gate an absence finding against active tampering signals.

    Findings that show events pass through unchanged. NEGATIVE
    findings, and others whose searches returned nothing,
    whose scope overlaps any tampering signal either downgrade to
    UNANSWERED (``gate_mode='downgrade'``) or keep their status with
    ``tampering_risk`` populated to the highest-confidence overlapping
    signal (``gate_mode='caveat'``, the default).

    Scope parameters are optional — when omitted, the gate uses the
    most permissive interpretation (any host / any user / sketch
    timeframe), which causes the gate to match more signals, not
    fewer. This is the conservative choice when the caller cannot
    reconstruct the finding's scope.
    """
    # Any finding a "no" could rest on: NEGATIVE, or one whose
    # searches returned nothing (the report's covered-absence rule).
    if finding.status == FindingStatus.INSUFFICIENT_DATA or (
        finding.status != FindingStatus.NEGATIVE
        and evidence.hit_count(finding) > 0
    ):
        return finding
    overlapping = state.signals_for_scope(
        host=host,
        user_canonical=user_canonical,
        time_range_start=time_range_start,
        time_range_end=time_range_end,
    )
    if not overlapping:
        return finding
    best = max(overlapping, key=lambda s: s.confidence)
    mode = (config.gate_mode or 'caveat').lower()
    if mode == 'downgrade':
        finding.status = FindingStatus.UNANSWERED
        finding.data_gap_notes = (
            'negative evidence unreliable: '
            + best.evidence_summary
        )
    else:
        finding.tampering_risk = best
    return finding


def _has_windows_evtx(schema: SchemaSummary) -> bool:
    """Return True if the sketch contains any windows:evtx source."""
    return any(
        src.startswith('windows:evtx')
        for src in (schema.data_sources or [])
    )


def _safe_run(
    runner: QueryRunner,
    spec: QuerySpec,
    label: str,
) -> pd.DataFrame:
    """Invoke ``runner(spec)``; log + swallow exceptions."""
    try:
        df = runner(spec)
    except (
        ValueError, RuntimeError, AttributeError,
    ) as exception:
        logger.warning(
            'Anti-forensics query %s failed: %s',
            label,
            exception,
        )
        return pd.DataFrame()
    if df is None:
        return pd.DataFrame()
    return df


def _parse_iso(value: str) -> datetime.datetime | None:
    """Parse an ISO-8601 string into datetime; None on failure."""
    if not value:
        return None
    try:
        return datetime.datetime.fromisoformat(
            value.replace('Z', '+00:00'),
        )
    except (ValueError, TypeError):
        return None


def _apply_per_kind_cap(
    signals: list[TamperingSignal],
    config: 'AntiForensicsConfig',
) -> list[TamperingSignal]:
    """Cap signals per kind; log + drop surplus entries."""
    cap = max(1, config.max_signals_per_kind)
    by_kind: dict[TamperingKind, int] = {}
    capped: list[TamperingSignal] = []
    drops = 0
    for signal in signals:
        count = by_kind.get(signal.kind, 0)
        if count >= cap:
            drops += 1
            continue
        by_kind[signal.kind] = count + 1
        capped.append(signal)
    if drops:
        logger.warning(
            'Anti-forensics dropped %d surplus signals '
            '(per-kind cap=%d).',
            drops, cap,
        )
    return capped


# --------------------------------------------------------------------
# Deterministic clock-skew & timezone-anchor detection
# --------------------------------------------------------------------

_ACTIVE_BIAS_RE = re.compile(r'ActiveTimeBias:\s*(-?\d+)')
_BIAS_RE = re.compile(r'(?<!Active)(?<!Daylight)(?<!Standard)Bias:\s*(-?\d+)')
_TZ_KEY_NAME_RE = re.compile(
    r'TimeZoneKeyName:\s*([A-Za-z0-9 _/+()-]+?)(?:\s+[A-Z][A-Za-z]+:|$)'
)
_HTTP_FILE_RE = re.compile(
    r'/([A-Za-z0-9._-]+\.(?:exe|dll|zip|ps1|msi|bat|7z|rar|pdf|docx|sh))'
    r'(?:[?&#\s"\']|$)',
    re.IGNORECASE,
)
_HTTP_DATE_HDR_RE = re.compile(
    r'\bDate:\s*([A-Z][a-z]{2},\s+\d{1,2}\s+[A-Z][a-z]{2}\s+\d{4}\s+'
    r'\d{2}:\d{2}:\d{2}\s+GMT)\b'
)
_IPV4_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
_MAX_CORRELATION_WINDOW_S = 14 * 3600
_MIN_SIGNIFICANT_SKEW_S = 60.0
_HOST_DATA_PREFIXES = (
    'windows:evtx', 'fs:ntfs', 'fs:stat', 'windows:registry',
    'windows:prefetch', 'windows:lnk', 'windows:webcache',
)
_NET_DATA_PREFIXES = (
    'network:http', 'network:rdp', 'network:conn', 'network:tls',
)


@dataclasses.dataclass(frozen=True)
class TimezoneRecord:
    """One Windows ``TimeZoneInformation`` entry observed in a timeline."""

    timeline_id: str
    timeline_name: str
    timezone_key_name: str
    active_time_bias_min: int
    standard_bias_min: int | None = None
    hostname: str = ''

    @property
    def utc_offset_label(self) -> str:
        """Format ``ActiveTimeBias`` as ``UTC±HH:MM`` (Windows bias is -offset)."""
        offset_min = -self.active_time_bias_min
        sign = '+' if offset_min >= 0 else '-'
        hours, mins = divmod(abs(offset_min), 60)
        return 'UTC{0:s}{1:02d}:{2:02d}'.format(sign, hours, mins)


@dataclasses.dataclass(frozen=True)
class ClockDelta:
    """Observed timestamp difference between a host and network anchor."""

    host_timeline_id: str
    host_timeline_name: str
    network_timeline_id: str
    network_timeline_name: str
    anchor: str
    host_timestamp: str
    network_timestamp: str
    offset_seconds: float


@dataclasses.dataclass
class ClockSkewReport:
    """Result of deterministic clock-skew and timezone anchor inspection."""

    timezones: list[TimezoneRecord] = dataclasses.field(default_factory=list)
    deltas: list[ClockDelta] = dataclasses.field(default_factory=list)
    http_date_checks: list[str] = dataclasses.field(default_factory=list)
    median_offset_seconds: float | None = None
    skew_detected: bool = False
    advisories: list[str] = dataclasses.field(default_factory=list)

    def format_text(self) -> str:
        """Render a concise plain-text report suitable for MCP or prompts."""
        lines: list[str] = ['Clock Skew & Timezone Anchor Check']
        if self.timezones:
            lines.append('Windows TimeZoneInformation observed:')
            for tz in self.timezones:
                host_tag = ' ({0:s})'.format(tz.hostname) if tz.hostname else ''
                lines.append(
                    '  - {0:s}{1:s}: {2:s} '
                    '(ActiveTimeBias={3:d} min -> {4:s})'.format(
                        tz.timeline_name, host_tag,
                        untrusted.mark(tz.timezone_key_name or 'unknown'),
                        tz.active_time_bias_min, tz.utc_offset_label,
                    )
                )
        else:
            lines.append(
                'Windows TimeZoneInformation: none found in sketch.'
            )

        if self.http_date_checks:
            lines.append('HTTP Date header UTC checks:')
            for note in self.http_date_checks:
                lines.append('  - ' + note)

        if self.deltas:
            lines.append(
                'Cross-timeline correlation anchors '
                '(host_ts - network_ts):'
            )
            for delta in self.deltas[:8]:
                lines.append(
                    '  - anchor={0:s}: host ({1:s}) {2:s} vs '
                    'network ({3:s}) {4:s} -> {5:+.1f}s ({6:+.2f} min)'.format(
                        delta.anchor,
                        delta.host_timeline_name, delta.host_timestamp,
                        delta.network_timeline_name, delta.network_timestamp,
                        delta.offset_seconds, delta.offset_seconds / 60.0,
                    )
                )
        else:
            lines.append(
                'Cross-timeline anchors: no overlapping host/network '
                'correlation pairs found.'
            )

        if self.median_offset_seconds is not None:
            lines.append(
                'Median host-vs-network offset: {0:+.1f}s ({1:+.2f} min) '
                '[skew_detected={2!s}]'.format(
                    self.median_offset_seconds,
                    self.median_offset_seconds / 60.0,
                    self.skew_detected,
                )
            )
        if self.advisories:
            lines.append('Advisories:')
            for advisory in self.advisories:
                lines.append('  - ' + advisory)
        return '\n'.join(lines)


def _timeline_name_map(
    timelines: list[dict[str, Any]] | None,
) -> dict[str, str]:
    """Map ``timeline_id -> display name``."""
    out: dict[str, str] = {}
    for item in timelines or ():
        tl_id = str(item.get('id') or '').strip()
        if tl_id:
            out[tl_id] = str(item.get('name') or tl_id)
    return out


def _safe_backend_search(
    backend: base.SearchBackend,
    expr: filters.FilterExpr,
    *,
    return_fields: list[str] | None = None,
    limit: int = 30,
) -> base.SearchResult | None:
    """Run a backend filter search, returning None on backend errors."""
    try:
        return backend.search(
            expr, return_fields=return_fields, limit=limit,
        )
    except Exception as exception:  # pylint: disable=broad-except
        logger.warning('Clock-skew query failed: %s', exception)
        return None


def _collect_timezones(
    backend: base.SearchBackend,
    tl_names: dict[str, str],
) -> list[TimezoneRecord]:
    """Extract Windows ``TimeZoneInformation`` records from the sketch."""
    res = _safe_backend_search(
        backend,
        filters.Text('ActiveTimeBias', field='message'),
        return_fields=['hostname', 'data_type'],
        limit=30,
    )
    if res is None or res.frame.empty:
        return []
    seen: set[tuple[str, str, int]] = set()
    records: list[TimezoneRecord] = []
    for ref, (_, row) in zip(res.refs, res.frame.iterrows()):
        msg = _coerce_str(row.get('message'))
        bias_match = _ACTIVE_BIAS_RE.search(msg)
        if not bias_match:
            continue
        active_bias = int(bias_match.group(1))
        std_match = _BIAS_RE.search(msg)
        std_bias = int(std_match.group(1)) if std_match else None
        key_match = _TZ_KEY_NAME_RE.search(msg)
        tz_name = key_match.group(1).strip() if key_match else ''
        tl_id = ref.collection
        dedup_key = (tl_id, tz_name, active_bias)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        records.append(TimezoneRecord(
            timeline_id=tl_id,
            timeline_name=tl_names.get(tl_id, tl_id),
            timezone_key_name=tz_name,
            active_time_bias_min=active_bias,
            standard_bias_min=std_bias,
            hostname=_row_first(row, 'hostname', 'computer_name'),
        ))
    return records


def _row_timestamp(row: pd.Series) -> tuple[str, datetime.datetime | None]:
    """Extract ISO timestamp string and parsed datetime from a result row."""
    raw = _row_first(row, 'datetime', 'timestamp')
    return raw, _parse_iso(raw)


def _correlate_http_downloads(
    backend: base.SearchBackend,
    tl_names: dict[str, str],
) -> tuple[list[ClockDelta], list[str]]:
    """Correlate HTTP file downloads against host filesystem events."""
    http_res = _safe_backend_search(
        backend,
        filters.all_of(
            filters.eq('data_type', 'network:http'),
            filters.Or((
                filters.Text('.exe', field='message'),
                filters.Text('.zip', field='message'),
                filters.Text('.ps1', field='message'),
                filters.Text('.msi', field='message'),
            )),
        ),
        return_fields=['uri', 'url', 'host', 'src_ip', 'dst_ip'],
        limit=50,
    )
    if http_res is None or http_res.frame.empty:
        http_res = _safe_backend_search(
            backend,
            filters.eq('data_type', 'network:http'),
            return_fields=['uri', 'url', 'host', 'src_ip', 'dst_ip'],
            limit=50,
        )
    if http_res is None or http_res.frame.empty:
        return [], []

    file_hits: dict[str, tuple[str, list[tuple[str, datetime.datetime]]]] = {}
    date_checks: list[str] = []
    for ref, (_, row) in zip(http_res.refs, http_res.frame.iterrows()):
        ts_str, net_dt = _row_timestamp(row)
        if net_dt is None:
            continue
        msg = _coerce_str(row.get('message'))
        uri = _row_first(row, 'uri', 'url')
        hdr_match = _HTTP_DATE_HDR_RE.search(msg)
        if hdr_match and len(date_checks) < 3:
            try:
                hdr_dt = email.utils.parsedate_to_datetime(hdr_match.group(1))
                diff_s = (net_dt - hdr_dt).total_seconds()
                date_checks.append(
                    'HTTP Date header ({0:s}) vs event ({1:s}) '
                    'in {2:s}: delta={3:+.1f}s'.format(
                        hdr_match.group(1), ts_str,
                        tl_names.get(ref.collection, ref.collection), diff_s,
                    )
                )
            except (TypeError, ValueError):
                pass
        match = _HTTP_FILE_RE.search(uri) or _HTTP_FILE_RE.search(msg)
        if not match:
            continue
        fname = match.group(1)
        key = fname.lower()
        if key not in file_hits:
            if len(file_hits) >= 4:
                continue
            file_hits[key] = (fname, [])
        if len(file_hits[key][1]) < 8:
            file_hits[key][1].append((ref.collection, net_dt))

    deltas: list[ClockDelta] = []
    for fname, net_events in list(file_hits.values())[:3]:
        host_res = _safe_backend_search(
            backend,
            filters.Text(fname, field='message'),
            return_fields=['data_type', 'filename'],
            limit=40,
        )
        if host_res is None or host_res.frame.empty:
            continue
        net_tls = {tl for tl, _ in net_events}
        best_by_tl: dict[str, tuple[float, str, str, str]] = {}
        for ref, (_, row) in zip(host_res.refs, host_res.frame.iterrows()):
            if ref.collection in net_tls:
                continue
            dt_val = _coerce_str(row.get('data_type')).lower()
            if dt_val.startswith('network:'):
                continue
            host_str, host_dt = _row_timestamp(row)
            if host_dt is None:
                continue
            for net_tl, net_dt in net_events:
                diff_s = (host_dt - net_dt).total_seconds()
                if abs(diff_s) > _MAX_CORRELATION_WINDOW_S:
                    continue
                prev = best_by_tl.get(ref.collection)
                if prev is None or abs(diff_s) < abs(prev[0]):
                    best_by_tl[ref.collection] = (
                        diff_s, host_str, net_tl, net_dt.isoformat(),
                    )
        for host_tl, (diff_s, host_str, net_tl, net_iso) in best_by_tl.items():
            deltas.append(ClockDelta(
                host_timeline_id=host_tl,
                host_timeline_name=tl_names.get(host_tl, host_tl),
                network_timeline_id=net_tl,
                network_timeline_name=tl_names.get(net_tl, net_tl),
                anchor='http_download:{0:s}'.format(fname),
                host_timestamp=host_str,
                network_timestamp=net_iso,
                offset_seconds=diff_s,
            ))
    return deltas, date_checks


def _correlate_rdp_logons(
    backend: base.SearchBackend,
    tl_names: dict[str, str],
) -> list[ClockDelta]:
    """Correlate ``network:rdp`` flows against Windows EVTX logon records."""
    rdp_res = _safe_backend_search(
        backend,
        filters.eq('data_type', 'network:rdp'),
        return_fields=['src_ip', 'dst_ip'],
        limit=30,
    )
    if rdp_res is None or rdp_res.frame.empty:
        return []
    first_by_ip: dict[str, tuple[str, datetime.datetime]] = {}
    for ref, (_, row) in zip(rdp_res.refs, rdp_res.frame.iterrows()):
        _, net_dt = _row_timestamp(row)
        if net_dt is None:
            continue
        ip = _row_first(row, 'src_ip', 'source_ip')
        if not ip:
            match = _IPV4_RE.search(_coerce_str(row.get('message')))
            ip = match.group(0) if match else ''
        if not ip or ip in first_by_ip:
            continue
        first_by_ip[ip] = (ref.collection, net_dt)
        if len(first_by_ip) >= 2:
            break

    deltas: list[ClockDelta] = []
    for ip, (net_tl, net_dt) in first_by_ip.items():
        evtx_res = _safe_backend_search(
            backend,
            filters.all_of(
                filters.eq('data_type', 'windows:evtx:record'),
                filters.Text(ip, field='message'),
            ),
            return_fields=['event_identifier', 'data_type'],
            limit=30,
        )
        if evtx_res is None or evtx_res.frame.empty:
            continue
        best_by_tl: dict[str, tuple[float, str]] = {}
        for ref, (_, row) in zip(evtx_res.refs, evtx_res.frame.iterrows()):
            if ref.collection == net_tl:
                continue
            host_str, host_dt = _row_timestamp(row)
            if host_dt is None:
                continue
            diff_s = (host_dt - net_dt).total_seconds()
            if abs(diff_s) > _MAX_CORRELATION_WINDOW_S:
                continue
            prev = best_by_tl.get(ref.collection)
            if prev is None or abs(diff_s) < abs(prev[0]):
                best_by_tl[ref.collection] = (diff_s, host_str)
        for host_tl, (diff_s, host_str) in best_by_tl.items():
            deltas.append(ClockDelta(
                host_timeline_id=host_tl,
                host_timeline_name=tl_names.get(host_tl, host_tl),
                network_timeline_id=net_tl,
                network_timeline_name=tl_names.get(net_tl, net_tl),
                anchor='rdp_ip:{0:s}'.format(ip),
                host_timestamp=host_str,
                network_timestamp=net_dt.isoformat(),
                offset_seconds=diff_s,
            ))
    return deltas


def detect_clock_skew(
    backend: base.SearchBackend,
    *,
    schema: dict[str, Any] | None = None,
    timelines: list[dict[str, Any]] | None = None,
) -> ClockSkewReport:
    """Detect timezone configuration and cross-timeline clock skew.

    Inspects Windows ``TimeZoneInformation`` registry entries and, when
    both host and network timelines exist, correlates matching HTTP
    downloads and RDP sessions to measure ``host_ts - network_ts`` and
    establish which clock is authoritative True UTC.

    Args:
        backend: Active ``SearchBackend`` for the sketch.
        schema: Optional schema dict from ``describe_schema()``.
        timelines: Optional per-timeline metadata from
            ``describe_timelines()``.

    Returns:
        Structured ``ClockSkewReport``.
    """
    tl_names = _timeline_name_map(timelines)
    sources = [str(s).lower() for s in ((schema or {}).get('data_sources') or ())]
    has_host = not sources or any(
        any(src.startswith(p) for p in _HOST_DATA_PREFIXES) for src in sources
    )
    has_net = not sources or any(
        any(src.startswith(p) for p in _NET_DATA_PREFIXES) for src in sources
    )

    timezones = _collect_timezones(backend, tl_names) if has_host else []
    deltas: list[ClockDelta] = []
    date_checks: list[str] = []

    if has_host and has_net:
        http_deltas, date_checks = _correlate_http_downloads(backend, tl_names)
        deltas.extend(http_deltas)
        if len(deltas) < 2:
            deltas.extend(_correlate_rdp_logons(backend, tl_names))

    median_offset: float | None = None
    skew_detected = False
    advisories: list[str] = []

    if deltas:
        median_offset = float(
            statistics.median(d.offset_seconds for d in deltas)
        )
        skew_detected = abs(median_offset) >= _MIN_SIGNIFICANT_SKEW_S

    if skew_detected and median_offset is not None:
        direction = 'fast (ahead of)' if median_offset > 0 else 'slow (behind)'
        mins = abs(median_offset) / 60.0
        advisories.append(
            'Significant clock skew detected: host timeline timestamps are '
            '~{0:.1f} min ({1:+.1f}s) {2:s} network/PCAP timestamps.'.format(
                mins, median_offset, direction,
            )
        )
        if timezones:
            tz_summary = ', '.join(dict.fromkeys(
                '{0:s} ({1:s})'.format(
                    tz.timezone_key_name or 'unknown', tz.utc_offset_label,
                )
                for tz in timezones
            ))
            advisories.append(
                'Check Windows TimeZoneInformation ({0:s}) — a 60-minute '
                'offset commonly occurs when a VM local clock and Windows '
                'timezone setting disagree by 1 hour (making Windows UTC '
                '1 hour off while network/PCAP capture is true UTC).'.format(
                    tz_summary,
                )
            )
        advisories.append(
            'Use ONE canonical True UTC clock consistently across every '
            'report section (Chronology, IOCs, MITRE ATT&CK, and Notes), '
            'and explicitly label any raw skewed host timestamp.'
        )
    elif has_host and has_net and not deltas:
        advisories.append(
            'Both host and network timelines are present, but no automatic '
            'HTTP/RDP correlation anchor matched; manually compare a shared '
            'network/host event to rule out clock skew.'
        )

    return ClockSkewReport(
        timezones=timezones,
        deltas=deltas,
        http_date_checks=date_checks,
        median_offset_seconds=median_offset,
        skew_detected=skew_detected,
        advisories=advisories,
    )


def clock_skew_signals(
    backend: base.SearchBackend,
    *,
    schema: dict[str, Any] | None = None,
    timelines: list[dict[str, Any]] | None = None,
) -> list[TamperingSignal]:
    """Convert significant cross-timeline clock skew into a ``TamperingSignal``.

    Allows the batch CLI anti-forensics pass to surface host-vs-network
    clock skew alongside other timestamp anomalies so both the reporter
    and ``CompileReport`` receive the True UTC advisory automatically.
    """
    report = detect_clock_skew(backend, schema=schema, timelines=timelines)
    if not report.skew_detected or report.median_offset_seconds is None:
        return []
    offset_s = report.median_offset_seconds
    direction = 'ahead of' if offset_s > 0 else 'behind'
    tz_part = ''
    if report.timezones:
        tz_labels = list(dict.fromkeys(
            '{0:s} ({1:s})'.format(
                tz.timezone_key_name or 'unknown', tz.utc_offset_label,
            )
            for tz in report.timezones
        ))
        tz_part = ' Windows TimeZoneInformation: {0:s}.'.format(
            ', '.join(tz_labels),
        )
    summary = (
        'Cross-timeline clock skew detected: host timeline timestamps are '
        '~{0:.1f} min ({1:+.1f}s) {2:s} network/PCAP timestamps.{3:s} '
        'Normalize all report timestamps to ONE canonical True UTC clock.'
    ).format(abs(offset_s) / 60.0, offset_s, direction, tz_part)
    return [
        TamperingSignal(
            kind=TamperingKind.TIMESTAMP_ANOMALY,
            evidence_summary=summary,
            detector='clock_skew',
            confidence=0.85,
        ),
    ]
