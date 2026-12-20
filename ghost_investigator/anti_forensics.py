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

import datetime
import logging
import re
from collections.abc import Callable
from typing import TYPE_CHECKING

import pandas as pd

from ghost_investigator import backends
from ghost_investigator import evidence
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
