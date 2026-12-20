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
"""Golden fixture: cleared Security log silences a logon question.

The sketch contains a single ``windows:evtx:record`` 1102 event
(Security log cleared) on HOST1 the day before the analyst's
window. The orchestrator's anti-forensics scanner runs once
before the main loop and produces a ``LOG_CLEARED`` signal.
The investigator then asks whether anyone logged on to HOST1
during that window; the search returns zero rows, the
negative-evidence interpreter promotes the result to NEGATIVE,
and the gate attaches the LOG_CLEARED tampering signal as
``tampering_risk`` so the analyst sees that the absence of
evidence is unreliable.

The report renderer emits the ``Evidence Reliability`` section
above ``Supporting Observations`` and an inline
``tampering caveat`` next to the cited NEGATIVE claim.
"""

from __future__ import annotations

import dspy
import pandas as pd

from tests.conftest import E2EScenario
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.query import (
    FieldInfo,
    SchemaSummary,
)
from ghost_investigator.sigs.report import (
    InvestigationReport,
    ReportClaim,
)


_FIELD_MAPPINGS: list[dict] = [
    {'name': 'datetime', 'type': 'date'},
    {'name': 'event_id', 'type': 'long'},
    {'name': 'event_identifier', 'type': 'long'},
    {'name': 'source_name', 'type': 'text'},
    {'name': 'hostname', 'type': 'text'},
    {'name': 'username', 'type': 'text'},
    {'name': 'data_type', 'type': 'text'},
    {'name': 'message', 'type': 'text'},
    {'name': '_id', 'type': 'text'},
]


def _log_cleared_events() -> pd.DataFrame:
    """Return the 1102 Security log cleared row on HOST1."""
    return pd.DataFrame([
        {
            'datetime': '2026-04-09T01:00:00Z',
            'event_identifier': 1102,
            'event_id': 1102,
            'source_name': (
                'Microsoft-Windows-Eventlog'
            ),
            'hostname': 'HOST1',
            'username': 'CORP\\admin',
            'user': 'CORP\\admin',
            'data_type': 'windows:evtx:record',
            'message': (
                'The audit log was cleared. '
                'Subject: CORP\\admin.'
            ),
            '_id': 'evt-1102-host1',
        },
    ])


_LOG_CLEARED_DF = _log_cleared_events()
_EMPTY_LOGON_DF = pd.DataFrame(
    columns=[
        'datetime', 'event_id', 'hostname',
        'username', 'data_type', 'message',
    ],
)


_SCHEMA = SchemaSummary(
    total_events=420,
    time_range_start='2026-04-08T00:00:00Z',
    time_range_end='2026-04-15T23:59:59Z',
    data_sources=['windows:evtx:record'],
    key_fields=[
        FieldInfo(
            name='event_identifier', field_type='long',
            cardinality=2,
            sample_values=['4624', '1102'],
        ),
        FieldInfo(
            name='hostname', field_type='text',
            cardinality=1,
            sample_values=['HOST1'],
        ),
    ],
    description=(
        'Tiny EVTX sketch covering 2026-04-08..15: a '
        'single 1102 audit-log-clear on HOST1 plus a '
        'long quiet stretch.'
    ),
    data_coverage_summary='windows_logon',
)


_PLAN = InvestigationPlan(
    sub_questions=[
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Did anyone successfully log on to '
                'HOST1 between 2026-04-09 and '
                '2026-04-10?'
            ),
            data_requirements=(
                'windows:evtx:record event_id 4624 '
                'on HOST1 during the window'
            ),
            priority=1,
            suggested_query_type='search',
        ),
    ],
    reasoning=(
        'The analyst wants confirmation that the '
        'window is clean — a successful 4624 in '
        'that range would refute the hypothesis.'
    ),
)


_ASSESSMENT = InvestigationAssessment(
    is_complete=True,
    missing_aspects=[],
    conclusion=(
        'No 4624 logons were observed on HOST1 in '
        'the requested window, but the Security '
        'log was cleared the day prior — treat the '
        'absence as unreliable.'
    ),
    confidence=0.7,
)


_CLAIMS = [
    ReportClaim(
        text=(
            'No successful logons were observed on '
            'HOST1 between 2026-04-09 and 2026-04-10.'
        ),
        tier='key',
        cited_finding_indices=[0],
    ),
]


_REPORT = InvestigationReport(
    executive_summary=(
        'No successful 4624 logons were observed on '
        'HOST1 between 2026-04-09 and 2026-04-10. '
        'However, the Windows Security log was '
        'cleared on HOST1 on 2026-04-09 — the '
        'absence of evidence cannot be trusted.'
    ),
    detailed_findings_markdown=(
        '## Legacy narrative\nFallback markdown.\n'
    ),
    recommendations=[
        'Re-ingest backup copies of HOST1 Security '
        'log from EDR before drawing conclusions.',
    ],
    unanswered_aspects=[],
    confidence=0.7,
    claims=_CLAIMS,
)


# Agentic runner: the worker's tool calls, keyed by sub-question.
_WORKER_SCRIPTS = {
    'log on to host1': [
        ('coverage', {'data_types': ['windows:evtx:record']}),
        ('search', {'query': 'event_id:4624 AND hostname:HOST1'}),
        # The absence rule asks for one re-check before recording.
        ('search', {'query': 'event_identifier:4624 AND hostname:HOST1'}),
        ('record_finding', {
            'status': 'negative', 'basis': 'absent_in_covered_source',
            'summary': 'No successful 4624 logon on HOST1 between '
                       '2026-04-09 and 2026-04-10.',
            'absent_data_types': ['windows:evtx:record'],
            'stance': 'refutes',
        }),
    ],
}


def build_scenario() -> E2EScenario:
    """Return the tampered_logs scenario."""
    return E2EScenario(
        worker_scripts=_WORKER_SCRIPTS,
        question=(
            'Did anyone successfully log on to '
            'HOST1 between 2026-04-09 and '
            '2026-04-10?'
        ),
        sketch_id=42,
        total_events=420,
        field_mappings=_FIELD_MAPPINGS,
        query_results={
            # Anti-forensics scanner's log_cleared
            # detector runs first; its query is
            # ``event_identifier:(1102 OR 104)`` —
            # the substring below routes it to the
            # cleared-log row.
            'event_identifier:(1102': (
                _LOG_CLEARED_DF,
                _LOG_CLEARED_DF.to_dict('records'),
            ),
            # The investigator's logon search
            # finds nothing.
            'event_id:4624': (
                _EMPTY_LOGON_DF,
                [],
            ),
        },
        schema_summary=dspy.Prediction(
            schema_summary=_SCHEMA,
        ),
        tactic_ids=dspy.Prediction(
            tactic_ids=['TA0005'],
        ),
        investigation_plan=dspy.Prediction(
            investigation_plan=_PLAN,
        ),
        assessment_responses=[
            dspy.Prediction(assessment=_ASSESSMENT),
        ],
        correlate_responses=[],
        report=dspy.Prediction(report=_REPORT),
    )
