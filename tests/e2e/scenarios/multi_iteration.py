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
"""Canned scenario: multi-iteration initial-access investigation.

Drives a two-iteration investigation that exercises gap assessment,
follow-up generation, hypothesis evolution, and cross-finding
correlation.

**Iteration 1** — two sub-questions:
  1. "Were suspicious email attachments opened?" → 5 events (ANSWERED)
  2. "Were there downloads from suspicious URLs?" → 0 events (PARTIAL
     via significant negative evidence — chrome:history present but
     no downloads found)

Assessment 1 declares the investigation incomplete with two missing
aspects, which triggers follow-up generation.

**Iteration 2** — one follow-up sub-question:
  3. "Were there PowerShell executions after document opens?" → 15
     events (ANSWERED)

After iteration 2, three substantive findings exist (2 ANSWERED +
1 PARTIAL), which triggers correlation and hypothesis refinement.
Assessment 2 declares the investigation complete.
"""

import dspy
import pandas as pd

from tests.conftest import E2EScenario
from tests.e2e.scripted_worker import CITE_HITS
from ghost_investigator.sigs.assessment import (
    Hypothesis,
    InvestigationAssessment,
)
from ghost_investigator.sigs.correlation import (
    Correlation,
    CorrelationResult,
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
)


_FIELD_MAPPINGS: list[dict] = [
    {'name': 'datetime', 'type': 'date'},
    {'name': 'event_id', 'type': 'long'},
    {'name': 'source_name', 'type': 'text'},
    {'name': 'hostname', 'type': 'text'},
    {'name': 'username', 'type': 'text'},
    {'name': 'data_type', 'type': 'text'},
    {'name': 'message', 'type': 'text'},
    {'name': 'url', 'type': 'text'},
    {'name': 'title', 'type': 'text'},
]


def _evtx_events(count: int, *, base_id: int) -> pd.DataFrame:
    """Build a DataFrame of plausible Windows EVTX event rows."""
    rows = []
    for idx in range(count):
        rows.append({
            'datetime': (
                '2026-01-{0:02d}T{1:02d}:15:00Z'.format(
                    5 + (idx % 20), idx % 24,
                )
            ),
            'event_id': base_id,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'WS-{0:02d}'.format(idx % 4),
            'username': 'analyst{0:d}'.format(idx % 3),
            'data_type': 'windows:evtx:record',
            'message': (
                'Event {0:d} on host WS-{1:02d}'.format(
                    base_id, idx % 4,
                )
            ),
        })
    return pd.DataFrame(rows)


_ATTACHMENT_DF = _evtx_events(5, base_id=4688)
_POWERSHELL_DF = _evtx_events(15, base_id=4104)


_SCHEMA_SUMMARY = SchemaSummary(
    total_events=100000,
    time_range_start='2026-01-01T00:00:00Z',
    time_range_end='2026-01-31T00:00:00Z',
    data_sources=[
        'windows:evtx:record', 'chrome:history',
    ],
    key_fields=[
        FieldInfo(
            name='event_id', field_type='long',
            cardinality=60,
            sample_values=['4688', '4104', '1'],
        ),
        FieldInfo(
            name='hostname', field_type='text',
            cardinality=4,
            sample_values=['WS-00', 'WS-01', 'WS-02'],
        ),
        FieldInfo(
            name='username', field_type='text',
            cardinality=3,
            sample_values=[
                'analyst0', 'analyst1', 'analyst2',
            ],
        ),
        FieldInfo(
            name='url', field_type='text',
            cardinality=500,
            sample_values=[
                'https://mail.example.com',
                'https://docs.example.com',
            ],
        ),
    ],
    description=(
        'Windows EVTX and Chrome browsing history across '
        '4 workstations over 31 days. Contains security '
        'auditing events, PowerShell script block logs, '
        'and browser navigation history.'
    ),
    data_coverage_summary=(
        'authentication; execution; browser_history'
    ),
)


# ---- Investigation plan (iteration 1) ----

_PLAN = InvestigationPlan(
    sub_questions=[
        SubQuestion(
            hypothesis='test hypothesis.',
            question=(
                'Were suspicious email attachments '
                'opened?'
            ),
            data_requirements=(
                'windows:evtx:record process creation '
                'events (event_id 4688) for Office or '
                'PDF processes spawned from email clients.'
            ),
            priority=1,
            suggested_query_type='search',
        ),
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Were there downloads from suspicious '
                'URLs?'
            ),
            data_requirements=(
                'chrome:history download events with '
                'URL and timestamp for suspicious or '
                'uncommon domains.'
            ),
            priority=2,
            suggested_query_type='search',
        ),
    ],
    reasoning=(
        'Initial access typically arrives via phishing '
        'attachments or drive-by downloads. Check both '
        'vectors using process creation and browser '
        'history.'
    ),
)


# ---- Query specs (3 total: 2 for iter 1, 1 for iter 2) ----


# ---- Assessment responses (2: incomplete + complete) ----

_ASSESSMENT_ITER1 = InvestigationAssessment(
    is_complete=False,
    missing_aspects=[
        'Check for macro execution',
        'Look for exploit indicators',
    ],
    conclusion=(
        'Email attachment process creation was found but '
        'no suspicious downloads observed. Macro '
        'execution and exploit indicators remain '
        'unchecked.'
    ),
    confidence=0.4,
)

_ASSESSMENT_ITER2 = InvestigationAssessment(
    is_complete=True,
    missing_aspects=[],
    conclusion=(
        'Email attachments triggered Office process '
        'creation which led to PowerShell execution. '
        'This is consistent with a phishing-based '
        'initial access vector. No suspicious browser '
        'downloads were found.'
    ),
    confidence=0.8,
)


# ---- Follow-up sub-question (generated after iter 1) ----

_FOLLOWUP = SubQuestion(
    hypothesis='test hypothesis.',
    question=(
        'Were there PowerShell executions after '
        'document opens?'
    ),
    data_requirements=(
        'windows:evtx:record PowerShell script block '
        'events (event_id 4104) indicating macro or '
        'exploit payload execution.'
    ),
    priority=1,
    suggested_query_type='search',
)


# ---- Negative evidence interpretation (SQ2 zero results) ----


# ---- Validate finding responses (SQ1 and SQ3) ----


# ---- Correlation (runs after iter 2, ≥3 substantive) ----

_CORRELATION = dspy.Prediction(
    correlation_result=CorrelationResult(
        correlations=[
            Correlation(
                finding_indices=[0, 2],
                relationship_type='attack_chain',
                narrative=(
                    'Email attachment opens (finding 0) '
                    'preceded PowerShell execution '
                    '(finding 2), forming a classic '
                    'phishing → macro → payload chain.'
                ),
            ),
        ],
        attack_timeline=(
            'T+0 attachment opened -> T+2m PowerShell '
            'execution with encoded commands.'
        ),
    ),
)


# ---- Hypothesis tracking ----
# TA0002 (Execution) seeds one hypothesis because
# windows:evtx matches its data_types.

_HYPOTHESIS_INITIAL = Hypothesis(
    statement=(
        'Evidence of Execution activity is present'
    ),
    supporting_techniques=[],
    status='open',
    confidence=0.5,
)

_HYPOTHESIS_ITER1_UPDATE = Hypothesis(
    statement=(
        'Evidence of Execution activity is present'
    ),
    supporting_techniques=['T1204.002'],
    status='open',
    supporting_findings=[0],
    contradicting_findings=[],
    confidence=0.6,
)

_HYPOTHESIS_ITER2_UPDATE = Hypothesis(
    statement=(
        'Evidence of Execution activity is present'
    ),
    supporting_techniques=['T1204.002', 'T1059.001'],
    status='supported',
    supporting_findings=[0, 2],
    contradicting_findings=[],
    confidence=0.85,
)

_HYPOTHESIS_REFINED = Hypothesis(
    statement=(
        'Phishing email delivered a macro-enabled '
        'document that spawned PowerShell for '
        'post-exploitation.'
    ),
    supporting_techniques=['T1204.002', 'T1059.001'],
    status='supported',
    supporting_findings=[0, 2],
    contradicting_findings=[],
    confidence=0.85,
)


# ---- Report ----

_REPORT = InvestigationReport(
    executive_summary=(
        'Initial access was achieved via phishing: '
        'email attachments triggered Office process '
        'creation on 4 workstations, followed by '
        'PowerShell execution with encoded commands. '
        'No malicious browser downloads were found, '
        'but the absence is notable given that '
        'chrome:history data is present.'
    ),
    detailed_findings_markdown=(
        '## Email attachments\n5 process creation '
        'events.\n\n'
        '## Browser downloads\nNo results — '
        'chrome:history present but no download '
        'entries matched.\n\n'
        '## PowerShell execution\n15 script block '
        'events with suspicious invocations.\n'
    ),
    recommendations=[
        'Quarantine the 4 affected workstations.',
        'Extract and analyse the macro payloads.',
        'Check for persistence mechanisms.',
    ],
    unanswered_aspects=[],
    confidence=0.8,
)


# Agentic runner: the worker's tool calls, keyed by sub-question.
_WORKER_SCRIPTS = {
    'email attachments': [
        ('search', {'query': 'process_name:(winword OR excel)'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'Office documents were opened.',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
    'suspicious urls': [
        ('coverage', {'data_types': ['chrome:history']}),
        ('search', {'query': 'data_type:"chrome:history" AND url:*'}),
        ('record_finding', {
            'status': 'negative', 'basis': 'absent_in_covered_source',
            'summary': 'No suspicious downloads in browser history.',
            'absent_data_types': ['chrome:history'],
            'stance': 'refutes',
        }),
    ],
    'powershell': [
        ('search', {'query': 'message:(Invoke OR IEX)'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'PowerShell ran Invoke/IEX after the opens.',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
}


def build_scenario() -> E2EScenario:
    """Return the multi-iteration initial-access scenario."""
    return E2EScenario(
        worker_scripts=_WORKER_SCRIPTS,
        question='What was the initial access vector?',
        sketch_id=99,
        total_events=100000,
        field_mappings=_FIELD_MAPPINGS,
        query_results={
            'winword or excel': (
                _ATTACHMENT_DF,
                _ATTACHMENT_DF.to_dict('records'),
            ),
            'invoke or iex': (
                _POWERSHELL_DF,
                _POWERSHELL_DF.to_dict('records'),
            ),
        },
        schema_summary=dspy.Prediction(
            schema_summary=_SCHEMA_SUMMARY,
        ),
        tactic_ids=dspy.Prediction(
            tactic_ids=['TA0001', 'TA0002'],
        ),
        investigation_plan=dspy.Prediction(
            investigation_plan=_PLAN,
        ),
        assessment_responses=[
            dspy.Prediction(assessment=_ASSESSMENT_ITER1),
            dspy.Prediction(assessment=_ASSESSMENT_ITER2),
        ],
        followup_responses=[
            dspy.Prediction(
                followup_questions=[_FOLLOWUP],
            ),
        ],
        correlate_responses=[_CORRELATION],
        report=dspy.Prediction(report=_REPORT),
    )
