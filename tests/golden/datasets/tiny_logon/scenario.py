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
"""Tiny handcrafted fixture: a single successful logon investigation.

Smallest realistic scenario for the golden harness. One sub-question,
one query, one finding, one hypothesis. The fixture's ground truth
is captured in ``spec.yaml``; this module only produces the canned
DSPy responses and the event rows the fake sketch returns.
"""

from __future__ import annotations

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
    {'name': 'logon_type', 'type': 'long'},
]


def _logon_events() -> pd.DataFrame:
    """Return three Windows 4624 rows for user alice on HOST-A."""
    rows = [
        {
            'datetime': '2026-04-10T09:15:00Z',
            'event_id': 4624,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'HOST-A',
            'username': 'alice',
            'data_type': 'windows:evtx:record',
            'message': (
                'User alice logged on to HOST-A '
                '(interactive).'
            ),
            'logon_type': 2,
        },
        {
            'datetime': '2026-04-10T09:47:00Z',
            'event_id': 4624,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'HOST-A',
            'username': 'alice',
            'data_type': 'windows:evtx:record',
            'message': (
                'User alice logged on to HOST-A '
                '(network).'
            ),
            'logon_type': 3,
        },
        {
            'datetime': '2026-04-10T10:02:00Z',
            'event_id': 4624,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'HOST-A',
            'username': 'alice',
            'data_type': 'windows:evtx:record',
            'message': (
                'User alice logged on to HOST-A '
                '(remote interactive).'
            ),
            'logon_type': 10,
        },
    ]
    return pd.DataFrame(rows)


_LOGON_DF = _logon_events()


_SCHEMA = SchemaSummary(
    total_events=500,
    time_range_start='2026-04-10T00:00:00Z',
    time_range_end='2026-04-10T23:59:59Z',
    data_sources=['windows:evtx:record'],
    key_fields=[
        FieldInfo(
            name='event_id', field_type='long',
            cardinality=1,
            sample_values=['4624'],
        ),
        FieldInfo(
            name='hostname', field_type='text',
            cardinality=1,
            sample_values=['HOST-A'],
        ),
        FieldInfo(
            name='username', field_type='text',
            cardinality=1,
            sample_values=['alice'],
        ),
    ],
    description=(
        'Tiny EVTX dataset: three 4624 logons for alice '
        'on HOST-A over one hour on 2026-04-10.'
    ),
    data_coverage_summary='windows_logon',
)


_PLAN = InvestigationPlan(
    sub_questions=[
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Did alice log on to HOST-A on '
                '2026-04-10?'
            ),
            data_requirements=(
                'windows:evtx:record with event_id 4624 '
                'and username alice'
            ),
            priority=1,
            suggested_query_type='search',
        ),
    ],
    reasoning=(
        'Single-host, single-user logon question — one '
        'targeted 4624 query is enough.'
    ),
)


_ASSESSMENT = InvestigationAssessment(
    is_complete=True,
    missing_aspects=[],
    conclusion=(
        'Yes — three successful logons by alice to '
        'HOST-A on 2026-04-10 between 09:15 and 10:02 '
        '(logon types 2, 3, 10).'
    ),
    confidence=0.9,
)


_REPORT = InvestigationReport(
    executive_summary=(
        'User alice logged on to HOST-A three times on '
        '2026-04-10: an interactive logon at 09:15, a '
        'network logon at 09:47, and a remote '
        'interactive logon at 10:02 '
        '(MITRE ATT&CK T1078).'
    ),
    detailed_findings_markdown=(
        '## Logon activity\n'
        '- 09:15 — logon_type 2 (interactive)\n'
        '- 09:47 — logon_type 3 (network)\n'
        '- 10:02 — logon_type 10 (remote interactive)\n'
    ),
    recommendations=[
        'Confirm the remote interactive logon at 10:02 '
        'matches alice\'s known working location.',
    ],
    unanswered_aspects=[],
    confidence=0.9,
)


_HYPOTHESES_FINAL = [
    Hypothesis(
        statement=(
            'alice used valid credentials to log on to '
            'HOST-A on 2026-04-10.'
        ),
        supporting_techniques=['T1078'],
        status='supported',
        supporting_findings=[0],
        contradicting_findings=[],
        confidence=0.85,
    ),
]


_HYPOTHESES_REFINED = _HYPOTHESES_FINAL


# Agentic runner: the worker's tool calls, keyed by sub-question.
_WORKER_SCRIPTS = {
    'alice log on': [
        ('search', {'query': 'event_id:4624 AND username:alice'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'alice logged on to HOST-A three times on '
                       '2026-04-10 (4624 logon types 2, 3 and 10).',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
}


def build_scenario() -> E2EScenario:
    """Return the tiny_logon scenario."""
    return E2EScenario(
        worker_scripts=_WORKER_SCRIPTS,
        question=(
            'Did user alice log on to HOST-A on '
            '2026-04-10?'
        ),
        sketch_id=1,
        total_events=500,
        field_mappings=_FIELD_MAPPINGS,
        query_results={
            'event_id:4624': (
                _LOGON_DF,
                _LOGON_DF.to_dict('records'),
            ),
        },
        schema_summary=dspy.Prediction(
            schema_summary=_SCHEMA,
        ),
        tactic_ids=dspy.Prediction(tactic_ids=['TA0008']),
        investigation_plan=dspy.Prediction(
            investigation_plan=_PLAN,
        ),
        assessment_responses=[
            dspy.Prediction(assessment=_ASSESSMENT),
        ],
        correlate_responses=[
            dspy.Prediction(
                correlation_result=CorrelationResult(
                    correlations=[
                        Correlation(
                            finding_indices=[0],
                            relationship_type=(
                                'single_finding'
                            ),
                            narrative=(
                                'Single finding — no '
                                'correlation needed.'
                            ),
                        ),
                    ],
                    attack_timeline=(
                        '09:15 interactive, 09:47 '
                        'network, 10:02 remote.'
                    ),
                ),
            ),
        ],
        report=dspy.Prediction(report=_REPORT),
    )
