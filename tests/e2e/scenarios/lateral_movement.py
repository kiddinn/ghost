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
"""Canned scenario: Windows lateral-movement happy path.

Drives a single-iteration investigation where every sub-question
returns plausible event counts, every relevance check passes, and the
assessment declares the investigation complete. Used by
``test_lateral_movement.py`` to assert the orchestration pipeline
reaches report compilation without any network or LLM calls.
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
    {'name': 'logon_type', 'type': 'long'},
]


def _evtx_events(count: int, *, base_id: int) -> pd.DataFrame:
    """Build a DataFrame of plausible Windows EVTX event rows."""
    rows = []
    for idx in range(count):
        rows.append({
            'datetime': (
                '2026-03-{0:02d}T{1:02d}:00:00Z'.format(
                    1 + (idx % 20), idx % 24,
                )
            ),
            'event_id': base_id,
            'source_name': 'Microsoft-Windows-Security-Auditing',
            'hostname': 'WS-{0:02d}'.format(idx % 6),
            'username': 'user{0:d}'.format(idx % 4),
            'data_type': 'windows:evtx:record',
            'message': (
                'Event {0:d} on host WS-{1:02d}'.format(
                    base_id, idx % 6,
                )
            ),
            'logon_type': 3 if idx % 2 == 0 else 10,
        })
    return pd.DataFrame(rows)


_REMOTE_LOGON_DF = _evtx_events(25, base_id=4624)
_PSEXEC_DF = _evtx_events(8, base_id=7045)
_RDP_DF = _evtx_events(12, base_id=4624)


_SCHEMA_SUMMARY = SchemaSummary(
    total_events=50000,
    time_range_start='2026-03-01T00:00:00Z',
    time_range_end='2026-03-20T00:00:00Z',
    data_sources=['windows:evtx:record'],
    key_fields=[
        FieldInfo(
            name='event_id', field_type='long',
            cardinality=42,
            sample_values=['4624', '4625', '7045'],
        ),
        FieldInfo(
            name='hostname', field_type='text',
            cardinality=6,
            sample_values=['WS-00', 'WS-01', 'WS-02'],
        ),
        FieldInfo(
            name='username', field_type='text',
            cardinality=4,
            sample_values=['user0', 'user1', 'user2'],
        ),
        FieldInfo(
            name='logon_type', field_type='long',
            cardinality=3,
            sample_values=['3', '10'],
        ),
    ],
    description=(
        'Windows EVTX dataset covering 20 days across 6 hosts '
        'with security auditing events.'
    ),
    data_coverage_summary='windows_logon; rdp; service_install',
)


_PLAN = InvestigationPlan(
    sub_questions=[
        SubQuestion(
            hypothesis='test hypothesis.',
            question=(
                'What remote logon events (4624 type 3/10) '
                'occurred?'
            ),
            data_requirements=(
                'windows:evtx:record with event_id and '
                'logon_type'
            ),
            priority=1,
            suggested_query_type='search',
        ),
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Were there PsExec or remote service '
                'installations?'
            ),
            data_requirements=(
                'windows:evtx:record event_id 7045 and '
                'service-related messages'
            ),
            priority=2,
            suggested_query_type='search',
        ),
        SubQuestion(
            hypothesis='test hypothesis.',
            question='What RDP connections were established?',
            data_requirements=(
                'windows:evtx:record logon events with '
                'logon_type 10 (RDP)'
            ),
            priority=3,
            suggested_query_type='search',
        ),
    ],
    reasoning=(
        'Cover lateral movement via network logons, remote '
        'service creation, and RDP sessions.'
    ),
)


_ASSESSMENT = InvestigationAssessment(
    is_complete=True,
    missing_aspects=[],
    conclusion=(
        'Lateral movement evidence is sufficient: remote '
        'logons, service installations, and RDP connections '
        'were all observed.'
    ),
    confidence=0.85,
)


_REPORT = InvestigationReport(
    executive_summary=(
        'Lateral movement occurred: 45 events across three '
        'sub-questions confirm remote logons, service '
        'installs, and RDP sessions between six hosts.'
    ),
    detailed_findings_markdown=(
        '## Remote logons\n25 events.\n\n'
        '## Service installations\n8 events.\n\n'
        '## RDP sessions\n12 events.\n'
    ),
    recommendations=[
        'Review the 6 hosts for persistence artefacts.',
        'Audit service accounts for anomalous use.',
    ],
    unanswered_aspects=[],
    confidence=0.85,
)


_HYPOTHESES_FINAL = [
    Hypothesis(
        statement=(
            'An actor pivoted between Windows hosts using '
            'stolen credentials and remote services.'
        ),
        supporting_techniques=['T1021.001', 'T1021.002'],
        status='supported',
        supporting_findings=[0, 1, 2],
        contradicting_findings=[],
        confidence=0.8,
    ),
]


_HYPOTHESES_REFINED = [
    Hypothesis(
        statement=(
            'Credential-reuse lateral movement between six '
            'workstations via logon_type 3/10 and PSExec '
            'service creation.'
        ),
        supporting_techniques=['T1021.001', 'T1021.002'],
        status='supported',
        supporting_findings=[0, 1, 2],
        contradicting_findings=[],
        confidence=0.85,
    ),
]


# Agentic runner: the worker's tool calls, keyed by sub-question.
_WORKER_SCRIPTS = {
    'remote logon events': [
        ('search', {'query': 'event_id:4624 AND logon_type:(3 OR 10)'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'Remote 4624 logons of type 3 and 10 occurred.',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
    'psexec': [
        ('search', {'query': 'event_id:7045'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'Remote service installations (7045) occurred.',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
    'rdp connections': [
        ('search', {'query': 'logon_type:10 AND rdp'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'RDP connections (logon type 10) were made.',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
}


def build_scenario() -> E2EScenario:
    """Return the Windows lateral-movement happy-path scenario."""
    return E2EScenario(
        worker_scripts=_WORKER_SCRIPTS,
        question='Was there lateral movement in the environment?',
        sketch_id=42,
        total_events=50000,
        field_mappings=_FIELD_MAPPINGS,
        query_results={
            'logon_type:(3 or 10)': (
                _REMOTE_LOGON_DF,
                _REMOTE_LOGON_DF.to_dict('records'),
            ),
            'event_id:7045': (
                _PSEXEC_DF,
                _PSEXEC_DF.to_dict('records'),
            ),
            'logon_type:10 and rdp': (
                _RDP_DF,
                _RDP_DF.to_dict('records'),
            ),
        },
        schema_summary=dspy.Prediction(
            schema_summary=_SCHEMA_SUMMARY,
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
                            finding_indices=[0, 1, 2],
                            relationship_type='attack_chain',
                            narrative=(
                                'Remote logons preceded '
                                'service installs which '
                                'led to RDP sessions.'
                            ),
                        ),
                    ],
                    attack_timeline=(
                        'T+0 remote logon -> T+5m service '
                        'install -> T+10m RDP.'
                    ),
                ),
            ),
        ],
        report=dspy.Prediction(report=_REPORT),
    )
