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
"""Golden fixture: disabled-account + successful-logon anomaly.

Two iterations. In iteration one the orchestrator lands two
findings for ``CORP\\jdoe``: an account-disabled event (4725) and
a successful interactive logon (4624). The deterministic scanner
flags the pair as ``entity_state_disjoint``; the arbiter classifies
the pair as ``GENUINE_ANOMALY``; the assessor's open-anomaly
override forces ``is_complete=False`` and injects a resolution
gap into ``missing_aspects``. Iteration two executes a
follow-up sub-question (an administrative state-change audit
event) and exits with ``is_complete=True`` after the contradiction
resolution budget is exhausted.

The fixture proves the full pipeline: cross-finding entity
resolution, cross-iteration detection, LLM arbitration, assessor
blocking, per-iteration budget, and the ``Conflicting Evidence``
reporter section.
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
    ReportClaim,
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


def _disabled_events() -> pd.DataFrame:
    """Return a 4725 account-disabled row for CORP\\jdoe."""
    return pd.DataFrame([
        {
            'datetime': '2026-04-10T08:00:00Z',
            'event_id': 4725,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'DC-1',
            'username': 'CORP\\jdoe',
            'data_type': 'windows:evtx:record',
            'message': (
                'A user account was disabled: '
                'CORP\\jdoe by CORP\\admin.'
            ),
            'logon_type': 0,
        },
    ])


def _logon_events() -> pd.DataFrame:
    """Return a 4624 successful-logon row for CORP\\jdoe."""
    return pd.DataFrame([
        {
            'datetime': '2026-04-10T10:15:00Z',
            'event_id': 4624,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'HOST-A',
            'username': 'CORP\\jdoe',
            'data_type': 'windows:evtx:record',
            'message': (
                'Successful logon for user '
                'CORP\\jdoe on HOST-A '
                '(interactive logon, type 2).'
            ),
            'logon_type': 2,
        },
    ])


def _state_change_events() -> pd.DataFrame:
    """Return a 4738 account-settings-changed row for jdoe."""
    return pd.DataFrame([
        {
            'datetime': '2026-04-10T10:14:45Z',
            'event_id': 4738,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'DC-1',
            'username': 'CORP\\jdoe',
            'data_type': 'windows:evtx:record',
            'message': (
                'Audit: account CORP\\jdoe '
                'settings modified by CORP\\admin '
                '15 seconds before the HOST-A '
                'session began.'
            ),
            'logon_type': 0,
        },
    ])


_DISABLED_DF = _disabled_events()
_LOGON_DF = _logon_events()
_STATE_CHANGE_DF = _state_change_events()


_SCHEMA = SchemaSummary(
    total_events=600,
    time_range_start='2026-04-10T00:00:00Z',
    time_range_end='2026-04-10T23:59:59Z',
    data_sources=['windows:evtx:record'],
    key_fields=[
        FieldInfo(
            name='event_id', field_type='long',
            cardinality=3,
            sample_values=['4624', '4725', '4738'],
        ),
        FieldInfo(
            name='hostname', field_type='text',
            cardinality=2,
            sample_values=['HOST-A', 'DC-1'],
        ),
        FieldInfo(
            name='username', field_type='text',
            cardinality=1,
            sample_values=['CORP\\jdoe'],
        ),
    ],
    description=(
        'Tiny EVTX sketch covering a disabled-account '
        'event, a successful logon, and an account '
        'state-change audit on 2026-04-10.'
    ),
    data_coverage_summary='windows_logon',
)


_PLAN = InvestigationPlan(
    sub_questions=[
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                "Is CORP\\jdoe's account currently "
                'disabled in Active Directory?'
            ),
            data_requirements=(
                'windows:evtx:record event_id 4725 '
                'naming CORP\\jdoe'
            ),
            priority=1,
            suggested_query_type='search',
        ),
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Did CORP\\jdoe have a successful '
                'logon to HOST-A on 2026-04-10?'
            ),
            data_requirements=(
                'windows:evtx:record event_id 4624 '
                'naming CORP\\jdoe on HOST-A'
            ),
            priority=1,
            suggested_query_type='search',
        ),
    ],
    reasoning=(
        'Establish the account status and observed '
        'authentication behaviour independently so a '
        'conflict between them becomes visible.'
    ),
)


_ASSESSMENT_ITER_1 = InvestigationAssessment(
    is_complete=True,
    missing_aspects=[],
    conclusion=(
        "Account 4725 disabled and 4624 logon both "
        'observed for CORP\\jdoe on 2026-04-10 — '
        'investigation would be complete on its face.'
    ),
    confidence=0.8,
)

_ASSESSMENT_ITER_2 = InvestigationAssessment(
    is_complete=True,
    missing_aspects=[],
    conclusion=(
        'The 4738 audit entry immediately before the '
        '4624 shows the account was briefly modified, '
        'which reconciles the disabled/logon conflict.'
    ),
    confidence=0.85,
)


_FOLLOWUP_QUESTIONS = [
    SubQuestion(
        hypothesis='test hypothesis.', question=(
            "Was CORP\\jdoe's account modified by "
            'an administrator around the logon '
            'time on 2026-04-10?'
        ),
        data_requirements=(
            'windows:evtx:record event_id 4738 '
            'naming CORP\\jdoe near 10:15'
        ),
        priority=1,
        suggested_query_type='search',
    ),
]


_HYPOTHESES_AFTER_ITER_1 = [
    Hypothesis(
        statement=(
            'CORP\\jdoe credentials were used for a '
            'valid logon despite the account being '
            'disabled in AD.'
        ),
        supporting_techniques=['T1078'],
        status='open',
        supporting_findings=[0, 1],
        contradicting_findings=[],
        confidence=0.5,
    ),
]

_HYPOTHESES_AFTER_ITER_2 = [
    Hypothesis(
        statement=(
            'An administrator briefly modified '
            "CORP\\jdoe's account state before the "
            'HOST-A logon at 10:15.'
        ),
        supporting_techniques=['T1078'],
        status='supported',
        supporting_findings=[0, 1, 2],
        contradicting_findings=[],
        confidence=0.8,
    ),
]


_CLAIMS = [
    ReportClaim(
        text=(
            'CORP\\jdoe was disabled in Active '
            'Directory earlier the same day.'
        ),
        tier='key',
        cited_finding_indices=[0],
    ),
    ReportClaim(
        text=(
            'CORP\\jdoe produced a successful logon '
            'to HOST-A at 10:15.'
        ),
        tier='key',
        cited_finding_indices=[1],
    ),
    ReportClaim(
        text=(
            'An administrative state-change audit '
            'entry immediately preceded the logon.'
        ),
        tier='supporting',
        cited_finding_indices=[2],
    ),
]


_REPORT = InvestigationReport(
    executive_summary=(
        'CORP\\jdoe produced a successful HOST-A '
        'logon on 2026-04-10 despite an earlier '
        'account-disabled event; an administrative '
        '4738 audit entry 15 seconds before the '
        'logon reconciles the two states '
        '(MITRE ATT&CK T1078).'
    ),
    detailed_findings_markdown=(
        '## Legacy narrative (MITRE ATT&CK T1078)\n'
        'Fallback markdown.\n'
    ),
    recommendations=[
        'Confirm the CORP\\admin administrator ran '
        'the account-settings change deliberately.',
    ],
    unanswered_aspects=[],
    confidence=0.85,
    claims=_CLAIMS,
)


# Agentic runner: the worker's tool calls, keyed by sub-question.
_WORKER_SCRIPTS = {
    'disabled in active directory': [
        ('search', {'query': 'event_id:4725 AND username:jdoe'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'CORP\\jdoe account is disabled (4725).',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
    'successful logon': [
        ('search', {'query': 'event_id:4624 AND username:jdoe'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'CORP\\jdoe had a successful logon to HOST-A '
                       'on 2026-04-10 (4624).',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
}


def build_scenario() -> E2EScenario:
    """Return the contradiction_scan scenario."""
    return E2EScenario(
        worker_scripts=_WORKER_SCRIPTS,
        question=(
            'Was CORP\\jdoe used for unauthorised '
            'logons on HOST-A on 2026-04-10?'
        ),
        sketch_id=3,
        total_events=600,
        field_mappings=_FIELD_MAPPINGS,
        query_results={
            'event_id:4725': (
                _DISABLED_DF,
                _DISABLED_DF.to_dict('records'),
            ),
            'event_id:4624': (
                _LOGON_DF,
                _LOGON_DF.to_dict('records'),
            ),
            'event_id:4738': (
                _STATE_CHANGE_DF,
                _STATE_CHANGE_DF.to_dict('records'),
            ),
        },
        schema_summary=dspy.Prediction(
            schema_summary=_SCHEMA,
        ),
        tactic_ids=dspy.Prediction(
            tactic_ids=['TA0006'],
        ),
        investigation_plan=dspy.Prediction(
            investigation_plan=_PLAN,
        ),
        assessment_responses=[
            dspy.Prediction(
                assessment=_ASSESSMENT_ITER_1,
            ),
            dspy.Prediction(
                assessment=_ASSESSMENT_ITER_2,
            ),
        ],
        followup_responses=[
            dspy.Prediction(
                followup_questions=_FOLLOWUP_QUESTIONS,
            ),
        ],
        correlate_responses=[
            dspy.Prediction(
                correlation_result=CorrelationResult(
                    correlations=[
                        Correlation(
                            finding_indices=[0, 1, 2],
                            relationship_type=(
                                'temporal_sequence'
                            ),
                            narrative=(
                                'Disable 08:00 -> '
                                'state-change 10:14:45 '
                                '-> logon 10:15.'
                            ),
                        ),
                    ],
                    attack_timeline=(
                        '08:00 account disabled; '
                        '10:14:45 state change; '
                        '10:15 HOST-A logon.'
                    ),
                ),
            ),
        ],
        detect_contradiction_responses=[
            dspy.Prediction(
                category='genuine_anomaly',
                explanation=(
                    "CORP\\jdoe's account is recorded "
                    'as disabled yet produced a '
                    'successful interactive logon on '
                    'HOST-A.'
                ),
            ),
        ],
        report=dspy.Prediction(report=_REPORT),
    )
