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
"""Golden fixture: 4624 + 4672 merge to one actor by SID↔username.

The sketch contains one Windows 4624 (logon) and one 4672 (special
privileges) event for the same session — the 4624 has ``CORP\\jdoe``
while the 4672 carries only the SID ``S-1-5-21-1-2-3-1104``. The
entity extractor must fold the two forms into a single
``EntityRef(user, jdoe)`` with both strings recorded as aliases.
The fixture proves that the loop actually writes both forms through
to the final report so downstream consumers (alerts, timelines)
can pivot on either alias.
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
    {'name': 'user_sid', 'type': 'text'},
    {'name': 'data_type', 'type': 'text'},
    {'name': 'message', 'type': 'text'},
    {'name': 'logon_type', 'type': 'long'},
]


def _events() -> pd.DataFrame:
    """Return a 4624 paired with a 4672 for the same session."""
    rows = [
        {
            'datetime': '2026-04-10T09:15:00Z',
            'event_id': 4624,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'HOST-A',
            'username': 'CORP\\jdoe',
            'user_sid': 'S-1-5-21-1-2-3-1104',
            'data_type': 'windows:evtx:record',
            'message': (
                'User CORP\\jdoe logged on to HOST-A '
                '(interactive).'
            ),
            'logon_type': 2,
        },
        {
            'datetime': '2026-04-10T09:15:01Z',
            'event_id': 4672,
            'source_name': (
                'Microsoft-Windows-Security-Auditing'
            ),
            'hostname': 'HOST-A',
            'username': '',
            'user_sid': 'S-1-5-21-1-2-3-1104',
            'data_type': 'windows:evtx:record',
            'message': (
                'Special privileges assigned to new logon '
                'for S-1-5-21-1-2-3-1104.'
            ),
            'logon_type': 0,
        },
    ]
    return pd.DataFrame(rows)


_EVENTS_DF = _events()


_SCHEMA = SchemaSummary(
    total_events=400,
    time_range_start='2026-04-10T00:00:00Z',
    time_range_end='2026-04-10T23:59:59Z',
    data_sources=['windows:evtx:record'],
    key_fields=[
        FieldInfo(
            name='event_id', field_type='long',
            cardinality=2,
            sample_values=['4624', '4672'],
        ),
        FieldInfo(
            name='hostname', field_type='text',
            cardinality=1,
            sample_values=['HOST-A'],
        ),
        FieldInfo(
            name='username', field_type='text',
            cardinality=1,
            sample_values=['CORP\\jdoe'],
        ),
        FieldInfo(
            name='user_sid', field_type='text',
            cardinality=1,
            sample_values=['S-1-5-21-1-2-3-1104'],
        ),
    ],
    description=(
        'Tiny EVTX dataset: one 4624 logon plus one '
        '4672 privileged-logon for the same session on '
        'HOST-A. The 4624 names CORP\\jdoe; the 4672 '
        'only carries the SID S-1-5-21-1-2-3-1104.'
    ),
    data_coverage_summary='windows_logon',
)


_PLAN = InvestigationPlan(
    sub_questions=[
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Did CORP\\jdoe log on to HOST-A with '
                'special privileges on 2026-04-10?'
            ),
            data_requirements=(
                'windows:evtx:record with event_id 4624 '
                'or 4672 naming CORP\\jdoe or '
                'S-1-5-21-1-2-3-1104'
            ),
            priority=1,
            suggested_query_type='search',
        ),
    ],
    reasoning=(
        'Single-host, single-actor question; a 4624+4672 '
        'pair on HOST-A for the same principal is '
        'enough.'
    ),
)


_ASSESSMENT = InvestigationAssessment(
    is_complete=True,
    missing_aspects=[],
    conclusion=(
        'Yes — CORP\\jdoe (SID S-1-5-21-1-2-3-1104) '
        'logged on interactively to HOST-A at '
        '2026-04-10T09:15:00Z and was immediately '
        'assigned special privileges.'
    ),
    confidence=0.9,
)


_REPORT = InvestigationReport(
    executive_summary=(
        'CORP\\jdoe (SID S-1-5-21-1-2-3-1104) logged on '
        'to HOST-A with special privileges on '
        '2026-04-10 (MITRE ATT&CK T1078).'
    ),
    detailed_findings_markdown=(
        '## Privileged logon (MITRE ATT&CK T1078)\n'
        '- 09:15:00 — 4624 interactive logon for '
        'CORP\\jdoe on HOST-A.\n'
        '- 09:15:01 — 4672 special privileges for '
        'S-1-5-21-1-2-3-1104 on HOST-A.\n'
    ),
    recommendations=[
        'Confirm CORP\\jdoe\'s workstation and '
        'expected privilege level.',
    ],
    unanswered_aspects=[],
    confidence=0.9,
)


_HYPOTHESES_FINAL = [
    Hypothesis(
        statement=(
            'CORP\\jdoe used valid credentials to log '
            'on interactively to HOST-A with special '
            'privileges on 2026-04-10.'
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
    'special privileges': [
        ('search', {'query': 'event_id:4624 AND username:jdoe'}),
        ('record_finding', {
            'status': 'answered', 'basis': 'observed',
            'summary': 'CORP\\jdoe (SID S-1-5-21-1-2-3-1104) logged on '
                       'to HOST-A on 2026-04-10 with special '
                       'privileges assigned (4624 followed by 4672).',
            'cited_events': CITE_HITS, 'stance': 'supports',
        }),
    ],
}


def build_scenario() -> E2EScenario:
    """Return the entity_merge scenario."""
    return E2EScenario(
        worker_scripts=_WORKER_SCRIPTS,
        question=(
            'Did the user CORP\\jdoe log on to HOST-A '
            'with special privileges on 2026-04-10?'
        ),
        sketch_id=2,
        total_events=400,
        field_mappings=_FIELD_MAPPINGS,
        query_results={
            'event_id:4624': (
                _EVENTS_DF,
                _EVENTS_DF.to_dict('records'),
            ),
        },
        schema_summary=dspy.Prediction(
            schema_summary=_SCHEMA,
        ),
        tactic_ids=dspy.Prediction(
            tactic_ids=['TA0001', 'TA0008'],
        ),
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
                                'Single finding covers '
                                'both 4624 and 4672 '
                                'for the same actor.'
                            ),
                        ),
                    ],
                    attack_timeline=(
                        '09:15:00 interactive logon; '
                        '09:15:01 special privileges '
                        'assigned.'
                    ),
                ),
            ),
        ],
        report=dspy.Prediction(report=_REPORT),
    )
