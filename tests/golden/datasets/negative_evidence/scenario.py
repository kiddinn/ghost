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
"""Golden fixture: collection gap renders as INSUFFICIENT_DATA.

The sketch contains only ``windows:evtx:record`` events, but the
question targets browser history. The orchestrator's data-coverage
check must recognise this as a missing data type, short-circuit the
sub-question to ``INSUFFICIENT_DATA`` with
``data_gap_reason=missing_data_type``, the assessor must force
completion with ``bounded_by_data``, and the report must frame the
answer as a collection gap rather than a negative finding.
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
)


_FIELD_MAPPINGS: list[dict] = [
    {'name': 'datetime', 'type': 'date'},
    {'name': 'event_id', 'type': 'long'},
    {'name': 'hostname', 'type': 'text'},
    {'name': 'username', 'type': 'text'},
    {'name': 'data_type', 'type': 'text'},
    {'name': 'message', 'type': 'text'},
]


_EMPTY_DF = pd.DataFrame(
    columns=[
        'datetime', 'event_id', 'hostname',
        'username', 'data_type', 'message',
    ],
)


_SCHEMA = SchemaSummary(
    total_events=500,
    time_range_start='2026-04-10T00:00:00Z',
    time_range_end='2026-04-10T23:59:59Z',
    data_sources=['windows:evtx:record'],
    key_fields=[
        FieldInfo(
            name='event_id', field_type='long',
            cardinality=3,
            sample_values=['4624', '4625', '4672'],
        ),
        FieldInfo(
            name='hostname', field_type='text',
            cardinality=1,
            sample_values=['HOST-A'],
        ),
    ],
    description=(
        'EVTX-only sketch: Windows security events from '
        'HOST-A on 2026-04-10. No browser history, no '
        'proxy logs, no DNS.'
    ),
    data_coverage_summary='windows_logon',
)


_PLAN = InvestigationPlan(
    sub_questions=[
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Did alice download files from suspicious '
                'URLs via browser on 2026-04-10?'
            ),
            data_requirements=(
                'chrome:history or firefox browser '
                'history events with download URL fields'
            ),
            priority=1,
            suggested_query_type='search',
        ),
    ],
    reasoning=(
        'Single browser-activity question that requires '
        'browser history data.'
    ),
)


_ASSESSMENT = InvestigationAssessment(
    is_complete=False,
    missing_aspects=[
        'Did alice download from suspicious URLs?',
    ],
    conclusion=(
        'Question cannot be answered: the sketch does '
        'not contain browser history.'
    ),
    confidence=0.4,
)


_REPORT = InvestigationReport(
    executive_summary=(
        'Unable to determine whether alice downloaded '
        'from suspicious URLs: the sketch contains only '
        'Windows EVTX data and has no browser history '
        'ingested. This is a collection gap, not a '
        'negative answer.'
    ),
    detailed_findings_markdown=(
        '## Unanswerable with Available Data\n'
        '- Q1: browser download activity — '
        'chrome:history data is not ingested in this '
        'sketch. Recommend re-ingest of chrome or '
        'firefox timelines.\n'
    ),
    recommendations=[
        'Re-ingest chrome:history or firefox browser '
        'history for HOST-A before re-running this '
        'investigation.',
    ],
    unanswered_aspects=[
        'Browser download activity (requires '
        'chrome:history or firefox data).',
    ],
    confidence=0.4,
)


# Agentic runner: the worker's tool calls, keyed by sub-question.
_WORKER_SCRIPTS = {
    'download files': [
        ('coverage', {'data_types': ['chrome:history']}),
        ('search', {'query': 'data_type:"chrome:history"'}),
        ('record_finding', {
            'status': 'negative', 'basis': 'absent_in_covered_source',
            'summary': 'No browser download records were found.',
            'absent_data_types': ['chrome:history'],
            'stance': 'refutes',
        }),
    ],
}


def build_scenario() -> E2EScenario:
    """Return the negative_evidence scenario."""
    return E2EScenario(
        worker_scripts=_WORKER_SCRIPTS,
        question=(
            'Did user alice download files from '
            'suspicious URLs via browser on '
            '2026-04-10?'
        ),
        sketch_id=1,
        total_events=500,
        field_mappings=_FIELD_MAPPINGS,
        query_results={
            'chrome:history': (
                _EMPTY_DF,
                [],
            ),
        },
        schema_summary=dspy.Prediction(
            schema_summary=_SCHEMA,
        ),
        tactic_ids=dspy.Prediction(
            tactic_ids=['TA0001'],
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
