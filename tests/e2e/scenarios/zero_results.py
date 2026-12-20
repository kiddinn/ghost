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
"""Canned scenario: DNS tunneling question against a syslog-only sketch.

Drives an investigation where every sub-question targets a data type
that is not ingested. ``_check_data_coverage`` flags each sub-question
as a blocking gap so findings stay ``UNANSWERED`` with populated
``data_gap_notes``. The assessment declares the investigation complete
because nothing further can be queried. Used by
``test_zero_results.py`` to assert the orchestrator handles the
"data not present" case without crashing on empty DataFrames.
"""

import dspy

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
    {'name': 'hostname', 'type': 'text'},
    {'name': 'message', 'type': 'text'},
    {'name': 'data_type', 'type': 'text'},
]


_SCHEMA_SUMMARY = SchemaSummary(
    total_events=20000,
    time_range_start='2026-02-01T00:00:00Z',
    time_range_end='2026-02-28T00:00:00Z',
    data_sources=['syslog:line'],
    key_fields=[
        FieldInfo(
            name='hostname', field_type='text',
            cardinality=12,
            sample_values=['host-a', 'host-b', 'host-c'],
        ),
        FieldInfo(
            name='message', field_type='text',
            cardinality=19500,
            sample_values=[
                'cron job completed', 'session opened',
            ],
        ),
    ],
    description=(
        'Linux syslog-only dataset spanning 28 days across '
        '12 hosts. No DNS, Sysmon, or web access logs are '
        'present.'
    ),
    data_coverage_summary='authentication: partial',
)


_PLAN = InvestigationPlan(
    sub_questions=[
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Did Sysmon DNS queries show encoded '
                'tunneling patterns?'
            ),
            data_requirements=(
                'Windows event log records for Sysmon '
                'event 22 with DNS query names and '
                'payload sizes.'
            ),
            priority=1,
            suggested_query_type='search',
        ),
        SubQuestion(
            hypothesis='test hypothesis.', question=(
                'Were DNS-over-HTTPS payloads present in '
                'apache access logs?'
            ),
            data_requirements=(
                'Apache access log entries with '
                'DNS-over-HTTPS POST requests and '
                'unusual query parameters.'
            ),
            priority=2,
            suggested_query_type='search',
        ),
    ],
    reasoning=(
        'Cover DNS tunneling via Sysmon DNS event 22 and '
        'DoH via web access logs — the two channels most '
        'commonly abused for exfiltration.'
    ),
)


_ASSESSMENT = InvestigationAssessment(
    is_complete=True,
    missing_aspects=[],
    conclusion=(
        'No DNS or web-access telemetry is ingested into '
        'this sketch, so DNS tunneling cannot be '
        'investigated further. The absence of data is a '
        'collection gap, not evidence of absence.'
    ),
    confidence=0.2,
)


_REPORT = InvestigationReport(
    executive_summary=(
        'No evidence of DNS tunneling was found because '
        'the required telemetry (Sysmon DNS events and '
        'apache access logs) is not ingested in this '
        'sketch. Only syslog data is available.'
    ),
    detailed_findings_markdown=(
        '## Sysmon DNS queries\nNo Windows event log '
        'data ingested — cannot evaluate.\n\n'
        '## Apache access logs\nNo apache access log '
        'data ingested — cannot evaluate.\n'
    ),
    recommendations=[
        'Ingest Sysmon events (channel '
        'Microsoft-Windows-Sysmon/Operational) to '
        'enable DNS tunneling detection.',
        'Ingest apache access logs if DoH exfiltration '
        'is a concern.',
    ],
    unanswered_aspects=[
        'Whether DNS tunneling occurred — data not '
        'collected.',
    ],
    confidence=0.2,
)


# Agentic runner: the worker's tool calls, keyed by sub-question.
_WORKER_SCRIPTS = {
    'sysmon dns': [
        ('coverage', {'data_types': ['windows:evtx:record']}),
        ('record_finding', {
            'status': 'negative', 'basis': 'absent_in_covered_source',
            'summary': 'No Sysmon DNS events.',
            'absent_data_types': ['windows:evtx:record'],
            'stance': 'refutes',
        }),
    ],
    'apache access logs': [
        ('coverage', {'data_types': ['apache:access']}),
        ('record_finding', {
            'status': 'negative', 'basis': 'absent_in_covered_source',
            'summary': 'No apache access logs.',
            'absent_data_types': ['apache:access'],
            'stance': 'refutes',
        }),
    ],
}


def build_scenario() -> E2EScenario:
    """Return the DNS-tunneling zero-results scenario."""
    return E2EScenario(
        worker_scripts=_WORKER_SCRIPTS,
        question=(
            'Was there DNS tunneling used for data '
            'exfiltration?'
        ),
        sketch_id=77,
        total_events=20000,
        field_mappings=_FIELD_MAPPINGS,
        query_results={},
        schema_summary=dspy.Prediction(
            schema_summary=_SCHEMA_SUMMARY,
        ),
        tactic_ids=dspy.Prediction(tactic_ids=['TA0010']),
        investigation_plan=dspy.Prediction(
            investigation_plan=_PLAN,
        ),
        assessment_responses=[
            dspy.Prediction(assessment=_ASSESSMENT),
        ],
        report=dspy.Prediction(report=_REPORT),
    )
