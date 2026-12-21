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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Tests for the Lead Investigator (Planner-Worker) orchestrator."""

from __future__ import annotations

import threading
import types

from ghost_investigator import llm_runtime
from ghost_investigator.agentic import planner
from ghost_investigator.audit import AuditLogger
from ghost_investigator.backends.timesketch import backend as ts_backend
from ghost_investigator.backends.timesketch import client as ts_client
from ghost_investigator.config import (
    AntiForensicsConfig,
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
    VerifierConfig,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.sigs.assessment import HypothesisOutcome
from ghost_investigator.sigs.common_models import (
    EvidenceBasis,
    EvidenceLine,
    FindingStatus,
)
from ghost_investigator.sigs.query import SchemaSummary
from ghost_investigator.sigs.report import InvestigationReport
from ghost_investigator.sigs.validation import SubQuestionFinding
from ghost_investigator.sigs.verification import (
    FindingVerdict,
    FindingVerification,
    VerificationOutcome,
)
from ghost_investigator.sketch_tools import SketchTools

from tests import timesketch_fake as fake


def _config(*, max_iterations: int = 4, verifier_enabled: bool = True):
    return InvestigatorConfig(
        default_model=ModelConfig(provider='openai', model='m'),
        investigation=InvestigationConfig(
            max_iterations=max_iterations,
            worker_max_parallel=4,
        ),
        anti_forensics=AntiForensicsConfig(
            enable_log_cleared=False,
            enable_log_service_interrupted=False,
            enable_temporal_cliff=False,
            enable_parser_errors=False,
            enable_browser_private_mode=False,
            enable_timestamp_anomalies=False,
        ),
        verifier=VerifierConfig(
            enabled=verifier_enabled,
            max_remediation_rounds=0,
        ),
    )


class _StubRunner:
    """Thread-safe stub implementing execute()/commit() with a barrier."""

    def __init__(self, barrier: threading.Barrier | None = None):
        self._barrier = barrier
        self.committed: list[str] = []

    def execute(self, state, sub_q, fields_json=''):
        del state, fields_json
        if self._barrier is not None:
            self._barrier.wait()
        return SubQuestionFinding(
            sub_question=sub_q.question,
            status=FindingStatus.ANSWERED,
            basis=EvidenceBasis.OBSERVED,
            evidence=[
                EvidenceLine(
                    collection=fake.TIMELINE,
                    event_id='e001',
                    field='message',
                    value='mimikatz executed',
                    datetime='2026-01-01T00:01:00Z',
                ),
            ],
            evidence_summary='Observed mimikatz for ' + sub_q.question,
            confidence=0.85,
            confidence_explanation='Observed in event e001.',
        )

    def commit(self, state, sub_q, outcome):
        self.committed.append(sub_q.question)
        state.add_finding(outcome)
        for hyp in state.hypotheses:
            if hyp.statement == sub_q.hypothesis:
                hyp.outcome = HypothesisOutcome.PROVED
                hyp.confidence = outcome.confidence
                hyp.rationale = 'Observed.'
        return outcome

    def run(self, state, sub_q, fields_json=''):
        self.commit(state, sub_q, self.execute(state, sub_q, fields_json))


class _StubVerifier:

    def __init__(self):
        self.calls = 0

    def verify_findings(self, findings, *, round_number: int = 0):
        self.calls += 1
        return VerificationOutcome(
            round_number=round_number,
            passed=True,
            verifications=[
                FindingVerification(
                    sub_question=f.sub_question,
                    verdict=FindingVerdict.GROUNDED,
                    rationale='Cited event matches claim.',
                )
                for f in findings
            ],
        )


class _StubReporter:

    def compile_report(self, **kwargs):
        return InvestigationReport(
            question=kwargs.get('question', ''),
            executive_summary='Mimikatz execution confirmed.',
            answer='yes',
            answer_confidence=0.9,
            answer_citations=[0],
            confidence=0.9,
            recommendations=['Isolate host.'],
            unanswered_aspects=[],
            markdown_report='## Overview\nMimikatz confirmed.',
        )


class _StubSchemaExplorer:

    def explore(self, **kwargs):
        del kwargs
        return SchemaSummary(
            description='Windows EVTX test sketch',
            total_events=2,
            time_range_start='2026-01-01T00:00:00Z',
            time_range_end='2026-01-01T00:05:00Z',
            data_sources=['windows:evtx:record'],
            key_fields=[],
        )


def _build_ctx(
    config: InvestigatorConfig,
    runner: _StubRunner,
    *,
    human_query_fn=None,
):
    fake_api = fake.FakeServer([
        fake.event(
            'e001', 'mimikatz executed', '2026-01-01T00:01:00.000000Z',
            data_type='windows:evtx:record', username='alice',
        ),
    ], evaluate=True)
    client = ts_client.Client(
        'https://ts.example', fake.API_KEY,
        session=fake_api.session, backoff=0,
    )
    backend = ts_backend.TimesketchBackend(client, fake.SKETCH)
    ts_tools = SketchTools(backend, config, save_artifacts=False)
    verifier = _StubVerifier()
    ctx = RunContext(
        investigation_id='inv-test-1',
        config=config,
        module_factory=None,
        ts_tools=ts_tools,
        pandas_tools=None,
        investigator=None,
        query_expert=None,
        reporter=_StubReporter(),
        verifier=verifier,
        schema_explorer=_StubSchemaExplorer(),
        memory_agent=None,
        sketch_context_agent=None,
        sub_question_runner=runner,
        human_query_fn=human_query_fn,
        learn_enabled=False,
        audit_logger=AuditLogger(),
        notify_fn=lambda e, d: None,
    )
    return ctx, verifier


class TestPlannerWorkerOrchestrator:

    def test_end_to_end_parallel_dispatch_and_mandatory_exit_gates(self):
        barrier = threading.Barrier(2, timeout=2.0)
        runner = _StubRunner(barrier=barrier)
        ctx, verifier = _build_ctx(_config(), runner)
        initial_state = GraphState(
            sketch_id=fake.SKETCH,
            question='Was mimikatz executed on this host?',
        )
        observed_outputs: dict[str, str] = {}

        def fake_planner_factory(tools):
            by_name = {t.__name__: t for t in tools}

            def _run(**kwargs):
                del kwargs
                # Refuses finishing before any workers run.
                observed_outputs['early_finish'] = by_name['finish'](
                    conclusion='too early', confidence=0.5,
                )
                observed_outputs['coverage'] = by_name['check_coverage'](
                    data_types=['windows:evtx:record', 'chrome:history'],
                )
                observed_outputs['dispatch'] = by_name['dispatch_workers'](
                    sub_questions=[
                        {
                            'question': 'Check process creation for mimikatz',
                            'hypothesis': 'Mimikatz process ran',
                        },
                        {
                            'question': 'Check logon events for alice',
                            'hypothesis': 'Alice logged on',
                        },
                    ],
                )
                observed_outputs['read'] = by_name['read_findings'](
                    finding_ids=['F1'],
                )
                observed_outputs['finish'] = by_name['finish'](
                    conclusion='Mimikatz confirmed.', confidence=0.9,
                )
                return types.SimpleNamespace(summary='done')

            return _run

        result = planner.run_planner_investigation(
            initial_state,
            ctx,
            planner_lm=llm_runtime.LLMClient('openai/gpt-4o-mini', api_key='test'),
            react_factory=fake_planner_factory,
        )

        assert 'Cannot finish' in observed_outputs['early_finish']
        assert 'windows:evtx:record: 1 events' in observed_outputs['coverage']
        assert 'chrome:history: NOT COLLECTED' in observed_outputs['coverage']
        assert 'Batch 1 completed (2 finding(s)' in observed_outputs['dispatch']
        assert 'F1' in observed_outputs['read']
        assert runner.committed == [
            'Check process creation for mimikatz',
            'Check logon events for alice',
        ]
        assert verifier.calls == 1
        assert result.iterations_used == 1
        assert result.report is not None
        assert result.report.answer == 'yes'
        assert len(result.findings) == 2

    def test_ask_analyst_and_iteration_budget(self):
        runner = _StubRunner()
        ctx, _ = _build_ctx(
            _config(max_iterations=1, verifier_enabled=False),
            runner,
            human_query_fn=lambda q, opts: 'focus on alice',
        )
        state = GraphState(sketch_id=fake.SKETCH, question='Check host')
        box = planner.PlannerToolbox(state, ctx, '[]')

        reply = box.ask_analyst('Which user?', ['alice', 'bob'])
        assert 'focus on alice' in reply
        assert 'focus on alice' in state.analyst_guidance_summary

        first = box.dispatch_workers([
            {'question': 'Q1', 'hypothesis': 'H1'},
        ])
        assert 'Batch 1 completed' in first
        second = box.dispatch_workers([
            {'question': 'Q2', 'hypothesis': 'H2'},
        ])
        assert 'Iteration budget reached' in second
