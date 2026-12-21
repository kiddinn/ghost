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
"""Tests for parallel sub-question workers and thread-safe shared state."""

from __future__ import annotations

import concurrent.futures
import threading

import pandas as pd

from ghost_investigator.backends import base
from ghost_investigator.backends import caching
from ghost_investigator.backends import registry
from ghost_investigator.backends.timesketch import client as ts_client
from ghost_investigator.config import (
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
)
from ghost_investigator.graph.state import GraphState
from ghost_investigator.loop_driver import LoopDriver
from ghost_investigator.sigs.assessment import InvestigationAssessment
from ghost_investigator.sigs.common_models import FindingStatus
from ghost_investigator.sigs.decomposition import SubQuestion
from ghost_investigator.sigs.validation import SubQuestionFinding

from tests import timesketch_fake as fake


def _config(max_parallel: int = 4) -> InvestigatorConfig:
    return InvestigatorConfig(
        default_model=ModelConfig(provider='openai', model='m'),
        investigation=InvestigationConfig(worker_max_parallel=max_parallel),
    )


class _FakeInvestigator:

    def assess(self, *args, **kwargs):
        del args, kwargs
        return InvestigationAssessment(
            is_complete=True,
            missing_aspects=[],
            conclusion='done',
            confidence=0.9,
        )

    def generate_followups(self, *args, **kwargs):
        del args, kwargs
        return []


class _ParallelDeps:
    """Minimal LoopDriverDeps supporting execute/commit for concurrency tests."""

    def __init__(self, config: InvestigatorConfig, execute_fn):
        self._config = config
        self._investigator = _FakeInvestigator()
        self._notify_fn = lambda event, payload: None
        self._execute_fn = execute_fn
        self.committed: list[str] = []

    def _should_skip_sub_question(self, sub_q, state, iteration_start_idx):
        del sub_q, state, iteration_start_idx
        return False

    def _investigate_sub_question(self, state, sub_q, fields_json=''):
        outcome = self._execute_sub_question(state, sub_q, fields_json)
        self._commit_sub_question(state, sub_q, outcome)

    def _can_parallelize_sub_questions(self) -> bool:
        return True

    def _execute_sub_question(self, state, sub_q, fields_json=''):
        return self._execute_fn(state, sub_q, fields_json)

    def _commit_sub_question(self, state, sub_q, outcome):
        self.committed.append(sub_q.question)
        state.add_finding(outcome)

    def _promote_related(self, queue, sq_idx, finding):
        del queue, sq_idx, finding

    def _refresh_discovered_entities(self, state):
        del state

    def _run_ioc_pivots(self, state, finding):
        del state, finding

    def _maybe_consult_post_finding(self, state, finding):
        del state, finding

    def _maybe_correlate_mid_iteration(self, state):
        del state

    def _correlate_findings(self, state):
        del state
        return ''

    def _detect_contradictions(self, state, iteration_start_idx):
        del state, iteration_start_idx

    def _blocking_anomalies(self, state):
        del state
        return []

    def _audit(self, step, agent, inputs, outputs):
        del step, agent, inputs, outputs

    def _save_checkpoint(self, state):
        del state

    def _maybe_summarise_iteration(self, state):
        del state

    def _maybe_consult_pre_followup(self, state, assessment, max_iterations):
        del state, assessment, max_iterations

    def _dedup_followups(self, raw_followups, all_asked_questions):
        del all_asked_questions
        return raw_followups


def _finding(question: str) -> SubQuestionFinding:
    return SubQuestionFinding(
        sub_question=question,
        status=FindingStatus.ANSWERED,
        evidence_summary='found evidence for ' + question,
        confidence=0.8,
        confidence_explanation='observed',
    )


class TestParallelLoopDriver:

    def test_same_priority_sub_questions_run_concurrently_and_commit_in_order(
        self,
    ):
        barrier = threading.Barrier(2, timeout=2.0)
        seen_dialects: list[str] = []

        def execute_fn(state, sub_q, fields_json):
            del state, fields_json
            seen_dialects.append(registry.active_dialect().name)
            if sub_q.priority == 1:
                # Only succeeds if both P1 workers are in-flight together.
                barrier.wait()
            return _finding(sub_q.question)

        deps = _ParallelDeps(_config(max_parallel=4), execute_fn)
        state = GraphState(sketch_id=fake.SKETCH, question='Investigate host')
        pending = [
            SubQuestion(question='P1-A', hypothesis='h1', priority=1,
                        data_requirements='evtx'),
            SubQuestion(question='P1-B', hypothesis='h2', priority=1,
                        data_requirements='evtx'),
            SubQuestion(question='P2-C', hypothesis='h3', priority=2,
                        data_requirements='evtx'),
        ]
        LoopDriver(deps).step(state, pending, '[]', [], 3, None)
        assert deps.committed == ['P1-A', 'P1-B', 'P2-C']
        assert [f.sub_question for f in state.findings] == [
            'P1-A', 'P1-B', 'P2-C',
        ]
        assert seen_dialects == ['tsq', 'tsq', 'tsq']

    def test_max_parallel_one_runs_sequentially_on_main_thread(self):
        main_tid = threading.get_ident()
        tids: list[int] = []

        def execute_fn(state, sub_q, fields_json):
            del state, fields_json
            tids.append(threading.get_ident())
            return _finding(sub_q.question)

        deps = _ParallelDeps(_config(max_parallel=1), execute_fn)
        state = GraphState(sketch_id=fake.SKETCH, question='Investigate host')
        pending = [
            SubQuestion(question='Q1', hypothesis='h1', priority=1,
                        data_requirements='evtx'),
            SubQuestion(question='Q2', hypothesis='h2', priority=1,
                        data_requirements='evtx'),
        ]
        LoopDriver(deps).step(state, pending, '[]', [], 3, None)
        assert tids == [main_tid, main_tid]


class TestThreadSafeSharedComponents:

    def test_deduping_backend_concurrent_search_and_coverage(self):
        server = fake.FakeServer([
            fake.event('e1', 'login', '2026-01-01T00:00:00.000000Z',
                       data_type='windows:evtx:record', username='alice'),
        ], evaluate=True)
        client = ts_client.Client('https://ts.example', fake.API_KEY,
                                  session=server.session, backoff=0)
        inner = client_backend(client)
        dedup = caching.DedupingBackend(inner)

        def worker(i: int):
            res = dedup.search('"username":"alice"',
                               return_fields=['username'])
            cov = dedup.coverage(['windows:evtx:record'])
            return len(res.refs), cov['windows:evtx:record'].present, i

        with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(worker, range(12)))
        assert all(count == 1 and present for count, present, _ in results)
        assert dedup.queries_deduplicated >= 6

    def test_timesketch_client_refreshes_once_under_concurrent_401(self):
        server = fake.FakeServer([
            fake.event('e1', 'login', '2026-01-01T00:00:00.000000Z',
                       data_type='windows:evtx:record', username='alice'),
        ], require_refresh=True)
        client = ts_client.Client('https://ts.example', fake.API_KEY,
                                  session=server.session, backoff=0)
        barrier = threading.Barrier(4, timeout=2.0)

        def call(_: int):
            barrier.wait()
            return client.fields(fake.SKETCH)

        with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(call, range(4)))
        assert all(r == ['username'] for r in results)
        refresh_calls = [p for _, p, _, _ in server.requests
                         if p == '/auth/refresh']
        assert len(refresh_calls) == 1


def client_backend(client: ts_client.Client):
    from ghost_investigator.backends.timesketch import backend as ts_backend
    return ts_backend.TimesketchBackend(client, fake.SKETCH)
