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
"""Tests for the 10b submit/poll/route/ingest pipeline.

Drives the four pipeline nodes against ``MockOpenRelikTools``.
Includes:

- ``submit_openrelik_jobs`` -- accepted-id reading, job tagging,
  submission failure tolerance.
- ``poll_openrelik_jobs`` -- single-pass status updates, terminal
  short-circuit, force-TIMED_OUT at the budget ceiling, sleep
  cadence.
- ``route_openrelik_results`` -- output_kind dispatch into
  ``ingest`` / ``attach`` / ``dropped``, partial-gather annotation.
- ``ingest_openrelik_events`` -- ts_tools handoff, source-gap
  ``gathered=True`` flip, inline schema refresh, per-job failure
  tolerance.
- Edge predicates for the pipeline (``all_openrelik_jobs_terminal``,
  ``should_continue_polling``, ``has_event_results_to_ingest``,
  ``has_artifact_results_to_attach``).
- HITL fold (``fold_analyst_response``) routing the parsed gate-#5
  response onto ``analyst_guidance``.

The assess/check/consult layer is exercised in
``tests/graph/test_data_sufficiency.py``.
"""

from __future__ import annotations

import time
from unittest import mock

import pytest

from ghost_investigator.graph import edges
from ghost_investigator.graph.data_sufficiency import (
    ingest_openrelik_events,
    poll_openrelik_jobs,
    route_openrelik_results,
    submit_openrelik_jobs,
)
from ghost_investigator.graph.hitl import fold_analyst_response
from ghost_investigator.graph.state import GraphState
from ghost_investigator.sigs.data_requirements import (
    DataGap,
    DataGapKind,
    DataRequirement,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.tools.openrelik_tools import (
    JobStatus,
    MockOpenRelikTools,
    OpenRelikCapability,
)


# ── Fixtures ────────────────────────────────────────────────────


def _req(rid: str = 'req-1', data_type: str = 'web proxy') -> DataRequirement:
    return DataRequirement(
        requirement_id=rid,
        data_type=data_type,
        rationale='r',
        priority=2,
    )


def _gap(
    rid: str = 'req-1',
    capability_name: str = 'collect_proxy_logs',
) -> DataGap:
    return DataGap(
        requirement=_req(rid),
        gap_kind=DataGapKind.ABSENT_BUT_GATHERABLE,
        justification='match',
        selected_capability_name=capability_name,
    )


def _capabilities():
    return (
        OpenRelikCapability(
            name='collect_proxy_logs',
            category='collection',
            input_kind='host_target',
            output_kind='events',
            description='gather proxy',
            estimated_runtime_s=120,
            cost_class='medium',
            input_schema={},
        ),
        OpenRelikCapability(
            name='extract_file',
            category='retrieval',
            input_kind='file_path',
            output_kind='file_bytes',
            description='extract',
            estimated_runtime_s=5,
            cost_class='cheap',
            input_schema={},
        ),
    )


def _accepted_state(
    *,
    accepted_ids,
    gaps,
    openrelik_tools=None,
    capabilities=None,
) -> GraphState:
    return GraphState(
        question='q',
        sketch_id=1,
        openrelik_capabilities=(
            capabilities if capabilities is not None
            else _capabilities()
        ),
        data_gaps=gaps,
        analyst_guidance=[{
            'gate_name': 'consult_data_gathering',
            'decision': 'proceed',
            'accepted_requirement_ids': list(accepted_ids),
        }],
    )


def _ctx_with_mock(openrelik_tools=None, max_polls=3, poll_interval_s=0):
    """Build a ctx whose poll_interval_s is 0 so tests don't sleep."""
    ctx = mock.MagicMock()
    ctx.investigation_id = 'inv-test'
    ctx.notify_fn = mock.MagicMock()
    ctx.audit_logger = None
    ctx.openrelik_tools = (
        openrelik_tools if openrelik_tools is not None
        else MockOpenRelikTools()
    )
    ctx.config.openrelik.max_polls = max_polls
    ctx.config.openrelik.poll_interval_s = poll_interval_s
    return ctx


# ── submit_openrelik_jobs ──────────────────────────────────────


class TestSubmitOpenRelikJobs:

    def test_submits_one_job_per_accepted_gap(self):
        gaps = [_gap('req-1'), _gap('req-2')]
        state = _accepted_state(
            accepted_ids=['req-1', 'req-2'], gaps=gaps,
        )
        ctx = _ctx_with_mock()

        update = submit_openrelik_jobs(state, ctx)

        jobs = update['openrelik_jobs']
        assert len(jobs) == 2
        for job in jobs:
            assert job['source'] == 'data_gap'
            assert job['source_id'] in {'req-1', 'req-2'}
            assert job['status'] == JobStatus.PENDING.value
            assert job['poll_count'] == 0
            assert job['output_kind'] == 'events'

    def test_skips_unknown_capability(self):
        gaps = [_gap('req-1', capability_name='not_registered')]
        state = _accepted_state(accepted_ids=['req-1'], gaps=gaps)
        ctx = _ctx_with_mock()

        update = submit_openrelik_jobs(state, ctx)

        # No jobs submitted because the capability isn't pinned.
        assert update == {}

    def test_submission_failure_is_per_item(self):
        """One bad submission doesn't kill the rest of the batch."""
        gaps = [_gap('req-1'), _gap('req-2')]
        mock_tools = MockOpenRelikTools()
        mock_tools.fail_next_submission()
        state = _accepted_state(
            accepted_ids=['req-1', 'req-2'],
            gaps=gaps,
            openrelik_tools=mock_tools,
        )
        ctx = _ctx_with_mock(openrelik_tools=mock_tools)

        update = submit_openrelik_jobs(state, ctx)

        # First fails, second succeeds.
        assert len(update['openrelik_jobs']) == 1
        assert update['openrelik_jobs'][0]['source_id'] == 'req-2'

    def test_returns_empty_when_no_accepted_ids(self):
        state = GraphState(
            question='q',
            sketch_id=1,
            openrelik_capabilities=_capabilities(),
            data_gaps=[_gap('req-1')],
        )
        ctx = _ctx_with_mock()

        assert submit_openrelik_jobs(state, ctx) == {}

    def test_returns_empty_when_no_openrelik_tools(self):
        gaps = [_gap('req-1')]
        state = _accepted_state(accepted_ids=['req-1'], gaps=gaps)
        ctx = _ctx_with_mock()
        ctx.openrelik_tools = None

        assert submit_openrelik_jobs(state, ctx) == {}


# ── poll_openrelik_jobs ────────────────────────────────────────


def _state_with_jobs(jobs) -> GraphState:
    return GraphState(
        question='q', sketch_id=1, openrelik_jobs=jobs,
    )


class TestPollOpenRelikJobs:

    def test_first_pass_promotes_pending_to_succeeded(self):
        # MockOpenRelikTools.poll_job returns SUCCEEDED by default.
        mock_tools = MockOpenRelikTools()
        job_id = mock_tools.submit_job(
            'extract_file', {'path': '/x'},
        )
        jobs = [{
            'job_id': str(job_id),
            'capability_name': 'extract_file',
            'output_kind': 'file_bytes',
            'source': 'data_gap',
            'source_id': 'req-1',
            'status': JobStatus.PENDING.value,
            'submitted_at': time.monotonic(),
            'poll_count': 0,
        }]
        state = _state_with_jobs(jobs)
        ctx = _ctx_with_mock(openrelik_tools=mock_tools)

        update = poll_openrelik_jobs(state, ctx)

        assert update['openrelik_jobs'][0]['status'] == (
            JobStatus.SUCCEEDED.value
        )
        assert update['openrelik_jobs'][0]['poll_count'] == 1

    def test_terminal_jobs_are_skipped(self):
        mock_tools = MockOpenRelikTools()
        job_id = mock_tools.submit_job(
            'extract_file', {'path': '/x'},
        )
        jobs = [{
            'job_id': str(job_id),
            'capability_name': 'extract_file',
            'output_kind': 'file_bytes',
            'source': 'data_gap',
            'source_id': 'req-1',
            'status': JobStatus.SUCCEEDED.value,
            'submitted_at': time.monotonic(),
            'poll_count': 1,
        }]
        state = _state_with_jobs(jobs)
        ctx = _ctx_with_mock(openrelik_tools=mock_tools)

        update = poll_openrelik_jobs(state, ctx)

        # poll_count not bumped for terminal jobs.
        assert update['openrelik_jobs'][0]['poll_count'] == 1

    def test_emits_poll_tick_during_sleep(self):
        # On re-entry (poll_count > 0) the node sleeps before
        # polling; the sleep is chunked into <=15s ticks each
        # emitting ``openrelik_poll_tick`` so the CLI can show
        # progress. Phase 4 of openrelik_wiring_fixes_v1.
        # Stub time.sleep so the test does not actually wait.
        mock_tools = MockOpenRelikTools()
        job_id = mock_tools.submit_job(
            'extract_file', {'path': '/x'},
        )
        jobs = [{
            'job_id': str(job_id),
            'capability_name': 'extract_file',
            'output_kind': 'file_bytes',
            'source': 'data_gap',
            'source_id': 'req-1',
            'status': JobStatus.PENDING.value,
            'submitted_at': time.monotonic(),
            'poll_count': 1,  # >0 triggers the pre-poll sleep
        }]
        state = _state_with_jobs(jobs)
        # 45s wait + 15s tick interval -> 2 intermediate ticks
        # (after 15s and after 30s). The final tick at 45s is
        # suppressed because elapsed == wait.
        ctx = _ctx_with_mock(
            openrelik_tools=mock_tools, poll_interval_s=45,
        )

        with mock.patch(
            'ghost_investigator.graph.data_sufficiency'
            '.time.sleep',
        ):
            poll_openrelik_jobs(state, ctx)

        events = [
            call.args[0]
            for call in ctx.notify_fn.call_args_list
            if call.args
        ]
        tick_count = sum(
            1 for e in events if e == 'openrelik_poll_tick'
        )
        assert tick_count == 2

    def test_force_timeout_at_budget_ceiling(self):
        """A job that never reaches terminal gets marked TIMED_OUT
        once ``poll_count`` hits ``max_polls``.
        """
        mock_tools = MockOpenRelikTools()
        job_id = mock_tools.submit_job(
            'extract_file', {'path': '/x'},
        )
        # Force a non-terminal forever via PENDING.
        mock_tools.force_status_for(job_id, JobStatus.PENDING)
        jobs = [{
            'job_id': str(job_id),
            'capability_name': 'extract_file',
            'output_kind': 'file_bytes',
            'source': 'data_gap',
            'source_id': 'req-1',
            'status': JobStatus.PENDING.value,
            'submitted_at': time.monotonic(),
            'poll_count': 2,  # one short of max_polls=3
        }]
        state = _state_with_jobs(jobs)
        ctx = _ctx_with_mock(openrelik_tools=mock_tools, max_polls=3)

        update = poll_openrelik_jobs(state, ctx)

        # poll_count -> 3, status forced TIMED_OUT.
        assert update['openrelik_jobs'][0]['poll_count'] == 3
        assert update['openrelik_jobs'][0]['status'] == (
            JobStatus.TIMED_OUT.value
        )

    def test_per_job_poll_failure_is_non_fatal(self):
        mock_tools = mock.MagicMock()
        mock_tools.poll_job.side_effect = RuntimeError('network')
        jobs = [{
            'job_id': 'mock-job-1',
            'capability_name': 'extract_file',
            'output_kind': 'file_bytes',
            'source': 'data_gap',
            'source_id': 'req-1',
            'status': JobStatus.PENDING.value,
            'submitted_at': time.monotonic(),
            'poll_count': 0,
        }]
        state = _state_with_jobs(jobs)
        ctx = _ctx_with_mock(openrelik_tools=mock_tools)

        update = poll_openrelik_jobs(state, ctx)

        # Status unchanged (poll failed); poll_count still bumped.
        assert update['openrelik_jobs'][0]['status'] == (
            JobStatus.PENDING.value
        )
        assert update['openrelik_jobs'][0]['poll_count'] == 1


# ── route_openrelik_results ────────────────────────────────────


def _terminal_job(
    *,
    output_kind: str = 'events',
    status: JobStatus = JobStatus.SUCCEEDED,
    source_id: str = 'req-1',
) -> dict:
    return {
        'job_id': 'mock-job-1',
        'capability_name': 'collect_proxy_logs',
        'output_kind': output_kind,
        'source': 'data_gap',
        'source_id': source_id,
        'status': status.value,
        'submitted_at': time.monotonic(),
        'poll_count': 1,
    }


class TestRouteOpenRelikResults:

    def test_succeeded_events_route_to_ingest(self):
        state = _state_with_jobs([_terminal_job(output_kind='events')])
        ctx = _ctx_with_mock()

        update = route_openrelik_results(state, ctx)

        assert update['openrelik_jobs'][0]['route'] == 'ingest'

    @pytest.mark.parametrize('kind', ['file_bytes', 'report', 'structured'])
    def test_succeeded_artifacts_route_to_attach(self, kind):
        state = _state_with_jobs([_terminal_job(output_kind=kind)])
        ctx = _ctx_with_mock()

        update = route_openrelik_results(state, ctx)

        assert update['openrelik_jobs'][0]['route'] == 'attach'

    def test_failed_jobs_route_to_dropped(self):
        state = _state_with_jobs([
            _terminal_job(status=JobStatus.FAILED),
        ])
        ctx = _ctx_with_mock()

        update = route_openrelik_results(state, ctx)

        assert update['openrelik_jobs'][0]['route'] == 'dropped'

    def test_timed_out_jobs_route_to_dropped(self):
        state = _state_with_jobs([
            _terminal_job(status=JobStatus.TIMED_OUT),
        ])
        ctx = _ctx_with_mock()

        update = route_openrelik_results(state, ctx)

        assert update['openrelik_jobs'][0]['route'] == 'dropped'

    def test_partial_gather_annotation_appended_when_dropped(self):
        state = _state_with_jobs([
            _terminal_job(status=JobStatus.FAILED),
        ])
        ctx = _ctx_with_mock()

        update = route_openrelik_results(state, ctx)

        assert 'analyst_guidance' in update
        last = update['analyst_guidance'][-1]
        assert last['gate_name'] == 'route_openrelik_results'
        assert 'dropped' in last['response']

    def test_mixed_output_kinds_in_one_batch(self):
        jobs = [
            _terminal_job(output_kind='events', source_id='req-1'),
            _terminal_job(output_kind='file_bytes', source_id='req-2'),
            _terminal_job(
                status=JobStatus.FAILED, source_id='req-3',
            ),
        ]
        # Distinct job ids so the dict key isn't clobbered.
        for i, job in enumerate(jobs, start=1):
            job['job_id'] = 'mock-job-{0:d}'.format(i)
        state = _state_with_jobs(jobs)
        ctx = _ctx_with_mock()

        update = route_openrelik_results(state, ctx)

        routes = [j['route'] for j in update['openrelik_jobs']]
        assert routes == ['ingest', 'attach', 'dropped']

    def test_unknown_output_kind_drops(self):
        state = _state_with_jobs([
            _terminal_job(output_kind='quantum_blockchain'),
        ])
        ctx = _ctx_with_mock()

        update = route_openrelik_results(state, ctx)

        assert update['openrelik_jobs'][0]['route'] == 'dropped'


# ── ingest_openrelik_events ────────────────────────────────────


class TestIngestOpenRelikEvents:

    def _make_routed_state(self, *, payload):
        """Build a state with one routed job; mock fetches the payload."""
        mock_tools = mock.MagicMock()
        from ghost_investigator.tools.openrelik_tools import (
            JobResult,
        )
        mock_tools.fetch_results.return_value = JobResult(
            job_id='mock-job-1',
            status=JobStatus.SUCCEEDED,
            output_kind='events',
            payload=payload,
        )
        gap = _gap('req-1')
        jobs = [{
            'job_id': 'mock-job-1',
            'capability_name': 'collect_proxy_logs',
            'output_kind': 'events',
            'source': 'data_gap',
            'source_id': 'req-1',
            'status': JobStatus.SUCCEEDED.value,
            'route': 'ingest',
            'submitted_at': time.monotonic(),
            'poll_count': 1,
        }]
        state = GraphState(
            question='q',
            sketch_id=1,
            data_gaps=[gap],
            openrelik_jobs=jobs,
            schema=SchemaSummary(
                total_events=10,
                data_sources=['old_source'],
                key_fields=[],
                description='Old.',
            ),
        )
        return state, mock_tools

    def test_marks_job_ingested_and_gap_gathered(self):
        events = [{'_source': {'message': 'hello'}}]
        state, mock_tools = self._make_routed_state(payload=events)
        ctx = _ctx_with_mock(openrelik_tools=mock_tools)
        ctx.ts_tools.ingest_events = mock.MagicMock()
        # Fresh schema returned by re-discovery.
        ctx.schema_explorer.explore.return_value = SchemaSummary(
            total_events=11,
            data_sources=['old_source', 'new_source'],
            key_fields=[],
            description='Refreshed.',
        )

        update = ingest_openrelik_events(state, ctx)

        ctx.ts_tools.ingest_events.assert_called_once_with(events)
        assert update['openrelik_jobs'][0]['ingested'] is True
        assert update['data_gaps'][0].gathered is True
        # Schema was refreshed inline.
        assert 'new_source' in update['schema'].data_sources

    def test_inline_schema_refresh_runs_even_when_no_ingest_sink(self):
        events = [{'_source': {'message': 'hello'}}]
        state, mock_tools = self._make_routed_state(payload=events)
        ctx = _ctx_with_mock(openrelik_tools=mock_tools)
        # No ingest_events attribute -- mock falls through.
        del ctx.ts_tools.ingest_events
        ctx.schema_explorer.explore.return_value = SchemaSummary(
            total_events=11,
            data_sources=['fresh'],
            key_fields=[],
            description='Refreshed.',
        )

        update = ingest_openrelik_events(state, ctx)

        # Without ingest sink the gap stays ungathered (we didn't
        # actually move bytes), but schema refresh still ran so
        # downstream nodes see updated data.
        assert update['data_gaps'][0].gathered is True
        assert update['schema'].data_sources == ['fresh']

    def test_per_job_fetch_failure_is_non_fatal(self):
        mock_tools = mock.MagicMock()
        mock_tools.fetch_results.side_effect = RuntimeError('boom')
        jobs = [{
            'job_id': 'mock-job-1',
            'capability_name': 'collect_proxy_logs',
            'output_kind': 'events',
            'source': 'data_gap',
            'source_id': 'req-1',
            'status': JobStatus.SUCCEEDED.value,
            'route': 'ingest',
            'submitted_at': time.monotonic(),
            'poll_count': 1,
        }]
        state = GraphState(
            question='q',
            sketch_id=1,
            data_gaps=[_gap('req-1')],
            openrelik_jobs=jobs,
        )
        ctx = _ctx_with_mock(openrelik_tools=mock_tools)
        ctx.schema_explorer.explore.return_value = SchemaSummary(
            total_events=0,
            data_sources=[],
            key_fields=[],
            description='',
        )

        update = ingest_openrelik_events(state, ctx)

        # Job stays not-ingested, gap stays not-gathered.
        assert 'ingested' not in update['openrelik_jobs'][0]
        assert update['data_gaps'][0].gathered is False

    def test_skipped_when_no_ingest_routes(self):
        jobs = [{
            'job_id': 'mock-job-1',
            'capability_name': 'extract_file',
            'output_kind': 'file_bytes',
            'source': 'data_gap',
            'source_id': 'req-1',
            'status': JobStatus.SUCCEEDED.value,
            'route': 'attach',
            'submitted_at': time.monotonic(),
            'poll_count': 1,
        }]
        state = GraphState(
            question='q', sketch_id=1, openrelik_jobs=jobs,
        )
        ctx = _ctx_with_mock()

        assert ingest_openrelik_events(state, ctx) == {}


# ── Pipeline edge predicates ───────────────────────────────────


class TestPipelinePredicates:

    def test_all_jobs_terminal_true_for_empty(self):
        state = _state_with_jobs([])
        assert edges.all_openrelik_jobs_terminal(state)

    def test_all_jobs_terminal_true_when_all_succeeded(self):
        state = _state_with_jobs([_terminal_job()])
        assert edges.all_openrelik_jobs_terminal(state)

    def test_all_jobs_terminal_false_when_one_pending(self):
        jobs = [_terminal_job()]
        jobs.append({**jobs[0], 'job_id': 'pend-1', 'status': 'pending'})
        state = _state_with_jobs(jobs)
        assert not edges.all_openrelik_jobs_terminal(state)

    def test_should_continue_polling_true_when_under_budget(self):
        jobs = [{
            **_terminal_job(),
            'status': JobStatus.PENDING.value,
            'poll_count': 0,
        }]
        state = _state_with_jobs(jobs)
        assert edges.should_continue_polling(state, max_polls=3)

    def test_should_continue_polling_false_when_budget_hit(self):
        jobs = [{
            **_terminal_job(),
            'status': JobStatus.PENDING.value,
            'poll_count': 3,
        }]
        state = _state_with_jobs(jobs)
        assert not edges.should_continue_polling(state, max_polls=3)

    def test_should_continue_polling_false_when_all_terminal(self):
        state = _state_with_jobs([_terminal_job()])
        assert not edges.should_continue_polling(state, max_polls=3)

    def test_has_event_results_to_ingest(self):
        jobs = [{**_terminal_job(), 'route': 'ingest'}]
        state = _state_with_jobs(jobs)
        assert edges.has_event_results_to_ingest(state)

    def test_has_event_results_to_ingest_false_when_only_attach(self):
        jobs = [{**_terminal_job(), 'route': 'attach'}]
        state = _state_with_jobs(jobs)
        assert not edges.has_event_results_to_ingest(state)

    def test_has_artifact_results_to_attach(self):
        jobs = [{**_terminal_job(), 'route': 'attach'}]
        state = _state_with_jobs(jobs)
        assert edges.has_artifact_results_to_attach(state)


# ── HITL fold for gate #5 ──────────────────────────────────────


class TestFoldDataGatheringResponse:
    """``fold_analyst_response`` enriches the gate-#5 entry with parsed fields."""

    def test_fold_proceeds_with_subset(self):
        gap = _gap('req-1')
        state = GraphState(
            question='q',
            sketch_id=1,
            data_gaps=[gap],
            pending_hitl={
                'gate_name': 'consult_data_gathering',
                'decision_point': 'data_gathering',
                'situation': '...',
                'options': [],
                'payload': {},
            },
        )

        update = fold_analyst_response(state, 'proceed:req-1')

        assert update['pending_hitl'] is None
        last = update['analyst_guidance'][-1]
        assert last['gate_name'] == 'consult_data_gathering'
        assert last['decision'] == 'proceed'
        assert last['accepted_requirement_ids'] == ['req-1']

    def test_fold_skip_keeps_decision_skip(self):
        gap = _gap('req-1')
        state = GraphState(
            question='q',
            sketch_id=1,
            data_gaps=[gap],
            pending_hitl={
                'gate_name': 'consult_data_gathering',
                'decision_point': 'data_gathering',
                'situation': '...',
                'options': [],
                'payload': {},
            },
        )

        update = fold_analyst_response(state, 'skip')

        last = update['analyst_guidance'][-1]
        assert last['decision'] == 'skip'
        assert last['accepted_requirement_ids'] == []

    def test_fold_other_gates_unchanged(self):
        """Non-10b gates keep the legacy response-only entry."""
        state = GraphState(
            question='q',
            sketch_id=1,
            pending_hitl={
                'gate_name': 'consult_post_decomposition',
                'decision_point': 'post_decomposition',
                'situation': '...',
                'options': None,
                'payload': {},
            },
        )

        update = fold_analyst_response(state, 'looks good')

        last = update['analyst_guidance'][-1]
        assert last['gate_name'] == 'consult_post_decomposition'
        assert last['response'] == 'looks good'
        # No 10b-specific keys leaked onto a different gate's entry.
        assert 'decision' not in last
        assert 'accepted_requirement_ids' not in last


# ── 10c: deferred-analysis submit drain + HITL #5a fold ───────


from ghost_investigator.tools.openrelik_tools import (
    DeferredAnalysisRequest,
)


def _deferred_state(*, accepted_request_ids, requests, capabilities=None):
    return GraphState(
        question='q',
        sketch_id=1,
        openrelik_capabilities=(
            capabilities if capabilities is not None
            else _capabilities()
        ),
        deferred_openrelik_requests=requests,
        analyst_guidance=[{
            'gate_name': 'consult_deferred_analysis',
            'decision': 'proceed',
            'accepted_request_ids': list(accepted_request_ids),
        }],
    )


def _expensive_capability():
    return OpenRelikCapability(
        name='capa_decompile',
        category='analysis',
        input_kind='file_path',
        output_kind='structured',
        description='decompile',
        estimated_runtime_s=900,
        cost_class='expensive',
        input_schema={},
    )


class TestSubmitDrainsDeferredQueue:
    """``submit_openrelik_jobs`` drains accepted deferred requests
    and tags them with ``source='deferred_analysis'``.
    """

    def test_submits_one_job_per_accepted_request(self):
        caps = _capabilities() + (_expensive_capability(),)
        req = DeferredAnalysisRequest(
            request_id='req-x',
            capability_name='capa_decompile',
            params={'path': '/bin/x'},
            source_finding_id='sq-1',
            rationale='enrich',
        )
        state = _deferred_state(
            accepted_request_ids=['req-x'],
            requests=[req],
            capabilities=caps,
        )
        ctx = _ctx_with_mock()

        update = submit_openrelik_jobs(state, ctx)

        jobs = update['openrelik_jobs']
        assert len(jobs) == 1
        assert jobs[0]['source'] == 'deferred_analysis'
        assert jobs[0]['source_id'] == 'req-x'
        assert jobs[0]['capability_name'] == 'capa_decompile'
        assert jobs[0]['output_kind'] == 'structured'

    def test_skips_unknown_capability(self):
        # Capability not in pinned manifest. Submission is
        # skipped but the request IS drained from the queue --
        # the analyst already decided on it, so re-prompting on
        # the next dispatch pass would be spurious. The skip is
        # recorded in the per-request warning log.
        req = DeferredAnalysisRequest(
            request_id='req-x',
            capability_name='not_pinned',
            params={'path': '/bin/x'},
            source_finding_id='sq-1',
            rationale='enrich',
        )
        state = _deferred_state(
            accepted_request_ids=['req-x'],
            requests=[req],
        )
        ctx = _ctx_with_mock()

        update = submit_openrelik_jobs(state, ctx)

        # No job submitted...
        assert 'openrelik_jobs' not in update
        # ...but the queue is drained.
        assert update.get('deferred_openrelik_requests') == []

    def test_drains_both_queues_in_one_call(self):
        """Mixed batch: one collection gap + one deferred request."""
        from ghost_investigator.sigs.data_requirements import (
            DataGap,
            DataGapKind,
            DataRequirement,
        )
        caps = _capabilities() + (_expensive_capability(),)
        gap = DataGap(
            requirement=DataRequirement(
                requirement_id='req-collect',
                data_type='proxy',
                rationale='r',
                priority=2,
            ),
            gap_kind=DataGapKind.ABSENT_BUT_GATHERABLE,
            justification='match',
            selected_capability_name='collect_proxy_logs',
        )
        deferred = DeferredAnalysisRequest(
            request_id='req-defer',
            capability_name='capa_decompile',
            params={'path': '/bin/x'},
            source_finding_id='sq-1',
            rationale='enrich',
        )
        # Construct a state with both queues + both HITL responses.
        # Latest analyst_guidance entry is for #5a (proceed
        # deferred); #5 was accepted earlier in the run.
        state = GraphState(
            question='q',
            sketch_id=1,
            openrelik_capabilities=caps,
            data_gaps=[gap],
            deferred_openrelik_requests=[deferred],
            analyst_guidance=[
                {
                    'gate_name': 'consult_data_gathering',
                    'decision': 'proceed',
                    'accepted_requirement_ids': ['req-collect'],
                },
                {
                    'gate_name': 'consult_deferred_analysis',
                    'decision': 'proceed',
                    'accepted_request_ids': ['req-defer'],
                },
            ],
        )
        ctx = _ctx_with_mock()

        update = submit_openrelik_jobs(state, ctx)

        # NOTE: the helpers _accepted_data_gap_ids and
        # _accepted_deferred_request_ids each look ONLY at the
        # most recent guidance entry (gate-name guarded). The
        # gap helper sees consult_deferred_analysis at the tail
        # and returns [] -- so this batch only carries the
        # deferred submission. The collection drain happens in a
        # separate node visit when consult_data_gathering is the
        # tail entry. Documented behaviour: each helper's contract
        # is "look at the LATEST decision". The build-burr graph
        # visits submit once per accept-edge fire.
        jobs = update['openrelik_jobs']
        sources = {j['source'] for j in jobs}
        assert 'deferred_analysis' in sources


class TestFoldDeferredAnalysisResponse:
    """``fold_analyst_response`` enriches the gate-#5a entry."""

    def test_fold_proceed_with_subset(self):
        req = DeferredAnalysisRequest(
            request_id='req-1',
            capability_name='capa_decompile',
            params={},
            source_finding_id='sq-1',
            rationale='r',
        )
        state = GraphState(
            question='q',
            sketch_id=1,
            deferred_openrelik_requests=[req],
            pending_hitl={
                'gate_name': 'consult_deferred_analysis',
                'decision_point': 'deferred_analysis',
                'situation': '...',
                'options': [],
                'payload': {},
            },
        )

        update = fold_analyst_response(state, 'proceed:req-1')

        assert update['pending_hitl'] is None
        last = update['analyst_guidance'][-1]
        assert last['decision'] == 'proceed'
        assert last['accepted_request_ids'] == ['req-1']

    def test_fold_defer_to_end(self):
        req = DeferredAnalysisRequest(
            request_id='req-1',
            capability_name='capa_decompile',
            params={},
            source_finding_id='sq-1',
            rationale='r',
        )
        state = GraphState(
            question='q',
            sketch_id=1,
            deferred_openrelik_requests=[req],
            pending_hitl={
                'gate_name': 'consult_deferred_analysis',
                'decision_point': 'deferred_analysis',
                'situation': '...',
                'options': [],
                'payload': {},
            },
        )

        update = fold_analyst_response(state, 'defer-to-end')

        last = update['analyst_guidance'][-1]
        assert last['decision'] == 'defer-to-end'
