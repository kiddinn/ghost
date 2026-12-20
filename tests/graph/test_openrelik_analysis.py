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
"""Tests for the 10c analysis flow (process_deferred + attach + cancel)."""

from __future__ import annotations

import time
from unittest import mock

from ghost_investigator.graph.openrelik_analysis import (
    apply_deferred_analysis_decision,
    attach_openrelik_artifacts,
    cancel_deferred_for_terminal_transition,
    parse_deferred_analysis_response,
    process_deferred_openrelik_requests,
)
from ghost_investigator.graph.state import GraphState
from ghost_investigator.sigs.common_models import (
    FindingStatus,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.tools.openrelik_tools import (
    DeferredAnalysisRequest,
    JobResult,
    JobStatus,
    MockOpenRelikTools,
    OpenRelikCapability,
)


# ── Fixtures ────────────────────────────────────────────────────


def _request(rid: str = 'req-1', cap: str = 'capa_decompile'):
    return DeferredAnalysisRequest(
        request_id=rid,
        capability_name=cap,
        params={'path': '/bin/{0:s}'.format(rid)},
        source_finding_id='sq-1',
        rationale='rationale',
    )


def _finding(
    sub_question: str = 'sq-1',
    pending_analysis: list[str] | None = None,
):
    return SubQuestionFinding(
        sub_question=sub_question,
        status=FindingStatus.ANSWERED,
        evidence_summary='evidence',
        confidence=0.7,
        pending_analysis=pending_analysis or [],
    )


def _capabilities():
    return (
        OpenRelikCapability(
            name='capa_decompile',
            category='analysis',
            input_kind='file_path',
            output_kind='structured',
            description='decompile',
            estimated_runtime_s=900,
            cost_class='expensive',
            input_schema={},
        ),
    )


def _state(**kw):
    base = {
        'question': 'q',
        'sketch_id': 1,
        'openrelik_capabilities': _capabilities(),
    }
    base.update(kw)
    return GraphState(**base)


def _mock_ctx(tmp_path=None, openrelik_tools=None):
    ctx = mock.MagicMock()
    ctx.investigation_id = 'inv-test'
    ctx.notify_fn = mock.MagicMock()
    ctx.audit_logger = None
    ctx.cache_dir = tmp_path
    ctx.openrelik_tools = (
        openrelik_tools or MockOpenRelikTools()
    )
    ctx.module_factory.summarise_artifact = None
    return ctx


# ── process_deferred_openrelik_requests ────────────────────────


class TestProcessDeferredNode:

    def test_skipped_when_no_openrelik_tools(self):
        state = _state(deferred_openrelik_requests=[_request()])
        ctx = _mock_ctx()
        ctx.openrelik_tools = None

        assert process_deferred_openrelik_requests(state, ctx) == {}

    def test_skipped_when_no_deferred_requests(self):
        state = _state()
        ctx = _mock_ctx()

        assert process_deferred_openrelik_requests(state, ctx) == {}

    def test_sets_pending_hitl_payload(self):
        state = _state(deferred_openrelik_requests=[_request()])
        ctx = _mock_ctx()

        update = process_deferred_openrelik_requests(state, ctx)

        assert 'pending_hitl' in update
        payload = update['pending_hitl']
        assert payload['gate_name'] == 'consult_deferred_analysis'
        assert payload['payload']['deferred_count'] == 1

    def test_short_circuits_after_decision_already_folded(self):
        """Edge predicate routes on decision; node shouldn't re-prompt."""
        state = _state(
            deferred_openrelik_requests=[_request()],
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'proceed',
                'accepted_request_ids': ['req-1'],
            }],
        )
        ctx = _mock_ctx()

        assert process_deferred_openrelik_requests(state, ctx) == {}

    def test_filters_already_decided_when_other_gate_fires_after(self):
        # The original bug: a ``consult_data_gathering`` entry
        # appended after a ``consult_deferred_analysis`` decision
        # used to defeat the "last entry" guard. The dedup now
        # scans every consult_deferred_analysis entry across
        # analyst_guidance, so the previously-accepted request_id
        # is filtered out and no fresh prompt fires.
        state = _state(
            deferred_openrelik_requests=[_request()],
            analyst_guidance=[
                {
                    'gate_name': 'consult_deferred_analysis',
                    'decision': 'proceed',
                    'accepted_request_ids': ['req-1'],
                },
                {
                    'gate_name': 'consult_data_gathering',
                    'decision': 'skip',
                },
            ],
        )
        ctx = _mock_ctx()

        assert process_deferred_openrelik_requests(state, ctx) == {}

    def test_prompts_only_for_undecided_requests(self):
        # 2 deferred queued: req-1 already proceeded on, req-2
        # is new. Gate should fire with only req-2.
        req2 = _request(rid='req-2')
        state = _state(
            deferred_openrelik_requests=[_request(), req2],
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'proceed',
                'accepted_request_ids': ['req-1'],
            }],
        )
        ctx = _mock_ctx()

        update = process_deferred_openrelik_requests(state, ctx)

        assert 'pending_hitl' in update
        payload = update['pending_hitl']['payload']
        assert payload['deferred_count'] == 1
        assert set(payload['request_ids']) == {'req-2'}

    def test_defer_to_end_does_not_dedup(self):
        # ``defer-to-end`` parks the requests for the
        # final-iteration re-prompt; the node MUST re-fire on the
        # next pass.
        state = _state(
            deferred_openrelik_requests=[_request()],
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'defer-to-end',
                'accepted_request_ids': [],
                'skipped_request_ids': [],
            }],
        )
        ctx = _mock_ctx()

        update = process_deferred_openrelik_requests(state, ctx)

        assert 'pending_hitl' in update


# ── parse_deferred_analysis_response ────────────────────────────


class TestParseDeferredAnalysisResponse:

    def _deferred(self, *ids):
        return [_request(rid=rid) for rid in ids]

    def test_proceed_bare_accepts_all(self):
        deferred = self._deferred('req-1', 'req-2')
        parsed = parse_deferred_analysis_response('proceed', deferred)

        assert parsed['decision'] == 'proceed'
        assert set(parsed['accepted_request_ids']) == {
            'req-1', 'req-2',
        }

    def test_proceed_with_subset(self):
        deferred = self._deferred('req-1', 'req-2', 'req-3')
        parsed = parse_deferred_analysis_response(
            'proceed:req-1,req-3', deferred,
        )

        assert parsed['accepted_request_ids'] == ['req-1', 'req-3']

    def test_skip_with_subset(self):
        deferred = self._deferred('req-1', 'req-2')
        parsed = parse_deferred_analysis_response(
            'skip:req-1', deferred,
        )

        assert parsed['decision'] == 'skip'
        assert parsed['skipped_request_ids'] == ['req-1']

    def test_defer_to_end(self):
        deferred = self._deferred('req-1')
        parsed = parse_deferred_analysis_response(
            'defer-to-end', deferred,
        )

        assert parsed['decision'] == 'defer-to-end'
        assert parsed['accepted_request_ids'] == []
        assert parsed['skipped_request_ids'] == []

    def test_cancel_all_lists_all_request_ids_as_skipped(self):
        deferred = self._deferred('req-1', 'req-2')
        parsed = parse_deferred_analysis_response(
            'cancel-all', deferred,
        )

        assert parsed['decision'] == 'cancel-all'
        assert set(parsed['skipped_request_ids']) == {
            'req-1', 'req-2',
        }

    def test_unknown_response_defaults_to_defer_to_end(self):
        deferred = self._deferred('req-1')
        parsed = parse_deferred_analysis_response('huh?', deferred)

        assert parsed['decision'] == 'defer-to-end'

    def test_empty_response_defaults_to_defer_to_end(self):
        parsed = parse_deferred_analysis_response('', [])
        assert parsed['decision'] == 'defer-to-end'

    def test_case_insensitive(self):
        deferred = self._deferred('req-1')
        parsed = parse_deferred_analysis_response(
            ' PROCEED : req-1 ', deferred,
        )

        assert parsed['decision'] == 'proceed'
        assert parsed['accepted_request_ids'] == ['req-1']

    def test_proceed_ignores_unknown_ids(self):
        deferred = self._deferred('req-1')
        parsed = parse_deferred_analysis_response(
            'proceed:req-1,bogus', deferred,
        )
        assert parsed['accepted_request_ids'] == ['req-1']


# ── apply_deferred_analysis_decision ────────────────────────────


class TestApplyDeferredAnalysisDecision:

    def test_skip_drops_listed_requests_and_clears_pending(self):
        finding = _finding(pending_analysis=['req-1', 'req-2'])
        state = _state(
            findings=[finding],
            deferred_openrelik_requests=[
                _request('req-1'), _request('req-2'),
            ],
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'skip',
                'skipped_request_ids': ['req-1'],
            }],
        )

        update = apply_deferred_analysis_decision(state)

        # Queue: req-2 remains
        remaining = update['deferred_openrelik_requests']
        assert {r.request_id for r in remaining} == {'req-2'}
        # Finding pending_analysis: req-1 cleared
        assert update['findings'][0].pending_analysis == ['req-2']

    def test_cancel_all_clears_everything(self):
        finding = _finding(pending_analysis=['req-1'])
        state = _state(
            findings=[finding],
            deferred_openrelik_requests=[_request('req-1')],
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'cancel-all',
                'skipped_request_ids': ['req-1'],
            }],
        )

        update = apply_deferred_analysis_decision(state)

        assert update['deferred_openrelik_requests'] == []
        assert update['findings'][0].pending_analysis == []

    def test_proceed_is_noop(self):
        state = _state(
            deferred_openrelik_requests=[_request('req-1')],
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'proceed',
                'accepted_request_ids': ['req-1'],
            }],
        )

        assert apply_deferred_analysis_decision(state) == {}

    def test_defer_to_end_is_noop(self):
        state = _state(
            deferred_openrelik_requests=[_request('req-1')],
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'defer-to-end',
            }],
        )

        assert apply_deferred_analysis_decision(state) == {}


# ── attach_openrelik_artifacts ─────────────────────────────────


def _attach_job(*, request_id: str = 'req-1', source: str = 'deferred_analysis'):
    return {
        'job_id': 'job-{0:s}'.format(request_id),
        'capability_name': 'capa_decompile',
        'output_kind': 'structured',
        'source': source,
        'source_id': request_id,
        'status': JobStatus.SUCCEEDED.value,
        'route': 'attach',
        'submitted_at': time.monotonic(),
        'poll_count': 1,
    }


class TestAttachOpenRelikArtifacts:

    def _mock_with_payload(self, payload):
        mt = mock.MagicMock()
        mt.fetch_results.return_value = JobResult(
            job_id='j',
            status=JobStatus.SUCCEEDED,
            output_kind='structured',
            payload=payload,
        )
        return mt

    def test_skipped_when_no_openrelik_tools(self, tmp_path):
        state = _state(openrelik_jobs=[_attach_job()])
        ctx = _mock_ctx(tmp_path)
        ctx.openrelik_tools = None

        assert attach_openrelik_artifacts(state, ctx) == {}

    def test_skipped_when_no_attach_routes(self, tmp_path):
        # Job tagged ingest, not attach.
        job = _attach_job()
        job['route'] = 'ingest'
        state = _state(openrelik_jobs=[job])
        ctx = _mock_ctx(tmp_path)

        assert attach_openrelik_artifacts(state, ctx) == {}

    def test_appends_artifact_and_clears_pending_analysis(self, tmp_path):
        finding = _finding(pending_analysis=['req-1'])
        state = _state(
            findings=[finding],
            openrelik_jobs=[_attach_job(request_id='req-1')],
            deferred_openrelik_requests=[_request('req-1')],
        )
        mt = self._mock_with_payload({'rules': ['x']})
        ctx = _mock_ctx(tmp_path, openrelik_tools=mt)

        update = attach_openrelik_artifacts(state, ctx)

        assert len(update['openrelik_artifacts']) == 1
        artifact = update['openrelik_artifacts'][0]
        assert artifact.source_finding_id == 'sq-1'
        # Job marked attached.
        assert update['openrelik_jobs'][0]['attached'] is True
        # Finding's pending_analysis cleared.
        assert update['findings'][0].pending_analysis == []
        # Deferred queue: request drained.
        assert update['deferred_openrelik_requests'] == []
        # Verify re-fire counter earned.
        assert update['verify_re_fire_count'] == 1

    def test_collection_source_artifact_no_finding_to_clear(self, tmp_path):
        """Collection-flow artifacts have no source finding."""
        finding = _finding()  # no pending_analysis
        job = _attach_job(request_id='req-x', source='data_gap')
        state = _state(
            findings=[finding],
            openrelik_jobs=[job],
        )
        mt = self._mock_with_payload({'matches': []})
        ctx = _mock_ctx(tmp_path, openrelik_tools=mt)

        update = attach_openrelik_artifacts(state, ctx)

        assert len(update['openrelik_artifacts']) == 1
        artifact = update['openrelik_artifacts'][0]
        assert artifact.source_finding_id is None
        # Counter not bumped (nothing was cleared).
        assert 'verify_re_fire_count' not in update

    def test_per_job_fetch_failure_skips_that_job(self, tmp_path):
        finding = _finding(pending_analysis=['req-1'])
        state = _state(
            findings=[finding],
            openrelik_jobs=[_attach_job(request_id='req-1')],
            deferred_openrelik_requests=[_request('req-1')],
        )
        mt = mock.MagicMock()
        mt.fetch_results.side_effect = RuntimeError('boom')
        ctx = _mock_ctx(tmp_path, openrelik_tools=mt)

        update = attach_openrelik_artifacts(state, ctx)

        # Nothing attached; finding's pending_analysis intact.
        assert update == {}

    def test_already_attached_jobs_skipped(self, tmp_path):
        attached_job = _attach_job()
        attached_job['attached'] = True
        state = _state(openrelik_jobs=[attached_job])
        ctx = _mock_ctx(tmp_path)

        assert attach_openrelik_artifacts(state, ctx) == {}

    def test_verify_re_fire_only_bumped_once(self, tmp_path):
        """Subsequent attach passes don't bump counter past 1."""
        finding = _finding(pending_analysis=['req-1'])
        state = _state(
            findings=[finding],
            openrelik_jobs=[_attach_job(request_id='req-1')],
            deferred_openrelik_requests=[_request('req-1')],
            verify_re_fire_count=2,  # already consumed
        )
        mt = self._mock_with_payload({})
        ctx = _mock_ctx(tmp_path, openrelik_tools=mt)

        update = attach_openrelik_artifacts(state, ctx)

        # Counter NOT bumped back to 1 -- the re-fire was spent.
        assert 'verify_re_fire_count' not in update


# ── cancel_deferred_for_terminal_transition ────────────────────


class TestCancellation:

    def test_returns_empty_when_no_deferred(self):
        state = _state()
        assert cancel_deferred_for_terminal_transition(
            state, reason='abort',
        ) == {}

    def test_drops_all_requests_and_annotates(self):
        finding = _finding(pending_analysis=['req-1'])
        state = _state(
            findings=[finding],
            deferred_openrelik_requests=[_request('req-1')],
        )

        update = cancel_deferred_for_terminal_transition(
            state, reason='analyst accepted',
        )

        assert update['deferred_openrelik_requests'] == []
        assert update['findings'][0].pending_analysis == []
        # Annotation appended.
        last = update['analyst_guidance'][-1]
        assert last['gate_name'] == 'cancel_deferred'
        assert 'analyst accepted' in last['response']
