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
"""Tests for the 10c runner-hook integration + verify skip/re-fire.

Covers:

- ``LoopDriverAdapter._enrich_finding_with_openrelik`` calling the
  dispatcher with the snapshotted manifest, side-buffering
  artifacts + deferred requests, and ``_drain_openrelik_buffers``
  emptying them.
- ``verify_findings`` skipping findings with non-empty
  ``pending_analysis`` and consuming the re-fire counter.
- ``should_re_fire_verify`` edge predicate.
"""

from __future__ import annotations

from unittest import mock

from ghost_investigator.graph import edges
from ghost_investigator.graph.iteration import LoopDriverAdapter
from ghost_investigator.graph.nodes import verify_findings
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.sigs.common_models import (
    FindingStatus,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.sigs.verification import (
    VerificationOutcome,
)
from ghost_investigator.tools.openrelik_tools import (
    DeferredAnalysisRequest,
    MockOpenRelikTools,
    OpenRelikArtifact,
    OpenRelikCapability,
)


# ── Fixtures ────────────────────────────────────────────────────


def _ctx_for_adapter(tmp_path, mock_tools=None):
    """Build a duck-typed ctx for the adapter + dispatcher."""
    ctx = mock.MagicMock()
    ctx.legacy_orchestrator = mock.MagicMock()
    ctx.config.openrelik.inline_timeout_s = 60
    ctx.investigator = mock.MagicMock()
    ctx.notify_fn = mock.MagicMock()
    ctx.openrelik_tools = mock_tools or MockOpenRelikTools()
    ctx.cache_dir = tmp_path
    ctx.module_factory.summarise_artifact = None
    return ctx


def _capabilities():
    return (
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


def _finding(
    *,
    sub_question: str = 'sq-1',
    evidence_summary: str = '',
    pending_analysis: list[str] | None = None,
):
    return SubQuestionFinding(
        sub_question=sub_question,
        status=FindingStatus.ANSWERED,
        evidence_summary=evidence_summary,
        confidence=0.7,
        pending_analysis=pending_analysis or [],
    )


# ── LoopDriverAdapter._enrich_finding_with_openrelik ───────────


class TestAdapterEnrichHook:

    def test_buffers_inline_artifact_for_cheap_capability(
        self, tmp_path,
    ):
        ctx = _ctx_for_adapter(tmp_path)
        adapter = LoopDriverAdapter(
            ctx, openrelik_capabilities=_capabilities(),
        )
        finding = _finding(
            evidence_summary='Spawned /tmp/x.bin',
        )

        adapter._enrich_finding_with_openrelik(
            mock.MagicMock(), finding,
        )

        artifacts, deferred = adapter._drain_openrelik_buffers()
        assert len(artifacts) == 1
        assert artifacts[0].capability_name == 'extract_file'

    def test_buffers_deferred_for_expensive_capability(
        self, tmp_path,
    ):
        ctx = _ctx_for_adapter(tmp_path)
        adapter = LoopDriverAdapter(
            ctx, openrelik_capabilities=_capabilities(),
        )
        finding = _finding(
            evidence_summary='Loaded /tmp/x.bin',
        )

        adapter._enrich_finding_with_openrelik(
            mock.MagicMock(), finding,
        )

        artifacts, deferred = adapter._drain_openrelik_buffers()
        # cheap retrieval AND expensive analysis both fire on the
        # same path; expect one of each.
        assert len(deferred) == 1
        assert finding.pending_analysis == [deferred[0].request_id]

    def test_drain_empties_the_buffers(self, tmp_path):
        ctx = _ctx_for_adapter(tmp_path)
        adapter = LoopDriverAdapter(
            ctx, openrelik_capabilities=_capabilities(),
        )
        finding = _finding(evidence_summary='/tmp/x.bin')
        adapter._enrich_finding_with_openrelik(
            mock.MagicMock(), finding,
        )

        first = adapter._drain_openrelik_buffers()
        second = adapter._drain_openrelik_buffers()

        assert any(first)  # first drain non-empty
        assert second == ([], [])

    def test_no_paths_no_artifacts(self, tmp_path):
        ctx = _ctx_for_adapter(tmp_path)
        adapter = LoopDriverAdapter(
            ctx, openrelik_capabilities=_capabilities(),
        )
        finding = _finding(evidence_summary='no paths cited')

        adapter._enrich_finding_with_openrelik(
            mock.MagicMock(), finding,
        )

        assert adapter._drain_openrelik_buffers() == ([], [])

    def test_no_capabilities_no_artifacts(self, tmp_path):
        ctx = _ctx_for_adapter(tmp_path)
        adapter = LoopDriverAdapter(ctx, openrelik_capabilities=())
        finding = _finding(evidence_summary='/tmp/x.bin')

        adapter._enrich_finding_with_openrelik(
            mock.MagicMock(), finding,
        )

        assert adapter._drain_openrelik_buffers() == ([], [])


# ── verify_findings skip + re-fire counter consumption ────────


def _verifier_ctx():
    ctx = mock.MagicMock()
    ctx.notify_fn = mock.MagicMock()
    ctx.audit_logger = None
    ctx.verifier.verify_findings.return_value = VerificationOutcome(
        round_number=0,
        verifications=[],
        unresolved=[],
        passed=True,
    )
    return ctx


class TestVerifySkipPendingAnalysis:

    def test_findings_with_pending_analysis_skipped(self):
        skipped = _finding(
            sub_question='sq-skipped',
            pending_analysis=['req-1'],
        )
        verifiable = _finding(sub_question='sq-ready')
        state = GraphState(
            question='q', sketch_id=1,
            findings=[skipped, verifiable],
        )
        ctx = _verifier_ctx()

        verify_findings(state, ctx)

        # The verifier was called with only the verifiable finding.
        passed_findings = ctx.verifier.verify_findings.call_args.args[0]
        assert len(passed_findings) == 1
        assert passed_findings[0].sub_question == 'sq-ready'

    def test_emits_skip_notification_when_pending_present(self):
        skipped = _finding(pending_analysis=['req-1'])
        state = GraphState(
            question='q', sketch_id=1,
            findings=[skipped],
        )
        ctx = _verifier_ctx()

        verify_findings(state, ctx)

        events = [c.args[0] for c in ctx.notify_fn.call_args_list]
        assert 'verify_skipped_pending_analysis' in events


class TestVerifyConsumesReFireCounter:

    def test_re_fire_counter_consumed_when_at_one(self):
        state = GraphState(
            question='q', sketch_id=1,
            findings=[_finding()],
            verify_re_fire_count=1,
        )
        ctx = _verifier_ctx()

        update = verify_findings(state, ctx)

        # Counter bumped to 2 (consumed slot).
        assert update['verify_re_fire_count'] == 2

    def test_re_fire_counter_unchanged_when_not_one(self):
        state = GraphState(
            question='q', sketch_id=1,
            findings=[_finding()],
            verify_re_fire_count=0,
        )
        ctx = _verifier_ctx()

        update = verify_findings(state, ctx)

        # No counter change in normal flow.
        assert 'verify_re_fire_count' not in update


# ── should_re_fire_verify edge predicate ───────────────────────


class TestShouldReFireVerify:

    def test_true_when_counter_one_and_verifiable_findings(self):
        state = GraphState(
            question='q', sketch_id=1,
            findings=[_finding()],  # empty pending_analysis
            verify_re_fire_count=1,
        )
        assert edges.should_re_fire_verify(state)

    def test_false_when_counter_zero(self):
        state = GraphState(
            question='q', sketch_id=1,
            findings=[_finding()],
            verify_re_fire_count=0,
        )
        assert not edges.should_re_fire_verify(state)

    def test_false_when_counter_two_consumed(self):
        state = GraphState(
            question='q', sketch_id=1,
            findings=[_finding()],
            verify_re_fire_count=2,
        )
        assert not edges.should_re_fire_verify(state)

    def test_false_when_all_findings_still_pending(self):
        state = GraphState(
            question='q', sketch_id=1,
            findings=[_finding(pending_analysis=['req-1'])],
            verify_re_fire_count=1,
        )
        assert not edges.should_re_fire_verify(state)


# ── 10c edge predicates round-trip ─────────────────────────────


class TestDeferredEdgePredicates:

    def test_has_deferred_requests(self):
        req = DeferredAnalysisRequest(
            request_id='r',
            capability_name='c',
            params={},
            source_finding_id='sq',
            rationale='',
        )
        state = GraphState(
            question='q', sketch_id=1,
            deferred_openrelik_requests=[req],
        )
        assert edges.has_deferred_requests(state)

    def test_analyst_accepted_deferred_true(self):
        state = GraphState(
            question='q', sketch_id=1,
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'proceed',
                'accepted_request_ids': ['r'],
            }],
        )
        assert edges.analyst_accepted_deferred(state)

    def test_analyst_dropped_deferred_skip(self):
        state = GraphState(
            question='q', sketch_id=1,
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'skip',
                'skipped_request_ids': ['r'],
            }],
        )
        assert edges.analyst_dropped_deferred(state)

    def test_analyst_dropped_deferred_cancel_all(self):
        state = GraphState(
            question='q', sketch_id=1,
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'cancel-all',
                'skipped_request_ids': ['r'],
            }],
        )
        assert edges.analyst_dropped_deferred(state)

    def test_analyst_dropped_deferred_false_for_proceed(self):
        state = GraphState(
            question='q', sketch_id=1,
            analyst_guidance=[{
                'gate_name': 'consult_deferred_analysis',
                'decision': 'proceed',
            }],
        )
        assert not edges.analyst_dropped_deferred(state)
