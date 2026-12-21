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
"""``iteration_step`` graph node and ``LoopDriverDeps`` adapter.

The ``iteration_step`` node owns one iteration of the main loop. It is
*not* a subgraph in v1 -- the entire 300-line
:meth:`ghost_investigator.loop_driver.LoopDriver.step` body runs
unchanged inside this single node, preserving the five non-obvious
invariants noted in the plan:

1. ``iteration_start_idx`` slicing of new findings each iteration.
2. ``_tactics_covered`` early-exit check.
3. Substantive-count bookkeeping for the stagnation guard.
4. Post-``advance_iteration`` checkpoint write.
5. Order-sensitive correlation-then-contradictions sequence.

These invariants are validated by ``tests/test_loop_driver.py`` against
the live ``LoopDriver``; sub-graph-ifying them in v1 would multiply
the surface area where ordering bugs can hide. Step 4's contract is
*equivalence with the legacy code path* -- the wrapper merely bridges
``GraphState`` to ``InvestigationState`` and back.

The two inner HITL gates remain inline:

- ``_maybe_consult_post_finding`` (loop_driver.py:370)
- ``_maybe_consult_pre_followup`` (loop_driver.py:541)

They fire synchronously through ``ctx.human_query_fn`` exactly as
today. Promoting them to graph-native interrupts is a v2 change.

The ``LoopDriverAdapter`` below satisfies the
:class:`LoopDriverDeps` Protocol structurally. Each Protocol method
delegates to the legacy orchestrator carried on
``RunContext.legacy_orchestrator``. Step 8 lifts the helper logic
into shared modules (``graph/_helpers.py`` or per-node free
functions) and updates this adapter to call them directly; the
``legacy_orchestrator`` field is removed at that point.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.loop_driver import LoopDriver
from ghost_investigator.tools.openrelik_tools import (
    DeferredAnalysisRequest,
    OpenRelikArtifact,
    OpenRelikCapability,
)

if TYPE_CHECKING:
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.sigs.assessment import (
        InvestigationAssessment,
    )
    from ghost_investigator.sigs.decomposition import (
        SubQuestion,
    )
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )
    from ghost_investigator.graph.state import InvestigationState


def maybe_summarise_iteration(
    state: 'InvestigationState',
    investigator: object,
    config: 'InvestigatorConfig',
    audit_logger: object | None = None,
) -> None:
    """Compress past-iteration findings on a periodic boundary.

    Snapshots are append-only and only fire when (a) the feature
    is enabled (``config.investigation.summarise_after_iteration
    > 0``), (b) the just-completed iteration is a multiple of
    that interval, and (c) at least one finding has been added
    since the most recent snapshot. A failed snapshot is logged
    but never raises — raw findings stay on disk so the next
    iteration can still run.

    Args:
        state: Current state, freshly advanced to the iteration
            just completed.
        investigator: Investigator agent exposing
            ``summarise_iterations``.
        config: Investigator config (reads
            ``config.investigation.summarise_after_iteration``).
        audit_logger: Optional callable
            ``(step, agent, inputs, outputs) -> None``.
    """
    import logging
    logger = logging.getLogger(__name__)

    n = config.investigation.summarise_after_iteration
    if n <= 0:
        return
    if state.iteration <= 0 or state.iteration % n != 0:
        return
    if state.iteration_summaries:
        start = state.iteration_summaries[-1].findings_end_idx
    else:
        start = 0
    if start >= len(state.findings):
        return
    summary = investigator.summarise_iterations(
        state.question,
        state.findings,
        state.iteration,
        start,
    )
    if summary is None:
        return
    state.add_iteration_summary(summary)
    if audit_logger is not None:
        audit_logger(
            'iteration_summary',
            'investigator',
            {
                'iteration': state.iteration,
                'findings_start_idx': (
                    summary.findings_start_idx
                ),
                'findings_end_idx': (
                    summary.findings_end_idx
                ),
            },
            {
                'confirmed': len(summary.confirmed),
                'refuted': len(summary.refuted),
                'pivots': len(summary.pivots),
                'unresolved': len(summary.unresolved),
            },
        )


class LoopDriverAdapter:
    """``LoopDriverDeps`` Protocol implementation backed by ``RunContext``.

    Step 6 of ``plans/graph_migration_finish_v1.md`` rewired every
    Protocol method to call its lifted free function (or
    ``ctx.investigator`` method) directly. ``ctx.legacy_orchestrator``
    is no longer required; it remains on ``RunContext`` only for
    historical fixtures that still wire it.

    Constructed fresh per ``iteration_step`` call (cheap -- it
    captures references, not state). Adapter instances are not
    stored on ``GraphState`` so checkpointing only sees data,
    never closures.
    """

    def __init__(
        self,
        ctx: RunContext,
        openrelik_capabilities: tuple[OpenRelikCapability, ...] = (),
    ) -> None:
        self._ctx = ctx
        # Direct attributes the Protocol declares as data, not methods.
        self._config = ctx.config
        self._investigator = ctx.investigator
        self._notify_fn = ctx.notify_fn
        # Step 10c: ``iteration_step`` drains these buffers after
        # ``LoopDriver.step`` returns and folds them into GraphState.
        self._openrelik_capabilities = openrelik_capabilities
        self._openrelik_artifacts_buffer: list[OpenRelikArtifact] = []
        self._deferred_requests_buffer: list[
            DeferredAnalysisRequest
        ] = []

    def _ingest_hints(
        self, state: 'InvestigationState',
    ) -> list[str]:
        from ghost_investigator import hints
        return hints.ingest(state, self._ctx.cache_dir)

    def _should_skip_sub_question(
        self,
        sub_q: 'SubQuestion',
        state: 'InvestigationState',
        iteration_start_idx: int,
    ) -> bool:
        from ghost_investigator.loop_driver import (
            should_skip_sub_question,
        )
        return should_skip_sub_question(
            sub_q, state, iteration_start_idx, self._config,
        )

    def _investigate_sub_question(
        self,
        state: 'InvestigationState',
        sub_q: 'SubQuestion',
        fields_json: str = '',
    ) -> None:
        runner = self._ctx.sub_question_runner
        if runner is None:
            raise ValueError(
                'LoopDriverAdapter requires '
                'RunContext.sub_question_runner to be set.',
            )
        runner.run(state, sub_q, fields_json)

    def _can_parallelize_sub_questions(self) -> bool:
        runner = self._ctx.sub_question_runner
        return (
            runner is not None
            and callable(getattr(runner, 'execute', None))
            and callable(getattr(runner, 'commit', None))
        )

    def _execute_sub_question(
        self,
        state: 'InvestigationState',
        sub_q: 'SubQuestion',
        fields_json: str = '',
    ) -> object:
        runner = self._ctx.sub_question_runner
        return runner.execute(state, sub_q, fields_json)

    def _commit_sub_question(
        self,
        state: 'InvestigationState',
        sub_q: 'SubQuestion',
        outcome: object,
    ) -> None:
        runner = self._ctx.sub_question_runner
        runner.commit(state, sub_q, outcome)

    def _promote_related(
        self,
        queue: list,
        sq_idx: int,
        finding: 'SubQuestionFinding',
    ) -> None:
        from ghost_investigator.loop_driver import (
            promote_related,
        )
        promote_related(queue, sq_idx, finding)

    def _refresh_discovered_entities(
        self, state: 'InvestigationState',
    ) -> None:
        from ghost_investigator.entity_extraction import (
            refresh_discovered_entities,
        )
        refresh_discovered_entities(
            state,
            sketch_context_agent=self._ctx.sketch_context_agent,
            config=self._config,
        )

    def _run_ioc_pivots(
        self,
        state: 'InvestigationState',
        finding: 'SubQuestionFinding',
    ) -> None:
        from ghost_investigator.ioc_pivots import (
            run_ioc_pivots,
        )
        run_ioc_pivots(
            state, finding,
            query_executor=self._ctx.ts_tools,
            sketch_context_agent=self._ctx.sketch_context_agent,
        )

    def _maybe_consult_post_finding(
        self,
        state: 'InvestigationState',
        finding: 'SubQuestionFinding',
    ) -> None:
        from ghost_investigator.graph.hitl import (
            maybe_consult_post_finding,
        )
        maybe_consult_post_finding(
            state, finding,
            human_query_fn=self._ctx.human_query_fn,
            should_ask_module=self._ctx.should_ask_human_module,
            config=self._config,
            audit_logger=self._audit_callable(),
            notify_fn=self._notify_fn,
        )

    def _maybe_correlate_mid_iteration(
        self, state: 'InvestigationState',
    ) -> None:
        from ghost_investigator.correlation import (
            maybe_correlate_mid_iteration,
        )
        maybe_correlate_mid_iteration(
            state,
            correlate_module=self._ctx.correlate_module,
            config=self._config,
            notify_fn=self._notify_fn,
        )

    def _correlate_findings(
        self, state: 'InvestigationState',
    ) -> object:
        from ghost_investigator.correlation import (
            correlate_findings,
        )
        return correlate_findings(
            state.question,
            state.findings,
            state.entities_discovered,
            self._ctx.correlate_module,
            self._config,
        )

    def _detect_contradictions(
        self,
        state: 'InvestigationState',
        iteration_start_idx: int,
    ) -> None:
        from ghost_investigator.contradiction import (
            detect_contradictions,
        )
        detect_contradictions(
            state, iteration_start_idx,
            arbiter_module=self._ctx.detect_contradiction_module,
            config=self._config,
            audit_logger=self._audit_callable(),
        )

    def _blocking_anomalies(
        self, state: 'InvestigationState',
    ) -> list:
        from ghost_investigator.contradiction import (
            blocking_anomalies,
        )
        return blocking_anomalies(state, self._config)

    def _audit(
        self, step: str, agent: str,
        inputs: dict, outputs: dict,
    ) -> None:
        if self._ctx.audit_logger is not None:
            self._ctx.audit_logger(step, agent, inputs, outputs)

    def _save_checkpoint(
        self, state: 'InvestigationState',
    ) -> None:
        """No-op: Burr's ``SQLitePersister`` is the only persistence."""
        del state

    def _maybe_summarise_iteration(
        self, state: 'InvestigationState',
    ) -> None:
        maybe_summarise_iteration(
            state,
            investigator=self._investigator,
            config=self._config,
            audit_logger=self._audit_callable(),
        )

    def _maybe_consult_pre_followup(
        self,
        state: 'InvestigationState',
        assessment: 'InvestigationAssessment',
        max_iterations: int,
    ) -> None:
        from ghost_investigator.graph.hitl import (
            maybe_consult_pre_followup,
        )
        maybe_consult_pre_followup(
            state, assessment, max_iterations,
            human_query_fn=self._ctx.human_query_fn,
            should_ask_module=self._ctx.should_ask_human_module,
            config=self._config,
            audit_logger=self._audit_callable(),
            notify_fn=self._notify_fn,
        )

    def _dedup_followups(
        self,
        raw_followups: list,
        all_asked_questions: list[str],
    ) -> list:
        return self._investigator.dedup_followups(
            raw_followups, all_asked_questions,
        )

    def _audit_callable(self):
        """Return the audit logger as a callable, or None."""
        return self._ctx.audit_logger

    def _enrich_finding_with_openrelik(
        self,
        state: 'InvestigationState',
        finding: 'SubQuestionFinding',
    ) -> None:
        """Runner hook: dispatch retrieval/analysis for this finding.

        Calls
        :func:`graph.openrelik_dispatch.dispatch_for_finding` with
        the snapshotted capability manifest. Cheap/medium results
        return :class:`OpenRelikArtifact` instances which we
        side-buffer for ``iteration_step`` to drain. Expensive
        capabilities mutate ``finding.pending_analysis`` in place
        and return :class:`DeferredAnalysisRequest` instances we
        also side-buffer.
        """
        # Lazy: legacy orchestrator contexts never use the dispatcher.
        from ghost_investigator.graph.openrelik_dispatch import (
            dispatch_for_finding,
        )
        del state  # Dispatcher reads only finding + ctx + caps.
        artifacts, deferred = dispatch_for_finding(
            ctx=self._ctx,
            capabilities=self._openrelik_capabilities,
            finding=finding,
            source_finding_id=finding.sub_question,
        )
        if artifacts:
            self._openrelik_artifacts_buffer.extend(artifacts)
        if deferred:
            self._deferred_requests_buffer.extend(deferred)

    def _drain_openrelik_buffers(
        self,
    ) -> tuple[
        list[OpenRelikArtifact], list[DeferredAnalysisRequest],
    ]:
        """Empty + return the two iteration-scoped side-buffers.

        Called by ``iteration_step`` after ``LoopDriver.step``
        returns. The returned values get appended to
        ``GraphState.openrelik_artifacts`` and
        ``GraphState.deferred_openrelik_requests`` respectively.
        """
        artifacts = list(self._openrelik_artifacts_buffer)
        deferred = list(self._deferred_requests_buffer)
        self._openrelik_artifacts_buffer.clear()
        self._deferred_requests_buffer.clear()
        return artifacts, deferred

# Explicit list of InvestigationState fields the iteration body
# can touch. Diffing to_checkpoint_dict() would risk overwriting
# graph-only fields like ``pending_hitl`` or ``data_requirements``.
_ITERATION_MUTATED_FIELDS = (
    'findings',
    'queries_executed',
    'iteration',
    'is_complete',
    'final_assessment',
    'entities_discovered',
    'analyst_guidance',
    'analyst_guidance_summary',
    'hypotheses',
    'contradictions',
    'contradiction_resolution_spent',
    'iteration_summaries',
    'iteration_substantive_counts',
    'correlation_narrative',
    'last_correlation_finding_count',
    'tactic_ids',
    # ``plan`` is mutated when followups append; round-trip so the
    # next iteration's hypothesis seeding sees the appended subqs.
    'plan',
)


def iteration_step(state: GraphState, ctx: RunContext) -> dict:
    """Run one iteration of the investigation loop.

    Bridges ``state`` to an ``InvestigationState``, builds a
    ``LoopDriverAdapter`` over ``ctx``, calls ``LoopDriver(adapter).step``,
    and folds the returned ``pending`` plus every mutated state
    field back into a graph state update. ``LoopDriver.step``
    mutates ``state`` and ``all_asked_questions`` in place; both
    are captured.

    The graph-only control fields (``pending_hitl``,
    ``data_requirements``, ``data_gaps``, ``openrelik_jobs``,
    ``fast_path_taken``, ``verification_round``, ...) are NOT
    touched -- only the InvestigationState-mirrored fields plus
    ``pending`` and ``all_asked_questions``.

    Args:
        state: Current graph state.
        ctx: Run context with ``legacy_orchestrator`` set.

    Returns:
        Partial state update with mutated fields.
    """
    legacy_state = state.to_investigation_state()
    # SubQuestionFinding.pending_analysis is carried via the
    # model_copy round-trip below; to_investigation_state() bridges
    # the older fields but not this newer one.
    pending: list = list(state.pending)
    all_asked_questions: list[str] = list(state.all_asked_questions)
    fields_json = state.fields_json
    max_iterations = ctx.config.investigation.max_iterations

    adapter = LoopDriverAdapter(
        ctx,
        openrelik_capabilities=state.openrelik_capabilities,
    )
    driver = LoopDriver(adapter)
    new_pending = driver.step(
        legacy_state,
        pending,
        fields_json,
        all_asked_questions,
        max_iterations,
        ctx.human_query_fn,
    )

    update: dict = {
        field: _copy_field(getattr(legacy_state, field))
        for field in _ITERATION_MUTATED_FIELDS
    }
    update['pending'] = list(new_pending)
    update['all_asked_questions'] = list(all_asked_questions)

    # Step 10c: drain runner-buffered OpenRelik artifacts and
    # deferred requests; append to existing GraphState lists.
    new_artifacts, new_deferred = (
        adapter._drain_openrelik_buffers()
    )
    if new_artifacts:
        update['openrelik_artifacts'] = (
            list(state.openrelik_artifacts) + new_artifacts
        )
    if new_deferred:
        update['deferred_openrelik_requests'] = (
            _merge_deferred_unique(
                state.deferred_openrelik_requests,
                new_deferred,
            )
        )
    return update


def _normalised_path_key(path: str | None) -> str:
    """Lowercase, slash-collapsed form for cross-finding dedup."""
    if not path:
        return ''
    return (
        str(path).lower()
        .replace('\\', '/')
        .replace('//', '/')
        .rstrip('/')
    )


def _merge_deferred_unique(existing, incoming):
    """Append ``incoming`` to ``existing`` deduping by (worker, path).

    Without this, each finding that mentions the same path
    fragment enqueues a fresh ``DeferredAnalysisRequest`` for
    each worker -- the user saw 6 ``image_export`` prompts for
    what was logically 2 distinct paths (each appeared in two
    findings). Dedup key is
    ``(capability_name, normalised(params.path))`` so the same
    worker against the same artefact is queued at most once.
    """
    seen_keys: set[tuple[str, str]] = set()
    out = list(existing)
    for req in existing:
        seen_keys.add((
            req.capability_name,
            _normalised_path_key(req.params.get('path', '')),
        ))
    for req in incoming:
        key = (
            req.capability_name,
            _normalised_path_key(req.params.get('path', '')),
        )
        if key in seen_keys:
            continue
        seen_keys.add(key)
        out.append(req)
    return out


def _copy_field(value):
    """Defensive copy for mutable fields LoopDriver returns.

    Lists and dicts get a shallow copy so the partial update doesn't
    share references with ``legacy_state``; Pydantic models are
    immutable enough to pass through.
    """
    if isinstance(value, list):
        return list(value)
    if isinstance(value, dict):
        return dict(value)
    return value
