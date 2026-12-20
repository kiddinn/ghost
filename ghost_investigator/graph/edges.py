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
"""Pure predicate functions for graph transitions.

Every conditional edge in the graph is implemented here as a free
function over ``GraphState`` (and small immutable knobs). Predicates
never mutate state, never call agents/tools, never touch the network,
and never raise -- they always return a ``bool`` (or a target name as
``str`` for the few multi-way dispatchers).

The signatures keep config knobs explicit so tests can call predicates
directly with crafted state. Burr-side binding happens in
``graph/build_burr.py`` (Step 5) by wrapping these functions in
zero-arg lambdas or ``functools.partial`` closures over ``RunContext``
/ config values.

Stop-guards A/B/C live inside :class:`ghost_investigator.loop_driver.LoopDriver`
and mutate ``state.is_complete`` (Guard A) plus
``state.final_assessment.completion_reason`` (Guards B/C) before
``iteration_step`` returns. The edge predicates below read those
mutated fields; they do not re-implement the guards. The test suite
re-exercises each guard's *post-mutation* state shape against the
edge predicates so ordering bugs would surface here even though
LoopDriver still owns the firing logic (independent of
``tests/test_loop_driver.py``).
"""

from __future__ import annotations

from ghost_investigator.graph.state import GraphState
from ghost_investigator.sigs.common_models import CompletionReason


def should_resume_from_checkpoint(state: GraphState) -> bool:
    """``init`` → ``iteration_step`` (True) or pre-schema branch (False).

    Mirrors the resume branch at orchestrator.py:1090-1126: when state
    was hydrated from a checkpoint we skip schema discovery and jump
    straight back into the iteration loop.
    """
    return state.resumed_from_checkpoint


def should_discover_openrelik_capabilities(
    state: GraphState, *, has_openrelik_tools: bool,
) -> bool:
    """``init`` → ``discover_openrelik_capabilities`` (True) or ``explore_schema`` (False).

    True only on the fresh-start branch (resume already short-
    circuited via :func:`should_resume_from_checkpoint`) when
    OpenRelik is wired into ``RunContext``. The discover node itself
    is a no-op when called without ``openrelik_tools`` (10a defensive
    guard) so this predicate is purely a routing optimisation: skip
    the node entirely when we know it would no-op.
    """
    return has_openrelik_tools and not state.resumed_from_checkpoint


def should_take_fast_path(state: GraphState) -> bool:
    """``try_fast_path`` → ``compile_report`` (True) or ``decompose_question`` (False).

    True only after the fast-path node ran a single-query
    investigation against a tiny sketch and the assessment came back
    complete (``state.fast_path_taken=True``). Mirrors
    orchestrator.py:1157-1166.
    """
    return state.fast_path_taken


def should_consult_post_decomposition(
    state: GraphState, *, has_human_query_fn: bool,
) -> bool:
    """``data_sufficiency_check`` → ``consult_post_decomposition`` (True).

    True only when there are sub-questions to consult about *and* a
    human-query callback is registered. Mirrors the post-decompose
    HITL gate at orchestrator.py:1237-1243.
    """
    return bool(state.pending) and has_human_query_fn


def has_pending_subquestions(state: GraphState) -> bool:
    """Whether decomposition produced any sub-questions to run.

    Used to route the post-decomposition path either into
    ``iteration_step`` (when there's work to do) or directly into
    ``synthesise_empty_assessment`` (clean ``confidence=0.0`` exit).
    """
    return bool(state.pending)


def should_assess_data_requirements(state: GraphState) -> bool:
    """``data_sufficiency_check`` → ``assess_data_requirements`` (True).

    Gates the OpenRelik branch: True when (a) capabilities are
    pinned, (b) at least one is a ``collection`` capability, and
    (c) we haven't already assessed (defensive idempotency for
    re-entry / resume).
    """
    if not state.openrelik_capabilities:
        return False
    if state.data_requirements:
        return False
    return any(
        cap.category == 'collection'
        for cap in state.openrelik_capabilities
    )


def has_gatherable_gaps(state: GraphState) -> bool:
    """``check_data_availability`` → ``consult_data_gathering`` (True).

    True when ``check_data_availability`` produced at least one
    ``ABSENT_BUT_GATHERABLE`` gap. The other three gap kinds
    surface in the report but do not gate collection.
    """
    # Lazy import to avoid cycle with sigs->state->edges resolution
    # at module import time.
    from ghost_investigator.sigs.data_requirements import DataGapKind
    return any(
        gap.gap_kind is DataGapKind.ABSENT_BUT_GATHERABLE
        for gap in state.data_gaps
    )


def analyst_accepted_gathering(state: GraphState) -> bool:
    """``consult_data_gathering`` → ``submit_openrelik_jobs`` (True).

    True when the analyst's HITL #5 response was a ``proceed`` with
    at least one accepted gap id. Read after the host loop has
    folded the response onto ``state.analyst_guidance`` (and
    cleared ``pending_hitl``).
    """
    if state.pending_hitl is not None:
        return False
    if not state.analyst_guidance:
        return False
    last = state.analyst_guidance[-1]
    if last.get('gate_name') != 'consult_data_gathering':
        return False
    if last.get('decision') != 'proceed':
        return False
    return bool(last.get('accepted_requirement_ids'))


def all_openrelik_jobs_terminal(state: GraphState) -> bool:
    """``poll_openrelik_jobs`` → ``route_openrelik_results`` (True).

    True when every submitted job is in a terminal status
    (SUCCEEDED / FAILED / TIMED_OUT). Empty jobs list is also
    True (nothing to wait on).
    """
    # Lazy import to avoid cycle.
    from ghost_investigator.graph.data_sufficiency import (
        all_jobs_terminal,
    )
    return all_jobs_terminal(state)


def should_continue_polling(
    state: GraphState, *, max_polls: int,
) -> bool:
    """``poll_openrelik_jobs`` → ``poll_openrelik_jobs`` (loop).

    True when at least one job is non-terminal AND no job has yet
    hit the per-job ``max_polls`` ceiling. The poll node itself
    force-marks TIMED_OUT at the ceiling so this predicate's
    "False" arm naturally routes to the route node.
    """
    from ghost_investigator.graph.data_sufficiency import (
        all_jobs_terminal, poll_budget_exhausted,
    )
    if all_jobs_terminal(state):
        return False
    if poll_budget_exhausted(state, max_polls=max_polls):
        return False
    return True


def has_event_results_to_ingest(state: GraphState) -> bool:
    """``route_openrelik_results`` → ``ingest_openrelik_events`` (True).

    True iff at least one job carries ``route='ingest'`` after the
    routing pass. Failed/timed-out jobs are tagged
    ``route='dropped'`` and skipped.
    """
    return any(
        j.get('route') == 'ingest' for j in state.openrelik_jobs
    )


def has_artifact_results_to_attach(state: GraphState) -> bool:
    """``route_openrelik_results`` → ``attach_openrelik_artifacts`` (True).

    True iff at least one job carries ``route='attach'``. The 10c
    flow uses this both for collection-flow artifacts (rare:
    ``output_kind in {file_bytes, report, structured}`` from a
    ``collection`` capability) and for retrieval/analysis-flow
    artifacts (the common case).
    """
    return any(
        j.get('route') == 'attach' for j in state.openrelik_jobs
    )


def has_deferred_requests(state: GraphState) -> bool:
    """``iteration_step`` → ``process_deferred_openrelik_requests`` (True).

    True when the runner buffered at least one expensive
    analysis request during the iteration. Gated together with
    ``has_openrelik_tools`` at the build-burr level so the node
    isn't reached without a client to submit through.
    """
    return bool(state.deferred_openrelik_requests)


def analyst_accepted_deferred(state: GraphState) -> bool:
    """``process_deferred_openrelik_requests`` → ``submit_openrelik_jobs``.

    True when the analyst's HITL #5a response was a ``proceed``
    with at least one accepted request id. Read after the host
    loop has folded the response onto ``state.analyst_guidance``.
    """
    if state.pending_hitl is not None:
        return False
    if not state.analyst_guidance:
        return False
    last = state.analyst_guidance[-1]
    if last.get('gate_name') != 'consult_deferred_analysis':
        return False
    if last.get('decision') != 'proceed':
        return False
    return bool(last.get('accepted_request_ids'))


def analyst_dropped_deferred(state: GraphState) -> bool:
    """``process_deferred_openrelik_requests`` → cleanup edge.

    True when the analyst's HITL #5a response was ``skip`` or
    ``cancel-all`` -- the apply-decision step needs to drop those
    requests from the queue and clear pending_analysis on
    affected findings before flow continues.
    """
    if state.pending_hitl is not None:
        return False
    if not state.analyst_guidance:
        return False
    last = state.analyst_guidance[-1]
    if last.get('gate_name') != 'consult_deferred_analysis':
        return False
    return last.get('decision') in ('skip', 'cancel-all')


def should_re_fire_verify(state: GraphState) -> bool:
    """``attach_openrelik_artifacts`` → ``verify_findings`` (True).

    True when ``attach_openrelik_artifacts`` cleared at least one
    pending_analysis (signaled by ``verify_re_fire_count == 1``)
    AND there is at least one finding now eligible for
    verification (empty ``pending_analysis``). Capped at one
    re-fire across the whole run via the counter: ``verify_findings``
    bumps the counter to 2 on entry, so subsequent attach passes
    see ``verify_re_fire_count == 2`` and route elsewhere.
    """
    if state.verify_re_fire_count != 1:
        return False
    return any(
        not f.pending_analysis for f in state.findings
    )


def should_loop_iteration(
    state: GraphState, *, max_iterations: int,
) -> bool:
    """``iteration_step`` → ``iteration_step`` (loop) when True.

    Mirror of the ``while`` condition at orchestrator.py:1261-1265:

        not state.is_complete
        and state.iteration < max_iterations
        and pending

    All three of LoopDriver's stop guards (terminal-findings override,
    stagnation, query-budget exhausted) flip ``state.is_complete`` to
    True before ``iteration_step`` returns, so this predicate
    naturally short-circuits the loop without re-checking each guard
    independently.
    """
    return (
        not state.is_complete
        and state.iteration < max_iterations
        and bool(state.pending)
    )


def is_iteration_cap_hit(
    state: GraphState, *, max_iterations: int,
) -> bool:
    """Used to route to ``label_iteration_cap`` after the loop exits.

    Mirrors the cap-detection guard at orchestrator.py:1278-1296:
    only fires when the loop exited because of the iteration budget
    *and* the assessment hasn't already been marked complete by a
    soft stop. Distinct from the LoopDriver guards: this is purely
    diagnostic so the report can show ``ITERATION_CAP`` as the
    completion reason.
    """
    return (
        state.final_assessment is not None
        and not state.final_assessment.is_complete
        and state.iteration >= max_iterations
    )


def has_no_final_assessment(state: GraphState) -> bool:
    """Used to route to ``synthesise_empty_assessment`` after the loop exits.

    Fires when the loop exits without ever computing an assessment
    (e.g. no sub-questions were pending so the loop body never
    executed). Mirrors orchestrator.py:1298-1306.
    """
    return state.final_assessment is None


def should_remediate_flagged(
    state: GraphState, *, max_remediation_rounds: int,
) -> bool:
    """``verify_findings`` → ``remediate_flagged`` (True) or exit-verify (False).

    Mirrors orchestrator.py:1352-1356: stay in the verify/remediate
    loop while the latest round failed *and* the remediation budget
    is not exhausted. Returns False (= exit the verify loop) if the
    last round passed, the budget is spent, or there are no rounds
    yet (defensive -- the predicate should not be evaluated before
    verify_findings has run at least once).
    """
    if not state.verification_rounds:
        return False
    last = state.verification_rounds[-1]
    if last.passed:
        return False
    if last.round_number >= max_remediation_rounds:
        return False
    return True


def should_consult_post_verification(
    state: GraphState,
    *,
    has_human_query_fn: bool,
    hitl_on_failure: bool,
) -> bool:
    """exit-verify → ``consult_post_verification`` (True) or ``apply_verification_demotions`` (False).

    Mirrors orchestrator.py:1388-1394. All four conditions must hold:
    last round failed, there are unresolved verifications, a human
    callback exists, and the verifier config asks for HITL on
    failure.
    """
    if not state.verification_rounds:
        return False
    last = state.verification_rounds[-1]
    return (
        not last.passed
        and bool(last.unresolved)
        and has_human_query_fn
        and hitl_on_failure
    )


def analyst_requested_more_remediation(state: GraphState) -> bool:
    """``consult_post_verification`` → ``remediate_flagged`` (True) or ``apply_verification_demotions`` (False).

    Evaluated *after* the HITL host loop has folded the analyst's
    response into state. The convention is that the response prefix
    ``more:`` triggers an off-budget remediation round (the
    parser in
    ``ghost_investigator/post_verification_parser.py`` sets a
    flag the host loop writes to state). Reads the flag from
    ``state.pending_hitl`` while the gate is still active and from
    a sentinel on the most recent ``analyst_guidance`` entry after
    resume; defaults to False if neither is set.
    """
    if state.pending_hitl is not None:
        # Gate not yet resolved -- caller should be halting on the
        # ``is_hitl_pending`` predicate, not asking this question.
        return False
    if not state.analyst_guidance:
        return False
    last = state.analyst_guidance[-1]
    response = (last.get('response') or '').strip().lower()
    return response.startswith('more:')


def should_record_learning(
    state: GraphState,
    *,
    learn_enabled: bool,
    has_memory_agent: bool,
) -> bool:
    """``compile_report`` → ``record_post_investigation`` (True) or ``package_result`` (False).

    Mirrors the gate at orchestrator.py:1470-1476. All four conditions
    must hold: learning enabled, a memory agent is present, the
    investigation produced findings, and a schema is available (so
    the recorder has something to associate the learning with).
    """
    return (
        learn_enabled
        and has_memory_agent
        and bool(state.findings)
        and state.schema is not None
    )


def is_hitl_pending(state: GraphState) -> bool:
    """Graph-level halt predicate.

    Returns True whenever a HITL gate node has populated
    ``state.pending_hitl``. Burr's ``halt_after`` machinery (Step 5)
    stops the run after any node whose post-state passes this
    predicate; the host loop reads ``state.pending_hitl``, calls
    ``ctx.human_query_fn``, writes the response back, clears
    ``pending_hitl``, and resumes.
    """
    return state.pending_hitl is not None


def loop_terminated_by_iteration_cap(
    state: GraphState, *, max_iterations: int,
) -> bool:
    """True iff the loop exited because the iteration budget was hit.

    Distinguishes the cap exit from a soft stop set by
    ``label_iteration_cap`` (which runs *after* this predicate fires
    in tests but has the same observable signature). Used only for
    auditing and for the test suite that re-exercises stop guards
    independently of LoopDriver.
    """
    return (
        state.iteration >= max_iterations
        and (
            state.final_assessment is None
            or not state.final_assessment.is_complete
        )
    )


def loop_terminated_by_stagnation(state: GraphState) -> bool:
    """True iff Guard B (stagnation) flipped ``is_complete``.

    Reads ``state.final_assessment.completion_reason`` which Guard B
    (loop_driver.py:54-96) sets to ``STAGNATION`` when two
    consecutive trailing iterations produced zero new substantive
    findings.
    """
    return (
        state.is_complete
        and state.final_assessment is not None
        and state.final_assessment.completion_reason
        == CompletionReason.STAGNATION
    )


def loop_terminated_by_query_budget(state: GraphState) -> bool:
    """True iff Guard C (query budget) flipped ``is_complete``.

    Reads ``state.final_assessment.completion_reason`` which Guard C
    (loop_driver.py:99-131) sets to ``QUERY_BUDGET_EXHAUSTED`` when
    ``len(state.queries_executed) >= max_total_queries``.
    """
    return (
        state.is_complete
        and state.final_assessment is not None
        and state.final_assessment.completion_reason
        == CompletionReason.QUERY_BUDGET_EXHAUSTED
    )
