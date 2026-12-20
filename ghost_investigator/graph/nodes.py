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
"""Graph node implementations.

Each node is a free function ``(state: GraphState, ctx: RunContext) -> dict``
that returns a *partial* state update. Nodes never mutate ``state`` in
place; the graph runtime applies the returned dict to advance to the
next state. ``RunContext`` is read-only.

Every node calls collaborators directly through ``ctx``: agents
(``ctx.investigator``, ``ctx.verifier``, ``ctx.reporter``, ...),
tools (``ctx.ts_tools``, ``ctx.pandas_tools``), forensic libraries
(``ctx.playbook_library``, ``ctx.template_library``) and a
pre-built ``ctx.sub_question_runner`` (the agentic worker) for the
verifier remediation path.

There is **no** delegation to a "legacy orchestrator" reference: the
helper logic that used to live on ``InvestigatorOrchestrator`` is
lifted into the corresponding node body or into
``ghost_investigator/graph/_helpers.py``. Step 8 will delete the
duplicates that still live on the orchestrator class.

HITL nodes (``consult_post_decomposition``, ``consult_post_verification``)
do NOT call ``human_query_fn``. They build a ``pending_hitl`` payload
and return; the CLI host loop wired up in Step 6 reads the payload,
invokes the analyst, writes the response back to state, and resumes
the graph. ``iteration_step`` is owned by Step 4
(``graph/iteration.py``) and not implemented here.
"""

from __future__ import annotations

import logging

from ghost_investigator import backends
from ghost_investigator.backends import filters
from ghost_investigator.graph import _helpers
from ghost_investigator.graph.state import (
    GraphState,
    RunContext,
)
from ghost_investigator.platform_detection import detect_platform
from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    CompletionReason,
    FindingStatus,
    QueryType,
)
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
    SchemaSummary,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.sigs.verification import (
    FindingVerdict,
)
from ghost_investigator.sigs.helpers import (
    MAX_EVIDENCE_SUMMARY_LENGTH,
)
from ghost_investigator.graph.state import InvestigationResult


logger = logging.getLogger(__name__)


def init(state: GraphState, ctx: RunContext) -> dict:
    """Entry node: log the investigation start and emit a notify event.

    State setup (question, sketch_id, resumed_from_checkpoint) is
    performed by the graph build factory in Step 5 -- this node just
    records the kickoff. On a resume path
    (``state.resumed_from_checkpoint`` is True) the build factory has
    already populated state from the checkpoint and the next edge
    skips schema discovery.
    """
    if state.resumed_from_checkpoint:
        ctx.notify_fn('checkpoint_resumed', {
            'iteration': state.iteration,
            'findings': len(state.findings),
        })
        logger.info(
            'Resuming investigation %s from iteration %d with '
            '%d prior findings.',
            ctx.investigation_id,
            state.iteration,
            len(state.findings),
        )
    else:
        logger.info(
            'Starting investigation %s for sketch %d: %r',
            ctx.investigation_id,
            state.sketch_id,
            state.question,
        )
    return {}


def package_result(state: GraphState, ctx: RunContext) -> dict:
    """Terminal node: build the ``InvestigationResult`` and emit done.

    Mirrors the ``InvestigationResult(...)`` construction at the tail
    of ``InvestigatorOrchestrator.run`` (orchestrator.py:1480-1509).
    The result is attached to state under ``_investigation_result`` --
    Burr returns it as the run's final value via the build factory in
    Step 5. The in-state ``report`` field already carries the compiled
    report written by ``compile_report``.
    """
    result = InvestigationResult(
        sketch_id=state.sketch_id,
        question=state.question,
        schema=state.schema,
        plan=state.plan,
        findings=list(state.findings),
        assessment=state.final_assessment,
        correlation_narrative=state.correlation_narrative,
        report=state.report,
        iterations_used=state.iteration,
        queries_executed=list(state.queries_executed),
        analyst_guidance=list(state.analyst_guidance),
        hypotheses=list(state.hypotheses),
        entities_discovered=list(state.entities_discovered),
        contradictions=list(state.contradictions),
        tampering_signals=list(state.tampering_signals),
        verifications=list(state.verification_rounds),
        usage=state.usage,
    )
    logger.info('LLM usage: %s', state.usage.summary())
    ctx.notify_fn('investigation_complete', {
        'iterations_used': result.iterations_used,
        'finding_count': len(result.findings),
        'is_complete': (
            result.assessment.is_complete
            if result.assessment is not None
            else False
        ),
    })
    return {'_investigation_result': result}


def explore_schema(state: GraphState, ctx: RunContext) -> dict:
    """Populate ``state.schema`` via the ``SchemaExplorerAgent``.

    Lifted from ``InvestigatorOrchestrator._explore_schema``
    (orchestrator.py:1511-1572).
    """
    if state.schema is not None:
        return {}
    logger.info(
        'Discovering schema for sketch %d.', state.sketch_id,
    )
    ctx.notify_fn('schema_discovery_start', {})
    ctx.notify_fn('schema_fetching_start', {})
    try:
        field_stats = ctx.ts_tools.discover_fields()
        ctx.notify_fn('schema_summary_start', {})
        schema = ctx.schema_explorer.explore(
            field_stats=field_stats,
            investigation_question=state.question,
        )
        if ctx.audit_logger is not None:
            ctx.audit_logger(
                'schema_exploration',
                'schema_explorer',
                {
                    'total_events': field_stats.get(
                        'total_events', 0,
                    ),
                    'field_count': len(
                        field_stats.get('fields', []),
                    ),
                },
                {
                    'total_events': schema.total_events,
                    'data_sources': schema.data_sources[:10],
                    'description': schema.description[:200],
                },
            )
    except ValueError as exception:
        logger.error(
            'Schema discovery failed: %s', exception,
        )
        schema = SchemaSummary(
            total_events=0,
            data_sources=[],
            key_fields=[],
            description=(
                'Schema discovery failed. '
                'Limited information available.'
            ),
        )
    ctx.notify_fn('schema_discovery_done', {
        'total_events': schema.total_events,
    })
    return {'schema': schema}


def scan_anti_forensics(state: GraphState, ctx: RunContext) -> dict:
    """Run the one-shot anti-forensics scan against the sketch.

    Lifted from ``InvestigatorOrchestrator._scan_anti_forensics``
    (orchestrator.py:1574-1644). Skipped on resume when signals
    already exist; per-kind counts go to the audit log.
    """
    from ghost_investigator.anti_forensics import (
        scan_for_tampering,
    )
    if state.schema is None:
        return {}
    af_config = getattr(ctx.config, 'anti_forensics', None)
    if af_config is None:
        return {}
    if state.tampering_signals:
        if ctx.audit_logger is not None:
            ctx.audit_logger(
                'scan_anti_forensics',
                'orchestrator',
                {'sketch_id': state.sketch_id},
                {
                    'skipped_resume': True,
                    'existing_signals': len(state.tampering_signals),
                },
            )
        return {}
    try:
        signals = scan_for_tampering(
            state.schema,
            ctx.ts_tools.execute_query,
            af_config,
        )
    except (ValueError, RuntimeError, AttributeError) as exception:
        logger.warning(
            'Anti-forensics scan failed: %s', exception,
        )
        if ctx.audit_logger is not None:
            ctx.audit_logger(
                'scan_anti_forensics',
                'orchestrator',
                {'sketch_id': state.sketch_id},
                {'error': str(exception)},
            )
        return {}

    # Mirror ``state.add_tampering_signals`` deduplication.
    existing = {
        (s.kind, s.evidence_summary) for s in state.tampering_signals
    }
    merged = list(state.tampering_signals)
    for signal in signals:
        key = (signal.kind, signal.evidence_summary)
        if key in existing:
            continue
        existing.add(key)
        merged.append(signal)

    per_kind: dict[str, int] = {}
    for signal in signals:
        per_kind[signal.kind.value] = (
            per_kind.get(signal.kind.value, 0) + 1
        )
    if ctx.audit_logger is not None:
        ctx.audit_logger(
            'scan_anti_forensics',
            'orchestrator',
            {'sketch_id': state.sketch_id},
            {
                'signal_count': len(signals),
                'per_kind': per_kind,
            },
        )
    return {'tampering_signals': merged}


def try_fast_path(state: GraphState, ctx: RunContext) -> dict:
    """Attempt the small-sketch fast path.

    Lifted from ``InvestigatorOrchestrator._try_fast_path``
    (orchestrator.py:472-584). Returns the relevant state mutations
    plus ``fast_path_taken`` so the edge predicate can short-circuit
    to ``compile_report`` when the fast path resolved the question.
    """
    threshold = ctx.config.investigation.fast_path_threshold
    if (
        state.schema is None
        or state.schema.total_events >= threshold
    ):
        return {'fast_path_taken': False}

    ctx.notify_fn('fast_path_check', {
        'total_events': state.schema.total_events,
    })
    logger.info(
        'Fast path: sketch has %d events (< %d threshold).',
        state.schema.total_events, threshold,
    )

    broad_spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=backends.compile_filter(filters.MatchAll()),
        return_fields=['datetime', 'message', 'timestamp_desc'],
        rationale='Fast-path broad search for small sketch.',
    )
    try:
        result_df = ctx.ts_tools.execute_query(broad_spec)
    except (ValueError, RuntimeError) as exception:
        logger.debug('Fast-path search failed: %s', exception)
        return {'fast_path_taken': False}

    evidence_summary = ctx.pandas_tools.summarize_results(
        result_df, broad_spec,
    )

    finding = SubQuestionFinding(
        sub_question=state.question,
        status=(
            FindingStatus.ANSWERED
            if not result_df.empty
            else FindingStatus.UNANSWERED
        ),
        evidence_summary=(
            evidence_summary[:MAX_EVIDENCE_SUMMARY_LENGTH]
        ),
        confidence=0.7 if not result_df.empty else 0.0,
        confidence_explanation=(
            'Fast-path: all {0:d} events retrieved in a '
            'single query.'.format(len(result_df))
        ),
    )

    new_findings = list(state.findings) + [finding]
    assessment = ctx.investigator.assess(
        state.question,
        new_findings,
        current_iteration_start=0,
    )
    next_iteration = state.iteration + 1

    if assessment.is_complete:
        logger.info(
            'Fast path: assessment says complete '
            '(confidence=%.2f).', assessment.confidence,
        )
        ctx.notify_fn('fast_path_complete', {
            'confidence': assessment.confidence,
        })
        return {
            'fast_path_taken': True,
            'findings': new_findings,
            'final_assessment': assessment,
            'is_complete': True,
            'iteration': next_iteration,
        }

    logger.info(
        'Fast path: assessment incomplete, falling through to '
        'normal decomposition with reduced scope.',
    )
    return {
        'fast_path_taken': False,
        'findings': new_findings,
        'final_assessment': assessment,
        'is_complete': assessment.is_complete,
        'iteration': next_iteration,
    }


def decompose_question(state: GraphState, ctx: RunContext) -> dict:
    """Decompose the top-level question into sub-questions.

    Lifted from ``InvestigatorOrchestrator._decompose_question``
    (orchestrator.py:1646-1727), with the small-sketch
    ``max_sub_questions`` cap that ``run()`` applies between
    decomposition and the loop start (orchestrator.py:1171-1212)
    folded in here so the node owns the full decomposition contract.
    """
    from ghost_investigator.platform_detection import (
        detect_all_platforms,
    )
    if state.schema is None:
        return {}
    ctx.notify_fn('decompose_start', {'question': state.question})

    matched_playbook = ctx.playbook_library.match(state.question)
    playbook_text = (
        ctx.playbook_library.format_for_prompt(matched_playbook)
        if matched_playbook
        else ''
    )
    if matched_playbook:
        logger.info(
            'Matched investigation playbook: %s',
            matched_playbook.name,
        )

    all_platforms = detect_all_platforms(
        state.question, state.schema,
    )
    multi_hint = (
        ', '.join(all_platforms) if len(all_platforms) > 1 else ''
    )

    case_anchors = (
        state.case_context.anchors_prompt()
        if state.case_context is not None
        else ''
    )
    plan, tactic_ids = ctx.investigator.decompose(
        question=state.question,
        schema=state.schema,
        previous_findings=None,
        analyst_guidance=state.analyst_guidance_summary,
        investigation_playbook=playbook_text,
        multi_platform_hint=multi_hint,
        memory_agent=ctx.memory_agent,
        case_anchors=case_anchors,
    )

    if plan is not None and ctx.audit_logger is not None:
        ctx.audit_logger(
            'decompose_question',
            'investigator',
            {
                'question': state.question[:200],
                'previous_findings_count': 0,
            },
            {
                'sub_questions': [
                    q.question[:100] for q in plan.sub_questions
                ],
                'reasoning': plan.reasoning[:200],
            },
        )

    pending: list[SubQuestion] = (
        list(plan.sub_questions) if plan is not None else []
    )
    if plan is not None:
        ctx.notify_fn('decompose_done', {
            'sub_questions': [q.question for q in pending],
            'reasoning': plan.reasoning,
        })

    # Step 3 of the per-sub-question hypothesis refactor retired the
    # standalone init_hypotheses node; seed inline (1:1 with the plan).
    from ghost_investigator.hypothesis_tracker import (
        init_hypotheses_from_subquestions,
    )
    hypotheses = init_hypotheses_from_subquestions(
        plan, list(state.hypotheses),
    )

    return {
        'plan': plan,
        'tactic_ids': list(tactic_ids or []),
        'pending': pending,
        'all_asked_questions': [sq.question for sq in pending],
        'hypotheses': list(hypotheses),
    }


# Plans at or under this many sub-questions are considered
# "narrow" -- the analyst's prompt for scope review is theatre
# (the decomposer already capped the work via Step 4's scope hint
# or natural decomposition). Default chosen to match the narrow-
# artefact-lookup cap from ``_is_narrow_artefact_lookup`` so the
# post-decomposition consult matches the up-front intent.
_HITL_POST_DECOMPOSITION_SKIP_BELOW = 3


def consult_post_decomposition(
    state: GraphState, ctx: RunContext,
) -> dict:
    """HITL gate after decomposition.

    Builds a ``pending_hitl`` payload describing the proposed
    decomposition and returns. The Step 6 host loop
    (:func:`graph.hitl.run_with_hitl`) inspects
    ``state.pending_hitl``, calls ``ctx.human_query_fn``, folds the
    response into state, and resumes the graph. Prompt shape is
    owned by :func:`graph.hitl.build_post_decomposition_payload`.

    Skipped when:
    - No pending sub-questions (nothing to consult about).
    - ``ctx.human_query_fn is None`` (no HITL channel bound).
    - Plan is already narrow (``< 3`` sub-questions). Narrow
      plans got there via the Step 4 scope hint or natural
      decomposition; re-asking the analyst whether the scope is
      narrow is theatre.
    """
    if not state.pending or ctx.human_query_fn is None:
        return {}
    if len(state.pending) < _HITL_POST_DECOMPOSITION_SKIP_BELOW:
        return {}
    from ghost_investigator.graph.hitl import (
        build_post_decomposition_payload,
    )
    payload = build_post_decomposition_payload(state)
    ctx.notify_fn('hitl_gate_pending', {
        'gate_name': 'consult_post_decomposition',
    })
    return {'pending_hitl': payload}


def consult_post_verification(
    state: GraphState, ctx: RunContext,
) -> dict:
    """HITL gate after a failed verification round with unresolved verdicts.

    Builds the ``pending_hitl`` payload describing the verification
    outcome the analyst is being asked to adjudicate. The Step 6
    host loop reads it, calls ``ctx.human_query_fn``, folds the
    parsed response back into state, and resumes. Prompt shape is
    owned by :func:`graph.hitl.build_post_verification_payload`.
    """
    if (
        not state.verification_rounds
        or ctx.human_query_fn is None
    ):
        return {}
    from ghost_investigator.graph.hitl import (
        build_post_verification_payload,
    )
    payload = build_post_verification_payload(state)
    ctx.notify_fn('hitl_gate_pending', {
        'gate_name': 'consult_post_verification',
    })
    return {
        'pending_hitl': payload,
        'analyst_consulted_in_verify': True,
    }


def label_iteration_cap(state: GraphState, ctx: RunContext) -> dict:
    """Annotate the assessment when the loop hit the iteration cap.

    Mirrors orchestrator.py:1278-1296. Only fires when the loop
    exited because of the iteration budget rather than a soft stop.
    """
    del ctx
    if (
        state.final_assessment is not None
        and not state.final_assessment.is_complete
    ):
        updated = state.final_assessment.model_copy(update={
            'is_complete': True,
            'completion_reason': CompletionReason.ITERATION_CAP,
        })
        return {
            'final_assessment': updated,
            'is_complete': True,
        }
    return {}


def synthesise_empty_assessment(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Provide a default assessment when the loop produced none.

    Mirrors orchestrator.py:1298-1306. Fires when the loop exits
    without ever computing an assessment (e.g. the run is aborted
    before ``LoopDriver.step`` returns one, or no sub-questions were
    pending).
    """
    del ctx
    if state.final_assessment is not None:
        return {}
    assessment = InvestigationAssessment(
        is_complete=False,
        missing_aspects=['No findings produced.'],
        conclusion='No conclusion could be drawn.',
        confidence=0.0,
    )
    return {
        'final_assessment': assessment,
        'is_complete': False,
    }


def verify_findings(state: GraphState, ctx: RunContext) -> dict:
    """Run one verification round via the ``VerifierAgent``.

    Direct: calls ``ctx.verifier.verify_findings(...)``. Mirrors
    orchestrator.py:1316-1350. Edge wiring loops back through
    ``remediate_flagged`` until the outcome passes or the
    ``max_remediation_rounds`` budget is exhausted.

    Step 10c: findings with non-empty ``pending_analysis``
    (deferred OpenRelik analyses still in flight) are filtered
    out before the verifier sees them. Once
    ``attach_openrelik_artifacts`` clears the pending_analysis
    for one or more findings, the attach -> verify_findings edge
    re-fires this node exactly once across the whole run
    (capped via ``verify_re_fire_count``); on that re-fire the
    counter consumes one slot so subsequent attach passes don't
    cause additional re-fires.
    """
    round_n = state.verification_round
    verifiable = [
        f for f in state.findings if not f.pending_analysis
    ]
    skipped_count = len(state.findings) - len(verifiable)
    if skipped_count:
        ctx.notify_fn('verify_skipped_pending_analysis', {
            'skipped_count': skipped_count,
        })
    ctx.notify_fn('verify_start', {'round': round_n})
    outcome = ctx.verifier.verify_findings(
        verifiable, round_number=round_n,
    )
    ctx.notify_fn('verify_done', {
        'passed': outcome.passed,
        'unresolved_count': len(outcome.unresolved),
        'round': outcome.round_number,
    })
    if ctx.audit_logger is not None:
        ctx.audit_logger(
            'verification_round',
            'verifier',
            {
                'round': outcome.round_number,
                'finding_count': len(outcome.verifications),
                'skipped_pending_analysis': skipped_count,
            },
            {
                'passed': outcome.passed,
                'unresolved': len(outcome.unresolved),
            },
        )
    update: dict = {
        'verification_rounds': (
            list(state.verification_rounds) + [outcome]
        ),
    }
    # Consume the re-fire slot so the attach -> verify edge
    # doesn't re-trigger on subsequent attach passes.
    if state.verify_re_fire_count == 1:
        update['verify_re_fire_count'] = 2
    return update


def remediate_flagged(state: GraphState, ctx: RunContext) -> dict:
    """Re-run flagged sub-questions and re-assess.

    Lifted from ``InvestigatorOrchestrator._rerun_flagged_subquestions``
    (orchestrator.py:3086) plus the follow-up ``investigator.assess``
    call from ``run()`` (orchestrator.py:1379-1386). Uses the
    pre-built ``ctx.sub_question_runner`` rather than constructing a
    runner per call; the build factory (Step 5) is responsible for
    instantiation. Increments ``verification_round`` so the next
    verify pass writes a new verification record.
    """
    if not state.verification_rounds:
        return {}

    last_outcome = state.verification_rounds[-1]
    flagged = [
        v
        for v in last_outcome.verifications
        if v.verdict != FindingVerdict.GROUNDED
    ]
    if not flagged:
        return {'verification_round': state.verification_round + 1}

    ctx.notify_fn('verify_remediate_start', {
        'round': last_outcome.round_number,
        'flagged_count': len(flagged),
    })
    legacy_state = state.to_investigation_state()
    replaced = _helpers.rerun_flagged_subquestions(
        legacy_state,
        flagged,
        state.fields_json,
        ctx.sub_question_runner,
    )
    ctx.notify_fn('verify_remediate_done', {
        'round': last_outcome.round_number,
        'replaced_count': replaced,
    })
    update: dict = {
        'findings': list(legacy_state.findings),
        'queries_executed': list(legacy_state.queries_executed),
        'verification_round': state.verification_round + 1,
    }
    if replaced:
        assessment = ctx.investigator.assess(
            state.question,
            list(legacy_state.findings),
            current_iteration_start=0,
        )
        update['final_assessment'] = assessment
        update['is_complete'] = assessment.is_complete
    return update


def apply_verification_demotions(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Demote findings that the verifier could not ground.

    Lifted from ``InvestigatorOrchestrator._apply_verification_demotions``
    (orchestrator.py:3021). The pure mutation logic lives in
    ``graph._helpers.apply_verification_demotions``; this node just
    threads state through and returns the updated findings list and
    demoted count.
    """
    del ctx
    if not state.verification_rounds:
        return {}
    last_outcome = state.verification_rounds[-1]
    if last_outcome.passed:
        return {}
    legacy_state = state.to_investigation_state()
    demoted = _helpers.apply_verification_demotions(
        legacy_state, last_outcome,
    )
    return {
        'findings': list(legacy_state.findings),
        'verifier_demoted_count': int(demoted),
    }


def compile_report(state: GraphState, ctx: RunContext) -> dict:
    """Compile the final investigation report.

    Direct: calls ``ctx.reporter.compile_report(...)``. Mirrors
    orchestrator.py:1440-1459. The verification outcome (if any)
    comes from the most recent verification round.
    """
    ctx.notify_fn('compile_report_start', {})
    if ctx.tag_cited_evidence and ctx.search_backend is not None:
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.agentic.worker import tag_cited_evidence
        count = tag_cited_evidence(
            state.findings, ctx.search_backend,
            grounded_sub_questions(state) if state.verification_rounds
            else None,
        )
        logger.info('Tagged %d cited event(s).', count)
    verification_outcome = (
        state.verification_rounds[-1]
        if state.verification_rounds
        else None
    )
    conclusion = (
        state.final_assessment.conclusion
        if state.final_assessment is not None
        else 'No conclusion could be drawn.'
    )
    from ghost_investigator.hypothesis_tracker import (
        aggregate_outcome,
    )
    _, overall_confidence = aggregate_outcome(
        list(state.hypotheses),
    )
    report = ctx.reporter.compile_report(
        question=state.question,
        findings=list(state.findings),
        conclusion=conclusion,
        correlation_narrative=state.correlation_narrative,
        entities=list(state.entities_discovered),
        contradictions=list(state.contradictions),
        tampering_signals=list(state.tampering_signals),
        hypotheses=list(state.hypotheses),
        verification_outcome=verification_outcome,
        overall_confidence=overall_confidence,
    )
    ctx.notify_fn('compile_report_done', {})
    logger.info(
        'Investigation complete after %d iteration(s). '
        'complete=%s, confidence=%.2f.',
        state.iteration,
        state.is_complete,
        (
            state.final_assessment.confidence
            if state.final_assessment is not None
            else 0.0
        ),
    )
    return {'report': report}


def record_post_investigation(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Persist learnable signals to the cross-case memory store.

    Lifted from ``InvestigatorOrchestrator._record_post_investigation``
    (orchestrator.py:2613). Calls the same
    ``learning.record_post_investigation`` free function
    the legacy helper wrapped. Edge wiring gates this on
    ``ctx.learn_enabled and state.findings and state.schema and
    ctx.memory_agent``.
    """
    from ghost_investigator.learning import (
        record_post_investigation as _record,
    )
    legacy_state = state.to_investigation_state()
    _record(legacy_state, ctx.memory_agent)
    learn_from_grounded_findings(state, ctx)
    return {}


# Same bar the in-loop learning used, plus a GROUNDED verdict.
_LEARNING_MIN_CONFIDENCE = 0.7


def grounded_sub_questions(state: GraphState) -> set[str]:
    """Sub-questions whose latest verifier verdict is GROUNDED."""
    latest: dict[str, FindingVerdict] = {}
    for outcome in state.verification_rounds:
        for verification in outcome.verifications:
            latest[verification.sub_question] = verification.verdict
    return {
        question for question, verdict in latest.items()
        if verdict == FindingVerdict.GROUNDED
    }


def learn_from_grounded_findings(
    state: GraphState, ctx: RunContext,
) -> int:
    """Write memory and sketch-context entries from verified findings.

    Persisted knowledge is replayed into later prompts (other cases,
    for cross-case memory), so it is written only from findings the
    verifier judged GROUNDED, after the investigation. With the
    verifier off nothing is learned.

    Returns:
        Number of findings learned from.
    """
    grounded = grounded_sub_questions(state)
    learned = 0
    for finding in state.findings:
        if (
            finding.sub_question not in grounded
            or finding.status not in (
                FindingStatus.ANSWERED, FindingStatus.PARTIAL,
            )
            or finding.confidence < _LEARNING_MIN_CONFIDENCE
        ):
            continue
        learned += 1
        if ctx.memory_agent is not None:
            try:
                ctx.memory_agent.learn_from_finding(
                    sub_question=finding.sub_question,
                    finding=finding,
                    platform=detect_platform(
                        finding.sub_question, state.schema,
                    ),
                    discovered_entities=state.entities_discovered,
                )
            except (ValueError, AttributeError, RuntimeError) as exc:
                logger.debug(
                    'Memory learning failed for %r: %s',
                    finding.sub_question[:60], exc,
                )
        if ctx.sketch_context_agent is not None:
            try:
                ctx.sketch_context_agent.learn_from_finding(
                    sketch_id=state.sketch_id,
                    sub_question=finding.sub_question,
                    finding=finding,
                )
            except (ValueError, AttributeError, RuntimeError) as exc:
                logger.debug(
                    'Sketch context learning failed for %r: %s',
                    finding.sub_question[:60], exc,
                )
    logger.info(
        'Learned from %d of %d findings (verifier-grounded only).',
        learned, len(state.findings),
    )
    return learned
