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
"""HITL pause/resume helpers and the graph host loop.

Two outer HITL gates exist in v1:

- ``consult_post_decomposition`` -- analyst clarifies scope after the
  initial decomposition.
- ``consult_post_verification`` -- analyst adjudicates a verifier
  failure that the remediation budget could not resolve.

Both are graph nodes that set ``state.pending_hitl`` and yield
control via Burr's ``halt_after`` mechanism. Two inner HITL gates
(``_maybe_consult_post_finding`` at loop_driver.py:370 and
``_maybe_consult_pre_followup`` at loop_driver.py:541) remain inline
synchronous callbacks inside the iteration step in v1; promoting
them to graph-native interrupts is a v2 change.

This module owns:

- ``build_post_decomposition_payload`` / ``build_post_verification_payload``:
  prompt builders extracted from
  ``InvestigatorOrchestrator._maybe_consult_post_decomposition``
  (orchestrator.py:810-884) and
  ``InvestigatorOrchestrator._consult_post_verification``
  (orchestrator.py:2770) so the consult nodes and any host-side
  re-prompting share a single source of truth for prompt shape.

- ``fold_analyst_response``: writes the analyst's response back into
  state -- clears ``pending_hitl`` and appends to
  ``analyst_guidance`` -- so the post-resume edge predicates (e.g.
  ``analyst_requested_more_remediation``) can route correctly.

- ``repair_audit_log``: defensive utility for the resume path that
  truncates an incomplete trailing JSONL line so the next append is
  well-formed.

- ``run_with_hitl``: the host loop the orchestrator facade (Step 8)
  will call. Drives the Burr application through HITL pauses until
  it terminates at ``package_result``.
"""

from __future__ import annotations

import logging
from pathlib import Path
from typing import TYPE_CHECKING

from ghost_investigator.graph.build_burr import (
    DEFAULT_HALT_AFTER,
    GRAPH_STATE_KEY,
)
from ghost_investigator.graph.state import GraphState, RunContext

if TYPE_CHECKING:
    from burr.core import Application
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.sigs.assessment import (
        InvestigationAssessment,
    )
    from ghost_investigator.sigs.common_models import (
        EntityRef,
    )
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )
    from ghost_investigator.sigs.verification import (
        FindingVerification,
        VerificationOutcome,
    )
    from ghost_investigator.graph.state import (
        InvestigationResult,
        InvestigationState,
    )


logger = logging.getLogger(__name__)


def apply_analyst_grounding_override(
    outcome: 'VerificationOutcome',
    unresolved_verifs: 'list[FindingVerification]',
    grounded_indices: list[int],
) -> 'VerificationOutcome':
    """Build a new outcome with named verdicts upgraded.

    The analyst supplies 1-based indices into the list of
    unresolved verifications shown in the prompt. Each
    named verification is rewritten to GROUNDED with a
    rationale that records the analyst override.
    """
    from ghost_investigator.sigs.verification import (
        FindingVerdict,
        FindingVerification,
        VerificationOutcome,
    )

    targets = {
        unresolved_verifs[i - 1].sub_question
        for i in grounded_indices
        if 1 <= i <= len(unresolved_verifs)
    }
    new_verifications: list[FindingVerification] = []
    for v in outcome.verifications:
        if v.sub_question in targets:
            new_verifications.append(
                FindingVerification(
                    sub_question=v.sub_question,
                    verdict=FindingVerdict.GROUNDED,
                    rationale=(
                        'Analyst override at '
                        'post_verification: accepted '
                        'the original finding despite '
                        'verifier verdict {0:s}.'.format(
                            v.verdict.value,
                        )
                    ),
                )
            )
        else:
            new_verifications.append(v)
    unresolved = [
        v.sub_question for v in new_verifications
        if v.verdict != FindingVerdict.GROUNDED
    ]
    return VerificationOutcome(
        round_number=outcome.round_number,
        verifications=new_verifications,
        passed=not unresolved,
        unresolved=unresolved,
    )


def format_entity_lines_for_hitl(
    entities: 'list[EntityRef]',
    limit: int = 10,
) -> str:
    """Render entities as bulleted lines for HITL prompts.

    Each line shows the canonical form and, when present, the
    aliases that let the analyst connect the reference to other
    forms they may have seen. Returns ``(none)`` when the list
    is empty so the prompt slot is never blank.
    """
    if not entities:
        return '(none)'
    rendered = []
    for ref in entities[:limit]:
        suffix = ''
        if ref.aliases:
            suffix = ' (aliases: {0})'.format(
                ', '.join(ref.aliases),
            )
        rendered.append(
            '- {0:s}={1:s}{2:s}'.format(
                ref.entity_type, ref.canonical, suffix,
            ),
        )
    return '\n'.join(rendered)


def _consult_analyst_inline(
    state: 'InvestigationState',
    decision_point: str,
    situation: str,
    *,
    human_query_fn,
    should_ask_module,
    config: 'InvestigatorConfig',
    audit_logger=None,
    notify_fn=None,
) -> str:
    """Shared body for the two inline HITL gates.

    Wraps ``analyst_feedback.consult_analyst`` plus the in-place
    ``state.record_analyst_guidance`` call so each gate stays a
    thin situation-builder + dispatch.
    """
    from ghost_investigator.analyst_feedback import (
        consult_analyst,
    )
    response, summary = consult_analyst(
        state.analyst_guidance,
        decision_point, situation,
        human_query_fn,
        should_ask_module,
        config,
        audit_fn=audit_logger,
        notify_fn=notify_fn,
    )
    state.record_analyst_guidance(
        state.analyst_guidance, summary,
    )
    return response


def maybe_consult_post_finding(
    state: 'InvestigationState',
    finding: 'SubQuestionFinding',
    *,
    human_query_fn,
    should_ask_module,
    config: 'InvestigatorConfig',
    audit_logger=None,
    notify_fn=None,
) -> None:
    """Consult the analyst after a high-confidence finding.

    Triggered only when the finding's confidence >= 0.7 and
    surfaces newly discovered entities so the LLM gate can
    decide whether a pivot is warranted.

    Args:
        state: Current investigation state.
        finding: The finding that just landed.
        human_query_fn: Analyst prompt callback; None disables.
        should_ask_module: DSPy gate module.
        config: Investigator config.
        audit_logger: Optional audit callback.
        notify_fn: Optional progress callback.
    """
    entity_lines = format_entity_lines_for_hitl(
        state.entities_discovered, limit=10,
    )
    situation = (
        'Original question: {0:s}\n'
        'Just answered sub-question: {1:s}\n'
        'Confidence: {2:.2f}\n'
        'Evidence summary: {3:s}\n'
        'Entities discovered so far:\n{4:s}'
    ).format(
        state.question,
        finding.sub_question,
        finding.confidence,
        finding.evidence_summary[:400],
        entity_lines,
    )
    _consult_analyst_inline(
        state, 'post_finding', situation,
        human_query_fn=human_query_fn,
        should_ask_module=should_ask_module,
        config=config,
        audit_logger=audit_logger,
        notify_fn=notify_fn,
    )


def maybe_consult_pre_followup(
    state: 'InvestigationState',
    assessment: 'InvestigationAssessment',
    max_iterations: int,
    *,
    human_query_fn,
    should_ask_module,
    config: 'InvestigatorConfig',
    audit_logger=None,
    notify_fn=None,
) -> None:
    """Consult the analyst before generating follow-ups.

    Surfaces the remaining iteration budget and the
    assessment's missing aspects so the LLM gate can decide
    whether to ask the analyst to prioritise.

    Args:
        state: Current investigation state.
        assessment: Latest completeness assessment.
        max_iterations: Configured iteration budget.
        human_query_fn: Analyst prompt callback; None disables.
        should_ask_module: DSPy gate module.
        config: Investigator config.
        audit_logger: Optional audit callback.
        notify_fn: Optional progress callback.
    """
    remaining = max_iterations - state.iteration
    gaps = '\n'.join(
        '- {0:s}'.format(gap)
        for gap in assessment.missing_aspects[:8]
    ) or '(none)'
    situation = (
        'Original question: {0:s}\n'
        'Iterations used: {1:d}/{2:d} '
        '(remaining: {3:d})\n'
        'Findings so far: {4:d}\n'
        'Missing aspects:\n{5:s}'
    ).format(
        state.question,
        state.iteration,
        max_iterations,
        remaining,
        len(state.findings),
        gaps,
    )
    _consult_analyst_inline(
        state, 'pre_followup', situation,
        human_query_fn=human_query_fn,
        should_ask_module=should_ask_module,
        config=config,
        audit_logger=audit_logger,
        notify_fn=notify_fn,
    )


def build_post_decomposition_payload(state: GraphState) -> dict:
    """Build the ``pending_hitl`` payload for the post-decomposition gate.

    Mirrors the prompt construction in
    ``InvestigatorOrchestrator._maybe_consult_post_decomposition``
    (orchestrator.py:830-846).
    """
    sq_lines = '\n'.join(
        '- {0:s}'.format(sq.question) for sq in state.pending
    )
    reasoning = state.plan.reasoning if state.plan else ''
    situation = (
        'Reviewing the investigation plan before any queries '
        'run. Press Enter to accept as-is, or type free-form '
        'guidance to narrow / redirect / expand the scope -- '
        'the text will be passed to the planner on the next '
        'pass (e.g. "focus on the .eml headers, skip the '
        'filesystem timestamps", or "fetch the file via '
        'OpenRelik before searching the timeline").\n\n'
        'Original question: {0:s}\n'
        'Decomposition reasoning: {1:s}\n'
        'Proposed sub-questions:\n{2:s}'
    ).format(state.question, reasoning, sq_lines)
    return {
        'gate_name': 'consult_post_decomposition',
        'decision_point': 'post_decomposition',
        'situation': situation,
        'options': None,
        'payload': {
            'iteration': state.iteration,
            'pending_count': len(state.pending),
        },
    }


def build_data_gathering_payload(
    state: GraphState, gatherable: list,
) -> dict:
    """Build the ``pending_hitl`` payload for HITL gate #5 (10b).

    ``gatherable`` is the subset of ``state.data_gaps`` whose
    ``gap_kind`` is ``ABSENT_BUT_GATHERABLE``; the caller (the
    ``consult_data_gathering`` node) computes it once. The payload
    presents each gap with its capability, estimated runtime, and
    cost class so the analyst can make an informed
    proceed/skip/modify call.

    Capabilities are looked up from ``state.openrelik_capabilities``
    by name; if a referenced capability is no longer pinned (which
    shouldn't happen in 10b but could on a malformed checkpoint),
    the gap is presented with placeholder metadata rather than
    crashing the prompt.
    """
    cap_by_name = {
        cap.name: cap for cap in state.openrelik_capabilities
    }
    lines = []
    total_runtime_s = 0
    expensive_count = 0
    for gap in gatherable:
        cap = cap_by_name.get(gap.selected_capability_name)
        if cap is None:
            lines.append(
                '- [{0:s}] {1:s} -- capability {2!r} not pinned'.format(
                    gap.requirement.requirement_id,
                    gap.requirement.data_type,
                    gap.selected_capability_name,
                ),
            )
            continue
        total_runtime_s += cap.estimated_runtime_s
        if cap.cost_class == 'expensive':
            expensive_count += 1
        lines.append(
            '- [{0:s}] {1:s} -- {2:s} ({3:s}, ~{4:d}s): {5:s}'.format(
                gap.requirement.requirement_id,
                gap.requirement.data_type,
                cap.name,
                cap.cost_class,
                cap.estimated_runtime_s,
                gap.requirement.rationale,
            ),
        )
    situation = (
        'OpenRelik can collect {0:d} missing data type(s) for this '
        'investigation:\n{1:s}\n\n'
        'Estimated total runtime: ~{2:d}s; {3:d} expensive job(s).\n'
        'Reply with `proceed` (all), `proceed:<id>[,<id>...]` '
        '(subset), `skip`, or `modify:<text>` (refine before '
        'committing).'
    ).format(
        len(gatherable), '\n'.join(lines),
        total_runtime_s, expensive_count,
    )
    return {
        'gate_name': 'consult_data_gathering',
        'decision_point': 'data_gathering',
        'situation': situation,
        'options': [
            'proceed', 'proceed:<id>[,<id>...]', 'skip',
            'modify:<text>',
        ],
        'payload': {
            'gatherable_count': len(gatherable),
            'requirement_ids': [
                gap.requirement.requirement_id for gap in gatherable
            ],
            'estimated_total_runtime_s': total_runtime_s,
            'expensive_count': expensive_count,
        },
    }


def build_deferred_analysis_payload(
    state: GraphState, deferred: list,
) -> dict:
    """Build the ``pending_hitl`` payload for HITL gate #5a (10c).

    ``deferred`` is the current ``state.deferred_openrelik_requests``
    queue. Presents each request with its capability, estimated
    runtime, and rationale so the analyst can pick a subset to
    submit, defer, or cancel. Capabilities are looked up from
    ``state.openrelik_capabilities`` by name; missing capabilities
    are presented with placeholder metadata rather than crashing
    the prompt.
    """
    cap_by_name = {
        cap.name: cap for cap in state.openrelik_capabilities
    }
    lines = []
    total_runtime_s = 0
    for req in deferred:
        cap = cap_by_name.get(req.capability_name)
        if cap is None:
            lines.append(
                '- [{0:s}] {1:s} -- capability not pinned'.format(
                    req.request_id,
                    req.capability_name,
                ),
            )
            continue
        total_runtime_s += cap.estimated_runtime_s
        lines.append(
            '- [{0:s}] {1:s} ({2:s}, ~{3:d}s) on {4!r}: {5:s}'.format(
                req.request_id,
                cap.name,
                cap.cost_class,
                cap.estimated_runtime_s,
                req.params.get('path', '?'),
                req.rationale,
            ),
        )
    situation = (
        '{0:d} expensive OpenRelik analysis request(s) queued '
        'this iteration:\n{1:s}\n\n'
        'Estimated total runtime if all proceed: ~{2:d}s.\n'
        'Reply with `proceed` (all), `proceed:<id>[,<id>...]` '
        '(subset), `skip:<id>[,<id>...]`, `defer-to-end` '
        '(re-prompt at investigation end), or `cancel-all`.'
    ).format(len(deferred), '\n'.join(lines), total_runtime_s)
    return {
        'gate_name': 'consult_deferred_analysis',
        'decision_point': 'deferred_analysis',
        'situation': situation,
        'options': [
            'proceed', 'proceed:<id>[,<id>...]',
            'skip:<id>[,<id>...]', 'defer-to-end', 'cancel-all',
        ],
        'payload': {
            'deferred_count': len(deferred),
            'request_ids': [req.request_id for req in deferred],
            'estimated_total_runtime_s': total_runtime_s,
        },
    }


def build_post_verification_payload(state: GraphState) -> dict:
    """Build the ``pending_hitl`` payload for the post-verification gate.

    Mirrors the prompt shape in
    ``InvestigatorOrchestrator._consult_post_verification``
    (orchestrator.py:2770). Caller must guarantee
    ``state.verification_rounds`` is non-empty.
    """
    if not state.verification_rounds:
        raise ValueError(
            'build_post_verification_payload called with no '
            'verification rounds on state.',
        )
    outcome = state.verification_rounds[-1]
    flagged = [
        v
        for v in outcome.verifications
        if v.verdict.value != 'grounded'
    ]
    flagged_lines = '\n'.join(
        '- {0:s} ({1:s}): {2:s}'.format(
            v.sub_question, v.verdict.value, v.rationale,
        )
        for v in flagged
    )
    situation = (
        'Verifier round {0:d} failed with {1:d} unresolved '
        'finding(s):\n{2:s}\n\nReply with `accept`, '
        '`override:<text>`, or `more:<text>` to direct '
        'remediation.'
    ).format(
        outcome.round_number,
        len(outcome.unresolved),
        flagged_lines,
    )
    return {
        'gate_name': 'consult_post_verification',
        'decision_point': 'post_verification',
        'situation': situation,
        'options': ['accept', 'override:<text>', 'more:<text>'],
        'payload': {
            'round_number': outcome.round_number,
            'unresolved_count': len(outcome.unresolved),
        },
    }


def fold_analyst_response(
    state: GraphState, response: str,
) -> dict:
    """Fold an analyst response into a partial state update.

    The host loop calls this after invoking ``ctx.human_query_fn``
    with the prompt from ``state.pending_hitl``. The returned dict
    is applied to ``state`` and writes:

    - ``pending_hitl=None`` -- gate closed; subsequent edges may
      proceed.
    - ``analyst_guidance`` -- new entry appended carrying the
      response text plus the gate metadata so downstream predicates
      (``analyst_requested_more_remediation``) can route correctly.

    Gate-specific enrichment runs here when the gate's parser
    produces structured fields the downstream nodes need (e.g.
    ``consult_data_gathering`` returns ``decision`` +
    ``accepted_requirement_ids`` so ``submit_openrelik_jobs`` can
    drain its queue without re-parsing the raw text).

    Args:
        state: Current graph state with an active HITL gate.
        response: Verbatim analyst reply.

    Returns:
        Partial-update dict suitable for ``GraphState.model_copy(update=...)``.
    """
    if state.pending_hitl is None:
        raise ValueError(
            'fold_analyst_response called without an active HITL '
            'gate (state.pending_hitl is None).',
        )
    gate_name = state.pending_hitl.get('gate_name')
    new_entry: dict = {
        'gate_name': gate_name,
        'decision_point': state.pending_hitl.get('decision_point'),
        'response': response,
    }
    if gate_name == 'consult_data_gathering':
        # Lazy to avoid a circular with data_sufficiency.
        from ghost_investigator.graph.data_sufficiency import (
            _gatherable_gaps,
            parse_data_gathering_response,
        )
        gatherable = _gatherable_gaps(state)
        parsed = parse_data_gathering_response(response, gatherable)
        new_entry.update(parsed)
    elif gate_name == 'consult_deferred_analysis':
        from ghost_investigator.graph.openrelik_analysis import (
            parse_deferred_analysis_response,
        )
        parsed = parse_deferred_analysis_response(
            response, list(state.deferred_openrelik_requests),
        )
        new_entry.update(parsed)
    return {
        'pending_hitl': None,
        'analyst_guidance': (
            list(state.analyst_guidance) + [new_entry]
        ),
    }


def repair_audit_log(path: Path | str) -> int:
    """Truncate a trailing incomplete JSONL line in the audit log.

    On resume, the audit log may end mid-line if the last write was
    interrupted (process kill, OOM, disk full). This utility reads
    the file and truncates after the last complete newline so the
    next append is well-formed.

    Args:
        path: Audit log path. Missing or empty files are no-ops.

    Returns:
        Number of bytes removed (0 if already clean or missing).
    """
    path = Path(path)
    if not path.exists():
        return 0
    data = path.read_bytes()
    if not data:
        return 0
    if data.endswith(b'\n'):
        return 0
    last_nl = data.rfind(b'\n')
    if last_nl == -1:
        # Entire file is one incomplete line; drop it.
        path.write_bytes(b'')
        return len(data)
    truncated = data[:last_nl + 1]
    path.write_bytes(truncated)
    return len(data) - len(truncated)


def run_with_hitl(
    app: 'Application',
    ctx: RunContext,
    *,
    max_iterations: int = 100,
) -> 'InvestigationResult | None':
    """Drive a Burr application through HITL pauses to terminal.

    Loop body:

    1. ``app.run(halt_after=DEFAULT_HALT_AFTER)`` -- runs to either
       a HITL gate or the ``package_result`` terminal.
    2. If halted at ``package_result`` -- return the
       :class:`InvestigationResult` carried in the action result.
    3. If halted with ``state.pending_hitl`` set -- invoke
       ``ctx.human_query_fn`` with the gate's situation/options,
       fold the response into state via
       :func:`fold_analyst_response`, write the updated state back
       to the application via ``app.update_state``, and continue.
    4. Any other halt is a wiring bug -- raise.

    Args:
        app: Built Burr application from
             :func:`graph.build.build_graph`.
        ctx: Per-run context. ``ctx.human_query_fn`` must be set if
             any HITL gate fires; otherwise the loop raises so
             control doesn't silently swallow the gate.
        max_iterations: Defensive cap on host-loop iterations to
            catch non-converging gate cycles (analyst keeps saying
            ``more:`` indefinitely). Counts loop iterations not graph
            actions, so the natural ceiling is one per HITL pause.

    Returns:
        :class:`InvestigationResult` from the terminal node, or
        ``None`` if the action result didn't carry one (defensive
        -- should not happen in v1).

    Raises:
        RuntimeError: Loop exceeded ``max_iterations``, or graph
            halted in an unexpected place.
    """
    for _ in range(max_iterations):
        action_obj, action_result, state = app.run(
            halt_after=list(DEFAULT_HALT_AFTER),
        )
        graph_state: GraphState = state[GRAPH_STATE_KEY]

        if action_obj.name == 'package_result':
            return action_result.get('_investigation_result')

        if graph_state.pending_hitl is not None:
            gate_name = graph_state.pending_hitl.get('gate_name')
            if ctx.human_query_fn is None:
                # No HITL channel available -- every gate's
                # response parser treats an empty string as the
                # safe non-destructive default (``skip`` for
                # gathering, ``defer-to-end`` for deferred
                # analysis, etc.). Log loudly so the operator
                # knows to re-run with ``--hitl`` if they
                # actually wanted to be prompted.
                logger.warning(
                    'HITL gate %r fired but no human_query_fn '
                    'is bound; auto-responding with the gate '
                    'default. Re-run with --hitl to be '
                    'prompted interactively.',
                    gate_name,
                )
                ctx.notify_fn('hitl_auto_default', {
                    'gate_name': gate_name,
                })
                response = ''
            else:
                ctx.notify_fn('hitl_prompt_start', {
                    'gate_name': gate_name,
                })
                response = ctx.human_query_fn(
                    graph_state.pending_hitl['situation'],
                    graph_state.pending_hitl.get('options'),
                )
                ctx.notify_fn('hitl_prompt_done', {
                    'gate_name': gate_name,
                })

            # The previous run may have ended mid-write if a process
            # restart triggered the resume; repair before any
            # post-resume node appends.
            if (
                ctx.cache_dir is not None
                and ctx.audit_logger is not None
            ):
                audit_path = (
                    Path(ctx.cache_dir) / 'audit_log.jsonl'
                )
                repaired = repair_audit_log(audit_path)
                if repaired:
                    logger.warning(
                        'Repaired audit log %s: dropped %d '
                        'trailing bytes.',
                        audit_path, repaired,
                    )

            update = fold_analyst_response(graph_state, response)
            new_graph_state = graph_state.model_copy(update=update)
            app.update_state(state.update(
                **{GRAPH_STATE_KEY: new_graph_state},
            ))
            continue

        # Consult nodes are configured to halt the burr loop;
        # when they intentionally skip (e.g.
        # ``consult_post_decomposition`` for a narrow plan,
        # ``consult_deferred_analysis`` when every queued
        # request was already decided), they return ``{}`` --
        # no pending_hitl set, no fold needed. The host loop
        # just resumes execution past the halt boundary.
        consult_halts = {
            'consult_post_decomposition',
            'consult_post_verification',
            'consult_data_gathering',
            'consult_deferred_analysis',
        }
        if action_obj.name in consult_halts:
            ctx.notify_fn('hitl_gate_auto_skipped', {
                'gate_name': action_obj.name,
            })
            continue

        raise RuntimeError(
            'Graph halted at {0!r} with no pending_hitl and not '
            'at the terminal node; this is a wiring bug.'.format(
                action_obj.name,
            ),
        )

    raise RuntimeError(
        'run_with_hitl exceeded max_iterations={0:d}; the analyst '
        'gate may be looping indefinitely.'.format(max_iterations),
    )
