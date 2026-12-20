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
"""Burr-specific graph builder.

Wraps the framework-agnostic graph nodes (``ghost_investigator/graph/nodes.py``,
``graph/iteration.py``, ``graph/data_sufficiency.py``) into Burr actions
and assembles the conditional transitions from
``graph/edges.py`` predicates.

State convention: a single Burr-state key ``"graph_state"`` carries
the entire :class:`GraphState` Pydantic model. Each action reads it,
calls the underlying node function with our ``RunContext``, applies
the partial-update dict via ``model_copy``, and writes the new
``GraphState`` back. Action-result keys prefixed with ``_`` (e.g.
``_investigation_result`` from ``package_result``) are routed to the
Burr action result tuple instead of into state.

Persistence is wired with ``SQLitePersister`` keyed on
``ctx.investigation_id`` (partition key) and
``f"{investigation_id}:{run_attempt}"`` (app id). The DB sits at
``ctx.cache_dir / "graph_state.db"`` so it is alongside (not
replacing) the legacy ``checkpoint.json`` until Step 7's adapter
migrates the legacy file.
"""

from __future__ import annotations

import datetime
import logging
import sqlite3
from pathlib import Path
from typing import Callable, TYPE_CHECKING

from burr.core import (
    Application,
    ApplicationBuilder,
    Condition,
    State,
    action,
    default,
)

from ghost_investigator.graph import edges, nodes
from ghost_investigator.graph.audit_hook import GraphAuditHook
from ghost_investigator.graph.data_sufficiency import (
    assess_data_requirements,
    check_data_availability,
    consult_data_gathering,
    data_sufficiency_check,
    ingest_openrelik_events,
    poll_openrelik_jobs,
    route_openrelik_results,
    submit_openrelik_jobs,
)
from ghost_investigator.graph.iteration import iteration_step
from ghost_investigator.graph.openrelik_analysis import (
    apply_deferred_analysis_decision,
    attach_openrelik_artifacts,
    process_deferred_openrelik_requests,
)
from ghost_investigator.graph.openrelik_capabilities import (
    discover_openrelik_capabilities,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator import usage

if TYPE_CHECKING:
    from burr.core.persistence import SQLitePersister  # noqa: F401


logger = logging.getLogger(__name__)


def _initialize_persister_with_recovery(
    db_path: Path | str,
    *,
    partition_key: str,
    table_name: str = 'graph_state',
):
    """Build a ``SQLitePersister``, recovering from a corrupt DB.

    On any deserialisation/IO error during ``initialize()`` or the
    sanity-check ``list_app_ids`` call, the existing DB file is
    renamed to ``<name>.corrupt.<UTC-timestamp>`` and a fresh
    persister is created. Mirrors the legacy
    ``InvestigatorOrchestrator.load_checkpoint`` contract that
    returned ``None`` rather than raising on a corrupt
    ``checkpoint.json``: a busted checkpoint should never block a
    new run, just downgrade it from "resume" to "fresh start".

    Args:
        db_path: Path to the SQLite checkpoint database.
        partition_key: Used for the sanity-check list query.
        table_name: Burr table name; default matches the rest of
            the build factory.

    Returns:
        An initialized ``SQLitePersister`` ready to wire into the
        ``ApplicationBuilder``.
    """
    from burr.core.persistence import SQLitePersister

    db_path = Path(db_path)

    def _rename_corrupt(reason: BaseException) -> None:
        if not db_path.exists():
            return
        timestamp = datetime.datetime.now(
            datetime.UTC,
        ).strftime('%Y%m%dT%H%M%SZ')
        corrupt_path = db_path.with_suffix(
            db_path.suffix + '.corrupt.{0:s}'.format(timestamp),
        )
        try:
            db_path.rename(corrupt_path)
        except OSError as exc:
            logger.error(
                'Failed to rename corrupt persister DB %s -> %s: %s',
                db_path, corrupt_path, exc,
            )
            return
        logger.warning(
            'Corrupt persister DB %s renamed to %s; starting '
            'fresh. Cause: %r',
            db_path, corrupt_path, reason,
        )

    try:
        persister = SQLitePersister(
            db_path=str(db_path), table_name=table_name,
        )
        persister.initialize()
        # Sanity-check: a corrupt SQLite file may pass ``initialize``
        # (table is recreated) but fail when actually queried. Force
        # a query to surface the corruption now, before the graph
        # build commits to the persister.
        persister.list_app_ids(partition_key=partition_key)
        return persister
    except (sqlite3.DatabaseError, OSError) as exc:
        _rename_corrupt(exc)
        persister = SQLitePersister(
            db_path=str(db_path), table_name=table_name,
        )
        persister.initialize()
        return persister


GRAPH_STATE_KEY = 'graph_state'


def _wrap_node(
    node_fn: Callable[[GraphState, RunContext], dict],
    ctx: RunContext,
):
    """Wrap a graph node into a Burr action.

    Convention: keys in the returned partial update prefixed with
    ``_`` are action-only outputs (e.g. ``_investigation_result``)
    that Burr surfaces in the action-result tuple but does NOT
    apply to state. All other keys flow through ``model_copy`` to
    produce a new ``GraphState``.
    """

    node_name = getattr(node_fn, '__name__', 'node')

    @action(reads=[GRAPH_STATE_KEY], writes=[GRAPH_STATE_KEY])
    def _burr_action(state: State) -> tuple[dict, State]:
        graph_state: GraphState = state[GRAPH_STATE_KEY]
        with usage.node_scope(node_name) as records:
            update = node_fn(graph_state, ctx)
        action_result = {
            k: v for k, v in update.items() if k.startswith('_')
        }
        state_update = {
            k: v for k, v in update.items() if not k.startswith('_')
        }
        if records:
            # Folded in here so every node's LLM calls are counted
            # once, whatever fields the node itself returns.
            delta = usage.InvestigationUsage().merged(records)
            action_result['_usage'] = delta.total.model_dump()
            state_update['usage'] = graph_state.usage.merged(records)
        new_graph_state = (
            graph_state.model_copy(update=state_update)
            if state_update
            else graph_state
        )
        return action_result, state.update(
            **{GRAPH_STATE_KEY: new_graph_state},
        )

    return _burr_action


def _wrap_predicate(
    predicate_fn: Callable[..., bool], **kwargs,
) -> Condition:
    """Wrap an edge predicate into a Burr ``Condition``.

    Edge predicates have signature ``(state: GraphState, **kwargs) -> bool``;
    Burr ``Condition`` objects take ``(state: State) -> bool``. The
    wrapper extracts the embedded ``GraphState`` and binds the
    config-only kwargs at graph-build time. ``Condition.lmda`` lifts
    the resolver into a properly-named ``Condition`` so Burr's
    transition validator (which checks ``.name``) is happy.
    """
    def _resolver(state: State) -> bool:
        graph_state: GraphState = state[GRAPH_STATE_KEY]
        return bool(predicate_fn(graph_state, **kwargs))
    return Condition.lmda(_resolver, [GRAPH_STATE_KEY])


def _const_predicate(value: bool) -> Condition:
    """Wrap a config-only boolean as a Burr ``Condition``.

    Used for switches that don't read state at all (e.g.
    ``cfg.verifier.enabled``). Still declares ``GRAPH_STATE_KEY``
    as the read key so Burr's resolver machinery has at least one
    key to load.
    """
    def _resolver(state: State) -> bool:
        del state
        return bool(value)
    return Condition.lmda(_resolver, [GRAPH_STATE_KEY])


def build_burr_app(
    ctx: RunContext,
    initial_state: GraphState,
    *,
    run_attempt: int = 0,
    db_path: Path | str | None = None,
) -> Application:
    """Build the Burr ``Application`` for one investigation run.

    Args:
        ctx: Per-run injected dependencies. Must have
            ``legacy_orchestrator`` populated for ``iteration_step``
            (Step 4 hard-requires it; Step 8 lifts the requirement).
        initial_state: Starting ``GraphState``. Caller (CLI / facade)
            constructs it with at minimum ``question`` and ``sketch_id``
            populated; resume paths populate more fields from a
            checkpoint.
        run_attempt: Sequence number for repeated runs of the same
            investigation. Combined with ``ctx.investigation_id`` to
            form Burr's ``app_id`` so each attempt persists under a
            distinct identifier.
        db_path: Optional SQLite path for framework-native checkpointing.
            Defaults to ``ctx.cache_dir / "graph_state.db"`` when
            ``cache_dir`` is set; ``None`` skips persistence (useful
            for tests).

    Returns:
        A built Burr ``Application``. Call ``app.run(halt_after=...)``
        to advance the investigation.
    """
    cfg = ctx.config
    has_human_query_fn = ctx.human_query_fn is not None
    # Either learner (cross-case memory or per-sketch facts)
    # makes the post-investigation recording worth running.
    has_memory_agent = (
        ctx.memory_agent is not None
        or ctx.sketch_context_agent is not None
    )

    actions = {
        'init': _wrap_node(nodes.init, ctx),
        'discover_openrelik_capabilities': _wrap_node(
            discover_openrelik_capabilities, ctx,
        ),
        'explore_schema': _wrap_node(nodes.explore_schema, ctx),
        'scan_anti_forensics': _wrap_node(
            nodes.scan_anti_forensics, ctx,
        ),
        'try_fast_path': _wrap_node(nodes.try_fast_path, ctx),
        'decompose_question': _wrap_node(
            nodes.decompose_question, ctx,
        ),
        'data_sufficiency_check': _wrap_node(
            data_sufficiency_check, ctx,
        ),
        'assess_data_requirements': _wrap_node(
            assess_data_requirements, ctx,
        ),
        'check_data_availability': _wrap_node(
            check_data_availability, ctx,
        ),
        'consult_data_gathering': _wrap_node(
            consult_data_gathering, ctx,
        ),
        'submit_openrelik_jobs': _wrap_node(
            submit_openrelik_jobs, ctx,
        ),
        'poll_openrelik_jobs': _wrap_node(
            poll_openrelik_jobs, ctx,
        ),
        'route_openrelik_results': _wrap_node(
            route_openrelik_results, ctx,
        ),
        'ingest_openrelik_events': _wrap_node(
            ingest_openrelik_events, ctx,
        ),
        'attach_openrelik_artifacts': _wrap_node(
            attach_openrelik_artifacts, ctx,
        ),
        'process_deferred_openrelik_requests': _wrap_node(
            process_deferred_openrelik_requests, ctx,
        ),
        'apply_deferred_analysis_decision': _wrap_node(
            apply_deferred_analysis_decision, ctx,
        ),
        'consult_post_decomposition': _wrap_node(
            nodes.consult_post_decomposition, ctx,
        ),
        'iteration_step': _wrap_node(iteration_step, ctx),
        'label_iteration_cap': _wrap_node(
            nodes.label_iteration_cap, ctx,
        ),
        'synthesise_empty_assessment': _wrap_node(
            nodes.synthesise_empty_assessment, ctx,
        ),
        'verify_findings': _wrap_node(nodes.verify_findings, ctx),
        'remediate_flagged': _wrap_node(
            nodes.remediate_flagged, ctx,
        ),
        'consult_post_verification': _wrap_node(
            nodes.consult_post_verification, ctx,
        ),
        'apply_verification_demotions': _wrap_node(
            nodes.apply_verification_demotions, ctx,
        ),
        'compile_report': _wrap_node(nodes.compile_report, ctx),
        'record_post_investigation': _wrap_node(
            nodes.record_post_investigation, ctx,
        ),
        'package_result': _wrap_node(nodes.package_result, ctx),
    }

    verifier_enabled = bool(getattr(cfg.verifier, 'enabled', False))
    max_iterations = cfg.investigation.max_iterations
    max_remediation_rounds = (
        getattr(cfg.verifier, 'max_remediation_rounds', 0)
    )
    hitl_on_failure = bool(
        getattr(cfg.verifier, 'hitl_on_failure', False),
    )
    has_openrelik_tools = ctx.openrelik_tools is not None
    openrelik_max_polls = (
        getattr(getattr(cfg, 'openrelik', None), 'max_polls', 3)
    )

    # Transitions are evaluated in order; first matching predicate
    # wins. Order is intentional -- specific conditions before
    # ``default``.
    transitions = [
        (
            'init', 'iteration_step',
            _wrap_predicate(edges.should_resume_from_checkpoint),
        ),
        (
            'init', 'discover_openrelik_capabilities',
            _wrap_predicate(
                edges.should_discover_openrelik_capabilities,
                has_openrelik_tools=has_openrelik_tools,
            ),
        ),
        ('init', 'explore_schema', default),

        (
            'discover_openrelik_capabilities', 'explore_schema',
            default,
        ),

        ('explore_schema', 'scan_anti_forensics', default),
        ('scan_anti_forensics', 'try_fast_path', default),

        (
            'try_fast_path', 'compile_report',
            _wrap_predicate(edges.should_take_fast_path),
        ),
        ('try_fast_path', 'decompose_question', default),

        (
            'decompose_question', 'data_sufficiency_check', default,
        ),

        (
            'data_sufficiency_check', 'assess_data_requirements',
            _wrap_predicate(edges.should_assess_data_requirements),
        ),
        (
            'data_sufficiency_check', 'consult_post_decomposition',
            _wrap_predicate(
                edges.should_consult_post_decomposition,
                has_human_query_fn=has_human_query_fn,
            ),
        ),
        (
            'data_sufficiency_check', 'iteration_step',
            _wrap_predicate(edges.has_pending_subquestions),
        ),
        (
            'data_sufficiency_check', 'synthesise_empty_assessment',
            default,
        ),

        (
            'assess_data_requirements', 'check_data_availability',
            default,
        ),
        (
            'check_data_availability', 'consult_data_gathering',
            _wrap_predicate(edges.has_gatherable_gaps),
        ),
        # No gatherable gap falls through to the standard post-decomp
        # fanout so routing stays centralised.
        (
            'check_data_availability', 'consult_post_decomposition',
            _wrap_predicate(
                edges.should_consult_post_decomposition,
                has_human_query_fn=has_human_query_fn,
            ),
        ),
        (
            'check_data_availability', 'iteration_step',
            _wrap_predicate(edges.has_pending_subquestions),
        ),
        (
            'check_data_availability', 'synthesise_empty_assessment',
            default,
        ),
        (
            'consult_data_gathering', 'submit_openrelik_jobs',
            _wrap_predicate(edges.analyst_accepted_gathering),
        ),
        # Skip / modify / unparseable fall back to the standard
        # post-decomposition path.
        (
            'consult_data_gathering', 'consult_post_decomposition',
            _wrap_predicate(
                edges.should_consult_post_decomposition,
                has_human_query_fn=has_human_query_fn,
            ),
        ),
        (
            'consult_data_gathering', 'iteration_step',
            _wrap_predicate(edges.has_pending_subquestions),
        ),
        (
            'consult_data_gathering', 'synthesise_empty_assessment',
            default,
        ),
        (
            'submit_openrelik_jobs', 'poll_openrelik_jobs', default,
        ),
        # Re-entrant poll: loop while non-terminal and under budget.
        (
            'poll_openrelik_jobs', 'poll_openrelik_jobs',
            _wrap_predicate(
                edges.should_continue_polling,
                max_polls=openrelik_max_polls,
            ),
        ),
        (
            'poll_openrelik_jobs', 'route_openrelik_results',
            _wrap_predicate(edges.all_openrelik_jobs_terminal),
        ),
        # Budget exhausted falls back to consult_post_decomposition;
        # partial-gather annotations still land on analyst_guidance via
        # ``route_openrelik_results`` on subsequent passes.
        (
            'poll_openrelik_jobs', 'consult_post_decomposition',
            default,
        ),
        # Route may fan out to both ingest and attach when a batch
        # mixes output kinds; ``default`` covers the all-dropped case.
        (
            'route_openrelik_results', 'ingest_openrelik_events',
            _wrap_predicate(edges.has_event_results_to_ingest),
        ),
        (
            'route_openrelik_results', 'attach_openrelik_artifacts',
            _wrap_predicate(edges.has_artifact_results_to_attach),
        ),
        (
            'route_openrelik_results', 'consult_post_decomposition',
            _wrap_predicate(
                edges.should_consult_post_decomposition,
                has_human_query_fn=has_human_query_fn,
            ),
        ),
        (
            'route_openrelik_results', 'iteration_step',
            _wrap_predicate(edges.has_pending_subquestions),
        ),
        (
            'route_openrelik_results', 'synthesise_empty_assessment',
            default,
        ),
        (
            'ingest_openrelik_events', 'attach_openrelik_artifacts',
            _wrap_predicate(edges.has_artifact_results_to_attach),
        ),
        (
            'ingest_openrelik_events', 'consult_post_decomposition',
            _wrap_predicate(
                edges.should_consult_post_decomposition,
                has_human_query_fn=has_human_query_fn,
            ),
        ),
        (
            'ingest_openrelik_events', 'iteration_step',
            _wrap_predicate(edges.has_pending_subquestions),
        ),
        (
            'ingest_openrelik_events', 'synthesise_empty_assessment',
            default,
        ),
        # Step 10c re-fires verify ONCE across the whole run when
        # pending_analysis clears for any verifier-skipped finding;
        # the counter is consumed by ``verify_findings`` so subsequent
        # attach passes route to the existing exits.
        (
            'attach_openrelik_artifacts', 'verify_findings',
            _wrap_predicate(edges.should_re_fire_verify),
        ),
        (
            'attach_openrelik_artifacts', 'consult_post_decomposition',
            _wrap_predicate(
                edges.should_consult_post_decomposition,
                has_human_query_fn=has_human_query_fn,
            ),
        ),
        (
            'attach_openrelik_artifacts', 'iteration_step',
            _wrap_predicate(edges.has_pending_subquestions),
        ),
        (
            'attach_openrelik_artifacts', 'synthesise_empty_assessment',
            default,
        ),

        (
            'consult_post_decomposition', 'iteration_step',
            _wrap_predicate(edges.has_pending_subquestions),
        ),
        (
            'consult_post_decomposition', 'synthesise_empty_assessment',
            default,
        ),

        # Step 10c inserts a deferred-analysis interception at the top
        # of the iteration loop: when the runner buffered expensive
        # analyses, route through HITL #5a before the exit dispatcher.
        (
            'iteration_step',
            'process_deferred_openrelik_requests',
            _wrap_predicate(edges.has_deferred_requests),
        ),
        (
            'iteration_step', 'iteration_step',
            _wrap_predicate(
                edges.should_loop_iteration,
                max_iterations=max_iterations,
            ),
        ),
        (
            'iteration_step', 'label_iteration_cap',
            _wrap_predicate(
                edges.is_iteration_cap_hit,
                max_iterations=max_iterations,
            ),
        ),
        (
            'iteration_step', 'synthesise_empty_assessment',
            _wrap_predicate(edges.has_no_final_assessment),
        ),
        (
            'iteration_step', 'verify_findings',
            _const_predicate(verifier_enabled),
        ),
        ('iteration_step', 'compile_report', default),

        # HITL #5a: on halt+resume the host loop folds the parsed
        # response onto analyst_guidance and clears pending_hitl;
        # the next pass re-enters the node, which short-circuits when
        # the decision is present and then routes via the predicates.
        (
            'process_deferred_openrelik_requests',
            'submit_openrelik_jobs',
            _wrap_predicate(edges.analyst_accepted_deferred),
        ),
        (
            'process_deferred_openrelik_requests',
            'apply_deferred_analysis_decision',
            _wrap_predicate(edges.analyst_dropped_deferred),
        ),
        # ``defer-to-end`` and unparseable responses fall through:
        # while the iteration loop is active we re-enter it, otherwise
        # (post-cap / final pass) go straight to compile_report. Verify
        # re-fire is the attach edge's job, not ours.
        (
            'process_deferred_openrelik_requests',
            'iteration_step',
            _wrap_predicate(
                edges.should_loop_iteration,
                max_iterations=max_iterations,
            ),
        ),
        (
            'process_deferred_openrelik_requests',
            'compile_report',
            default,
        ),
        # apply_deferred_analysis_decision is queue cleanup only:
        # verify re-fire belongs to the attach edge, so this node
        # routes straight to the iteration boundary / compile path.
        (
            'apply_deferred_analysis_decision', 'iteration_step',
            _wrap_predicate(
                edges.should_loop_iteration,
                max_iterations=max_iterations,
            ),
        ),
        (
            'apply_deferred_analysis_decision', 'compile_report',
            default,
        ),

        # Step 10c interception: when ``defer-to-end`` left the
        # deferred queue non-empty, route through HITL #5a one final
        # time before compile_report runs.
        (
            'label_iteration_cap',
            'process_deferred_openrelik_requests',
            _wrap_predicate(edges.has_deferred_requests),
        ),
        (
            'label_iteration_cap', 'verify_findings',
            _const_predicate(verifier_enabled),
        ),
        ('label_iteration_cap', 'compile_report', default),
        (
            'synthesise_empty_assessment',
            'process_deferred_openrelik_requests',
            _wrap_predicate(edges.has_deferred_requests),
        ),
        (
            'synthesise_empty_assessment', 'verify_findings',
            _const_predicate(verifier_enabled),
        ),
        (
            'synthesise_empty_assessment', 'compile_report', default,
        ),

        (
            'verify_findings', 'remediate_flagged',
            _wrap_predicate(
                edges.should_remediate_flagged,
                max_remediation_rounds=max_remediation_rounds,
            ),
        ),
        (
            'verify_findings', 'consult_post_verification',
            _wrap_predicate(
                edges.should_consult_post_verification,
                has_human_query_fn=has_human_query_fn,
                hitl_on_failure=hitl_on_failure,
            ),
        ),
        (
            'verify_findings', 'apply_verification_demotions',
            default,
        ),
        ('remediate_flagged', 'verify_findings', default),
        (
            'consult_post_verification', 'remediate_flagged',
            _wrap_predicate(edges.analyst_requested_more_remediation),
        ),
        (
            'consult_post_verification',
            'apply_verification_demotions', default,
        ),
        # Step 10c interception: HITL #5a one final time before
        # compile_report when the deferred queue is still non-empty
        # (typically after ``defer-to-end``).
        (
            'apply_verification_demotions',
            'process_deferred_openrelik_requests',
            _wrap_predicate(edges.has_deferred_requests),
        ),
        (
            'apply_verification_demotions', 'compile_report', default,
        ),

        (
            'compile_report', 'record_post_investigation',
            _wrap_predicate(
                edges.should_record_learning,
                learn_enabled=ctx.learn_enabled,
                has_memory_agent=has_memory_agent,
            ),
        ),
        ('compile_report', 'package_result', default),
        (
            'record_post_investigation', 'package_result', default,
        ),
    ]

    builder = (
        ApplicationBuilder()
        .with_state(**{GRAPH_STATE_KEY: initial_state})
        .with_actions(**actions)
        .with_transitions(*transitions)
        .with_entrypoint('init')
    )

    if db_path is None and ctx.cache_dir is not None:
        db_path = Path(ctx.cache_dir) / 'graph_state.db'

    if db_path is not None:
        persister = _initialize_persister_with_recovery(
            db_path,
            partition_key=ctx.investigation_id,
        )
        builder = (
            builder
            .with_identifiers(
                partition_key=ctx.investigation_id,
                app_id='{0:s}:{1:d}'.format(
                    ctx.investigation_id, run_attempt,
                ),
            )
            .with_state_persister(persister)
        )

    # Each Burr action transition emits one ``graph_action_complete``
    # record; no-op when audit_logger is None or has no path.
    if ctx.audit_logger is not None:
        builder = builder.with_hooks(
            GraphAuditHook(ctx.audit_logger),
        )

    return builder.build()


DEFAULT_HALT_AFTER: tuple[str, ...] = (
    'consult_post_decomposition',
    'consult_post_verification',
    'consult_data_gathering',
    'process_deferred_openrelik_requests',
    'package_result',
)
"""Action names where ``app.run`` should pause control.

Four HITL gates pause so the Step 6 host loop can prompt the
analyst: post-decomposition, post-verification, (10b)
data-gathering, and (10c) deferred-analysis. The deferred-analysis
node sets ``pending_hitl`` on its first visit; on resume the host
loop folds the parsed response onto guidance, clears pending_hitl,
and re-enters the node which short-circuits to the routing edges.
``package_result`` is the terminal node: pausing there returns
control with the investigation result available on state.
"""
