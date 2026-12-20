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
"""OpenRelik retrieval/analysis-flow nodes (Step 10c).

Owns the iteration-boundary node (``process_deferred_openrelik_requests``,
HITL #5a) and the real ``attach_openrelik_artifacts`` that
replaces the 10b placeholder no-op.

Flow:

    iteration_step
        |
        +--> (deferred queue non-empty)
        |        v
        |    process_deferred_openrelik_requests (HITL #5a)
        |        |
        |        +--> proceed:[ids] -> submit_openrelik_jobs
        |        |        v
        |        |    poll_openrelik_jobs (re-entrant)
        |        |        v
        |        |    route_openrelik_results
        |        |        |
        |        |        +-(events)---> ingest_openrelik_events
        |        |        +-(artifacts)-> attach_openrelik_artifacts
        |        |
        |        +--> skip:[ids]      -> clear pending_analysis on
        |        |                       affected findings
        |        +--> defer-to-end    -> keep queued, fall through
        |        +--> cancel-all      -> clear all pending_analysis
        |
        +--> (deferred queue empty) -> existing exit dispatcher

``attach_openrelik_artifacts`` runs after route_openrelik_results
fans into it for jobs whose ``output_kind`` is one of
``file_bytes`` / ``report`` / ``structured``. For each such job
(from EITHER 10b's collection-flow source or 10c's deferred
source) it fetches the result, spills bytes/report to disk via
``graph/openrelik_dispatch.make_artifact``, runs the
SummariseArtifact sig, appends an :class:`OpenRelikArtifact` to
``state.openrelik_artifacts``, and clears the corresponding
``request_id`` from the source finding's ``pending_analysis``
list.
"""

from __future__ import annotations

import logging

from ghost_investigator.config import get_agent_lm
from ghost_investigator.graph.openrelik_dispatch import (
    make_artifact,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.tools.openrelik_tools import (
    DeferredAnalysisRequest,
    JobId,
    JobStatus,
    OpenRelikArtifact,
)


logger = logging.getLogger(__name__)


def process_deferred_openrelik_requests(
    state: GraphState, ctx: RunContext,
) -> dict:
    """HITL gate #5a -- analyst confirms the expensive-analysis batch.

    Sets ``state.pending_hitl`` with the deferred request list,
    capability names, and per-request rationale + cost/time so
    the analyst can make an informed proceed/skip/defer/cancel
    call.

    Skipped (returns empty) when:

    - ``ctx.openrelik_tools is None`` (no client wired)
    - ``state.deferred_openrelik_requests`` is empty
    - The previous host-loop pass already gathered the analyst's
      decision and cleared ``pending_hitl`` -- the parsed
      decision lives at ``state.analyst_guidance[-1]`` and the
      edge predicates route on it without re-firing this node.

    Build payload via :func:`hitl.build_deferred_analysis_payload`;
    parse the analyst response via
    :func:`parse_deferred_analysis_response` (in this module so
    it can be tested independently of the host loop).
    """
    from ghost_investigator.graph.hitl import (
        build_deferred_analysis_payload,
    )
    if ctx.openrelik_tools is None:
        return {}
    if not state.deferred_openrelik_requests:
        return {}
    decided_ids = _already_decided_request_ids(state)
    pending = [
        req for req in state.deferred_openrelik_requests
        if req.request_id not in decided_ids
    ]
    if not pending:
        # Every queued request was already decided on in a prior
        # analyst_guidance entry; no fresh prompt needed.
        return {}
    payload = build_deferred_analysis_payload(state, pending)
    return {'pending_hitl': payload}


def _already_decided_request_ids(state: GraphState) -> set[str]:
    """Return the union of all request_ids the analyst has already ruled on.

    Scans every ``consult_deferred_analysis`` entry in
    ``state.analyst_guidance`` -- not just the most recent one --
    so a later gate firing (e.g. ``consult_data_gathering``)
    cannot mask the prior decision when the dispatch re-queues
    the same request_ids in a subsequent iteration.

    ``proceed``, ``skip``, and ``cancel-all`` all count as
    decisions and exclude the listed ids from being re-prompted.
    ``defer-to-end`` does NOT count -- those requests are
    expected to surface again at the final-iteration re-prompt.
    """
    decided: set[str] = set()
    for entry in state.analyst_guidance:
        if entry.get('gate_name') != 'consult_deferred_analysis':
            continue
        decision = entry.get('decision')
        if decision == 'defer-to-end' or decision is None:
            continue
        decided.update(
            entry.get('accepted_request_ids') or [],
        )
        decided.update(
            entry.get('skipped_request_ids') or [],
        )
    return decided


def parse_deferred_analysis_response(
    response: str,
    deferred: list[DeferredAnalysisRequest],
) -> dict:
    """Parse the analyst's reply to HITL #5a.

    Returns a dict with:

    - ``decision``: 'proceed' | 'skip' | 'defer-to-end' | 'cancel-all'
    - ``accepted_request_ids``: list[str] (subset of ``deferred`` ids
      the analyst chose to submit; only populated when decision
      is 'proceed')
    - ``skipped_request_ids``: list[str] (subset to skip; only
      populated when decision is 'skip')
    - ``raw``: verbatim response text

    Liberal: case-insensitive, whitespace-tolerant, ignores
    unknown ids. Empty / unrecognised responses default to
    ``defer-to-end`` (the safest non-destructive choice -- the
    requests stay queued for one more pass at investigation end).
    """
    text = (response or '').strip()
    valid_ids = {req.request_id for req in deferred}

    def _split_ids(rest: str) -> list[str]:
        if not rest:
            return sorted(valid_ids)
        requested = [
            token.strip()
            for token in rest.split(',')
            if token.strip()
        ]
        return [rid for rid in requested if rid in valid_ids]

    if not text:
        return {
            'decision': 'defer-to-end',
            'accepted_request_ids': [],
            'skipped_request_ids': [],
            'raw': response or '',
        }
    lower = text.lower()
    if lower.startswith('cancel-all') or lower.startswith('cancel'):
        return {
            'decision': 'cancel-all',
            'accepted_request_ids': [],
            'skipped_request_ids': sorted(valid_ids),
            'raw': response,
        }
    if lower.startswith('defer-to-end') or lower.startswith('defer'):
        return {
            'decision': 'defer-to-end',
            'accepted_request_ids': [],
            'skipped_request_ids': [],
            'raw': response,
        }
    if lower.startswith('proceed'):
        rest = text[len('proceed'):].lstrip(' :').strip()
        return {
            'decision': 'proceed',
            'accepted_request_ids': _split_ids(rest),
            'skipped_request_ids': [],
            'raw': response,
        }
    if lower.startswith('skip'):
        rest = text[len('skip'):].lstrip(' :').strip()
        return {
            'decision': 'skip',
            'accepted_request_ids': [],
            'skipped_request_ids': _split_ids(rest),
            'raw': response,
        }
    return {
        'decision': 'defer-to-end',
        'accepted_request_ids': [],
        'skipped_request_ids': [],
        'raw': response,
    }


def apply_deferred_analysis_decision(
    state: GraphState, ctx: RunContext | None = None,
) -> dict:
    """Reconcile the parsed HITL #5a decision with state.

    Reads the latest analyst_guidance entry (must be a
    ``consult_deferred_analysis`` decision) and produces a
    partial-state update:

    - ``decision='skip'`` -> drop skipped requests from the
      queue and clear their ids from ``pending_analysis`` on the
      source findings.
    - ``decision='cancel-all'`` -> drop ALL queued requests and
      clear all their ids from source findings.
    - ``decision='defer-to-end'`` -> no state change; the queue
      survives the round.
    - ``decision='proceed'`` -> the submit/poll/route path takes
      over; this function leaves the queue intact (the submit
      node reads ``accepted_request_ids`` and drains them).

    Returns ``{}`` when there's no decision to apply yet (the
    analyst response hasn't been folded onto guidance).
    """
    del ctx  # accepted for graph-node signature uniformity
    if not state.analyst_guidance:
        return {}
    last = state.analyst_guidance[-1]
    if last.get('gate_name') != 'consult_deferred_analysis':
        return {}
    decision = last.get('decision')
    if decision == 'proceed' or decision == 'defer-to-end':
        return {}

    if decision == 'cancel-all':
        return _drop_requests(state, set(
            req.request_id
            for req in state.deferred_openrelik_requests
        ))
    if decision == 'skip':
        skipped = set(last.get('skipped_request_ids') or [])
        if not skipped:
            return {}
        return _drop_requests(state, skipped)
    return {}


def _drop_requests(
    state: GraphState, drop_ids: set[str],
) -> dict:
    """Remove ``drop_ids`` from the deferred queue + finding pending lists."""
    new_queue: list[DeferredAnalysisRequest] = [
        req for req in state.deferred_openrelik_requests
        if req.request_id not in drop_ids
    ]
    new_findings = []
    for finding in state.findings:
        if not any(
            rid in drop_ids for rid in finding.pending_analysis
        ):
            new_findings.append(finding)
            continue
        new_pending = [
            rid for rid in finding.pending_analysis
            if rid not in drop_ids
        ]
        new_findings.append(
            finding.model_copy(
                update={'pending_analysis': new_pending},
            ),
        )
    return {
        'deferred_openrelik_requests': new_queue,
        'findings': new_findings,
    }


def attach_openrelik_artifacts(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Spill artifact-producing job outputs to disk; attach to state.

    Replaces the 10b placeholder no-op. For every job tagged
    ``route='attach'`` AND not already attached:

    1. Fetch the result via ``ctx.openrelik_tools.fetch_results``.
    2. Spill bytes/report to disk via :func:`make_artifact` (10c
       dispatch helper) and run ``SummariseArtifact``.
    3. Append the resulting :class:`OpenRelikArtifact` to
       ``state.openrelik_artifacts``.
    4. For deferred-source jobs, find the source finding via the
       request id and clear that id from its ``pending_analysis``
       list. Collection-flow source jobs (10b) have no source
       finding to update.
    5. Mark the job ``attached=True`` so re-entry doesn't double
       process.

    Per-job failure (fetch error, summariser crash) is non-fatal:
    log + skip; the job stays not-attached and the affected
    finding's pending_analysis stays populated. This keeps the
    verifier's skip-and-rerun loop from prematurely re-firing on
    a finding whose enrichment hasn't actually landed.
    """
    if ctx.openrelik_tools is None:
        return {}
    if not state.openrelik_jobs:
        return {}

    attach_jobs = [
        j for j in state.openrelik_jobs
        if j.get('route') == 'attach' and not j.get('attached')
    ]
    if not attach_jobs:
        return {}

    factory = getattr(ctx, 'module_factory', None)
    summariser = (
        getattr(factory, 'summarise_artifact', None)
        if factory is not None else None
    )
    extract_module = (
        getattr(factory, 'extract_from_artefact', None)
        if factory is not None else None
    )
    # ``SummariseArtifact`` is a DSPy ``Predict`` module; calling
    # it without an active ``dspy.context(lm=...)`` raises
    # ``No LM is loaded``. The investigator LM is the right fit
    # (light reasoning over a short excerpt). Falls back to
    # ``None`` for tests / contexts without a config. The same LM
    # is reused for the Phase 8 ``ExtractFromArtefact`` call.
    summariser_lm = None
    if (
        getattr(ctx, 'config', None) is not None
        and (summariser is not None or extract_module is not None)
    ):
        try:
            summariser_lm = get_agent_lm(
                ctx.config, 'investigator',
            )
        except Exception:  # noqa: BLE001 -- non-fatal
            summariser_lm = None

    # v4 Phase 9.8: shared extraction budget for this node call.
    # All artefacts attached in this iteration share the same cap.
    from ghost_investigator.graph.openrelik_dispatch import (
        _ExtractionBudget,
    )
    extraction_budget = None
    if extract_module is not None and getattr(
        ctx, 'config', None,
    ) is not None:
        max_calls = getattr(
            getattr(ctx.config, 'openrelik', None),
            'max_extraction_calls_per_investigation', None,
        )
        if max_calls is not None:
            extraction_budget = _ExtractionBudget(int(max_calls))

    new_artifacts: list[OpenRelikArtifact] = []
    attached_job_ids: set[str] = set()
    cleared_request_ids: set[str] = set()

    for job in attach_jobs:
        try:
            result = ctx.openrelik_tools.fetch_results(
                JobId(str(job['job_id'])),
            )
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.warning(
                'attach_openrelik_artifacts: fetch failed for '
                '%r: %r', job.get('job_id'), exc,
            )
            continue
        if result.status is not JobStatus.SUCCEEDED:
            logger.info(
                'attach_openrelik_artifacts: %r non-success status '
                '%s; skipping.',
                job.get('job_id'), result.status,
            )
            continue
        if ctx.cache_dir is None:
            logger.warning(
                'attach_openrelik_artifacts: ctx.cache_dir is None; '
                'cannot spill artifact for %r.', job.get('job_id'),
            )
            continue

        # Deferred jobs map to a finding via request_id; 10b
        # collection jobs carry a requirement_id and no finding.
        source = job.get('source')
        request_id = (
            job.get('source_id') if source == 'deferred_analysis'
            else None
        )
        source_finding_id = _finding_id_for_request_id(
            state, request_id,
        ) if request_id else None

        # Phase 8: run the LLM-authored extraction step over the
        # spilled bytes so the answer line lands in the artefact
        # summary. Preferred source for the extraction question is
        # the bound sub-question (deferred-analysis flow); the
        # collection flow (10b data-gap) has no source finding and
        # falls back to the top-level investigation question --
        # which is exactly what drove the data acquisition, so it
        # describes the field/value the artefact was fetched for.
        extraction_question = None
        if extract_module is not None:
            extraction_question = (
                source_finding_id
                or getattr(state, 'question', None)
            )
        try:
            artifact = make_artifact(
                capability_name=str(job['capability_name']),
                source_finding_id=source_finding_id,
                output_kind=str(job['output_kind']),
                payload=result.payload,
                cache_dir=ctx.cache_dir,
                summariser=summariser,
                lm=summariser_lm,
                extraction_question=extraction_question,
                extract_module=(
                    extract_module
                    if extraction_question else None
                ),
                extraction_budget=extraction_budget,
                # available_extraction_workers=None lets the
                # plugin registry's applies_to probes decide.
            )
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.warning(
                'attach_openrelik_artifacts: spill/summarise '
                'failed for %r: %r', job.get('job_id'), exc,
            )
            continue

        new_artifacts.append(artifact)
        attached_job_ids.add(str(job['job_id']))
        if request_id:
            cleared_request_ids.add(str(request_id))

    if not new_artifacts and not attached_job_ids:
        return {}

    update: dict = {}
    if new_artifacts:
        update['openrelik_artifacts'] = (
            list(state.openrelik_artifacts) + new_artifacts
        )
    if attached_job_ids:
        update['openrelik_jobs'] = [
            (
                {**j, 'attached': True}
                if str(j.get('job_id')) in attached_job_ids
                else j
            )
            for j in state.openrelik_jobs
        ]
    if cleared_request_ids:
        # Clear cleared_request_ids from each finding's
        # pending_analysis AND drop the corresponding requests
        # from the deferred queue (they're done; no need to ask
        # again).
        update['findings'] = [
            (
                finding.model_copy(update={
                    'pending_analysis': [
                        rid for rid in finding.pending_analysis
                        if rid not in cleared_request_ids
                    ],
                })
                if any(
                    rid in cleared_request_ids
                    for rid in finding.pending_analysis
                )
                else finding
            )
            for finding in state.findings
        ]
        update['deferred_openrelik_requests'] = [
            req for req in state.deferred_openrelik_requests
            if req.request_id not in cleared_request_ids
        ]
        # Earn one verifier re-fire slot. ``verify_findings``
        # consumes the slot (bumps to 2) on entry, so subsequent
        # attach passes don't keep re-firing.
        if state.verify_re_fire_count == 0:
            update['verify_re_fire_count'] = 1

    if ctx.audit_logger is not None:
        ctx.audit_logger(
            'attach_openrelik_artifacts',
            'openrelik_analysis',
            {'attach_jobs': len(attach_jobs)},
            {
                'artifacts_attached': len(new_artifacts),
                'pending_analysis_cleared': len(
                    cleared_request_ids,
                ),
            },
        )
    ctx.notify_fn('openrelik_artifacts_attached', {
        'artifact_count': len(new_artifacts),
        'pending_analysis_cleared_count': len(cleared_request_ids),
    })
    return update


def _finding_id_for_request_id(
    state: GraphState, request_id: str | None,
) -> str | None:
    """Find which finding has ``request_id`` in its pending_analysis.

    Returns the finding's ``sub_question`` (10c's de facto
    finding id) or None when no finding claims the request. The
    None case happens when the source finding was demoted/removed
    between the request being queued and the artifact landing;
    the artifact still gets attached to ``state.openrelik_artifacts``
    but with ``source_finding_id=None`` so the report can show
    it as a free-floating analysis output.
    """
    if not request_id:
        return None
    for finding in state.findings:
        if request_id in finding.pending_analysis:
            return finding.sub_question
    return None


def cancel_deferred_for_terminal_transition(
    state: GraphState,
    *,
    reason: str,
) -> dict:
    """Drop all outstanding deferred requests + clear pending_analysis.

    Called by edges/nodes on terminal-state transitions:

    - Iteration cap reached (one final pass already completed).
    - Analyst chose ``accept`` at ``consult_post_verification``.
    - Investigation aborted.

    The ``reason`` is recorded as an annotation on each affected
    finding's ``pending_analysis`` field via the ``analyst_guidance``
    channel so the report can show why the analyses didn't land.
    Returns ``{}`` when there's nothing to cancel.
    """
    if not state.deferred_openrelik_requests:
        return {}
    cancelled_ids = {
        req.request_id for req in state.deferred_openrelik_requests
    }
    update = _drop_requests(state, cancelled_ids)
    annotation = {
        'gate_name': 'cancel_deferred',
        'decision_point': 'terminal_transition',
        'response': (
            'Cancelled {0:d} deferred analysis request(s): '
            '{1:s}.'
        ).format(len(cancelled_ids), reason),
    }
    update['analyst_guidance'] = (
        list(state.analyst_guidance) + [annotation]
    )
    return update
