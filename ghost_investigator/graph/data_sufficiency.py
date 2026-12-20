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
"""OpenRelik collection-flow nodes (Step 10b).

Owns every graph node in the data-sufficiency seam between
``decompose_question`` and the iteration loop. The flow:

    decompose_question
        -> data_sufficiency_check  (v1 fanout, kept as no-op)
              |
              +--> assess_data_requirements    (10b, when openrelik
              |        |                        + collection cap
              |        v                        available)
              |    check_data_availability
              |        |
              |        +--> consult_data_gathering (HITL #5,
              |        |        |                   when any
              |        |        v                   absent_but_gatherable)
              |        |    submit_openrelik_jobs
              |        |        |
              |        |        v
              |        |    poll_openrelik_jobs (re-entrant, bounded)
              |        |        |
              |        |        v
              |        |    route_openrelik_results
              |        |        |
              |        |        +--> ingest_openrelik_events (events kind)
              |        |        +--> attach_openrelik_artifacts (10c)
              |        |             [10b ships a placeholder no-op]
              |        |
              |        +--> consult_post_decomposition (no gatherable)
              |
              +--> consult_post_decomposition  (existing fallthrough)
              +--> iteration_step              (existing fallthrough)
              +--> synthesise_empty_assessment (existing fallthrough)

``data_sufficiency_check`` stays a no-op pass-through: it exists so
the graph has a stable fanout point between ``decompose_question``
and either the OpenRelik branch or the existing post-decomposition
path. Body is unchanged from v1; only the OUT edges grow in 10b.

``submit_openrelik_jobs`` and ``poll_openrelik_jobs`` are shared
with 10c: they drain BOTH ``data_gaps`` (collection-flow input) and
``deferred_openrelik_requests`` (analysis-flow input). Per-job
``source`` tagging on ``state.openrelik_jobs`` distinguishes which
queue produced each job so ``route_openrelik_results`` and the
attach/ingest downstream nodes route correctly.

``attach_openrelik_artifacts`` is a placeholder no-op in 10b.3 so
``route_openrelik_results`` compiles without circular dependency on
the ``graph/openrelik_analysis.py`` module that 10c will add. 10c
replaces the placeholder with the real implementation.
"""

from __future__ import annotations

import logging
import time
from typing import TYPE_CHECKING

import dspy

from ghost_investigator.config import get_agent_lm

from ghost_investigator.graph.openrelik_capabilities import (
    format_capabilities_for_prompt,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.sigs.data_requirements import (
    DataGap,
    DataGapKind,
    DataRequirement,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.tools.openrelik_tools import (
    JobId,
    JobStatus,
    OpenRelikCapability,
)

if TYPE_CHECKING:
    pass


logger = logging.getLogger(__name__)


def data_sufficiency_check(
    state: GraphState, ctx: RunContext,
) -> dict:
    """v1 no-op fanout entry point.

    Reserved seam between ``decompose_question`` and the iteration
    loop. The body returns an empty partial-state dict; the OUT
    edges in ``build_burr.py`` decide where to route based on
    ``state.openrelik_capabilities`` and ``state.pending``.

    10b adds the ``-> assess_data_requirements`` branch when
    OpenRelik is wired AND any ``collection`` capability is pinned;
    when that branch isn't taken the existing fallthrough to
    ``consult_post_decomposition`` / ``iteration_step`` /
    ``synthesise_empty_assessment`` runs unchanged.
    """
    del state, ctx  # unused; routing happens via edges
    return {}


def _format_pending_summary(state: GraphState) -> str:
    if not state.pending:
        return '(no pending sub-questions)'
    return '\n'.join(
        '- {0:s}'.format(sq.question) for sq in state.pending
    )


def _format_schema_for_prompt(schema: SchemaSummary | None) -> str:
    if schema is None:
        return '(schema not yet discovered)'
    sources = ', '.join(schema.data_sources[:20])
    if len(schema.data_sources) > 20:
        sources += ' ...'
    keys = ', '.join(
        '{0:s}'.format(getattr(f, 'name', str(f)))
        for f in (schema.key_fields or [])[:20]
    )
    return (
        'data_sources: {0:s}\n'
        'key_fields: {1:s}\n'
        'description: {2:s}'
    ).format(sources, keys, schema.description or '')


def _format_entities_summary(state: GraphState) -> str:
    if not state.entities_discovered:
        return '(no entities observed yet)'
    canonicals = []
    for entity in state.entities_discovered[:50]:
        canonical = getattr(entity, 'canonical', None)
        if canonical:
            canonicals.append(canonical)
    if len(state.entities_discovered) > 50:
        canonicals.append('...')
    return ', '.join(canonicals) if canonicals else '(no canonicals)'


def _format_requirement_summary(req: DataRequirement) -> str:
    fields = ', '.join(req.required_fields) or '(none)'
    return (
        'data_type={0!r} | priority={1:d} | rationale={2!r} | '
        'required_fields=[{3:s}]'
    ).format(req.data_type, req.priority, req.rationale, fields)


def _has_collection_capability(state: GraphState) -> bool:
    """True iff any pinned capability has ``category='collection'``."""
    return any(
        cap.category == 'collection'
        for cap in state.openrelik_capabilities
    )


# Cap on how many distinct paths a requirement carries. More than a
# handful would inflate the prompt and submission cost; fewer would
# miss legitimately distinct artefacts (a sketch can reference a
# disk image + a memory image, both relevant).
_MAX_DISCOVERED_PATHS = 3


_PSORT_LIKE_WORKERS = frozenset({'psort', 'log2timeline'})


def _reroute_psort_to_image_export(
    req: 'DataRequirement',
    *,
    available_caps: set[str],
    discovered_paths: list[str] | None = None,
) -> str | None:
    """Replace psort / log2timeline with image_export when wrong.

    The ``AssessDataRequirements`` LLM frequently picks ``psort``
    or ``log2timeline`` for narrow "what's in file X" questions
    because the names sound related to "timeline events" --
    but psort needs a ``.plaso`` input (none on a raw disk
    image) and log2timeline against a full image is hours of
    compute. The right worker is almost always
    ``image_export`` with a ``filenames`` filter.

    Returns the corrected capability name (``'image_export'``)
    when the rerouting fires, or ``None`` to leave the
    requirement as the LLM emitted it. Conditions for rerouting:

      1. LLM suggested ``psort`` or ``log2timeline``.
      2. ``image_export`` is in the available capabilities.
      3. At least one discovered path looks like a filename
         (has an extension) -- the rerouting target needs
         something to feed image_export's ``filenames`` flag.

    Returns ``None`` when any condition fails so the LLM's
    choice stands (the assess step's "tangential data type"
    honesty rule already filters bad psort picks in some
    cases).
    """
    suggested = (req.suggested_capability_name or '').strip()
    if suggested not in _PSORT_LIKE_WORKERS:
        return None
    if 'image_export' not in available_caps:
        return None
    paths = list(discovered_paths or [])
    if not any(
        '.' in (p.rsplit('/', 1)[-1].rsplit('\\', 1)[-1])
        for p in paths
    ):
        return None
    logger.info(
        'assess_data_requirements: rerouting requirement %r '
        'from %s to image_export (psort/log2timeline are the '
        'wrong workers for single-file extraction on a raw '
        'disk image).',
        req.requirement_id, suggested,
    )
    return 'image_export'


def _discovered_paths_across_findings(
    state: GraphState,
) -> list[str]:
    """Collect path-like tokens from the question + every finding so far.

    ``assess_data_requirements`` runs at iteration 0, before any
    sub-question completes. ``state.findings`` is therefore empty
    on the first call, but the analyst's question very often
    mentions the relevant artefact path directly (e.g.
    ``'447018D5-00000006.eml'``). Scanning the question text via
    the same regex set used for finding evidence captures it
    without the analyst having to repeat themselves.

    Order:
      1. Tokens from ``state.question``.
      2. Tokens from each finding (most-recent first).

    Deduped by first occurrence; capped at
    ``_MAX_DISCOVERED_PATHS``. Reuses :func:`find_candidate_paths`
    so the Phase 1 dedup + trivial-fragment filter applies.
    """
    from ghost_investigator.graph.openrelik_dispatch import (
        _dedup_candidate_paths,
        find_candidate_paths,
        _POSIX_PATH_RE,
        _UNC_PATH_RE,
        _WINDOWS_PATH_RE,
    )
    paths: list[str] = []
    seen: set[str] = set()

    # 1. Question text -- the most reliable source at iteration 0.
    question_hits: list[str] = []
    for pattern in (
        _POSIX_PATH_RE, _WINDOWS_PATH_RE, _UNC_PATH_RE,
    ):
        for match in pattern.findall(state.question or ''):
            cleaned = match.rstrip('.,;:)]}\'"')
            if cleaned and cleaned not in question_hits:
                question_hits.append(cleaned)
    # The question can also carry quoted filenames that look like
    # ``'447018D5-00000006.eml'`` without a leading path separator.
    # Pick those up as bare filenames; the worker will accept a
    # name and resolve it within the input scope.
    import re as _re
    bare_filename = _re.compile(
        r"['\"]([A-Za-z0-9_][A-Za-z0-9_\-]*\.\w{1,5})['\"]",
    )
    for match in bare_filename.findall(state.question or ''):
        if match not in question_hits:
            question_hits.append(match)
    for path in _dedup_candidate_paths(question_hits):
        if path not in seen:
            seen.add(path)
            paths.append(path)
            if len(paths) >= _MAX_DISCOVERED_PATHS:
                return paths

    # 2. Finding evidence (post-iteration-0 enrichment).
    for finding in reversed(state.findings):
        for path in find_candidate_paths(finding):
            if path not in seen:
                seen.add(path)
                paths.append(path)
                if len(paths) >= _MAX_DISCOVERED_PATHS:
                    return paths
    return paths


def assess_data_requirements(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Run ``AssessDataRequirements`` and pin requirements onto state.

    Skipped (returns ``{}``) when:

    - ``state.openrelik_capabilities`` is empty -- nothing to gather
      with, so requirement enumeration would produce only
      ``ABSENT_CAPABILITY_MISSING`` / ``ABSENT_UNGATHERABLE`` and is
      pure overhead.
    - ``state.data_requirements`` already populated -- defensive
      idempotency for re-entry (e.g. resume).
    - The investigator question hasn't been decomposed
      (``state.plan is None``); the LLM needs the plan as context.

    Failure path (LLM error, schema empty) is non-fatal: logs
    WARNING, returns empty list, downstream classifier sees no
    requirements and the routing falls through to the existing
    post-decomposition path.
    """
    if not state.openrelik_capabilities:
        logger.debug(
            'assess_data_requirements skipped: no capabilities '
            'pinned.',
        )
        return {}
    if state.data_requirements:
        logger.debug(
            'assess_data_requirements skipped: %d requirements '
            'already pinned.',
            len(state.data_requirements),
        )
        return {}
    if state.plan is None:
        logger.debug(
            'assess_data_requirements skipped: state.plan is None.',
        )
        return {}

    ctx.notify_fn('assess_data_requirements_start', {
        'capability_count': len(state.openrelik_capabilities),
    })

    capabilities_str = format_capabilities_for_prompt(
        state.openrelik_capabilities, category='collection',
    )
    plan_str = state.plan.reasoning or ''
    pending_str = _format_pending_summary(state)
    schema_str = _format_schema_for_prompt(state.schema)

    try:
        with dspy.context(
            lm=get_agent_lm(ctx.config, 'investigator'),
        ):
            prediction = ctx.module_factory.assess_data_requirements(
                question=state.question,
                plan=plan_str,
                pending_summary=pending_str,
                schema_description=schema_str,
                available_collection_capabilities=capabilities_str,
            )
        raw_requirements = list(
            getattr(prediction, 'requirements', None) or [],
        )
    except Exception as exc:  # noqa: BLE001 -- non-fatal
        logger.warning(
            'AssessDataRequirements failed: %r. Continuing with '
            'no requirements.', exc,
        )
        ctx.notify_fn('assess_data_requirements_failed', {
            'error': repr(exc),
        })
        return {'data_requirements': []}

    # Renumber requirement_ids that are missing or duplicate so the
    # downstream classifier and HITL gate have stable references.
    # Also enrich each requirement with disk paths the investigation
    # has already discovered (Phase 3 of openrelik_wiring_fixes_v1):
    # the OpenRelik CLI's ``build_run_args`` requires ``params['path']``
    # at submission time, and the data-gap flow has no other channel
    # for that file path.
    discovered_paths = _discovered_paths_across_findings(state)
    available_caps = {
        cap.name for cap in state.openrelik_capabilities
    }
    seen_ids: set[str] = set()
    requirements: list[DataRequirement] = []
    for index, req in enumerate(raw_requirements, start=1):
        rid = (req.requirement_id or '').strip()
        if not rid or rid in seen_ids:
            rid = 'req-{0:d}'.format(index)
        seen_ids.add(rid)
        updates: dict = {}
        if rid != req.requirement_id:
            updates['requirement_id'] = rid
        if not req.source_artefact_paths and discovered_paths:
            updates['source_artefact_paths'] = list(
                discovered_paths,
            )
        rerouted = _reroute_psort_to_image_export(
            req,
            available_caps=available_caps,
            discovered_paths=(
                updates.get('source_artefact_paths')
                or req.source_artefact_paths
                or discovered_paths
            ),
        )
        if rerouted is not None:
            updates['suggested_capability_name'] = rerouted
        if updates:
            req = req.model_copy(update=updates)
        requirements.append(req)

    if ctx.audit_logger is not None:
        ctx.audit_logger(
            'assess_data_requirements',
            'data_sufficiency',
            {
                'capability_count': len(state.openrelik_capabilities),
                'pending_count': len(state.pending),
            },
            {
                'requirement_count': len(requirements),
                'requirement_ids': [r.requirement_id for r in requirements],
            },
        )
    ctx.notify_fn('assess_data_requirements_done', {
        'requirement_count': len(requirements),
    })
    return {'data_requirements': requirements}


def check_data_availability(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Run ``ClassifyDataGap`` per requirement; pin gaps onto state.

    Writes one :class:`DataGap` per :class:`DataRequirement`, with
    all four ``gap_kind`` values represented (PRESENT, gatherable,
    capability-missing, ungatherable). Only the gatherable bucket
    drives downstream submission; the other three travel with the
    investigation so the report can show them.

    Failure path (LLM error on a single requirement) is non-fatal
    per-requirement: logs WARNING, classifies as
    ``ABSENT_CAPABILITY_MISSING`` so the analyst sees that we
    couldn't decide, and continues with the next requirement.
    """
    if not state.data_requirements:
        logger.debug(
            'check_data_availability skipped: no requirements.',
        )
        return {}
    if state.data_gaps:
        logger.debug(
            'check_data_availability skipped: %d gaps already '
            'classified.', len(state.data_gaps),
        )
        return {}

    ctx.notify_fn('check_data_availability_start', {
        'requirement_count': len(state.data_requirements),
    })

    capabilities_str = format_capabilities_for_prompt(
        state.openrelik_capabilities, category='collection',
    )
    schema_str = _format_schema_for_prompt(state.schema)
    entities_str = _format_entities_summary(state)

    gaps: list[DataGap] = []
    available_caps = {
        cap.name for cap in state.openrelik_capabilities
    }
    classifier_lm = get_agent_lm(ctx.config, 'investigator')
    for req in state.data_requirements:
        try:
            with dspy.context(lm=classifier_lm):
                prediction = ctx.module_factory.classify_data_gap(
                    requirement_summary=_format_requirement_summary(req),
                    schema_description=schema_str,
                    entities_discovered_summary=entities_str,
                    available_collection_capabilities=capabilities_str,
                )
            gap_kind = DataGapKind(prediction.gap_kind)
            selected = prediction.selected_capability_name
            justification = prediction.justification or ''
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.warning(
                'ClassifyDataGap failed for %r: %r. Treating as '
                'ABSENT_CAPABILITY_MISSING.',
                req.requirement_id, exc,
            )
            gap_kind = DataGapKind.ABSENT_CAPABILITY_MISSING
            selected = None
            justification = (
                'Classifier failed; treated as capability-missing '
                'so the analyst sees we could not decide.'
            )
        # Defensive: a non-gatherable kind must not carry a
        # selected capability (the four-bucket contract).
        if gap_kind is not DataGapKind.ABSENT_BUT_GATHERABLE:
            selected = None
        # ClassifyDataGap runs as a fresh LLM call and ignores
        # the requirement's ``suggested_capability_name`` rerouting
        # from ``assess_data_requirements``. Re-apply the same
        # psort/log2timeline -> image_export correction here so
        # the analyst-visible ``selected_capability_name`` cannot
        # silently revert to a worker that produces empty output.
        if (
            selected in _PSORT_LIKE_WORKERS
            and 'image_export' in available_caps
        ):
            rerouted = _reroute_psort_to_image_export(
                req.model_copy(
                    update={
                        'suggested_capability_name': selected,
                    },
                ),
                available_caps=available_caps,
                discovered_paths=req.source_artefact_paths,
            )
            if rerouted is not None:
                selected = rerouted
        gaps.append(DataGap(
            requirement=req,
            gap_kind=gap_kind,
            justification=justification,
            selected_capability_name=selected,
        ))

    counts: dict[str, int] = {kind.value: 0 for kind in DataGapKind}
    for gap in gaps:
        counts[gap.gap_kind.value] += 1
    if ctx.audit_logger is not None:
        ctx.audit_logger(
            'check_data_availability',
            'data_sufficiency',
            {'requirement_count': len(state.data_requirements)},
            {'gap_counts': counts},
        )
    ctx.notify_fn('check_data_availability_done', {
        'gap_counts': counts,
    })
    return {'data_gaps': gaps}


def consult_data_gathering(
    state: GraphState, ctx: RunContext,
) -> dict:
    """HITL gate #5 -- analyst confirms collection submission.

    Sets ``state.pending_hitl`` with the gatherable gap list,
    capability names, and per-gap cost/time estimates. Options:

    - ``proceed:<gap_id>[,<gap_id>...]`` -- submit jobs for the
      named gap ids. Bare ``proceed`` (no list) submits all
      gatherable gaps.
    - ``skip`` -- skip all collection; route to
      ``consult_post_decomposition``.
    - ``modify:<text>`` -- analyst wants to refine before
      committing; for now we treat as ``skip`` and surface the
      text on ``analyst_guidance``. (Real "modify" routing is a
      v2 concern; flagged here so the option set is honest.)

    The host loop in ``graph/hitl.py`` then resumes, the parser in
    :func:`parse_data_gathering_response` folds the analyst's
    decision into a structured ``state.gathering_decision`` field
    via the standard ``analyst_guidance`` channel, and the next
    edge routes to ``submit_openrelik_jobs`` (proceed) or
    ``consult_post_decomposition`` (skip / modify).
    """
    from ghost_investigator.graph.hitl import (
        build_data_gathering_payload,
    )
    gatherable = _gatherable_gaps(state)
    if not gatherable:
        # Defensive: edge predicate should have skipped this node;
        # return empty so the next default edge fires.
        return {}
    payload = build_data_gathering_payload(state, gatherable)
    return {'pending_hitl': payload}


def _gatherable_gaps(state: GraphState) -> list[DataGap]:
    return [
        gap for gap in state.data_gaps
        if gap.gap_kind is DataGapKind.ABSENT_BUT_GATHERABLE
    ]


def parse_data_gathering_response(
    response: str, gatherable: list[DataGap],
) -> dict:
    """Parse the analyst's reply to HITL #5.

    Returns a dict with:

    - ``decision``: 'proceed' | 'skip' | 'modify'
    - ``accepted_requirement_ids``: list[str] (ids of gaps the
      analyst chose to submit; subset of ``gatherable`` ids)
    - ``raw``: verbatim response text

    The parser is liberal: case-insensitive, accepts whitespace
    around commas, ignores unknown gap ids (those become a no-op
    rather than a hard error so the analyst doesn't have to retype
    after a typo). Empty / unrecognised responses default to
    'skip'.
    """
    text = (response or '').strip()
    if not text:
        return {
            'decision': 'skip',
            'accepted_requirement_ids': [],
            'raw': response or '',
        }
    lower = text.lower()
    valid_ids = {gap.requirement.requirement_id for gap in gatherable}
    if lower.startswith('proceed'):
        rest = text[len('proceed'):].lstrip(' :').strip()
        if not rest:
            accepted = sorted(valid_ids)
        else:
            requested = [
                token.strip()
                for token in rest.split(',')
                if token.strip()
            ]
            accepted = [rid for rid in requested if rid in valid_ids]
        return {
            'decision': 'proceed',
            'accepted_requirement_ids': accepted,
            'raw': response,
        }
    if lower.startswith('modify'):
        return {
            'decision': 'modify',
            'accepted_requirement_ids': [],
            'raw': response,
        }
    return {
        'decision': 'skip',
        'accepted_requirement_ids': [],
        'raw': response,
    }


def submit_openrelik_jobs(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Submit OpenRelik jobs for accepted data gaps and deferred analyses.

    Shared with 10c: drains both queues. For each accepted item,
    appends a job entry to ``state.openrelik_jobs`` carrying:

    - ``job_id`` -- the OpenRelik id from ``submit_job``
    - ``capability_name`` -- which capability produced this job
    - ``output_kind`` -- looked up from the pinned manifest so the
      router can dispatch without re-querying the server
    - ``source`` -- ``"data_gap"`` (10b) or ``"deferred_analysis"``
      (10c); the routing/ingest nodes use this to attribute results
      back to the right requirement / finding
    - ``source_id`` -- requirement_id (10b) or request_id (10c)
    - ``status`` -- ``JobStatus.PENDING`` initially; updated by
      ``poll_openrelik_jobs``
    - ``submitted_at`` -- monotonic seconds since epoch (for poll
      budget bookkeeping)
    - ``poll_count`` -- 0 initially; bumped by polling

    Submission errors (network, validation) are non-fatal per
    item: logs WARNING, the gap is skipped, the rest of the batch
    continues. The skipped gap stays ungathered (``gathered=False``)
    so the report shows what we tried and failed to fetch.

    Acceptance is read from ``state.analyst_guidance[-1]``:

    - HITL #5 (gate_name ``consult_data_gathering``, 10b) -> drain
      accepted ``requirement_id``s from ``data_gaps``.
    - HITL #5a (gate_name ``consult_deferred_analysis``, 10c) ->
      drain accepted ``request_id``s from
      ``deferred_openrelik_requests``.

    Both produce per-job entries on ``state.openrelik_jobs``
    distinguished by their ``source`` tag so the routing /
    ingest / attach nodes downstream attribute results back to
    the right requirement / finding.
    """
    if ctx.openrelik_tools is None:
        logger.error(
            'submit_openrelik_jobs reached without openrelik_tools; '
            'edge predicate should have prevented this.',
        )
        return {}

    cap_by_name = {
        cap.name: cap for cap in state.openrelik_capabilities
    }
    new_jobs: list[dict] = []
    submitted_at = time.monotonic()

    accepted_gap_ids = _accepted_data_gap_ids(state)
    if accepted_gap_ids:
        gaps_by_id = {
            gap.requirement.requirement_id: gap
            for gap in state.data_gaps
        }
        for rid in accepted_gap_ids:
            gap = gaps_by_id.get(rid)
            if gap is None:
                logger.warning(
                    'submit_openrelik_jobs: accepted gap %r not '
                    'found in state.data_gaps; skipping.', rid,
                )
                continue
            capability_name = gap.selected_capability_name
            cap = (
                cap_by_name.get(capability_name)
                if capability_name else None
            )
            if cap is None:
                logger.warning(
                    'submit_openrelik_jobs: gap %r has no '
                    'resolvable capability (%r); skipping.',
                    rid, capability_name,
                )
                continue
            params = _build_submit_params(gap, cap)
            try:
                job_id = ctx.openrelik_tools.submit_job(
                    capability_name, params,
                )
            except Exception as exc:  # noqa: BLE001 -- non-fatal
                logger.warning(
                    'submit_openrelik_jobs: submission failed for '
                    'gap %r (capability %r): %r',
                    rid, capability_name, exc,
                )
                ctx.notify_fn('openrelik_submission_failed', {
                    'requirement_id': rid,
                    'capability_name': capability_name,
                    'error': repr(exc),
                })
                continue
            new_jobs.append({
                'job_id': str(job_id),
                'capability_name': capability_name,
                'output_kind': cap.output_kind,
                'source': 'data_gap',
                'source_id': rid,
                'status': JobStatus.PENDING.value,
                'submitted_at': submitted_at,
                'poll_count': 0,
            })

    accepted_request_ids = _accepted_deferred_request_ids(state)
    if accepted_request_ids:
        requests_by_id = {
            req.request_id: req
            for req in state.deferred_openrelik_requests
        }
        for request_id in accepted_request_ids:
            req = requests_by_id.get(request_id)
            if req is None:
                logger.warning(
                    'submit_openrelik_jobs: accepted deferred %r '
                    'not in queue; skipping.', request_id,
                )
                continue
            cap = cap_by_name.get(req.capability_name)
            if cap is None:
                logger.warning(
                    'submit_openrelik_jobs: deferred %r capability '
                    '%r not pinned; skipping.',
                    request_id, req.capability_name,
                )
                continue
            try:
                job_id = ctx.openrelik_tools.submit_job(
                    req.capability_name, dict(req.params),
                )
            except Exception as exc:  # noqa: BLE001 -- non-fatal
                logger.warning(
                    'submit_openrelik_jobs: deferred submission '
                    'failed for %r (capability %r): %r',
                    request_id, req.capability_name, exc,
                )
                ctx.notify_fn('openrelik_submission_failed', {
                    'request_id': request_id,
                    'capability_name': req.capability_name,
                    'error': repr(exc),
                })
                continue
            new_jobs.append({
                'job_id': str(job_id),
                'capability_name': req.capability_name,
                'output_kind': cap.output_kind,
                'source': 'deferred_analysis',
                'source_id': request_id,
                'status': JobStatus.PENDING.value,
                'submitted_at': submitted_at,
                'poll_count': 0,
            })

    if ctx.audit_logger is not None:
        ctx.audit_logger(
            'submit_openrelik_jobs',
            'data_sufficiency',
            {
                'accepted_count': (
                    len(accepted_gap_ids)
                    + len(accepted_request_ids)
                ),
            },
            {'submitted_count': len(new_jobs)},
        )
    ctx.notify_fn('openrelik_jobs_submitted', {
        'submitted_count': len(new_jobs),
    })

    # Drain any accepted deferred requests from the queue
    # regardless of whether their submission succeeded -- the
    # analyst already decided on them, so re-prompting would be
    # spurious. A failed submission is surfaced via the
    # ``openrelik_submission_failed`` notify event above; the
    # request stays in ``analyst_guidance`` so audit can
    # reconstruct the decision history.
    update: dict = {}
    if accepted_request_ids:
        accepted_set = set(accepted_request_ids)
        update['deferred_openrelik_requests'] = [
            req for req in state.deferred_openrelik_requests
            if req.request_id not in accepted_set
        ]
    if not new_jobs:
        # Empty update (or just the queue drain) so routing
        # falls through to the standard post-decomposition path
        # instead of re-entering the poll loop with no jobs to
        # wait on.
        return update
    update['openrelik_jobs'] = (
        list(state.openrelik_jobs) + new_jobs
    )
    return update


def _accepted_data_gap_ids(state: GraphState) -> list[str]:
    """Pull the accepted gap-id list from the most recent HITL response."""
    if not state.analyst_guidance:
        return []
    last = state.analyst_guidance[-1]
    if last.get('gate_name') != 'consult_data_gathering':
        return []
    decision = last.get('decision')
    if decision != 'proceed':
        return []
    return list(last.get('accepted_requirement_ids') or [])


def _accepted_deferred_request_ids(state: GraphState) -> list[str]:
    """Pull the accepted deferred-request id list from HITL #5a."""
    if not state.analyst_guidance:
        return []
    last = state.analyst_guidance[-1]
    if last.get('gate_name') != 'consult_deferred_analysis':
        return []
    decision = last.get('decision')
    if decision != 'proceed':
        return []
    return list(last.get('accepted_request_ids') or [])


def _build_submit_params(
    gap: DataGap, capability: OpenRelikCapability,
) -> dict:
    """Build the ``submit_job(params=...)`` payload for a gap.

    Emits ONLY worker-relevant params; internal metadata
    (requirement_id, data_type, rationale) stays out because
    ``build_run_args`` renders every non-resolution-key as a
    ``--<key>`` CLI flag, and the OpenRelik workers reject
    flags outside their ``task_config``. The wrapper's
    ``translate_worker_params`` injects worker-specific filter
    flags (``--filenames`` for image_export, etc.) downstream.

    ``params['path']`` is the dispatch's source-artefact hint;
    the wrapper resolves it to ``params['file_id']`` via
    folder lookup + sole-file fallback before calling
    ``build_run_args``. When the requirement carries no
    discovered paths the field is omitted and submission fails
    fast at the wrapper -- the caller's try/except records the
    skip in ``analyst_guidance``.
    """
    del capability  # Reserved for per-capability defaults.
    params: dict = {}
    if gap.requirement.source_artefact_paths:
        params['path'] = gap.requirement.source_artefact_paths[0]
    return params


def poll_openrelik_jobs(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Poll all non-terminal OpenRelik jobs once; updates statuses.

    Re-entrant: the graph loops back into this node until either
    every job has reached a terminal status or the configured poll
    budget is exhausted. The budget knob lives at
    ``ctx.config.openrelik.max_polls`` (default 3); the
    ``ctx.config.openrelik.poll_interval_s`` (default 60) cadence
    is enforced by ``time.sleep`` inside this node so the loop
    appears to "wait" between iterations even though Burr re-fires
    the action.

    Polling errors per-job are non-fatal: that job's status stays
    pending and the next pass will retry. After ``max_polls``
    re-entries, any still-pending job is force-marked TIMED_OUT
    so the routing node downstream can attribute the failure.
    """
    if ctx.openrelik_tools is None:
        return {}
    if not state.openrelik_jobs:
        return {}

    cfg = getattr(ctx.config, 'openrelik', None)
    max_polls = (
        getattr(cfg, 'max_polls', 3) if cfg is not None else 3
    )
    poll_interval_s = (
        getattr(cfg, 'poll_interval_s', 60)
        if cfg is not None else 60
    )

    # Sleep BEFORE polling on re-entry so the initial pass is
    # immediate but subsequent passes pace themselves. Break the
    # sleep into <=15s ticks and emit ``openrelik_poll_tick`` on
    # each so the CLI can show progress; otherwise the terminal
    # looks frozen for 60s+ between poll rounds (Phase 4 of
    # openrelik_wiring_fixes_v1).
    if any(j.get('poll_count', 0) > 0 for j in state.openrelik_jobs):
        pending_count = sum(
            1 for j in state.openrelik_jobs
            if not _is_terminal(
                JobStatus(j.get('status', JobStatus.PENDING.value)),
            )
        )
        elapsed = 0.0
        tick_interval = min(15, max(1, poll_interval_s))
        while elapsed < poll_interval_s:
            chunk = min(tick_interval, poll_interval_s - elapsed)
            time.sleep(chunk)
            elapsed += chunk
            if elapsed < poll_interval_s:
                ctx.notify_fn('openrelik_poll_tick', {
                    'pending_count': pending_count,
                    'elapsed_seconds': int(elapsed),
                    'wait_seconds': int(poll_interval_s),
                })

    updated: list[dict] = []
    poll_errors = 0
    for job in state.openrelik_jobs:
        new_job = dict(job)
        current = JobStatus(job.get('status', JobStatus.PENDING.value))
        if _is_terminal(current):
            updated.append(new_job)
            continue
        new_job['poll_count'] = int(job.get('poll_count', 0)) + 1
        try:
            status = ctx.openrelik_tools.poll_job(
                JobId(str(job['job_id'])),
            )
            new_job['status'] = status.value
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.warning(
                'poll_openrelik_jobs: poll failed for %r: %r',
                job.get('job_id'), exc,
            )
            poll_errors += 1
        # Force TIMED_OUT at the budget ceiling so a stuck job
        # cannot pin the loop forever.
        if (
            new_job['poll_count'] >= max_polls
            and not _is_terminal(JobStatus(new_job['status']))
        ):
            new_job['status'] = JobStatus.TIMED_OUT.value
            logger.warning(
                'poll_openrelik_jobs: forcing TIMED_OUT on %r '
                'after %d polls.',
                job.get('job_id'), max_polls,
            )
        updated.append(new_job)

    ctx.notify_fn('openrelik_polling_round', {
        'job_count': len(updated),
        'terminal_count': sum(
            1 for j in updated
            if _is_terminal(JobStatus(j['status']))
        ),
        'poll_errors': poll_errors,
    })
    return {'openrelik_jobs': updated}


def _is_terminal(status: JobStatus) -> bool:
    return status in (
        JobStatus.SUCCEEDED, JobStatus.FAILED, JobStatus.TIMED_OUT,
    )


def all_jobs_terminal(state: GraphState) -> bool:
    """Edge predicate helper: every job has a terminal status."""
    if not state.openrelik_jobs:
        return True
    return all(
        _is_terminal(JobStatus(j.get('status', JobStatus.PENDING.value)))
        for j in state.openrelik_jobs
    )


def poll_budget_exhausted(state: GraphState, *, max_polls: int) -> bool:
    """Edge predicate helper: any job hit ``max_polls`` non-terminal."""
    if not state.openrelik_jobs:
        return False
    for job in state.openrelik_jobs:
        if int(job.get('poll_count', 0)) >= max_polls:
            status = JobStatus(
                job.get('status', JobStatus.PENDING.value),
            )
            if not _is_terminal(status):
                return True
    return False


def route_openrelik_results(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Tag terminal jobs with their downstream routing target.

    Splits successful jobs by ``output_kind``:

    - ``events`` -> ``ingest_openrelik_events``
    - ``file_bytes`` / ``report`` / ``structured`` ->
      ``attach_openrelik_artifacts`` (10c)

    Failed / timed-out jobs are tagged ``route='dropped'`` and
    the corresponding gap stays ungathered. A summary annotation
    is appended to ``analyst_guidance`` so the partial-gather is
    visible in the report.

    The downstream edges fan into ``ingest_openrelik_events``
    and/or ``attach_openrelik_artifacts`` (both may fire) based
    on the tags written here.
    """
    del ctx  # unused; routing happens via job tags + edges
    if not state.openrelik_jobs:
        return {}

    routed: list[dict] = []
    drop_count = 0
    event_count = 0
    artifact_count = 0
    for job in state.openrelik_jobs:
        new_job = dict(job)
        status = JobStatus(job.get('status', JobStatus.PENDING.value))
        if status is not JobStatus.SUCCEEDED:
            new_job['route'] = 'dropped'
            drop_count += 1
        elif job.get('output_kind') == 'events':
            new_job['route'] = 'ingest'
            event_count += 1
        elif job.get('output_kind') in (
            'file_bytes', 'report', 'structured',
        ):
            new_job['route'] = 'attach'
            artifact_count += 1
        else:
            logger.warning(
                'route_openrelik_results: unknown output_kind %r '
                'on job %r; dropping.',
                job.get('output_kind'), job.get('job_id'),
            )
            new_job['route'] = 'dropped'
            drop_count += 1
        routed.append(new_job)

    update: dict = {'openrelik_jobs': routed}
    if drop_count:
        annotation = {
            'gate_name': 'route_openrelik_results',
            'decision_point': 'partial_gather',
            'response': (
                'Routing summary: {0:d} dropped, {1:d} events, '
                '{2:d} artifacts.'
            ).format(drop_count, event_count, artifact_count),
        }
        update['analyst_guidance'] = (
            list(state.analyst_guidance) + [annotation]
        )
    return update


def ingest_openrelik_events(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Fetch events from successful collection jobs; ingest + refresh schema.

    For every job tagged ``route='ingest'``:

    1. Fetch the result via ``ctx.openrelik_tools.fetch_results``.
    2. Hand the events off to the existing Timesketch ingest path
       on ``ctx.ts_tools``. The mock implementation in tests is a
       no-op; the real implementation in Step 11 calls the
       Timesketch ingest API.
    3. Mark the source gap ``gathered=True``.
    4. Mark the job ``ingested=True``.

    After all events are ingested, re-discover the schema *inline*
    (calling ``ts_tools.discover_fields()`` + ``schema_explorer.explore``
    directly) so subsequent nodes see the new data without
    cascading back through ``scan_anti_forensics`` / ``try_fast_path`` /
    ``decompose_question``. This is the deliberate design choice
    from the 10b approval gate.

    Errors per-job are non-fatal: that job is logged and skipped;
    its gap stays ungathered.
    """
    if ctx.openrelik_tools is None:
        return {}
    if not state.openrelik_jobs:
        return {}

    ingest_jobs = [
        j for j in state.openrelik_jobs if j.get('route') == 'ingest'
    ]
    if not ingest_jobs:
        return {}

    gathered_ids: set[str] = set()
    ingested_job_ids: set[str] = set()
    total_events = 0
    for job in ingest_jobs:
        try:
            result = ctx.openrelik_tools.fetch_results(
                JobId(str(job['job_id'])),
            )
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.warning(
                'ingest_openrelik_events: fetch failed for %r: %r',
                job.get('job_id'), exc,
            )
            continue
        events = result.payload if isinstance(
            result.payload, list,
        ) else []
        # Schema refresh below will surface new data even if no
        # ingest sink is wired.
        ingest_fn = getattr(ctx.ts_tools, 'ingest_events', None)
        if ingest_fn is not None and events:
            try:
                ingest_fn(events)
            except Exception as exc:  # noqa: BLE001 -- non-fatal
                logger.warning(
                    'ingest_openrelik_events: ts_tools ingest '
                    'failed for %r: %r',
                    job.get('job_id'), exc,
                )
                continue
        gathered_ids.add(str(job.get('source_id', '')))
        ingested_job_ids.add(str(job['job_id']))
        total_events += len(events)

    # Direct call rather than re-entering the ``explore_schema`` node,
    # which would cascade through the whole post-schema chain.
    new_schema = state.schema
    try:
        field_stats = ctx.ts_tools.discover_fields()
        new_schema = ctx.schema_explorer.explore(
            field_stats=field_stats,
            investigation_question=state.question,
        )
    except Exception as exc:  # noqa: BLE001 -- non-fatal
        logger.warning(
            'ingest_openrelik_events: schema refresh failed: %r. '
            'Continuing with stale schema.', exc,
        )

    new_jobs = [
        (
            {**j, 'ingested': True}
            if str(j['job_id']) in ingested_job_ids
            else j
        )
        for j in state.openrelik_jobs
    ]
    new_gaps = [
        (
            gap.model_copy(update={'gathered': True})
            if gap.requirement.requirement_id in gathered_ids
            else gap
        )
        for gap in state.data_gaps
    ]

    if ctx.audit_logger is not None:
        ctx.audit_logger(
            'ingest_openrelik_events',
            'data_sufficiency',
            {'job_count': len(ingest_jobs)},
            {
                'ingested_job_count': len(ingested_job_ids),
                'gathered_requirement_count': len(gathered_ids),
                'event_count': total_events,
            },
        )
    ctx.notify_fn('openrelik_events_ingested', {
        'ingested_job_count': len(ingested_job_ids),
        'event_count': total_events,
    })
    return {
        'openrelik_jobs': new_jobs,
        'data_gaps': new_gaps,
        'schema': new_schema,
    }


def attach_openrelik_artifacts(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Placeholder for 10c -- spills artifacts to disk + attaches.

    10b ships this as a no-op so ``route_openrelik_results`` can
    fan out to it without a circular dependency on
    ``graph/openrelik_analysis.py`` (added in 10c). The 10c
    implementation will:

    - Spill ``output_kind in {file_bytes, report, structured}``
      payloads to ``ctx.cache_dir/openrelik_artifacts/{sha256}.{ext}``
    - Run ``SummariseArtifact`` (10a sig) to generate
      ``llm_summary``
    - Append :class:`OpenRelikArtifact` metadata to
      ``state.openrelik_artifacts``
    - Attach ``artifact_id`` to the source finding's evidence
      (10c retrieval/analysis flow only -- 10b collection-flow
      artifacts have no source_finding_id)
    """
    del state, ctx  # 10b: no-op pass-through; 10c replaces
    return {}
