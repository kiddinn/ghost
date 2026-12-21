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
"""Loop driver: pure control flow over an investigation.

The driver owns one iteration of the orchestrator's main
loop — sub-question scheduling, per-finding side effects,
mid-iteration correlation, end-of-iteration assess, and
followup generation.  Lifecycle concerns (state init,
schema discovery, fast-path attempt, decompose, report
compile, post-investigation memory) stay on
``InvestigatorOrchestrator``.

The driver depends on its host orchestrator structurally
through the ``LoopDriverDeps`` Protocol.  The orchestrator
implements the protocol implicitly because every member is
already exposed as a method or attribute on the class.  Tests
use a fake-deps double instead of standing up a full
orchestrator.
"""

import concurrent.futures
import contextvars
import logging
from typing import TYPE_CHECKING, Protocol

import collections.abc

from ghost_investigator.sigs.assessment import (
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    CompletionReason,
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.helpers import (
    is_substantive_finding,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.text_utils import keyword_similarity
from ghost_investigator import usage as usage_lib


# Number of consecutive zero-progress iterations that count as
# stagnation. Two is the smallest value that can distinguish
# "we just had a slow round" from "the loop has plateaued"; one
# zero in isolation is too noisy a signal to converge on.
_STAGNATION_THRESHOLD = 2


def should_skip_sub_question(
    sub_q: 'SubQuestion',
    state: 'InvestigationState',
    iteration_start_idx: int,
    config: 'InvestigatorConfig',
) -> bool:
    """Skip a sub-question whose answer is already implied.

    If a previously-attempted sub-question in this iteration came
    back UNANSWERED and shares substantial keyword overlap with
    the candidate, the candidate is likely to fail the same way
    on the same data; skip it to preserve query budget.

    Args:
        sub_q: Candidate sub-question.
        state: Current investigation state.
        iteration_start_idx: Start of current iteration in
            ``state.findings`` (findings before this index are
            from earlier iterations and don't count for skip
            decisions).
        config: Investigator config (reads
            ``config.investigation.skip_keyword_overlap``).

    Returns:
        True if the sub-question should be skipped.
    """
    current_findings = state.findings[iteration_start_idx:]
    unanswered = [
        f for f in current_findings
        if f.status == FindingStatus.UNANSWERED
    ]
    if not unanswered:
        return False

    candidate_text = '{0:s} {1:s}'.format(
        sub_q.question,
        sub_q.data_requirements,
    )
    threshold = config.investigation.skip_keyword_overlap
    for finding in unanswered:
        sim = keyword_similarity(
            candidate_text,
            finding.sub_question,
            max_keywords=15,
        )
        if sim >= threshold:
            logger.info(
                'Skipping %r (%.0f%% overlap '
                'with unanswered %r).',
                sub_q.question[:50],
                sim * 100,
                finding.sub_question[:50],
            )
            return True

    return False


def promote_related(
    queue: list['SubQuestion'],
    current_idx: int,
    finding: 'SubQuestionFinding',
) -> None:
    """Move queue entries related to a finding forward.

    When a finding discovers entities (mentioned in the
    evidence summary), any later queue entry whose question
    text contains those entity terms gets promoted to
    immediately after ``current_idx``. Only the first match is
    promoted to avoid reshuffling the whole queue per finding.
    Mutates ``queue`` in place.
    """
    from ghost_investigator.text_utils import extract_keywords

    evidence_kws = set(extract_keywords(
        finding.evidence_summary,
        max_keywords=10,
    ))
    question_kws = set(extract_keywords(
        finding.sub_question,
        max_keywords=10,
    ))
    new_terms = evidence_kws - question_kws
    if not new_terms:
        return

    current_priority = queue[current_idx].priority
    remaining = queue[current_idx + 1:]
    for i, candidate in enumerate(remaining):
        if candidate.priority != current_priority:
            continue
        candidate_text = candidate.question.lower()
        if any(
            term in candidate_text
            for term in new_terms
        ):
            abs_idx = current_idx + 1 + i
            promoted = queue.pop(abs_idx)
            queue.insert(current_idx + 1, promoted)
            logger.debug(
                'Promoted %r (P%d, shares terms '
                'with new evidence).',
                promoted.question[:50],
                promoted.priority,
            )
            return


def _maybe_force_stagnation(
    state: 'InvestigationState',
    assessment: 'InvestigationAssessment',
) -> 'InvestigationAssessment':
    """Force complete when the loop has plateaued.

    Stagnation = ``_STAGNATION_THRESHOLD`` consecutive trailing
    iterations with zero new substantive findings, AND at least
    one earlier iteration that did make progress (so we don't
    cut off an investigation that simply started slow).

    Mutates ``state.is_complete`` and returns a possibly-updated
    assessment whose ``completion_reason`` records the trigger.
    """
    counts = state.iteration_substantive_counts
    if len(counts) < _STAGNATION_THRESHOLD:
        return assessment
    trailing_zero = all(
        c == 0
        for c in counts[-_STAGNATION_THRESHOLD:]
    )
    had_prior_progress = any(
        c > 0
        for c in counts[:-_STAGNATION_THRESHOLD]
    )
    if not (trailing_zero and had_prior_progress):
        return assessment
    logger.info(
        'Loop driver: forcing is_complete=True '
        '(stagnation): last %d iteration(s) produced 0 '
        'new substantive findings.',
        _STAGNATION_THRESHOLD,
    )
    updated = assessment.model_copy(
        update={
            'is_complete': True,
            'completion_reason': (
                CompletionReason.STAGNATION
            ),
        },
    )
    state.mark_complete(updated)
    return updated


def _maybe_force_query_budget(
    state: 'InvestigationState',
    assessment: 'InvestigationAssessment',
    config: 'InvestigatorConfig',
) -> 'InvestigationAssessment':
    """Force complete when total query count hits the hard cap.

    Last-resort circuit breaker for cases where every soft stop
    fails. The cap is per-investigation and counts every
    sub-question whose query was crafted (not internal retries),
    matching the granularity of ``state.queries_executed``.
    """
    cap = config.investigation.max_total_queries
    if cap <= 0:
        return assessment
    used = len(state.queries_executed)
    if used < cap:
        return assessment
    logger.info(
        'Loop driver: forcing is_complete=True '
        '(query_budget_exhausted): %d queries >= cap %d.',
        used, cap,
    )
    updated = assessment.model_copy(
        update={
            'is_complete': True,
            'completion_reason': (
                CompletionReason.QUERY_BUDGET_EXHAUSTED
            ),
        },
    )
    state.mark_complete(updated)
    return updated

def _maybe_force_usage_budget(
    state: 'InvestigationState',
    assessment: 'InvestigationAssessment',
    config: 'InvestigatorConfig',
) -> 'InvestigationAssessment':
    """Force complete when the token or cost cap is reached.

    Counts the current node's calls too (``live_usage``), so the
    cap applies within the iteration that crosses it.
    """
    if state.is_complete:
        return assessment
    settings = config.investigation
    max_tokens = getattr(settings, 'max_total_tokens', 0) or 0
    max_cost = getattr(settings, 'max_cost_usd', 0.0) or 0.0
    if max_tokens <= 0 and max_cost <= 0:
        return assessment
    total = usage_lib.live_usage(state.usage).total
    over_tokens = 0 < max_tokens <= total.total_tokens
    over_cost = 0 < max_cost <= total.cost_usd
    if not (over_tokens or over_cost):
        return assessment
    logger.info(
        'Loop driver: forcing is_complete=True '
        '(usage_budget_exhausted): %d tokens (cap %d), '
        '$%.4f (cap $%.4f).',
        total.total_tokens, max_tokens, total.cost_usd, max_cost,
    )
    updated = assessment.model_copy(
        update={
            'is_complete': True,
            'completion_reason': (
                CompletionReason.USAGE_BUDGET_EXHAUSTED
            ),
        },
    )
    state.mark_complete(updated)
    return updated


if TYPE_CHECKING:
    from ghost_investigator.config import (
        InvestigatorConfig,
    )
    from ghost_investigator.sigs.decomposition import (
        SubQuestion,
    )
    from ghost_investigator.graph.state import (
        InvestigationState,
    )

    HumanQueryFn = collections.abc.Callable[
        [str, list[str] | None], str
    ]
    NotifyFn = collections.abc.Callable[[str, dict], None]


logger = logging.getLogger(__name__)


class LoopDriverDeps(Protocol):
    """Structural interface ``LoopDriver`` needs from its host.

    Mirrors the names already exposed on
    ``InvestigatorOrchestrator``; the orchestrator implements
    the protocol implicitly.  Tests provide a double with the
    same names.
    """

    _config: 'InvestigatorConfig'
    _investigator: object
    _notify_fn: 'NotifyFn'

    def _should_skip_sub_question(
        self,
        sub_q: 'SubQuestion',
        state: 'InvestigationState',
        iteration_start_idx: int,
    ) -> bool: ...

    def _investigate_sub_question(
        self,
        state: 'InvestigationState',
        sub_q: 'SubQuestion',
        fields_json: str = ...,
    ) -> None: ...

    def _promote_related(
        self,
        queue: list,
        sq_idx: int,
        finding: SubQuestionFinding,
    ) -> None: ...

    def _refresh_discovered_entities(
        self, state: 'InvestigationState',
    ) -> None: ...

    def _run_ioc_pivots(
        self,
        state: 'InvestigationState',
        finding: SubQuestionFinding,
    ) -> None: ...

    def _maybe_consult_post_finding(
        self,
        state: 'InvestigationState',
        finding: SubQuestionFinding,
    ) -> None: ...

    def _maybe_correlate_mid_iteration(
        self, state: 'InvestigationState',
    ) -> None: ...

    def _correlate_findings(
        self, state: 'InvestigationState',
    ) -> object: ...

    def _detect_contradictions(
        self,
        state: 'InvestigationState',
        iteration_start_idx: int,
    ) -> None: ...

    def _blocking_anomalies(
        self, state: 'InvestigationState',
    ) -> list: ...

    def _audit(
        self, step: str, agent: str,
        inputs: dict, outputs: dict,
    ) -> None: ...

    def _save_checkpoint(
        self, state: 'InvestigationState',
    ) -> None: ...

    def _maybe_summarise_iteration(
        self, state: 'InvestigationState',
    ) -> None: ...

    def _maybe_consult_pre_followup(
        self,
        state: 'InvestigationState',
        assessment: 'InvestigationAssessment',
        max_iterations: int,
    ) -> None: ...

    def _dedup_followups(
        self,
        raw_followups: list,
        all_asked_questions: list[str],
    ) -> list: ...

    # Optional (Step 10c). Runner gates via ``getattr(..., None)``
    # so legacy deps that don't implement it are unaffected.
    # ``LoopDriverAdapter`` dispatches to
    # ``graph.openrelik_dispatch.dispatch_for_finding`` and side-
    # buffers artifacts + deferred requests for the
    # ``iteration_step`` wrapper to drain.
    def _enrich_finding_with_openrelik(
        self,
        state: 'InvestigationState',
        finding: SubQuestionFinding,
    ) -> None: ...



class LoopDriver:
    """One iteration of the investigator's main loop.

    Construct with a ``LoopDriverDeps`` (in production, the
    orchestrator itself).  Call ``step`` once per iteration;
    ``run`` is the orchestrator's responsibility.
    """

    def __init__(self, deps: LoopDriverDeps) -> None:
        self._deps = deps

    def _after_sub_question(
        self,
        state: 'InvestigationState',
        queue: list['SubQuestion'],
        queue_idx: int,
        sub_q: 'SubQuestion',
        active_human_query: 'HumanQueryFn | None',
    ) -> None:
        """Run main-thread post-finding hooks after one finding commits."""
        deps = self._deps
        finding = state.findings[-1]
        deps._notify_fn('sub_question_done', {
            'question': sub_q.question,
            'status': finding.status.value,
            'event_count': sum(
                r.event_count
                for r in finding.evidence_refs
            ),
        })
        enrich_hook = getattr(
            deps, '_enrich_finding_with_openrelik', None,
        )
        if enrich_hook is not None:
            enrich_hook(state, finding)
        if finding.status == FindingStatus.ANSWERED:
            deps._promote_related(queue, queue_idx, finding)
            if finding.confidence >= 0.7:
                deps._refresh_discovered_entities(state)
                deps._run_ioc_pivots(state, finding)
            if (
                active_human_query
                and finding.confidence >= 0.7
            ):
                deps._maybe_consult_post_finding(
                    state, finding,
                )
        deps._maybe_correlate_mid_iteration(state)

    def step(
        self,
        state: 'InvestigationState',
        pending: list['SubQuestion'],
        fields_json: str,
        all_asked_questions: list[str],
        max_iterations: int,
        active_human_query: 'HumanQueryFn | None',
    ) -> list['SubQuestion']:
        """Execute one investigation iteration.

        Mutates ``state`` and ``all_asked_questions`` in place.
        Returns the next-iteration ``pending`` queue (empty
        when the investigation is complete or out of
        iterations).
        """
        deps = self._deps
        notify = deps._notify_fn
        iteration_start_idx = len(state.findings)

        logger.info(
            'Iteration %d: %d pending sub-questions.',
            state.iteration + 1,
            len(pending),
        )
        notify('iteration_start', {
            'iteration': state.iteration + 1,
            'pending_count': len(pending),
        })

        queue = sorted(pending, key=lambda sq: sq.priority)
        max_parallel = max(
            1,
            int(getattr(deps._config.investigation, 'worker_max_parallel', 1)
                or 1),
        )
        can_parallel = (
            max_parallel > 1
            and callable(getattr(deps, '_execute_sub_question', None))
            and callable(getattr(deps, '_commit_sub_question', None))
            and (
                not callable(getattr(deps, '_can_parallelize_sub_questions',
                                     None))
                or deps._can_parallelize_sub_questions()
            )
        )
        sq_idx = 0

        while sq_idx < len(queue):
            batch_end = sq_idx + 1
            if can_parallel:
                tier_priority = queue[sq_idx].priority
                while (
                    batch_end < len(queue)
                    and batch_end - sq_idx < max_parallel
                    and queue[batch_end].priority == tier_priority
                ):
                    batch_end += 1

            runnable: list[tuple[int, 'SubQuestion']] = []
            for idx in range(sq_idx, batch_end):
                sub_q = queue[idx]
                if deps._should_skip_sub_question(
                    sub_q, state, iteration_start_idx,
                ):
                    notify('sub_question_skipped', {
                        'question': sub_q.question,
                    })
                    state.add_finding(
                        SubQuestionFinding(
                            sub_question=sub_q.question,
                            status=FindingStatus.UNANSWERED,
                            evidence_summary=(
                                'Skipped: a closely related '
                                'sub-question already returned '
                                'no data.'
                            ),
                            confidence=0.0,
                            confidence_explanation=(
                                'Skipped based on keyword '
                                'overlap with a prior '
                                'UNANSWERED finding.'
                            ),
                        ),
                    )
                    continue
                runnable.append((idx, sub_q))

            if len(runnable) > 1:
                for _, sub_q in runnable:
                    notify('sub_question_start', {
                        'question': sub_q.question,
                    })
                with concurrent.futures.ThreadPoolExecutor(
                    max_workers=len(runnable),
                ) as pool:
                    futures = [
                        (
                            idx,
                            sub_q,
                            pool.submit(
                                contextvars.copy_context().run,
                                deps._execute_sub_question,
                                state,
                                sub_q,
                                fields_json,
                            ),
                        )
                        for idx, sub_q in runnable
                    ]
                    outcomes = [
                        (idx, sub_q, fut.result())
                        for idx, sub_q, fut in futures
                    ]
                for idx, sub_q, outcome in outcomes:
                    deps._commit_sub_question(state, sub_q, outcome)
                    self._after_sub_question(
                        state, queue, batch_end - 1, sub_q,
                        active_human_query,
                    )
            elif len(runnable) == 1:
                idx, sub_q = runnable[0]
                notify('sub_question_start', {
                    'question': sub_q.question,
                })
                deps._investigate_sub_question(
                    state, sub_q, fields_json=fields_json,
                )
                self._after_sub_question(
                    state, queue, idx, sub_q, active_human_query,
                )

            sq_idx = batch_end

        new_findings_count = (
            len(state.findings) - iteration_start_idx
        )

        has_new_since_correlation = (
            len(state.findings)
            > state.last_correlation_finding_count
        )
        if has_new_since_correlation:
            notify('correlate_start', {
                'findings_count': len(state.findings),
            })
            state.set_correlation(
                deps._correlate_findings(state),
                len(state.findings),
            )
        if state.correlation_narrative:
            notify('correlate_done', {
                'has_timeline': bool(
                    state.correlation_narrative,
                ),
            })

        # Hypothesis resolution runs inline in the sub-question
        # runner (Step 4 of the per-sub-question refactor) so no
        # iteration-batched update is needed here.

        deps._detect_contradictions(
            state, iteration_start_idx,
        )

        # Hints the analyst added since the last boundary.
        ingest_hints = getattr(deps, '_ingest_hints', None)
        new_hints = ingest_hints(state) if ingest_hints else []

        notify('assess_start', {
            'findings_count': new_findings_count,
        })
        open_anomalies = deps._blocking_anomalies(state)
        assessment = deps._investigator.assess(
            state.question,
            state.findings,
            current_iteration_start=iteration_start_idx,
            analyst_guidance=state.analyst_guidance_summary,
            open_anomalies=open_anomalies,
            iteration_summaries=state.iteration_summaries,
            hypotheses=state.hypotheses,
        )
        if open_anomalies:
            state.contradiction_resolution_spent += 1
        if new_hints and state.iteration + 1 < max_iterations:
            from ghost_investigator import hints
            assessment = hints.as_trigger(assessment, new_hints)
        state.mark_complete(assessment)
        deps._audit(
            'assess_completeness',
            'investigator',
            {
                'iteration': state.iteration + 1,
                'total_findings': len(state.findings),
                'new_findings': new_findings_count,
            },
            {
                'is_complete': assessment.is_complete,
                'confidence': assessment.confidence,
                'missing_aspects': (
                    assessment.missing_aspects[:5]
                ),
                'conclusion': assessment.conclusion[:200],
            },
        )

        # Hypothesis-coverage early exit (replaces the retired
        # tactic-coverage gate): when every hypothesis has resolved
        # past OPEN and aggregate confidence clears the threshold,
        # override is_complete=True even if the LLM hedged. Not
        # while a genuine anomaly is open: resolved hypotheses do not
        # explain a contradiction between their findings.
        if (
            not state.is_complete
            and not open_anomalies
            and state.hypothesis_coverage_complete
        ):
            threshold = (
                deps._config.investigation
                .completeness_confidence_threshold
            )
            aggregate_conf = state.overall_confidence
            if aggregate_conf >= threshold:
                logger.info(
                    'Hypothesis-coverage override: every '
                    'hypothesis resolved and aggregate '
                    'confidence %.2f >= %.2f.',
                    aggregate_conf, threshold,
                )
                state.is_complete = True

        # Track substantive progress so the stagnation detector can
        # converge a loop the LLM keeps declaring incomplete without
        # producing new findings.
        new_substantive = sum(
            1
            for f in state.findings[iteration_start_idx:]
            if is_substantive_finding(f)
        )
        state.iteration_substantive_counts.append(
            new_substantive,
        )
        if not state.is_complete:
            assessment = _maybe_force_stagnation(
                state, assessment,
            )
            assessment = _maybe_force_query_budget(
                state, assessment, deps._config,
            )
            assessment = _maybe_force_usage_budget(
                state, assessment, deps._config,
            )

        deps._refresh_discovered_entities(state)

        state.advance_iteration()
        from ghost_investigator.logging_config import (
            get_context,
        )
        get_context().iteration = state.iteration
        deps._save_checkpoint(state)

        deps._maybe_summarise_iteration(state)

        notify('assess_done', {
            'is_complete': state.is_complete,
            'confidence': assessment.confidence,
            'missing_aspects': assessment.missing_aspects,
        })

        if (
            not state.is_complete
            and assessment.missing_aspects
            and state.iteration < max_iterations
        ):
            if active_human_query:
                deps._maybe_consult_pre_followup(
                    state, assessment, max_iterations,
                )
            notify('followup_generating_start', {})
            current_findings = (
                state.findings[iteration_start_idx:]
            )
            raw_followups = (
                deps._investigator.generate_followup(
                    state.question,
                    assessment.missing_aspects,
                    state.schema,
                    prior_questions=all_asked_questions,
                    entities_discovered=(
                        state.entities_discovered
                    ),
                    analyst_guidance=(
                        state.analyst_guidance_summary
                    ),
                    active_hypotheses=state.hypotheses,
                    current_findings=current_findings,
                )
            )
            # 6g: follow-ups that name entities are deduplicated by
            # (intent, entities) against every planned question;
            # only entity-less ones still go through keyword dedup.
            from ghost_investigator import lineage
            keyed, unkeyed = lineage.dedup_by_lineage(
                list(raw_followups or []),
                list(state.plan.sub_questions) if state.plan else [],
                state.entities_discovered,
            )
            deduped = list(keyed)
            if unkeyed:
                deduped.extend(deps._dedup_followups(
                    unkeyed, all_asked_questions,
                ))
            next_pending = sorted(
                list(deduped),
                key=lambda sq: sq.priority,
            )
            # Appending follow-ups to the plan lets the resolver
            # seed per-sub-question hypotheses in lockstep so each
            # finding lands with a Hypothesis to mutate.
            if next_pending and state.plan is not None:
                state.plan = state.plan.model_copy(update={
                    'sub_questions': (
                        list(state.plan.sub_questions)
                        + list(next_pending)
                    ),
                })
                from ghost_investigator.hypothesis_tracker import (
                    extend_hypotheses_for_followups,
                )
                extend_hypotheses_for_followups(state)
            all_asked_questions.extend(
                sq.question for sq in next_pending
            )
            notify(
                'followup_generating_done',
                {'count': len(next_pending)},
            )
            logger.info(
                'Iteration %d complete. Gaps: %s',
                state.iteration,
                assessment.missing_aspects,
            )
            return next_pending

        return []
