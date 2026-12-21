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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Lead Investigator (Planner-Worker) orchestrator.

Replaces the multi-stage Burr graph and ~8 outer planning signatures
with one native tool-calling Lead Investigator that dispatches
parallel ``AgenticSubQuestionRunner`` workers, reacts dynamically to
findings and leads, and exits through Ghost's mandatory verification
and deterministic reporting gates.
"""

from __future__ import annotations

import concurrent.futures
import contextvars
import json
import logging
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from ghost_investigator import entity_extraction
from ghost_investigator import llm_runtime
from ghost_investigator import untrusted
from ghost_investigator import usage
from ghost_investigator.agentic import worker as worker_mod
from ghost_investigator.backends import base
from ghost_investigator.config import build_lm
from ghost_investigator.graph import nodes
from ghost_investigator.hypothesis_tracker import (
    aggregate_outcome,
    extend_hypotheses_for_followups,
    init_hypotheses_from_subquestions,
)
from ghost_investigator.sigs.assessment import InvestigationAssessment
from ghost_investigator.sigs.common_models import CompletionReason
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.helpers import is_substantive_finding

if TYPE_CHECKING:
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.graph.state import (
        GraphState,
        InvestigationResult,
        RunContext,
    )

logger = logging.getLogger(__name__)

PLANNER_AGENT = 'investigator'
_DEFAULT_PLANNER_MAX_TURNS = 10


class LeadInvestigation(llm_runtime.PromptSpec):
    """Lead a forensic investigation by dispatching parallel worker agents.

    You are the Lead DFIR Investigator. Plan and steer the investigation
    using your tools:
    - Call ``dispatch_workers`` with 1 to 4 focused, independent
      sub-questions at a time (each with a falsifiable ``hypothesis``).
      Workers execute in parallel against the timeline and return cited
      findings (F1, F2, ...).
    - React to what workers uncover: pivot on discovered entities
      (users, hosts, IPs, processes, hashes) with ``derived_from``
      referencing the parent finding IDs.
    - Use ``check_coverage`` before dispatching absence sub-questions so
      you know which log sources exist in the sketch.
    - Use ``read_findings`` when you need full evidence details or
      attempted queries.
    - Use ``ask_analyst`` only when a genuine scoping ambiguity or high-
      impact pivot needs analyst input.
    - When all key angles are answered (or budget is exhausted), call
      ``finish`` with your conclusion and confidence, then summarize.
    """

    investigation_question: str = llm_runtime.InputField(
        desc='The forensic question to answer.')
    sketch_schema: str = llm_runtime.InputField(
        desc='Event count, time range, data types, and key fields.')
    case_context: str = llm_runtime.InputField(
        desc='Analyst tasking, time anchors, and known IOCs, if any.')
    anti_forensics: str = llm_runtime.InputField(
        desc='Log-clearing or logging-gap signals detected in the sketch.')
    analyst_hints: str = llm_runtime.InputField(
        desc='Hints provided by the analyst, if any.')
    summary: str = llm_runtime.OutputField(
        desc='Brief closing note on the completed investigation.')


def _planner_lm(config: 'InvestigatorConfig') -> llm_runtime.LLMClient:
    models = config.agent_models
    lm = build_lm(models.get(PLANNER_AGENT) or config.default_model)
    return lm.copy(prompt_cache=True)


def _apply_step(
    state: 'GraphState',
    ctx: 'RunContext',
    name: str,
    fn: Callable[['GraphState', 'RunContext'], dict],
) -> tuple['GraphState', dict]:
    """Run one pure ``graph.nodes`` function with usage accounting."""
    with usage.node_scope(name) as records:
        updates = fn(state, ctx)
    state_updates = {
        k: v for k, v in updates.items() if not k.startswith('_')
    }
    if state_updates:
        state = state.model_copy(update=state_updates)
    if records:
        state = state.model_copy(
            update={'usage': state.usage.merged(records)},
        )
    return state, updates


def _normalize_sub_questions(
    raw: Any,
    known_ids: set[str],
    max_batch: int,
) -> list[SubQuestion]:
    """Parse planner-supplied dicts/JSON into validated ``SubQuestion``s."""
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError:
            return []
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        return []
    out: list[SubQuestion] = []
    for item in raw[:max_batch]:
        if isinstance(item, str):
            text = item.strip()
            if not text:
                continue
            out.append(SubQuestion(
                question=text,
                hypothesis=text,
                data_requirements='relevant timeline events',
                priority=1,
            ))
            continue
        if not isinstance(item, dict):
            continue
        q = str(item.get('question') or '').strip()
        if not q:
            continue
        hyp = str(item.get('hypothesis') or q).strip() or q
        req = str(
            item.get('data_requirements') or 'relevant timeline events',
        ).strip()
        raw_derived = item.get('derived_from') or []
        if isinstance(raw_derived, str):
            raw_derived = [raw_derived]
        derived = [str(d) for d in raw_derived if str(d) in known_ids]
        out.append(SubQuestion(
            question=q,
            hypothesis=hyp,
            data_requirements=req,
            priority=int(item.get('priority') or 1),
            derived_from=derived,
        ))
    return out


class PlannerToolbox:
    """Tools exposed to the Lead Investigator ``dspy.ReAct`` loop."""

    def __init__(
        self,
        state: 'GraphState',
        ctx: 'RunContext',
        fields_json: str,
    ) -> None:
        self.state = state
        self._ctx = ctx
        self._fields_json = fields_json
        self.finished = False
        self.dispatches = 0

    def _budget_exhausted(self) -> str | None:
        inv = self._ctx.config.investigation
        if self.dispatches >= inv.max_iterations:
            return (
                'Iteration budget reached ({0:d}/{1:d}); call finish now.'
                .format(self.dispatches, inv.max_iterations)
            )
        if (
            inv.max_total_queries > 0
            and len(self.state.queries_executed) >= inv.max_total_queries
        ):
            return 'Query budget reached; call finish now.'
        live = usage.live_usage(self.state.usage).total
        if inv.max_total_tokens > 0 and live.total_tokens >= inv.max_total_tokens:
            return 'Token budget reached; call finish now.'
        if inv.max_cost_usd > 0 and live.cost_usd >= inv.max_cost_usd:
            return 'Cost budget reached; call finish now.'
        return None

    def dispatch_workers(self, sub_questions: list[dict[str, Any]]) -> str:
        """Dispatch 1..N sub-questions to parallel forensic workers.

        Args:
            sub_questions: List of dicts with ``question``,
                ``hypothesis``, optional ``data_requirements``, and
                optional ``derived_from`` (parent finding IDs).

        Returns:
            Summary of recorded findings, hypothesis outcomes, and
            discovered entities.
        """
        stopped = self._budget_exhausted()
        if stopped:
            return stopped
        inv = self._ctx.config.investigation
        max_parallel = max(1, int(getattr(inv, 'worker_max_parallel', 4) or 1))
        known_ids = {f.finding_id for f in self.state.findings if f.finding_id}
        batch = _normalize_sub_questions(
            sub_questions, known_ids, max_batch=max_parallel,
        )
        if not batch:
            return (
                'No valid sub-questions provided. Pass a list of objects '
                'with "question" and "hypothesis".'
            )

        runner = self._ctx.sub_question_runner
        if runner is None:
            raise ValueError('RunContext.sub_question_runner is required')

        if self.state.plan is None:
            self.state.plan = InvestigationPlan(
                sub_questions=list(batch),
                reasoning='Planner-Worker dispatch',
            )
            self.state.hypotheses = init_hypotheses_from_subquestions(
                self.state.plan, self.state.hypotheses,
            )
        else:
            self.state.plan.sub_questions.extend(batch)
            extend_hypotheses_for_followups(self.state)

        self.dispatches += 1
        self._ctx.notify_fn('iteration_start', {
            'iteration': self.dispatches,
            'pending_count': len(batch),
        })
        for sq in batch:
            self._ctx.notify_fn('sub_question_start', {
                'question': sq.question,
            })

        start_findings = len(self.state.findings)
        can_parallel = (
            max_parallel > 1
            and len(batch) > 1
            and callable(getattr(runner, 'execute', None))
            and callable(getattr(runner, 'commit', None))
        )
        if can_parallel:
            with concurrent.futures.ThreadPoolExecutor(
                max_workers=len(batch),
            ) as pool:
                futures = [
                    (
                        sq,
                        pool.submit(
                            contextvars.copy_context().run,
                            runner.execute,
                            self.state,
                            sq,
                            self._fields_json,
                        ),
                    )
                    for sq in batch
                ]
                outcomes = [(sq, fut.result()) for sq, fut in futures]
            for sq, outcome in outcomes:
                finding = runner.commit(self.state, sq, outcome)
                self._ctx.notify_fn('sub_question_done', {
                    'question': sq.question,
                    'status': finding.status.value,
                    'event_count': len(finding.evidence),
                })
        else:
            for sq in batch:
                runner.run(self.state, sq, self._fields_json)
                finding = self.state.findings[-1]
                self._ctx.notify_fn('sub_question_done', {
                    'question': sq.question,
                    'status': finding.status.value,
                    'event_count': len(finding.evidence),
                })

        new_findings = self.state.findings[start_findings:]
        substantive = sum(1 for f in new_findings if is_substantive_finding(f))
        self.state.iteration_substantive_counts.append(substantive)
        self.state.advance_iteration()

        if self._ctx.sketch_context_agent is not None:
            entity_extraction.refresh_discovered_entities(
                self.state,
                sketch_context_agent=self._ctx.sketch_context_agent,
                config=self._ctx.config,
            )

        lines = [
            'Batch {0:d} completed ({1:d} finding(s), {2:d} substantive):'
            .format(self.dispatches, len(new_findings), substantive),
        ]
        for finding in new_findings:
            summary = untrusted.mark(finding.evidence_summary[:400])
            lines.append(
                '- {0:s} [{1:s} | basis={2:s} | conf={3:.2f}] {4:s}\n{5:s}'
                .format(
                    finding.finding_id or 'F?',
                    finding.status.value,
                    finding.basis.value,
                    finding.confidence,
                    finding.sub_question,
                    summary,
                )
            )
        if self.state.entities_discovered:
            ents = ', '.join(
                '{0:s}={1:s}'.format(e.entity_type, e.canonical)
                for e in self.state.entities_discovered[:15]
            )
            lines.append('Discovered entities: ' + ents)
        return '\n'.join(lines)

    def read_findings(self, finding_ids: list[str] | None = None) -> str:
        """Read full summaries and data gaps for recorded findings."""
        wanted = set(finding_ids or [])
        chosen = [
            f for f in self.state.findings
            if not wanted or f.finding_id in wanted
        ]
        if not chosen:
            return 'No matching findings yet.'
        blocks = []
        for f in chosen:
            block = (
                '{0:s} ({1:s}, basis={2:s}, conf={3:.2f}): {4:s}\n{5:s}'
                .format(
                    f.finding_id or 'F?', f.status.value, f.basis.value,
                    f.confidence, f.sub_question,
                    untrusted.mark(f.evidence_summary[:800]),
                )
            )
            if f.data_gap_notes:
                block += '\nData gap: ' + f.data_gap_notes
            blocks.append(block)
        return '\n\n'.join(blocks)

    def check_coverage(
        self, data_types: list[str], start: str = '', end: str = '',
    ) -> str:
        """Check whether ``data_types`` exist in the sketch."""
        if not data_types:
            return 'Provide at least one data_type.'
        backend = self._ctx.ts_tools.backend
        window = base.TimeWindow.parse('{0:s},{1:s}'.format(
            start or '*', end or '*'))
        cov = backend.coverage(list(data_types), time_window=window)
        lines = []
        for dt in data_types:
            info = cov.get(dt, base.Coverage(present=False))
            if not info.present:
                lines.append('{0:s}: NOT COLLECTED'.format(dt))
            else:
                lines.append('{0:s}: {1:d} events ({2} to {3})'.format(
                    dt, info.count, info.first or '?', info.last or '?'))
        return '\n'.join(lines)

    def ask_analyst(
        self, question: str, options: list[str] | None = None,
    ) -> str:
        """Consult the human analyst if an interactive callback is wired."""
        fn = self._ctx.human_query_fn
        if fn is None:
            return 'No interactive analyst available; proceed autonomously.'
        answer = str(fn(question, options) or '').strip()
        if answer:
            prior = self.state.analyst_guidance_summary
            self.state.analyst_guidance_summary = (
                '{0:s}\n{1:s}'.format(prior, answer).strip()
            )
        return 'Analyst replied: {0:s}'.format(answer or '(no response)')

    def finish(
        self,
        conclusion: str,
        confidence: float = 0.7,
        missing_aspects: list[str] | None = None,
    ) -> str:
        """Complete the investigation and hand off to verification/report."""
        total_events = getattr(self.state.schema, 'total_events', 1) or 0
        if not self.state.findings and total_events > 0:
            return (
                'Cannot finish before dispatching at least one worker batch.'
            )
        assessment = InvestigationAssessment(
            is_complete=True,
            missing_aspects=list(missing_aspects or []),
            conclusion=str(conclusion or 'Investigation complete.'),
            confidence=max(0.0, min(1.0, float(confidence))),
            completion_reason=CompletionReason.QUESTION_ANSWERED,
        )
        self.state.mark_complete(assessment)
        self.finished = True
        return (
            'Investigation marked complete ({0:d} findings). '
            'Call submit with a brief summary.'
            .format(len(self.state.findings))
        )

    def tools(self) -> list[Callable]:
        """Native tool callables for the Lead Investigator."""
        return [
            self.dispatch_workers,
            self.read_findings,
            self.check_coverage,
            self.ask_analyst,
            self.finish,
        ]


def run_planner_investigation(
    initial_state: 'GraphState',
    ctx: 'RunContext',
    *,
    planner_lm: llm_runtime.LLMClient | None = None,
    react_factory: Callable[[list[Callable]], Callable] | None = None,
) -> 'InvestigationResult':
    """Run an investigation using the Lead Investigator Planner-Worker loop.

    Reuses Ghost's pure schema, anti-forensics, judicial verification,
    deterministic three-section reporting, and grounded-only learning
    gates without Burr state-machine overhead.
    """
    state, _ = _apply_step(initial_state, ctx, 'init', nodes.init)
    if state.schema is None:
        state, _ = _apply_step(state, ctx, 'explore_schema',
                               nodes.explore_schema)
    state, _ = _apply_step(state, ctx, 'scan_anti_forensics',
                           nodes.scan_anti_forensics)

    fields_json = ''
    if state.schema is not None and ctx.query_expert is not None:
        fields_json = ctx.query_expert.build_fields_json(state.schema)

    box = PlannerToolbox(state, ctx, fields_json)
    max_turns = max(
        _DEFAULT_PLANNER_MAX_TURNS,
        ctx.config.investigation.max_iterations * 2 + 2,
    )

    case = getattr(state, 'case_context', None)
    af_signals = getattr(state, 'anti_forensics_signals', None) or []
    af_text = (
        '\n'.join(str(s) for s in af_signals[:10])
        if af_signals else '(none detected)'
    )
    hints_text = (
        '\n'.join(state.analyst_hints)
        if getattr(state, 'analyst_hints', None) else '(none)'
    )
    inputs = {
        'investigation_question': state.question,
        'sketch_schema': worker_mod.schema_text(state.schema, fields_json),
        'case_context': (
            case.anchors_prompt() if case is not None
            and hasattr(case, 'anchors_prompt') else ''
        ),
        'anti_forensics': af_text,
        'analyst_hints': hints_text,
    }

    lm = planner_lm or _planner_lm(ctx.config)
    with usage.node_scope('lead_investigator') as records:
        with usage.module_call('lead_investigator'):
            try:
                if react_factory is not None:
                    planner = react_factory(box.tools())
                    with llm_runtime.use_lm(lm):
                        planner(**inputs)
                else:
                    llm_runtime.run_tool_loop(
                        instructions=LeadInvestigation.instructions,
                        inputs=inputs,
                        tools=box.tools(),
                        lm=lm,
                        max_turns=max_turns,
                        stop_when=lambda: box.finished,
                        parallel_tool_calls=True,
                    )
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning('Lead investigator stopped early: %s', exc)
    state = box.state
    if records:
        state = state.model_copy(
            update={'usage': state.usage.merged(records)},
        )

    if state.final_assessment is None:
        _, agg_conf = aggregate_outcome(state.hypotheses)
        state.mark_complete(InvestigationAssessment(
            is_complete=True,
            missing_aspects=[],
            conclusion='Investigation concluded after {0:d} batch(es).'
            .format(box.dispatches),
            confidence=agg_conf,
            completion_reason=CompletionReason.ITERATION_CAP,
        ))

    # Mandatory exit gate 1: Judicial verification + bounded remediation.
    if ctx.config.verifier.enabled and ctx.verifier is not None:
        max_rounds = ctx.config.verifier.max_remediation_rounds
        state, _ = _apply_step(
            state, ctx, 'verify_findings', nodes.verify_findings,
        )
        while _should_remediate_flagged(
            state, max_remediation_rounds=max_rounds,
        ):
            state, _ = _apply_step(
                state, ctx, 'remediate_flagged', nodes.remediate_flagged,
            )
            state, _ = _apply_step(
                state, ctx, 'verify_findings', nodes.verify_findings,
            )
        state, _ = _apply_step(
            state, ctx, 'apply_verification_demotions',
            nodes.apply_verification_demotions,
        )

    # Mandatory exit gate 2: Deterministic three-section report + citations.
    state, _ = _apply_step(state, ctx, 'compile_report', nodes.compile_report)

    # Mandatory exit gate 3: Grounded-only memory learning.
    if _should_record_learning(
        state,
        learn_enabled=ctx.learn_enabled,
        has_memory_agent=ctx.memory_agent is not None,
    ):
        state, _ = _apply_step(
            state, ctx, 'record_post_investigation',
            nodes.record_post_investigation,
        )

    state, pkg = _apply_step(
        state, ctx, 'package_result', nodes.package_result,
    )
    result = pkg.get('_investigation_result')
    if result is None:
        raise RuntimeError(
            'Planner orchestrator terminated without an InvestigationResult.',
        )
    return result


def _should_remediate_flagged(
    state: 'GraphState', *, max_remediation_rounds: int,
) -> bool:
    if not state.verification_rounds:
        return False
    last = state.verification_rounds[-1]
    return not last.passed and last.round_number < max_remediation_rounds


def _should_record_learning(
    state: 'GraphState', *, learn_enabled: bool, has_memory_agent: bool,
) -> bool:
    return (
        learn_enabled
        and has_memory_agent
        and bool(state.findings)
        and state.schema is not None
    )
