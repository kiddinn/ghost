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
"""The agentic sub-question runner (Step 6b).

One ``dspy.ReAct`` worker per sub-question, with tools over the
``SearchBackend`` contract. The worker records findings as it goes;
the harness settles each finding's basis (``evidence.settle_basis``),
merges them into the sub-question's ``SubQuestionFinding`` and
resolves the hypothesis. Drop-in for ``SubQuestionRunner``: same
``run(state, sub_q, fields_json)``.
"""

from __future__ import annotations

import dataclasses
import logging
import threading
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from ghost_investigator import entity_extraction
from ghost_investigator import evidence
from ghost_investigator import llm_runtime
from ghost_investigator import untrusted
from ghost_investigator import usage
from ghost_investigator.agentic import toolbox
from ghost_investigator.anti_forensics import apply_tampering_gate
from ghost_investigator.config import build_lm
from ghost_investigator.sigs.common_models import (
    DataGapReason,
    EvidenceBasis,
    FindingStatus,
)
from ghost_investigator.sigs.validation import SubQuestionFinding

if TYPE_CHECKING:
    from ghost_investigator.backends.base import SearchBackend
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.graph.state import GraphState
    from ghost_investigator.sigs.decomposition import SubQuestion

logger = logging.getLogger(__name__)

WORKER_AGENT = 'sub_question_worker'
_MAX_CITED = 8
_MAX_SUMMARY = 3000
_MAX_KNOWN_FINDINGS = 12
_MAX_SCHEMA_CHARS = 12_000
# Settlement turn (6d): its own small budget.
_SETTLE_EVENTS = 20
_SETTLE_QUERIES = 12
_SETTLE_MAX_TOKENS = 1024
# Strongest basis first; the merged finding takes the strongest.
_BASIS_RANK = {
    EvidenceBasis.OBSERVED: 3,
    EvidenceBasis.ABSENT_IN_COVERED_SOURCE: 2,
    EvidenceBasis.INFERRED: 1,
    EvidenceBasis.NOT_TESTED: 0,
}


class InvestigateSubQuestion(llm_runtime.PromptSpec):
    """Answer one sub-question of a forensic investigation with tools.

    Work like an analyst: search, read what came back, refine. Rules:
    - Write queries in the datastore dialect described in
      dialect_reference, using only fields from sketch_schema.
    - Call record_finding as soon as you establish something, citing
      the refs of the events that show it (copied from search
      results). Record again if later searches change the picture.
    - basis=observed only with cited events. Aggregates and reasoning
      are basis=inferred. Separate direct observed_facts from
      inferred_claims and attach caveats when memory dumps, raw file
      contents or decrypted network payloads are unavailable.
    - Never infer application protocol from port number alone (port
      443 is not HTTPS unless network:tls or app_proto confirms a
      TLS handshake; otherwise report TCP/443 and T1095/T1571).
    - Never quote plaintext commands or archive contents from
      encrypted/opaque C2 traffic as observed facts; label timing or
      size correlations explicitly as inferred.
    - Never extrapolate sets with "etc." — run aggregate(count_by)
      to report the exact distinct values.
    - On NTFS, same-volume moves preserve $SI timestamps: check USN
      rename, .partial and Downloads records before claiming a file
      was originally downloaded directly into System32/Windows.
    - Set stance against the hypothesis as worded: events can refute
      it, and absence can support a hypothesis that something did
      not happen.
    - Before saying something did not happen, name the data types that
      would have recorded it (a download needs browser or proxy data,
      not process logs), call coverage() on them, and pass them as
      absent_data_types. Only if all are present use status=negative
      with basis=absent_in_covered_source; if any is missing the
      question is a collection gap: status=insufficient_data.
    - Check prior_queries before searching, to reuse what other
      workers found or ruled out.
    - Stay on this sub-question; use note_lead for other leads.
    - When done, reply with a concise one-line summary.
    """

    dialect_reference: str = llm_runtime.InputField(
        desc='How to write queries for this datastore.')
    sketch_schema: str = llm_runtime.InputField(
        desc='Fields, data types and time range of the sketch.')
    investigation_question: str = llm_runtime.InputField()
    sub_question: str = llm_runtime.InputField()
    hypothesis: str = llm_runtime.InputField(
        desc='What this sub-question tests.')
    known_findings: str = llm_runtime.InputField(
        desc='Earlier findings by id; cite ids in derived_from.')
    case_context: str = llm_runtime.InputField(
        desc='Analyst tasking and time anchors, if any.')
    summary: str = llm_runtime.OutputField(
        desc='One line: what you found.')


class SettleSubQuestion(llm_runtime.PromptSpec):
    """Settle a sub-question whose worker stopped before recording.

    The worker ran out of budget (or failed) before it recorded a
    finding. Using only the events and query results below, state
    what was established. Cite events by their [collection/id] ref.
    Claim "observed" only for what a cited event shows; say
    "not_tested" when the events do not bear on the sub-question.
    """

    sub_question: str = llm_runtime.InputField()
    hypothesis: str = llm_runtime.InputField()
    events: str = llm_runtime.InputField(
        desc='Events the worker retrieved, one quoted field each.')
    queries: str = llm_runtime.InputField(
        desc='Queries the worker ran, with hit counts, and the '
             'coverage it checked.')
    worker_note: str = llm_runtime.InputField(
        desc='The worker\'s last summary, if any.')
    status: str = llm_runtime.OutputField(
        desc='answered, partial, negative, unanswered or '
             'insufficient_data.')
    basis: str = llm_runtime.OutputField(
        desc='observed, inferred, absent_in_covered_source or '
             'not_tested.')
    summary: str = llm_runtime.OutputField(desc='What was established.')
    stance: str = llm_runtime.OutputField(
        desc='supports, refutes or unclear: how the events bear on '
             'the hypothesis as worded.')
    cited_events: list[str] = llm_runtime.OutputField(
        desc='collection/id refs of the events the summary rests on.')
    absent_data_types: list[str] = llm_runtime.OutputField(
        desc='For an absence: the data types that would have recorded '
             'the event. Empty otherwise.')


def _worker_lm(config: 'InvestigatorConfig') -> llm_runtime.LLMClient:
    """The worker's LM, caching the growing conversation history.

    Each tool-calling turn re-sends the previous turn's prompt plus one
    exchange, so a breakpoint at the end of the history makes the
    next turn a cache read. Providers without breakpoints fall back
    to their automatic tier.
    """
    models = config.agent_models
    lm = build_lm(
        models.get(WORKER_AGENT) or models.get('query_expert')
        or config.default_model,
    )
    return lm.copy(prompt_cache=True)


def known_findings_text(
    findings: list[SubQuestionFinding],
    parents: list[str] = (),
) -> str:
    """Compact, marked list of earlier findings.

    The findings a follow-up derives from come first, then the most
    recent ones, up to ``_MAX_KNOWN_FINDINGS`` in total.
    """
    if not findings:
        return '(none yet)'
    wanted = set(parents or ())
    chosen = [f for f in findings if f.finding_id in wanted]
    rest = [f for f in findings if f.finding_id not in wanted]
    room = max(_MAX_KNOWN_FINDINGS - len(chosen), 0)
    chosen = chosen[:_MAX_KNOWN_FINDINGS] + (rest[-room:] if room else [])
    lines = []
    for finding in chosen:
        lines.append('{0:s} [{1:s}/{2:s}] {3:s}\n{4:s}'.format(
            finding.finding_id or '?', finding.status.value,
            finding.basis.value, finding.sub_question[:160],
            untrusted.mark(untrusted.unmark(
                finding.evidence_summary)[:300]),
        ))
    return '\n'.join(lines)


def primary_finding(
    recorded: list[toolbox.RecordedFinding],
) -> toolbox.RecordedFinding | None:
    """The recorded finding with the strongest basis (latest wins)."""
    if not recorded:
        return None
    return max(
        enumerate(recorded),
        key=lambda item: (_BASIS_RANK[item[1].basis], item[0]),
    )[1]


def merge_findings(
    sub_question: str,
    recorded: list[toolbox.RecordedFinding],
    fallback_summary: str,
) -> tuple[FindingStatus, EvidenceBasis, str, list, list[str]]:
    """Fold the worker's findings into one per sub-question.

    The strongest basis wins (latest among equals); cited lines and
    ``derived_from`` are unioned.

    Returns:
        ``(status, basis, summary, lines, derived_from)``.
    """
    del sub_question
    if not recorded:
        return (
            FindingStatus.UNANSWERED, EvidenceBasis.NOT_TESTED,
            fallback_summary or 'The worker recorded no finding.', [], [],
        )
    primary = primary_finding(recorded)
    lines, seen = [], set()
    for item in [primary, *recorded]:
        for line in item.evidence:
            if line.ref_key not in seen:
                seen.add(line.ref_key)
                lines.append(line)
    derived = list(dict.fromkeys(
        d for item in recorded for d in item.derived_from))
    summaries = [primary.summary] + [
        r.summary for r in recorded
        if r is not primary and r.summary and r.summary != primary.summary
    ]
    return (
        primary.status, primary.basis, '\n'.join(summaries), lines[:_MAX_CITED],
        derived,
    )


def _collect_epistemic_details(
    recorded: list[toolbox.RecordedFinding],
) -> tuple[list[str], list[str], list[str]]:
    """Deduplicate ``observed_facts``, ``inferred_claims``, and ``caveats``."""
    observed = list(dict.fromkeys(
        item for rec in recorded for item in (rec.observed_facts or ())
        if item
    ))
    inferred = list(dict.fromkeys(
        item for rec in recorded for item in (rec.inferred_claims or ())
        if item
    ))
    caveats = list(dict.fromkeys(
        item for rec in recorded for item in (rec.caveats or ())
        if item
    ))
    return observed, inferred, caveats


@dataclasses.dataclass
class WorkerOutcome:
    """Thread-safe result of ``AgenticSubQuestionRunner.execute``."""

    finding: SubQuestionFinding
    box: toolbox.WorkerToolbox
    termination: str
    tokens: int


class AgenticSubQuestionRunner:
    """Runs one tool-using worker per sub-question.

    Args:
        backend: The run's ``SearchBackend``.
        config: Investigator configuration.
        template_library: ``QueryTemplateLibrary`` or None.
        evaluate_hypothesis_module: For ``resolve_hypothesis``.
        audit_logger: ``(event, agent, inputs, outputs)`` callback.
        notify_fn: Progress callback.
        fields_builder: ``schema -> fields JSON`` used when the state
            carries no pre-serialised fields (``QueryExpert``'s).
        lm: Override the worker's LM (tests).
        react_factory: Builds the ReAct module (tests).
    """

    def __init__(
        self,
        backend: 'SearchBackend',
        config: 'InvestigatorConfig',
        template_library: Any = None,
        evaluate_hypothesis_module: Any = None,
        audit_logger: Callable | None = None,
        notify_fn: Callable | None = None,
        fields_builder: Callable | None = None,
        lm: llm_runtime.LLMClient | None = None,
        react_factory: Callable | None = None,
    ):
        self._backend = backend
        self._config = config
        self._templates = template_library
        self._evaluate_hypothesis = evaluate_hypothesis_module
        self._audit = audit_logger or (lambda *args, **kwargs: None)
        self._notify = notify_fn or (lambda *args, **kwargs: None)
        self._lm = lm
        self._fields_builder = fields_builder
        # The investigation's query log (6e). One runner per run.
        self._run_log: list[dict] = []
        self._run_log_lock = threading.Lock()
        self._react_factory = react_factory or self._default_react

    @property
    def backend(self) -> 'SearchBackend':
        """The run's search backend."""
        return self._backend

    def _default_react(self, tools: list[Callable]) -> Callable:
        max_turns = self._config.investigation.worker_max_turns

        def _run(**inputs: Any) -> llm_runtime.ToolLoopResult:
            return llm_runtime.run_tool_loop(
                instructions=InvestigateSubQuestion.instructions,
                inputs=inputs,
                tools=tools,
                max_turns=max_turns,
                parallel_tool_calls=True,
            )

        return _run

    def _settle(
        self,
        box: toolbox.WorkerToolbox,
        sub_q: 'SubQuestion',
        summary: str,
        lm: llm_runtime.LLMClient,
    ) -> bool:
        """Run the settlement turn when the worker recorded nothing.

        One bounded call over the events the worker saw; its answer
        goes through ``record_finding``, so the evidence rules apply.
        A failure here keeps the uncited fallback finding.

        Returns:
            Whether a finding was recorded.
        """
        if box.findings or not (box.rows or box.query_log):
            return False
        lines = evidence.lines_from_rows(
            list(box.rows.items())[-_SETTLE_EVENTS:],
            limit=_SETTLE_EVENTS,
        )
        queries = '\n'.join(
            '{0:s} -> {1} hits'.format(
                str(entry.get('query', ''))[:200], entry.get('hits'))
            for entry in box.query_log[-_SETTLE_QUERIES:]
        )
        coverage = '\n'.join(
            'coverage {0:s}: {1:s}'.format(
                d, 'present' if cov.present else 'NOT COLLECTED')
            for d, cov in box.coverage_seen.items()
        )
        queries = '\n'.join(p for p in (queries, coverage) if p)
        settle = llm_runtime.StructuredCaller(
            SettleSubQuestion, name='SettleSubQuestion',
        )
        try:
            with llm_runtime.use_lm(lm.copy(max_tokens=_SETTLE_MAX_TOKENS)):
                result = settle(
                    sub_question=sub_q.question,
                    hypothesis=sub_q.hypothesis,
                    events=evidence.format_lines(lines) or '(none)',
                    queries=untrusted.mark(queries) if queries else '(none)',
                    worker_note=summary or '(none)',
                )
            claim = {
                'status': str(result.status), 'basis': str(result.basis),
                'summary': str(result.summary),
                'cited_events': list(result.cited_events or []),
                'stance': str(getattr(result, 'stance', 'unclear')),
                'absent_data_types': list(
                    getattr(result, 'absent_data_types', None) or []),
            }
            box.record_finding(**claim)
            if not box.findings:
                # A refused absence (no re-check is possible now):
                # the second call records it with the settled basis.
                box.record_finding(**claim)
        except Exception as exception:  # pylint: disable=broad-except
            # Settlement boundary: never lose the fallback finding.
            logger.warning('Settlement failed on %r: %s',
                           sub_q.question[:80], exception)
        return bool(box.findings)

    def _caps(self) -> toolbox.Caps:
        inv = self._config.investigation
        return toolbox.Caps(
            max_queries=inv.worker_max_queries,
            max_tokens=inv.worker_max_tokens,
            rows_per_search=inv.worker_rows_per_search,
        )

    def execute(
        self,
        state: 'GraphState',
        sub_q: 'SubQuestion',
        fields_json: str = '',
    ) -> WorkerOutcome:
        """Run the worker for ``sub_q`` without mutating ``state``.

        Safe to invoke concurrently across worker threads; call
        :meth:`commit` on the main thread to fold the outcome into
        ``state`` in deterministic order.
        """
        logger.info('Investigating (agentic): %r', sub_q.question)
        schema = state.schema
        if not fields_json and schema is not None and self._fields_builder:
            fields_json = self._fields_builder(schema)
        all_known: list[str] = []
        known_fn = getattr(self._backend, 'known_fields', None)
        if callable(known_fn):
            try:
                all_known = list(known_fn() or [])
            except Exception:  # pylint: disable=broad-except
                all_known = []
        box = toolbox.WorkerToolbox(
            self._backend, state.ref_ledger,
            schema_fields=[
                f.name for f in (getattr(schema, 'key_fields', None) or [])
            ] + _field_names(fields_json) + all_known,
            template_library=self._templates,
            schema_data_types=list(getattr(schema, 'data_sources', None)
                                   or []),
            caps=self._caps(),
            run_log=self._run_log,
            run_log_lock=self._run_log_lock,
            sub_question=sub_q.question,
        )
        worker = self._react_factory(box.tools())
        case = getattr(state, 'case_context', None)
        inputs = {
            'dialect_reference': self._backend.dialect.reference(),
            'sketch_schema': schema_text(schema, fields_json),
            'investigation_question': state.question,
            'sub_question': sub_q.question,
            'hypothesis': sub_q.hypothesis or '',
            'known_findings': known_findings_text(
                state.findings, getattr(sub_q, 'derived_from', [])),
            'case_context': (
                case.anchors_prompt() if case is not None
                and hasattr(case, 'anchors_prompt') else ''),
        }
        self._notify('query_crafting_start', {})
        summary = ''
        termination = 'error'
        lm = self._lm or _worker_lm(self._config)
        with usage.module_call('sub_question_worker'):
            try:
                with llm_runtime.use_lm(lm):
                    prediction = worker(**inputs)
                summary = str(getattr(prediction, 'summary', '') or '')
                termination = str(getattr(
                    prediction, 'termination_reason', 'submit'))
            except Exception as exception:  # pylint: disable=broad-except
                # Worker boundary: keep what was recorded so far.
                logger.warning('Agentic worker failed on %r: %s',
                               sub_q.question[:80], exception)
                summary = 'Worker stopped early: {0:s}'.format(
                    type(exception).__name__)
            if self._settle(box, sub_q, summary, lm):
                termination = 'settled_' + termination
            tokens = usage.open_call_tokens()
        finding = self._build_finding(state, sub_q, box, summary)
        finding = apply_tampering_gate(
            finding, state, self._config.anti_forensics,
        )
        return WorkerOutcome(
            finding=finding, box=box, termination=termination, tokens=tokens,
        )

    def commit(
        self,
        state: 'GraphState',
        sub_q: 'SubQuestion',
        outcome: WorkerOutcome,
    ) -> SubQuestionFinding:
        """Fold a completed ``WorkerOutcome`` into ``state`` (main thread)."""
        finding = outcome.finding
        box = outcome.box
        for entry in box.query_log:
            state.record_query({
                'sub_question': sub_q.question,
                'query_type': entry.get('agg') or 'search',
                'rationale': entry.get('query', '')[:200],
            })
        state.add_finding(finding)
        new_entities = entity_extraction.populate_identity_from_finding(
            state, len(state.findings) - 1,
        )
        if new_entities:
            logger.debug('Identity map: %d new entity(ies) from %r.',
                         new_entities, sub_q.question[:60])
        self._audit(
            'agentic_worker', 'sub_question_worker',
            {'sub_question': sub_q.question[:100]},
            {
                'termination': outcome.termination,
                'queries': box.queries,
                'tokens': outcome.tokens,
                'recorded_findings': len(box.findings),
                'status': finding.status.value,
                'basis': finding.basis.value,
                'claimed_bases': [f.claimed_basis.value
                                  for f in box.findings],
                'cited_events': len(finding.evidence),
                'leads': len(box.leads),
            },
        )
        self._resolve_hypothesis(state, sub_q, finding)
        return finding

    def run(
        self,
        state: 'GraphState',
        sub_q: 'SubQuestion',
        fields_json: str = '',
    ) -> None:
        """Investigate ``sub_q`` and append its finding to ``state``."""
        outcome = self.execute(state, sub_q, fields_json)
        self.commit(state, sub_q, outcome)

    def _build_finding(
        self,
        state: 'GraphState',
        sub_q: 'SubQuestion',
        box: toolbox.WorkerToolbox,
        summary: str,
    ) -> SubQuestionFinding:
        status, basis, text, lines, derived = merge_findings(
            sub_q.question, box.findings, summary,
        )
        observed_facts, inferred_claims, caveats = _collect_epistemic_details(
            box.findings,
        )
        known = {f.finding_id for f in state.findings}
        derived = [
            d for d in dict.fromkeys(
                [*getattr(sub_q, 'derived_from', []), *derived])
            if d in known
        ]
        parts = [text]
        credits = _template_credits(box)
        if credits:
            parts.insert(0, '\n'.join(credits))
        if lines:
            parts.append('Cited events:\n' + evidence.format_lines(lines))
        if box.leads:
            parts.append('Leads for follow-up:\n' + untrusted.mark('\n'.join(
                '{0:s}: {1:s}'.format(l.entity, l.why) for l in box.leads)))
        absent = [
            d for d, cov in box.coverage_seen.items() if not cov.present
        ]
        gap_notes = ''
        gap_reason = DataGapReason.UNSPECIFIED
        if status == FindingStatus.INSUFFICIENT_DATA:
            gap_reason = DataGapReason.MISSING_DATA_TYPE
            gap_notes = (
                'Absent data types: {0:s}'.format(', '.join(absent))
                if absent else 'The worker found no source to answer this.'
            )
        return SubQuestionFinding(
            sub_question=sub_q.question,
            status=status,
            basis=basis,
            evidence=lines,
            derived_from=derived,
            stance=getattr(primary_finding(box.findings), 'stance', None),
            observed_facts=observed_facts,
            inferred_claims=inferred_claims,
            caveats=caveats,
            evidence_summary='\n\n'.join(p for p in parts if p)[
                :_MAX_SUMMARY],
            confidence=evidence.confidence_for_basis(basis, len(lines)),
            confidence_explanation='Basis {0:s} with {1:d} cited '
            'event(s).'.format(basis.value, len(lines)),
            attempted_queries=[
                '{0:s} ({1:s})'.format(
                    e.get('query', '')[:160],
                    'error' if e.get('hits', 0) < 0
                    else '{0} hits'.format(e.get('hits', 0)))
                for e in box.query_log
            ][:20],
            data_gap_notes=gap_notes,
            data_gap_reason=gap_reason,
        )

    def _resolve_hypothesis(
        self,
        state: 'GraphState',
        sub_q: 'SubQuestion',
        finding: SubQuestionFinding,
    ) -> None:
        if self._evaluate_hypothesis is None:
            return
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.hypothesis_tracker import (
            resolve_hypothesis,
        )
        resolved = resolve_hypothesis(
            state, sub_q, finding, self._evaluate_hypothesis, self._config,
        )
        if resolved is not None:
            self._audit(
                'hypothesis_resolved', 'orchestrator',
                {'sub_question': sub_q.question[:100]},
                {'outcome': resolved.outcome.value,
                 'confidence': resolved.confidence,
                 'basis': finding.basis.value},
            )


def schema_text(schema: Any, fields_json: str) -> str:
    """Sketch overview plus field context, size-capped."""
    head = ''
    if schema is not None:
        head = 'Events: {0}. Time range: {1} to {2}.\nData types: {3}\n'.format(
            getattr(schema, 'total_events', '?'),
            getattr(schema, 'time_range_start', None) or '?',
            getattr(schema, 'time_range_end', None) or '?',
            ', '.join(getattr(schema, 'data_sources', None) or []) or '?',
        )
    return (head + (fields_json or ''))[:_MAX_SCHEMA_CHARS]


def _field_names(fields_json: str) -> list[str]:
    # pylint: disable-next=import-outside-toplevel
    import json
    try:
        data = json.loads(fields_json or '[]')
    except ValueError:
        return []
    items = data.get('fields', data) if isinstance(data, dict) else data
    return [
        str(i.get('name')) for i in items
        if isinstance(i, dict) and i.get('name')
    ] if isinstance(items, list) else []


def _template_credits(box: toolbox.WorkerToolbox) -> list[str]:
    """DRL attribution for recalled templates whose query was run."""
    run = {e.get('query', '').strip() for e in box.query_log}
    credits = []
    for template in box.recalled_templates:
        attribution = getattr(template, 'attribution', '')
        try:
            query = template.query_string.strip()
        except (AttributeError, ValueError, TypeError):
            continue
        if attribution and query in run and attribution not in credits:
            credits.append(attribution)
    return credits


CITED_TAG = 'ai-inv-evidence'


def tag_cited_evidence(
    findings: list[SubQuestionFinding],
    backend: 'SearchBackend',
    grounded: set[str] | None,
) -> int:
    """Tag the events that observed, grounded findings cite (6h).

    Only cited events are tagged, never every hit of a query.

    Args:
        findings: The investigation's findings.
        backend: Where the events live.
        grounded: Sub-questions the verifier grounded, or None when
            verification did not run (then every observed finding
            counts).

    Returns:
        Number of events tagged.
    """
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.backends.base import EventRef
    tagged = 0
    for finding in findings:
        if finding.basis != EvidenceBasis.OBSERVED or not finding.evidence:
            continue
        if grounded is not None and finding.sub_question not in grounded:
            continue
        refs = list(dict.fromkeys(
            EventRef(l.collection, l.event_id) for l in finding.evidence))
        tags = [CITED_TAG]
        if finding.finding_id:
            tags.append('ai-inv-{0:s}'.format(finding.finding_id.lower()))
        try:
            backend.tag_events(refs, tags)
        except Exception as exception:  # pylint: disable=broad-except
            # Tagging is best effort; the report still cites the refs.
            logger.warning('Tagging cited events of %s failed: %s',
                           finding.finding_id, exception)
            continue
        tagged += len(refs)
    return tagged
