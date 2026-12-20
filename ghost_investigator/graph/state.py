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
"""GraphState (Pydantic) and RunContext (dataclass) for the graph orchestrator.

``GraphState`` is the single source of truth for an investigation in
flight. Every graph node reads from and returns partial updates to it.
``RunContext`` is injected at run start (agents, tools, callbacks) and
never mutated by nodes.

The schema mirrors :class:`ghost_investigator.state.InvestigationState`
field-for-field, plus the control variables that were locals in the
legacy ``run()`` loop, plus the OpenRelik reservations that Step 10
will populate. ``GraphState`` round-trips with
:meth:`InvestigationState.to_checkpoint_dict` (state.py:402) so Step 7's
checkpoint migration adapter can bridge legacy ``checkpoint.json``
files into the framework-native checkpointer without losing fields.
"""

from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import TYPE_CHECKING, Any, Callable

import pydantic

from ghost_investigator.evidence import RefLedger
from ghost_investigator.identity import canonicalize
from ghost_investigator.usage import InvestigationUsage
from ghost_investigator.sigs.assessment import (
    Contradiction,
    ContradictionCategory,
    Hypothesis,
    HypothesisOutcome,
    InvestigationAssessment,
    IterationSummary,
)
from ghost_investigator.sigs.common_models import (
    EntityRef,
)
from ghost_investigator.sigs.data_requirements import (
    DataGap,
    DataRequirement,
)
from ghost_investigator.sigs.decomposition import (
    InvestigationPlan,
    SubQuestion,
)
from ghost_investigator.sigs.query import (
    SchemaSummary,
)
from ghost_investigator.sigs.report import (
    InvestigationReport,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
    TamperingSignal,
)
from ghost_investigator.sigs.verification import (
    VerificationOutcome,
)

from ghost_investigator.tools.openrelik_tools import (
    DeferredAnalysisRequest,
    OpenRelikArtifact,
    OpenRelikCapability,
)

if TYPE_CHECKING:
    from ghost_investigator.audit import AuditLogger
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.module_factory import ModuleFactory
    from ghost_investigator.tools.openrelik_tools import (
        OpenRelikTools,
    )
    from ghost_investigator.tools.pandas_tools import PandasTools
    from ghost_investigator.backends.opensearch.tools import (
        TimesketchTools,
    )


# v12 adds ``usage``; v11 checkpoints load with empty usage.
_GRAPH_CHECKPOINT_SCHEMA_VERSION = 13


HumanQueryFn = Callable[[str, 'list[str] | None'], str]
NotifyFn = Callable[[str, dict], None]


class GraphState(pydantic.BaseModel):
    """State carried across graph nodes.

    Mirrors :class:`InvestigationState` (state.py:90) one-for-one,
    plus control fields that were locals in the legacy ``run()``
    method (so each node is a pure function of state), plus
    OpenRelik reservations that stay default-empty in Steps 1-9 and
    are populated by Step 10.

    All nested types (``Hypothesis``, ``EntityRef``, ``SubQuestion``,
    ...) are Pydantic v2 models from
    ``ghost_investigator.signatures``, so ``model_dump()`` /
    ``model_validate()`` give clean serialisation without manual
    handling per field.

    The ``schema`` field shadows ``BaseModel.schema()`` (deprecated
    in Pydantic v2 in favour of ``model_json_schema()``). Pydantic
    emits a one-time UserWarning at class-definition time. Field-name
    parity with ``InvestigationState.schema`` matters more than
    avoiding a shadow on a deprecated method we never call, so we
    accept the warning.
    """

    model_config = pydantic.ConfigDict(arbitrary_types_allowed=True)

    # Event refs searches returned in this run (not checkpointed:
    # after a resume, earlier findings keep their settled basis and
    # new citations must come from new searches).
    _ref_ledger: RefLedger = pydantic.PrivateAttr(
        default_factory=RefLedger,
    )

    question: str
    sketch_id: int

    schema: SchemaSummary | None = None
    plan: InvestigationPlan | None = None
    findings: list[SubQuestionFinding] = pydantic.Field(
        default_factory=list,
    )
    queries_executed: list[dict] = pydantic.Field(
        default_factory=list,
    )
    iteration: int = 0
    is_complete: bool = False
    final_assessment: InvestigationAssessment | None = None
    platform_context_cache: dict[str, str] = pydantic.Field(
        default_factory=dict,
    )
    correlation_narrative: str = ''
    last_correlation_finding_count: int = 0
    entities_discovered: list[EntityRef] = pydantic.Field(
        default_factory=list,
    )
    # Analyst case tasking (analyst_methodology_v1 Step 4); seeds
    # entities_discovered and biases decomposition. Excluded from
    # serialisation -- it is intake-time input, re-supplied on
    # resume. Typed Any to keep this module dependency-light.
    case_context: Any = pydantic.Field(
        default=None, exclude=True,
    )
    analyst_guidance: list[dict] = pydantic.Field(
        default_factory=list,
    )
    analyst_guidance_summary: str = ''
    hypotheses: list[Hypothesis] = pydantic.Field(
        default_factory=list,
    )
    tactic_ids: list[str] = pydantic.Field(default_factory=list)
    contradictions: list[Contradiction] = pydantic.Field(
        default_factory=list,
    )
    contradiction_resolution_spent: int = 0
    tampering_signals: list[TamperingSignal] = pydantic.Field(
        default_factory=list,
    )
    iteration_summaries: list[IterationSummary] = pydantic.Field(
        default_factory=list,
    )
    verification_rounds: list[VerificationOutcome] = pydantic.Field(
        default_factory=list,
    )
    iteration_substantive_counts: list[int] = pydantic.Field(
        default_factory=list,
    )
    usage: InvestigationUsage = pydantic.Field(
        default_factory=InvestigationUsage,
    )

    pending: list[SubQuestion] = pydantic.Field(default_factory=list)
    all_asked_questions: list[str] = pydantic.Field(
        default_factory=list,
    )
    fields_json: str = ''
    fast_path_taken: bool = False
    verification_round: int = 0
    verifier_demoted_count: int = 0
    analyst_consulted_in_verify: bool = False
    pending_hitl: dict | None = None
    resumed_from_checkpoint: bool = False
    report: InvestigationReport | None = None
    # Capped at 1 by ``should_re_fire_verify``: when
    # ``attach_openrelik_artifacts`` clears pending_analysis on a
    # previously verifier-skipped finding, the verifier re-fires
    # exactly once. Bumped each time the re-fire actually runs.
    verify_re_fire_count: int = 0
    # v4 Phase 9.8 budget counters for the Phase 8 extraction step.
    # ``extraction_calls_used`` counts each ExtractFromArtefact
    # LLM call (incremented before the call so a crashed call still
    # counts against the budget). ``extraction_seconds_used`` tracks
    # wall-clock time spent inside extraction.
    extraction_calls_used: int = 0
    extraction_seconds_used: float = 0.0

    # OpenRelik fields (Step 10+): ``openrelik_capabilities``,
    # ``openrelik_artifacts``, and ``deferred_openrelik_requests`` are
    # stdlib dataclasses round-tripped via ``dataclasses.asdict`` /
    # ``OpenRelikCapability(**d)``; ``data_requirements`` / ``data_gaps``
    # are Pydantic models. ``openrelik_jobs`` stays untyped because the
    # shape is small, heterogeneous, and not worth modelling yet.
    openrelik_capabilities: tuple[OpenRelikCapability, ...] = (
        pydantic.Field(default_factory=tuple)
    )
    data_requirements: list[DataRequirement] = pydantic.Field(
        default_factory=list,
    )
    data_gaps: list[DataGap] = pydantic.Field(default_factory=list)
    openrelik_jobs: list[dict] = pydantic.Field(default_factory=list)
    openrelik_artifacts: list[OpenRelikArtifact] = pydantic.Field(
        default_factory=list,
    )
    deferred_openrelik_requests: list[DeferredAnalysisRequest] = (
        pydantic.Field(default_factory=list)
    )

    @property
    def ref_ledger(self) -> RefLedger:
        """Event refs returned by searches in this run."""
        return self._ref_ledger

    def add_finding(
        self, finding: SubQuestionFinding,
    ) -> None:
        """Append a finding, assigning its ``finding_id``."""
        if not finding.finding_id:
            finding.finding_id = 'F{0:d}'.format(len(self.findings) + 1)
        self.findings.append(finding)

    def replace_finding(
        self,
        index: int,
        finding: SubQuestionFinding,
    ) -> None:
        """Replace an existing finding at ``index``.

        Used by the verifier remediation loop so a re-run of
        a flagged sub-question overwrites the original finding
        instead of appending a parallel one.
        """
        if not 0 <= index < len(self.findings):
            raise IndexError(
                'replace_finding index {0:d} out of range '
                '(have {1:d} findings).'.format(
                    index, len(self.findings),
                ),
            )
        finding.finding_id = self.findings[index].finding_id
        self.findings[index] = finding

    def record_query(self, query: dict) -> None:
        """Record an executed query."""
        self.queries_executed.append(query)

    def advance_iteration(self) -> None:
        """Increment the iteration counter."""
        self.iteration += 1

    def mark_complete(
        self,
        assessment: InvestigationAssessment,
    ) -> None:
        """Mark the investigation as complete."""
        self.final_assessment = assessment
        self.is_complete = assessment.is_complete

    def set_schema(
        self, schema: SchemaSummary,
    ) -> None:
        """Set the schema summary."""
        self.schema = schema

    def set_plan(
        self,
        plan: InvestigationPlan,
        tactic_ids: 'list[str] | None' = None,
    ) -> None:
        """Set the investigation plan."""
        self.plan = plan
        if tactic_ids is not None:
            self.tactic_ids = tactic_ids

    def set_hypotheses(
        self, hypotheses: list[Hypothesis],
    ) -> None:
        """Replace the hypothesis list."""
        self.hypotheses = hypotheses

    @property
    def overall_outcome(
        self,
    ) -> 'tuple[HypothesisOutcome, float]':
        """Aggregate outcome + confidence across all hypotheses.

        Delegates to ``hypothesis_tracker.aggregate_outcome``.
        """
        from ghost_investigator.hypothesis_tracker import (
            aggregate_outcome,
        )
        return aggregate_outcome(self.hypotheses)

    @property
    def overall_confidence(self) -> float:
        """Aggregate confidence across all hypotheses (0.0-1.0)."""
        return self.overall_outcome[1]

    @property
    def hypothesis_coverage_complete(self) -> bool:
        """True iff every hypothesis has resolved past OPEN."""
        from ghost_investigator.hypothesis_tracker import (
            coverage_complete,
        )
        return coverage_complete(self.hypotheses)

    def record_analyst_guidance(
        self,
        guidance: list[dict],
        summary: str,
    ) -> None:
        """Update analyst guidance and its summary."""
        self.analyst_guidance = guidance
        self.analyst_guidance_summary = summary

    def set_correlation(
        self,
        narrative: str,
        finding_count: int,
    ) -> None:
        """Update the correlation narrative."""
        self.correlation_narrative = narrative
        self.last_correlation_finding_count = finding_count

    def set_entities(
        self,
        entities: (
            'list[EntityRef] | list[tuple[str, str]]'
        ),
    ) -> None:
        """Replace the discovered entities list.

        Accepts either a list of ``EntityRef`` or legacy
        ``(entity_type, value)`` tuples; tuples are
        canonicalised via ``identity.canonicalize``.
        """
        refs: list[EntityRef] = []
        seen: set[tuple[str, str]] = set()
        for entry in entities or []:
            if isinstance(entry, EntityRef):
                ref = entry
            else:
                etype, value = entry
                canonical = canonicalize(etype, value)
                if not canonical:
                    continue
                ref = EntityRef(
                    entity_type=etype,
                    canonical=canonical,
                    raw=value,
                )
            key = (ref.entity_type, ref.canonical)
            if key in seen:
                continue
            seen.add(key)
            refs.append(ref)
        self.entities_discovered = refs

    def add_contradictions(
        self, pairs: list[Contradiction],
    ) -> None:
        """Append contradictions detected this iteration.

        Duplicates (same (a, b, detector) triple) are skipped so
        a detector that fires again on a carry-forward pair does
        not double-count.
        """
        if not pairs:
            return
        existing = {
            (c.finding_a_index, c.finding_b_index, c.detector)
            for c in self.contradictions
        }
        for pair in pairs:
            key = (
                pair.finding_a_index,
                pair.finding_b_index,
                pair.detector,
            )
            if key in existing:
                continue
            existing.add(key)
            self.contradictions.append(pair)

    def open_anomalies(self) -> list[Contradiction]:
        """Return unresolved ``GENUINE_ANOMALY`` contradictions."""
        return [
            c for c in self.contradictions
            if c.category
            == ContradictionCategory.GENUINE_ANOMALY
        ]

    def add_iteration_summary(
        self, summary: IterationSummary,
    ) -> None:
        """Append a compaction snapshot for past iterations."""
        self.iteration_summaries.append(summary)

    def record_verification(
        self, outcome: VerificationOutcome,
    ) -> None:
        """Append a completed verification round."""
        self.verification_rounds.append(outcome)

    def add_tampering_signals(
        self, signals: list[TamperingSignal],
    ) -> None:
        """Append anti-forensics signals from the one-shot scan.

        Duplicates (same kind + evidence_summary) are skipped so a
        scanner re-run on a resumed checkpoint doesn't double-count.
        """
        if not signals:
            return
        existing = {
            (s.kind, s.evidence_summary)
            for s in self.tampering_signals
        }
        for signal in signals:
            key = (signal.kind, signal.evidence_summary)
            if key in existing:
                continue
            existing.add(key)
            self.tampering_signals.append(signal)

    def signals_for_scope(
        self,
        host: 'str | None',
        user_canonical: 'str | None',
        time_range_start: 'str | None',
        time_range_end: 'str | None',
    ) -> list[TamperingSignal]:
        """Return signals whose scope overlaps the query window.

        A signal matches when its host is None (sketch-wide) or
        equals the query host; its user_canonical is None or
        equals the query user; and its time range overlaps the
        query time range. ``None`` for any query parameter widens
        the match to "any".
        """
        matched: list[TamperingSignal] = []
        for signal in self.tampering_signals:
            if (
                signal.host is not None
                and host is not None
                and signal.host != host
            ):
                continue
            if (
                signal.user_canonical is not None
                and user_canonical is not None
                and signal.user_canonical != user_canonical
            ):
                continue
            if (
                signal.time_range_end is not None
                and time_range_start is not None
                and signal.time_range_end < time_range_start
            ):
                continue
            if (
                signal.time_range_start is not None
                and time_range_end is not None
                and signal.time_range_start > time_range_end
            ):
                continue
            matched.append(signal)
        return matched

    @classmethod
    def from_investigation_state(
        cls, state: 'GraphState',
    ) -> 'GraphState':
        """Build a ``GraphState`` from an in-memory ``InvestigationState``.

        Used by Step 7's checkpoint migration adapter: a legacy
        ``checkpoint.json`` is rehydrated by
        :meth:`InvestigationState.from_checkpoint_dict` (which runs
        the v1 → v10 migration chain) and then bridged here. The
        new control + OpenRelik fields are left at their defaults.
        """
        return cls(
            question=state.question,
            sketch_id=state.sketch_id,
            schema=state.schema,
            plan=state.plan,
            findings=list(state.findings),
            queries_executed=list(state.queries_executed),
            iteration=state.iteration,
            is_complete=state.is_complete,
            final_assessment=state.final_assessment,
            platform_context_cache=dict(state.platform_context_cache),
            correlation_narrative=state.correlation_narrative,
            last_correlation_finding_count=(
                state.last_correlation_finding_count
            ),
            entities_discovered=list(state.entities_discovered),
            analyst_guidance=list(state.analyst_guidance),
            analyst_guidance_summary=state.analyst_guidance_summary,
            hypotheses=list(state.hypotheses),
            tactic_ids=list(state.tactic_ids),
            contradictions=list(state.contradictions),
            contradiction_resolution_spent=(
                state.contradiction_resolution_spent
            ),
            tampering_signals=list(state.tampering_signals),
            iteration_summaries=list(state.iteration_summaries),
            verification_rounds=list(state.verification_rounds),
            iteration_substantive_counts=list(
                state.iteration_substantive_counts,
            ),
            usage=state.usage,
        )

    def to_investigation_state(self) -> 'GraphState':
        """Defensive-copy this state into a fresh ``GraphState``.

        Historically bridged ``GraphState`` to a separate
        ``InvestigationState`` dataclass for the LoopDriver and
        the legacy helpers. Step 5 of
        ``plans/graph_migration_finish_v1.md`` collapsed those
        into one type — ``InvestigationState`` is now an alias for
        ``GraphState`` (declared at the end of this module). The
        method survives as a defensive deep-ish copy that the
        legacy iteration step still uses to ferry mutations from
        the LoopDriver back into the partial-update dict; the new
        control and OpenRelik fields are intentionally dropped
        because the iteration adapter does not touch them.
        """
        state = GraphState(
            question=self.question,
            sketch_id=self.sketch_id,
        )
        state._ref_ledger = self._ref_ledger  # pylint: disable=protected-access
        state.schema = self.schema
        state.plan = self.plan
        state.findings = list(self.findings)
        state.queries_executed = list(self.queries_executed)
        state.iteration = self.iteration
        state.is_complete = self.is_complete
        state.final_assessment = self.final_assessment
        state.usage = self.usage
        state.platform_context_cache = dict(self.platform_context_cache)
        state.correlation_narrative = self.correlation_narrative
        state.last_correlation_finding_count = (
            self.last_correlation_finding_count
        )
        state.entities_discovered = list(self.entities_discovered)
        state.analyst_guidance = list(self.analyst_guidance)
        state.analyst_guidance_summary = self.analyst_guidance_summary
        state.hypotheses = list(self.hypotheses)
        state.tactic_ids = list(self.tactic_ids)
        state.contradictions = list(self.contradictions)
        state.contradiction_resolution_spent = (
            self.contradiction_resolution_spent
        )
        state.tampering_signals = list(self.tampering_signals)
        state.iteration_summaries = list(self.iteration_summaries)
        state.verification_rounds = list(self.verification_rounds)
        state.iteration_substantive_counts = list(
            self.iteration_substantive_counts,
        )
        # ``openrelik_artifacts`` is read by the sub-question
        # runner's ``_maybe_append_ambient_artifacts`` hook so
        # data-gap-flow artefacts (e.g. ``image_export`` output
        # extracted before iteration_step ran) reach the per-
        # finding evidence_summary. Without this copy the runner
        # sees an empty list and the verifier never sees the
        # actual fetched content.
        state.openrelik_artifacts = list(self.openrelik_artifacts)
        return state

    def to_checkpoint_dict(self) -> dict:
        """Emit a v11 checkpoint dict.

        Self-contained after Step 5: serialises every field
        directly rather than delegating to a separate
        ``InvestigationState`` (which is now a back-compat alias
        for ``GraphState``). Burr's persister uses this format.
        """
        return {
            'schema_version': _GRAPH_CHECKPOINT_SCHEMA_VERSION,
            'usage': self.usage.model_dump(),
            'question': self.question,
            'sketch_id': self.sketch_id,
            'schema': (
                self.schema.model_dump() if self.schema else None
            ),
            'plan': (
                self.plan.model_dump() if self.plan else None
            ),
            'findings': [f.model_dump() for f in self.findings],
            'queries_executed': list(self.queries_executed),
            'iteration': self.iteration,
            'is_complete': self.is_complete,
            'final_assessment': (
                self.final_assessment.model_dump()
                if self.final_assessment else None
            ),
            'platform_context_cache': dict(
                self.platform_context_cache,
            ),
            'correlation_narrative': self.correlation_narrative,
            'last_correlation_finding_count': (
                self.last_correlation_finding_count
            ),
            'entities_discovered': [
                e.model_dump()
                for e in self.entities_discovered
            ],
            'analyst_guidance': list(self.analyst_guidance),
            'analyst_guidance_summary': (
                self.analyst_guidance_summary
            ),
            'hypotheses': [
                h.model_dump() for h in self.hypotheses
            ],
            'tactic_ids': list(self.tactic_ids),
            'contradictions': [
                c.model_dump() for c in self.contradictions
            ],
            'contradiction_resolution_spent': (
                self.contradiction_resolution_spent
            ),
            'tampering_signals': [
                s.model_dump() for s in self.tampering_signals
            ],
            'iteration_summaries': [
                s.model_dump()
                for s in self.iteration_summaries
            ],
            'verification_rounds': [
                v.model_dump()
                for v in self.verification_rounds
            ],
            'iteration_substantive_counts': list(
                self.iteration_substantive_counts,
            ),
            'pending': [q.model_dump() for q in self.pending],
            'all_asked_questions': list(self.all_asked_questions),
            'fields_json': self.fields_json,
            'fast_path_taken': self.fast_path_taken,
            'verification_round': self.verification_round,
            'verifier_demoted_count': self.verifier_demoted_count,
            'analyst_consulted_in_verify': (
                self.analyst_consulted_in_verify
            ),
            'pending_hitl': self.pending_hitl,
            'resumed_from_checkpoint': self.resumed_from_checkpoint,
            'report': (
                self.report.model_dump() if self.report else None
            ),
            'verify_re_fire_count': self.verify_re_fire_count,
            'openrelik_capabilities': [
                dataclasses.asdict(cap)
                for cap in self.openrelik_capabilities
            ],
            'data_requirements': [
                req.model_dump() for req in self.data_requirements
            ],
            'data_gaps': [
                gap.model_dump() for gap in self.data_gaps
            ],
            'openrelik_jobs': list(self.openrelik_jobs),
            'openrelik_artifacts': [
                dataclasses.asdict(art)
                for art in self.openrelik_artifacts
            ],
            'deferred_openrelik_requests': [
                dataclasses.asdict(req)
                for req in self.deferred_openrelik_requests
            ],
        }

    @classmethod
    def from_checkpoint_dict(cls, data: dict) -> 'GraphState':
        """Restore from a v11 checkpoint dict.

        Self-contained after Step 5 (clean break per Decision 3 of
        ``plans/graph_migration_finish_v1.md``): only the current
        ``_GRAPH_CHECKPOINT_SCHEMA_VERSION`` is supported. Legacy v1
        through v10 checkpoints from before the state collapse no
        longer load — operators re-run rather than resume those.
        """
        graph_state = cls(
            question=data['question'],
            sketch_id=data['sketch_id'],
        )
        schema_data = data.get('schema')
        if schema_data is not None:
            graph_state.schema = SchemaSummary(**schema_data)
        plan_data = data.get('plan')
        if plan_data is not None:
            graph_state.plan = InvestigationPlan(**plan_data)
        graph_state.findings = [
            SubQuestionFinding(**f)
            for f in data.get('findings', [])
        ]
        for number, finding in enumerate(graph_state.findings, 1):
            if not finding.finding_id:
                finding.finding_id = 'F{0:d}'.format(number)
        graph_state.queries_executed = list(
            data.get('queries_executed', []),
        )
        graph_state.iteration = int(data.get('iteration', 0))
        graph_state.is_complete = bool(
            data.get('is_complete', False),
        )
        assessment_data = data.get('final_assessment')
        if assessment_data is not None:
            graph_state.final_assessment = (
                InvestigationAssessment(**assessment_data)
            )
        graph_state.platform_context_cache = dict(
            data.get('platform_context_cache', {}),
        )
        graph_state.correlation_narrative = data.get(
            'correlation_narrative', '',
        )
        graph_state.last_correlation_finding_count = int(
            data.get('last_correlation_finding_count', 0),
        )
        graph_state.entities_discovered = [
            EntityRef(**e)
            for e in data.get('entities_discovered', [])
        ]
        graph_state.analyst_guidance = list(
            data.get('analyst_guidance', []),
        )
        graph_state.analyst_guidance_summary = data.get(
            'analyst_guidance_summary', '',
        )
        graph_state.hypotheses = [
            Hypothesis(**h) for h in data.get('hypotheses', [])
        ]
        graph_state.tactic_ids = list(
            data.get('tactic_ids', []),
        )
        graph_state.contradictions = [
            Contradiction(**c)
            for c in data.get('contradictions', [])
        ]
        graph_state.contradiction_resolution_spent = int(
            data.get('contradiction_resolution_spent', 0),
        )
        graph_state.tampering_signals = [
            TamperingSignal(**s)
            for s in data.get('tampering_signals', [])
        ]
        graph_state.iteration_summaries = [
            IterationSummary(**s)
            for s in data.get('iteration_summaries', [])
        ]
        graph_state.verification_rounds = [
            VerificationOutcome(**v)
            for v in data.get('verification_rounds', [])
        ]
        graph_state.iteration_substantive_counts = list(
            data.get('iteration_substantive_counts', []),
        )
        graph_state.usage = InvestigationUsage.model_validate(
            data.get('usage') or {},
        )
        graph_state.pending = [
            SubQuestion(**q) for q in data.get('pending', [])
        ]
        graph_state.all_asked_questions = list(
            data.get('all_asked_questions', []),
        )
        graph_state.fields_json = data.get('fields_json', '')
        graph_state.fast_path_taken = bool(
            data.get('fast_path_taken', False),
        )
        graph_state.verification_round = int(
            data.get('verification_round', 0),
        )
        graph_state.verifier_demoted_count = int(
            data.get('verifier_demoted_count', 0),
        )
        graph_state.analyst_consulted_in_verify = bool(
            data.get('analyst_consulted_in_verify', False),
        )
        graph_state.pending_hitl = data.get('pending_hitl')
        graph_state.resumed_from_checkpoint = bool(
            data.get('resumed_from_checkpoint', False),
        )
        report_data = data.get('report')
        if report_data:
            graph_state.report = InvestigationReport(
                **report_data,
            )
        graph_state.verify_re_fire_count = int(
            data.get('verify_re_fire_count', 0),
        )
        graph_state.openrelik_capabilities = tuple(
            OpenRelikCapability(**cap)
            for cap in data.get('openrelik_capabilities', [])
        )
        graph_state.data_requirements = [
            DataRequirement(**req)
            for req in data.get('data_requirements', [])
        ]
        graph_state.data_gaps = [
            DataGap(**gap) for gap in data.get('data_gaps', [])
        ]
        graph_state.openrelik_jobs = list(
            data.get('openrelik_jobs', []),
        )
        graph_state.openrelik_artifacts = [
            OpenRelikArtifact(**art)
            for art in data.get('openrelik_artifacts', [])
        ]
        graph_state.deferred_openrelik_requests = [
            DeferredAnalysisRequest(**req)
            for req in data.get(
                'deferred_openrelik_requests', [],
            )
        ]
        return graph_state


@dataclasses.dataclass
class RunContext:
    """Per-run injected dependencies; NEVER mutated by graph nodes.

    Built once at the top of a run from CLI flags + YAML config.
    Only :class:`GraphState` is checkpointed; ``RunContext`` is
    reconstructed per process from its source-of-truth inputs
    (config, agent factory, tool clients, callback handles).

    Agents and external tools are typed as ``Any`` here to avoid
    pulling the entire agent dependency graph into ``state.py``;
    Step 2 nodes will narrow types at the call sites.
    """

    investigation_id: str
    config: 'InvestigatorConfig'
    module_factory: 'ModuleFactory'
    ts_tools: 'TimesketchTools'
    pandas_tools: 'PandasTools'

    # Agents typed as Any to keep this module dependency-light.
    investigator: Any
    query_expert: Any
    reporter: Any
    verifier: Any
    schema_explorer: Any
    memory_agent: Any
    sketch_context_agent: Any

    # ``human_query_fn`` is None when non-interactive; HITL nodes guard.
    notify_fn: NotifyFn
    audit_logger: 'AuditLogger | None'
    human_query_fn: HumanQueryFn | None = None

    learn_enabled: bool = True
    cache_dir: Path | None = None

    openrelik_tools: 'OpenRelikTools | None' = None

    playbook_library: Any = None
    template_library: Any = None
    # Step 6: the run's SearchBackend (agentic runner) and whether
    # compile_report tags the events grounded findings cite.
    search_backend: Any = None
    tag_cited_evidence: bool = False

    correlate_module: Any = None
    detect_contradiction_module: Any = None
    should_ask_human_module: Any = None
    evaluate_hypothesis_module: Any = None

    # Pre-built because construction depends on ten+ collaborators
    # and the runner is stateless across calls.
    sub_question_runner: Any = None

    # Transitional escape hatch for ``iteration_step``'s LoopDriverDeps;
    # Step 8 removes it.
    legacy_orchestrator: Any = None


# Step 5 of ``plans/graph_migration_finish_v1.md`` collapsed the
# separate ``InvestigationState`` dataclass into ``GraphState``;
# this alias keeps existing importers working without a sweeping
# import rewrite in the same PR.
InvestigationState = GraphState


@dataclasses.dataclass
class InvestigationResult:
    """Immutable result returned after the investigation completes."""

    sketch_id: int
    question: str
    schema: 'SchemaSummary | None'
    plan: 'InvestigationPlan | None'
    findings: list[SubQuestionFinding]
    assessment: 'InvestigationAssessment | None'
    report: InvestigationReport
    iterations_used: int
    artifacts_saved: bool = True
    correlation_narrative: str = ''
    queries_executed: list[dict] = dataclasses.field(
        default_factory=list,
    )
    analyst_guidance: list[dict] = dataclasses.field(
        default_factory=list,
    )
    hypotheses: list[Hypothesis] = dataclasses.field(
        default_factory=list,
    )
    entities_discovered: list[EntityRef] = dataclasses.field(
        default_factory=list,
    )
    contradictions: list[Contradiction] = dataclasses.field(
        default_factory=list,
    )
    tampering_signals: list[TamperingSignal] = dataclasses.field(
        default_factory=list,
    )
    verifications: list[VerificationOutcome] = dataclasses.field(
        default_factory=list,
    )
    usage: InvestigationUsage = dataclasses.field(
        default_factory=InvestigationUsage,
    )

    def to_dict(self) -> dict:
        """Serialise the result to a plain dict."""
        result = {
            'sketch_id': self.sketch_id,
            'question': self.question,
            'schema': (
                self.schema.model_dump()
                if self.schema
                else None
            ),
            'plan': (
                self.plan.model_dump()
                if self.plan
                else None
            ),
            'findings': [
                f.model_dump() for f in self.findings
            ],
            'assessment': (
                self.assessment.model_dump()
                if self.assessment
                else None
            ),
            'report': self.report.model_dump(),
            'iterations_used': self.iterations_used,
            'usage': self.usage.model_dump(),
            'queries_executed': list(self.queries_executed),
            'analyst_guidance': list(self.analyst_guidance),
            'hypotheses': [
                h.model_dump() for h in self.hypotheses
            ],
            'entities_discovered': [
                e.model_dump()
                for e in self.entities_discovered
            ],
            'contradictions': [
                c.model_dump()
                for c in self.contradictions
            ],
            'tampering_signals': [
                s.model_dump()
                for s in self.tampering_signals
            ],
            'verifications': [
                v.model_dump()
                for v in self.verifications
            ],
        }
        if self.correlation_narrative:
            result['correlation_narrative'] = (
                self.correlation_narrative
            )
        return result


@dataclasses.dataclass
class QuickAnswerResult:
    """Result returned by the single-shot quick-answer path.

    Distinct from :class:`InvestigationResult` because the quick
    path emits a one- or two-sentence answer with an explicit
    escalation recommendation rather than a full forensic report.
    The ``kind`` discriminator lets downstream consumers (the
    Claude Code skill, ``service.py``) switch on result shape
    inside the same JSON output stream.
    """

    sketch_id: int
    question: str
    answer: str
    confidence: float
    escalation_recommended: bool
    escalation_reason: str
    evidence_refs: list[str] = dataclasses.field(
        default_factory=list,
    )
    queries_executed: list[dict] = dataclasses.field(
        default_factory=list,
    )
    llm_calls_used: int = 0
    cached_only: bool = False
    elapsed_seconds: float = 0.0
    kind: str = 'quick_answer'

    def to_dict(self) -> dict:
        """Serialise the result to a plain dict.

        The ``kind: 'quick_answer'`` field is the discriminator;
        JSON consumers branch on it to render the compact
        Q/A/Evidence/escalation form instead of the full
        investigation report.
        """
        return {
            'kind': self.kind,
            'sketch_id': self.sketch_id,
            'question': self.question,
            'answer': self.answer,
            'confidence': self.confidence,
            'escalation_recommended': (
                self.escalation_recommended
            ),
            'escalation_reason': self.escalation_reason,
            'evidence_refs': list(self.evidence_refs),
            'queries_executed': list(self.queries_executed),
            'llm_calls_used': self.llm_calls_used,
            'cached_only': self.cached_only,
            'elapsed_seconds': self.elapsed_seconds,
        }
