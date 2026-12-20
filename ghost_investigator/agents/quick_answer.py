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
"""Quick-answer agent — single-shot factual lookups.

Companion to the full investigation loop. Answers a single
factual question via:

    cache recall (0 LLM)  ->  craft query (1 LLM)
                          ->  execute query (0 LLM)
                          ->  local summarise (0 LLM)
                          ->  synthesise answer (1 LLM)

The path skips the query phase entirely when cached facts
already cover the question.

Hard budget: <= 2 LLM calls, <= 1 Timesketch query. Enforced
by ``assert`` at the bottom of :meth:`QuickAnswerAgent.answer`.
Plan: ``plans/quick_answer_path_v1.md``.
"""

from __future__ import annotations

import logging
import re
import time
from typing import TYPE_CHECKING

from ghost_investigator.base_agent import BaseInvestigatorAgent
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.graph.state import QuickAnswerResult
from ghost_investigator.manager import AgentManager
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.sigs.decomposition import (
    SubQuestion,
)

if TYPE_CHECKING:
    from ghost_investigator.agents.memory_agent import (
        MemoryAgent,
    )
    from ghost_investigator.agents.query_expert import (
        QueryExpertAgent,
    )
    from ghost_investigator.agents.sketch_context import (
        SketchContextAgent,
    )
    from ghost_investigator.sigs.query import SchemaSummary
    from ghost_investigator.tools.pandas_tools import (
        PandasTools,
    )
    from ghost_investigator.backends.opensearch.tools import (
        TimesketchTools,
    )

logger = logging.getLogger(
    'ghost_investigator.agents.quick_answer'
)


_DISTINCTIVE_TOKEN_RE = re.compile(
    r'[A-Za-z0-9][A-Za-z0-9._@\-]{4,}',
)


def _distinctive_tokens(question: str) -> list[str]:
    """Return tokens from the question that are likely identifiers.

    The cache-hit heuristic only treats a question as "cached-answerable"
    when at least one distinctive token (email, host, identifier, etc.)
    appears verbatim in the cached facts. Plain English words are
    intentionally filtered out to avoid spurious cache hits.
    """
    return [
        m.group(0).lower()
        for m in _DISTINCTIVE_TOKEN_RE.finditer(question)
    ]


def _cache_sufficient(
    question: str, combined_facts: str,
) -> bool:
    """True when ``combined_facts`` likely contains the answer.

    Conservative heuristic: at least one distinctive token from
    the question must appear in the cached facts string. A false
    negative just means we run the (cheap, budgeted) query path;
    a false positive means we ship a low-confidence answer that
    the synthesiser's honesty rules will catch and escalate.
    """
    if not combined_facts.strip():
        return False
    facts_lower = combined_facts.lower()
    for tok in _distinctive_tokens(question):
        if tok in facts_lower:
            return True
    return False


def _wrap_as_sub_question(question: str) -> SubQuestion:
    """Build a minimal :class:`SubQuestion` for the craft path.

    ``CraftQuery`` was designed for decomposed investigation
    sub-questions and requires a non-empty hypothesis. Quick-answer
    questions don't carry one; we synthesise a placeholder that
    accurately describes what the path is doing.
    """
    return SubQuestion(
        question=question,
        hypothesis=(
            'One Timesketch query plus cached case facts will '
            'expose a clear factual answer to this question.'
        ),
        data_requirements=(
            'Whatever fields and data types in the sketch are '
            'most likely to contain the answer.'
        ),
        priority=1,
        suggested_query_type='search',
    )


class QuickAnswerAgent(BaseInvestigatorAgent):
    """Answers a single factual question with a strict cost budget.

    Reuses existing primitives:
      - :class:`SketchContextAgent` and :class:`MemoryAgent` for
        zero-LLM cache recall.
      - :class:`QueryExpertAgent` for one crafted query (1 LLM).
      - :class:`TimesketchTools.execute_query_raw` for the search.
      - :class:`PandasTools.summarize_results` for local summarisation.
      - :class:`AnswerQuickly` (via ``factory.answer_quickly``) for
        the final synthesis (1 LLM).

    The path never auto-escalates. When evidence is insufficient
    the synthesised answer carries ``confidence <= 0.3`` and
    ``escalation_recommended=True``; the analyst re-runs with
    ``--full`` to spin up the investigation pipeline.
    """

    NAME = 'quick_answer'
    MAX_LLM_CALLS = 2
    MAX_QUERIES = 1

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        super().__init__(config)
        self._answer_module = factory.answer_quickly

    def answer(
        self,
        question: str,
        schema: 'SchemaSummary',
        ts_tools: 'TimesketchTools',
        pd_tools: 'PandasTools',
        query_expert: 'QueryExpertAgent',
        sketch_id: int,
        sketch_context: 'SketchContextAgent | None' = None,
        memory: 'MemoryAgent | None' = None,
        save_artifacts: bool = False,
        audit_logger: object | None = None,
    ) -> QuickAnswerResult:
        """Run the cache → query → synthesise pipeline.

        Args:
            question: The analyst's factual question.
            schema: Discovered sketch schema.
            ts_tools: Timesketch query executor + persistence.
            pd_tools: Local result summariser (zero-LLM).
            query_expert: Provides ``craft_query`` and
                ``apply_post_craft_hygiene``.
            sketch_id: Timesketch sketch id (passed through to
                cache recall and stamped on the result).
            sketch_context: Optional, for cached case facts.
            memory: Optional, for cross-investigation forensic
                memory lookups.
            save_artifacts: When True, persist a saved view for
                the executed query (matches ``--save`` flag).

        Returns:
            :class:`QuickAnswerResult` with the answer,
            confidence, and escalation recommendation.
        """
        start = time.monotonic()
        llm_calls = 0
        queries_executed: list[dict] = []
        evidence_refs: list[str] = []
        cached_only = False

        if audit_logger is not None:
            audit_logger(
                'quick_answer_start',
                'quick_answer',
                {
                    'sketch_id': sketch_id,
                    'question': question[:200],
                    'save_artifacts': save_artifacts,
                },
                {},
            )

        cached_facts = ''
        if sketch_context is not None:
            cached_facts = sketch_context.recall(
                sketch_id, sub_question=question,
            )
        memory_hints = ''
        if memory is not None:
            memory_hints = memory.recall(
                sub_question=question,
                schema_description=(
                    schema.description if schema else ''
                ),
                platform='any',
            )
        combined_facts = '\n'.join(
            block for block in (cached_facts, memory_hints)
            if block
        )

        query_summary = ''
        if _cache_sufficient(question, combined_facts):
            cached_only = True
            logger.info(
                'Quick-answer cache hit for %r; skipping query.',
                question[:80],
            )
        else:
            sub_q = _wrap_as_sub_question(question)
            query_spec = query_expert.craft_query(
                sub_question=sub_q,
                schema=schema,
                memory_hints=memory_hints,
                sketch_context=cached_facts,
            )
            llm_calls += 1
            query_spec = query_expert.apply_post_craft_hygiene(
                query_spec, schema,
            )

            try:
                df, pending = ts_tools.execute_query_raw(
                    query_spec, sub_question=question,
                )
            except (
                ValueError, RuntimeError, KeyError,
            ) as exc:
                logger.warning(
                    'Quick-answer query failed: %s. '
                    'Returning low-confidence escalation.',
                    exc,
                )
                elapsed = time.monotonic() - start
                return QuickAnswerResult(
                    sketch_id=sketch_id,
                    question=question,
                    answer='Insufficient evidence',
                    confidence=0.0,
                    escalation_recommended=True,
                    escalation_reason=(
                        'Quick-answer query failed before '
                        'execution; re-run with --full for a '
                        'multi-step investigation. Error: '
                        '{0!s}'.format(exc)[:160]
                    ),
                    evidence_refs=[],
                    queries_executed=[{
                        'query_string': (
                            query_spec.query_string or ''
                        ),
                        'query_type': (
                            query_spec.query_type.value
                        ),
                        'error': str(exc)[:200],
                    }],
                    llm_calls_used=llm_calls,
                    cached_only=False,
                    elapsed_seconds=elapsed,
                )

            queries_executed.append({
                'query_string': query_spec.query_string or '',
                'query_type': query_spec.query_type.value,
                'row_count': len(df),
            })

            if save_artifacts and len(df) > 0:
                ev = ts_tools.save_evidence(
                    pending, save_view=True,
                )
                if ev.view_name:
                    evidence_refs.append(ev.view_name)

            query_summary = pd_tools.summarize_results(
                df, query_spec,
            )

        with self._use_lm():
            result = self._answer_module(
                question=question,
                cached_facts=combined_facts,
                query_summary=query_summary,
                evidence_refs=evidence_refs,
            )
        llm_calls += 1

        # Budget invariant: any breach is a code-path bug, not a
        # runtime error to recover from. Loud assertion.
        assert llm_calls <= self.MAX_LLM_CALLS, (
            'Quick-answer LLM budget exceeded: '
            '{0:d} > {1:d}'.format(
                llm_calls, self.MAX_LLM_CALLS,
            )
        )
        assert len(queries_executed) <= self.MAX_QUERIES, (
            'Quick-answer query budget exceeded: '
            '{0:d} > {1:d}'.format(
                len(queries_executed), self.MAX_QUERIES,
            )
        )

        elapsed = time.monotonic() - start
        outcome = QuickAnswerResult(
            sketch_id=sketch_id,
            question=question,
            answer=str(result.answer),
            confidence=max(
                0.0, min(1.0, float(result.confidence)),
            ),
            escalation_recommended=bool(
                result.escalation_recommended,
            ),
            escalation_reason=str(
                result.escalation_reason or '',
            ),
            evidence_refs=evidence_refs,
            queries_executed=queries_executed,
            llm_calls_used=llm_calls,
            cached_only=cached_only,
            elapsed_seconds=elapsed,
        )
        if audit_logger is not None:
            audit_logger(
                'quick_answer_complete',
                'quick_answer',
                {
                    'sketch_id': sketch_id,
                    'question': question[:200],
                },
                {
                    'llm_calls_used': outcome.llm_calls_used,
                    'queries_executed_count': (
                        len(outcome.queries_executed)
                    ),
                    'confidence': outcome.confidence,
                    'escalation_recommended': (
                        outcome.escalation_recommended
                    ),
                    'cached_only': outcome.cached_only,
                    'elapsed_seconds': outcome.elapsed_seconds,
                },
            )
        return outcome


AgentManager.register_agent(QuickAnswerAgent)
