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
"""Quick-answer domain — single-shot factual lookups.

Owns the contract used by the quick-answer agent that runs when
``ClassifyRequest`` returns ``RequestType.QUICK_ANSWER`` (or when
``--quick`` forces the path).  The agent answers a single factual
question from at most one Timesketch query plus whatever facts are
already cached for the sketch, and returns a one- or two-sentence
answer with a confidence score and an explicit escalation
recommendation when it cannot answer well.

The signature is intentionally constrained:
  - One- or two-sentence ``answer``; no Markdown lists, no
    kill-chain narrative, no recommendations section.
  - ``confidence`` is capped at 0.3 by the prompt when evidence is
    missing or ambiguous, and ``escalation_recommended`` is
    True in that case.  The agent never silently fabricates entities
    or values.
  - Raw events never reach this signature; only ``cached_facts``
    (zero-LLM SQLite recall from ``SketchContextAgent``) and a
    locally-summarised ``query_summary`` (from ``PandasTools``).

Use ``dspy.Predict`` (not ``ChainOfThought``) so the synthesis call
stays tight — quick-answer's hard budget is two LLM calls total
(craft + synthesise) and the honesty rules in the signature
docstring carry the safety load.
"""

from ghost_investigator.llm_runtime import (
    InputField,
    OutputField,
    PromptSpec,
)


class AnswerQuickly(PromptSpec):
    """Synthesise a short factual answer from cached facts and one query result.

    Honesty rules:
      - If ``cached_facts`` and ``query_summary`` together do not
        contain a clear answer, set ``confidence`` <= 0.3
        and ``escalation_recommended`` = True.  Do not invent
        entities, values, or relationships.
      - Cite the ``evidence_refs`` that ground the answer.  Empty
        refs implies low confidence.
      - One- or two-sentence answer.  No kill-chain narrative, no
        recommendations, no Markdown lists.  When the evidence is
        insufficient, the answer text is the literal string
        "Insufficient evidence" and the escalation reason carries
        the explanation.
    """

    question: str = InputField(
        desc='The original factual question from the analyst.',
    )
    cached_facts: str = InputField(
        desc=(
            'Facts already known about this sketch (from '
            'SketchContextAgent.recall and MemoryAgent.recall).  '
            'May be empty.'
        ),
    )
    query_summary: str = InputField(
        desc=(
            'Local summary of the single Timesketch query result '
            '(from PandasTools.summarise).  Empty when the cached '
            'facts already answer the question.'
        ),
    )
    evidence_refs: list[str] = InputField(
        desc=(
            'Saved-view names or event references backing the '
            'answer.  May be empty when the answer comes purely '
            'from cached facts.'
        ),
    )

    answer: str = OutputField(
        desc=(
            'One- or two-sentence factual answer, or the literal '
            'string "Insufficient evidence" when no clear answer '
            'is supported by the inputs.'
        ),
    )
    confidence: float = OutputField(
        desc=(
            'Confidence in the answer, 0.0 to 1.0.  Cap at 0.3 '
            'when evidence is missing or ambiguous.'
        ),
    )
    escalation_recommended: bool = OutputField(
        desc=(
            'True when the analyst should re-run the question as '
            'a full investigation.  Always True when confidence '
            'is at or below 0.3.'
        ),
    )
    escalation_reason: str = OutputField(
        desc=(
            'One-sentence reason when escalation is recommended; '
            'empty string otherwise.'
        ),
    )
