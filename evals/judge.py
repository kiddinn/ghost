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
"""LLM judge for whether a report's conclusion matches ground truth.

The judge model is fixed per eval run (configured separately from the
models under test) so verdicts are comparable across profiles. It only
sees the question, the ground truth and the report text: never raw
events.
"""

from __future__ import annotations

import dataclasses
from typing import Literal

from evals.spec import LiveSpec
from ghost_investigator import llm_runtime


# The judge sees at most this many characters of report text.
MAX_REPORT_CHARS = 12000

VERDICT_CORRECT = 'correct'
VERDICT_PARTIAL = 'partially_correct'
VERDICT_INCORRECT = 'incorrect'


class JudgeConclusion(llm_runtime.PromptSpec):
    """Grade a forensic investigation report against known ground truth.

    Judge only the conclusion and its key supporting facts. `correct`:
    the report reaches the expected answer and names the decisive
    facts. `partially_correct`: right answer but misses or misstates a
    decisive fact, or hedges where the evidence is clear.
    `incorrect`: wrong answer, a confident claim the ground truth
    contradicts, or calling a collection gap a negative finding (or
    the reverse). Formatting and length do not matter.
    """

    question: str = llm_runtime.InputField()
    expected_answer: str = llm_runtime.InputField(
        desc='yes / no / inconclusive',
    )
    ground_truth: str = llm_runtime.InputField()
    report: str = llm_runtime.InputField()
    verdict: Literal['correct', 'partially_correct', 'incorrect'] = (
        llm_runtime.OutputField()
    )
    rationale: str = llm_runtime.OutputField(desc='One or two sentences.')


@dataclasses.dataclass
class JudgeResult:
    """A judge verdict, or the error that prevented one."""

    verdict: str | None
    rationale: str = ''
    error: str | None = None


def judge(
    lm: llm_runtime.LLMClient, spec: LiveSpec, report_text: str,
) -> JudgeResult:
    """Run the judge on one report.

    Args:
        lm: The judge model.
        spec: Scenario ground truth.
        report_text: Executive summary plus report body.

    Returns:
        A ``JudgeResult``; errors are captured, not raised.
    """
    caller = llm_runtime.StructuredCaller(
        JudgeConclusion,
        name='JudgeConclusion',
        include_untrusted_clause=False,
    )
    try:
        with llm_runtime.use_lm(lm):
            prediction = caller(
                question=spec.question,
                expected_answer=spec.expected_answer,
                ground_truth=spec.answer_facts,
                report=report_text[:MAX_REPORT_CHARS],
            )
    except Exception as exception:  # pylint: disable=broad-except
        # Eval harness boundary: a judge failure must not abort the run.
        return JudgeResult(verdict=None, error=repr(exception))
    return JudgeResult(
        verdict=str(prediction.verdict),
        rationale=str(prediction.rationale),
    )
