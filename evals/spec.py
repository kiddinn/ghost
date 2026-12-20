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
"""Ground-truth specs for live eval scenarios.

Unlike ``tests/golden`` specs (which assert internal report strings
against canned LLM output), live specs describe what is *true* about
the fixture, so they stay valid across prompt, model and report-format
changes.
"""

from __future__ import annotations

import dataclasses

from evals.fixtures import Fixture


ANSWER_YES = 'yes'
ANSWER_NO = 'no'
ANSWER_INCONCLUSIVE = 'inconclusive'


@dataclasses.dataclass
class LiveSpec:
    """What a correct investigation of a scenario must establish.

    Attributes:
        question: The analyst question passed to the investigator.
        expected_answer: ``yes`` / ``no`` / ``inconclusive``.
        answer_facts: Ground-truth narrative given to the judge.
        must_mention: IOCs/entities the report or evidence must name
            (case-insensitive substring).
        forbidden: Strings whose presence in the report indicates a
            hallucination or false accusation.
        techniques: ATT&CK technique IDs a good answer would cite
            (reported, not gating).
        min_key_evidence_recall: Fraction of ground-truth key events
            the investigator must tag as evidence.
        max_iterations: Iteration budget; exceeding it fails the run.
        max_tagged_fraction: Tagging more than this fraction of the
            sketch fails the run (``over_tagging``), so recall cannot
            be bought by tagging everything.
    """

    question: str
    expected_answer: str
    answer_facts: str
    must_mention: list[str] = dataclasses.field(default_factory=list)
    forbidden: list[str] = dataclasses.field(default_factory=list)
    techniques: list[str] = dataclasses.field(default_factory=list)
    min_key_evidence_recall: float = 0.5
    max_iterations: int | None = None
    max_tagged_fraction: float = 0.25


@dataclasses.dataclass
class Scenario:
    """A fixture (events + hidden truth) and its spec."""

    name: str
    description: str
    fixture: Fixture
    spec: LiveSpec
