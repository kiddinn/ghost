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
"""Golden-dataset spec loader.

A ``GoldenSpec`` captures the ground truth for one investigation
fixture: the question the investigator is asked, plus declarative
expectations about the resulting ``InvestigationResult`` — expected
MITRE techniques, entities that must surface in findings or the
report, finding statuses that must appear, report substrings that
must (or must not) appear, and loop bounds.

Specs are deliberately tolerant of prose variation: they check
tactics/techniques, entities, finding-status coverage, and tier-key
substrings rather than matching full narrative text. This lets the
harness regress-test the *shape* of the investigation's output
without freezing the LLM's exact wording.
"""

from __future__ import annotations

import dataclasses
import pathlib

import yaml


@dataclasses.dataclass
class GoldenSpec:
    """Ground-truth expectations for one golden fixture."""

    dataset: str
    question: str
    expected_techniques: list[str] = dataclasses.field(
        default_factory=list,
    )
    expected_entities: list[str] = dataclasses.field(
        default_factory=list,
    )
    required_finding_statuses: list[str] = dataclasses.field(
        default_factory=list,
    )
    report_must_contain: list[str] = dataclasses.field(
        default_factory=list,
    )
    report_must_not_contain: list[str] = dataclasses.field(
        default_factory=list,
    )
    min_findings: int = 0
    max_iterations: int | None = None
    min_entity_merge_rate: float = 1.0
    min_contradiction_detect_rate: float = 0.0
    min_tampering_caveat_rate: float = 0.0


def load_spec(path: pathlib.Path | str) -> GoldenSpec:
    """Parse a spec YAML file into a ``GoldenSpec``.

    Args:
        path: Filesystem path to the spec YAML.

    Returns:
        A populated ``GoldenSpec``.
    """
    text = pathlib.Path(path).read_text(encoding='utf-8')
    data = yaml.safe_load(text) or {}
    expected = data.get('expected', {}) or {}
    return GoldenSpec(
        dataset=data['dataset'],
        question=data['question'],
        expected_techniques=list(
            expected.get('techniques', []) or [],
        ),
        expected_entities=list(
            expected.get('entities', []) or [],
        ),
        required_finding_statuses=list(
            expected.get('finding_statuses', []) or [],
        ),
        report_must_contain=list(
            expected.get('report_must_contain', []) or [],
        ),
        report_must_not_contain=list(
            expected.get(
                'report_must_not_contain', [],
            ) or [],
        ),
        min_findings=int(
            expected.get('min_findings', 0),
        ),
        max_iterations=(
            int(expected['max_iterations'])
            if 'max_iterations' in expected
            else None
        ),
        min_entity_merge_rate=float(
            expected.get('min_entity_merge_rate', 1.0),
        ),
        min_contradiction_detect_rate=float(
            expected.get(
                'min_contradiction_detect_rate', 0.0,
            ),
        ),
        min_tampering_caveat_rate=float(
            expected.get(
                'min_tampering_caveat_rate', 0.0,
            ),
        ),
    )
