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
"""Correlation domain — cross-finding relationship analysis."""

import dspy
import pydantic


class Correlation(pydantic.BaseModel):
    """A relationship between two or more findings."""

    finding_indices: list[int] = pydantic.Field(
        description=(
            'Zero-based indices into the findings '
            'list identifying the related findings'
        )
    )
    relationship_type: str = pydantic.Field(
        description=(
            'Type of relationship: "temporal" '
            '(close in time), "causal" (one likely '
            'caused the other), "shared_actor" '
            '(same user/account), "shared_host" '
            '(same machine), or "shared_tool" '
            '(same process/software)'
        )
    )
    narrative: str = pydantic.Field(
        description=(
            'One-sentence explanation of how these '
            'findings are connected'
        )
    )


class CorrelationResult(pydantic.BaseModel):
    """Cross-finding correlation analysis."""

    correlations: list[Correlation] = pydantic.Field(
        default_factory=list,
        description=(
            'Relationships discovered between '
            'findings. Empty when no meaningful '
            'connections exist.'
        ),
    )
    attack_timeline: str = pydantic.Field(
        default='',
        description=(
            'Chronological narrative reconstructing '
            'the sequence of events across all '
            'correlated findings. Empty when fewer '
            'than two findings are correlated.'
        ),
    )


class CorrelateFindings(dspy.Signature):
    """Identify relationships between investigation findings.

    Analyse all findings from a forensic investigation and
    identify temporal, causal, or entity-based connections
    between them.  Focus on connections that reveal an
    attack chain, lateral movement path, or coordinated
    activity.

    Only report correlations supported by the evidence in
    the findings.  Do not speculate beyond what the data
    shows.  If no meaningful correlations exist, return an
    empty correlations list.
    """

    original_question: str = dspy.InputField(
        desc=(
            'The original forensic investigation '
            'question'
        )
    )
    findings: str = dspy.InputField(
        desc=(
            'JSON list of all findings with index, '
            'sub_question, status, confidence, and '
            'evidence_summary'
        )
    )
    discovered_entities: str = dspy.InputField(
        desc=(
            'JSON dict mapping finding indices to '
            'their discovered entities as '
            '{"0": [["user", "ADMIN"], '
            '["host", "DC01"]], ...}. Use these '
            'concrete values to identify cross-finding '
            'entity overlaps that text summaries alone '
            'might miss. Empty string when unavailable.'
        )
    )
    correlation_result: CorrelationResult = (
        dspy.OutputField()
    )
