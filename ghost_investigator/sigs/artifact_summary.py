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
"""OpenRelik artifact-summary signature (Step 10a).

Owns the contract used by the small synthesis step that converts a
raw OpenRelik tool output (file bytes, structured report) into a
one-paragraph synopsis suitable for prompting downstream LLM nodes.
The synopsis lands on ``OpenRelikArtifact.llm_summary`` so the raw
bytes/report stay on disk and never enter the LLM context window
(per ``feedback_token_usage_review``).

Defined in 10a so both 10b (collection-flow artifacts that don't go
through ingest, e.g. structured collection reports) and 10c
(retrieval/analysis artifacts attached to findings) can call it
through a single ``ModuleFactory`` entry.

Use ``dspy.Predict`` (not ``ChainOfThought``) -- the synthesis is a
faithful summarisation, not a reasoning step. The honesty rules in
the signature docstring carry the safety load: no fabrication, no
embellishment, just a paragraph that an analyst can scan to decide
whether the artifact is worth opening.
"""

from ghost_investigator.llm_runtime import (
    InputField,
    OutputField,
    PromptSpec,
)


class SummariseArtifact(PromptSpec):
    """Synthesise a one-paragraph synopsis of an OpenRelik tool output.

    Honesty rules:
      - The summary describes ONLY what is present in
        ``raw_output_excerpt``. Do not speculate about what the rest
        of the artifact might contain, do not extrapolate beyond the
        excerpt, do not invent indicators or matches.
      - When the excerpt is empty, malformed, or carries an explicit
        error/empty-result marker, the summary text is the literal
        string "Empty or malformed output" followed by a one-sentence
        description of what was observed.
      - One paragraph (3-6 sentences). No Markdown lists, no headers,
        no kill-chain narrative, no recommendations. The summary is
        for an analyst skim, not for a final report.
      - Do not echo more than a handful of literal tokens from the
        excerpt; paraphrase. Long quoted strings defeat the purpose
        of summarisation (we already have the bytes on disk).
    """

    capability_name: str = InputField(
        desc=(
            'The OpenRelik capability name that produced this output '
            '(e.g. "yara_scan", "capa_decompile"). Lets the summary '
            'frame what kind of analysis was run.'
        ),
    )
    output_kind: str = InputField(
        desc=(
            'One of "file_bytes", "report", "structured". Tells the '
            'summary how to frame the content: bytes need different '
            'descriptive language than a structured rules report.'
        ),
    )
    raw_output_excerpt: str = InputField(
        desc=(
            'Capped textual excerpt of the artifact (head of the '
            'file content for file_bytes, JSON-rendered head for '
            'report/structured). Caller is responsible for the cap; '
            'the summary trusts the excerpt as representative.'
        ),
    )

    llm_summary: str = OutputField(
        desc=(
            'One paragraph (3-6 sentences) describing what the '
            'excerpt contains and why an analyst might or might not '
            'want to open the full artifact. Literal "Empty or '
            'malformed output" prefix when the excerpt is unusable.'
        ),
    )
