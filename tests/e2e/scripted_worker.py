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
"""A scripted stand-in for the agentic worker's ReAct loop.

The e2e and golden scenarios script the worker's tool calls instead
of the LLM's replies. Each call runs the real toolbox against the
fake sketch, so the ref ledger, citation checks, the absence rule
and hypothesis resolution are exercised exactly as in a live run.
"""

from __future__ import annotations

import re
from typing import Any

import dspy

# In ``record_finding`` args: cite every event the script's searches
# returned so far.
CITE_HITS = '$hits'

Step = tuple[str, dict[str, Any]]

_REF_LINE = re.compile(r'^(\S+/\S+) ')


def script_for(
    scripts: dict[str, list[Step]], sub_question: str,
) -> list[Step]:
    """Return the script whose key occurs in ``sub_question``."""
    text = sub_question.lower()
    for key, steps in scripts.items():
        if key.lower() in text:
            return steps
    return []


class ScriptedWorker:
    """Runs one sub-question's script through the real tools.

    Args:
        tools: The toolbox's ``dspy.Tool`` list.
        scripts: Steps keyed by a sub-question substring.
    """

    def __init__(
        self,
        tools: list[dspy.Tool],
        scripts: dict[str, list[Step]],
    ) -> None:
        self._tools = {tool.name: tool for tool in tools}
        self._scripts = scripts
        self.outputs: list[str] = []

    def __call__(self, **inputs: Any) -> dspy.Prediction:
        hits: list[str] = []
        for name, args in script_for(
            self._scripts, inputs.get('sub_question', ''),
        ):
            args = dict(args)
            if args.get('cited_events') == CITE_HITS:
                args['cited_events'] = list(hits)
            output = str(self._tools[name].func(**args))
            self.outputs.append(output)
            if name == 'search':
                hits += [
                    match.group(1)
                    for match in map(_REF_LINE.match, output.splitlines())
                    if match
                ]
        return dspy.Prediction(
            summary='Scripted worker.', termination_reason='submit',
        )


def react_factory(scripts: dict[str, list[Step]]):
    """Return a ``react_factory`` for ``AgenticSubQuestionRunner``."""
    def _build(tools: list[dspy.Tool]) -> ScriptedWorker:
        return ScriptedWorker(tools, scripts)
    return _build
