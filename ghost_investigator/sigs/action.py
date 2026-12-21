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
"""Action domain — non-investigation user commands.

Owns the request-router signature (``ClassifyRequest``) and the
action-planner signature (``PlanAction``) plus its output model
(``ActionPlan``).  The action agent uses these to translate user
commands like "tag everything from this query" into structured
Timesketch operations.
"""

import enum

from ghost_investigator.llm_runtime import (
    InputField,
    OutputField,
    PromptSpec,
)
import pydantic



class RequestType(str, enum.Enum):
    """Type of user request."""

    INVESTIGATION = 'investigation'
    ACTION = 'action'
    QUICK_ANSWER = 'quick_answer'


class ClassifyRequest(PromptSpec):
    """Classify a user request as investigation, action, or quick answer.

    An INVESTIGATION is a forensic question requiring search,
    analysis, and summarisation of evidence from a timeline.
    Multi-stage reasoning, kill-chain coverage, or open-ended
    "what happened" framing all indicate INVESTIGATION.

    An ACTION is a directive to perform a specific operation
    on sketch data such as tagging, labelling, creating or
    deleting views.  It is not a question to investigate.

    A QUICK_ANSWER is a single factual lookup answerable from
    one Timesketch search or from cached case facts.  Scope: one
    entity, one fact, no kill-chain reasoning, **answer must be
    derivable from timeline metadata alone**.  Examples:
      - "who is the user behind email john.doe@example.com"
        -> QUICK_ANSWER
      - "what hostname did 10.1.2.3 resolve to"
        -> QUICK_ANSWER
      - "is process foo.exe present in this sketch"
        -> QUICK_ANSWER

    Questions whose answer requires inspecting file *content*
    (email headers, command-line arguments, file hashes,
    certificate fields, browser cookie values, registry value
    data) are INVESTIGATION even when phrased as a single fact.
    The timeline carries event metadata, not raw file content;
    answering requires file retrieval (OpenRelik) plus parsing,
    which is multi-step and outside the QUICK_ANSWER budget.
    Examples:
      - "what timezone offset is in email X's headers"
        -> INVESTIGATION (needs the .eml body, not just the
        timeline event)
      - "what command line did payload.exe execute with"
        -> INVESTIGATION (needs Sysmon EID 1 raw content or
        process-create event body)
      - "what SHA-256 is suspicious.bin"
        -> INVESTIGATION (needs to hash the file)
      - "what user-agent downloaded tools.zip"
        -> INVESTIGATION (needs HTTP log body, not just the
        request metadata)

    Other examples:
      - "did the user pivot from email to lateral movement"
        -> INVESTIGATION (multi-stage causal reasoning)
      - "explain the suspicious activity for user X"
        -> INVESTIGATION (open-ended forensic analysis)
      - "tag every event matching foo with bar"
        -> ACTION (sketch mutation, not a question)

    When in doubt between QUICK_ANSWER and INVESTIGATION,
    prefer INVESTIGATION.  Cost asymmetry: a wrongly-routed
    QUICK_ANSWER question always returns "Insufficient
    evidence" with an escalation hint (1 LLM call wasted, the
    analyst then re-runs); a wrongly-routed INVESTIGATION
    answers correctly but uses a couple of extra iterations
    (~30 seconds and a few LLM calls).  Always prefer the
    correct-answer outcome.
    """

    user_request: str = InputField(
        desc='The raw user request text.',
    )
    request_type: RequestType = OutputField(
        desc=(
            'Whether this is an investigative question, '
            'a direct action command, or a single '
            'factual lookup.'
        ),
    )


class ActionPlan(pydantic.BaseModel):
    """Structured plan for executing a user action command."""

    action_type: str = pydantic.Field(
        description=(
            'The type of action: label_events, '
            'remove_label, create_view, or delete_view.'
        ),
    )
    query_string: str | None = pydantic.Field(
        default=None,
        description=(
            'Query (in the sketch query language) '
            'selecting the target events. Required for '
            'label_events and '
            'remove_label.'
        ),
    )
    label_name: str | None = pydantic.Field(
        default=None,
        description='Label to apply or remove.',
    )
    view_name: str | None = pydantic.Field(
        default=None,
        description='Name for a saved view.',
    )
    description: str = pydantic.Field(
        description=(
            'Human-readable summary of the planned '
            'action.'
        ),
    )


class PlanAction(PromptSpec):
    """Translate a user command into Timesketch operations.

    The user wants to perform a specific action on sketch
    data.  Produce a structured action plan describing
    what query to run and what mutation to apply.
    """

    user_command: str = InputField(
        desc='The natural-language action command.',
    )
    schema_description: str = InputField(
        desc=(
            'Compact description of the sketch schema '
            '(fields, data sources, time range).'
        ),
    )
    available_fields: str = InputField(
        desc='JSON list of available field names.',
    )
    action_plan: ActionPlan = OutputField(
        desc='Structured plan for the action.',
    )
