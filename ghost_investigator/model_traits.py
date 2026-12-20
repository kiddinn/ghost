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
"""Request-shaping traits of current-generation models.

A small, name-based table: which models reject sampling parameters,
which reason natively (so prompt-level chain-of-thought is redundant),
and which need a minimum output budget. Unknown models get the
permissive defaults; a configured ``reasoning_effort`` marks any model
as reasoning.
"""

from __future__ import annotations

import dataclasses
import re


REASONING_EFFORTS = (
    'none', 'minimal', 'low', 'medium', 'high', 'xhigh', 'max',
)

# Output budget OpenAI reasoning models need (DSPy enforces it).
_OPENAI_REASONING_MIN_TOKENS = 16000


@dataclasses.dataclass(frozen=True)
class ModelTraits:
    """How requests to a model must be shaped.

    Attributes:
        rejects_sampling: The API rejects ``temperature`` and friends.
        native_reasoning: The model thinks before answering by default.
        min_max_tokens: Smallest ``max_tokens`` the model accepts, if
            any.
    """

    rejects_sampling: bool = False
    native_reasoning: bool = False
    min_max_tokens: int | None = None


# Claude 5.x and later, Opus 4.7/4.8, Fable, Mythos: adaptive thinking
# on by default and non-default sampling parameters return 400.
_CLAUDE_REASONING = re.compile(
    r'claude-(?:opus|sonnet|haiku)-(?:[5-9]|\d{2})'
    r'|claude-opus-4-[7-9]|claude-fable|claude-mythos|^fable|^mythos',
)
# OpenAI o-series and gpt-5 family, except the non-reasoning -chat
# variants.
_OPENAI_REASONING = re.compile(r'^(?:o[1-9]|gpt-5)')
_GEMINI_THINKING = re.compile(r'gemini-(?:2\.5|[3-9])')


def model_traits(model: str) -> ModelTraits:
    """Return the traits for a model name.

    Args:
        model: Model name, with or without a provider prefix
            (``anthropic/claude-haiku-5-5`` or ``claude-haiku-5-5``).

    Returns:
        The matching traits, or permissive defaults when unknown.
    """
    name = model.lower().rsplit('/', 1)[-1]
    if _CLAUDE_REASONING.search(name):
        return ModelTraits(rejects_sampling=True, native_reasoning=True)
    if _OPENAI_REASONING.search(name) and '-chat' not in name:
        return ModelTraits(
            rejects_sampling=True,
            native_reasoning=True,
            min_max_tokens=_OPENAI_REASONING_MIN_TOKENS,
        )
    if _GEMINI_THINKING.search(name):
        return ModelTraits(native_reasoning=True)
    return ModelTraits()


def lm_reasons_natively(lm: object) -> bool:
    """Whether an LM thinks on its own, making prompt CoT redundant.

    Args:
        lm: A ``dspy.LM``-like object, or None.

    Returns:
        True when the model reasons by default, or when a reasoning
        effort other than ``none`` is configured on it.
    """
    if lm is None:
        return False
    effort = (getattr(lm, 'kwargs', None) or {}).get('reasoning_effort')
    if effort:
        return effort != 'none'
    model = getattr(lm, 'model', None)
    return isinstance(model, str) and model_traits(model).native_reasoning
