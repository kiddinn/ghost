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
"""Human-in-the-loop analyst feedback management."""

from __future__ import annotations

import dataclasses
import logging
from typing import TYPE_CHECKING, Callable

import dspy

if TYPE_CHECKING:
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.sigs.assessment import (
        InvestigationAssessment,
    )
    from ghost_investigator.sigs.decomposition import (
        SubQuestion,
    )
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )

from ghost_investigator.config import get_agent_lm


logger = logging.getLogger(
    'ghost_investigator.analyst_feedback'
)


_ACCEPT_TOKENS = frozenset({
    '', 'a', 'accept', 'ok', 'okay', 'yes', 'proceed',
    'continue',
})


@dataclasses.dataclass
class PostVerificationDecision:
    """Parsed analyst response to a post_verification prompt.

    ``kind`` is one of ``'accept'``, ``'override'``, or
    ``'more'``. The other fields are only populated for the
    matching kind.

    Attributes:
        kind: Decision kind.
        grounded_indices: 1-based indices of unresolved
            verifications the analyst wants treated as
            GROUNDED. Populated only when ``kind == 'override'``.
        extra_guidance: Free-text guidance the orchestrator
            appends to each remediation directive on a single
            off-budget rerun. Populated only when
            ``kind == 'more'``.
    """

    kind: str
    grounded_indices: list[int] = dataclasses.field(
        default_factory=list,
    )
    extra_guidance: str = ''


def parse_post_verification_response(
    response: str,
    unresolved_count: int,
) -> PostVerificationDecision:
    """Parse an analyst's reply to a post_verification prompt.

    Recognised forms (case-insensitive on the prefix; the
    guidance body in ``more:`` keeps original casing):

    - ``""`` / ``"accept"`` / ``"a"`` / ``"ok"`` -> accept.
    - ``"grounded: 1, 3"`` or ``"b: 2"`` -> override the
      named (1-based) unresolved verifications to GROUNDED.
      Indices outside ``[1, unresolved_count]`` are dropped;
      a response with no valid indices falls back to accept.
    - ``"more: <text>"`` or ``"c: <text>"`` -> request one
      off-budget remediation round using ``<text>`` as
      additional guidance. Empty guidance falls back to
      accept.

    Anything else also falls back to accept; the conservative
    default is to let the demotion machinery run rather than
    misinterpret an ambiguous response.
    """
    raw = response or ''
    stripped = raw.strip()
    lower = stripped.lower()

    if lower in _ACCEPT_TOKENS:
        return PostVerificationDecision(kind='accept')

    for prefix in ('grounded:', 'b:', 'grounded ', 'b '):
        if lower.startswith(prefix):
            body = stripped[len(prefix):].strip()
            indices: list[int] = []
            for part in body.split(','):
                token = part.strip()
                if not token:
                    continue
                try:
                    value = int(token)
                except ValueError:
                    continue
                if 1 <= value <= unresolved_count:
                    indices.append(value)
            if indices:
                return PostVerificationDecision(
                    kind='override',
                    grounded_indices=indices,
                )
            return PostVerificationDecision(kind='accept')

    for prefix in ('more:', 'c:', 'more ', 'c '):
        if lower.startswith(prefix):
            body = stripped[len(prefix):].strip()
            if body:
                return PostVerificationDecision(
                    kind='more',
                    extra_guidance=body,
                )
            return PostVerificationDecision(kind='accept')

    return PostVerificationDecision(kind='accept')


def build_guidance_summary(
    records: list[dict],
) -> str:
    """Build a plain-text summary of analyst directives.

    Concatenates non-empty analyst responses into a single
    string used as the ``analyst_guidance`` input to
    downstream DSPy signatures.

    Args:
        records: Accumulated HITL interaction records
            from ``state.analyst_guidance``.

    Returns:
        Plain-text guidance summary, or empty string when
        no analyst response is present.
    """
    lines: list[str] = []
    for record in records:
        response = (record.get('response') or '').strip()
        if not response:
            continue
        decision = record.get(
            'decision_point', 'unknown',
        )
        question = (record.get('question') or '').strip()
        if question:
            lines.append(
                'At {0:s} (asked: {1:s}): {2:s}'.format(
                    decision, question, response,
                )
            )
        else:
            lines.append(
                'At {0:s}: {1:s}'.format(
                    decision, response,
                )
            )
    return '\n'.join(lines)


def should_ask_human(
    decision_point: str,
    situation: str,
    human_query_fn: Callable | None,
    should_ask_module: object,
    config: 'InvestigatorConfig',
) -> tuple[bool, str, list[str]]:
    """Use the LLM to decide whether to consult the analyst.

    Returns ``(False, '', [])`` when no callback is
    registered or the gating call fails.

    Args:
        decision_point: Identifier for the kind of
            decision being made.
        situation: Plain-text description of the
            current state passed to the LLM.
        human_query_fn: Callback for human interaction,
            or None when HITL is disabled.
        should_ask_module: DSPy module for the gate.
        config: Investigator configuration.

    Returns:
        Tuple of (should_ask, question_for_analyst,
        options).
    """
    if human_query_fn is None:
        return False, '', []
    try:
        lm = get_agent_lm(config, 'investigator')
        with dspy.context(lm=lm):
            result = should_ask_module(
                decision_point=decision_point,
                situation=situation,
            )
    except (
        ValueError, AttributeError, RuntimeError,
    ) as exception:
        logger.debug(
            'ShouldAskHuman gate failed: %s',
            exception,
        )
        return False, '', []
    return (
        bool(result.should_ask),
        (result.question_for_analyst or '').strip(),
        list(result.options or []),
    )


def ask_human(
    state_analyst_guidance: list[dict],
    decision_point: str,
    question_for_analyst: str,
    options: list[str] | None,
    human_query_fn: Callable | None,
    audit_fn: Callable | None = None,
    notify_fn: Callable | None = None,
) -> tuple[str, str]:
    """Invoke the human-query callback with timeout safety.

    Args:
        state_analyst_guidance: Mutable list of HITL
            interaction records (will be appended to).
        decision_point: Identifier for the decision.
        question_for_analyst: Question for the analyst.
        options: Optional explicit choices.
        human_query_fn: Callback, or None when disabled.
        audit_fn: Optional audit logging callback.
        notify_fn: Optional notification callback.

    Returns:
        Tuple of (analyst_response, updated_guidance_summary).
    """
    if human_query_fn is None:
        return '', build_guidance_summary(
            state_analyst_guidance,
        )

    response = ''
    error: str | None = None
    try:
        response = human_query_fn(
            question_for_analyst, options,
        ) or ''
    except (
        OSError, ValueError, RuntimeError, TimeoutError,
    ) as exception:
        error = '{0!s}'.format(exception)
        logger.warning(
            'Human query callback failed: %s',
            exception,
        )

    record = {
        'decision_point': decision_point,
        'question': question_for_analyst,
        'options': list(options or []),
        'response': response,
    }
    if error:
        record['error'] = error
    state_analyst_guidance.append(record)
    summary = build_guidance_summary(
        state_analyst_guidance,
    )

    if audit_fn:
        audit_fn(
            'ask_human',
            'orchestrator',
            {
                'decision_point': decision_point,
                'question': question_for_analyst[:200],
            },
            {
                'response': response[:200],
                'error': error,
            },
        )
    if notify_fn:
        notify_fn(
            'analyst_consulted',
            {
                'decision_point': decision_point,
                'question': question_for_analyst,
                'response': response,
            },
        )
    return response, summary


def consult_analyst(
    state_analyst_guidance: list[dict],
    decision_point: str,
    situation: str,
    human_query_fn: Callable | None,
    should_ask_module: object,
    config: 'InvestigatorConfig',
    audit_fn: Callable | None = None,
    notify_fn: Callable | None = None,
) -> tuple[str, str]:
    """Gate via LLM and ask the analyst when warranted.

    Args:
        state_analyst_guidance: Mutable list of HITL records.
        decision_point: Decision identifier.
        situation: Situation summary for the gate.
        human_query_fn: Callback, or None when disabled.
        should_ask_module: DSPy module for the gate.
        config: Investigator configuration.
        audit_fn: Optional audit logging callback.
        notify_fn: Optional notification callback.

    Returns:
        Tuple of (analyst_response, updated_guidance_summary).
    """
    should_ask, prompt, options = should_ask_human(
        decision_point, situation,
        human_query_fn, should_ask_module, config,
    )
    if not should_ask or not prompt:
        return '', build_guidance_summary(
            state_analyst_guidance,
        )
    return ask_human(
        state_analyst_guidance,
        decision_point, prompt, options,
        human_query_fn, audit_fn, notify_fn,
    )
