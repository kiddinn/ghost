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
"""Per-call LLM token, cost and latency accounting.

Every LM call made through ``UsageRecordingLM`` reports the history
entry DSPy builds for it (token usage plus DSPy's cost estimate).
``module_call`` turns the entries recorded during one module call
into a single record, tagged with the signature name, the graph node
active at the time (``node_scope``) and the call's wall-clock time.
``InvestigationUsage`` aggregates those records; it lives on the
graph state, so checkpoints, the audit log and ``--json-output``
carry the same numbers.

Scopes are ``contextvars``, so they follow DSPy's worker threads
(``asyncio.to_thread`` copies the context).
"""

from __future__ import annotations

import contextlib
import contextvars
import time
from collections.abc import Iterator
from typing import Any

import dspy
import pydantic

from ghost_investigator import llm_calls


class UsageBucket(pydantic.BaseModel):
    """Summed usage for a set of LM calls."""

    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    cache_write_tokens: int = 0
    reasoning_tokens: int = 0
    cost_usd: float = 0.0
    # Calls whose cost DSPy could not estimate (cost_usd undercounts).
    unpriced_calls: int = 0
    latency_seconds: float = 0.0

    @property
    def total_tokens(self) -> int:
        """Input plus output tokens."""
        return self.input_tokens + self.output_tokens

    def plus(self, other: 'UsageBucket') -> 'UsageBucket':
        """Return the field-wise sum of two buckets."""
        return UsageBucket(**{
            name: getattr(self, name) + getattr(other, name)
            for name in UsageBucket.model_fields
        })


class CallRecord(pydantic.BaseModel):
    """Usage of one module call (one or more LM calls)."""

    signature: str
    node: str
    model: str
    usage: UsageBucket


def _add_to(
    table: dict[str, UsageBucket], key: str, usage: UsageBucket,
) -> dict[str, UsageBucket]:
    updated = dict(table)
    updated[key] = updated.get(key, UsageBucket()).plus(usage)
    return updated


class InvestigationUsage(pydantic.BaseModel):
    """Usage totals for one investigation, with breakdowns."""

    total: UsageBucket = pydantic.Field(default_factory=UsageBucket)
    by_node: dict[str, UsageBucket] = pydantic.Field(default_factory=dict)
    by_signature: dict[str, UsageBucket] = pydantic.Field(
        default_factory=dict,
    )
    by_model: dict[str, UsageBucket] = pydantic.Field(default_factory=dict)

    def merged(self, records: list[CallRecord]) -> 'InvestigationUsage':
        """Return a copy with ``records`` added."""
        result = self
        for record in records:
            result = InvestigationUsage(
                total=result.total.plus(record.usage),
                by_node=_add_to(result.by_node, record.node, record.usage),
                by_signature=_add_to(
                    result.by_signature, record.signature, record.usage,
                ),
                by_model=_add_to(
                    result.by_model, record.model, record.usage,
                ),
            )
        return result

    def summary(self) -> str:
        """One-line human summary."""
        total = self.total
        cost = '${0:.4f}'.format(total.cost_usd)
        if total.unpriced_calls:
            cost += ' (+{0} unpriced calls)'.format(total.unpriced_calls)
        return (
            '{0} LLM calls, {1} input ({2} cached) / {3} output tokens, '
            '{4}, {5:.1f}s in LLM calls'.format(
                total.calls, total.input_tokens,
                total.cached_input_tokens, total.output_tokens, cost,
                total.latency_seconds,
            )
        )


def _get(obj: Any, key: str) -> Any:
    if obj is None:
        return None
    if isinstance(obj, dict):
        return obj.get(key)
    return getattr(obj, key, None)


def _as_int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def bucket_from_entry(entry: dict) -> UsageBucket:
    """Convert one DSPy history entry into a usage bucket.

    DSPy reports usage in the OpenAI shape for every provider
    (``prompt_tokens``, ``prompt_tokens_details.cached_tokens``,
    ``completion_tokens_details.reasoning_tokens``); the Anthropic
    names are accepted as a fallback.
    """
    usage = entry.get('usage') or {}
    prompt_details = _get(usage, 'prompt_tokens_details')
    completion_details = _get(usage, 'completion_tokens_details')
    cost = entry.get('cost')
    return UsageBucket(
        calls=1,
        input_tokens=_as_int(
            _get(usage, 'prompt_tokens') or _get(usage, 'input_tokens'),
        ),
        output_tokens=_as_int(
            _get(usage, 'completion_tokens')
            or _get(usage, 'output_tokens'),
        ),
        cached_input_tokens=_as_int(
            _get(prompt_details, 'cached_tokens')
            or _get(usage, 'cache_read_input_tokens'),
        ),
        cache_write_tokens=_as_int(
            _get(prompt_details, 'cache_creation_tokens')
            or _get(usage, 'cache_creation_input_tokens'),
        ),
        reasoning_tokens=_as_int(
            _get(completion_details, 'reasoning_tokens'),
        ),
        cost_usd=float(cost) if cost is not None else 0.0,
        unpriced_calls=0 if cost is not None else 1,
    )


# Entries recorded by the innermost open ``module_call``.
_ENTRIES: contextvars.ContextVar[list | None] = contextvars.ContextVar(
    'usage_entries', default=None,
)
# Records collected by the innermost open ``node_scope``.
_RECORDS: contextvars.ContextVar[list | None] = contextvars.ContextVar(
    'usage_records', default=None,
)
_NODE: contextvars.ContextVar[str] = contextvars.ContextVar(
    'usage_node', default='',
)
# Signature of the innermost open ``module_call``.
_SIGNATURE: contextvars.ContextVar[str] = contextvars.ContextVar(
    'usage_signature', default='',
)
# Monotonic start time of the LM call in progress.
_CALL_STARTED: contextvars.ContextVar[float | None] = (
    contextvars.ContextVar('usage_call_started', default=None)
)


class UsageRecordingLM(dspy.LM):
    """``dspy.LM`` that reports each call to the open usage scope.

    Also feeds ``llm_calls`` when a call recording is open.
    """

    def __call__(self, *args: Any, **kwargs: Any) -> Any:
        token = _CALL_STARTED.set(time.monotonic())
        try:
            return super().__call__(*args, **kwargs)
        finally:
            _CALL_STARTED.reset(token)

    async def acall(self, *args: Any, **kwargs: Any) -> Any:
        token = _CALL_STARTED.set(time.monotonic())
        try:
            return await super().acall(*args, **kwargs)
        finally:
            _CALL_STARTED.reset(token)

    def update_history(self, entry: dict) -> None:
        entries = _ENTRIES.get()
        if entries is not None:
            entries.append(entry)
        if llm_calls.active():
            started = _CALL_STARTED.get()
            llm_calls.record(
                entry, signature=_SIGNATURE.get(), node=_NODE.get(),
                latency=(
                    None if started is None
                    else time.monotonic() - started
                ),
            )
        super().update_history(entry)


@contextlib.contextmanager
def module_call(signature: str) -> Iterator[None]:
    """Record the LM calls made inside the block as one ``CallRecord``.

    The record goes to the open ``node_scope``; outside one it is
    dropped. A nested ``module_call`` keeps its own entries.
    """
    entries: list[dict] = []
    token = _ENTRIES.set(entries)
    signature_token = _SIGNATURE.set(signature)
    start = time.monotonic()
    try:
        yield
    finally:
        elapsed = time.monotonic() - start
        _SIGNATURE.reset(signature_token)
        _ENTRIES.reset(token)
        records = _RECORDS.get()
        if entries and records is not None:
            usage = UsageBucket()
            for entry in entries:
                usage = usage.plus(bucket_from_entry(entry))
            usage.latency_seconds = elapsed
            records.append(CallRecord(
                signature=signature,
                node=_NODE.get() or 'unscoped',
                model=str(entries[-1].get('model') or 'unknown'),
                usage=usage,
            ))


@contextlib.contextmanager
def node_scope(node: str) -> Iterator[list[CallRecord]]:
    """Collect the ``CallRecord``s made while ``node`` runs.

    Yields the list the records are appended to.
    """
    records: list[CallRecord] = []
    records_token = _RECORDS.set(records)
    node_token = _NODE.set(node)
    try:
        yield records
    finally:
        _NODE.reset(node_token)
        _RECORDS.reset(records_token)


def live_usage(base: InvestigationUsage) -> InvestigationUsage:
    """``base`` plus the records collected so far in the open scope.

    Lets a budget check inside a node count the node's own calls,
    which are folded into the state only when the node returns.
    """
    return base.merged(list(_RECORDS.get() or []))


def open_call_tokens() -> int:
    """Input plus output tokens so far in the innermost ``module_call``.

    Lets a long-running module (the agentic worker) enforce its own
    token budget between LM calls.
    """
    total = 0
    for entry in _ENTRIES.get() or []:
        total += bucket_from_entry(entry).total_tokens
    return total
