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
"""Minimal LLM usage capture from DSPy's global call history.

The investigator's own accounting (``InvestigationUsage``) is the
primary source; this window over every LM call in the process is
kept as a cross-check for calls the investigation did not attribute.
"""

from __future__ import annotations

import collections
import dataclasses
from typing import Any

from ghost_investigator import llm_runtime


@dataclasses.dataclass
class UsageTotals:
    """Aggregated usage for a slice of LLM calls."""

    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cached_input_tokens: int = 0
    cost_usd: float = 0.0
    cost_known: bool = True
    calls_by_model: dict[str, int] = dataclasses.field(
        default_factory=dict,
    )

    def to_dict(self) -> dict:
        """Return a JSON-serialisable dict."""
        return dataclasses.asdict(self)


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


class UsageWindow:
    """Captures DSPy history entries recorded between start and stop.

    DSPy keeps a bounded global history (``MAX_HISTORY_SIZE``); a run
    that exceeds it would drop early entries, which is flagged via
    ``truncated``.
    """

    def __init__(self) -> None:
        self._first: str | None = None
        self.truncated = False

    def start(self) -> None:
        """Mark the beginning of the window."""
        self._first = (
            llm_runtime.GLOBAL_HISTORY[-1].get('uuid')
            if llm_runtime.GLOBAL_HISTORY else None
        )

    def entries(self) -> list[dict]:
        """Return history entries recorded since ``start``."""
        history = llm_runtime.GLOBAL_HISTORY
        if self._first is None:
            return list(history)
        for index in range(len(history) - 1, -1, -1):
            if history[index].get('uuid') == self._first:
                return list(history[index + 1:])
        self.truncated = True
        return list(history)

    def totals(self) -> UsageTotals:
        """Sum usage and cost over the window."""
        totals = UsageTotals()
        by_model: collections.Counter = collections.Counter()
        for entry in self.entries():
            totals.calls += 1
            by_model[str(entry.get('model'))] += 1
            usage = entry.get('usage') or {}
            totals.input_tokens += _as_int(
                _get(usage, 'prompt_tokens') or _get(usage, 'input_tokens'),
            )
            totals.output_tokens += _as_int(
                _get(usage, 'completion_tokens')
                or _get(usage, 'output_tokens'),
            )
            details = _get(usage, 'prompt_tokens_details')
            totals.cached_input_tokens += _as_int(
                _get(details, 'cached_tokens')
                or _get(usage, 'cache_read_input_tokens'),
            )
            cost = entry.get('cost')
            if cost is None:
                totals.cost_known = False
            else:
                totals.cost_usd += float(cost)
        totals.calls_by_model = dict(by_model)
        return totals
