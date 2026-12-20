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
"""OpenRelik capability discovery + manifest plumbing (Step 10a).

Owns the early-graph node ``discover_openrelik_capabilities`` and the
``format_capabilities_for_prompt`` helper used by planner prompts and
the runner's artifact-dispatch logic.

Pinning policy (decided in graph_orchestrator_v1.md):

- Capabilities are discovered ONCE at run start and frozen in
  ``state.openrelik_capabilities`` for the entire run.
- Resume reads the pinned manifest from checkpoint rather than
  re-discovering, so the audit trail reflects the toolset that was
  on offer when each decision was made.
- Tools added server-side mid-run aren't seen until next run.

Failure handling: discovery failure (server unreachable, malformed
manifest) is non-fatal -- logs WARNING, returns empty manifest, and
the investigation proceeds as if no OpenRelik client were configured.
The downstream collection/retrieval/analysis nodes (10b/10c) all gate
on ``state.openrelik_capabilities`` being non-empty, so an empty
manifest cleanly degrades to the v1 pre-OpenRelik flow.
"""

from __future__ import annotations

import logging

from ghost_investigator.graph.state import (
    GraphState,
    RunContext,
)
from ghost_investigator.tools.openrelik_tools import (
    OpenRelikCapability,
)


logger = logging.getLogger(__name__)


# Length cap (characters) per capability description in prompt
# context. Keeps token usage bounded per ``feedback_token_usage_review``
# even if the server ships verbose descriptions.
_DEFAULT_DESC_CAP = 120


def discover_openrelik_capabilities(
    state: GraphState, ctx: RunContext,
) -> dict:
    """Pin the OpenRelik capability manifest into state.

    Runs once after ``init`` and before ``explore_schema``. Skipped
    in three cases:

    1. ``ctx.openrelik_tools is None`` -- OpenRelik not wired into
       this run; nothing to discover.
    2. ``state.openrelik_capabilities`` is already non-empty -- this
       is a resume from checkpoint; the pinned manifest is preserved
       so decisions made earlier in the run remain auditable.
    3. ``state.resumed_from_checkpoint`` is True even with an empty
       pinned manifest -- earlier run's discovery either failed or
       found nothing; honour that decision rather than re-discovering
       at a different point in the server's lifecycle.

    Returns ``{"openrelik_capabilities": (...)}`` on a fresh
    discovery, or ``{}`` (no state change) when skipping. Discovery
    errors are caught and logged as WARNING; the node returns an
    empty manifest so downstream gates degrade cleanly.
    """
    if ctx.openrelik_tools is None:
        logger.debug(
            'Skipping OpenRelik discovery: openrelik_tools is None.',
        )
        return {}
    if state.resumed_from_checkpoint:
        logger.info(
            'Skipping OpenRelik discovery on resume: %d pinned '
            'capabilities preserved from checkpoint.',
            len(state.openrelik_capabilities),
        )
        return {}
    if state.openrelik_capabilities:
        # Defensive: discover ran already on this run (shouldn't
        # happen in 10a wiring, but the guard keeps re-discovery
        # idempotent if a future edge re-enters the node).
        logger.debug(
            'OpenRelik discovery already pinned (%d capabilities); '
            'skipping re-discovery.',
            len(state.openrelik_capabilities),
        )
        return {}

    try:
        capabilities = ctx.openrelik_tools.discover_capabilities()
    except Exception as exc:  # noqa: BLE001 -- non-fatal by design
        logger.warning(
            'OpenRelik capability discovery failed: %r. '
            'Continuing investigation with empty manifest.',
            exc,
        )
        ctx.notify_fn('openrelik_discovery_failed', {'error': repr(exc)})
        return {'openrelik_capabilities': ()}

    capabilities = tuple(capabilities)
    logger.info(
        'Pinned %d OpenRelik capabilities for this run: %s',
        len(capabilities),
        ', '.join(cap.name for cap in capabilities) or '(none)',
    )
    ctx.notify_fn('openrelik_capabilities_pinned', {
        'count': len(capabilities),
        'names': [cap.name for cap in capabilities],
    })
    return {'openrelik_capabilities': capabilities}


def format_capabilities_for_prompt(
    capabilities: tuple[OpenRelikCapability, ...],
    *,
    category: str | None = None,
    max_desc_len: int = _DEFAULT_DESC_CAP,
) -> str:
    """Render ``capabilities`` as a compact string for LLM prompts.

    Used by:

    - ``DecomposeQuestion`` (no filter -- the planner sees all
      categories so it can frame sub-questions that exploit them).
    - ``AssessDataRequirements`` (10b, ``category='collection'``).
    - The sub-question runner's artifact-dispatch (10c,
      ``category in {'retrieval', 'analysis'}``; pass each
      separately to keep the two surfaces distinct).

    Output shape, one line per capability:

        ``- name | category | cost_class | description``

    Capabilities are emitted in their pinned order (the manifest's
    natural order) so prompts are deterministic across runs of the
    same investigation. Empty manifest renders as
    ``"(no OpenRelik capabilities available)"`` -- callers prompt
    around that string rather than special-casing emptiness in
    every sig.

    ``max_desc_len`` caps each description at the character limit
    (truncating with an ellipsis) so verbose server-side
    descriptions cannot blow up token usage.
    """
    if category is not None:
        filtered = tuple(
            cap for cap in capabilities if cap.category == category
        )
    else:
        filtered = capabilities

    if not filtered:
        return '(no OpenRelik capabilities available)'

    lines: list[str] = []
    for cap in filtered:
        description = cap.description
        if len(description) > max_desc_len:
            description = description[: max_desc_len - 1].rstrip() + '…'
        lines.append(
            '- {0:s} | {1:s} | {2:s} | {3:s}'.format(
                cap.name,
                cap.category,
                cap.cost_class,
                description,
            ),
        )
    return '\n'.join(lines)
