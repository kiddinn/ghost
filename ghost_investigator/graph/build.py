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
"""Graph build factory.

Single dispatch point that picks the framework-specific builder.
Burr is the only framework. The factory stays the one place that
knows about it, so a future swap stays local.
"""

from __future__ import annotations

from pathlib import Path
from typing import Literal

from ghost_investigator.graph.state import GraphState, RunContext


Framework = Literal['burr']


def build_graph(
    framework: Framework,
    ctx: RunContext,
    initial_state: GraphState,
    *,
    run_attempt: int = 0,
    db_path: Path | str | None = None,
):
    """Build the investigation graph.

    Args:
        framework: ``'burr'``.
        ctx: Per-run injected dependencies. Must have
            ``legacy_orchestrator`` populated (Step 4 hard-requires
            it; Step 8 lifts the requirement).
        initial_state: Starting :class:`GraphState`. Caller (CLI /
            facade) constructs it with at minimum ``question`` and
            ``sketch_id``; resume paths populate more from a
            checkpoint.
        run_attempt: Sequence number for repeated runs of the same
            investigation. Combined with ``ctx.investigation_id`` to
            form the framework's per-run identifier so each attempt
            persists under a distinct id.
        db_path: Optional path for framework-native checkpointing.
            When ``None`` and ``ctx.cache_dir`` is set, defaults to
            ``ctx.cache_dir / "graph_state.db"``. ``None`` plus a
            missing ``cache_dir`` skips persistence (useful for tests).

    Returns:
        A built application object whose ``.run(...)`` advances the
        investigation. The exact type is framework-specific; callers
        should treat it as opaque and rely on the Step 6 host loop
        for resume semantics.
    """
    if framework == 'burr':
        from ghost_investigator.graph.build_burr import (
            build_burr_app,
        )
        return build_burr_app(
            ctx,
            initial_state,
            run_attempt=run_attempt,
            db_path=db_path,
        )
    raise ValueError(
        'Unknown framework {0!r}; supported: "burr".'
        .format(framework),
    )
