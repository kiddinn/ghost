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
"""Protocol for the report formatter plugin layer.

Each plugin module under ``ghost_investigator/cli/formatters/``
declares one :class:`ReportFormatter` and registers it via
:func:`registry.register`. The CLI's ``--report`` flag enumerates
registered formatters; ``_run_single`` / ``_run_interactive``
iterate the requested formats and dispatch each result to every
formatter whose :meth:`accepts` returns ``True``.

Each formatter owns its destination:

- ``story`` writes a Timesketch Story (server-side side effect;
  no stdout body).
- ``markdown`` / ``json`` write to stdout or to ``--output PATH``.
- ``html`` writes to ``--output PATH`` (self-contained file).

Standalone formats (markdown / json / html) re-query Timesketch
at render time via ``tag:<EvidenceRef.tag>`` so the output
artifact carries inlined event tables that don't require
Timesketch access to consume.
"""

from __future__ import annotations

from typing import Protocol, runtime_checkable


@runtime_checkable
class ReportFormatter(Protocol):
    """Plugin contract for one output format.

    Implementations are stateless singletons: the registry
    instantiates each class once at registration time and reuses
    the instance. Plugins MUST NOT hold per-call state on
    ``self``.

    The four capability flags below let the CLI dispatcher
    validate ``--report`` / ``--output`` combinations up front,
    before any formatter runs.
    """

    # Short canonical identifier (``'story'``, ``'markdown'``,
    # ``'json'``, ``'html'``). Lower-case, no spaces. Becomes a
    # valid ``--report <name>`` choice.
    name: str

    # One-line description shown in ``--help``. Keep under 90
    # chars and start with a verb ("Save ...", "Render ...",
    # "Emit ...").
    description: str

    # True when ``render`` needs the authenticated Timesketch
    # sketch object (e.g. ``story`` calls
    # ``ts_tools.save_story(...)``). Dispatcher skips with a
    # warning when no sketch is available.
    requires_sketch: bool

    # True when ``render`` needs ``ts_tools`` for re-querying
    # events to inline into the output artifact. False for pure
    # in-memory renderers.
    requires_ts_tools: bool

    # True when ``--output PATH`` is a meaningful destination for
    # this formatter. False for ``story`` (server-side write;
    # PATH would be ignored, so the dispatcher errors loudly
    # instead).
    supports_path: bool

    # True when ``--output PATH`` is REQUIRED (e.g. ``html``,
    # which would be unusable as stdout). Implies
    # ``supports_path``.
    requires_path: bool

    def accepts(self, result: object) -> bool:
        """Whether this formatter can render the given result.

        The dispatcher passes the same result to every selected
        formatter; ``accepts`` lets each formatter opt out of
        kinds it doesn't handle (e.g. ``markdown`` skips
        QuickAnswer / Action results since those bypass the
        three-section renderer).

        MUST be cheap (a few ``isinstance`` checks) and
        side-effect free.
        """
        ...

    def render(
        self,
        result: object,
        *,
        sketch: object | None = None,
        ts_tools: object | None = None,
        path: str | None = None,
        event_sample_size: int = 20,
    ) -> None:
        """Emit the report.

        Args:
            result: The ``InvestigationResult`` /
                ``QuickAnswerResult`` / ``ActionResult`` to
                render. Implementations ``isinstance``-check or
                rely on duck-typing as appropriate.
            sketch: The Timesketch Sketch object. None when the
                CLI ran without a sketch (e.g. local-only
                rendering of a saved result -- not a v1 path,
                but the parameter is here so future callers
                don't have to expand the signature).
            ts_tools: ``TimesketchTools`` instance for re-query.
                None when ``requires_ts_tools=False``.
            path: When set, write the formatted output to this
                filesystem path instead of stdout. Formatters
                that do not support file output ignore this
                argument (the CLI rejects mismatches before
                dispatch).
            event_sample_size: Per-``EvidenceRef`` cap on inlined
                events for markdown / json / html. ``0`` disables
                inlining; the output keeps counts but omits
                tables. Ignored by ``story``.

        Implementations route progress / status messages to
        stderr (``click.echo(..., err=True)``) so the stdout
        stream stays clean for piping.
        """
        ...
