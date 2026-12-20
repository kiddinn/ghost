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
"""Structured logging configuration for the investigator."""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import uuid
from typing import Iterator


class InvestigationContext:
    """Context-local state for the current investigation.

    Isolated per thread and per asyncio task via
    ``contextvars``.  Open a scope with
    :func:`investigation_scope` before starting a new
    investigation; concurrent investigations in the same
    process must not share a single context instance.
    """

    def __init__(self) -> None:
        self.investigation_id: str = ''
        self.iteration: int = 0
        self.agent: str = ''
        self.step: str = ''

    def new_investigation(self) -> str:
        """Generate and store a fresh investigation ID."""
        self.investigation_id = uuid.uuid4().hex[:12]
        self.iteration = 0
        self.agent = ''
        self.step = ''
        return self.investigation_id

    def to_dict(self) -> dict:
        result: dict[str, str | int] = {}
        if self.investigation_id:
            result['investigation_id'] = (
                self.investigation_id
            )
        if self.iteration:
            result['iteration'] = self.iteration
        if self.agent:
            result['agent'] = self.agent
        if self.step:
            result['step'] = self.step
        return result


_context_var: contextvars.ContextVar[
    InvestigationContext | None
] = contextvars.ContextVar(
    'ghost_investigation_context', default=None,
)


def get_context() -> InvestigationContext:
    """Return the investigation context for the current
    execution context.

    Creates and installs a fresh context lazily on first
    access so single-investigation callers need no explicit
    setup.  Concurrent investigations must each open an
    :func:`investigation_scope` so they do not share this
    lazy instance.
    """
    ctx = _context_var.get()
    if ctx is None:
        ctx = InvestigationContext()
        _context_var.set(ctx)
    return ctx


@contextlib.contextmanager
def investigation_scope(
    context: InvestigationContext | None = None,
) -> Iterator[InvestigationContext]:
    """Scope a fresh InvestigationContext to a with-block.

    Each concurrent investigation must open its own scope
    to avoid cross-investigation field leakage in logs and
    audit records.  On exit, the previous context is
    restored.

    Args:
        context: Optional existing context to install.
            When ``None`` a fresh :class:`InvestigationContext`
            is created.

    Yields:
        The context bound to the scope.
    """
    ctx = (
        context if context is not None
        else InvestigationContext()
    )
    token = _context_var.set(ctx)
    try:
        yield ctx
    finally:
        _context_var.reset(token)


class StructuredFormatter(logging.Formatter):
    """JSON log formatter with investigation context.

    Each log line is a JSON object containing:
    ``timestamp``, ``level``, ``logger``, ``message``,
    and any active investigation context fields
    (``investigation_id``, ``iteration``, ``agent``,
    ``step``).
    """

    def format(self, record: logging.LogRecord) -> str:
        entry: dict[str, object] = {
            'timestamp': self.formatTime(
                record, self.datefmt
            ),
            'level': record.levelname,
            'logger': record.name,
            'message': record.getMessage(),
        }
        ctx = get_context().to_dict()
        if ctx:
            entry['context'] = ctx
        if record.exc_info and record.exc_info[1]:
            entry['exception'] = str(
                record.exc_info[1]
            )
        return json.dumps(entry, default=str)


class InvestigationFilter(logging.Filter):
    """Injects investigation context into log records.

    Adds ``investigation_id``, ``iteration``, ``agent``,
    and ``step`` as record attributes so they are available
    to any formatter (not just StructuredFormatter).
    """

    def filter(
        self, record: logging.LogRecord,
    ) -> bool:
        ctx = get_context()
        record.investigation_id = ctx.investigation_id
        record.iteration = ctx.iteration
        record.agent = ctx.agent
        record.step = ctx.step
        return True


def configure_structured_logging(
    level: int = logging.WARNING,
    json_output: bool = False,
) -> None:
    """Configure logging for the investigator namespace.

    Args:
        level: Log level for the
            ``ghost_investigator`` logger hierarchy.
        json_output: When True, use JSON-structured output.
            When False, use human-readable format with
            context fields injected.
    """
    root_logger = logging.getLogger(
        'ghost_investigator'
    )
    root_logger.setLevel(level)

    if root_logger.handlers:
        return

    handler = logging.StreamHandler()
    handler.addFilter(InvestigationFilter())

    if json_output:
        handler.setFormatter(StructuredFormatter())
    else:
        handler.setFormatter(logging.Formatter(
            '%(asctime)s %(levelname)s %(name)s'
            ' [%(investigation_id)s i%(iteration)d]'
            ': %(message)s',
        ))

    root_logger.addHandler(handler)
