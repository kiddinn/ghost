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
"""Module-level registry of :class:`ExtractionWorker` plugins.

Plugins import :func:`register` and apply it as a class decorator;
the decorator instantiates the class and stores the instance keyed
by ``.name``. Lookup by name (the dispatcher), filtering by
``applies_to`` (the dispatcher), and LLM-facing formatting (the
DSPy sig wiring) all read from this module.

Single source of truth: adding a new plugin file is the ONLY action
required to make a new worker visible to both the LLM and the
dispatcher.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .base import ExtractionWorker


logger = logging.getLogger(__name__)


_REGISTRY: dict[str, 'ExtractionWorker'] = {}


def register(cls):
    """Class decorator that registers an :class:`ExtractionWorker`.

    The class is instantiated immediately (workers are stateless
    singletons). Re-registering the same ``name`` overwrites the
    previous entry with a warning -- handy for tests, surprising
    in production.

    Returns the class unchanged so the decorator is invisible to
    callers that hold a reference to the class itself.
    """
    instance = cls()
    name = instance.name
    if name in _REGISTRY:
        logger.warning(
            'ExtractionWorker %r re-registered (replacing %r with %r)',
            name, _REGISTRY[name], instance,
        )
    _REGISTRY[name] = instance
    return cls


def lookup(name: str) -> 'ExtractionWorker | None':
    """Return the worker registered under ``name`` or ``None``."""
    return _REGISTRY.get(name)


def all_workers() -> list['ExtractionWorker']:
    """Return all registered workers as a list, sorted by name."""
    return [_REGISTRY[n] for n in sorted(_REGISTRY)]


def applicable_workers(local_path: str) -> list['ExtractionWorker']:
    """Workers that pass their ``applies_to`` probe for ``local_path``.

    A worker that raises during ``applies_to`` is silently dropped --
    a buggy probe must not break the dispatcher.
    """
    out: list['ExtractionWorker'] = []
    for worker in all_workers():
        try:
            if worker.applies_to(local_path):
                out.append(worker)
        except Exception as exc:  # noqa: BLE001 -- defensive
            logger.warning(
                'extractor %r raised during applies_to(%r): %r',
                worker.name, local_path, exc,
            )
    return out


def names(workers) -> list[str]:
    """Return just the names from a list of workers."""
    return [w.name for w in workers]


def format_for_llm(workers) -> str:
    """Format ``workers`` as the input string shown to the LLM.

    Output shape, one worker per line::

        grep: Match lines against a POSIX regex. | pattern: regex like '^Date:'
        json: Extract a value from a JSON document by dotted path. | pattern: 'a.b[0].c'

    Consumed by ``ExtractFromArtefact``'s ``available_workers``
    input. Designed so adding a new plugin makes its description
    and pattern syntax visible to the LLM with zero edits to the
    sig docstring.
    """
    return '\n'.join(
        '{0}: {1} | pattern: {2}'.format(
            w.name, w.description, w.pattern_help,
        )
        for w in workers
    )
