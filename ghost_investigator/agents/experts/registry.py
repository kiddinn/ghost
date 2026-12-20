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
"""Module-level registry of :class:`PlatformExpert` plugins.

Plugins import :func:`register` and apply it as a class decorator;
the decorator instantiates the class and stores the instance keyed
by ``.name``. Three consumers read from this module:

- ``platform_detection.detect_all_platforms`` -- calls
  :func:`score_all` to rank platforms by signal strength.
- ``manager.create_default_agents`` -- iterates
  :func:`all_experts` to know which optional expert agents to
  attempt to construct.
- ``pipeline._build_run_context`` -- iterates :func:`names` to
  assemble the ``platform_experts`` dict passed to the runner.

Single source of truth: adding a new plugin file is the ONLY
action required to make a new platform visible to detection,
agent construction, and runner wiring.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ghost_investigator.sigs.query import SchemaSummary

    from .base import PlatformExpert


logger = logging.getLogger(__name__)


_REGISTRY: dict[str, 'PlatformExpert'] = {}


def register(cls):
    """Class decorator that registers a :class:`PlatformExpert`.

    The class is instantiated immediately (experts are stateless
    singletons). The instance MUST expose a non-empty ``name``;
    otherwise registration raises -- a silent skip would let a
    typo hide a missing platform.

    Re-registering the same ``name`` overwrites the previous
    entry with a warning -- handy for tests, surprising in
    production.

    Returns the class unchanged so the decorator is invisible to
    callers that hold a reference to the class itself.
    """
    instance = cls()
    name = instance.name
    if not name:
        raise ValueError(
            'PlatformExpert {0!r} has no .name; refusing to '
            'register an unnamed plugin.'.format(cls),
        )
    if name in _REGISTRY:
        logger.warning(
            'PlatformExpert %r re-registered '
            '(replacing %r with %r)',
            name, _REGISTRY[name], instance,
        )
    _REGISTRY[name] = instance
    return cls


def lookup(name: str) -> 'PlatformExpert | None':
    """Return the expert registered under ``name`` or ``None``."""
    return _REGISTRY.get(name)


def all_experts() -> list['PlatformExpert']:
    """Return all registered experts as a list, sorted by name."""
    return [_REGISTRY[n] for n in sorted(_REGISTRY)]


def names() -> list[str]:
    """Return the sorted list of registered platform names."""
    return sorted(_REGISTRY)


def score_all(
    question_lower: str,
    schema: 'SchemaSummary | None',
) -> dict[str, int]:
    """Score every registered platform against the question+schema.

    Returns a dict mapping platform name to non-negative score.
    Platforms whose ``applies_to`` raises are silently dropped --
    a buggy plugin must not break detection. Callers typically
    filter ``score > 0`` and sort by score descending.
    """
    scores: dict[str, int] = {}
    for expert in all_experts():
        try:
            scores[expert.name] = expert.applies_to(
                question_lower, schema,
            )
        except Exception as exc:  # noqa: BLE001 -- defensive
            logger.warning(
                'PlatformExpert %r raised during '
                'applies_to: %r',
                expert.name, exc,
            )
            scores[expert.name] = 0
    return scores


def clear_registry() -> None:
    """Remove all registered platforms.

    Intended for tests only -- mirrors
    :meth:`AgentManager.clear_registry`. Production code never
    calls this; the registry is populated once at import time and
    stays populated for the process lifetime.
    """
    _REGISTRY.clear()
