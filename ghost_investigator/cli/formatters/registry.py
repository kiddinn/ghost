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
"""Module-level registry of :class:`ReportFormatter` plugins.

Plugins import :func:`register` and apply it as a class decorator;
the decorator instantiates the class and stores the instance keyed
by ``.name``. Two consumers read from this module:

- ``cli.main`` -- enumerates :func:`names` at click-load time to
  populate the ``--report`` ``click.Choice``.
- ``cli.runner`` / ``cli.interactive`` -- call :func:`lookup` to
  dispatch each chosen format.

Single source of truth: adding a new formatter file is the ONLY
action required to make a new ``--report`` choice available.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .base import ReportFormatter


logger = logging.getLogger(__name__)


_REGISTRY: dict[str, 'ReportFormatter'] = {}


def register(cls):
    """Class decorator that registers a :class:`ReportFormatter`.

    The class is instantiated immediately (formatters are
    stateless singletons). The instance MUST expose a non-empty
    ``name``; otherwise registration raises -- a silent skip
    would let a typo hide a missing format.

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
            'ReportFormatter {0!r} has no .name; refusing to '
            'register an unnamed plugin.'.format(cls),
        )
    if name in _REGISTRY:
        logger.warning(
            'ReportFormatter %r re-registered '
            '(replacing %r with %r)',
            name, _REGISTRY[name], instance,
        )
    _REGISTRY[name] = instance
    return cls


def lookup(name: str) -> 'ReportFormatter | None':
    """Return the formatter registered under ``name`` or ``None``."""
    return _REGISTRY.get(name)


def all_formatters() -> list['ReportFormatter']:
    """Return all registered formatters sorted by name."""
    return [_REGISTRY[n] for n in sorted(_REGISTRY)]


def names() -> list[str]:
    """Return the sorted list of registered formatter names."""
    return sorted(_REGISTRY)


def clear_registry() -> None:
    """Remove all registered formatters. Intended for tests only."""
    _REGISTRY.clear()
