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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Registry of ``SearchBackend`` factories, keyed by name.

A backend plugin decorates a factory (usually its class) with
``@register('name')``. Config selects one with ``backend: <name>``;
``create(name, **kwargs)`` builds an instance for a sketch.
Backends are per-sketch and stateful, so the registry stores
factories, not instances.
"""

from __future__ import annotations

import collections.abc
import contextlib
import contextvars
import logging
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_BACKEND = 'timesketch'

_FACTORIES: dict[str, collections.abc.Callable[..., Any]] = {}

# The dialect code-built queries compile to in the current
# investigation. A ContextVar, so concurrent investigations (threads,
# asyncio tasks) on different backends do not see each other's.
_ACTIVE_DIALECT: contextvars.ContextVar = contextvars.ContextVar(
    'active_dialect', default=None,
)


def register(name: str):
    """Decorator registering a backend factory under ``name``.

    Args:
        name: Config value that selects the backend.

    Returns:
        A decorator that returns the factory unchanged.
    """
    if not name:
        raise ValueError('a backend needs a non-empty name')

    def decorator(factory):
        if name in _FACTORIES and _FACTORIES[name] is not factory:
            logger.warning('Backend %r re-registered.', name)
        _FACTORIES[name] = factory
        return factory

    return decorator


def names() -> list[str]:
    """Registered backend names, sorted."""
    _load_builtin()
    return sorted(_FACTORIES)


def create(name: str, **kwargs: Any):
    """Build the backend registered under ``name``.

    Raises:
        KeyError: When no backend has that name.
    """
    _load_builtin()
    factory = _FACTORIES.get(name)
    if factory is None:
        raise KeyError('unknown search backend {0!r}; known: {1!s}'.format(
            name, ', '.join(sorted(_FACTORIES)) or 'none'))
    return factory(**kwargs)


def dialect_for(name: str):
    """A fresh instance of the dialect backend ``name`` speaks.

    Backend factories expose their dialect class as ``dialect_class``.

    Raises:
        KeyError: When no backend has that name.
    """
    _load_builtin()
    factory = _FACTORIES.get(name)
    if factory is None:
        raise KeyError('unknown search backend {0!r}'.format(name))
    return factory.dialect_class()


def active_dialect():
    """The dialect for code-built queries in this investigation.

    Defaults to the dialect of ``DEFAULT_BACKEND``.
    """
    current = _ACTIVE_DIALECT.get()
    if current is None:
        current = dialect_for(DEFAULT_BACKEND)
        _ACTIVE_DIALECT.set(current)
    return current


def activate(dialect) -> None:
    """Make ``dialect`` active in the current context from now on.

    For entry points that build a backend and then run code-built
    queries; ``using_dialect`` is the scoped form.
    """
    _ACTIVE_DIALECT.set(dialect)


@contextlib.contextmanager
def using_dialect(dialect):
    """Make ``dialect`` active for the duration of the block."""
    token = _ACTIVE_DIALECT.set(dialect)
    try:
        yield dialect
    finally:
        _ACTIVE_DIALECT.reset(token)


def compile_filter(expr) -> str:
    """Compile a ``FilterExpr`` with the active dialect."""
    return active_dialect().compile(expr)


def _load_builtin() -> None:
    """Import the bundled plugins so their ``@register`` runs."""
    # pylint: disable=import-outside-toplevel,unused-import
    from ghost_investigator.backends import opensearch  # noqa: F401
    from ghost_investigator.backends import timesketch  # noqa: F401
