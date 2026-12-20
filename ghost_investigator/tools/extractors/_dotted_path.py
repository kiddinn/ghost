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
"""Shared dotted-path walker for the json and plist_binary plugins.

Grammar::

    path     := segment ( '.' segment | '[' INT ']' )*
    segment  := [^.\\[]+

Examples:

- ``"user.name"`` → ``[('key', 'user'), ('key', 'name')]``
- ``"items[0].id"`` → ``[('key', 'items'), ('index', 0), ('key', 'id')]``
- ``"[0]"`` → ``[('index', 0)]``

Walk returns ``None`` on any miss (missing key, out-of-range index,
wrong container type). Plugins surface this as the empty-result
case.
"""

from __future__ import annotations

import logging
from typing import Any, Iterator


logger = logging.getLogger(__name__)


def tokenize_path(path: str) -> Iterator[tuple[str, Any]]:
    """Yield ``(kind, value)`` tuples for a dotted path.

    Raises ``ValueError`` on malformed input (unclosed bracket,
    non-integer index).
    """
    i = 0
    n = len(path)
    while i < n:
        ch = path[i]
        if ch == '.':
            i += 1
            continue
        if ch == '[':
            j = path.find(']', i)
            if j == -1:
                raise ValueError(
                    'unclosed [ in path: {0!r}'.format(path),
                )
            idx_text = path[i + 1:j]
            try:
                yield ('index', int(idx_text))
            except ValueError as exc:
                raise ValueError(
                    'non-integer index {0!r}'.format(idx_text),
                ) from exc
            i = j + 1
            continue
        # Plain key segment runs until next '.' or '['.
        j = i
        while j < n and path[j] not in '.[':
            j += 1
        yield ('key', path[i:j])
        i = j


def walk(obj: Any, path: str, *, plugin_name: str = 'walker') -> Any:
    """Resolve ``path`` against ``obj``; return value or ``None``.

    ``plugin_name`` is purely for log attribution -- callers pass
    their own name so logs show which plugin emitted a warning.
    """
    try:
        for kind, value in tokenize_path(path):
            if kind == 'key':
                if isinstance(obj, dict) and value in obj:
                    obj = obj[value]
                else:
                    return None
            else:  # 'index'
                if isinstance(obj, list):
                    try:
                        obj = obj[value]
                    except IndexError:
                        return None
                else:
                    return None
    except ValueError as exc:
        logger.warning(
            '%s: bad path %r: %r', plugin_name, path, exc,
        )
        return None
    return obj
