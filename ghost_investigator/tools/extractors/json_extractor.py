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
"""json extractor: dotted-path lookup into a JSON document.

Named ``json_extractor`` (not ``json``) to avoid shadowing the
stdlib ``json`` module inside this package -- ``from . import
json`` would otherwise be ambiguous to humans even if Python's
absolute-import default resolves it correctly.
"""

from __future__ import annotations

import json
import logging
from typing import Any

from ._dotted_path import walk as _dotted_walk
from .base import EXTRACTION_READ_BYTE_CAP
from .registry import register


logger = logging.getLogger(__name__)


@register
class JsonExtractor:
    """Extract one value from a JSON document.

    Pattern is a dotted path that supports ``[N]`` index syntax.
    Primitive leaves render with ``str(value)``; container leaves
    render as pretty-printed JSON. Result is capped at
    ``max_output_chars``.
    """

    name = 'json'
    description = (
        'Extract a value from a JSON document by dotted path with '
        'optional [N] index syntax.'
    )
    pattern_help = (
        'Dotted path. Examples: "user.name", "events[0].timestamp", '
        '"results[3].headers[0].name". Top-level array: "[0].key". '
        'Leading dot is tolerated: ".foo.bar" == "foo.bar".'
    )

    def applies_to(self, local_path: str) -> bool:
        # JSON documents start with '{' (object) or '[' (array)
        # after optional leading whitespace.
        try:
            with open(local_path, 'rb') as fh:
                head = fh.read(64).lstrip()
        except OSError:
            return False
        return head[:1] in (b'{', b'[')

    def extract(
        self,
        *,
        local_path: str,
        pattern: str,
        params: dict,
        max_output_chars: int,
    ) -> str:
        del params  # JSON ignores case_insensitive / min_len
        if not pattern:
            return ''
        try:
            with open(local_path, 'rb') as fh:
                raw = fh.read(EXTRACTION_READ_BYTE_CAP)
        except OSError as exc:
            logger.warning('json: cannot read %s: %r', local_path, exc)
            return ''
        if not raw:
            return ''
        try:
            doc = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            logger.warning(
                'json: parse failed for %s: %r', local_path, exc,
            )
            return ''
        path = pattern.lstrip('.')
        value = _dotted_walk(doc, path, plugin_name='json')
        if value is None:
            return ''
        if isinstance(value, (dict, list)):
            try:
                rendered = json.dumps(value, indent=2, default=str)
            except (TypeError, ValueError):
                rendered = repr(value)
        else:
            rendered = str(value)
        return rendered[:max_output_chars]
