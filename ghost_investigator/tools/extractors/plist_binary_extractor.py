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
"""plist_binary extractor: dotted-path lookup into Apple binary plists.

Named ``plist_binary_extractor`` to avoid shadowing the stdlib
``plistlib`` module pattern.

The XML form of Apple property lists is already handled by the
``xml`` plugin's ``applies_to`` (matches ``<`` magic). This plugin
specifically handles ``bplist00``-magic'd binary plists -- the
default modern format.
"""

from __future__ import annotations

import datetime
import logging
import plistlib

from ._dotted_path import walk as _dotted_walk
from .base import EXTRACTION_READ_BYTE_CAP
from .registry import register


logger = logging.getLogger(__name__)


def _render_value(value) -> str:
    """Render a plist value for display.

    Plist value types beyond JSON: ``datetime`` (CFDate), ``bytes``
    (CFData), and ``bool`` (CFBoolean). Containers (``dict`` /
    ``list``) get a compact repr.
    """
    if isinstance(value, datetime.datetime):
        return value.isoformat()
    if isinstance(value, (bytes, bytearray)):
        b = bytes(value)
        if len(b) <= 32:
            return '0x' + b.hex()
        return '0x' + b[:32].hex() + '...({0:d} bytes)'.format(
            len(b),
        )
    if isinstance(value, bool):
        # Must come BEFORE the int check since bool is an int.
        return 'true' if value else 'false'
    if isinstance(value, (dict, list)):
        try:
            import json
            return json.dumps(value, default=str, indent=2)
        except (TypeError, ValueError):
            return repr(value)
    return str(value)


@register
class PlistBinaryExtractor:
    """Read Apple binary property lists by dotted path.

    Pattern grammar matches the json plugin's: dotted keys with
    optional ``[N]`` indexing. Apple's binary plist format is fully
    handled by stdlib ``plistlib.loads()``.
    """

    name = 'plist_binary'
    description = (
        'Read Apple binary property lists by dotted path.'
    )
    pattern_help = (
        'Dotted path. Examples: "CFBundleIdentifier", '
        '"LSEnvironment.PATH", "ProgramArguments[0]", '
        '"NSAppleScriptEnabled". Same syntax as the json plugin.'
    )

    def applies_to(self, local_path: str) -> bool:
        try:
            with open(local_path, 'rb') as fh:
                head = fh.read(8)
        except OSError:
            return False
        return head == b'bplist00'

    def extract(
        self,
        *,
        local_path: str,
        pattern: str,
        params: dict,
        max_output_chars: int,
    ) -> str:
        del params  # plist ignores case_insensitive / min_len
        if not pattern:
            return ''
        try:
            with open(local_path, 'rb') as fh:
                raw = fh.read(EXTRACTION_READ_BYTE_CAP)
        except OSError as exc:
            logger.warning(
                'plist_binary: cannot read %s: %r',
                local_path, exc,
            )
            return ''
        if not raw:
            return ''
        try:
            doc = plistlib.loads(raw)
        except (
            plistlib.InvalidFileException,
            ValueError,
            TypeError,
        ) as exc:
            logger.warning(
                'plist_binary: parse failed for %s: %r',
                local_path, exc,
            )
            return ''
        path = pattern.lstrip('.')
        value = _dotted_walk(doc, path, plugin_name='plist_binary')
        if value is None:
            return ''
        return _render_value(value)[:max_output_chars]
