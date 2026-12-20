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
"""grep extractor: POSIX regex match against a text artefact."""

from __future__ import annotations

import logging
import re

from .base import EXTRACTION_READ_BYTE_CAP
from .registry import register


logger = logging.getLogger(__name__)


_TEXT_PROBE_BYTES = 256
_TEXT_PROBE_THRESHOLD = 0.8


@register
class GrepExtractor:
    """Line-oriented regex match -- the bread and butter of evidence extraction.

    This plugin stays generic by design: artefact-type-specific
    knowledge (where timezones live in an .eml, where Authenticode
    signers live in a PE, ...) is carried by
    :func:`forensic_knowledge.artefact_field_hints` and surfaced to
    the LLM as a separate ``domain_hints`` input. That way adding a
    new artefact type is a YAML edit, not a plugin docstring change.
    """

    name = 'grep'
    description = (
        'Match lines against a POSIX regex; returns matching lines '
        'from a text artefact.'
    )
    pattern_help = (
        'POSIX regex anchored on the field NAME (not the value). '
        'Examples: "^Date:", "^Received: from", "User-Agent:".'
    )

    def applies_to(self, local_path: str) -> bool:
        # Cheap probe: read first 256 bytes; treat as text if at
        # least 80% of bytes are printable ASCII or whitespace.
        try:
            with open(local_path, 'rb') as fh:
                head = fh.read(_TEXT_PROBE_BYTES)
        except OSError:
            return False
        if not head:
            return False
        printable = sum(
            1 for b in head
            if (0x20 <= b <= 0x7E) or b in (0x09, 0x0A, 0x0D)
        )
        return (printable / len(head)) >= _TEXT_PROBE_THRESHOLD

    def extract(
        self,
        *,
        local_path: str,
        pattern: str,
        params: dict,
        max_output_chars: int,
    ) -> str:
        if not pattern:
            return ''
        try:
            with open(local_path, 'rb') as fh:
                raw = fh.read(EXTRACTION_READ_BYTE_CAP)
        except OSError as exc:
            logger.warning(
                'grep: cannot read %s: %r', local_path, exc,
            )
            return ''
        if not raw:
            return ''
        text = raw.decode('utf-8', errors='replace')
        flags = (
            re.IGNORECASE if params.get('case_insensitive') else 0
        )
        try:
            compiled = re.compile(pattern, flags)
        except re.error as exc:
            logger.warning(
                'grep: bad regex %r: %r', pattern, exc,
            )
            return ''
        matches: list[str] = []
        budget = max_output_chars
        for line in text.splitlines():
            if compiled.search(line):
                matches.append(line)
                budget -= len(line) + 1
                if budget <= 0:
                    break
        if not matches:
            return ''
        return '\n'.join(matches)[:max_output_chars]
