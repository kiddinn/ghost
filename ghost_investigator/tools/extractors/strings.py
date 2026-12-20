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
"""strings extractor: printable runs from a binary artefact."""

from __future__ import annotations

import logging
import re

from .base import EXTRACTION_READ_BYTE_CAP
from .registry import register


logger = logging.getLogger(__name__)


_STRINGS_MIN_LEN_DEFAULT = 6


@register
class StringsExtractor:
    """GNU ``strings``-style printable-run extraction.

    Best for binaries (PE / Mach-O / .plaso / ar archives) where
    answer-bearing strings are scattered in a sea of non-printable
    bytes. For plain text, prefer :class:`GrepExtractor`.
    """

    name = 'strings'
    description = (
        'Extract printable ASCII runs from a file; filter to runs '
        'containing a substring needle.'
    )
    pattern_help = (
        'Substring needle (NOT a regex). The plugin keeps printable '
        'runs of >= min_len chars that contain this substring. '
        'Examples: "CN=" (Authenticode), "Mozilla/" (User-Agent), '
        '"https://" (URLs). Empty string returns ALL runs.'
    )

    def applies_to(self, local_path: str) -> bool:
        # ``strings`` runs against anything readable -- including
        # text files, where it acts as a coarse line-oriented
        # filter. Always applicable.
        return True

    def extract(
        self,
        *,
        local_path: str,
        pattern: str,
        params: dict,
        max_output_chars: int,
    ) -> str:
        try:
            with open(local_path, 'rb') as fh:
                raw = fh.read(EXTRACTION_READ_BYTE_CAP)
        except OSError as exc:
            logger.warning(
                'strings: cannot read %s: %r', local_path, exc,
            )
            return ''
        if not raw:
            return ''
        try:
            min_len = int(
                params.get('min_len', _STRINGS_MIN_LEN_DEFAULT),
            )
        except (TypeError, ValueError):
            min_len = _STRINGS_MIN_LEN_DEFAULT
        # Printable ASCII + tab. Newlines split runs into separate
        # strings, mirroring GNU ``strings``.
        run_re = re.compile(
            rb'[\x20-\x7e\t]{%d,}' % max(1, min_len),
        )
        needle = pattern or ''
        case_insensitive = bool(params.get('case_insensitive'))
        cmp_needle = needle.lower() if case_insensitive else needle
        matches: list[str] = []
        budget = max_output_chars
        for chunk in run_re.findall(raw):
            try:
                s = chunk.decode('ascii')
            except UnicodeDecodeError:
                continue
            cmp_s = s.lower() if case_insensitive else s
            if needle and needle not in s and cmp_needle not in cmp_s:
                continue
            matches.append(s)
            budget -= len(s) + 1
            if budget <= 0:
                break
        if not matches:
            return ''
        return '\n'.join(matches)[:max_output_chars]
