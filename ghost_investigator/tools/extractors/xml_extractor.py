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
"""xml extractor: stdlib-XPath lookup into an XML document.

Named ``xml_extractor`` (not ``xml``) to avoid shadowing the
stdlib ``xml`` package inside this package.
"""

from __future__ import annotations

import logging
import xml.etree.ElementTree as ET

from .base import EXTRACTION_READ_BYTE_CAP
from .registry import register


logger = logging.getLogger(__name__)


def _normalise_xpath(xpath: str) -> str:
    """Translate analyst-style XPath to ElementTree's accepted form.

    ElementTree's XPath subset uses ``.//foo`` for any-descendant
    lookups, but humans typically write ``//foo``. Likewise ``/foo``
    becomes ``./foo``. Anything else (already relative, function
    calls, predicates) passes through unchanged.
    """
    if xpath.startswith('//'):
        return './/' + xpath[2:]
    if xpath.startswith('/'):
        return '.' + xpath
    return xpath


@register
class XmlExtractor:
    """Extract element text or attribute values from an XML document.

    Pattern is an XPath expression. The plugin supports
    :class:`xml.etree.ElementTree`'s XPath subset (descendant-or-self
    ``//``, index ``[N]``, child traversal, attribute ``@name``).
    Predicates with comparisons (``[@attr=value]``) are not
    supported by the stdlib; the LLM is warned in ``pattern_help``.
    """

    name = 'xml'
    description = (
        'Extract element text or attribute values from an XML / '
        'plist / HTML document by XPath.'
    )
    pattern_help = (
        'XPath. Element text: "//user/name". Attribute: "//user/@id". '
        'Indexed: "/root/item[1]". stdlib subset only -- no '
        '"[@attr=value]" predicates. Use grep on the raw bytes for '
        'attribute-value predicates.'
    )

    def applies_to(self, local_path: str) -> bool:
        # XML / plist / HTML all start with '<' after whitespace.
        try:
            with open(local_path, 'rb') as fh:
                head = fh.read(64).lstrip()
        except OSError:
            return False
        return head[:1] == b'<'

    def extract(
        self,
        *,
        local_path: str,
        pattern: str,
        params: dict,
        max_output_chars: int,
    ) -> str:
        del params  # XML ignores case_insensitive
        if not pattern:
            return ''
        try:
            with open(local_path, 'rb') as fh:
                raw = fh.read(EXTRACTION_READ_BYTE_CAP)
        except OSError as exc:
            logger.warning(
                'xml: cannot read %s: %r', local_path, exc,
            )
            return ''
        if not raw:
            return ''
        # ``xml.etree.ElementTree`` does NOT process external entities
        # or DTDs by default in modern Python, so XXE is not a
        # concern here. No need for defusedxml.
        try:
            root = ET.fromstring(raw)
        except ET.ParseError as exc:
            logger.warning(
                'xml: parse failed for %s: %r', local_path, exc,
            )
            return ''
        attr_name: str | None = None
        xpath = pattern
        # Split off "/@name" suffix; stdlib iterfind does not
        # handle attribute selectors directly.
        if '/@' in xpath:
            xpath, attr_name = xpath.rsplit('/@', 1)
        xpath = _normalise_xpath(xpath)
        try:
            elements = list(root.iterfind(xpath))
        except (SyntaxError, KeyError, TypeError) as exc:
            logger.warning(
                'xml: bad xpath %r: %r', pattern, exc,
            )
            return ''
        if not elements:
            return ''
        lines: list[str] = []
        budget = max_output_chars
        for el in elements:
            if attr_name is not None:
                value = el.get(attr_name) or ''
            else:
                value = (el.text or '').strip()
            if not value:
                continue
            lines.append(value)
            budget -= len(value) + 1
            if budget <= 0:
                break
        if not lines:
            return ''
        return '\n'.join(lines)[:max_output_chars]
