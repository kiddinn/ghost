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
"""Protocol and base class for the platform-expert plugin layer.

Each plugin module under ``ghost_investigator/agents/experts/``
declares one :class:`PlatformExpert` and registers it via
:func:`registry.register`. Plugins self-describe the detection
signals (``keywords`` + ``data_source_scores``) and own the agent
class that produces LLM-facing forensic context for that platform.

Adding a new platform (ChromeOS, Android, cloud, ...) is one new
module file -- no edits to ``platform_detection``, ``manager``,
``pipeline``, ``sub_question_runner``, or ``graph.state``.
"""

from __future__ import annotations

import re
from typing import TYPE_CHECKING, Protocol, runtime_checkable

if TYPE_CHECKING:
    from ghost_investigator.base_agent import (
        BaseInvestigatorAgent,
    )
    from ghost_investigator.sigs.query import SchemaSummary


@runtime_checkable
class PlatformExpert(Protocol):
    """Plugin contract for a single OS / platform expert.

    Implementations are stateless singletons: the registry
    instantiates each class once at registration time and reuses
    the instance. Plugins MUST NOT hold per-call state on ``self``
    beyond what :class:`PlatformExpertBase` already caches
    (compiled keyword regex, path-keyword tuple).
    """

    # Short canonical identifier (``'windows'``, ``'macos'``,
    # ``'linux'``). Lower-case, no spaces. Used as the dict key
    # everywhere downstream and as the score key in
    # :func:`registry.score_all`.
    name: str

    # One-line description shown in operator docs and any future
    # LLM-facing platform catalogue. Keep under 90 chars.
    description: str

    # Keywords that, when present in the question text, score one
    # point each. Keywords beginning with ``'/'`` or ``'~'`` are
    # treated as filesystem paths and matched as plain substrings
    # (regex word boundaries don't behave well around ``/``).
    # All other keywords are matched via a single case-insensitive
    # word-boundary regex compiled once at construction time.
    keywords: frozenset[str]

    # Schema-side detection signals. Each entry is an OR group:
    # if ANY substring in the tuple appears in
    # ``' '.join(schema.data_sources).lower()``, the group's weight
    # is added once (not once per matching substring -- that would
    # double-count common Windows sketches where both ``'windows'``
    # and ``'evtx'`` are present).
    #
    # Example::
    #
    #     data_source_scores = [
    #         (('windows', 'evtx'), 3),   # either or both -> +3
    #         (('winreg',), 2),           # single substring -> +2
    #     ]
    data_source_scores: list[tuple[tuple[str, ...], int]]

    # The agent class to instantiate when this platform is
    # detected. ``None`` means "detection only, no expert agent"
    # -- a useful escape hatch for adding a new platform's
    # detection signals before its expert agent exists.
    agent_class: type['BaseInvestigatorAgent'] | None

    def applies_to(
        self,
        question_lower: str,
        schema: 'SchemaSummary | None',
    ) -> int:
        """Return a non-negative score; 0 means not applicable.

        Default implementation in :class:`PlatformExpertBase`
        combines keyword hits and weighted data-source matches.
        Plugins that need custom scoring (e.g. embedding-based)
        may implement this method directly and leave
        ``keywords`` / ``data_source_scores`` empty.
        """
        ...


class PlatformExpertBase:
    """Default :class:`PlatformExpert` implementation.

    Subclasses set class-level ``name``, ``description``,
    ``keywords``, ``data_source_scores``, and ``agent_class``;
    the base ``__init__`` compiles the keyword regex once and
    the default ``applies_to`` reads those attributes to score
    a question + schema pair.

    The class-attribute defaults below are placeholders -- a
    subclass that forgets to override ``name`` will fail at
    registration time (see :func:`registry.register`).
    """

    name: str = ''
    description: str = ''
    keywords: frozenset[str] = frozenset()
    data_source_scores: list[tuple[tuple[str, ...], int]] = []
    agent_class: type['BaseInvestigatorAgent'] | None = None

    def __init__(self) -> None:
        word_kws = frozenset(
            kw for kw in self.keywords
            if not kw.startswith(('/', '~'))
        )
        path_kws = self.keywords - word_kws
        if word_kws:
            escaped = sorted(
                (re.escape(kw) for kw in word_kws),
                key=len,
                reverse=True,
            )
            self._word_re: re.Pattern | None = re.compile(
                r'\b(?:{0:s})\b'.format('|'.join(escaped)),
                re.IGNORECASE,
            )
        else:
            self._word_re = None
        self._path_keywords: tuple[str, ...] = tuple(path_kws)

    def applies_to(
        self,
        question_lower: str,
        schema: 'SchemaSummary | None',
    ) -> int:
        """Score keyword + data-source hits for this platform.

        The caller is responsible for lower-casing the question
        once; doing it per-plugin would scale poorly when many
        plugins are registered.
        """
        score = 0
        if self._word_re is not None:
            score += len(
                self._word_re.findall(question_lower)
            )
        for kw in self._path_keywords:
            if kw in question_lower:
                score += 1
        if schema is not None and schema.data_sources:
            sources_lower = ' '.join(
                s.lower() for s in schema.data_sources
            )
            for substrs, weight in self.data_source_scores:
                if any(s in sources_lower for s in substrs):
                    score += weight
        return score
