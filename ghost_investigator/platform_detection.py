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
"""Platform detection for forensic investigations.

Identifies the operating system platform(s) relevant to an
investigation question and sketch schema, and retrieves
OS-specific forensic context from platform expert agents.

Detection signals (keywords + data-source weights) live with the
plugin that owns each platform under
``ghost_investigator/agents/experts/``. This module is the
thin orchestration layer that scores the question + schema via
the registry and dispatches context lookups to the right expert.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ghost_investigator.agents.experts import score_all

if TYPE_CHECKING:
    from ghost_investigator.sigs.query import (
        SchemaSummary,
    )


logger = logging.getLogger(
    'ghost_investigator.platform_detection'
)


def detect_all_platforms(
    question: str,
    schema: 'SchemaSummary | None' = None,
) -> list[str]:
    """Detect all platforms present in the data.

    Checks both the question text and the sketch
    data_sources so that generic questions still resolve
    correctly when the schema clearly indicates specific
    platform data.

    Args:
        question (str): The investigation question.
        schema (SchemaSummary | None): Schema summary.

    Returns:
        List of detected platform names, sorted by score
        descending. May be empty.
    """
    scores = score_all(question.lower(), schema)
    return sorted(
        (name for name, score in scores.items() if score > 0),
        key=lambda name: scores[name],
        reverse=True,
    )


def detect_platform(
    question: str,
    schema: 'SchemaSummary | None' = None,
) -> str:
    """Detect the most likely OS platform.

    Delegates to ``detect_all_platforms`` and returns the
    first match (highest-signal platform) or ``'unknown'``.

    Args:
        question (str): The forensic sub-question text.
        schema (SchemaSummary | None): Optional schema
            summary whose data_sources are inspected.

    Returns:
        The plugin name of the highest-scoring platform
        (e.g. ``'windows'``, ``'macos'``, ``'linux'``), or
        ``'unknown'`` when no plugin scored above zero.
    """
    platforms = detect_all_platforms(question, schema)
    if platforms:
        return platforms[0]
    return 'unknown'
