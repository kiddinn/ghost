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
"""Tests for follow-up dedup and keyword_similarity."""

import sys
import types
from pathlib import Path
from unittest import mock

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search'
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch'
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config'
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config
)

from ghost_investigator.text_utils import (  # noqa: E402
    keyword_similarity,
)
from ghost_investigator.agents.investigator_agent import (  # noqa: E402
    InvestigatorAgent,
)
from ghost_investigator.sigs.decomposition import (  # noqa: E402
    SubQuestion,
)


def _sq(question: str) -> SubQuestion:
    return SubQuestion(
        hypothesis='test hypothesis.', question=question,
        data_requirements='',
        priority=1,
    )


class TestKeywordSimilarity:
    """Tests for keyword_similarity."""

    def test_identical_texts(self):
        sim = keyword_similarity(
            'RDP lateral movement sessions',
            'RDP lateral movement sessions',
        )
        assert sim == 1.0

    def test_completely_different(self):
        sim = keyword_similarity(
            'RDP lateral movement sessions',
            'persistence registry scheduled tasks',
        )
        assert sim < 0.2

    def test_partial_overlap(self):
        sim = keyword_similarity(
            'RDP lateral movement sessions',
            'RDP lateral movement connections',
        )
        assert 0.4 < sim < 1.0

    def test_empty_text(self):
        sim = keyword_similarity('', 'some text here')
        assert sim == 0.0


def _make_agent_stub():
    """Create a minimal InvestigatorAgent stub for dedup tests."""
    from ghost_investigator.config import (
        InvestigationConfig,
        InvestigatorConfig,
        ModelConfig,
    )
    agent = object.__new__(InvestigatorAgent)
    agent._config = InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test',
        ),
        investigation=InvestigationConfig(),
    )
    return agent


class TestDedupFollowups:
    """Tests for InvestigatorAgent.dedup_followups."""

    def test_drops_near_duplicate(self):
        agent = _make_agent_stub()
        prior = [
            'Were there RDP lateral movement sessions?',
        ]
        followups = [
            _sq('What RDP lateral movement sessions existed?'),
            _sq('What persistence mechanisms were installed?'),
        ]
        result = agent.dedup_followups(
            followups, prior,
        )
        assert len(result) == 1
        assert 'persistence' in result[0].question.lower()

    def test_keeps_all_when_no_overlap(self):
        agent = _make_agent_stub()
        prior = [
            'Were there brute force login attempts?',
        ]
        followups = [
            _sq('What persistence mechanisms were installed?'),
            _sq('Were there data exfiltration events?'),
        ]
        result = agent.dedup_followups(
            followups, prior,
        )
        assert len(result) == 2

    def test_empty_followups(self):
        agent = _make_agent_stub()
        result = agent.dedup_followups(
            [], ['some prior question'],
        )
        assert result == []

    def test_empty_prior_keeps_all(self):
        agent = _make_agent_stub()
        followups = [
            _sq('What happened?'),
            _sq('Who was involved?'),
        ]
        result = agent.dedup_followups(
            followups, [],
        )
        assert len(result) == 2

    def test_partial_overlap_is_kept(self):
        """Below the drop threshold a follow-up is kept, no LLM call."""
        agent = _make_agent_stub()
        prior = [
            'Were there lateral movement sessions '
            'via remote desktop?',
        ]
        followups = [
            _sq(
                'What remote desktop connections '
                'were observed for lateral movement?'
            ),
        ]
        result = agent.dedup_followups(
            followups, prior,
        )
        assert 0.4 <= keyword_similarity(
            followups[0].question, prior[0],
        ) < 0.6
        assert result == followups
