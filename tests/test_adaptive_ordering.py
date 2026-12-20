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
"""Tests for adaptive sub-question ordering helpers."""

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

from ghost_investigator.graph.state import (  # noqa: E402
    InvestigationState,
)
from ghost_investigator.config import (  # noqa: E402
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
)
from ghost_investigator.loop_driver import (  # noqa: E402
    promote_related,
    should_skip_sub_question,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    FindingStatus,
)
from ghost_investigator.sigs.decomposition import (  # noqa: E402
    SubQuestion,
)
from ghost_investigator.sigs.validation import (  # noqa: E402
    SubQuestionFinding,
)


def _make_config() -> InvestigatorConfig:
    """Build a minimal InvestigatorConfig for the lifted helpers."""
    return InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test',
        ),
        investigation=InvestigationConfig(),
    )


def _call_should_skip(candidate, state, idx):
    """Delegate to the lifted free function (was orch.method)."""
    return should_skip_sub_question(
        candidate, state, idx, _make_config(),
    )


def _sq(
    question: str,
    data_reqs: str = '',
    priority: int = 1,
) -> SubQuestion:
    """Build a SubQuestion for testing."""
    return SubQuestion(
        hypothesis='test hypothesis.', question=question,
        data_requirements=data_reqs,
        priority=priority,
    )


def _finding(
    question: str,
    status: FindingStatus = FindingStatus.UNANSWERED,
    summary: str = '',
) -> SubQuestionFinding:
    """Build a SubQuestionFinding for testing."""
    return SubQuestionFinding(
        sub_question=question,
        status=status,
        evidence_summary=summary,
        confidence=0.0 if status == FindingStatus.UNANSWERED else 0.8,
    )


class TestShouldSkipSubQuestion:
    """Tests for _should_skip_sub_question."""

    def test_skips_when_high_overlap_with_unanswered(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = [
            _finding(
                'Were there RDP lateral movement sessions?',
            ),
        ]
        # Shares 3/4 keywords with the unanswered finding
        candidate = _sq(
            'What RDP lateral movement connections existed?',
            data_reqs='RDP sessions',
        )
        result = _call_should_skip(
            candidate, state, 0,
        )
        assert result is True

    def test_no_skip_when_unrelated(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = [
            _finding(
                'Were there RDP lateral movement sessions?',
            ),
        ]
        candidate = _sq(
            'What persistence mechanisms were installed?',
            data_reqs='registry run keys, scheduled tasks',
        )
        result = _call_should_skip(
            candidate, state, 0,
        )
        assert result is False

    def test_no_skip_when_no_unanswered(self):
        state = InvestigationState(
            question='test', sketch_id=1,
        )
        state.findings = [
            _finding(
                'Were there RDP sessions?',
                status=FindingStatus.ANSWERED,
                summary='Found 5 RDP sessions.',
            ),
        ]
        candidate = _sq(
            'What RDP session durations were observed?',
        )
        result = _call_should_skip(
            candidate, state, 0,
        )
        assert result is False


class TestPromoteRelated:
    """Tests for _promote_related."""

    def test_promotes_matching_entry(self):
        queue = [
            _sq('What logon types were used?'),
            _sq('Were there scheduled tasks?'),
            _sq('Which admin accounts were active?'),
        ]
        finding = _finding(
            'Were there lateral movement events?',
            status=FindingStatus.ANSWERED,
            summary=(
                'Found 12 events. Top accounts: admin, '
                'svc_backup. Hosts: DC01, WS05.'
            ),
        )
        promote_related(
            queue, 0, finding,
        )
        # 'admin' appears in evidence but not question,
        # so the "admin accounts" entry should be promoted
        assert 'admin' in queue[1].question.lower()

    def test_no_promotion_when_no_new_terms(self):
        queue = [
            _sq('What logon types were used?'),
            _sq('Were there scheduled tasks?'),
        ]
        finding = _finding(
            'Were there lateral movement events?',
            status=FindingStatus.ANSWERED,
            summary='Found lateral movement events.',
        )
        original = list(queue)
        promote_related(
            queue, 0, finding,
        )
        assert [q.question for q in queue] == [
            q.question for q in original
        ]

    def test_no_cross_tier_promotion(self):
        """A lower-priority match must not jump ahead."""
        queue = [
            _sq(
                'What logon types were used?',
                priority=1,
            ),
            _sq(
                'Were there scheduled tasks?',
                priority=2,
            ),
            _sq(
                'Which admin accounts were active?',
                priority=3,
            ),
        ]
        finding = _finding(
            'Were there lateral movement events?',
            status=FindingStatus.ANSWERED,
            summary=(
                'Found 12 events. Top accounts: admin, '
                'svc_backup. Hosts: DC01, WS05.'
            ),
        )
        original_order = [q.question for q in queue]
        promote_related(
            queue, 0, finding,
        )
        # 'admin' matches queue[2] but it is P3 while
        # queue[0] is P1 — promotion must not happen
        assert [q.question for q in queue] == original_order

    def test_promotes_within_same_tier(self):
        """Promotion works when both are in the same tier."""
        queue = [
            _sq(
                'What logon types were used?',
                priority=2,
            ),
            _sq(
                'Were there scheduled tasks?',
                priority=2,
            ),
            _sq(
                'Which admin accounts were active?',
                priority=2,
            ),
        ]
        finding = _finding(
            'Were there lateral movement events?',
            status=FindingStatus.ANSWERED,
            summary=(
                'Found 12 events. Top accounts: admin, '
                'svc_backup. Hosts: DC01, WS05.'
            ),
        )
        promote_related(
            queue, 0, finding,
        )
        assert 'admin' in queue[1].question.lower()
