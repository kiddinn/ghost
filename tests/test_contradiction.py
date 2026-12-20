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
"""Unit tests for the deterministic contradiction scanner."""

from __future__ import annotations

import sys
import types
from pathlib import Path
from unittest import mock

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search',
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch',
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config',
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK,
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search,
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch,
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config,
)

from ghost_investigator.config import (  # noqa: E402
    ContradictionConfig,
)
from ghost_investigator.contradiction import (  # noqa: E402
    arbitrate,
    detect_entity_state_disjoint,
    detect_event_count_conflict,
    detect_tactic_mutex,
    find_candidate_contradictions,
    summarise_contradictions,
)
from ghost_investigator.sigs.assessment import (  # noqa: E402
    Contradiction,
    ContradictionCategory,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    EvidenceRef,
    FindingStatus,
)
from ghost_investigator.sigs.validation import (  # noqa: E402
    SubQuestionFinding,
)


def _finding(
    sub_question: str,
    evidence_summary: str,
    status: FindingStatus = FindingStatus.ANSWERED,
    evidence_refs: list[EvidenceRef] | None = None,
    confidence: float = 0.9,
) -> SubQuestionFinding:
    """Build a populated SubQuestionFinding for tests."""
    return SubQuestionFinding(
        sub_question=sub_question,
        status=status,
        evidence_summary=evidence_summary,
        confidence=confidence,
        evidence_refs=evidence_refs or [],
    )


class TestEntityStateDisjoint:

    def test_fires_on_disabled_vs_logon(self):
        a = _finding(
            'Is jdoe account active?',
            'CORP\\jdoe account is disabled since '
            '2024-01-01.',
        )
        b = _finding(
            'Did jdoe log in?',
            'Successful logon by CORP\\jdoe on 2025-03-14.',
        )
        hit = detect_entity_state_disjoint(
            a, 0, b, 1, iteration=2,
        )
        assert hit is not None
        assert hit.detector == 'entity_state_disjoint'
        assert hit.entity_key == ('user', 'jdoe')
        assert hit.detected_at_iteration == 2
        assert hit.finding_a_index < hit.finding_b_index

    def test_no_fire_without_shared_entity(self):
        a = _finding(
            'Is jdoe disabled?',
            'CORP\\jdoe account is disabled.',
        )
        b = _finding(
            'Did asmith log in?',
            'Successful logon by CORP\\asmith.',
        )
        assert detect_entity_state_disjoint(
            a, 0, b, 1, iteration=1,
        ) is None

    def test_no_fire_on_unanswered(self):
        a = _finding(
            'Is jdoe disabled?',
            'CORP\\jdoe is disabled.',
            status=FindingStatus.UNANSWERED,
            confidence=0.0,
        )
        b = _finding(
            'Did jdoe log in?',
            'Successful logon by CORP\\jdoe.',
        )
        assert detect_entity_state_disjoint(
            a, 0, b, 1, iteration=1,
        ) is None

    def test_no_fire_on_insufficient_data(self):
        a = _finding(
            'Is jdoe disabled?',
            'No data available.',
            status=FindingStatus.INSUFFICIENT_DATA,
            confidence=0.0,
        )
        b = _finding(
            'Did jdoe log in?',
            'Successful logon by CORP\\jdoe.',
        )
        assert detect_entity_state_disjoint(
            a, 0, b, 1, iteration=1,
        ) is None


class TestEventCountConflict:

    def test_fires_on_disagreement(self):
        a = _finding(
            'How many logons?',
            'Logon count computed.',
            evidence_refs=[
                EvidenceRef(
                    view_name='logons-jdoe',
                    tag='logons',
                    event_count=14,
                ),
            ],
        )
        b = _finding(
            'Re-count the logons.',
            'Logon count recomputed.',
            evidence_refs=[
                EvidenceRef(
                    view_name='logons-jdoe',
                    tag='logons',
                    event_count=0,
                ),
            ],
        )
        hit = detect_event_count_conflict(
            a, 0, b, 1, iteration=3,
        )
        assert hit is not None
        assert hit.detector == 'event_count_conflict'
        assert 'logons-jdoe' in hit.explanation

    def test_no_fire_when_counts_match(self):
        a = _finding(
            'q',
            's',
            evidence_refs=[
                EvidenceRef(
                    view_name='v', tag='t',
                    event_count=5,
                ),
            ],
        )
        b = _finding(
            'q',
            's',
            evidence_refs=[
                EvidenceRef(
                    view_name='v', tag='t',
                    event_count=5,
                ),
            ],
        )
        assert detect_event_count_conflict(
            a, 0, b, 1, iteration=1,
        ) is None

    def test_no_fire_when_views_differ(self):
        a = _finding(
            'q', 's',
            evidence_refs=[
                EvidenceRef(
                    view_name='v1', tag='t',
                    event_count=5,
                ),
            ],
        )
        b = _finding(
            'q', 's',
            evidence_refs=[
                EvidenceRef(
                    view_name='v2', tag='t',
                    event_count=12,
                ),
            ],
        )
        assert detect_event_count_conflict(
            a, 0, b, 1, iteration=1,
        ) is None


class TestTacticMutex:

    def test_fires_on_seed_pair(self):
        a = _finding(
            'Were logs cleared?',
            'Event log cleared (TA0005 defense evasion).',
        )
        b = _finding(
            'Did ransomware execute?',
            'Execution of malicious binary (TA0002) '
            'during the clear window.',
        )
        hit = detect_tactic_mutex(
            a, 0, b, 1, iteration=2,
        )
        assert hit is not None
        assert hit.detector == 'tactic_mutex'
        assert hit.entity_key is None

    def test_no_fire_without_tactics(self):
        a = _finding('q', 'text without tactic ids')
        b = _finding('q', 'also no tactic ids')
        assert detect_tactic_mutex(
            a, 0, b, 1, iteration=1,
        ) is None

    def test_no_fire_on_non_mutex_pair(self):
        a = _finding('q', 'TA0001')
        b = _finding('q', 'TA0002')
        assert detect_tactic_mutex(
            a, 0, b, 1, iteration=1,
        ) is None


class TestScanner:

    def test_empty_findings_returns_empty(self):
        assert find_candidate_contradictions(
            [], new_start_index=0, iteration=1,
        ) == []

    def test_no_new_findings_returns_empty(self):
        f = _finding('q', 's')
        assert find_candidate_contradictions(
            [f], new_start_index=5, iteration=1,
        ) == []

    def test_detects_new_vs_prior(self):
        prior = _finding(
            'Is jdoe active?',
            'CORP\\jdoe account is disabled.',
        )
        new = _finding(
            'Did jdoe log in?',
            'Successful logon by CORP\\jdoe.',
        )
        candidates = find_candidate_contradictions(
            [prior, new],
            new_start_index=1,
            iteration=2,
        )
        assert len(candidates) == 1
        assert (
            candidates[0].detector
            == 'entity_state_disjoint'
        )

    def test_config_disables_detector(self):
        prior = _finding(
            'q',
            'CORP\\jdoe account is disabled.',
        )
        new = _finding(
            'q',
            'Successful logon by CORP\\jdoe.',
        )
        cfg = ContradictionConfig(
            enable_entity_state_disjoint=False,
        )
        assert find_candidate_contradictions(
            [prior, new],
            new_start_index=1,
            iteration=1,
            config=cfg,
        ) == []

    def test_first_hit_wins(self):
        """Each pair only produces one candidate even when
        multiple detectors would fire."""
        prior = _finding(
            'q',
            'CORP\\jdoe account is disabled. TA0005.',
            evidence_refs=[
                EvidenceRef(
                    view_name='v', tag='t',
                    event_count=5,
                ),
            ],
        )
        new = _finding(
            'q',
            'Successful logon by CORP\\jdoe. TA0002.',
            evidence_refs=[
                EvidenceRef(
                    view_name='v', tag='t',
                    event_count=0,
                ),
            ],
        )
        candidates = find_candidate_contradictions(
            [prior, new],
            new_start_index=1,
            iteration=1,
        )
        assert len(candidates) == 1


class _FakePrediction:
    def __init__(self, category: str, explanation: str):
        self.category = category
        self.explanation = explanation


class _FakeModule:
    def __init__(self, prediction: _FakePrediction):
        self.prediction = prediction
        self.called_with: dict = {}

    def __call__(self, **kwargs):
        self.called_with = kwargs
        return self.prediction


class TestArbitrate:

    def test_anomaly_verdict_passes_through(self):
        pair = Contradiction(
            finding_a_index=0,
            finding_b_index=1,
            category=(
                ContradictionCategory.NOT_A_CONTRADICTION
            ),
            detector='entity_state_disjoint',
            entity_key=('user', 'jdoe'),
        )
        module = _FakeModule(_FakePrediction(
            'genuine_anomaly',
            'Disabled account logging in is anomalous.',
        ))
        a = _finding('q', 'disabled')
        b = _finding('q', 'logon')
        result = arbitrate(pair, a, b, module)
        assert (
            result.category
            == ContradictionCategory.GENUINE_ANOMALY
        )
        assert 'anomalous' in result.explanation
        assert module.called_with['detector'] == (
            'entity_state_disjoint'
        )
        assert module.called_with['entity_key'] == (
            'user=jdoe'
        )

    def test_failure_demotes_to_likely_skew(self):
        pair = Contradiction(
            finding_a_index=0,
            finding_b_index=1,
            category=(
                ContradictionCategory.NOT_A_CONTRADICTION
            ),
            detector='entity_state_disjoint',
        )

        def _boom(**_kwargs):
            raise RuntimeError('boom')

        a = _finding('q', 's')
        b = _finding('q', 's')
        result = arbitrate(pair, a, b, _boom)
        assert (
            result.category
            == ContradictionCategory.LIKELY_STALE_OR_SKEW
        )
        assert 'arbiter failed' in result.explanation.lower()

    def test_unknown_string_defaults_to_skew(self):
        pair = Contradiction(
            finding_a_index=0,
            finding_b_index=1,
            category=(
                ContradictionCategory.NOT_A_CONTRADICTION
            ),
            detector='entity_state_disjoint',
        )
        module = _FakeModule(_FakePrediction('blue', ''))
        a = _finding('q', 's')
        b = _finding('q', 's')
        result = arbitrate(pair, a, b, module)
        assert (
            result.category
            == ContradictionCategory.LIKELY_STALE_OR_SKEW
        )


class TestSummarise:

    def test_histogram_counts(self):
        pairs = [
            Contradiction(
                finding_a_index=0,
                finding_b_index=1,
                category=(
                    ContradictionCategory.GENUINE_ANOMALY
                ),
                detector='entity_state_disjoint',
            ),
            Contradiction(
                finding_a_index=0,
                finding_b_index=2,
                category=(
                    ContradictionCategory
                    .LIKELY_STALE_OR_SKEW
                ),
                detector='entity_state_disjoint',
            ),
        ]
        summary = summarise_contradictions(pairs)
        assert summary[
            'detector:entity_state_disjoint'
        ] == 2
        assert summary['category:genuine_anomaly'] == 1
        assert summary[
            'category:likely_stale_or_skew'
        ] == 1
