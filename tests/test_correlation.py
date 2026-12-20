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
"""Unit tests for the correlation module."""

from unittest import mock

import pytest

from ghost_investigator.correlation import (
    MIN_FINDINGS_FOR_CORRELATION,
    build_finding_entity_map,
    correlate_findings,
)
from ghost_investigator.sigs.common_models import (
    EntityRef,
    FindingStatus,
)
from ghost_investigator.sigs.correlation import (
    Correlation,
    CorrelationResult,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)


def _eref(etype: str, canonical: str) -> EntityRef:
    return EntityRef(
        entity_type=etype,
        canonical=canonical,
        raw=canonical,
    )


# -----------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------


def _finding(
    question='What happened?',
    summary='Summary text.',
    status=FindingStatus.ANSWERED,
):
    return SubQuestionFinding(
        sub_question=question,
        evidence_summary=summary,
        status=status,
        confidence=0.8,
        query_string='*',
    )


def _make_config():
    from ghost_investigator.config import (
        InvestigationConfig,
        InvestigatorConfig,
        ModelConfig,
    )
    return InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test-model',
        ),
        investigation=InvestigationConfig(),
    )


# -----------------------------------------------------------------
# build_finding_entity_map
# -----------------------------------------------------------------


class TestBuildFindingEntityMap:

    def test_no_entities(self):
        f = _finding()
        assert build_finding_entity_map([f], []) == {}

    def test_no_findings(self):
        entities = [_eref('ip', '1.2.3.4')]
        assert build_finding_entity_map([], entities) == {}

    def test_entity_matched(self):
        f = _finding(
            summary='Login from IP 1.2.3.4 detected.',
        )
        entities = [_eref('ip', '1.2.3.4')]
        result = build_finding_entity_map([f], entities)
        assert '0' in result
        assert result['0'] == [['ip', '1.2.3.4']]

    def test_entity_not_matched(self):
        f = _finding(summary='Clean system.')
        entities = [_eref('ip', '10.0.0.1')]
        result = build_finding_entity_map([f], entities)
        assert result == {}

    def test_case_insensitive(self):
        f = _finding(
            summary='User ADMIN logged in.',
        )
        entities = [_eref('user', 'admin')]
        result = build_finding_entity_map([f], entities)
        assert '0' in result

    def test_multiple_entities(self):
        f = _finding(
            question='Who logged in?',
            summary='admin from 1.2.3.4',
        )
        entities = [
            _eref('user', 'admin'),
            _eref('ip', '1.2.3.4'),
            _eref('host', 'server99'),
        ]
        result = build_finding_entity_map([f], entities)
        assert len(result['0']) == 2

    def test_skips_unanswered(self):
        f = _finding(
            summary='admin was here',
            status=FindingStatus.UNANSWERED,
        )
        entities = [_eref('user', 'admin')]
        assert build_finding_entity_map([f], entities) == {}

    def test_matches_in_question_text(self):
        f = _finding(
            question='What did admin do?',
            summary='No details.',
        )
        entities = [_eref('user', 'admin')]
        result = build_finding_entity_map([f], entities)
        assert '0' in result


# -----------------------------------------------------------------
# correlate_findings
# -----------------------------------------------------------------


class TestCorrelateFindings:

    def test_too_few_findings_skipped(self):
        findings = [
            _finding(),
            _finding(status=FindingStatus.UNANSWERED),
        ]
        module = mock.MagicMock()
        config = _make_config()
        result = correlate_findings(
            'question', findings, [], module, config,
        )
        assert result == ''
        module.assert_not_called()

    def test_successful_correlation(self):
        findings = [
            _finding(question=f'Q{i}?')
            for i in range(4)
        ]
        cr = CorrelationResult(
            correlations=[
                Correlation(
                    finding_indices=[0, 1],
                    relationship_type='temporal',
                    narrative='A then B',
                ),
            ],
            attack_timeline='Phase 1 -> Phase 2',
        )
        module = mock.MagicMock()
        module.return_value = mock.MagicMock(
            correlation_result=cr,
        )
        config = _make_config()

        result = correlate_findings(
            'What happened?',
            findings,
            [_eref('ip', '1.2.3.4')],
            module,
            config,
        )
        assert '[temporal]' in result
        assert 'A then B' in result
        assert 'Phase 1' in result

    def test_no_correlations_found(self):
        findings = [_finding() for _ in range(4)]
        cr = CorrelationResult(
            correlations=[],
            attack_timeline='',
        )
        module = mock.MagicMock()
        module.return_value = mock.MagicMock(
            correlation_result=cr,
        )
        config = _make_config()

        result = correlate_findings(
            'q', findings, [], module, config,
        )
        assert result == ''

    def test_module_error_fallback(self):  # noqa: E303
        findings = [_finding() for _ in range(4)]
        module = mock.MagicMock(
            side_effect=RuntimeError('fail'),
        )
        config = _make_config()

        result = correlate_findings(
            'q', findings, [], module, config,
        )
        assert result == ''

    def test_timeline_omitted_when_empty(self):
        findings = [_finding() for _ in range(4)]
        cr = CorrelationResult(
            correlations=[
                Correlation(
                    finding_indices=[0, 2],
                    relationship_type='causal',
                    narrative='X caused Y',
                ),
            ],
            attack_timeline='',
        )
        module = mock.MagicMock()
        module.return_value = mock.MagicMock(
            correlation_result=cr,
        )
        config = _make_config()

        result = correlate_findings(
            'q', findings, [], module, config,
        )
        assert '[causal]' in result
        assert 'Timeline' not in result
