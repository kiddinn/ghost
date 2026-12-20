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
"""Regression tests for SketchMutator.save_investigation_story.

The investigation story is the analyst-facing artefact in
Timesketch. Step 7 of the per-sub-question hypothesis refactor
replaced the tier-grouped story body with the three canonical
sections (Overview / Investigation / Details) plus optional
trailing Recommendations / Unanswered Aspects / Investigation
Summary blocks. These tests pin that structure.
"""

from types import SimpleNamespace
from unittest import mock

from conftest import FakeStory

from ghost_investigator.sigs.assessment import (
    Hypothesis,
    HypothesisOutcome,
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    EvidenceRef,
    FindingStatus,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.sigs.report import (
    InvestigationReport,
)
from ghost_investigator.backends.opensearch.ts.mutator import (
    SketchMutator,
)


def _finding(
    sub_question='What happened?',
    status=FindingStatus.ANSWERED,
    confidence=0.9,
    summary='Summary text.',
):
    return SubQuestionFinding(
        sub_question=sub_question,
        status=status,
        evidence_summary=summary,
        confidence=confidence,
        query_string='*',
        evidence_refs=[
            EvidenceRef(
                view_name='v', tag='t', event_count=5,
            ),
        ],
    )


def _hyp(
    statement='X happened.',
    outcome=HypothesisOutcome.PROVED,
    sub_question_idx=0,
    confidence=0.85,
    rationale='Evidence confirms.',
    evidence_finding_idx=0,
):
    return Hypothesis(
        statement=statement,
        outcome=outcome,
        sub_question_idx=sub_question_idx,
        confidence=confidence,
        rationale=rationale,
        evidence_finding_idx=evidence_finding_idx,
    )


def _result(findings, hypotheses=None, **report_overrides):
    report_kwargs = {
        'executive_summary': 'Test summary.',
        'detailed_findings_markdown': '',
        'confidence': 0.7,
        'recommendations': [],
        'unanswered_aspects': [],
    }
    report_kwargs.update(report_overrides)
    return SimpleNamespace(
        question='Did X happen?',
        findings=findings,
        schema=None,
        report=InvestigationReport(**report_kwargs),
        assessment=InvestigationAssessment(
            is_complete=True,
            confidence=0.7,
            missing_aspects=[],
            conclusion='Conclusion.',
        ),
        iterations_used=2,
        correlation_narrative='',
        hypotheses=hypotheses or [],
        analyst_guidance=[],
    )


def _make_mutator():
    client = mock.MagicMock()
    client._save_artifacts = True
    persister = mock.MagicMock()
    persister.get_saved_view.return_value = None
    return SketchMutator(client, persister)


def _all_text(story: FakeStory) -> str:
    return '\n'.join(t for t, _ in story.texts)


class TestThreeSectionStoryStructure:
    """Story body has Overview / Investigation / Details, in order."""

    def test_three_sections_present_in_order(self):
        mutator = _make_mutator()
        story = FakeStory()
        result = _result(
            [_finding('Did X happen?')],
            hypotheses=[_hyp(
                statement='X happened.',
                evidence_finding_idx=0,
            )],
        )
        mutator._populate_story_blocks(story, result)
        text = _all_text(story)
        # Section headers must appear in this order.
        i_overview = text.find('## Overview')
        i_invest = text.find('## Investigation')
        i_details = text.find('## Details')
        assert -1 < i_overview < i_invest < i_details

    def test_overview_block_includes_question_and_confidence(
        self,
    ):
        mutator = _make_mutator()
        story = FakeStory()
        result = _result(
            [_finding('Did X happen?')],
            hypotheses=[_hyp()],
            confidence=0.85,
        )
        mutator._populate_story_blocks(story, result)
        text = _all_text(story)
        assert '**Question:** Did X happen?' in text
        assert '**Overall confidence:** 85%' in text

    def test_no_hypotheses_renders_placeholder(self):
        mutator = _make_mutator()
        story = FakeStory()
        result = _result([], hypotheses=[])
        mutator._populate_story_blocks(story, result)
        text = _all_text(story)
        assert (
            '_No hypotheses were tracked' in text
        )


class TestInvestigationBlocks:
    """Each hypothesis renders an Investigation block."""

    def test_proved_outcome_label(self):
        mutator = _make_mutator()
        story = FakeStory()
        result = _result(
            [_finding('Did X happen?', confidence=0.85)],
            hypotheses=[_hyp(confidence=0.85)],
        )
        mutator._populate_story_blocks(story, result)
        text = _all_text(story)
        assert '### Q1: Did X happen?' in text
        assert '**Outcome:** PROVED (confidence 85%)' in text

    def test_inconclusive_renders_with_zero_confidence(self):
        mutator = _make_mutator()
        story = FakeStory()
        result = _result(
            [_finding(
                'Was netflow ingested?',
                status=FindingStatus.INSUFFICIENT_DATA,
                confidence=0.0,
            )],
            hypotheses=[_hyp(
                statement='Netflow ingested.',
                outcome=HypothesisOutcome.INCONCLUSIVE,
                confidence=0.0,
                rationale='netflow source absent',
            )],
        )
        mutator._populate_story_blocks(story, result)
        text = _all_text(story)
        assert (
            '**Outcome:** INCONCLUSIVE (confidence 0%)' in text
        )
        assert '**Rationale:** netflow source absent' in text


class TestDetailsBlocks:
    """Each finding renders inside Details."""

    def test_finding_evidence_summary_renders(self):
        mutator = _make_mutator()
        story = FakeStory()
        result = _result(
            [_finding(
                'Did X happen?',
                summary='12 logon events at 14:02 UTC.',
            )],
            hypotheses=[_hyp()],
        )
        mutator._populate_story_blocks(story, result)
        text = _all_text(story)
        # In Details, the per-finding block carries the
        # evidence summary.
        details_idx = text.find('## Details')
        details = text[details_idx:]
        assert '12 logon events at 14:02 UTC.' in details

    def test_finding_with_no_hypothesis_marker(self):
        mutator = _make_mutator()
        story = FakeStory()
        # Hypothesis points at no finding.
        hyp = _hyp(
            evidence_finding_idx=None,
            outcome=HypothesisOutcome.OPEN,
            confidence=0.0,
            rationale='',
        )
        result = _result([], hypotheses=[hyp])
        mutator._populate_story_blocks(story, result)
        text = _all_text(story)
        assert (
            '### Q1: (no finding recorded)' in text
        )


class TestTrailingSections:
    """Recommendations / Unanswered Aspects / Investigation Summary."""

    def test_recommendations_appear_when_present(self):
        mutator = _make_mutator()
        result = _result(
            [_finding('q1')],
            hypotheses=[_hyp()],
            recommendations=['Re-collect missing logs.'],
            unanswered_aspects=['gap-1'],
        )

        captured_story = FakeStory()
        mutator._client.sketch.create_story.return_value = (
            captured_story
        )
        mutator.save_story('Title', result)

        text = _all_text(captured_story)
        assert '## Recommendations' in text
        assert '## Unanswered Aspects' in text
        assert '## Investigation Summary' in text

    def test_save_story_writes_overview_through_summary(
        self,
    ):
        mutator = _make_mutator()
        result = _result(
            [
                _finding('q1'),
                _finding(
                    'q2',
                    status=FindingStatus.INSUFFICIENT_DATA,
                ),
            ],
            hypotheses=[
                _hyp(sub_question_idx=0,
                     evidence_finding_idx=0),
                _hyp(
                    sub_question_idx=1,
                    evidence_finding_idx=1,
                    outcome=HypothesisOutcome.INCONCLUSIVE,
                    confidence=0.0,
                ),
            ],
            recommendations=['Re-collect missing logs.'],
            unanswered_aspects=['gap-1'],
        )

        captured_story = FakeStory()
        mutator._client.sketch.create_story.return_value = (
            captured_story
        )
        mutator.save_story('Title', result)

        text = _all_text(captured_story)
        # Three canonical sections plus all trailing blocks.
        for header in (
            '## Overview',
            '## Investigation',
            '## Details',
            '## Recommendations',
            '## Unanswered Aspects',
            '## Investigation Summary',
        ):
            assert header in text, header
