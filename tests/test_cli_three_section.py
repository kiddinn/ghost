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
"""Tests for the three-section CLI rendering and JSON payload.

Step 8 of the per-sub-question hypothesis refactor replaced
the tier-grouped CLI output with Overview / Investigation /
Details sections and rewrote the ``--json-output`` schema. These
tests pin the new shape so the Claude Code skill (which shells
out to ``--json-output``) has a stable contract.
"""

from __future__ import annotations

from types import SimpleNamespace

from click.testing import CliRunner

from ghost_investigator.cli import (
    _build_three_section_payload,
    _print_report,
)
from ghost_investigator.sigs.assessment import (
    Hypothesis,
    HypothesisOutcome,
    InvestigationAssessment,
)
from ghost_investigator.sigs.common_models import (
    EvidenceRef,
    FindingStatus,
)
from ghost_investigator.sigs.report import (
    InvestigationReport,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.sigs.verification import (
    FindingVerdict,
    FindingVerification,
    VerificationOutcome,
)


_DEFAULT_REFS = object()  # sentinel to distinguish None vs []


def _finding(
    sub_question='Did X happen?',
    status=FindingStatus.ANSWERED,
    confidence=0.85,
    evidence_summary='12 events matched.',
    evidence_refs=_DEFAULT_REFS,
):
    if evidence_refs is _DEFAULT_REFS:
        evidence_refs = [
            EvidenceRef(
                view_name='view-q1', tag='q1', event_count=12,
            ),
        ]
    return SubQuestionFinding(
        sub_question=sub_question,
        status=status,
        evidence_summary=evidence_summary,
        confidence=confidence,
        confidence_explanation='strong match',
        evidence_refs=evidence_refs,
        attempted_queries=['event_id:4624'],
    )


def _hyp(
    statement='X happened in window.',
    outcome=HypothesisOutcome.PROVED,
    confidence=0.85,
    rationale='12 events confirm.',
    sub_question_idx=0,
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


def _result(findings, hypotheses, **overrides):
    payload = {
        'sketch_id': 1,
        'question': 'Did X compromise HOST-A?',
        'schema': None,
        'plan': None,
        'findings': findings,
        'assessment': InvestigationAssessment(
            is_complete=True,
            missing_aspects=[],
            conclusion='c',
            confidence=0.85,
        ),
        'report': InvestigationReport(
            executive_summary='Summary line.',
            recommendations=['Do X.'],
            unanswered_aspects=['gap-1'],
            confidence=0.85,
        ),
        'iterations_used': 2,
        'correlation_narrative': '',
        'queries_executed': [],
        'analyst_guidance': [],
        'hypotheses': hypotheses,
        'entities_discovered': [],
        'contradictions': [],
        'tampering_signals': [],
        'verifications': [],
    }
    payload.update(overrides)
    return SimpleNamespace(**payload)


# ── JSON schema ────────────────────────────────────────────────


class TestThreeSectionJsonPayload:
    """``--json-output`` produces the canonical three-section schema."""

    def test_top_level_keys_present(self):
        result = _result(
            [_finding()], [_hyp()],
        )
        payload = _build_three_section_payload(result)
        for key in (
            'sketch_id', 'is_complete', 'iterations_used',
            'overview', 'investigation', 'details',
            'recommendations', 'unanswered_aspects', 'report',
        ):
            assert key in payload, key

    def test_overview_block_shape(self):
        result = _result([_finding()], [_hyp()])
        overview = _build_three_section_payload(result)[
            'overview'
        ]
        assert overview['question'] == (
            'Did X compromise HOST-A?'
        )
        assert overview['executive_summary'] == 'Summary line.'
        assert overview['overall_outcome'] == 'proved'
        assert overview['overall_confidence'] == 0.85

    def test_investigation_one_per_hypothesis(self):
        findings = [
            _finding(sub_question='Q1?'),
            _finding(sub_question='Q2?'),
        ]
        hyps = [
            _hyp(
                statement='X.', sub_question_idx=0,
                evidence_finding_idx=0,
            ),
            _hyp(
                statement='Y.',
                outcome=HypothesisOutcome.DISPROVED,
                confidence=0.7,
                sub_question_idx=1,
                evidence_finding_idx=1,
            ),
        ]
        payload = _build_three_section_payload(
            _result(findings, hyps),
        )
        invest = payload['investigation']
        assert len(invest) == 2
        assert invest[0]['outcome'] == 'proved'
        assert invest[0]['hypothesis'] == 'X.'
        assert invest[0]['sub_question'] == 'Q1?'
        assert invest[1]['outcome'] == 'disproved'
        assert invest[1]['evidence_finding_idx'] == 1

    def test_details_one_per_finding(self):
        findings = [
            _finding(sub_question='Q1?', confidence=0.85),
            _finding(
                sub_question='Q2?',
                status=FindingStatus.INSUFFICIENT_DATA,
                confidence=0.0,
                evidence_refs=[],
            ),
        ]
        payload = _build_three_section_payload(
            _result(findings, []),
        )
        details = payload['details']
        assert len(details) == 2
        assert details[0]['sub_question_idx'] == 0
        assert details[0]['status'] == 'answered'
        assert details[0]['evidence_refs'][0]['view_name'] == (
            'view-q1'
        )
        assert details[1]['status'] == 'insufficient_data'
        assert details[1]['evidence_refs'] == []

    def test_verifier_verdict_inline_in_investigation(self):
        finding = _finding()
        outcome = VerificationOutcome(
            round_number=0,
            verifications=[
                FindingVerification(
                    sub_question=finding.sub_question,
                    verdict=FindingVerdict.UNSUPPORTED,
                    rationale='thin evidence',
                ),
            ],
            passed=False,
            unresolved=[finding.sub_question],
        )
        result = _result(
            [finding], [_hyp()],
            verifications=[outcome],
        )
        invest = _build_three_section_payload(result)[
            'investigation'
        ]
        assert invest[0]['verifier_verdict'] == 'unsupported'

    def test_correlation_narrative_only_when_present(self):
        result = _result([_finding()], [_hyp()])
        payload = _build_three_section_payload(result)
        assert 'correlation_narrative' not in payload

        result = _result(
            [_finding()], [_hyp()],
            correlation_narrative='Timeline: X → Y.',
        )
        payload = _build_three_section_payload(result)
        assert payload['correlation_narrative'] == (
            'Timeline: X → Y.'
        )


# ── CLI rendering ──────────────────────────────────────────────


def _capture_print_report(result) -> str:
    runner = CliRunner()
    import click

    @click.command()
    def _cmd():
        _print_report(result)

    out = runner.invoke(_cmd, [])
    return out.output


class TestThreeSectionCliRendering:
    """``_print_report`` emits Overview / Investigation / Details."""

    def test_three_section_headers_in_order(self):
        result = _result([_finding()], [_hyp()])
        text = _capture_print_report(result)
        i_overview = text.find('## Overview')
        i_invest = text.find('## Investigation')
        i_details = text.find('## Details')
        assert -1 < i_overview < i_invest < i_details

    def test_overview_shows_question_and_confidence(self):
        result = _result([_finding()], [_hyp()])
        text = _capture_print_report(result)
        assert 'Did X compromise HOST-A?' in text
        assert 'Confidence: 85% (high)' in text

    def test_investigation_block_renders_outcome_badge(self):
        result = _result([_finding()], [_hyp()])
        text = _capture_print_report(result)
        assert 'Q1: Did X happen?' in text
        assert (
            'Outcome    : PROVED (confidence 85%)' in text
        )

    def test_inline_verifier_verdict(self):
        finding = _finding()
        outcome = VerificationOutcome(
            round_number=0,
            verifications=[
                FindingVerification(
                    sub_question=finding.sub_question,
                    verdict=FindingVerdict.UNSUPPORTED,
                    rationale='thin',
                ),
            ],
            passed=False,
            unresolved=[finding.sub_question],
        )
        result = _result(
            [finding], [_hyp()],
            verifications=[outcome],
        )
        text = _capture_print_report(result)
        assert (
            'Outcome    : PROVED [UNSUPPORTED]' in text
        )

    def test_details_renders_evidence_and_saved_views(self):
        result = _result([_finding()], [_hyp()])
        text = _capture_print_report(result)
        details = text.split('## Details', 1)[1]
        assert '12 events matched.' in details
        assert 'Saved searches:' in details
        assert 'view-q1 (12 event(s))' in details

    def test_no_hypotheses_renders_placeholder(self):
        result = _result([], [])
        text = _capture_print_report(result)
        assert (
            '(no hypotheses tracked' in text
        )

    def test_recommendations_and_gaps_in_details(self):
        result = _result([_finding()], [_hyp()])
        text = _capture_print_report(result)
        assert '### Recommendations' in text
        assert '• Do X.' in text
        assert '### Unanswered Aspects' in text
        assert '• gap-1' in text
