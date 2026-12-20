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
"""Unit tests for the VerifierAgent (one batched call per round)."""

import re
import types
from unittest import mock

from conftest import _make_finding

from ghost_investigator.agents.verifier import VerifierAgent
from ghost_investigator.sigs.common_models import FindingStatus
from ghost_investigator.sigs.verification import (
    BatchVerdict,
    FindingVerdict,
    FindingVerification,
    VerifyFindings,
)

_HEADER = re.compile(r'## Finding (\d+)\nsub_question: (.*)')


def _fake_verify(verdict_map=None, skip=(), calls=None):
    """A fake ``VerifyFindings`` module.

    Args:
        verdict_map: sub_question -> verdict; others are GROUNDED.
        skip: sub-questions the fake leaves without a verdict.
        calls: list that receives the ``findings`` text per call.
    """
    verdict_map = verdict_map or {}

    def _call(findings):
        if calls is not None:
            calls.append(findings)
        verdicts = []
        for number, question in _HEADER.findall(findings):
            if question in skip:
                continue
            verdict = verdict_map.get(question, FindingVerdict.GROUNDED)
            verdicts.append(BatchVerdict(
                finding=int(number), verdict=verdict,
                rationale='test rationale',
                remediation_directive=(
                    None if verdict == FindingVerdict.GROUNDED
                    else 're-scope'),
            ))
        return types.SimpleNamespace(verdicts=verdicts)
    return _call


def _make_agent(verify_fn):
    """Construct VerifierAgent without touching the real LM."""
    factory = mock.MagicMock()
    factory.verify_findings = verify_fn
    with mock.patch(
        'ghost_investigator.base_agent.get_agent_lm',
        return_value=None,
    ):
        return VerifierAgent(mock.MagicMock(), factory)


class TestVerifyFindings:

    def test_empty_findings_short_circuit(self):
        calls = []
        outcome = _make_agent(_fake_verify(calls=calls)).verify_findings(
            [], round_number=0)
        assert outcome.passed and outcome.verifications == []
        assert calls == []

    def test_round_number_propagated(self):
        outcome = _make_agent(_fake_verify()).verify_findings(
            [_make_finding()], round_number=2)
        assert outcome.round_number == 2

    def test_all_findings_judged_in_one_call(self):
        calls = []
        outcome = _make_agent(_fake_verify(calls=calls)).verify_findings(
            [_make_finding(sub_question=q) for q in ('Q1', 'Q2', 'Q3')])
        assert len(calls) == 1
        assert outcome.passed
        assert [v.sub_question for v in outcome.verifications] == [
            'Q1', 'Q2', 'Q3']

    def test_unsupported_finding_marks_unresolved(self):
        agent = _make_agent(_fake_verify(
            {'Q2': FindingVerdict.UNSUPPORTED}))
        outcome = agent.verify_findings(
            [_make_finding(sub_question='Q1'),
             _make_finding(sub_question='Q2')])
        assert not outcome.passed
        assert outcome.unresolved == ['Q2']
        assert outcome.verifications[1].remediation_directive == (
            're-scope')

    def test_large_rounds_are_chunked(self):
        calls = []
        outcome = _make_agent(_fake_verify(calls=calls)).verify_findings(
            [_make_finding(sub_question='Q{0:d}'.format(i))
             for i in range(12)])
        assert len(calls) == 2
        assert len(outcome.verifications) == 12

    def test_cited_events_counted_and_sampled(self):
        from ghost_investigator.sigs.common_models import (
            EvidenceLine,
        )
        calls = []
        finding = _make_finding(sub_question='Q1').model_copy(update={
            'evidence': [EvidenceLine(
                collection='idx', event_id='e1', field='user',
                value='alice', datetime='2026-04-10T08:14:03Z',
            )],
        })
        _make_agent(_fake_verify(calls=calls)).verify_findings([finding])
        block = calls[0]
        assert 'evidence items (2):' in block
        assert ('cited_event=idx/e1 | 2026-04-10T08:14:03Z | '
                'field=user') in block


class TestCodeVerdicts:

    def test_uncited_answer_is_unsupported_without_a_call(self):
        calls = []
        finding = _make_finding(sub_question='Q1', evidence_refs=[])
        outcome = _make_agent(_fake_verify(calls=calls)).verify_findings(
            [finding])
        assert calls == []
        assert outcome.verifications[0].verdict == (
            FindingVerdict.UNSUPPORTED)
        assert 'Q1' in outcome.verifications[0].remediation_directive

    def test_uncited_answer_with_extract_goes_to_the_model(self):
        calls = []
        finding = _make_finding(
            sub_question='Q1', evidence_refs=[],
            evidence_summary='[Extracted via strings(x)]\nline')
        outcome = _make_agent(_fake_verify(calls=calls)).verify_findings(
            [finding])
        assert len(calls) == 1
        assert outcome.passed

    def test_uncited_negative_goes_to_the_model(self):
        calls = []
        finding = _make_finding(
            sub_question='Q1', evidence_refs=[],
            status=FindingStatus.NEGATIVE)
        _make_agent(_fake_verify(calls=calls)).verify_findings([finding])
        assert len(calls) == 1
        assert 'Q1' in calls[0]


class TestMapping:

    def test_verdicts_map_by_number_and_pin_sub_question(self):
        def _verify(findings):
            del findings
            return types.SimpleNamespace(verdicts=[
                BatchVerdict(finding=2, verdict=FindingVerdict.CONTRADICTED,
                             rationale='conflicts with finding 1',
                             remediation_directive='check host'),
                BatchVerdict(finding=1, verdict=FindingVerdict.GROUNDED,
                             rationale='ok'),
                BatchVerdict(finding=7, verdict=FindingVerdict.UNSUPPORTED,
                             rationale='unknown'),
            ])
        outcome = _make_agent(_verify).verify_findings(
            [_make_finding(sub_question='Q1'),
             _make_finding(sub_question='Q2')])
        assert [v.verdict for v in outcome.verifications] == [
            FindingVerdict.GROUNDED, FindingVerdict.CONTRADICTED]
        assert outcome.verifications[1].sub_question == 'Q2'

    def test_skipped_finding_is_asked_again_once(self):
        calls = []
        outcome = _make_agent(_fake_verify(
            skip=('Q2',), calls=calls)).verify_findings(
                [_make_finding(sub_question='Q1'),
                 _make_finding(sub_question='Q2')])
        assert len(calls) == 2
        assert 'Q1' not in calls[1]
        verdict = outcome.verifications[1]
        assert verdict.verdict == FindingVerdict.GROUNDED
        assert verdict.rationale == 'The verifier returned no verdict.'


class TestDirectiveConsistency:
    """A GROUNDED verdict never carries a remediation directive."""

    def test_grounded_with_directive_coerces_to_none(self):
        verification = FindingVerification(
            sub_question='Q1',
            verdict=FindingVerdict.GROUNDED,
            rationale='evidence supports the claim',
            remediation_directive='Try a broader query',
        )
        assert verification.remediation_directive is None

    def test_unsupported_with_directive_preserved(self):
        verification = FindingVerification(
            sub_question='Q1',
            verdict=FindingVerdict.UNSUPPORTED,
            rationale='claim exceeds evidence',
            remediation_directive='re-scope the query',
        )
        assert verification.remediation_directive == 're-scope the query'


class TestExtractionBlockRule:

    def test_docstring_marks_extraction_block_as_primary_evidence(self):
        doc = VerifyFindings.__doc__ or ''
        assert '[Extracted via' in doc
        assert 'primary evidence' in doc
