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
"""Tests for the pre-LLM retrieval filter (FTS5 over findings)."""

import pytest

from ghost_investigator.retrieval import (
    FindingRetrievalIndex,
    _build_fts_query,
    retrieve_findings_for_llm,
)
from ghost_investigator.sigs.common_models import (
    FindingStatus,
)
from ghost_investigator.sigs.helpers import (
    select_findings_for_llm,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)


def _make_finding(
    sub_question: str = 'q',
    evidence_summary: str = 'evidence',
    status: FindingStatus = FindingStatus.ANSWERED,
    confidence: float = 0.5,
    confidence_explanation: str = '',
) -> SubQuestionFinding:
    return SubQuestionFinding(
        sub_question=sub_question,
        status=status,
        evidence_summary=evidence_summary,
        confidence=confidence,
        confidence_explanation=confidence_explanation,
    )


class TestBuildFtsQuery:

    def test_returns_or_joined_quoted_tokens(self):
        expr = _build_fts_query('phishing email attack')
        assert '"phishing"' in expr
        assert ' OR ' in expr

    def test_empty_when_only_stop_words(self):
        assert _build_fts_query('the and of') == ''

    def test_strips_special_characters(self):
        # No exception, no operator characters in the output
        expr = _build_fts_query('login-attempt user:admin*')
        # Tokens come back stripped; double quotes only appear
        # as literal-phrase wrappers.
        assert '*' not in expr
        assert ':' not in expr.replace('"', '')


class TestFindingRetrievalIndex:

    def test_add_and_query(self):
        index = FindingRetrievalIndex()
        try:
            index.add(0, _make_finding(
                sub_question='Was there phishing?',
                evidence_summary='No phishing found.',
            ))
            index.add(1, _make_finding(
                sub_question='Lateral movement?',
                evidence_summary='RDP login from unknown IP.',
            ))
            hits = index.query('phishing', 2)
            assert hits == [0]
        finally:
            index.close()

    def test_query_empty_input_returns_empty(self):
        index = FindingRetrievalIndex()
        try:
            index.add(0, _make_finding())
            assert index.query('', 5) == []
        finally:
            index.close()

    def test_query_no_match_returns_empty(self):
        index = FindingRetrievalIndex()
        try:
            index.add(0, _make_finding(
                evidence_summary='completely unrelated',
            ))
            assert index.query('xyzzyfoo', 5) == []
        finally:
            index.close()


class TestRetrieveFindingsForLlm:

    def _make_pool(self, count: int) -> list:
        return [
            _make_finding(
                sub_question='q{0}'.format(i),
                evidence_summary='filler {0}'.format(i),
            )
            for i in range(count)
        ]

    def test_disabled_falls_back_to_recency(self):
        findings = self._make_pool(50)
        result = retrieve_findings_for_llm(
            query_context='anything',
            findings=findings,
            max_total=10,
            enabled=False,
        )
        expected = select_findings_for_llm(findings, 10)
        assert result == expected

    def test_under_cap_returns_all(self):
        findings = self._make_pool(5)
        result = retrieve_findings_for_llm(
            query_context='whatever',
            findings=findings,
            max_total=24,
        )
        assert result == findings

    def test_picks_relevant_for_query(self):
        findings = self._make_pool(49)
        relevant = _make_finding(
            sub_question='Was there phishing?',
            evidence_summary='Phishing email opened by alice.',
        )
        findings.append(relevant)
        result = retrieve_findings_for_llm(
            query_context='phishing',
            findings=findings,
            max_total=8,
        )
        assert relevant in result

    def test_preserves_key_tier(self):
        findings = self._make_pool(50)
        # Three key-tier findings whose text does NOT match
        # the query at all. They must still survive.
        key_indices = [3, 17, 42]
        for i in key_indices:
            findings[i] = _make_finding(
                sub_question='unrelated key q{0}'.format(i),
                evidence_summary='nothing matches here',
                status=FindingStatus.ANSWERED,
                confidence=0.95,
            )
        result = retrieve_findings_for_llm(
            query_context='phishing',
            findings=findings,
            max_total=8,
        )
        for i in key_indices:
            assert findings[i] in result

    def test_caps_at_max_total(self):
        findings = self._make_pool(50)
        result = retrieve_findings_for_llm(
            query_context='filler',
            findings=findings,
            max_total=8,
        )
        assert len(result) == 8

    def test_preserves_original_order(self):
        findings = self._make_pool(50)
        result = retrieve_findings_for_llm(
            query_context='filler',
            findings=findings,
            max_total=8,
        )
        positions = [
            findings.index(f) for f in result
        ]
        assert positions == sorted(positions)

    def test_no_query_tokens_falls_back(self):
        # Stop-words-only context → no FTS hits, no key-tier
        # in pool → fall back to recency cap.
        findings = self._make_pool(50)
        result = retrieve_findings_for_llm(
            query_context='the and of',
            findings=findings,
            max_total=8,
        )
        expected = select_findings_for_llm(findings, 8)
        assert result == expected
