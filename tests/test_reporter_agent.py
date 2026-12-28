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
"""ReporterAgent tests for the three-section Markdown renderer.

Step 7 replaced the old tier-grouped / claims-driven body with a
fixed Overview / Investigation / Details structure rendered
deterministically from the per-sub-question hypotheses, findings,
and verifier outcome. These tests assert the section structure,
hypothesis-driven Investigation rendering, evidence layout in
Details, and the optional sub-blocks (Actors / Conflicting
Evidence / Evidence Reliability).
"""

from __future__ import annotations

import sys
import types
from contextlib import contextmanager
from pathlib import Path
from unittest import mock

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))


from ghost_investigator import llm_runtime  # noqa: E402

from ghost_investigator.agents.reporter import (  # noqa: E402
    ReporterAgent,
    citation_problem,
    enforce_answer_citations,
    render_three_section_markdown,
)
from ghost_investigator.sigs.assessment import (  # noqa: E402
    Contradiction,
    ContradictionCategory,
    Hypothesis,
    HypothesisOutcome,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    DataGapReason,
    EntityRef,
    EvidenceRef,
    FindingStatus,
)
from ghost_investigator.sigs.report import (  # noqa: E402
    InvestigationReport,
)
from ghost_investigator.sigs.validation import (  # noqa: E402
    AlternativeHypothesis,
    AlternativeStatus,
    SubQuestionFinding,
    TamperingKind,
    TamperingSignal,
)
from ghost_investigator.sigs.verification import (  # noqa: E402
    FindingVerdict,
    FindingVerification,
    VerificationOutcome,
)


class _StubReporter(ReporterAgent):
    """Bypass BaseInvestigatorAgent plumbing for unit tests."""

    def __init__(self, compile_module):
        self._compile_module = compile_module

    @contextmanager
    def _use_lm(self):
        yield


def _make_finding(
    sub_question: str = 'Was HOST-A logged into?',
    status: FindingStatus = FindingStatus.ANSWERED,
    confidence: float = 0.85,
    evidence_summary: str = (
        'Three logons observed on HOST-A at 14:02 UTC.'
    ),
    evidence_refs=None,
    tampering_risk=None,
) -> SubQuestionFinding:
    return SubQuestionFinding(
        sub_question=sub_question,
        status=status,
        evidence_summary=evidence_summary,
        confidence=confidence,
        evidence_refs=evidence_refs or [
            EvidenceRef(
                view_name='host-a-logons',
                tag='ti-q1',
                event_count=3,
            ),
        ],
        tampering_risk=tampering_risk,
    )


def _make_hypothesis(
    statement: str = 'HOST-A was accessed via valid credentials.',
    outcome: HypothesisOutcome = HypothesisOutcome.PROVED,
    sub_question_idx: int = 0,
    confidence: float = 0.85,
    rationale: str = 'Three 4624 events in window.',
    evidence_finding_idx: int | None = 0,
) -> Hypothesis:
    return Hypothesis(
        statement=statement,
        outcome=outcome,
        sub_question_idx=sub_question_idx,
        confidence=confidence,
        rationale=rationale,
        evidence_finding_idx=evidence_finding_idx,
    )


def _canned_report(
    *,
    detailed_md: str = '',
) -> InvestigationReport:
    return InvestigationReport(
        executive_summary='Summary.',
        detailed_findings_markdown=detailed_md,
        recommendations=['rec1'],
        unanswered_aspects=[],
        confidence=0.8,
        claims=[],
    )


# ── Renderer: top-level structure ─────────────────────────────


class TestThreeSectionRendererStructure:
    """The body has exactly three top-level sections, in order."""

    def test_three_sections_in_canonical_order(self):
        md = render_three_section_markdown(
            question='Did X happen?',
            executive_summary='Yes.',
            overall_confidence=0.85,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis()],
        )
        # Pull every top-level (## ...) header and check order.
        headers = [
            line for line in md.splitlines()
            if line.startswith('## ')
        ]
        assert headers == [
            '## Overview',
            '## Investigation',
            '## Details',
        ]

    def test_ach_ruled_out_alternative_rendered(self):
        f = _make_finding()
        f.alternative_hypotheses = [
            AlternativeHypothesis(
                statement='Scheduled backup job.',
                status=AlternativeStatus.RULED_OUT,
                rationale='No recurring pattern outside window.',
            )
        ]
        md = render_three_section_markdown(
            question='Did X happen?',
            executive_summary='Yes.',
            overall_confidence=0.85,
            findings=[f],
            hypotheses=[_make_hypothesis()],
        )
        assert 'Ruled out' in md
        assert 'Scheduled backup job.' in md

    def test_ach_plausible_alternative_rendered(self):
        f = _make_finding()
        f.alternative_hypotheses = [
            AlternativeHypothesis(
                statement='Legitimate admin maintenance.',
                status=AlternativeStatus.PLAUSIBLE,
            )
        ]
        md = render_three_section_markdown(
            question='Did X happen?',
            executive_summary='Yes.',
            overall_confidence=0.85,
            findings=[f],
            hypotheses=[_make_hypothesis()],
        )
        assert 'Benign explanation plausible' in md
        assert 'confidence capped' in md
        assert 'Legitimate admin maintenance.' in md

    def test_overview_includes_question_and_confidence(self):
        md = render_three_section_markdown(
            question='Did X happen?',
            executive_summary='Yes.',
            overall_confidence=0.85,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis()],
        )
        assert '**Question:** Did X happen?' in md
        assert 'Yes.' in md
        assert '**Overall confidence:** 85% (high)' in md

    def test_confidence_band_labels(self):
        for conf, label in [
            (0.95, 'high'), (0.7, 'moderate'),
            (0.2, 'low'), (0.0, 'none'),
        ]:
            md = render_three_section_markdown(
                question='q', executive_summary='',
                overall_confidence=conf,
                findings=[],
                hypotheses=[_make_hypothesis(confidence=conf)],
            )
            assert (
                '({0})'.format(label) in md
            ), 'confidence={0}'.format(conf)


# ── Investigation section ─────────────────────────────────────


class TestInvestigationSection:
    """One block per hypothesis with outcome badge + rationale."""

    def test_proved_outcome_badge(self):
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.85,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis(
                outcome=HypothesisOutcome.PROVED,
                confidence=0.85,
                rationale='12 events confirmed.',
            )],
        )
        assert '### Q1: Was HOST-A logged into?' in md
        assert (
            '- **Outcome:** PROVED (confidence 85%)' in md
        )
        assert (
            '- **Rationale:** 12 events confirmed.' in md
        )

    def test_disproved_and_inconclusive_outcomes(self):
        hyps = [
            _make_hypothesis(
                statement='X happened.',
                outcome=HypothesisOutcome.DISPROVED,
                confidence=0.7, sub_question_idx=0,
                evidence_finding_idx=0,
            ),
            _make_hypothesis(
                statement='Y happened.',
                outcome=HypothesisOutcome.INCONCLUSIVE,
                confidence=0.0, sub_question_idx=1,
                evidence_finding_idx=1,
                rationale='No data.',
            ),
        ]
        findings = [
            _make_finding(sub_question='Did X happen?'),
            _make_finding(
                sub_question='Did Y happen?',
                status=FindingStatus.INSUFFICIENT_DATA,
                confidence=0.0,
                evidence_refs=[],
            ),
        ]
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.35,
            findings=findings, hypotheses=hyps,
        )
        assert '- **Outcome:** DISPROVED' in md
        assert '- **Outcome:** INCONCLUSIVE' in md

    def test_inline_verifier_verdict_appears(self):
        finding = _make_finding()
        outcome = VerificationOutcome(
            round_number=0,
            verifications=[
                FindingVerification(
                    sub_question=finding.sub_question,
                    verdict=FindingVerdict.UNSUPPORTED,
                    rationale='evidence too thin',
                ),
            ],
            passed=False,
            unresolved=[finding.sub_question],
        )
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.85,
            findings=[finding],
            hypotheses=[_make_hypothesis()],
            verification_outcome=outcome,
        )
        assert (
            '- **Outcome:** PROVED [UNSUPPORTED]' in md
        )

    def test_no_hypotheses_renders_placeholder(self):
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.0,
            findings=[],
            hypotheses=[],
        )
        assert (
            '_No hypotheses were tracked' in md
        )

    def test_correlation_narrative_appears_in_investigation(
        self,
    ):
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.85,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis()],
            correlation_narrative=(
                'Timeline: logon at 14:02 → file write at '
                '14:03.'
            ),
        )
        assert '### Cross-finding timeline' in md
        assert '14:02 → file write at 14:03' in md


# ── Details section ───────────────────────────────────────────


class TestDetailsSection:
    """Per-sub-question evidence with saved-search references."""

    def test_evidence_summary_and_saved_search(self):
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.85,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis()],
        )
        details = md.split('## Details', 1)[1]
        assert (
            'Three logons observed on HOST-A' in details
        )
        assert '**Saved searches:**' in details
        assert '`host-a-logons` (3 event(s))' in details

    def test_data_gap_notes_render_for_inconclusive(self):
        finding = _make_finding(
            sub_question='Was netflow ingested?',
            status=FindingStatus.INSUFFICIENT_DATA,
            confidence=0.0,
            evidence_summary='no netflow data',
            evidence_refs=[],
        )
        finding = finding.model_copy(update={
            'data_gap_notes': 'netflow source not ingested',
        })
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.0,
            findings=[finding],
            hypotheses=[_make_hypothesis(
                outcome=HypothesisOutcome.INCONCLUSIVE,
                confidence=0.0,
                rationale='No data.',
            )],
        )
        assert (
            '**Data gaps:** netflow source not ingested' in md
        )

    def test_finding_with_no_hypothesis_renders_no_finding_marker(
        self,
    ):
        # Hypothesis has no evidence_finding_idx -> "no finding".
        hyp = _make_hypothesis(
            evidence_finding_idx=None,
            outcome=HypothesisOutcome.OPEN,
            confidence=0.0,
            rationale='',
        )
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.0,
            findings=[],
            hypotheses=[hyp],
        )
        details = md.split('## Details', 1)[1]
        assert (
            '### Q1: (no finding recorded)' in details
        )

    def test_tampering_caveat_rendered_inline(self):
        signal = TamperingSignal(
            kind=TamperingKind.LOG_CLEARED,
            evidence_summary='evtx wiped at 02:00',
            detector='evtx_clear_event',
            confidence=0.9,
        )
        finding = _make_finding(tampering_risk=signal)
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.85,
            findings=[finding],
            hypotheses=[_make_hypothesis()],
        )
        assert '- **Tampering caveat:** log_cleared' in md
        assert 'evtx wiped at 02:00' in md


# ── Optional sub-blocks ───────────────────────────────────────


def _contradiction(**overrides) -> Contradiction:
    payload = {
        'finding_a_index': 0,
        'finding_b_index': 1,
        'category': ContradictionCategory.GENUINE_ANOMALY,
        'detector': 'temporal',
        'explanation': 'Account disabled but logged on.',
    }
    payload.update(overrides)
    return Contradiction(**payload)


class TestOptionalSubblocks:
    """Actors / Conflicting Evidence / Evidence Reliability."""

    def test_actors_section_only_when_aliases_exist(self):
        with_alias = EntityRef(
            entity_type='user',
            canonical='jdoe',
            raw='CORP\\jdoe',
            aliases=['CORP\\jdoe', 'S-1-5-21-1-2-3-1104'],
        )
        without_alias = EntityRef(
            entity_type='user',
            canonical='alice',
            raw='alice',
        )
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.85,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis()],
            entities=[with_alias, without_alias],
        )
        assert '### Actors & Assets' in md
        assert '`jdoe` (aka:' in md
        # No-alias entity must NOT render.
        assert '`alice`' not in md

    def test_conflicting_evidence_section(self):
        findings = [
            _make_finding(sub_question='Q1?'),
            _make_finding(sub_question='Q2?'),
        ]
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.7,
            findings=findings,
            hypotheses=[
                _make_hypothesis(sub_question_idx=0,
                                 evidence_finding_idx=0),
                _make_hypothesis(sub_question_idx=1,
                                 evidence_finding_idx=1),
            ],
            contradictions=[_contradiction()],
        )
        assert '### Conflicting Evidence' in md
        assert 'Genuine anomaly' in md
        assert 'Q1 vs Q2' in md

    def test_evidence_reliability_section(self):
        signal = TamperingSignal(
            kind=TamperingKind.LOG_CLEARED,
            evidence_summary='security log cleared at 02:00',
            detector='evtx_clear_event',
            confidence=0.95,
        )
        md = render_three_section_markdown(
            question='q', executive_summary='',
            overall_confidence=0.7,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis()],
            tampering_signals=[signal],
        )
        assert '### Evidence Reliability' in md
        assert '**Log cleared**' in md
        assert 'security log cleared at 02:00' in md


# ── ReporterAgent.compile_report end-to-end ───────────────────


class TestCompileReportEndToEnd:
    """compile_report runs the LLM stub + deterministic renderer."""

    def test_executive_summary_is_passed_through(self):
        canned = InvestigationReport(
            executive_summary='LLM-authored summary.',
            recommendations=['Do X'],
            unanswered_aspects=[],
            confidence=0.7,
            detailed_findings_markdown='',
        )
        compile_module = mock.MagicMock(
            return_value=llm_runtime.Prediction(report=canned),
        )
        agent = _StubReporter(compile_module)
        report = agent.compile_report(
            question='Did X happen?',
            findings=[_make_finding()],
            conclusion='Yes.',
            hypotheses=[_make_hypothesis()],
            overall_confidence=0.85,
        )
        # Body is rendered deterministically; LLM-authored
        # summary appears in Overview.
        assert (
            'LLM-authored summary.'
            in report.detailed_findings_markdown
        )
        assert (
            '## Investigation'
            in report.detailed_findings_markdown
        )
        # Confidence comes from the supplied overall_confidence.
        assert report.confidence == 0.85

    def test_llm_failure_falls_back_to_sparse_report(self):
        compile_module = mock.MagicMock(
            side_effect=ValueError('truncated'),
        )
        agent = _StubReporter(compile_module)
        report = agent.compile_report(
            question='Did X happen?',
            findings=[_make_finding()],
            conclusion='Yes.',
            hypotheses=[_make_hypothesis()],
            overall_confidence=0.85,
        )
        assert (
            'Report compilation was interrupted'
            in report.executive_summary
        )
        # Body is still rendered from hypotheses.
        assert (
            '## Investigation'
            in report.detailed_findings_markdown
        )


class TestExtractionBlockHonestyRule:
    """v4 Phase 9.5: reporter docstring teaches the LLM to quote
    ``[Extracted via ...]`` block contents verbatim, no hedging.

    Docstring contract test only -- downstream LLM behaviour is
    exercised at Phase 9.12 live verification.
    """

    def test_docstring_marks_extraction_block_as_verbatim(self):
        from ghost_investigator.sigs.report import (
            CompileReport,
        )
        doc = CompileReport.__doc__ or ''
        assert '[Extracted via' in doc, (
            'Reporter docstring must reference the extraction '
            'block marker so the LLM recognises it.'
        )
        assert 'verbatim quotes' in doc.lower(), (
            'Reporter docstring must declare extraction-block '
            'content verbatim so the LLM quotes it literally.'
        )
        lower = doc.lower()
        assert ('no paraphrase' in lower) or (
            'no hedging' in lower
        ), (
            'Reporter docstring must forbid hedging / paraphrasing '
            'of extraction-block content.'
        )


class TestDirectAnswer:
    """The answer's own confidence replaces the hypothesis mean."""

    @staticmethod
    def _compile(answer_confidence):
        report = _canned_report().model_copy(update={
            'answer': 'yes', 'answer_confidence': answer_confidence,
            'answer_citations': [0],
        })
        reporter = _StubReporter(
            lambda **kwargs: types.SimpleNamespace(report=report),
        )
        return reporter.compile_report(
            question='Did X happen?',
            findings=[_make_finding()],
            conclusion='c',
            hypotheses=[_make_hypothesis()],
            overall_confidence=0.5,
        )

    def test_answer_confidence_wins(self):
        compiled = self._compile(0.9)
        assert compiled.confidence == 0.9
        assert '**Overall confidence:** 90%' in (
            compiled.detailed_findings_markdown
        )

    def test_hypothesis_mean_without_answer_confidence(self):
        assert self._compile(None).confidence == 0.5


class TestAnswerCitations:
    """A "yes" or "no" counts only with a valid citation."""

    _HIT = _make_finding()
    _ABSENT = _make_finding(
        sub_question='Was PsExec run?',
        status=FindingStatus.NEGATIVE,
        evidence_summary='Total results: 0',
        evidence_refs=[EvidenceRef(view_name='v', tag='t', event_count=0)],
    )
    _GAP = _ABSENT.model_copy(update={
        'status': FindingStatus.INSUFFICIENT_DATA,
        'data_gap_reason': DataGapReason.MISSING_DATA_TYPE,
    })

    @staticmethod
    def _rejected(finding):
        return VerificationOutcome(
            round_number=1,
            verifications=[FindingVerification(
                sub_question=finding.sub_question,
                verdict=FindingVerdict.UNSUPPORTED,
                rationale='thin',
            )],
            passed=False,
        )

    @pytest.mark.parametrize('answer, citations, ok', [
        ('yes', [0], True),
        ('yes', [], False),
        ('yes', [7], False),
        ('yes', [1], False),
        ('no', [1], True),
        ('no', [0], False),
        ('no', [2], False),
        ('inconclusive', [], True),
    ])
    def test_citation_rules(self, answer, citations, ok):
        findings = [self._HIT, self._ABSENT, self._GAP]
        problem = citation_problem(answer, citations, findings, None)
        assert (problem == '') is ok, problem

    def test_tampered_absence_does_not_support_no(self):
        from ghost_investigator.sigs.validation import (
            TamperingKind,
            TamperingSignal,
        )
        signal = TamperingSignal(
            kind=TamperingKind.LOG_CLEARED,
            evidence_summary='Security log cleared at 23:47.',
            detector='event_log_cleared',
            confidence=0.95,
        )
        finding = self._ABSENT.model_copy(update={
            'tampering_risk': signal,
        })
        problem = citation_problem('no', [0], [finding], None)
        assert 'logging gap overlaps (Security log cleared at 23:47)' in (
            problem)

    def test_verifier_rejected_finding_is_not_a_citation(self):
        assert citation_problem(
            'yes', [0], [self._HIT], self._rejected(self._HIT),
        )

    def test_hits_read_from_summary_when_no_view_saved(self):
        finding = self._HIT.model_copy(update={
            'evidence_refs': [],
            'evidence_summary': 'Total results: 4\n> login',
        })
        assert citation_problem('yes', [0], [finding], None) == ''

    def test_uncited_yes_is_downgraded(self):
        report = _canned_report().model_copy(update={
            'answer': 'Yes', 'answer_confidence': 0.9,
        })
        out = enforce_answer_citations(report, [self._HIT], None)
        assert out.answer == 'inconclusive'
        assert out.answer_confidence == 0.5
        assert out.answer_downgrade_reason
        assert out.executive_summary.startswith('**Answer downgraded')
        assert out.unanswered_aspects[0].startswith('Answer downgraded')

    def test_cited_answer_rendered_under_overview(self):
        report = _canned_report().model_copy(update={
            'answer': 'yes', 'answer_confidence': 0.9,
            'answer_citations': [0],
        })
        reporter = _StubReporter(
            lambda **kwargs: types.SimpleNamespace(report=report),
        )
        compiled = reporter.compile_report(
            question='Did X happen?', findings=[self._HIT],
            conclusion='c', hypotheses=[_make_hypothesis()],
        )
        assert compiled.answer == 'yes'
        assert '**The answer rests on:**\n\n- Was HOST-A logged into?' in (
            compiled.detailed_findings_markdown
        )


class TestLoggingGaps:

    def _signal(self, kind, host, confidence, summary='gap'):
        from ghost_investigator.sigs.validation import (
            TamperingKind,
            TamperingSignal,
        )
        return TamperingSignal(
            kind=TamperingKind(kind), evidence_summary=summary,
            detector='d', host=host, confidence=confidence,
            time_range_start='2026-04-09T00:00:00',
            time_range_end='2026-04-11T00:00:00',
        )

    def test_one_line_per_kind_and_host_highest_first(self):
        from ghost_investigator.agents.reporter import (
            logging_gaps_text,
        )
        signals = [
            self._signal('log_service_interrupted', 'HOST2', 0.5),
            self._signal('log_service_interrupted', 'HOST2', 0.5),
            self._signal('log_cleared', 'HOST1', 0.95, 'Log clear'),
        ]
        lines = logging_gaps_text(signals).splitlines()
        assert len(lines) == 2
        assert lines[0].startswith('- log_cleared on HOST1,')
        assert lines[0].endswith('> Log clear')
        assert logging_gaps_text(None) == ''

    def test_compile_passes_gaps_to_model(self):
        seen = {}

        def _compile(**kwargs):
            seen.update(kwargs)
            return types.SimpleNamespace(report=_canned_report())

        reporter = _StubReporter(_compile)
        reporter.compile_report(
            question='Did anyone log on?', findings=[_make_finding()],
            conclusion='c', hypotheses=[_make_hypothesis()],
            tampering_signals=[
                self._signal('log_cleared', 'HOST1', 0.95)],
        )
        assert seen['logging_gaps'].startswith('- log_cleared on HOST1')


class TestEvidenceBoundariesAndForensicDiscipline:

    def test_evidence_boundaries_subblock_rendered_under_details(self):
        md = render_three_section_markdown(
            question='Was there a breach?',
            executive_summary='Confirmed.',
            overall_confidence=0.9,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis()],
            data_sources=['windows:evtx:record', 'network:conn'],
        )
        # Three top-level ## sections invariant must hold.
        h2_lines = [
            line for line in md.splitlines() if line.startswith('## ')
        ]
        assert h2_lines == ['## Overview', '## Investigation', '## Details']
        assert '### Evidence Boundaries & Caveats' in md
        assert 'Memory forensics' in md
        assert 'Full packet payloads / decrypted TLS or C2 streams' in md
        assert 'Raw file contents' in md

    def test_evidence_boundaries_omitted_when_data_sources_absent(self):
        md = render_three_section_markdown(
            question='Was there a breach?',
            executive_summary='Confirmed.',
            overall_confidence=0.9,
            findings=[_make_finding()],
            hypotheses=[_make_hypothesis()],
        )
        assert '### Evidence Boundaries & Caveats' not in md

    def test_prompt_specs_enforce_forensic_discipline_rules(self):
        from ghost_investigator.agentic.worker import InvestigateSubQuestion
        from ghost_investigator.sigs.report import CompileReport
        from ghost_investigator.sigs.verification import VerifyFindings

        vdoc = ' '.join((VerifyFindings.__doc__ or '').split()).lower()
        assert 'port 443' in vdoc and 't1071.001' in vdoc
        assert 'opaque c2' in vdoc or 'encrypted' in vdoc
        assert 'etc.' in vdoc
        assert 'same-volume moves' in vdoc

        wdoc = ' '.join((InvestigateSubQuestion.__doc__ or '').split()).lower()
        assert 'port 443' in wdoc and 'network:tls' in wdoc
        assert 'observed_facts' in wdoc and 'inferred_claims' in wdoc
        assert 'same-volume moves' in wdoc

        rdoc = ' '.join((CompileReport.__doc__ or '').split()).lower()
        assert 'true utc' in rdoc
        assert 'scope honest' in rdoc

    def test_observed_inferred_and_caveats_render_in_report_and_verifier(self):
        from ghost_investigator.agents.verifier import _format_finding_block

        finding = _make_finding().model_copy(update={
            'observed_facts': [
                'USN FILE_DELETE|CLOSE on Secret.zip at 02:34:18Z',
            ],
            'inferred_claims': [
                '1,152 B outbound TCP/443 burst is Secret.zip',
            ],
            'caveats': [
                'C2 stream was opaque/un-decrypted; no memory dump.',
            ],
        })
        md = render_three_section_markdown(
            question='Was Secret.zip exfiltrated?',
            executive_summary='Likely exfiltrated.',
            overall_confidence=0.85,
            findings=[finding],
            hypotheses=[_make_hypothesis()],
        )
        assert '- **Observed facts:**' in md
        assert 'USN FILE_DELETE|CLOSE on Secret.zip' in md
        assert '- **Inferred claims (not direct plaintext observation):**' in md
        assert '1,152 B outbound TCP/443 burst is Secret.zip' in md
        assert '- **Caveats:**' in md
        assert 'C2 stream was opaque/un-decrypted' in md

        block = _format_finding_block(1, finding)
        assert 'observed_facts:' in block
        assert 'inferred_claims:' in block
        assert 'caveats:' in block
