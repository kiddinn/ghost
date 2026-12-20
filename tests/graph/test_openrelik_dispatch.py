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
"""Tests for the 10c runner-side dispatch module.

Covers ``find_candidate_paths``, ``match_capabilities``,
``spill_artifact_to_disk``, ``make_artifact``,
``dispatch_inline``, ``enqueue_deferred``, and the composition
entry point ``dispatch_for_finding``.
"""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest import mock

import pytest

from ghost_investigator.graph.openrelik_dispatch import (
    dispatch_for_finding,
    dispatch_inline,
    enqueue_deferred,
    find_candidate_paths,
    make_artifact,
    match_capabilities,
    spill_artifact_to_disk,
)
from ghost_investigator.sigs.common_models import (
    EvidenceRef,
    FindingStatus,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)
from ghost_investigator.tools.openrelik_tools import (
    JobResult,
    JobStatus,
    MockOpenRelikTools,
    OpenRelikCapability,
)


# ── Fixtures ────────────────────────────────────────────────────


def _finding(
    *,
    evidence_summary: str = '',
    evidence_refs: list | None = None,
) -> SubQuestionFinding:
    return SubQuestionFinding(
        sub_question='sq-1',
        status=FindingStatus.ANSWERED,
        evidence_summary=evidence_summary,
        confidence=0.7,
        evidence_refs=evidence_refs or [],
    )


def _cap(
    *,
    name: str = 'extract_file',
    category: str = 'retrieval',
    output_kind: str = 'file_bytes',
    cost_class: str = 'cheap',
    input_kind: str = 'file_path',
) -> OpenRelikCapability:
    return OpenRelikCapability(
        name=name,
        category=category,
        input_kind=input_kind,
        output_kind=output_kind,
        description='test',
        estimated_runtime_s=5,
        cost_class=cost_class,
        input_schema={},
    )


# ── find_candidate_paths ───────────────────────────────────────


class TestFindCandidatePaths:

    def test_empty_finding_returns_empty(self):
        assert find_candidate_paths(_finding()) == []

    def test_posix_path_in_evidence_summary(self):
        finding = _finding(
            evidence_summary='Process spawned /usr/local/bin/cron.sh',
        )
        assert find_candidate_paths(finding) == [
            '/usr/local/bin/cron.sh',
        ]

    def test_windows_path(self):
        finding = _finding(
            evidence_summary='Loaded C:\\Users\\admin\\malware.exe.',
        )
        # Trailing period stripped.
        assert find_candidate_paths(finding) == [
            'C:\\Users\\admin\\malware.exe',
        ]

    def test_unc_path(self):
        finding = _finding(
            evidence_summary=(
                'Connection to \\\\fileshare\\share\\doc.docx '
                'observed.'
            ),
        )
        paths = find_candidate_paths(finding)
        assert any('\\\\fileshare' in p for p in paths)

    def test_paths_in_evidence_refs_query_description(self):
        finding = _finding(
            evidence_summary='no path here',
            evidence_refs=[
                EvidenceRef(
                    view_name='view-1',
                    tag='auth-fail',
                    query_description=(
                        'tag:auth-fail AND path:/var/log/auth.log'
                    ),
                ),
            ],
        )
        assert '/var/log/auth.log' in find_candidate_paths(finding)

    def test_deduplicates_in_input_order(self):
        finding = _finding(
            evidence_summary=(
                'First /tmp/a.bin, then /tmp/b.bin, '
                'then /tmp/a.bin again.'
            ),
        )
        paths = find_candidate_paths(finding)
        assert paths == ['/tmp/a.bin', '/tmp/b.bin']

    def test_strips_trailing_punctuation(self):
        finding = _finding(
            evidence_summary='Spawned /tmp/x.sh, then /tmp/y.sh.',
        )
        paths = find_candidate_paths(finding)
        assert '/tmp/x.sh' in paths
        assert '/tmp/y.sh' in paths
        # No trailing punctuation in any returned path.
        for p in paths:
            assert not p.endswith(('.', ',', ';'))

    def test_drops_trivial_single_segment_fragment(self):
        # ``\\Gmail`` is a folder-name fragment the regex grabbed
        # because the original Windows path contained spaces and
        # parens it could not cross. One segment, no extension --
        # the trivial-fragment filter drops it.
        finding = _finding(
            evidence_summary=(
                r'File at \\fileshare\\Inbox\\msg.eml. '
                r'Folder \\Gmail referenced.'
            ),
        )
        paths = find_candidate_paths(finding)
        assert r'\\Gmail' not in paths
        assert any('msg.eml' in p for p in paths)

    def test_drops_subpath_duplicates(self):
        # ``\\USERS\\Jimmy`` is a substring of
        # ``S:\\USERS\\Jimmy`` -- drop the shorter, keep the
        # longer.
        finding = _finding(
            evidence_summary=(
                r'Email at S:\\USERS\\Jimmy\\note.txt. '
                r'Reference: \\USERS\\Jimmy seen earlier.'
            ),
        )
        paths = find_candidate_paths(finding)
        assert r'\\USERS\\Jimmy' not in paths
        assert any('S:' in p for p in paths)

    def test_drops_truncated_prefix_when_full_path_present(self):
        # ``\\Inbox\\447018D`` is a prefix of
        # ``\\Inbox\\447018D5-00000006.eml``; the truncated form
        # is dropped via the same subpath rule.
        finding = _finding(
            evidence_summary=(
                r'Full: \\Inbox\\447018D5-00000006.eml. '
                r'Truncated alias: \\Inbox\\447018D'
            ),
        )
        paths = find_candidate_paths(finding)
        assert r'\\Inbox\\447018D' not in paths
        assert any('447018D5-00000006.eml' in p for p in paths)

    def test_short_legitimate_paths_survive_floor(self):
        # ``/tmp/x.sh`` is short but has 2 segments + extension --
        # not a trivial fragment.
        finding = _finding(
            evidence_summary='Process spawned /tmp/x.sh.',
        )
        paths = find_candidate_paths(finding)
        assert '/tmp/x.sh' in paths

    def test_live_email_offset_pattern(self):
        # Reproduces the dispatch's prompt explosion from the
        # 20260517 email-offset live session: one .eml path
        # repeatedly mentioned by the LLM in space/paren-broken
        # fragments must reduce to a small canonical set.
        evidence = (
            r"Email at S:\\USERS\\Jimmy Wilson\\AppData\\Local"
            r"\\Microsoft\\Windows Live Mail\\Gmail (wils 48a)"
            r"\\Inbox\\447018D5-00000006.eml. "
            r"Path refs: \\USERS\\Jimmy and "
            r"\\AppData\\Local\\Microsoft\\Windows. "
            r"File \\Gmail and "
            r"\\Inbox\\447018D5-00000006.eml. "
            r"Truncated form: \\Inbox\\447018D"
        )
        finding = _finding(evidence_summary=evidence)
        paths = find_candidate_paths(finding)
        # Before Phase 1: 6+. After: a small handful (3 or less)
        # of distinct max-length fragments.
        assert len(paths) <= 4
        assert r'\\Gmail' not in paths
        assert r'\\Inbox\\447018D' not in paths


# ── match_capabilities ─────────────────────────────────────────


class TestMatchCapabilities:

    def test_no_paths_returns_empty(self):
        assert match_capabilities([], (_cap(),)) == []

    def test_no_caps_returns_empty(self):
        assert match_capabilities(['/x'], ()) == []

    def test_filters_to_retrieval_and_analysis(self):
        caps = (
            _cap(name='collect', category='collection',
                 input_kind='host_target'),
            _cap(name='retrieve', category='retrieval'),
            _cap(name='analyse', category='analysis'),
        )
        pairs = match_capabilities(['/x'], caps)

        cap_names = {cap.name for _, cap in pairs}
        assert 'collect' not in cap_names  # collection excluded
        assert {'retrieve', 'analyse'} == cap_names

    def test_filters_to_file_path_input_kind(self):
        caps = (
            _cap(name='by_path', input_kind='file_path'),
            _cap(name='by_host', input_kind='host_target'),
        )
        pairs = match_capabilities(['/x'], caps)

        assert {cap.name for _, cap in pairs} == {'by_path'}

    def test_pairs_each_path_with_each_eligible_cap(self):
        caps = (
            _cap(name='cap_a'),
            _cap(name='cap_b'),
        )
        pairs = match_capabilities(['/x', '/y'], caps)

        assert len(pairs) == 4  # 2 paths * 2 caps
        # Path-first ordering, then capability declaration order.
        assert pairs[0] == ('/x', caps[0])
        assert pairs[1] == ('/x', caps[1])
        assert pairs[2] == ('/y', caps[0])
        assert pairs[3] == ('/y', caps[1])


# ── spill_artifact_to_disk ─────────────────────────────────────


class TestSpillArtifactToDisk:

    def test_file_bytes_payload_written_to_sharded_path(self, tmp_path):
        path, sha256, size = spill_artifact_to_disk(
            b'hello world', 'file_bytes', tmp_path,
        )

        assert path.exists()
        assert path.read_bytes() == b'hello world'
        assert size == 11
        assert len(sha256) == 64
        # Sharded under sha256[:2].
        assert path.parent.name == sha256[:2]

    def test_report_payload_written_as_canonical_json(self, tmp_path):
        path, sha256, _ = spill_artifact_to_disk(
            {'matches': ['x', 'y']}, 'report', tmp_path,
        )
        round_trip = json.loads(path.read_text())
        assert round_trip == {'matches': ['x', 'y']}

    def test_idempotent_on_same_payload(self, tmp_path):
        path1, sha1, _ = spill_artifact_to_disk(
            b'data', 'file_bytes', tmp_path,
        )
        path2, sha2, _ = spill_artifact_to_disk(
            b'data', 'file_bytes', tmp_path,
        )
        assert path1 == path2
        assert sha1 == sha2

    def test_canonical_json_stable_across_dict_orders(self, tmp_path):
        _, sha_a, _ = spill_artifact_to_disk(
            {'a': 1, 'b': 2}, 'report', tmp_path,
        )
        _, sha_b, _ = spill_artifact_to_disk(
            {'b': 2, 'a': 1}, 'report', tmp_path,
        )
        assert sha_a == sha_b

    def test_file_bytes_rejects_non_bytes(self, tmp_path):
        with pytest.raises(TypeError, match='bytes-like'):
            spill_artifact_to_disk(
                'not bytes', 'file_bytes', tmp_path,
            )


# ── make_artifact ──────────────────────────────────────────────


class TestMakeArtifact:

    def test_produces_artifact_metadata(self, tmp_path):
        artifact = make_artifact(
            capability_name='yara_scan',
            source_finding_id='sq-1',
            output_kind='report',
            payload={'matches': []},
            cache_dir=tmp_path,
            summariser=None,
        )

        assert artifact.capability_name == 'yara_scan'
        assert artifact.source_finding_id == 'sq-1'
        assert artifact.output_kind == 'report'
        assert artifact.size_bytes > 0
        assert len(artifact.sha256) == 64
        assert 'Summarisation skipped' in artifact.llm_summary

    def test_summariser_failure_falls_back_to_default(self, tmp_path):
        bad_summariser = mock.MagicMock(
            side_effect=RuntimeError('boom'),
        )
        artifact = make_artifact(
            capability_name='yara_scan',
            source_finding_id=None,
            output_kind='report',
            payload={},
            cache_dir=tmp_path,
            summariser=bad_summariser,
        )

        assert 'Summarisation failed' in artifact.llm_summary

    def test_summariser_called_with_excerpt(self, tmp_path):
        good_summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='nice summary'),
        )
        make_artifact(
            capability_name='yara_scan',
            source_finding_id=None,
            output_kind='report',
            payload={'k': 'v'},
            cache_dir=tmp_path,
            summariser=good_summariser,
        )

        kwargs = good_summariser.call_args.kwargs
        assert kwargs['capability_name'] == 'yara_scan'
        assert kwargs['output_kind'] == 'report'
        assert 'k' in kwargs['raw_output_excerpt']


class TestMakeArtifactExtraction:
    """Phase 8 extraction wiring: ExtractFromArtefact + local grep."""

    _EML = (
        b'Received: from mail.example.com\n'
        b'        Sun, 16 Feb 2014 09:55:13 -0800 (PST)\n'
        b'Date: Sun, 16 Feb 2014 12:55:09 -0500\n'
        b'From: alerts@bank.example\n'
        b'To: jimmy.wilson@example.com\n'
        b'Subject: Statement available\n'
    )

    def test_extraction_block_folded_into_summary(self, tmp_path):
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(
                llm_summary='An RFC 822 email with headers.',
            ),
        )
        extract_module = mock.MagicMock(
            return_value=SimpleNamespace(
                should_extract=True,
                worker_name='grep',
                pattern='^Date:',
                case_insensitive=False,
                rationale='Date header carries the offset.',
            ),
        )
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id='sq-eml',
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question=(
                'What is the destination timezone offset of '
                '447018D5-00000006.eml?'
            ),
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        assert 'An RFC 822 email' in artifact.llm_summary
        assert '[Extracted via grep(' in artifact.llm_summary
        # The Date header (not the Received line) is the answer.
        assert '-0500' in artifact.llm_summary
        # And the actual literal field line is preserved.
        assert 'Date: Sun, 16 Feb 2014 12:55:09 -0500' in (
            artifact.llm_summary
        )
        # Order matters: extraction block FIRST, then the
        # summariser paragraph. Downstream truncations
        # (compact_finding_for_llm caps at 600 chars for the
        # reporter prompt) MUST preserve the answer-bearing
        # block.
        assert artifact.llm_summary.index('[Extracted via') < (
            artifact.llm_summary.index('An RFC 822 email')
        ), (
            'Extraction block must lead llm_summary so '
            'downstream 600-char truncations preserve it.'
        )

    def test_should_extract_false_leaves_summary_alone(self, tmp_path):
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='Bare summary.'),
        )
        extract_module = mock.MagicMock(
            return_value=SimpleNamespace(
                should_extract=False,
                worker_name='',
                pattern='',
                case_insensitive=False,
                rationale='Summary already answers the question.',
            ),
        )
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id='sq-eml',
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='what is the date header?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        assert artifact.llm_summary == 'Bare summary.'
        assert '[Extracted via' not in artifact.llm_summary

    def test_disallowed_worker_silently_skipped(self, tmp_path):
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='Bare summary.'),
        )
        # LLM proposes a worker outside the allow-list -- the wiring
        # must refuse rather than shell out to image_export.
        extract_module = mock.MagicMock(
            return_value=SimpleNamespace(
                should_extract=True,
                worker_name='image_export',
                pattern='^Date:',
                case_insensitive=False,
                rationale='ignored',
            ),
        )
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id='sq-eml',
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='what is the date header?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        assert '[Extracted via' not in artifact.llm_summary

    def test_non_file_bytes_skips_extraction(self, tmp_path):
        # Reports never go through the local grep helper, which only
        # makes sense on bytes-on-disk artefacts. extract_module must
        # not be invoked for output_kind='report'.
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='structured.'),
        )
        extract_module = mock.MagicMock()
        make_artifact(
            capability_name='yara_scan',
            source_finding_id=None,
            output_kind='report',
            payload={'matches': []},
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='anything?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        extract_module.assert_not_called()

    def test_no_extraction_question_skips_call(self, tmp_path):
        # The dispatch path passes ``extraction_question=None`` when
        # the dispatch is not tied to a specific sub-question; the
        # extraction step must be skipped in that case.
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='Bare.'),
        )
        extract_module = mock.MagicMock()
        make_artifact(
            capability_name='image_export',
            source_finding_id=None,
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question=None,
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        extract_module.assert_not_called()

    def test_empty_extracted_stdout_omits_block(self, tmp_path):
        # The LLM proposes a regex that finds no matches; the block
        # must be omitted (no empty ``[Extracted via grep(...)]\n``).
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='Bare summary.'),
        )
        extract_module = mock.MagicMock(
            return_value=SimpleNamespace(
                should_extract=True,
                worker_name='grep',
                pattern='^X-Spam-Score:',
                case_insensitive=False,
                rationale='try spam header',
            ),
        )
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id=None,
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='spam score?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        assert '[Extracted via' not in artifact.llm_summary
        assert artifact.llm_summary == 'Bare summary.'

    def test_extract_module_exception_leaves_summary(self, tmp_path):
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='Bare summary.'),
        )
        extract_module = mock.MagicMock(
            side_effect=RuntimeError('lm overloaded'),
        )
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id=None,
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='what is the date header?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        assert artifact.llm_summary == 'Bare summary.'

    def test_retry_succeeds_on_second_attempt(self, tmp_path):
        """v4 Phase 9.2: first pattern misses; retry recovers."""
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='An email.'),
        )
        # First call: a pattern that matches nothing in self._EML.
        # Second call: the right pattern. The dispatcher must
        # invoke the LLM twice and surface the second-attempt match.
        first = SimpleNamespace(
            should_extract=True,
            worker_name='grep',
            pattern='^X-Nonexistent-Header:',
            case_insensitive=False,
            rationale='trying nonexistent header',
        )
        second = SimpleNamespace(
            should_extract=True,
            worker_name='grep',
            pattern='^Date:',
            case_insensitive=False,
            rationale='retry on Date header',
        )
        extract_module = mock.MagicMock(side_effect=[first, second])

        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id=None,
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='date offset?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        # Module was called twice (initial + 1 retry).
        assert extract_module.call_count == 2
        # The retry call received ``previous_attempt`` mentioning
        # the first failed pattern.
        retry_kwargs = extract_module.call_args_list[1].kwargs
        assert 'X-Nonexistent-Header' in retry_kwargs[
            'previous_attempt'
        ]
        # The successful second-attempt match landed in the summary.
        assert '-0500' in artifact.llm_summary
        assert "pattern='^Date:'" in artifact.llm_summary

    def test_retry_budget_caps_at_one(self, tmp_path):
        """Even two empty-result attempts in a row exit after the retry."""
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='An email.'),
        )
        # Both attempts return patterns that match nothing.
        miss = SimpleNamespace(
            should_extract=True,
            worker_name='grep',
            pattern='^X-Nope:',
            case_insensitive=False,
            rationale='miss',
        )
        miss2 = SimpleNamespace(
            should_extract=True,
            worker_name='grep',
            pattern='^X-Still-Nope:',
            case_insensitive=False,
            rationale='miss again',
        )
        extract_module = mock.MagicMock(
            side_effect=[miss, miss2, miss2],
        )

        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id=None,
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='date offset?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        # Exactly 2 calls (initial + 1 retry); never a third.
        assert extract_module.call_count == 2
        # No extraction block in the artefact summary.
        assert '[Extracted via' not in artifact.llm_summary

    def test_retry_skipped_when_first_call_skips(self, tmp_path):
        """``should_extract=False`` on the first call exits immediately."""
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='An email.'),
        )
        skip = SimpleNamespace(
            should_extract=False,
            worker_name='',
            pattern='',
            case_insensitive=False,
            rationale='summary already answers',
        )
        extract_module = mock.MagicMock(side_effect=[skip, skip])

        make_artifact(
            capability_name='image_export',
            source_finding_id=None,
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='who?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
        )

        # Only one call -- no retry when the LLM voluntarily skips.
        assert extract_module.call_count == 1

    def test_budget_exhaustion_halts_retries(self, tmp_path):
        """v4 Phase 9.8: budget cap blocks further extract_module calls."""
        from ghost_investigator.graph.openrelik_dispatch import (
            _ExtractionBudget,
        )
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='An email.'),
        )
        miss = SimpleNamespace(
            should_extract=True,
            worker_name='grep',
            pattern='^X-Nope:',
            case_insensitive=False,
            rationale='miss',
        )
        # Budget allows only 1 call; the second attempt would
        # normally fire (the retry budget = 1), but is now blocked.
        extract_module = mock.MagicMock(
            side_effect=[miss, miss, miss],
        )
        budget = _ExtractionBudget(max_calls=1)

        make_artifact(
            capability_name='image_export',
            source_finding_id=None,
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='date?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
            extraction_budget=budget,
        )

        # Exactly 1 call -- budget blocked the retry.
        assert extract_module.call_count == 1
        assert budget.calls_used == 1
        assert budget.is_exhausted() is True

    def test_budget_none_is_unenforced(self, tmp_path):
        """No budget passed → retry behaves as if v4 Phase 9.8 absent."""
        summariser = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='An email.'),
        )
        miss = SimpleNamespace(
            should_extract=True,
            worker_name='grep',
            pattern='^X-Nope:',
            case_insensitive=False,
            rationale='miss',
        )
        extract_module = mock.MagicMock(side_effect=[miss, miss])

        make_artifact(
            capability_name='image_export',
            source_finding_id=None,
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=summariser,
            extraction_question='date?',
            extract_module=extract_module,
            available_extraction_workers=('grep', 'strings'),
            # extraction_budget=None  (default)
        )

        # Both attempts ran -- initial + 1 retry.
        assert extract_module.call_count == 2


# ── Phase 9.7: chained server-side extraction routing ──────────


class TestChainedExtractionRouting:
    """v4 Phase 9.7: when the spilled artefact exceeds the local
    extraction budget, ``make_artifact`` routes through the
    ``chained_invoker`` callable instead of running the local
    plugin against the on-disk bytes.
    """

    # 5 MiB > _LOCAL_EXTRACTION_BUDGET_BYTES (4 MiB).
    _BIG_PAYLOAD = b'A' * (5 * 1024 * 1024)
    # Small payload stays under budget.
    _SMALL_PAYLOAD = b'Date: Sun, 16 Feb 2014 12:55:09 -0500\n'

    def _summariser(self):
        return mock.MagicMock(
            return_value=SimpleNamespace(
                llm_summary='Stub summary.',
            ),
        )

    def _extract_module(self, worker='grep', pattern='^Date:'):
        return mock.MagicMock(
            return_value=SimpleNamespace(
                should_extract=True,
                worker_name=worker,
                pattern=pattern,
                case_insensitive=False,
                rationale='stub',
            ),
        )

    def test_small_payload_uses_local_extraction(self, tmp_path):
        """Below the budget → no chained call, local plugin runs."""
        invoker = mock.MagicMock()
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id='sq-1',
            output_kind='file_bytes',
            payload=self._SMALL_PAYLOAD,
            cache_dir=tmp_path,
            summariser=self._summariser(),
            extraction_question='date?',
            extract_module=self._extract_module(),
            available_extraction_workers=('grep', 'strings'),
            chained_invoker=invoker,
        )
        invoker.assert_not_called()
        assert '[Extracted via grep(' in artifact.llm_summary
        # Local grep extracted the Date line from the small
        # payload.
        assert '-0500' in artifact.llm_summary

    def test_large_payload_routes_via_chained_invoker(
        self, tmp_path,
    ):
        """Above the budget → chained invoker called, its
        stdout becomes the extraction block."""
        chained_stdout = (
            'Date: Mon, 01 Jan 2024 09:00:00 +0000\n'
        )
        invoker = mock.MagicMock(
            return_value=JobResult(
                job_id='c-1',
                status=JobStatus.SUCCEEDED,
                output_kind='report',
                payload=chained_stdout,
            ),
        )
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id='sq-1',
            output_kind='file_bytes',
            payload=self._BIG_PAYLOAD,
            cache_dir=tmp_path,
            summariser=self._summariser(),
            extraction_question='date?',
            extract_module=self._extract_module(),
            available_extraction_workers=('grep', 'strings'),
            chained_invoker=invoker,
        )
        # Chained path was taken; secondary worker + params
        # came from the LLM stub above.
        invoker.assert_called_once()
        secondary_worker, secondary_params = invoker.call_args.args
        assert secondary_worker == 'grep'
        assert secondary_params['pattern'] == '^Date:'
        # Extraction block carries the chained stdout, not the
        # local-plugin output (which would have grepped the
        # 5 MiB block of 'A's and produced nothing matching).
        assert '[Extracted via grep(' in artifact.llm_summary
        assert (
            'Mon, 01 Jan 2024 09:00:00 +0000'
            in artifact.llm_summary
        )

    def test_no_invoker_falls_back_to_local(self, tmp_path):
        """Above budget but no invoker → local plugin runs anyway."""
        # Local plugin won't find ``^Date:`` in the all-'A's
        # payload, so the extraction block is absent -- but the
        # function doesn't crash.
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id='sq-1',
            output_kind='file_bytes',
            payload=self._BIG_PAYLOAD,
            cache_dir=tmp_path,
            summariser=self._summariser(),
            extraction_question='date?',
            extract_module=self._extract_module(),
            available_extraction_workers=('grep', 'strings'),
            # chained_invoker omitted -- default None
        )
        assert '[Extracted via' not in artifact.llm_summary
        assert 'Stub summary.' in artifact.llm_summary

    def test_chained_failure_returns_empty_block(self, tmp_path):
        """Chained call FAILED → block is empty (no crash)."""
        invoker = mock.MagicMock(
            return_value=JobResult(
                job_id='c-1',
                status=JobStatus.FAILED,
                output_kind='report',
                payload='',
                error='server down',
            ),
        )
        artifact = make_artifact(
            capability_name='image_export',
            source_finding_id='sq-1',
            output_kind='file_bytes',
            payload=self._BIG_PAYLOAD,
            cache_dir=tmp_path,
            summariser=self._summariser(),
            extraction_question='date?',
            extract_module=self._extract_module(),
            available_extraction_workers=('grep', 'strings'),
            chained_invoker=invoker,
        )
        assert invoker.called
        # No extraction block emitted, summary remains intact.
        assert '[Extracted via' not in artifact.llm_summary

    def test_dispatch_inline_wires_chained_invoker(
        self, tmp_path,
    ):
        """dispatch_inline builds the closure and threads it
        through to make_artifact. Uses ``extract_file`` (in
        the default mock manifest) as the primary so the
        capability lookup succeeds.
        """
        mock_tools = MockOpenRelikTools()
        # Primary returns >4 MiB of bytes so the chained branch
        # fires.
        big = b'B' * (5 * 1024 * 1024)
        mock_tools.register_payload(
            'extract_file', {'path': '/disk.img'}, big,
        )
        # Register the chained grep's stdout.
        mock_tools.register_payload(
            'grep',
            {'pattern': '^Date:', 'case_insensitive': False},
            'Date: Wed, 03 Jan 2024 11:11:11 +0200\n',
        )

        ctx = _ctx_with_mock(tmp_path, mock_tools=mock_tools)
        # Wire a stub extract module so the extraction gate
        # fires.
        ctx.module_factory.extract_from_artefact = (
            mock.MagicMock(
                return_value=SimpleNamespace(
                    should_extract=True,
                    worker_name='grep',
                    pattern='^Date:',
                    case_insensitive=False,
                    rationale='date header',
                ),
            )
        )
        # Provide a summariser too so make_artifact doesn't
        # skip with 'no summariser configured'.
        ctx.module_factory.summarise_artifact = (
            mock.MagicMock(
                return_value=SimpleNamespace(
                    llm_summary='Stub summary.',
                ),
            )
        )
        capability = _cap(
            name='extract_file', output_kind='file_bytes',
        )

        artifact = dispatch_inline(
            ctx=ctx,
            capability=capability,
            path='/disk.img',
            source_finding_id='sq-1',
            timeout_s=60,
            extraction_question='date?',
        )

        assert artifact is not None
        # The chained call landed on the mock tools record.
        assert mock_tools.chained_calls, (
            'dispatch_inline should have routed extraction '
            'via invoke_blocking_chained for the >4 MiB '
            'payload'
        )
        primary, primary_params, chain = (
            mock_tools.chained_calls[0]
        )
        assert primary == 'extract_file'
        assert chain == [(
            'grep',
            {'pattern': '^Date:', 'case_insensitive': False},
        )]
        # And the chained stdout flowed into the extraction
        # block.
        assert (
            'Wed, 03 Jan 2024 11:11:11 +0200'
            in artifact.llm_summary
        )


# ── Phase 9.9 / 9.10: extraction cache + memory recall wiring ──


class TestExtractionCacheAndMemoryWiring:
    """v4 Phase 9.9 (cache) + 9.10 (memory record/recall) wiring.

    The unit-level pieces (``ExtractionCache``, ``MemoryAgent``)
    are tested elsewhere; here we verify ``make_artifact``
    threads them through to the underlying extraction step.
    """

    _EML = (
        b'From: alerts@bank.example\n'
        b'Date: Sun, 16 Feb 2014 12:55:09 -0500\n'
        b'Subject: Statement\n'
    )

    def _summariser(self):
        return mock.MagicMock(
            return_value=SimpleNamespace(
                llm_summary='Stub summary.',
            ),
        )

    def _extract_module(self):
        return mock.MagicMock(
            return_value=SimpleNamespace(
                should_extract=True,
                worker_name='grep',
                pattern='^Date:',
                case_insensitive=False,
                rationale='stub',
            ),
        )

    def test_cache_param_threads_into_extract_from_artifact(
        self, tmp_path,
    ):
        """``extraction_cache`` reaches ``extract_from_artifact``."""
        from ghost_investigator.tools.extraction_cache import (
            ExtractionCache,
        )
        cache = ExtractionCache(tmp_path / 'cache.db')

        with mock.patch(
            'ghost_investigator.tools.openrelik_tools.'
            'extract_from_artifact',
            return_value='Date: Sun, 16 Feb 2014 12:55:09 -0500',
        ) as patched:
            artifact = make_artifact(
                capability_name='extract_file',
                source_finding_id='sq-1',
                output_kind='file_bytes',
                payload=self._EML,
                cache_dir=tmp_path,
                summariser=self._summariser(),
                extraction_question='date?',
                extract_module=self._extract_module(),
                available_extraction_workers=('grep',),
                extraction_cache=cache,
            )

        assert patched.called
        kwargs = patched.call_args.kwargs
        assert kwargs.get('cache') is cache
        assert '[Extracted via grep(' in artifact.llm_summary

    def test_memory_agent_records_extraction_success(
        self, tmp_path,
    ):
        """On a successful local extraction, the memory agent
        gets a ``record_extraction_success`` call keyed by the
        matched artefact profile.
        """
        memory_agent = mock.MagicMock()
        memory_agent.recall_extraction_patterns.return_value = []
        memory_agent.record_extraction_success.return_value = True

        artifact = make_artifact(
            capability_name='extract_file',
            source_finding_id='sq-1',
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=self._summariser(),
            extraction_question=(
                'What is the destination timezone offset?'
            ),
            extract_module=self._extract_module(),
            available_extraction_workers=('grep',),
            memory_agent=memory_agent,
        )

        assert '[Extracted via grep(' in artifact.llm_summary
        memory_agent.record_extraction_success.assert_called_once()
        kwargs = (
            memory_agent.record_extraction_success.call_args.kwargs
        )
        # The .eml payload spilled as .bin (cache_dir layout)
        # so the profile lookup goes by head bytes, not
        # extension. The mock email starts with 'From:' which
        # the email profile's first-line regex matches.
        assert kwargs['artefact_profile'] == 'email'
        assert kwargs['worker'] == 'grep'
        assert kwargs['pattern'] == '^Date:'

    def test_failed_extraction_does_not_record(
        self, tmp_path,
    ):
        """No record call when extraction returns empty stdout."""
        memory_agent = mock.MagicMock()
        memory_agent.recall_extraction_patterns.return_value = []

        # Plugin returns empty (pattern doesn't match payload).
        with mock.patch(
            'ghost_investigator.tools.openrelik_tools.'
            'extract_from_artifact',
            return_value='',
        ):
            make_artifact(
                capability_name='extract_file',
                source_finding_id='sq-1',
                output_kind='file_bytes',
                payload=self._EML,
                cache_dir=tmp_path,
                summariser=self._summariser(),
                extraction_question='date?',
                extract_module=self._extract_module(),
                available_extraction_workers=('grep',),
                memory_agent=memory_agent,
            )
        memory_agent.record_extraction_success.assert_not_called()

    def test_memory_agent_recalled_patterns_visible_to_llm(
        self, tmp_path,
    ):
        """Recalled patterns reach the extract_module via hints."""
        memory_agent = mock.MagicMock()
        memory_agent.recall_extraction_patterns.return_value = [
            {
                'worker': 'grep',
                'pattern': '^Date:',
                'success_count': 7,
                'last_used_at': '2026-05-19T00:00:00+00:00',
            },
        ]
        extract = self._extract_module()

        make_artifact(
            capability_name='extract_file',
            source_finding_id='sq-1',
            output_kind='file_bytes',
            payload=self._EML,
            cache_dir=tmp_path,
            summariser=self._summariser(),
            extraction_question='date?',
            extract_module=extract,
            available_extraction_workers=('grep',),
            memory_agent=memory_agent,
        )

        # The hints string handed to the LLM (via the
        # ``domain_hints`` DSPy input field) carries the
        # recalled pattern.
        kwargs = extract.call_args.kwargs
        hints = kwargs.get('domain_hints', '')
        assert 'Previously successful' in hints
        assert "'^Date:'" in hints
        assert 'succeeded 7x' in hints

    def test_dispatch_inline_wires_cache_and_memory(
        self, tmp_path, monkeypatch,
    ):
        """``dispatch_inline`` reads ``ctx.memory_agent`` and
        the production cache, threading both through to
        ``make_artifact``."""
        captured: dict = {}

        def fake_make_artifact(**kwargs):
            captured.update(kwargs)
            # Return a minimal artifact so dispatch_inline returns
            # normally.
            return SimpleNamespace(
                capability_name=kwargs['capability_name'],
                source_finding_id=kwargs.get('source_finding_id'),
                output_kind=kwargs['output_kind'],
                on_disk_path='/dev/null',
                size_bytes=0,
                sha256='x',
                llm_summary='',
            )

        monkeypatch.setattr(
            'ghost_investigator.graph.openrelik_dispatch.'
            'make_artifact',
            fake_make_artifact,
        )

        cache_sentinel = mock.MagicMock(name='production_cache')
        monkeypatch.setattr(
            'ghost_investigator.tools.extraction_cache.'
            'get_production_cache',
            lambda: cache_sentinel,
        )

        mem_sentinel = mock.MagicMock(name='memory_agent')
        ctx = _ctx_with_mock(tmp_path)
        ctx.memory_agent = mem_sentinel
        ctx.module_factory.extract_from_artefact = (
            mock.MagicMock()
        )

        dispatch_inline(
            ctx=ctx,
            capability=_cap(
                name='extract_file', output_kind='file_bytes',
            ),
            path='/some/file.eml',
            source_finding_id='sq-1',
            timeout_s=60,
            extraction_question='date?',
        )

        assert captured.get('extraction_cache') is cache_sentinel
        assert captured.get('memory_agent') is mem_sentinel


# ── dispatch_inline ────────────────────────────────────────────


def _ctx_with_mock(tmp_path, mock_tools=None):
    ctx = mock.MagicMock()
    ctx.openrelik_tools = mock_tools or MockOpenRelikTools()
    ctx.cache_dir = tmp_path
    ctx.config.openrelik.inline_timeout_s = 60
    ctx.module_factory.summarise_artifact = None
    return ctx


class TestDispatchInline:

    def test_returns_artifact_on_success(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)
        capability = _cap(name='extract_file')

        artifact = dispatch_inline(
            ctx=ctx,
            capability=capability,
            path='/tmp/x',
            source_finding_id='sq-1',
            timeout_s=60,
        )

        assert artifact is not None
        assert artifact.capability_name == 'extract_file'

    def test_returns_none_when_no_openrelik_tools(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)
        ctx.openrelik_tools = None

        result = dispatch_inline(
            ctx=ctx,
            capability=_cap(),
            path='/x',
            source_finding_id=None,
            timeout_s=60,
        )

        assert result is None

    def test_returns_none_when_no_cache_dir(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)
        ctx.cache_dir = None

        result = dispatch_inline(
            ctx=ctx,
            capability=_cap(),
            path='/x',
            source_finding_id=None,
            timeout_s=60,
        )

        assert result is None

    def test_returns_none_on_timeout(self, tmp_path):
        mock_tools = mock.MagicMock()
        mock_tools.invoke_blocking.side_effect = TimeoutError('slow')
        ctx = _ctx_with_mock(tmp_path, mock_tools=mock_tools)

        result = dispatch_inline(
            ctx=ctx,
            capability=_cap(),
            path='/x',
            source_finding_id=None,
            timeout_s=60,
        )

        assert result is None

    def test_returns_none_on_failed_status(self, tmp_path):
        mock_tools = mock.MagicMock()
        mock_tools.invoke_blocking.return_value = JobResult(
            job_id='j-1',
            status=JobStatus.FAILED,
            output_kind='file_bytes',
            payload=b'',
            error='nope',
        )
        ctx = _ctx_with_mock(tmp_path, mock_tools=mock_tools)

        result = dispatch_inline(
            ctx=ctx,
            capability=_cap(),
            path='/x',
            source_finding_id=None,
            timeout_s=60,
        )

        assert result is None


# ── enqueue_deferred ───────────────────────────────────────────


class TestEnqueueDeferred:

    def test_appends_request_id_to_finding(self):
        finding = _finding()
        capability = _cap(cost_class='expensive')

        request = enqueue_deferred(
            capability=capability,
            path='/bin/x',
            source_finding_id='sq-1',
            rationale='because',
            finding=finding,
        )

        assert finding.pending_analysis == [request.request_id]
        assert request.capability_name == capability.name
        assert request.params == {'path': '/bin/x'}

    def test_multiple_enqueues_accumulate(self):
        finding = _finding()
        cap_a = _cap(name='cap_a', cost_class='expensive')
        cap_b = _cap(name='cap_b', cost_class='expensive')

        req_a = enqueue_deferred(
            capability=cap_a, path='/x',
            source_finding_id='sq-1', rationale='', finding=finding,
        )
        req_b = enqueue_deferred(
            capability=cap_b, path='/x',
            source_finding_id='sq-1', rationale='', finding=finding,
        )

        assert finding.pending_analysis == [
            req_a.request_id, req_b.request_id,
        ]


# ── dispatch_for_finding ───────────────────────────────────────


class TestDispatchForFinding:

    def test_skipped_when_no_openrelik_tools(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)
        ctx.openrelik_tools = None

        artifacts, deferred = dispatch_for_finding(
            ctx=ctx,
            capabilities=(_cap(),),
            finding=_finding(evidence_summary='/x'),
            source_finding_id='sq-1',
        )

        assert artifacts == [] and deferred == []

    def test_skipped_when_no_capabilities(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)

        artifacts, deferred = dispatch_for_finding(
            ctx=ctx,
            capabilities=(),
            finding=_finding(evidence_summary='/x'),
            source_finding_id='sq-1',
        )

        assert artifacts == [] and deferred == []

    def test_skipped_when_no_paths(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)

        artifacts, deferred = dispatch_for_finding(
            ctx=ctx,
            capabilities=(_cap(),),
            finding=_finding(evidence_summary='no paths here'),
            source_finding_id='sq-1',
        )

        assert artifacts == [] and deferred == []

    def test_cheap_capability_dispatches_inline(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)
        capability = _cap(name='extract_file', cost_class='cheap')

        artifacts, deferred = dispatch_for_finding(
            ctx=ctx,
            capabilities=(capability,),
            finding=_finding(evidence_summary='Spawned /tmp/x.bin'),
            source_finding_id='sq-1',
        )

        assert len(artifacts) == 1
        assert deferred == []
        assert artifacts[0].capability_name == 'extract_file'

    def test_expensive_capability_enqueues_deferred(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)
        capability = _cap(
            name='capa_decompile',
            category='analysis',
            output_kind='structured',
            cost_class='expensive',
        )
        finding = _finding(evidence_summary='Loaded /tmp/x.bin')

        artifacts, deferred = dispatch_for_finding(
            ctx=ctx,
            capabilities=(capability,),
            finding=finding,
            source_finding_id='sq-1',
        )

        assert artifacts == []
        assert len(deferred) == 1
        assert finding.pending_analysis == [deferred[0].request_id]

    def test_mixed_cost_classes_in_one_call(self, tmp_path):
        ctx = _ctx_with_mock(tmp_path)
        cheap_cap = _cap(name='extract_file', cost_class='cheap')
        expensive_cap = _cap(
            name='capa_decompile',
            category='analysis',
            output_kind='structured',
            cost_class='expensive',
        )
        finding = _finding(evidence_summary='Loaded /tmp/x.bin')

        artifacts, deferred = dispatch_for_finding(
            ctx=ctx,
            capabilities=(cheap_cap, expensive_cap),
            finding=finding,
            source_finding_id='sq-1',
        )

        assert len(artifacts) == 1
        assert len(deferred) == 1

    def test_passes_sub_question_to_extraction(self, tmp_path):
        # Phase 8 end-to-end: dispatch_for_finding must hand the
        # finding's sub-question text to dispatch_inline so the
        # extraction step has the narrow lookup it needs.
        mock_tools = MockOpenRelikTools()
        mock_tools.register_payload(
            'extract_file',
            {'path': '/tmp/x.bin'},
            (
                b'Header-A: value-A\n'
                b'Header-B: value-B\n'
                b'Header-C: value-C\n'
            ),
        )
        ctx = _ctx_with_mock(tmp_path, mock_tools=mock_tools)
        # Wire an extract_module that proposes grep on Header-B.
        ctx.module_factory.summarise_artifact = mock.MagicMock(
            return_value=SimpleNamespace(llm_summary='3 headers'),
        )
        ctx.module_factory.extract_from_artefact = mock.MagicMock(
            return_value=SimpleNamespace(
                should_extract=True,
                worker_name='grep',
                pattern='^Header-B:',
                case_insensitive=False,
                rationale='ok',
            ),
        )

        finding = SubQuestionFinding(
            sub_question='What is the value of Header-B in /tmp/x.bin?',
            status=FindingStatus.ANSWERED,
            evidence_summary='Loaded /tmp/x.bin',
            confidence=0.7,
            evidence_refs=[],
        )
        capability = _cap(
            name='extract_file', cost_class='cheap',
        )

        artifacts, _ = dispatch_for_finding(
            ctx=ctx,
            capabilities=(capability,),
            finding=finding,
            source_finding_id=finding.sub_question,
        )

        assert len(artifacts) == 1
        summary = artifacts[0].llm_summary
        # The extraction block lands and quotes the target line --
        # NOT the other two headers.
        assert '[Extracted via grep(' in summary
        assert 'Header-B: value-B' in summary
        assert 'Header-A' not in summary
        # And the LLM saw the sub-question text.
        extract_call = (
            ctx.module_factory.extract_from_artefact.call_args
        )
        assert (
            'Header-B' in extract_call.kwargs['sub_question']
        )
