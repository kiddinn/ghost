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
"""Tests for ``MockOpenRelikTools`` (Step 10a).

The mock backs every test that exercises the OpenRelik graph nodes
(10a discover, 10b collection flow, 10c retrieval/analysis flow)
without depending on a running server. These tests pin down the
canned manifest shape and the deterministic stub-payload contract
that the higher-level tests depend on.
"""

import dataclasses

import pytest

from ghost_investigator.tools.openrelik_tools import (
    JobStatus,
    MockOpenRelikTools,
    OpenRelikCapability,
)


class TestCannedManifest:
    """The 6-capability manifest covers every output_kind / cost_class."""

    def test_default_manifest_has_six_capabilities(self):
        mock = MockOpenRelikTools()
        manifest = mock.discover_capabilities()

        assert len(manifest) == 6
        names = {cap.name for cap in manifest}
        assert names == {
            'collect_proxy_logs',
            'collect_evtx',
            'extract_file',
            'yara_scan',
            'strings_extract',
            'capa_decompile',
        }

    def test_manifest_covers_all_four_output_kinds(self):
        """Tests downstream of 10a depend on this coverage."""
        mock = MockOpenRelikTools()
        manifest = mock.discover_capabilities()

        kinds = {cap.output_kind for cap in manifest}
        assert kinds == {'events', 'file_bytes', 'report', 'structured'}

    def test_manifest_covers_all_three_cost_classes(self):
        """Inline (cheap/medium) vs deferred (expensive) routing
        in 10c gates on cost_class -- both ends must be present.
        """
        mock = MockOpenRelikTools()
        manifest = mock.discover_capabilities()

        classes = {cap.cost_class for cap in manifest}
        assert classes == {'cheap', 'medium', 'expensive'}

    def test_manifest_covers_all_three_categories(self):
        """Discover (10a), collection (10b), retrieval+analysis (10c)
        each filter on category."""
        mock = MockOpenRelikTools()
        manifest = mock.discover_capabilities()

        categories = {cap.category for cap in manifest}
        assert categories == {'collection', 'retrieval', 'analysis'}

    def test_capabilities_are_frozen_dataclasses(self):
        """Pinning into ``GraphState.openrelik_capabilities`` relies
        on the value being immutable so the audit trail can't drift
        underfoot. Hashability is not required (``input_schema`` is
        a ``dict``); tuple membership works without ``__hash__``.
        """
        mock = MockOpenRelikTools()
        manifest = mock.discover_capabilities()

        first = manifest[0]
        with pytest.raises(dataclasses.FrozenInstanceError):
            first.name = 'mutated'  # type: ignore[misc]

    def test_custom_manifest_overrides_default(self):
        custom = (
            OpenRelikCapability(
                name='only_one',
                category='analysis',
                input_kind='file_path',
                output_kind='report',
                description='Just one tool.',
                estimated_runtime_s=1,
                cost_class='cheap',
                input_schema={},
            ),
        )
        mock = MockOpenRelikTools(manifest=custom)

        assert mock.discover_capabilities() == custom


class TestSubmissionAndPolling:
    """Submitted jobs progress deterministically to SUCCEEDED."""

    def test_submit_returns_unique_job_ids(self):
        mock = MockOpenRelikTools()
        a = mock.submit_job('extract_file', {'path': '/a'})
        b = mock.submit_job('extract_file', {'path': '/b'})

        assert a != b

    def test_unknown_capability_rejected(self):
        mock = MockOpenRelikTools()
        with pytest.raises(ValueError, match='unknown capability'):
            mock.submit_job('not_a_real_tool', {})

    def test_poll_default_returns_succeeded(self):
        mock = MockOpenRelikTools()
        job_id = mock.submit_job('yara_scan', {
            'path': '/x', 'ruleset': 'default',
        })

        assert mock.poll_job(job_id) == JobStatus.SUCCEEDED

    def test_poll_unknown_job_raises(self):
        mock = MockOpenRelikTools()
        with pytest.raises(KeyError, match='unknown job_id'):
            mock.poll_job('nonexistent')  # type: ignore[arg-type]


class TestPayloadContract:
    """``fetch_results`` returns ``output_kind``-shaped payloads.

    The routing node in 10b/10c keys off ``JobResult.output_kind``;
    the contract is that a SUCCEEDED job's payload type matches
    its capability's ``output_kind`` declaration so that downstream
    nodes can downcast without runtime guards.
    """

    def test_events_kind_default_payload_is_list(self):
        mock = MockOpenRelikTools()
        job_id = mock.submit_job('collect_proxy_logs', {
            'host': 'h1', 'time_range': 'last_24h',
        })

        result = mock.fetch_results(job_id)
        assert result.output_kind == 'events'
        assert isinstance(result.payload, list)

    def test_file_bytes_kind_default_payload_is_bytes(self):
        mock = MockOpenRelikTools()
        job_id = mock.submit_job('extract_file', {'path': '/a'})

        result = mock.fetch_results(job_id)
        assert result.output_kind == 'file_bytes'
        assert isinstance(result.payload, bytes)

    def test_report_kind_default_payload_is_dict(self):
        mock = MockOpenRelikTools()
        job_id = mock.submit_job('yara_scan', {
            'path': '/x', 'ruleset': 'default',
        })

        result = mock.fetch_results(job_id)
        assert result.output_kind == 'report'
        assert isinstance(result.payload, dict)

    def test_structured_kind_default_payload_is_dict(self):
        mock = MockOpenRelikTools()
        job_id = mock.submit_job('capa_decompile', {'path': '/bin/x'})

        result = mock.fetch_results(job_id)
        assert result.output_kind == 'structured'
        assert isinstance(result.payload, dict)

    def test_register_payload_overrides_default(self):
        """Tests register payloads keyed on (capability, params) so
        the routing tests in 10b/10c can assert byte-equal output.
        """
        mock = MockOpenRelikTools()
        mock.register_payload(
            'yara_scan',
            {'path': '/x', 'ruleset': 'malware'},
            {'matches': ['Trojan.Generic']},
        )

        job_id = mock.submit_job('yara_scan', {
            'path': '/x', 'ruleset': 'malware',
        })
        result = mock.fetch_results(job_id)

        assert result.payload == {'matches': ['Trojan.Generic']}

    def test_register_payload_distinguishes_params(self):
        mock = MockOpenRelikTools()
        mock.register_payload(
            'extract_file', {'path': '/a'}, b'AAA',
        )
        mock.register_payload(
            'extract_file', {'path': '/b'}, b'BBB',
        )

        job_a = mock.submit_job('extract_file', {'path': '/a'})
        job_b = mock.submit_job('extract_file', {'path': '/b'})

        assert mock.fetch_results(job_a).payload == b'AAA'
        assert mock.fetch_results(job_b).payload == b'BBB'


class TestFailurePaths:
    """Test-only overrides simulate server / job failure modes."""

    def test_fail_discovery_raises_then_recovers(self):
        mock = MockOpenRelikTools()
        mock.fail_discovery()

        with pytest.raises(RuntimeError, match='discovery failed'):
            mock.discover_capabilities()
        # One-shot: subsequent call succeeds again.
        assert mock.discover_capabilities()

    def test_fail_next_submission_raises_then_recovers(self):
        mock = MockOpenRelikTools()
        mock.fail_next_submission()

        with pytest.raises(RuntimeError, match='submission failed'):
            mock.submit_job('extract_file', {'path': '/a'})
        # One-shot: subsequent submission succeeds.
        assert mock.submit_job('extract_file', {'path': '/a'})

    def test_force_status_for_pins_terminal_status(self):
        mock = MockOpenRelikTools()
        job_id = mock.submit_job('extract_file', {'path': '/a'})
        mock.force_status_for(job_id, JobStatus.FAILED)

        assert mock.poll_job(job_id) == JobStatus.FAILED
        result = mock.fetch_results(job_id)
        assert result.status == JobStatus.FAILED
        assert result.error is not None


class TestInvokeBlocking:
    """``invoke_blocking`` is the inline-dispatch path used by 10c
    cheap/medium retrieval+analysis from inside ``LoopDriver.step``.
    """

    def test_invoke_blocking_returns_succeeded_result(self):
        mock = MockOpenRelikTools()
        result = mock.invoke_blocking(
            'extract_file', {'path': '/a'}, timeout_s=5,
        )

        assert result.status == JobStatus.SUCCEEDED
        assert result.output_kind == 'file_bytes'

    def test_invoke_blocking_uses_registered_payload(self):
        mock = MockOpenRelikTools()
        mock.register_payload(
            'extract_file', {'path': '/a'}, b'inline-bytes',
        )
        result = mock.invoke_blocking(
            'extract_file', {'path': '/a'}, timeout_s=5,
        )

        assert result.payload == b'inline-bytes'
