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
"""Tests for ``graph/openrelik_capabilities.py`` (Step 10a).

Covers the discover node (fresh / resume / failure / no-tools) and
the ``format_capabilities_for_prompt`` helper (filter / length cap /
deterministic ordering / empty fallback).

Companion to ``tests/tools/test_mock_openrelik.py`` which exercises
the underlying ``MockOpenRelikTools`` shape; these tests treat the
mock as a black box and focus on graph-side behaviour.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from ghost_investigator.graph import edges
from ghost_investigator.graph.openrelik_capabilities import (
    discover_openrelik_capabilities,
    format_capabilities_for_prompt,
)
from ghost_investigator.graph.state import GraphState, RunContext
from ghost_investigator.tools.openrelik_tools import (
    MockOpenRelikTools,
    OpenRelikCapability,
)


# ── Fixtures ────────────────────────────────────────────────────


@dataclass
class _NotifyRecorder:
    events: list[tuple[str, dict]] = field(default_factory=list)

    def __call__(self, event: str, data: dict) -> None:
        self.events.append((event, data))


def _ctx(
    *,
    openrelik_tools: Any | None = None,
    notify_fn: Any | None = None,
) -> RunContext:
    """Minimal ``RunContext`` -- discover node only reads
    ``openrelik_tools`` and ``notify_fn``.
    """
    return RunContext(
        investigation_id='inv-test',
        config=None,  # type: ignore[arg-type]
        module_factory=None,  # type: ignore[arg-type]
        ts_tools=None,  # type: ignore[arg-type]
        pandas_tools=None,  # type: ignore[arg-type]
        investigator=None,
        query_expert=None,
        reporter=None,
        verifier=None,
        schema_explorer=None,
        memory_agent=None,
        sketch_context_agent=None,
        notify_fn=notify_fn or (lambda _e, _d: None),
        audit_logger=None,
        openrelik_tools=openrelik_tools,
    )


def _state(**kw) -> GraphState:
    base = {'question': 'q', 'sketch_id': 1}
    base.update(kw)
    return GraphState(**base)


# ── discover_openrelik_capabilities ────────────────────────────


class TestDiscoverNodeFresh:
    """Fresh-start runs populate ``state.openrelik_capabilities``."""

    def test_returns_pinned_manifest(self):
        mock = MockOpenRelikTools()
        recorder = _NotifyRecorder()
        ctx = _ctx(openrelik_tools=mock, notify_fn=recorder)
        state = _state()

        update = discover_openrelik_capabilities(state, ctx)

        assert 'openrelik_capabilities' in update
        assert isinstance(update['openrelik_capabilities'], tuple)
        assert len(update['openrelik_capabilities']) == 6

    def test_emits_pinned_notification(self):
        mock = MockOpenRelikTools()
        recorder = _NotifyRecorder()
        ctx = _ctx(openrelik_tools=mock, notify_fn=recorder)

        discover_openrelik_capabilities(_state(), ctx)

        assert recorder.events
        event_names = [name for name, _ in recorder.events]
        assert 'openrelik_capabilities_pinned' in event_names

    def test_pinned_manifest_preserves_mock_order(self):
        """Deterministic ordering matters for prompt-stability across
        runs of the same investigation."""
        mock = MockOpenRelikTools()
        ctx = _ctx(openrelik_tools=mock)

        update = discover_openrelik_capabilities(_state(), ctx)

        manifest_names = [
            cap.name for cap in mock.discover_capabilities()
        ]
        pinned_names = [
            cap.name for cap in update['openrelik_capabilities']
        ]
        assert pinned_names == manifest_names


class TestDiscoverNodeSkipped:
    """Three skip conditions return empty updates."""

    def test_skipped_when_no_openrelik_tools(self):
        ctx = _ctx(openrelik_tools=None)
        update = discover_openrelik_capabilities(_state(), ctx)

        assert update == {}

    def test_skipped_on_resume(self):
        """Resume preserves the pinned manifest from checkpoint
        instead of re-discovering at a different server lifecycle
        moment.
        """
        mock = MockOpenRelikTools()
        ctx = _ctx(openrelik_tools=mock)
        state = _state(resumed_from_checkpoint=True)

        update = discover_openrelik_capabilities(state, ctx)

        assert update == {}

    def test_skipped_when_already_pinned(self):
        """Defensive idempotency: if a future edge re-enters the
        node, the existing pin wins.
        """
        mock = MockOpenRelikTools()
        ctx = _ctx(openrelik_tools=mock)
        state = _state()
        state.openrelik_capabilities = (
            OpenRelikCapability(
                name='already_pinned',
                category='analysis',
                input_kind='file_path',
                output_kind='report',
                description='Pinned earlier.',
                estimated_runtime_s=1,
                cost_class='cheap',
                input_schema={},
            ),
        )

        update = discover_openrelik_capabilities(state, ctx)

        assert update == {}


class TestDiscoverNodeFailure:
    """Discovery failure is non-fatal; returns empty manifest."""

    def test_failure_returns_empty_manifest_not_raise(self):
        mock = MockOpenRelikTools()
        mock.fail_discovery()
        ctx = _ctx(openrelik_tools=mock)

        update = discover_openrelik_capabilities(_state(), ctx)

        assert update == {'openrelik_capabilities': ()}

    def test_failure_emits_failure_notification(self):
        mock = MockOpenRelikTools()
        mock.fail_discovery()
        recorder = _NotifyRecorder()
        ctx = _ctx(openrelik_tools=mock, notify_fn=recorder)

        discover_openrelik_capabilities(_state(), ctx)

        assert any(
            name == 'openrelik_discovery_failed'
            for name, _ in recorder.events
        )


# ── Edge predicate ─────────────────────────────────────────────


class TestDiscoverEdgePredicate:
    """``should_discover_openrelik_capabilities`` routes ``init`` →
    discover only on the fresh-start branch when OpenRelik is wired.
    """

    def test_true_on_fresh_start_with_tools(self):
        state = _state()
        assert edges.should_discover_openrelik_capabilities(
            state, has_openrelik_tools=True,
        )

    def test_false_when_no_tools(self):
        state = _state()
        assert not edges.should_discover_openrelik_capabilities(
            state, has_openrelik_tools=False,
        )

    def test_false_on_resume(self):
        state = _state(resumed_from_checkpoint=True)
        assert not edges.should_discover_openrelik_capabilities(
            state, has_openrelik_tools=True,
        )


# ── format_capabilities_for_prompt ─────────────────────────────


def _caps(*specs: tuple[str, str, str, str]) -> tuple[
    OpenRelikCapability, ...,
]:
    """Build a tuple of capabilities from terse specs.

    Each spec: (name, category, output_kind, description). cost_class
    defaults to 'cheap', input_kind to 'file_path'.
    """
    return tuple(
        OpenRelikCapability(
            name=name,
            category=category,
            input_kind='file_path',
            output_kind=output_kind,
            description=description,
            estimated_runtime_s=10,
            cost_class='cheap',
            input_schema={},
        )
        for name, category, output_kind, description in specs
    )


class TestFormatHelperCategoryFilter:
    """``category=`` filters to one of collection/retrieval/analysis."""

    def test_no_category_returns_all(self):
        caps = _caps(
            ('cap_alpha', 'collection', 'events', 'gather alpha'),
            ('cap_beta', 'retrieval', 'file_bytes', 'fetch beta'),
            ('cap_gamma', 'analysis', 'report', 'analyse gamma'),
        )
        result = format_capabilities_for_prompt(caps)

        assert 'cap_alpha' in result
        assert 'cap_beta' in result
        assert 'cap_gamma' in result

    def test_collection_filter_drops_others(self):
        caps = _caps(
            ('cap_alpha', 'collection', 'events', 'gather alpha'),
            ('cap_beta', 'retrieval', 'file_bytes', 'fetch beta'),
            ('cap_gamma', 'analysis', 'report', 'analyse gamma'),
        )
        result = format_capabilities_for_prompt(
            caps, category='collection',
        )

        assert 'cap_alpha' in result
        assert 'cap_beta' not in result
        assert 'cap_gamma' not in result

    def test_analysis_filter_keeps_only_analysis(self):
        caps = _caps(
            ('cap_alpha', 'collection', 'events', 'gather alpha'),
            ('cap_beta', 'analysis', 'report', 'analyse beta'),
            ('cap_gamma', 'analysis', 'structured', 'analyse gamma'),
        )
        result = format_capabilities_for_prompt(
            caps, category='analysis',
        )

        assert 'cap_alpha' not in result
        assert 'cap_beta' in result
        assert 'cap_gamma' in result


class TestFormatHelperEdgeCases:
    """Empty manifests, length cap, ordering."""

    def test_empty_manifest_renders_documented_string(self):
        result = format_capabilities_for_prompt(())
        assert result == '(no OpenRelik capabilities available)'

    def test_filter_with_no_matches_renders_documented_string(self):
        caps = _caps(
            ('a', 'collection', 'events', 'gather a'),
        )
        result = format_capabilities_for_prompt(
            caps, category='analysis',
        )
        assert result == '(no OpenRelik capabilities available)'

    def test_long_description_truncated(self):
        long_desc = 'x' * 500
        caps = _caps(('a', 'collection', 'events', long_desc))

        result = format_capabilities_for_prompt(
            caps, max_desc_len=50,
        )

        # Truncated with ellipsis (one-char marker), so the line
        # carries fewer than 500 ``x``s in total.
        assert 'x' * 500 not in result
        assert '…' in result

    def test_short_description_not_truncated(self):
        caps = _caps(('a', 'collection', 'events', 'short'))
        result = format_capabilities_for_prompt(
            caps, max_desc_len=100,
        )

        assert 'short' in result
        assert '…' not in result

    def test_deterministic_ordering_preserves_input_order(self):
        caps = _caps(
            ('z_first', 'collection', 'events', 'first'),
            ('a_second', 'collection', 'events', 'second'),
            ('m_third', 'collection', 'events', 'third'),
        )
        result = format_capabilities_for_prompt(caps)

        # Lines come out in the input order, not alphabetical.
        z_pos = result.index('z_first')
        a_pos = result.index('a_second')
        m_pos = result.index('m_third')
        assert z_pos < a_pos < m_pos

    def test_line_format_includes_name_category_cost_class(self):
        caps = _caps(('extract_file', 'retrieval', 'file_bytes', 'pull'))
        result = format_capabilities_for_prompt(caps)

        assert 'extract_file' in result
        assert 'retrieval' in result
        assert 'cheap' in result
        assert 'pull' in result
