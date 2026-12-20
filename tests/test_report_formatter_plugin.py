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
"""Unit tests for the report-formatter plugin layer.

Covers the registry contract (register / lookup / clear /
names) and the four built-in plugins' Protocol conformance.
Integration of the dispatcher (``cli/runner._dispatch_formats``)
is exercised separately in dispatcher tests; here we focus on
the plugin layer itself.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest import mock

import pytest

from ghost_investigator.cli.formatters import (
    ReportFormatter,
    all_formatters,
    clear_registry,
    lookup,
    names,
    register,
)
from ghost_investigator.cli.formatters import (
    registry as registry_module,
)
from ghost_investigator.cli.formatters.event_fetch import (
    _flatten_event,
    fetch_events_for_ref,
)
from ghost_investigator.sigs.common_models import (
    EvidenceRef,
)


# ── fixtures ─────────────────────────────────────────────────


@pytest.fixture
def isolated_registry():
    """Snapshot + restore the formatter registry per test."""
    snapshot = dict(registry_module._REGISTRY)
    clear_registry()
    yield
    clear_registry()
    registry_module._REGISTRY.update(snapshot)


# ── registry contract ────────────────────────────────────────


class TestRegister:

    def test_decorator_registers_and_returns_class(
        self, isolated_registry,
    ):
        @register
        class Fake:
            name = 'fake'
            description = 'fake formatter'
            requires_sketch = False
            requires_ts_tools = False
            supports_path = False
            requires_path = False
            def accepts(self, result): return True
            def render(self, result, **kw): pass

        assert Fake is not None
        assert names() == ['fake']
        assert lookup('fake').description == 'fake formatter'

    def test_decorator_rejects_unnamed_plugin(
        self, isolated_registry,
    ):
        with pytest.raises(ValueError, match='no .name'):
            @register
            class _NoName:
                name = ''
                description = ''
                requires_sketch = False
                requires_ts_tools = False
                supports_path = False
                requires_path = False
                def accepts(self, result): return True
                def render(self, result, **kw): pass

    def test_re_register_overwrites_with_warning(
        self, isolated_registry, caplog,
    ):
        @register
        class V1:
            name = 'dup'
            description = 'first'
            requires_sketch = False
            requires_ts_tools = False
            supports_path = False
            requires_path = False
            def accepts(self, result): return True
            def render(self, result, **kw): pass

        with caplog.at_level('WARNING'):
            @register
            class V2:
                name = 'dup'
                description = 'second'
                requires_sketch = False
                requires_ts_tools = False
                supports_path = False
                requires_path = False
                def accepts(self, result): return True
                def render(self, result, **kw): pass

        assert lookup('dup').description == 'second'
        assert any(
            're-registered' in r.message for r in caplog.records
        )


class TestLookupAndAll:

    def test_lookup_missing_returns_none(
        self, isolated_registry,
    ):
        assert lookup('nothing') is None

    def test_names_sorted(self, isolated_registry):
        for n in ('charlie', 'alpha', 'bravo'):
            @register
            class _F:
                name = n
                description = 'x'
                requires_sketch = False
                requires_ts_tools = False
                supports_path = False
                requires_path = False
                def accepts(self, r): return True
                def render(self, r, **kw): pass
        assert names() == ['alpha', 'bravo', 'charlie']
        assert [f.name for f in all_formatters()] == [
            'alpha', 'bravo', 'charlie',
        ]


# ── Protocol conformance of built-in plugins ─────────────────


class TestBuiltinPlugins:

    @pytest.mark.parametrize(
        'name', ['story', 'markdown', 'json', 'html'],
    )
    def test_builtin_satisfies_protocol(self, name):
        plugin = lookup(name)
        assert plugin is not None
        assert isinstance(plugin, ReportFormatter)

    def test_capability_flags_consistent(self):
        # html requires path; markdown/json support but don't require.
        assert lookup('html').requires_path is True
        assert lookup('html').supports_path is True
        assert lookup('markdown').requires_path is False
        assert lookup('markdown').supports_path is True
        assert lookup('json').requires_path is False
        assert lookup('json').supports_path is True
        assert lookup('story').supports_path is False
        assert lookup('story').requires_sketch is True


class TestStoryFormatterAcceptsAllKinds:
    """Regression: default ``--report story`` must produce
    output for QuickAnswer / Action results too, otherwise
    those invocations silently swallow the result. The story
    formatter dispatches investigation results to ``save_story``
    and Quick / Action results to the terminal pretty-printers.
    """

    def test_accepts_quick_answer_result(self):
        from ghost_investigator.graph.state import (
            QuickAnswerResult,
        )
        result = mock.MagicMock(spec=QuickAnswerResult)
        assert lookup('story').accepts(result) is True

    def test_accepts_action_result(self):
        from ghost_investigator.agents.action_agent import (
            ActionResult,
        )
        result = mock.MagicMock(spec=ActionResult)
        assert lookup('story').accepts(result) is True

    def test_render_quick_answer_calls_terminal_printer(
        self, capsys,
    ):
        from ghost_investigator.graph.state import (
            QuickAnswerResult,
        )
        result = mock.MagicMock(spec=QuickAnswerResult)
        result.question = 'What user?'
        result.answer = 'jdoe'
        result.confidence = 0.9
        result.evidence_refs = []
        result.cached_only = False
        result.queries_executed = []
        result.escalation_recommended = False
        result.escalation_reason = ''
        lookup('story').render(result)
        out = capsys.readouterr().out
        assert 'QUICK ANSWER' in out
        assert 'jdoe' in out


# ── event_fetch helper ───────────────────────────────────────


class TestFetchEventsForRef:

    def test_zero_sample_short_circuits(self):
        ref = EvidenceRef(
            view_name='v', tag='t', event_count=5,
        )
        ts_tools = mock.MagicMock()
        events, error = fetch_events_for_ref(
            ts_tools, ref, sample_size=0,
        )
        assert events == []
        assert error is None
        ts_tools._executor.execute_search_raw.assert_not_called()

    def test_missing_tag_returns_error(self):
        ref = EvidenceRef(
            view_name='v', tag='', event_count=5,
        )
        events, error = fetch_events_for_ref(
            mock.MagicMock(), ref, sample_size=20,
        )
        assert events == []
        assert error and 'no tag' in error.lower()

    def test_builds_tag_query_and_caps_sample(self):
        ref = EvidenceRef(
            view_name='v', tag='ai_q_001', event_count=50,
        )
        raw_events = [
            {'_id': str(i), '_source': {'message': f'm{i}'}}
            for i in range(30)
        ]
        ts_tools = mock.MagicMock()
        ts_tools._executor.execute_search_raw.return_value = (
            None, raw_events, None,
        )
        events, error = fetch_events_for_ref(
            ts_tools, ref, sample_size=10,
        )
        assert error is None
        assert len(events) == 10
        # tag:<tag> query string
        call = (
            ts_tools._executor.execute_search_raw.call_args
        )
        spec = call.args[0]
        assert spec.query_string == 'tag:"ai_q_001"'

    def test_failure_returns_error_message(self):
        ref = EvidenceRef(
            view_name='v', tag='t', event_count=5,
        )
        ts_tools = mock.MagicMock()
        ts_tools._executor.execute_search_raw.side_effect = (
            RuntimeError('boom')
        )
        events, error = fetch_events_for_ref(
            ts_tools, ref, sample_size=5,
        )
        assert events == []
        assert error and 'boom' in error


class TestFlattenEvent:

    def test_lifts_source_to_top_level(self):
        out = _flatten_event({
            '_index': 'sketch_1',
            '_id': 'abc',
            '_source': {'message': 'hello', 'user': 'jdoe'},
        })
        assert out == {
            'message': 'hello',
            'user': 'jdoe',
            '_id': 'abc',
        }

    def test_falls_back_when_no_source(self):
        out = _flatten_event(
            {'message': 'hello'},  # already flat
        )
        assert out == {'message': 'hello'}


# ── Markdown formatter (smoke) ───────────────────────────────


class TestMarkdownFormatter:

    def test_accepts_opts_out_of_quick_answer(self):
        from ghost_investigator.graph.state import (
            QuickAnswerResult,
        )
        fmt = lookup('markdown')
        # ``mock.MagicMock(spec=...)`` passes isinstance
        # checks for the spec class without needing the real
        # pydantic constructor args.
        result = mock.MagicMock(spec=QuickAnswerResult)
        assert fmt.accepts(result) is False

    def test_accepts_requires_report_field(self):
        fmt = lookup('markdown')
        result = SimpleNamespace(report=None)
        assert fmt.accepts(result) is False

    def test_render_with_no_ts_tools_emits_degraded_message(
        self, capsys,
    ):
        fmt = lookup('markdown')
        result = _fake_investigation_result(with_refs=True)
        fmt.render(result, ts_tools=None)
        out = capsys.readouterr().out
        assert '## Overview' in out
        assert 'No Timesketch tools available' in out


# ── JSON formatter (smoke) ───────────────────────────────────


class TestJsonFormatter:

    def test_render_includes_inline_events_per_ref(
        self, capsys,
    ):
        fmt = lookup('json')
        result = _fake_investigation_result(with_refs=True)
        ts_tools = mock.MagicMock()
        ts_tools._executor.execute_search_raw.return_value = (
            None,
            [{'_id': '1', '_source': {'message': 'm1'}}],
            None,
        )
        fmt.render(result, ts_tools=ts_tools, event_sample_size=5)
        import json
        payload = json.loads(capsys.readouterr().out)
        ref = payload['details'][0]['evidence_refs'][0]
        assert ref['events'] == [
            {'message': 'm1', '_id': '1'},
        ]
        assert ref['events_sampled'] == 1
        assert ref['re_query_error'] is None

    def test_render_without_ts_tools_marks_error_field(
        self, capsys,
    ):
        fmt = lookup('json')
        result = _fake_investigation_result(with_refs=True)
        fmt.render(result, ts_tools=None)
        import json
        payload = json.loads(capsys.readouterr().out)
        ref = payload['details'][0]['evidence_refs'][0]
        assert ref['events'] == []
        assert ref['re_query_error'] is not None


# ── HTML formatter (smoke) ───────────────────────────────────


class TestHtmlFormatter:

    def test_render_requires_path(self, capsys, tmp_path):
        fmt = lookup('html')
        result = _fake_investigation_result(with_refs=True)
        fmt.render(result, ts_tools=None, path=None)
        assert '--output PATH is required' in (
            capsys.readouterr().err
        )

    def test_render_writes_self_contained_html(
        self, tmp_path,
    ):
        fmt = lookup('html')
        result = _fake_investigation_result(with_refs=True)
        ts_tools = mock.MagicMock()
        ts_tools._executor.execute_search_raw.return_value = (
            None,
            [{'_id': '1', '_source': {'message': 'event m1'}}],
            None,
        )
        out_path = tmp_path / 'report.html'
        fmt.render(
            result,
            ts_tools=ts_tools,
            path=str(out_path),
            event_sample_size=5,
        )
        html = out_path.read_text(encoding='utf-8')
        assert '<!DOCTYPE html>' in html
        # Plotly inline JS is embedded (`Plotly.newPlot` ships
        # in the bundled JS).
        assert 'Plotly' in html
        # Three-section body is present.
        assert 'Overview' in html
        # Evidence table rendered.
        assert 'event m1' in html


# ── helpers ──────────────────────────────────────────────────


def _fake_investigation_result(with_refs: bool = True):
    """Build a minimal InvestigationResult-like SimpleNamespace.

    Carries just enough surface for the formatters to render:
    findings (with one EvidenceRef), hypotheses (empty),
    report (with executive_summary), and the question.
    """
    refs = []
    if with_refs:
        refs = [
            EvidenceRef(
                view_name='AI: test',
                tag='ai_q_001',
                event_count=42,
                query_description='test query',
            ),
        ]
    finding = SimpleNamespace(
        sub_question='Did the user log in?',
        status=mock.MagicMock(value='answered'),
        confidence=0.9,
        confidence_explanation='strong evidence',
        evidence_summary='4624 events present',
        attempted_queries=['event_id:4624'],
        data_gap_notes='',
        data_gap_reason=mock.MagicMock(value=''),
        evidence_refs=refs,
        tampering_risk=None,
    )
    report = SimpleNamespace(
        executive_summary='User logged in successfully.',
        recommendations=[],
        unanswered_aspects=[],
        confidence=0.9,
    )
    report.model_dump = lambda: {
        'executive_summary': report.executive_summary,
        'recommendations': [],
        'unanswered_aspects': [],
        'confidence': 0.9,
    }
    return SimpleNamespace(
        sketch_id=1,
        question='Did anyone log in?',
        report=report,
        findings=[finding],
        hypotheses=[],
        assessment=SimpleNamespace(
            is_complete=True, confidence=0.9,
        ),
        iterations_used=1,
        correlation_narrative='',
        artifacts_saved=False,
        entities=[],
        contradictions=[],
        tampering_signals=[],
        verification_outcome=None,
    )
