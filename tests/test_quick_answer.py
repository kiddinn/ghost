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
"""Tests for the quick-answer path.

Covers the ten cases listed in Step 7 of
``plans/quick_answer_path_v1.md`` — the load-bearing one being
``test_quick_answer_budget_invariant``: any future change that
sneaks a third LLM call into the agent flow trips this assertion.
"""

import contextlib
import json
import sys
import types
from pathlib import Path
from unittest import mock

import pandas as pd

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType('timesketch_api_client.search')
_TS_MOCK.sketch = types.ModuleType('timesketch_api_client.sketch')
_TS_MOCK.config = types.ModuleType('timesketch_api_client.config')
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault('timesketch_api_client', _TS_MOCK)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search,
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch,
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config,
)

from ghost_investigator.agents.quick_answer import (  # noqa: E402
    QuickAnswerAgent,
    _cache_sufficient,
    _distinctive_tokens,
)
from ghost_investigator.graph.state import (  # noqa: E402
    QuickAnswerResult,
)
from ghost_investigator.sigs.action import (  # noqa: E402
    RequestType,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    QueryType,
)
from ghost_investigator.sigs.query import (  # noqa: E402
    QuerySpec,
    SchemaSummary,
)


def _stub_agent(
    answer='Bob is the user behind john.doe@example.com.',
    confidence=0.85,
    escalation_recommended=False,
    escalation_reason='',
):
    """Build a QuickAnswerAgent with all dependencies stubbed.

    Skips ``BaseInvestigatorAgent.__init__`` so the test never
    needs a real LM config. ``_use_lm`` is replaced with a no-op
    contextmanager.
    """
    agent = object.__new__(QuickAnswerAgent)
    agent._config = mock.MagicMock()
    agent._lm = mock.MagicMock()

    @contextlib.contextmanager
    def _noop_use_lm():
        yield

    agent._use_lm = _noop_use_lm

    synth_result = mock.MagicMock()
    synth_result.answer = answer
    synth_result.confidence = confidence
    synth_result.escalation_recommended = escalation_recommended
    synth_result.escalation_reason = escalation_reason

    answer_module = mock.MagicMock(return_value=synth_result)
    agent._answer_module = answer_module
    return agent, answer_module


def _schema():
    return SchemaSummary(
        total_events=42,
        data_sources=['windows:evtx:record'],
        key_fields=[],
        description='Test sketch with mocked schema.',
    )


def _query_spec(query_string='message:"john.doe@example.com"'):
    return QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=query_string,
        return_fields=['datetime', 'message'],
        rationale='test',
    )


def _stub_collaborators(
    df=None,
    cached_facts='',
    memory_hints='',
):
    """Stub ts_tools / pd_tools / query_expert / context agents."""
    if df is None:
        df = pd.DataFrame([
            {'datetime': '2026-01-01', 'message': 'hi'},
        ])

    ts_tools = mock.MagicMock()
    pending = mock.MagicMock()
    ts_tools.execute_query_raw.return_value = (df, pending)
    saved = mock.MagicMock()
    saved.view_name = 'test_view'
    ts_tools.save_evidence.return_value = saved

    pd_tools = mock.MagicMock()
    pd_tools.summarize_results.return_value = (
        'Local pandas summary placeholder.'
    )

    query_expert = mock.MagicMock()
    query_expert.craft_query.return_value = _query_spec()
    query_expert.apply_post_craft_hygiene.side_effect = (
        lambda spec, schema, **_: spec
    )

    sketch_context = mock.MagicMock()
    sketch_context.recall.return_value = cached_facts

    memory = mock.MagicMock()
    memory.recall.return_value = memory_hints

    return (
        ts_tools, pd_tools, query_expert,
        sketch_context, memory,
    )


# ------------------------------------------------------------------
# Distinctive-token / cache-hit heuristic
# ------------------------------------------------------------------


class TestDistinctiveTokens:

    def test_extracts_email_like_token(self):
        toks = _distinctive_tokens(
            'who is behind john.doe@example.com',
        )
        assert 'john.doe@example.com' in toks

    def test_ignores_short_words(self):
        toks = _distinctive_tokens('who is the')
        assert toks == []

    def test_cache_sufficient_substring_match(self):
        assert _cache_sufficient(
            'who is behind john.doe@example.com?',
            'email: john.doe@example.com -> user jdoe',
        ) is True

    def test_cache_insufficient_no_token_match(self):
        assert _cache_sufficient(
            'who is behind john.doe@example.com?',
            'some unrelated cached fact line',
        ) is False


# ------------------------------------------------------------------
# (1) Enum + (10) JSON kind round-trip
# ------------------------------------------------------------------


class TestRequestTypeEnum:
    """The third RequestType value exists and stringifies."""

    def test_quick_answer_member_present(self):
        assert RequestType.QUICK_ANSWER.value == 'quick_answer'

    def test_round_trips_through_dict(self):
        r = QuickAnswerResult(
            sketch_id=1,
            question='q',
            answer='a',
            confidence=0.7,
            escalation_recommended=False,
            escalation_reason='',
        )
        as_dict = r.to_dict()
        assert as_dict['kind'] == 'quick_answer'
        round_trip = json.loads(
            json.dumps(as_dict, default=str),
        )
        assert round_trip['kind'] == 'quick_answer'
        assert round_trip['answer'] == 'a'


class TestEmitJsonQuickAnswerKind:
    """``_emit_json_result`` writes ``kind: quick_answer``."""

    def test_kind_present_in_emit(self, tmp_path):
        from ghost_investigator.cli.json_payload import (
            _emit_json_result,
        )

        r = QuickAnswerResult(
            sketch_id=7, question='q', answer='a',
            confidence=0.5, escalation_recommended=False,
            escalation_reason='',
        )
        out_path = tmp_path / 'out.json'
        _emit_json_result(r, output_path=str(out_path))
        payload = json.loads(out_path.read_text())
        assert payload['kind'] == 'quick_answer'
        assert payload['answer'] == 'a'
        assert payload['sketch_id'] == 7


# ------------------------------------------------------------------
# (2-4) Routing tests
# ------------------------------------------------------------------


class TestRoutingClassifier:
    """``run_request`` dispatches based on classifier / force_path."""

    def test_classify_routes_quick_to_quick_answer(self):
        from ghost_investigator import pipeline as p

        sketch = mock.MagicMock(); sketch.id = 1
        with mock.patch.object(
            p, 'classify_request',
            return_value=(
                RequestType.QUICK_ANSWER, 'q', None,
            ),
        ), mock.patch.object(
            p, 'load_config', return_value=mock.MagicMock(),
        ), mock.patch.object(
            p, 'run_quick_answer',
            return_value=mock.sentinel.QUICK,
        ) as run_quick, mock.patch.object(
            p, 'run_investigation',
            return_value=mock.sentinel.FULL,
        ) as run_full:
            out = p.run_request(sketch=sketch, question='q')
        assert out is mock.sentinel.QUICK
        assert run_quick.called
        assert not run_full.called

    def test_force_quick_overrides_classifier(self):
        from ghost_investigator import pipeline as p

        sketch = mock.MagicMock(); sketch.id = 1
        with mock.patch.object(
            p, 'classify_request',
            return_value=(
                RequestType.INVESTIGATION, 'q', None,
            ),
        ) as classifier, mock.patch.object(
            p, 'load_config', return_value=mock.MagicMock(),
        ), mock.patch.object(
            p, 'run_quick_answer',
            return_value=mock.sentinel.QUICK,
        ) as run_quick, mock.patch.object(
            p, 'run_investigation',
            return_value=mock.sentinel.FULL,
        ):
            out = p.run_request(
                sketch=sketch, question='q',
                force_path='quick',
            )
        assert out is mock.sentinel.QUICK
        assert run_quick.called
        # Classifier must NOT have been called when forced.
        assert not classifier.called

    def test_force_full_overrides_classifier(self):
        from ghost_investigator import pipeline as p

        sketch = mock.MagicMock(); sketch.id = 1
        with mock.patch.object(
            p, 'classify_request',
            return_value=(
                RequestType.QUICK_ANSWER, 'q', None,
            ),
        ) as classifier, mock.patch.object(
            p, 'load_config', return_value=mock.MagicMock(),
        ), mock.patch.object(
            p, 'run_quick_answer',
            return_value=mock.sentinel.QUICK,
        ) as run_quick, mock.patch.object(
            p, 'run_investigation',
            return_value=mock.sentinel.FULL,
        ) as run_full:
            out = p.run_request(
                sketch=sketch, question='q',
                force_path='full',
            )
        assert out is mock.sentinel.FULL
        assert run_full.called
        assert not run_quick.called
        assert not classifier.called


# ------------------------------------------------------------------
# (5-9) Agent-level tests against stubbed collaborators
# ------------------------------------------------------------------


class TestAgentFlow:

    def test_cache_hit_skips_query(self):
        agent, _module = _stub_agent()
        (
            ts_tools, pd_tools, qe,
            sketch_ctx, memory,
        ) = _stub_collaborators(
            cached_facts=(
                'email: john.doe@example.com -> user jdoe'
            ),
        )
        result = agent.answer(
            question='who is behind john.doe@example.com?',
            schema=_schema(),
            ts_tools=ts_tools,
            pd_tools=pd_tools,
            query_expert=qe,
            sketch_id=1,
            sketch_context=sketch_ctx,
            memory=memory,
        )
        assert result.cached_only is True
        assert result.queries_executed == []
        assert ts_tools.execute_query_raw.call_count == 0
        assert qe.craft_query.call_count == 0
        # Only the synth LLM call ran (1).
        assert result.llm_calls_used == 1

    def test_budget_invariant(self):
        """Load-bearing: <=2 LLM calls, <=1 query."""
        agent, module = _stub_agent()
        (
            ts_tools, pd_tools, qe,
            sketch_ctx, memory,
        ) = _stub_collaborators()
        result = agent.answer(
            question='what hostname for 10.1.2.3?',
            schema=_schema(),
            ts_tools=ts_tools,
            pd_tools=pd_tools,
            query_expert=qe,
            sketch_id=1,
            sketch_context=sketch_ctx,
            memory=memory,
        )
        assert result.llm_calls_used <= QuickAnswerAgent.MAX_LLM_CALLS
        assert len(result.queries_executed) <= QuickAnswerAgent.MAX_QUERIES
        # And concretely: exactly the budget on the
        # no-cache path -- craft (1) + synth (1) = 2.
        assert result.llm_calls_used == 2
        assert len(result.queries_executed) == 1
        # synth module called exactly once.
        assert module.call_count == 1
        # craft_query called exactly once.
        assert qe.craft_query.call_count == 1

    def test_escalates_on_zero_results(self):
        agent, _module = _stub_agent(
            answer='Insufficient evidence',
            confidence=0.2,
            escalation_recommended=True,
            escalation_reason=(
                'Query returned zero events.'
            ),
        )
        (
            ts_tools, pd_tools, qe,
            sketch_ctx, memory,
        ) = _stub_collaborators(df=pd.DataFrame())
        result = agent.answer(
            question='what user owns the SID -1001?',
            schema=_schema(),
            ts_tools=ts_tools,
            pd_tools=pd_tools,
            query_expert=qe,
            sketch_id=1,
            sketch_context=sketch_ctx,
            memory=memory,
        )
        assert result.confidence <= 0.3
        assert result.escalation_recommended is True
        assert 'zero' in result.escalation_reason.lower()

    def test_no_persistence_by_default(self):
        agent, _module = _stub_agent()
        (
            ts_tools, pd_tools, qe,
            sketch_ctx, memory,
        ) = _stub_collaborators()
        agent.answer(
            question='what hostname for 10.1.2.3?',
            schema=_schema(),
            ts_tools=ts_tools,
            pd_tools=pd_tools,
            query_expert=qe,
            sketch_id=1,
            sketch_context=sketch_ctx,
            memory=memory,
            save_artifacts=False,
        )
        assert ts_tools.save_evidence.call_count == 0

    def test_save_flag_opts_into_persistence(self):
        agent, _module = _stub_agent()
        (
            ts_tools, pd_tools, qe,
            sketch_ctx, memory,
        ) = _stub_collaborators()
        result = agent.answer(
            question='what hostname for 10.1.2.3?',
            schema=_schema(),
            ts_tools=ts_tools,
            pd_tools=pd_tools,
            query_expert=qe,
            sketch_id=1,
            sketch_context=sketch_ctx,
            memory=memory,
            save_artifacts=True,
        )
        assert ts_tools.save_evidence.call_count == 1
        assert result.evidence_refs == ['test_view']
