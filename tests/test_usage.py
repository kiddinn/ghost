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
"""Tests for per-call LLM usage accounting."""

import types

import pytest

from ghost_investigator import config as inv_config
from ghost_investigator import module_factory
from ghost_investigator import usage
from ghost_investigator.agentic import planner
from ghost_investigator.cli import json_payload
from ghost_investigator.graph.state import GraphState


_MODEL = 'anthropic/claude-haiku-5-5'


def _entry(prompt=100, completion=20, cost=0.001, **details):
    usage_dict = {'prompt_tokens': prompt, 'completion_tokens': completion}
    if 'cached' in details:
        usage_dict['prompt_tokens_details'] = {
            'cached_tokens': details['cached'],
        }
    if 'reasoning' in details:
        usage_dict['completion_tokens_details'] = {
            'reasoning_tokens': details['reasoning'],
        }
    return {'model': _MODEL, 'usage': usage_dict, 'cost': cost}


@pytest.fixture(name='lm')
def fixture_lm():
    return usage.UsageRecordingLM(_MODEL)


class TestBucketFromEntry:

    def test_openai_shape(self):
        bucket = usage.bucket_from_entry(
            _entry(cached=60, reasoning=7),
        )
        assert bucket.calls == 1
        assert bucket.input_tokens == 100
        assert bucket.output_tokens == 20
        assert bucket.cached_input_tokens == 60
        assert bucket.reasoning_tokens == 7
        assert bucket.cost_usd == pytest.approx(0.001)
        assert bucket.unpriced_calls == 0

    def test_anthropic_names_and_unpriced(self):
        bucket = usage.bucket_from_entry({
            'usage': {
                'input_tokens': 5, 'output_tokens': 3,
                'cache_read_input_tokens': 2,
            },
            'cost': None,
        })
        assert (bucket.input_tokens, bucket.output_tokens) == (5, 3)
        assert bucket.cached_input_tokens == 2
        assert bucket.unpriced_calls == 1
        assert bucket.cost_usd == 0.0

    def test_missing_usage(self):
        bucket = usage.bucket_from_entry({'cost': 0.0})
        assert bucket.calls == 1 and bucket.total_tokens == 0


class TestScopes:

    def test_module_call_inside_node(self, lm):
        with usage.node_scope('iteration_step') as records:
            with usage.module_call('craft_query'):
                lm.update_history(_entry())
                lm.update_history(_entry(prompt=50, completion=10))
        assert len(records) == 1
        record = records[0]
        assert record.signature == 'craft_query'
        assert record.node == 'iteration_step'
        assert record.model == _MODEL
        assert record.usage.calls == 2
        assert record.usage.input_tokens == 150
        assert record.usage.latency_seconds >= 0

    def test_outside_scopes_nothing_recorded(self, lm):
        # Without a module_call the entry is only in DSPy history.
        with usage.node_scope('n') as records:
            lm.update_history(_entry())
        assert records == []
        # Without a node_scope the module record is dropped.
        with usage.module_call('s'):
            lm.update_history(_entry())

    def test_live_usage_counts_open_scope(self, lm):
        base = usage.InvestigationUsage()
        with usage.node_scope('n'):
            with usage.module_call('s'):
                lm.update_history(_entry())
            live = usage.live_usage(base)
        assert live.total.input_tokens == 100
        assert base.total.calls == 0

    def test_structured_output_records_under_factory_name(self, lm):
        import json
        from ghost_investigator import llm_runtime

        class _Spec(llm_runtime.PromptSpec):
            """Echo."""
            question: str = llm_runtime.InputField()
            answer: str = llm_runtime.OutputField()

        def fake_complete(messages, **kwargs):
            del messages, kwargs
            lm.update_history(_entry())
            return llm_runtime.LLMResponse(
                content=json.dumps({'answer': 'ok'}),
            )

        lm.complete = fake_complete
        caller = llm_runtime.StructuredCaller(_Spec, name='craft_query')
        with usage.node_scope('n') as records:
            caller(lm=lm, question='q')
        assert [r.signature for r in records] == ['craft_query']


def test_merged_breakdowns():
    record = usage.CallRecord(
        signature='craft_query', node='iteration_step', model=_MODEL,
        usage=usage.bucket_from_entry(_entry()),
    )
    other = record.model_copy(update={'signature': 'assess'})
    merged = usage.InvestigationUsage().merged([record, other, record])
    assert merged.total.calls == 3
    assert merged.by_signature['craft_query'].calls == 2
    assert merged.by_signature['assess'].calls == 1
    assert merged.by_node['iteration_step'].input_tokens == 300
    assert merged.by_model[_MODEL].cost_usd == pytest.approx(0.003)
    assert '3 LLM calls' in merged.summary()


def test_build_lm_returns_recording_lm():
    lm = inv_config.build_lm(
        inv_config.ModelConfig(provider='anthropic', model='claude-haiku-5-5'),
    )
    assert isinstance(lm, usage.UsageRecordingLM)


def test_planner_step_folds_usage_into_state(lm):
    def explore_schema(state, ctx):
        del state, ctx
        with usage.module_call('explore'):
            lm.update_history(_entry())
        return {'iteration': 2}

    graph_state, _ = planner._apply_step(
        GraphState(question='q', sketch_id=1),
        None,
        'explore_schema',
        explore_schema,
    )
    assert graph_state.iteration == 2
    assert graph_state.usage.by_node['explore_schema'].calls == 1
    assert graph_state.usage.total.input_tokens == 100


class TestCheckpoint:

    def test_round_trip(self, lm):
        state = GraphState(question='q', sketch_id=1)
        with usage.node_scope('n') as records:
            with usage.module_call('s'):
                lm.update_history(_entry())
        state.usage = state.usage.merged(records)
        restored = GraphState.from_checkpoint_dict(
            state.to_checkpoint_dict(),
        )
        assert restored.usage == state.usage

    def test_v11_checkpoint_loads_with_empty_usage(self):
        data = GraphState(question='q', sketch_id=1).to_checkpoint_dict()
        data.pop('usage')
        data['schema_version'] = 11
        restored = GraphState.from_checkpoint_dict(data)
        assert restored.usage.total.calls == 0

    def test_iteration_copy_keeps_usage(self):
        state = GraphState(question='q', sketch_id=1)
        state.usage = usage.InvestigationUsage(
            total=usage.UsageBucket(calls=4),
        )
        assert state.to_investigation_state().usage.total.calls == 4


def test_json_payload_includes_usage():
    result = types.SimpleNamespace(
        usage=usage.InvestigationUsage(total=usage.UsageBucket(calls=2)),
    )
    assert json_payload._usage_dict(result)['total']['calls'] == 2
    assert json_payload._usage_dict(object()) == {}
