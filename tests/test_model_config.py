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
"""Tests for model traits, build_lm request shaping, and CoT choice."""

import json
import logging
import types

import dspy
import pydantic
import pytest

from ghost_investigator import adapters
from ghost_investigator import config as inv_config
from ghost_investigator import llm_cache
from ghost_investigator import model_traits
from ghost_investigator import module_factory


@pytest.mark.parametrize('model, rejects, native, floor', [
    ('claude-haiku-5-5', True, True, None),
    ('claude-sonnet-5-5', True, True, None),
    ('anthropic/claude-opus-5-5', True, True, None),
    ('us.anthropic.claude-sonnet-5-5-v1:0', True, True, None),
    ('claude-opus-4-7', True, True, None),
    ('claude-sonnet-4-5', False, False, None),
    ('claude-3-5-sonnet-20241022', False, False, None),
    ('gpt-5', True, True, 16000),
    ('openai/gpt-5-mini', True, True, 16000),
    ('o3', True, True, 16000),
    ('gpt-5-chat-latest', False, False, None),
    ('gpt-4o', False, False, None),
    ('gemini-2.5-flash', False, True, None),
    ('gemini-2.0-flash', False, False, None),
    ('llama3.2', False, False, None),
])
def test_model_traits(model, rejects, native, floor):
    traits = model_traits.model_traits(model)
    assert traits.rejects_sampling is rejects
    assert traits.native_reasoning is native
    assert traits.min_max_tokens == floor


class TestParseModelConfig:

    def test_defaults_omit_request_params(self):
        cfg = inv_config._parse_model_config(
            {'provider': 'anthropic', 'model': 'claude-haiku-5-5'},
        )
        assert cfg.temperature is None
        assert cfg.max_tokens is None
        assert cfg.reasoning_effort is None
        assert cfg.cache is False

    def test_explicit_values(self):
        cfg = inv_config._parse_model_config({
            'provider': 'openai', 'model': 'gpt-4o',
            'temperature': 0, 'max_tokens': '2048',
            'reasoning_effort': 'LOW', 'cache': True,
        })
        assert cfg.temperature == 0.0
        assert cfg.max_tokens == 2048
        assert cfg.reasoning_effort == 'low'
        assert cfg.cache is True

    def test_unknown_effort_rejected(self):
        with pytest.raises(ValueError, match='reasoning_effort'):
            inv_config._parse_model_config({
                'provider': 'openai', 'model': 'gpt-5',
                'reasoning_effort': 'extreme',
            })


def _build(**fields) -> dspy.LM:
    return inv_config.build_lm(inv_config.ModelConfig(**fields))


class TestBuildLm:

    def test_claude_drops_temperature_with_warning(self, caplog):
        with caplog.at_level(logging.WARNING):
            lm = _build(
                provider='anthropic', model='claude-haiku-5-5',
                temperature=0.1,
            )
        assert lm.kwargs.get('temperature') is None
        assert 'Ignoring temperature' in caplog.text

    def test_plain_model_keeps_temperature(self):
        lm = _build(provider='openai', model='gpt-4o', temperature=0.2)
        assert lm.kwargs['temperature'] == 0.2

    def test_unset_params_are_not_sent(self):
        lm = _build(provider='anthropic', model='claude-sonnet-5-5')
        assert lm.kwargs.get('temperature') is None
        assert lm.kwargs.get('max_tokens') is None
        assert 'reasoning_effort' not in lm.kwargs

    def test_openai_reasoning_floor(self, caplog):
        with caplog.at_level(logging.WARNING):
            lm = _build(provider='openai', model='gpt-5', max_tokens=4096)
        assert lm.kwargs['max_completion_tokens'] == 16000
        assert 'Raising max_tokens' in caplog.text

    def test_reasoning_effort_forwarded(self):
        lm = _build(
            provider='anthropic', model='claude-haiku-5-5',
            reasoning_effort='low',
        )
        assert lm.kwargs['reasoning_effort'] == 'low'

    def test_cache_off_by_default(self):
        assert _build(provider='openai', model='gpt-4o').cache is False
        assert _build(
            provider='openai', model='gpt-4o', cache=True,
        ).cache is True


def _fake_lm(model: str, **kwargs) -> types.SimpleNamespace:
    return types.SimpleNamespace(model=model, kwargs=kwargs)


@pytest.mark.parametrize('lm, expected', [
    (None, False),
    (_fake_lm('anthropic/claude-haiku-5-5'), True),
    (_fake_lm('openai/gpt-4o'), False),
    (_fake_lm('anthropic/claude-haiku-5-5', reasoning_effort='none'), False),
    (_fake_lm('ollama_chat/qwen3', reasoning_effort='low'), True),
])
def test_lm_reasons_natively(lm, expected):
    assert model_traits.lm_reasons_natively(lm) is expected


class TestAdaptiveReasoning:

    @staticmethod
    def _module() -> module_factory.AdaptiveReasoning:
        module = module_factory.AdaptiveReasoning('question -> answer')
        module.predict = lambda **kw: 'predict'
        module.cot = lambda **kw: 'cot'
        return module

    def test_reasoning_model_uses_predict(self):
        with dspy.context(lm=_fake_lm('anthropic/claude-sonnet-5-5')):
            assert self._module()(question='q') == 'predict'

    def test_plain_model_uses_cot(self):
        with dspy.context(lm=_fake_lm('openai/gpt-4o')):
            assert self._module()(question='q') == 'cot'

    def test_factory_builds_adaptive_modules(self):
        factory = module_factory.ModuleFactory(config=None)
        craft = factory.craft_query
        assert isinstance(craft, module_factory.StructuredOutput)
        assert isinstance(craft.inner, module_factory.AdaptiveReasoning)
        assert isinstance(factory.classify_request.inner, dspy.Predict)

    def test_structured_output_scopes_adapter(self):
        seen = []
        module = module_factory.StructuredOutput(
            lambda **kw: seen.append(dspy.settings.adapter),
        )
        module(question='q')
        assert isinstance(seen[0], adapters.StructuredJSONAdapter)
        assert not isinstance(
            dspy.settings.adapter, adapters.StructuredJSONAdapter,
        )


def test_cache_fingerprint_includes_effort():
    plain = _fake_lm('anthropic/claude-haiku-5-5')
    low = _fake_lm('anthropic/claude-haiku-5-5', reasoning_effort='low')
    assert llm_cache.lm_fingerprint(plain) != llm_cache.lm_fingerprint(low)


class TestJsonObjectField:
    """``JsonObject`` accepts what current models actually emit."""

    @staticmethod
    def _spec(query_dsl):
        from ghost_investigator.sigs.common_models import JsonObject

        class _Holder(pydantic.BaseModel):
            query_dsl: JsonObject = None

        return _Holder.model_validate({'query_dsl': query_dsl})

    @pytest.mark.parametrize('raw', [None, 'null', 'None', ' '])
    def test_null_spellings(self, raw):
        assert self._spec(raw).query_dsl is None

    def test_json_string_and_object(self):
        body = {'size': 0, 'aggs': {'a': {'terms': {'field': 'x'}}}}
        assert self._spec(json.dumps(body)).query_dsl == body
        assert self._spec(body).query_dsl == body

    @pytest.mark.parametrize('raw', [
        '{"size": 0, "aggs": {"a": {"terms": {"field": "x"}}}}}',
        '{"size": 0, "aggs": {"a": {"terms": {"field": "x"}}}',
    ])
    def test_repairs_unbalanced_braces(self, raw):
        assert self._spec(raw).query_dsl == {
            'size': 0, 'aggs': {'a': {'terms': {'field': 'x'}}},
        }

    @pytest.mark.parametrize('raw', ['[1, 2]', 'not json at all', 5])
    def test_rejects_non_objects(self, raw):
        with pytest.raises(pydantic.ValidationError):
            self._spec(raw)

    def test_schema_has_no_open_object(self):
        from ghost_investigator.sigs.query import QuerySpec
        schema = json.dumps(QuerySpec.model_json_schema())
        assert '"additionalProperties": true' not in schema


def test_strip_unsupported_keywords():
    schema = {
        'type': 'object',
        'properties': {
            'confidence': {'type': 'number', 'minimum': 0, 'maximum': 1},
            'minimum': {'type': 'string', 'maxLength': 5},
            'items': {
                'anyOf': [
                    {'type': 'array', 'minItems': 1, 'maxItems': 3},
                    {'type': 'null'},
                ],
            },
        },
        '$defs': {'X': {'type': 'integer', 'exclusiveMinimum': 0}},
    }
    adapters.strip_unsupported_keywords(schema)
    props = schema['properties']
    assert props['confidence'] == {
        'type': 'number', 'description': '(must be >= 0, <= 1)',
    }
    # A property *named* like a keyword survives.
    assert props['minimum']['description'] == (
        '(must be at most 5 characters)'
    )
    array = props['items']['anyOf'][0]
    assert array['minItems'] == 1 and 'maxItems' not in array
    assert 'exclusiveMinimum' not in schema['$defs']['X']


class TestBoundRepair:
    """Out-of-bounds model output is clamped, not fatal."""

    @staticmethod
    def _signature():
        from ghost_investigator.sigs.decomposition import (
            DecomposeQuestion,
        )
        return DecomposeQuestion

    @staticmethod
    def _plan(priority):
        return {
            'sub_questions': [{
                'question': 'q', 'hypothesis': 'h',
                'data_requirements': 'd', 'priority': priority,
            }],
            'reasoning': 'r',
        }

    def test_clamps_priority(self):
        from ghost_investigator.sigs.decomposition import (
            InvestigationPlan,
        )
        value, changed = adapters.repair_bounds(
            InvestigationPlan, self._plan(6),
        )
        assert changed
        assert value['sub_questions'][0]['priority'] == 5

    def test_valid_value_unchanged(self):
        from ghost_investigator.sigs.decomposition import (
            InvestigationPlan,
        )
        _, changed = adapters.repair_bounds(
            InvestigationPlan, self._plan(2),
        )
        assert not changed

    def test_adapter_parse_repairs(self):
        signature = self._signature()
        name = next(iter(signature.output_fields))
        completion = json.dumps({name: self._plan(9)})
        fields = adapters.StructuredJSONAdapter().parse(
            signature, completion,
        )
        assert fields[name].sub_questions[0].priority == 5

    def test_other_errors_still_fail(self):
        signature = self._signature()
        name = next(iter(signature.output_fields))
        completion = json.dumps({name: self._plan('high')})
        with pytest.raises(Exception, match='priority'):
            adapters.StructuredJSONAdapter().parse(signature, completion)
