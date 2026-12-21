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
"""Tests for the native multi-provider LLM runtime."""

from __future__ import annotations

import json
import threading
from unittest import mock

import pydantic
import pytest

from ghost_investigator import llm_runtime
from ghost_investigator import untrusted


class _ScriptedClient(llm_runtime.LLMClient):
    """LLMClient that yields scripted ``LLMResponse``s and records calls."""

    def __init__(self, responses: list[llm_runtime.LLMResponse]) -> None:
        super().__init__('openai/test-model')
        self._responses = list(responses)
        self.calls: list[dict] = []

    def complete(
        self,
        messages,
        *,
        tools=None,
        response_schema=None,
        response_schema_name=None,
        max_tokens=None,
    ):
        self.calls.append({
            'messages': list(messages),
            'tools': tools,
            'response_schema': response_schema,
            'response_schema_name': response_schema_name,
            'max_tokens': max_tokens,
        })
        return self._responses.pop(0)


class TestNativeToolLoop:

    def test_parallel_tool_calls_in_single_turn(self):
        """Two tool calls emitted in one turn execute concurrently."""
        barrier = threading.Barrier(2, timeout=2.0)

        def tool_a(query: str) -> str:
            """Search A."""
            barrier.wait()
            return 'A:' + query

        def tool_b(query: str) -> str:
            """Search B."""
            barrier.wait()
            return 'B:' + query

        client = _ScriptedClient([
            llm_runtime.LLMResponse(
                content='Searching both.',
                tool_calls=[
                    llm_runtime.ToolCall(
                        id='tc1', name='tool_a', arguments={'query': 'q1'},
                    ),
                    llm_runtime.ToolCall(
                        id='tc2', name='tool_b', arguments={'query': 'q2'},
                    ),
                ],
            ),
            llm_runtime.LLMResponse(content='All done.'),
        ])

        result = llm_runtime.run_tool_loop(
            instructions='Investigate.',
            inputs={'question': 'Test?'},
            tools=[tool_a, tool_b],
            lm=client,
            max_turns=4,
            parallel_tool_calls=True,
        )

        assert result.summary == 'All done.'
        assert result.turns == 2
        assert result.tool_calls_made == 2
        tool_msgs = [m for m in result.messages if m['role'] == 'tool']
        assert [(m['tool_call_id'], m['content']) for m in tool_msgs] == [
            ('tc1', 'A:q1'),
            ('tc2', 'B:q2'),
        ]
        # System prompt automatically includes untrusted-content boundary.
        assert untrusted.CLAUSE in result.messages[0]['content']

    def test_stop_when_terminates_loop_early(self):
        done = False

        def finish(note: str) -> str:
            """Finish."""
            nonlocal done
            done = True
            return 'finished: ' + note

        client = _ScriptedClient([
            llm_runtime.LLMResponse(
                content='',
                tool_calls=[
                    llm_runtime.ToolCall(
                        id='tc1', name='finish', arguments={'note': 'ok'},
                    ),
                ],
            ),
        ])

        result = llm_runtime.run_tool_loop(
            instructions='Test.',
            inputs={'x': '1'},
            tools=[finish],
            lm=client,
            max_turns=5,
            stop_when=lambda: done,
        )
        assert done is True
        assert result.turns == 1
        assert len(client.calls) == 1


class _SampleItem(pydantic.BaseModel):
    score: int = pydantic.Field(ge=0, le=5)
    label: str


class _SampleSpec(llm_runtime.PromptSpec):
    """Classify the input."""

    text: str = llm_runtime.InputField(desc='Input text.')
    item: _SampleItem = llm_runtime.OutputField(desc='Classified item.')


class TestStructuredCaller:

    def test_parses_fenced_and_repaired_json_and_clamps_bounds(self):
        client = _ScriptedClient([
            llm_runtime.LLMResponse(
                content='```json\n{"item": {"score": 9, "label": "ok"}}\n```',
            ),
        ])
        caller = llm_runtime.StructuredCaller(_SampleSpec, name='sample')
        pred = caller(lm=client, text='hello')
        assert pred.item.score == 5
        assert pred.item.label == 'ok'
        assert untrusted.CLAUSE in client.calls[0]['messages'][0]['content']


class TestProviderWireFormatting:

    def test_anthropic_prompt_cache_and_parallel_tools(self):
        captured = {}

        def fake_post(url, headers, payload, *, timeout, model):
            del timeout, model
            captured['url'] = url
            captured['headers'] = headers
            captured['payload'] = payload
            return {
                'model': 'claude-sonnet-4-5',
                'content': [
                    {'type': 'text', 'text': 'Checking.'},
                    {'type': 'tool_use', 'id': 'tu1', 'name': 'search',
                     'input': {'q': 'a'}},
                    {'type': 'tool_use', 'id': 'tu2', 'name': 'search',
                     'input': {'q': 'b'}},
                ],
                'usage': {
                    'input_tokens': 100,
                    'output_tokens': 25,
                    'cache_read_input_tokens': 80,
                },
            }

        lm = llm_runtime.LLMClient(
            'anthropic/claude-sonnet-4-5',
            api_key='sk-ant-test',
            prompt_cache=True,
        )
        with mock.patch.object(llm_runtime, '_http_post_json', fake_post):
            resp = lm(
                messages=[
                    {'role': 'system', 'content': 'System.'},
                    {'role': 'user', 'content': 'Turn 1'},
                    {'role': 'assistant', 'content': 'Reply 1'},
                    {'role': 'user', 'content': 'Turn 2'},
                ],
                tools=[{
                    'name': 'search',
                    'description': 'Run search.',
                    'parameters': {'type': 'object', 'properties': {}},
                }],
            )
        assert captured['url'].endswith('/v1/messages')
        assert captured['payload']['system'][0]['cache_control'] == {
            'type': 'ephemeral',
        }
        assert len(resp.tool_calls) == 2
        assert [tc.arguments['q'] for tc in resp.tool_calls] == ['a', 'b']
        assert resp.usage['cache_read_input_tokens'] == 80

    def test_gemini_structured_and_parallel_function_calls(self):
        captured = {}

        def fake_post(url, headers, payload, *, timeout, model):
            del headers, timeout, model
            captured['url'] = url
            captured['payload'] = payload
            return {
                'modelVersion': 'gemini-2.5-flash',
                'candidates': [{
                    'content': {
                        'parts': [
                            {'functionCall': {'name': 'f1', 'args': {'x': 1}}},
                            {'functionCall': {'name': 'f2', 'args': {'y': 2}}},
                        ],
                    },
                }],
                'usageMetadata': {
                    'promptTokenCount': 50,
                    'candidatesTokenCount': 12,
                    'cachedContentTokenCount': 20,
                    'thoughtsTokenCount': 5,
                },
            }

        lm = llm_runtime.LLMClient('gemini/gemini-2.5-flash', api_key='gk')
        with mock.patch.object(llm_runtime, '_http_post_json', fake_post):
            resp = lm(
                messages=[{'role': 'user', 'content': 'Go'}],
                tools=[{
                    'name': 'f1',
                    'description': 'F1',
                    'parameters': {'type': 'object', 'properties': {}},
                }],
            )
        assert 'models/gemini-2.5-flash:generateContent' in captured['url']
        assert len(resp.tool_calls) == 2
        assert resp.usage['prompt_tokens_details']['cached_tokens'] == 20
        assert resp.usage['completion_tokens_details']['reasoning_tokens'] == 5

    @pytest.mark.parametrize('status, body, exc_type', [
        (401, 'unauthorized', llm_runtime.LMAuthError),
        (402, 'credit balance too low', llm_runtime.LMBillingError),
        (404, 'model_not_found', llm_runtime.LMUnsupportedModelError),
        (429, 'rate limit exceeded', llm_runtime.LMRateLimitError),
        (503, 'service unavailable', llm_runtime.LMServerError),
        (400, 'invalid parameter', llm_runtime.LMInvalidRequestError),
    ])
    def test_http_error_classification(self, status, body, exc_type):
        err = llm_runtime._classify_http_error(status, body, 'openai/gpt-5')
        assert isinstance(err, exc_type)
