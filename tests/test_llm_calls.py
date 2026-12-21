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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Tests for opt-in LLM call capture."""

import json
import threading

import pytest

from ghost_investigator import llm_calls
from ghost_investigator import llm_runtime
from ghost_investigator import usage

_MODEL = 'anthropic/claude-haiku-5-5'


def _entry(text='hello'):
    return {
        'model': _MODEL, 'timestamp': '2026-11-29T10:00:00',
        'uuid': 'u1', 'prompt': None,
        'messages': [{'role': 'user', 'content': text}],
        'outputs': ['[[ ## answer ## ]]\nok'],
        'usage': {'prompt_tokens': 10, 'completion_tokens': 2},
        'cost': 0.0001,
        'kwargs': {'temperature': 0.0, 'api_key': 'sk-secret',
                   'max_tokens': 100, 'aws_secret_access_key': 'x'},
        'request': object(),
    }


def _rows(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


@pytest.fixture(name='lm')
def fixture_lm():
    return usage.UsageRecordingLM(_MODEL)


def test_nothing_written_without_recording(lm, tmp_path):
    lm.update_history(_entry())
    assert not llm_calls.active()
    assert not list(tmp_path.iterdir())


def test_records_signature_node_and_content(lm, tmp_path):
    path = tmp_path / 'calls.jsonl'
    with llm_calls.recording(path):
        with usage.node_scope('iteration_step'):
            with usage.module_call('craft_query'):
                lm.update_history(_entry('<untrusted>evt</untrusted>'))
        lm.update_history(_entry())
    rows = _rows(path)
    assert [r['signature'] for r in rows] == ['craft_query', 'unscoped']
    assert rows[0]['node'] == 'iteration_step'
    assert rows[0]['messages'][0]['content'] == '<untrusted>evt</untrusted>'
    assert rows[0]['usage']['prompt_tokens'] == 10
    assert rows[0]['kwargs'] == {'temperature': 0.0, 'max_tokens': 100}
    assert 'request' not in rows[0]
    assert 'sk-secret' not in path.read_text()


def test_directory_path_and_close(lm, tmp_path):
    with llm_calls.recording(tmp_path / 'run'):
        lm.update_history(_entry())
    assert len(_rows(tmp_path / 'run' / 'llm_calls.jsonl')) == 1
    assert not llm_calls.active()


def test_none_path_is_noop(lm):
    with llm_calls.recording(None):
        assert not llm_calls.active()
        lm.update_history(_entry())


def test_nested_recording_rejected(tmp_path):
    with llm_calls.recording(tmp_path / 'a.jsonl'):
        with pytest.raises(RuntimeError):
            with llm_calls.recording(tmp_path / 'b.jsonl'):
                pass
        assert llm_calls.active()
    assert not llm_calls.active()


def test_closed_after_exception(tmp_path):
    with pytest.raises(ValueError):
        with llm_calls.recording(tmp_path / 'a.jsonl'):
            raise ValueError('boom')
    assert not llm_calls.active()


def test_worker_thread_calls_are_kept(lm, tmp_path):
    path = tmp_path / 'calls.jsonl'
    with llm_calls.recording(path):
        workers = [
            threading.Thread(target=lm.update_history, args=(_entry(),))
            for _ in range(8)
        ]
        for worker in workers:
            worker.start()
        for worker in workers:
            worker.join()
    assert len(_rows(path)) == 8


def test_call_latency_measured(lm, tmp_path, monkeypatch):
    def fake_call(self, prompt=None, **kwargs):
        del prompt, kwargs
        self.update_history(_entry())
        return ['ok']

    monkeypatch.setattr(llm_runtime.LLMClient, '__call__', fake_call)
    path = tmp_path / 'calls.jsonl'
    with llm_calls.recording(path):
        assert lm('hi') == ['ok']
    (row,) = _rows(path)
    assert row['latency_seconds'] >= 0


def test_unserialisable_values_fall_back(lm, tmp_path):
    class Usage:  # pylint: disable=too-few-public-methods
        def __init__(self):
            self.prompt_tokens = 3

    entry = _entry()
    entry['usage'] = Usage()
    path = tmp_path / 'calls.jsonl'
    with llm_calls.recording(path):
        lm.update_history(entry)
    assert _rows(path)[0]['usage'] == {'prompt_tokens': 3}
