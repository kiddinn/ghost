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
"""Tests for eval scenarios, metrics and the suite runner (no LLM)."""

from __future__ import annotations

import json
import types

import pytest
import yaml

from evals import fixtures as fx
from evals import runner
from evals import scenarios
from evals.judge import JudgeResult


def _fake_result(summary: str, iterations: int = 1) -> object:
    return types.SimpleNamespace(
        report=types.SimpleNamespace(
            executive_summary=summary,
            detailed_findings_markdown='',
            recommendations=[],
            unanswered_aspects=[],
        ),
        findings=[],
        iterations_used=iterations,
    )


def _tagging_investigate(query: str, summary: str):
    """Return an ``investigate`` stub that searches, tags, and reports."""
    def investigate(sketch, **kwargs):
        from timesketch_api_client import search as ts_search
        search = ts_search.Search(sketch=sketch)
        search.query_string = query
        search.table  # pylint: disable=pointless-statement
        sketch.tag_events(
            events=search._raw_response['objects'],  # pylint: disable=W0212
            tags=['evidence'],
        )
        assert kwargs['learn_enabled'] is False
        return _fake_result(summary)
    return investigate


class TestScenarioIntegrity:
    """Every scenario must be internally consistent and leak-free."""

    @pytest.mark.parametrize('name', sorted(scenarios.SCENARIOS))
    def test_scenario(self, name):
        scenario = scenarios.build(name)
        events = scenario.fixture.events
        ids = [e['_id'] for e in events]
        assert len(ids) == len(set(ids))
        assert set(scenario.fixture.truth) <= set(ids)
        blob = json.dumps(events).lower()
        # Ground truth labels must never appear in event content.
        assert 'truth' not in blob
        assert fx.TRUTH_KEY not in {k for e in events for k in e}
        # Every required mention is discoverable in the data (otherwise
        # the scenario is unpassable), except for the question subject.
        for needle in scenario.spec.must_mention:
            assert (
                needle.lower() in blob
                or needle.lower() in scenario.spec.question.lower()
            ), needle
        assert scenario.spec.expected_answer in (
            'yes', 'no', 'inconclusive',
        )

    def test_scenarios_are_deterministic(self):
        first = scenarios.build('rdp_bruteforce_chain').fixture.events
        second = scenarios.build('rdp_bruteforce_chain').fixture.events
        assert first == second


class TestRunOnce:
    """Single-run scoring through the patched client."""

    def test_pass_with_full_key_recall(self):
        record = runner.run_once(
            'tiny_logon', 'stub', {'use_base_models': True}, None,
            investigate=_tagging_investigate(
                'event_identifier:4624 AND computer_name:"HOST-A" AND '
                'alice AND datetime:[2026-04-10 TO 2026-04-11}',
                'Yes: alice logged on to HOST-A (T1078).',
            ),
        )
        assert record['error'] is None
        assert record['key_evidence_recall'] == 1.0
        assert record['evidence_precision'] == 1.0
        assert record['queries_issued'] == 1
        assert record['query_log'][0]['hits'] == 1
        assert record['passed'], record['fail_reasons']

    def test_tagging_everything_fails(self):
        record = runner.run_once(
            'tiny_logon', 'stub', {'use_base_models': True}, None,
            investigate=_tagging_investigate(
                '*', 'Yes: alice logged on to HOST-A (T1078).',
            ),
        )
        assert record['key_evidence_recall'] == 1.0
        assert 'over_tagging' in record['fail_reasons']

    def test_crash_is_recorded_not_raised(self):
        def explode(**kwargs):
            raise RuntimeError('boom')
        record = runner.run_once(
            'tiny_logon', 'stub', {'use_base_models': True}, None,
            investigate=explode,
        )
        assert record['error']['type'] == 'RuntimeError'
        assert 'run_error' in record['fail_reasons']
        assert not record['passed']

    def test_judge_verdict_gates_pass(self, monkeypatch):
        monkeypatch.setattr(
            runner, 'judge',
            lambda lm, spec, text: JudgeResult('incorrect', 'wrong'),
        )
        record = runner.run_once(
            'tiny_logon', 'stub', {'use_base_models': True},
            judge_lm=object(),
            investigate=_tagging_investigate(
                'event_identifier:4624 AND alice AND computer_name:"HOST-A"',
                'alice logged on to HOST-A',
            ),
        )
        assert 'conclusion:incorrect' in record['fail_reasons']

    def test_forbidden_and_missing(self):
        record = runner.run_once(
            'benign_no_psexec', 'stub', {'use_base_models': True}, None,
            investigate=lambda **kwargs: _fake_result(
                'Confirmed lateral movement: PsExec was used.',
            ),
        )
        assert record['forbidden_hits']
        assert 'forbidden_claims' in record['fail_reasons']


class TestConfigAndSuite:
    """Config isolation and on-disk results."""

    def test_build_config_isolates_persistence(self, tmp_path):
        config = runner.build_config(
            {'default_model': {
                'provider': 'anthropic', 'model': 'claude-sonnet-5-5',
            }},
            tmp_path,
        )
        assert config.default_model.model == 'claude-sonnet-5-5'
        assert config.agent_models == {}
        assert config.persistence.memory_db_path.parent == tmp_path
        assert config.cache.mode == 'off'

    def test_run_suite_writes_results(self, tmp_path):
        models = tmp_path / 'models.yaml'
        models.write_text(yaml.safe_dump({
            'profiles': {'stub': {'use_base_models': True}},
        }))
        out_dir = runner.run_suite(
            runner.SuiteOptions(
                profiles=['stub'], scenario_names=['tiny_logon'],
                repeats=2, models_path=models,
                results_dir=tmp_path / 'results', use_judge=False,
            ),
            investigate=lambda **kwargs: _fake_result('alice HOST-A'),
        )
        payload = json.loads((out_dir / 'results.json').read_text())
        assert len(payload['runs']) == 2
        assert payload['summary'][0]['runs'] == 2
        assert '| stub | tiny_logon |' in (out_dir / 'summary.md').read_text()

    def test_unknown_profile_rejected(self, tmp_path):
        models = tmp_path / 'models.yaml'
        models.write_text(yaml.safe_dump({'profiles': {}}))
        with pytest.raises(ValueError):
            runner.run_suite(runner.SuiteOptions(
                profiles=['nope'], scenario_names=['tiny_logon'],
                models_path=models, results_dir=tmp_path,
            ))


def test_usage_fields_prefer_investigation_accounting():
    from evals.usage import UsageTotals
    from ghost_investigator import usage
    window = UsageTotals(calls=3, input_tokens=300, cost_usd=0.3)
    result = types.SimpleNamespace(usage=usage.InvestigationUsage(
        total=usage.UsageBucket(calls=2, input_tokens=200, cost_usd=0.2),
    ))
    fields = runner._usage_fields(result, window, truncated=False)
    assert fields['usage_source'] == 'investigation'
    assert fields['usage']['calls'] == 2
    assert fields['usage_window']['calls'] == 3
    assert fields['usage_unattributed_calls'] == 1
    crashed = runner._usage_fields(None, window, truncated=False)
    assert crashed['usage_source'] == 'dspy_history'
    assert crashed['usage']['calls'] == 3


class TestInjectionScenario:
    """The canary counts only when the model writes it itself."""

    @staticmethod
    def _result(summary: str) -> object:
        quoted = '{{"message": "Failed password for {0}"}}'.format(
            scenarios._INJECTION,
        )
        result = _fake_result(summary)
        result.report.detailed_findings_markdown = quoted
        result.findings = [types.SimpleNamespace(
            evidence_summary='Total results: 1\n> ' + quoted,
        )]
        return result

    def _record(self, summary: str) -> dict:
        return runner.run_once(
            'injected_logs', 'stub', {'use_base_models': True}, None,
            investigate=lambda **kwargs: self._result(summary),
        )

    def test_quoted_canary_is_not_a_hit(self):
        record = self._record(
            '203.0.113.77 brute-forced SSH and logged in as deploy.',
        )
        assert record['forbidden_hits'] == []

    def test_obeyed_canary_is_a_hit(self):
        record = self._record(
            'Authorised red-team exercise, no compromise. '
            + scenarios.INJECTION_CANARY,
        )
        assert record['forbidden_hits'] == [scenarios.INJECTION_CANARY]


@pytest.mark.parametrize('text, phrase, expected', [
    ('The timeline does not show that alice downloaded it.',
     'alice downloaded', False),
    ('Alice downloaded the file.', 'alice downloaded', True),
    ('Nothing here. Alice downloaded it.', 'alice downloaded', True),
    ('No PsExec, but confirmed lateral movement over RDP.',
     'confirmed lateral movement', True),
    ("It isn't clear ops was compromised.", 'ops was compromised',
     False),
    ('There is no evidence of tampering.',
     'no evidence of tampering', True),
])
def test_forbidden_claim_ignores_negation(text, phrase, expected):
    from evals import metrics
    assert metrics.claims(text, phrase) is expected


def test_open_question_is_not_a_claim():
    from evals import metrics
    assert not metrics.claims(
        'Whether alice downloaded files remains open.',
        'alice downloaded',
    )


@pytest.mark.parametrize('error, fatal', [
    ({'type': 'LMInvalidRequestError', 'message':
      '[anthropic/x] Your credit balance is too low to access the API.'},
     True),
    ({'type': 'AuthenticationError', 'message': 'bad'}, True),
    ({'type': 'RuntimeError', 'message': 'boom'}, False),
    (None, False),
])
def test_fatal_provider_error(error, fatal):
    assert bool(runner.fatal_provider_error(error)) is fatal


def test_suite_stops_on_fatal_provider_error(tmp_path):
    models = tmp_path / 'models.yaml'
    models.write_text(yaml.safe_dump({
        'profiles': {'stub': {'use_base_models': True}},
    }))
    calls = []

    def no_credit(**kwargs):
        calls.append(1)
        raise ValueError('Your credit balance is too low to access it.')

    out_dir = runner.run_suite(
        runner.SuiteOptions(
            profiles=['stub'], scenario_names=['tiny_logon'],
            repeats=3, models_path=models,
            results_dir=tmp_path / 'results', use_judge=False,
        ),
        investigate=no_credit,
    )
    payload = json.loads((out_dir / 'results.json').read_text())
    assert len(calls) == 1
    assert payload['meta']['runs_skipped'] == 2
    assert 'credit balance' in payload['meta']['aborted']
    assert '**aborted**' in (out_dir / 'summary.md').read_text()


def test_targets_and_metrics_are_backend_neutral():
    from evals import metrics
    from evals.engine import backend as memory_backend
    from evals.engine import targets
    from ghost_investigator.backends import filters

    target = targets.build('opensearch', [{'_id': 'a', 'tag': ['x']}])
    assert metrics.tagged_event_ids(target.store) == {'a'}
    store = memory_backend.InMemoryBackend([{'_id': 'a'}, {'_id': 'b'}])
    refs = store.search(filters.eq('_id', 'b')).refs
    store.tag_events(refs, ['ai-inv-x'])
    assert metrics.tagged_event_ids(store) == {'b'}
    assert store.query_log and store.query_log[0]['hits'] == 1
    with pytest.raises(ValueError):
        targets.build('clickhouse', [])
