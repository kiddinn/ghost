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
"""Unit tests for the analyst_feedback module."""

from unittest import mock

import pytest

from ghost_investigator.analyst_feedback import (
    ask_human,
    build_guidance_summary,
    consult_analyst,
    should_ask_human,
)


# -----------------------------------------------------------------
# Helpers
# -----------------------------------------------------------------


def _make_config():
    from ghost_investigator.config import (
        InvestigationConfig,
        InvestigatorConfig,
        ModelConfig,
    )
    return InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test-model',
        ),
        investigation=InvestigationConfig(),
    )


# -----------------------------------------------------------------
# build_guidance_summary
# -----------------------------------------------------------------


class TestBuildGuidanceSummary:

    def test_empty_records(self):
        assert build_guidance_summary([]) == ''

    def test_single_record_with_question(self):
        records = [{
            'decision_point': 'post_decomposition',
            'question': 'Focus on lateral movement?',
            'response': 'Yes, check RDP logs.',
        }]
        result = build_guidance_summary(records)
        assert 'post_decomposition' in result
        assert 'RDP logs' in result
        assert 'asked:' in result

    def test_record_without_question(self):
        records = [{
            'decision_point': 'post_finding',
            'response': 'Look at admin account.',
        }]
        result = build_guidance_summary(records)
        assert 'post_finding' in result
        assert 'admin account' in result

    def test_skips_empty_responses(self):
        records = [
            {'decision_point': 'x', 'response': ''},
            {'decision_point': 'y', 'response': 'check auth'},
        ]
        result = build_guidance_summary(records)
        assert 'x' not in result
        assert 'check auth' in result

    def test_multiple_records(self):
        records = [
            {
                'decision_point': 'a',
                'question': 'Q1?',
                'response': 'R1',
            },
            {
                'decision_point': 'b',
                'question': 'Q2?',
                'response': 'R2',
            },
        ]
        result = build_guidance_summary(records)
        assert 'R1' in result
        assert 'R2' in result
        lines = result.strip().split('\n')
        assert len(lines) == 2

    def test_none_response_skipped(self):
        records = [{'decision_point': 'x', 'response': None}]
        assert build_guidance_summary(records) == ''


# -----------------------------------------------------------------
# should_ask_human
# -----------------------------------------------------------------


class TestShouldAskHuman:

    def test_no_callback_returns_false(self):
        result = should_ask_human(
            'post_decomposition', 'situation',
            None, mock.MagicMock(), _make_config(),
        )
        assert result == (False, '', [])

    def test_gate_says_yes(self):
        module = mock.MagicMock()
        module.return_value = mock.MagicMock(
            should_ask=True,
            question_for_analyst='Should we pivot?',
            options=['yes', 'no'],
        )
        callback = mock.MagicMock()
        result = should_ask_human(
            'post_finding', 'situation',
            callback, module, _make_config(),
        )
        assert result[0] is True
        assert 'pivot' in result[1]
        assert result[2] == ['yes', 'no']

    def test_gate_says_no(self):
        module = mock.MagicMock()
        module.return_value = mock.MagicMock(
            should_ask=False,
            question_for_analyst='',
            options=[],
        )
        callback = mock.MagicMock()
        result = should_ask_human(
            'post_finding', 'situation',
            callback, module, _make_config(),
        )
        assert result[0] is False

    def test_module_error_returns_false(self):
        module = mock.MagicMock(
            side_effect=RuntimeError('fail'),
        )
        callback = mock.MagicMock()
        result = should_ask_human(
            'post_finding', 'situation',
            callback, module, _make_config(),
        )
        assert result == (False, '', [])

    def test_strips_question_whitespace(self):
        module = mock.MagicMock()
        module.return_value = mock.MagicMock(
            should_ask=True,
            question_for_analyst='  padded  ',
            options=None,
        )
        callback = mock.MagicMock()
        _, question, opts = should_ask_human(
            'x', 'y', callback, module, _make_config(),
        )
        assert question == 'padded'
        assert opts == []


# -----------------------------------------------------------------
# ask_human
# -----------------------------------------------------------------


class TestAskHuman:

    def test_no_callback(self):
        guidance = []
        response, summary = ask_human(
            guidance, 'post_finding', 'question?',
            None, None,
        )
        assert response == ''
        assert summary == ''
        assert guidance == []

    def test_successful_response(self):
        guidance = []
        callback = mock.MagicMock(
            return_value='Check admin logs',
        )
        response, summary = ask_human(
            guidance, 'post_decomposition',
            'Should we focus?', ['yes', 'no'],
            callback,
        )
        assert response == 'Check admin logs'
        assert len(guidance) == 1
        assert guidance[0]['response'] == 'Check admin logs'
        assert 'Check admin logs' in summary

    def test_callback_raises(self):
        guidance = []
        callback = mock.MagicMock(
            side_effect=TimeoutError('timed out'),
        )
        response, summary = ask_human(
            guidance, 'post_finding', 'question?',
            None, callback,
        )
        assert response == ''
        assert len(guidance) == 1
        assert 'error' in guidance[0]

    def test_audit_and_notify_called(self):
        guidance = []
        callback = mock.MagicMock(return_value='yes')
        audit_fn = mock.MagicMock()
        notify_fn = mock.MagicMock()
        ask_human(
            guidance, 'post_finding', 'question?',
            None, callback,
            audit_fn=audit_fn, notify_fn=notify_fn,
        )
        audit_fn.assert_called_once()
        notify_fn.assert_called_once()

    def test_empty_response_recorded(self):
        guidance = []
        callback = mock.MagicMock(return_value='')
        response, _ = ask_human(
            guidance, 'x', 'q?', None, callback,
        )
        assert response == ''
        assert guidance[0]['response'] == ''

    def test_none_return_becomes_empty(self):
        guidance = []
        callback = mock.MagicMock(return_value=None)
        response, _ = ask_human(
            guidance, 'x', 'q?', None, callback,
        )
        assert response == ''


# -----------------------------------------------------------------
# consult_analyst (integration of gate + ask)
# -----------------------------------------------------------------


class TestConsultAnalyst:

    def test_no_callback(self):
        guidance = []
        response, summary = consult_analyst(
            guidance, 'post_finding', 'situation',
            None, mock.MagicMock(), _make_config(),
        )
        assert response == ''

    def test_gate_says_no(self):
        module = mock.MagicMock()
        module.return_value = mock.MagicMock(
            should_ask=False,
            question_for_analyst='',
            options=[],
        )
        guidance = []
        callback = mock.MagicMock()
        response, _ = consult_analyst(
            guidance, 'post_finding', 'situation',
            callback, module, _make_config(),
        )
        assert response == ''
        callback.assert_not_called()

    def test_gate_says_yes_and_analyst_responds(self):
        module = mock.MagicMock()
        module.return_value = mock.MagicMock(
            should_ask=True,
            question_for_analyst='Investigate admin?',
            options=['yes', 'no'],
        )
        callback = mock.MagicMock(
            return_value='Yes, focus on admin',
        )
        guidance = []
        response, summary = consult_analyst(
            guidance, 'post_decomposition', 'situation',
            callback, module, _make_config(),
        )
        assert response == 'Yes, focus on admin'
        assert len(guidance) == 1
        assert 'focus on admin' in summary
