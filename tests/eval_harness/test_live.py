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
"""Opt-in live-model eval (spends real API money).

Run with:
    GHOST_LIVE_EVALS=1 GHOST_LIVE_PROFILE=claude-sonnet-5-5 \\
        pytest -m live tests/eval_harness/test_live.py
"""

from __future__ import annotations

import os

import pytest

from evals import runner


pytestmark = [
    pytest.mark.live,
    pytest.mark.skipif(
        os.environ.get('GHOST_LIVE_EVALS') != '1',
        reason='live evals are opt-in (GHOST_LIVE_EVALS=1)',
    ),
]


def test_tiny_logon_live():
    """The smallest scenario must pass on the selected profile."""
    models = runner.load_models(runner.DEFAULT_MODELS_PATH)
    profile_name = os.environ.get('GHOST_LIVE_PROFILE', 'shipped-defaults')
    record = runner.run_once(
        'tiny_logon', profile_name, models['profiles'][profile_name],
        runner.build_judge_lm(models.get('judge')),
    )
    assert record['error'] is None, record['error']
    assert record['passed'], record['fail_reasons']
