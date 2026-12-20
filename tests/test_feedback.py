# Copyright 2024 Google Inc. All rights reserved.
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
"""Tests for confidence calibration feedback."""

import json
import sys
import types
from pathlib import Path
from unittest import mock

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search'
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch'
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config'
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config
)

from ghost_investigator.paths import (  # noqa: E402
    feedback_path,
)


class TestFeedbackPath:
    """Tests for the feedback file path."""

    def test_returns_path_object(self):
        path = feedback_path()
        assert isinstance(path, Path)

    def test_ends_with_feedback_jsonl(self):
        path = feedback_path()
        assert path.name == 'feedback.jsonl'

    def test_parent_is_data_dir(self):
        path = feedback_path()
        assert 'ghost-investigator' in str(path)


class TestFeedbackRecordFormat:
    """Verify the JSONL record structure."""

    def test_record_has_required_fields(self, tmp_path):
        """Simulate what _collect_feedback writes."""
        record = {
            'timestamp': '2024-01-01T00:00:00+00:00',
            'sketch_id': 42,
            'question': 'Were there lateral movement?',
            'is_complete': True,
            'confidence': 0.85,
            'findings_count': 5,
            'iterations_used': 2,
            'user_rating': 'good',
        }
        path = tmp_path / 'feedback.jsonl'
        with open(path, 'a') as fh:
            fh.write(json.dumps(record))
            fh.write('\n')

        with open(path) as fh:
            loaded = json.loads(fh.readline())

        assert loaded['sketch_id'] == 42
        assert loaded['user_rating'] == 'good'
        assert loaded['confidence'] == 0.85
        assert 'timestamp' in loaded

    def test_multiple_records_appended(self, tmp_path):
        """Multiple feedback entries produce valid JSONL."""
        path = tmp_path / 'feedback.jsonl'
        for rating in ['good', 'partial', 'bad']:
            record = {
                'user_rating': rating,
                'sketch_id': 1,
            }
            with open(path, 'a') as fh:
                fh.write(json.dumps(record))
                fh.write('\n')

        with open(path) as fh:
            lines = fh.readlines()

        assert len(lines) == 3
        ratings = [
            json.loads(line)['user_rating']
            for line in lines
        ]
        assert ratings == ['good', 'partial', 'bad']
