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
"""Tests for PandasTools diversity sampling."""

import sys
import types
from pathlib import Path
from unittest import mock

import pandas as pd
import pytest

# Bootstrap: mock timesketch_api_client.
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

from ghost_investigator.config import (  # noqa: E402
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
)
from ghost_investigator.tools.pandas_tools import (  # noqa: E402
    PandasTools,
)


def _make_config(sample_size: int = 10):
    """Build a minimal config for PandasTools."""
    return InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test',
        ),
        investigation=InvestigationConfig(
            sample_size=sample_size,
        ),
    )


class TestPickGroupingColumn:
    """Tests for _pick_grouping_column."""

    def test_prefers_moderate_cardinality(self):
        df = pd.DataFrame({
            'datetime': ['2024-01-01'] * 100,
            'low_card': ['A'] * 100,
            'good': (['X'] * 50) + (['Y'] * 50),
            'high_card': [str(i) for i in range(100)],
        })
        col = PandasTools._pick_grouping_column(df)
        assert col == 'good'

    def test_returns_none_for_single_value(self):
        df = pd.DataFrame({
            'datetime': ['2024-01-01'] * 10,
            'constant': ['A'] * 10,
        })
        col = PandasTools._pick_grouping_column(df)
        assert col is None

    def test_picks_best_among_multiple(self):
        df = pd.DataFrame({
            'datetime': range(100),
            'a': [i % 3 for i in range(100)],
            'b': [i % 8 for i in range(100)],
            'c': [i % 50 for i in range(100)],
        })
        col = PandasTools._pick_grouping_column(df)
        # b has 8 unique values — closest to ideal 8
        assert col == 'b'

    def test_skips_datetime_column(self):
        df = pd.DataFrame({
            'datetime': range(20),
            'cat': [i % 5 for i in range(20)],
        })
        col = PandasTools._pick_grouping_column(df)
        assert col == 'cat'


class TestDiversitySample:
    """Tests for _diversity_sample."""

    def test_small_df_returned_as_is(self):
        tools = PandasTools(_make_config(sample_size=20))
        df = pd.DataFrame({
            'a': [1, 2, 3],
            'b': ['x', 'y', 'z'],
        })
        result = tools._diversity_sample(df, 20)
        assert len(result) == 3

    def test_samples_from_each_group(self):
        tools = PandasTools(_make_config(sample_size=10))
        # 3 groups of 20 events each = 60 total
        df = pd.DataFrame({
            'event_type': (
                ['logon'] * 20
                + ['process'] * 20
                + ['file'] * 20
            ),
            'detail': range(60),
        })
        result = tools._diversity_sample(df, 10)
        assert len(result) <= 10
        # Must have samples from all 3 groups
        types_present = set(result['event_type'].unique())
        assert types_present == {'logon', 'process', 'file'}

    def test_caps_at_max_rows(self):
        tools = PandasTools(_make_config(sample_size=5))
        df = pd.DataFrame({
            'cat': [i % 10 for i in range(100)],
            'val': range(100),
        })
        result = tools._diversity_sample(df, 5)
        assert len(result) <= 5

    def test_no_grouping_column_falls_back_to_head(self):
        tools = PandasTools(_make_config(sample_size=5))
        df = pd.DataFrame({
            'datetime': range(20),
            'constant': ['A'] * 20,
        })
        result = tools._diversity_sample(df, 5)
        assert len(result) == 5


class TestFormatSampleEvents:
    """Integration test for _format_sample_events."""

    def test_diverse_output(self):
        tools = PandasTools(_make_config(sample_size=6))
        df = pd.DataFrame({
            'data_type': (
                ['windows:evtx:record'] * 30
                + ['windows:prefetch'] * 10
            ),
            'message': [
                'event {0:d}'.format(i) for i in range(40)
            ],
        })
        output = tools._format_sample_events(df)
        assert 'Sample events' in output
        # Both data types should appear in 6 samples
        assert 'evtx' in output
        assert 'prefetch' in output

    def test_respects_cell_length_limit(self):
        tools = PandasTools(_make_config(sample_size=3))
        df = pd.DataFrame({
            'message': ['x' * 500] * 5,
        })
        output = tools._format_sample_events(df)
        # Each cell should be truncated to 200 chars
        lines = output.strip().split('\n')
        for line in lines[1:]:  # skip header
            assert len(line) < 500
