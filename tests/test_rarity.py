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
"""Tests for the rarity / stacking primitive (Step 3).

``PandasTools.get_rare_values`` (the long-tail primitive) and its
surfacing in ``summarize_results`` so outliers reach reasoning
where the top-N view hides them.
"""

import pandas as pd

from ghost_investigator.config import (
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
)
from ghost_investigator.sigs.common_models import QueryType
from ghost_investigator.sigs.query import QuerySpec
from ghost_investigator.tools.pandas_tools import PandasTools


def _tools():
    return PandasTools(
        InvestigatorConfig(
            default_model=ModelConfig(
                provider='openai', model='t',
            ),
            investigation=InvestigationConfig(),
        )
    )


def _search_summary(df):
    spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string='*',
        return_fields=['message'],
        rationale='t',
    )
    return _tools().summarize_results(df, spec)


class TestGetRareValues:
    def test_singletons_rarest_first(self):
        df = pd.DataFrame({
            'host': ['a', 'a', 'a', 'b', 'b', 'c'],
        })
        # c=1 is the only singleton.
        assert _tools().get_rare_values(df, 'host') == [('c', 1)]

    def test_max_count_threshold(self):
        df = pd.DataFrame({
            'host': ['a', 'a', 'a', 'b', 'b', 'c'],
        })
        out = _tools().get_rare_values(
            df, 'host', max_count=2,
        )
        # c=1, b=2 -> ascending by count.
        assert out == [('c', 1), ('b', 2)]

    def test_absent_field(self):
        out = _tools().get_rare_values(
            pd.DataFrame({'x': [1]}), 'missing',
        )
        assert out == []

    def test_top_n_cap(self):
        df = pd.DataFrame({
            'h': [str(i) for i in range(20)],
        })
        out = _tools().get_rare_values(
            df, 'h', max_count=1, top_n=5,
        )
        assert len(out) == 5


class TestRareValueSurfacing:
    def test_lone_outlier_surfaces(self):
        df = pd.DataFrame({
            'process': ['explorer.exe'] * 11 + ['evil.exe'],
            'message': ['m'] * 12,
        })
        out = _search_summary(df)
        assert 'Rare values' in out
        assert 'evil.exe' in out

    def test_binary_field_with_outlier_surfaces(self):
        # nunique == 2 must NOT be skipped.
        df = pd.DataFrame({
            'signed': ['yes'] * 11 + ['no'] * 1,
            'message': ['m'] * 12,
        })
        out = _search_summary(df)
        assert 'Rare values' in out
        assert "'no'" in out

    def test_all_unique_id_field_skipped(self):
        # uid is all-unique (singletons dominate) -> skipped;
        # message is constant -> skipped; no rare section emitted.
        df = pd.DataFrame({
            'uid': [str(i) for i in range(10)],
            'message': ['m'] * 10,
        })
        out = _search_summary(df)
        assert 'Rare values' not in out

    def test_all_same_field_skipped(self):
        df = pd.DataFrame({
            'const': ['x'] * 10,
            'message': ['m'] * 10,
        })
        out = _search_summary(df)
        assert 'Rare values' not in out

    def test_no_singletons_no_section(self):
        df = pd.DataFrame({
            'host': ['a'] * 5 + ['b'] * 5,
            'message': ['m'] * 10,
        })
        out = _search_summary(df)
        assert 'Rare values' not in out
