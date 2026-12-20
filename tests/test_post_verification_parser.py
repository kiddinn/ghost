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
"""Unit tests for parse_post_verification_response."""

import pytest

from ghost_investigator.analyst_feedback import (
    PostVerificationDecision,
    parse_post_verification_response,
)


class TestAcceptVariants:

    @pytest.mark.parametrize('reply', [
        '', '   ', 'accept', 'a', 'ok', 'okay', 'YES',
        'PROCEED', '  Continue  ',
    ])
    def test_returns_accept(self, reply):
        decision = parse_post_verification_response(reply, 3)
        assert decision.kind == 'accept'
        assert decision.grounded_indices == []
        assert decision.extra_guidance == ''

    def test_unknown_text_falls_back_to_accept(self):
        decision = parse_post_verification_response(
            'maybe later', 3,
        )
        assert decision.kind == 'accept'


class TestOverride:

    def test_grounded_prefix_with_indices(self):
        decision = parse_post_verification_response(
            'grounded: 1, 3', 3,
        )
        assert decision.kind == 'override'
        assert decision.grounded_indices == [1, 3]

    def test_b_prefix_with_indices(self):
        decision = parse_post_verification_response('b: 2', 3)
        assert decision.kind == 'override'
        assert decision.grounded_indices == [2]

    def test_case_insensitive_prefix(self):
        decision = parse_post_verification_response(
            'GROUNDED: 1', 3,
        )
        assert decision.kind == 'override'
        assert decision.grounded_indices == [1]

    def test_indices_above_unresolved_count_dropped(self):
        decision = parse_post_verification_response(
            'grounded: 1, 5, 99', 3,
        )
        assert decision.kind == 'override'
        assert decision.grounded_indices == [1]

    def test_indices_below_one_dropped(self):
        decision = parse_post_verification_response(
            'grounded: 0, -1, 2', 3,
        )
        assert decision.kind == 'override'
        assert decision.grounded_indices == [2]

    def test_no_valid_indices_falls_back_to_accept(self):
        decision = parse_post_verification_response(
            'grounded: 99, 100', 3,
        )
        assert decision.kind == 'accept'

    def test_non_integer_tokens_skipped(self):
        decision = parse_post_verification_response(
            'grounded: one, 2, three', 3,
        )
        assert decision.kind == 'override'
        assert decision.grounded_indices == [2]


class TestMore:

    def test_more_prefix_carries_guidance(self):
        decision = parse_post_verification_response(
            'more: focus on PowerShell logs', 2,
        )
        assert decision.kind == 'more'
        assert decision.extra_guidance == (
            'focus on PowerShell logs'
        )

    def test_c_prefix_carries_guidance(self):
        decision = parse_post_verification_response(
            'c: try harder', 2,
        )
        assert decision.kind == 'more'
        assert decision.extra_guidance == 'try harder'

    def test_case_in_body_is_preserved(self):
        # The prefix match is case-insensitive but the body
        # casing must round-trip so analyst-supplied regex / IDs
        # pass through unchanged.
        decision = parse_post_verification_response(
            'more: Check THIS RegEx', 2,
        )
        assert decision.extra_guidance == (
            'Check THIS RegEx'
        )

    def test_empty_body_falls_back_to_accept(self):
        decision = parse_post_verification_response(
            'more:   ', 2,
        )
        assert decision.kind == 'accept'

    def test_default_dataclass_shape(self):
        decision = parse_post_verification_response('', 0)
        assert isinstance(
            decision, PostVerificationDecision,
        )
        assert decision.kind == 'accept'
