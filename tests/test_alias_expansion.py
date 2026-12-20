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
"""Tests for alias_expansion."""

import sys
from pathlib import Path

import pytest

_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from ghost_investigator.backends.opensearch.aliases import (  # noqa: E402
    expand_aliases,
)
from ghost_investigator.sigs.common_models import (  # noqa: E402
    EntityRef,
)


def _ref(
    etype: str, canonical: str, aliases=None,
) -> EntityRef:
    return EntityRef(
        entity_type=etype,
        canonical=canonical,
        raw=canonical,
        aliases=list(aliases or []),
    )


class TestExpandAliases:

    def test_noop_when_no_aliases(self):
        q = 'user.name:"jdoe"'
        assert expand_aliases(
            q, [_ref('user', 'jdoe')],
        ) == q

    def test_noop_on_empty_query(self):
        assert expand_aliases('', [_ref('user', 'jdoe', ['CORP\\jdoe'])]) == ''

    def test_noop_on_empty_entities(self):
        assert expand_aliases('user:jdoe', []) == 'user:jdoe'

    def test_expands_quoted_value(self):
        result = expand_aliases(
            'user.name:"jdoe"',
            [_ref(
                'user', 'jdoe',
                aliases=[
                    'CORP\\jdoe',
                    'S-1-5-21-1-2-3-1104',
                ],
            )],
        )
        assert '"jdoe"' in result
        assert '"CORP\\\\jdoe"' in result
        assert '"S-1-5-21-1-2-3-1104"' in result
        assert ' OR ' in result

    def test_expands_bare_token(self):
        result = expand_aliases(
            'user:jdoe',
            [_ref(
                'user', 'jdoe', aliases=['CORP\\jdoe'],
            )],
        )
        assert '"jdoe"' in result
        assert 'CORP' in result
        assert '(' in result and ')' in result

    def test_does_not_match_substring(self):
        result = expand_aliases(
            'description:"jdoe_service_account"',
            [_ref(
                'user', 'jdoe', aliases=['CORP\\jdoe'],
            )],
        )
        assert result == (
            'description:"jdoe_service_account"'
        )

    def test_skips_when_alias_already_present(self):
        q = (
            'user.name:"jdoe" OR user.name:"CORP\\jdoe"'
        )
        assert expand_aliases(
            q,
            [_ref(
                'user', 'jdoe', aliases=['CORP\\jdoe'],
            )],
        ) == q

    def test_handles_multiple_entities(self):
        q = (
            'user.name:"alice" AND '
            'SourceAddress:"10.0.0.5"'
        )
        result = expand_aliases(
            q,
            [
                _ref(
                    'user', 'alice',
                    aliases=['CORP\\alice'],
                ),
                _ref(
                    'ip', '10.0.0.5',
                    aliases=['::ffff:10.0.0.5'],
                ),
            ],
        )
        assert 'CORP' in result
        assert '::ffff:10.0.0.5' in result

    def test_escapes_quotes_in_alias(self):
        result = expand_aliases(
            'val:"name"',
            [_ref(
                'user', 'name',
                aliases=['weird"alias'],
            )],
        )
        assert 'weird\\"alias' in result


if __name__ == '__main__':
    sys.exit(pytest.main([__file__, '-v']))
