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
"""Unit tests for the platform-expert plugin layer.

Covers the registry contract (register / lookup / clear / names),
the default scoring mixin in :class:`PlatformExpertBase` (keyword
hits + OR-grouped data-source weights), and the integration with
``platform_detection.detect_all_platforms``.

These tests use ``clear_registry`` to isolate the registry per
test; a ``restore_real_plugins`` fixture re-imports the three
built-in plugin modules after each test so later tests see the
production registry state.
"""

from __future__ import annotations

from types import SimpleNamespace

import pytest

from ghost_investigator.agents.experts import (
    PlatformExpert,
    PlatformExpertBase,
    all_experts,
    clear_registry,
    lookup,
    names,
    register,
    score_all,
)
from ghost_investigator.agents.experts import (
    registry as registry_module,
)
from ghost_investigator.platform_detection import (
    detect_all_platforms,
    detect_platform,
)


# ── fixtures ─────────────────────────────────────────────────


@pytest.fixture
def isolated_registry():
    """Save and restore the platform registry around each test.

    Snapshot the underlying ``_REGISTRY`` dict instead of
    reloading the plugin modules — reloading re-triggers
    ``AgentManager.register_agent`` which raises ``KeyError``
    when the agent NAME is already registered.
    """
    snapshot = dict(registry_module._REGISTRY)
    clear_registry()
    yield
    clear_registry()
    registry_module._REGISTRY.update(snapshot)


def _schema(*sources: str) -> SimpleNamespace:
    """Lightweight stand-in for ``SchemaSummary`` -- the scoring
    code only reads ``.data_sources``, so a SimpleNamespace is
    enough and avoids dragging in every required pydantic field.
    """
    return SimpleNamespace(data_sources=list(sources))


# ── registry contract ────────────────────────────────────────


class TestRegister:

    def test_decorator_registers_and_returns_class(
        self, isolated_registry,
    ):
        @register
        class FakeOS(PlatformExpertBase):
            name = 'fake'
            description = 'A fake OS plugin.'
            keywords = frozenset({'foo'})
            data_source_scores = []
            agent_class = None

        assert FakeOS is not None  # decorator returns the class
        assert names() == ['fake']
        plugin = lookup('fake')
        assert plugin is not None
        assert plugin.description == 'A fake OS plugin.'

    def test_decorator_rejects_unnamed_plugin(
        self, isolated_registry,
    ):
        with pytest.raises(ValueError, match='no .name'):
            @register
            class _NoName(PlatformExpertBase):
                keywords = frozenset()
                data_source_scores = []
                agent_class = None
                # name intentionally left as ''

    def test_re_register_overwrites_with_warning(
        self, isolated_registry, caplog,
    ):
        @register
        class V1(PlatformExpertBase):
            name = 'dup'
            description = 'first'
            keywords = frozenset()
            data_source_scores = []
            agent_class = None

        with caplog.at_level('WARNING'):
            @register
            class V2(PlatformExpertBase):
                name = 'dup'
                description = 'second'
                keywords = frozenset()
                data_source_scores = []
                agent_class = None

        assert lookup('dup').description == 'second'
        assert any(
            're-registered' in r.message for r in caplog.records
        )


class TestLookupAndAll:

    def test_lookup_missing_returns_none(self, isolated_registry):
        assert lookup('nothing') is None

    def test_all_and_names_sorted(self, isolated_registry):
        for n in ('charlie', 'alpha', 'bravo'):
            @register
            class _P(PlatformExpertBase):
                name = n
                keywords = frozenset()
                data_source_scores = []
                agent_class = None

        assert names() == ['alpha', 'bravo', 'charlie']
        assert [e.name for e in all_experts()] == [
            'alpha', 'bravo', 'charlie',
        ]

    def test_clear_registry_empties_state(
        self, isolated_registry,
    ):
        @register
        class _Tmp(PlatformExpertBase):
            name = 'tmp'
            keywords = frozenset()
            data_source_scores = []
            agent_class = None
        assert names() == ['tmp']
        clear_registry()
        assert names() == []


# ── default scoring mixin ────────────────────────────────────


class TestPlatformExpertBaseScoring:

    def test_word_keyword_hits_use_word_boundaries(
        self, isolated_registry,
    ):
        @register
        class P(PlatformExpertBase):
            name = 'p'
            keywords = frozenset({'cat'})
            data_source_scores = []
            agent_class = None

        # 'cat' as a word matches; 'category' must not.
        plugin = lookup('p')
        assert plugin.applies_to(
            'we saw a cat on the host', None,
        ) == 1
        assert plugin.applies_to(
            'this is a category boundary check', None,
        ) == 0

    def test_path_keywords_match_as_substring(
        self, isolated_registry,
    ):
        @register
        class P(PlatformExpertBase):
            name = 'p'
            keywords = frozenset({'/var/log/foo'})
            data_source_scores = []
            agent_class = None

        plugin = lookup('p')
        # Path keywords (leading / or ~) skip word boundaries
        # and use plain substring matching.
        assert plugin.applies_to(
            'check /var/log/foo for entries', None,
        ) == 1

    def test_or_group_dedup_for_data_sources(
        self, isolated_registry,
    ):
        @register
        class P(PlatformExpertBase):
            name = 'p'
            keywords = frozenset()
            data_source_scores = [
                (('alpha', 'beta'), 3),  # OR group: at most +3
                (('gamma',), 2),
            ]
            agent_class = None

        plugin = lookup('p')
        # Both 'alpha' and 'beta' present → still +3, not +6.
        score = plugin.applies_to(
            '', _schema('alpha-thing', 'beta-thing'),
        )
        assert score == 3
        # 'alpha' + 'gamma' → +3 + +2.
        score = plugin.applies_to(
            '', _schema('alpha-thing', 'gamma-thing'),
        )
        assert score == 5

    def test_case_insensitive_matching(
        self, isolated_registry,
    ):
        @register
        class P(PlatformExpertBase):
            name = 'p'
            keywords = frozenset({'foo'})
            data_source_scores = [(('bar',), 2)]
            agent_class = None

        plugin = lookup('p')
        assert plugin.applies_to(
            'Foo and BAR', _schema('BAR-source'),
        ) == 3  # 1 word + 2 OR-group

    def test_schema_none_skips_data_source_scoring(
        self, isolated_registry,
    ):
        @register
        class P(PlatformExpertBase):
            name = 'p'
            keywords = frozenset({'foo'})
            data_source_scores = [(('bar',), 5)]
            agent_class = None

        plugin = lookup('p')
        assert plugin.applies_to('foo and bar', None) == 1


# ── score_all helper ─────────────────────────────────────────


class TestScoreAll:

    def test_returns_score_per_registered_plugin(
        self, isolated_registry,
    ):
        @register
        class A(PlatformExpertBase):
            name = 'a'
            keywords = frozenset({'apple'})
            data_source_scores = []
            agent_class = None

        @register
        class B(PlatformExpertBase):
            name = 'b'
            keywords = frozenset({'banana'})
            data_source_scores = []
            agent_class = None

        scores = score_all(
            'i had an apple for breakfast', None,
        )
        assert scores == {'a': 1, 'b': 0}

    def test_buggy_applies_to_does_not_break_dispatch(
        self, isolated_registry, caplog,
    ):
        @register
        class Healthy(PlatformExpertBase):
            name = 'healthy'
            keywords = frozenset({'foo'})
            data_source_scores = []
            agent_class = None

        @register
        class Buggy(PlatformExpertBase):
            name = 'buggy'
            keywords = frozenset()
            data_source_scores = []
            agent_class = None

            def applies_to(self, q, s):
                raise RuntimeError('intentional')

        with caplog.at_level('WARNING'):
            scores = score_all('foo', None)
        assert scores == {'healthy': 1, 'buggy': 0}
        assert any(
            'buggy' in r.message and 'applies_to' in r.message
            for r in caplog.records
        )


# ── platform_detection integration ───────────────────────────


class TestDetectionDelegation:
    """End-to-end: detection delegates to whatever is registered."""

    def test_detect_picks_up_newly_registered_platform(
        self, isolated_registry,
    ):
        @register
        class ChromeOS(PlatformExpertBase):
            name = 'chromeos'
            keywords = frozenset({'chromeos', 'crostini'})
            data_source_scores = [(('cros:',), 3)]
            agent_class = None

        assert detect_all_platforms(
            'investigate chromeos crostini activity',
        ) == ['chromeos']
        assert detect_platform(
            'investigate chromeos crostini activity',
        ) == 'chromeos'

    def test_detect_returns_unknown_when_nothing_registered(
        self, isolated_registry,
    ):
        assert detect_all_platforms('any question') == []
        assert detect_platform('any question') == 'unknown'

    def test_multiple_platforms_sorted_by_score(
        self, isolated_registry,
    ):
        @register
        class LowSignal(PlatformExpertBase):
            name = 'low'
            keywords = frozenset({'foo'})
            data_source_scores = []
            agent_class = None

        @register
        class HighSignal(PlatformExpertBase):
            name = 'high'
            keywords = frozenset({'foo'})
            data_source_scores = [(('foo:',), 3)]
            agent_class = None

        # Both score on the keyword; HighSignal also gets the
        # data-source bump.
        ordered = detect_all_platforms(
            'foo', _schema('foo:source'),
        )
        assert ordered == ['high', 'low']


# ── Protocol conformance ─────────────────────────────────────


class TestProtocolConformance:
    """The built-in plugins satisfy the runtime-checkable Protocol."""

    @pytest.mark.parametrize(
        'plugin_name', ['windows', 'macos', 'linux'],
    )
    def test_builtin_plugin_satisfies_protocol(
        self, plugin_name,
    ):
        plugin = lookup(plugin_name)
        assert plugin is not None
        assert isinstance(plugin, PlatformExpert)
        # Sanity: each carries a populated keyword set and an
        # expert agent class.
        assert plugin.keywords
        assert plugin.agent_class is not None
