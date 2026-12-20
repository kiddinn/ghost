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
"""Tests for the centralized DSPy module factory."""

from unittest import mock

import pytest

from ghost_investigator.config import (
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
)
from ghost_investigator.llm_cache import (
    CACHE_MODE_OFF,
    CACHE_MODE_READWRITE,
    CachedModule,
    LLMResponseCache,
)
from ghost_investigator.module_factory import (
    ModuleFactory,
)


@pytest.fixture
def config():
    return InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test',
        ),
        investigation=InvestigationConfig(),
    )


@pytest.fixture
def factory(config):
    return ModuleFactory(config)


class TestModuleFactoryCreation:

    def test_factory_stores_config(self, config):
        factory = ModuleFactory(config)
        assert factory._config is config

    def test_cache_starts_empty(self, factory):
        assert factory._cache == {}


class TestModuleFactoryCaching:

    def test_same_instance_returned(self, factory):
        first = factory.should_ask_human
        second = factory.should_ask_human
        assert first is second

    def test_different_modules_are_distinct(self, factory):
        a = factory.should_ask_human
        b = factory.correlate_findings
        assert a is not b

    def test_cache_populated_on_access(self, factory):
        _ = factory.classify_attack
        assert 'classify_attack' in factory._cache

    def test_all_orchestrator_modules_cached(self, factory):
        _ = factory.should_ask_human
        _ = factory.correlate_findings
        _ = factory.detect_contradiction
        assert len(factory._cache) == 3

    def test_detect_contradiction_is_cached(self, factory):
        first = factory.detect_contradiction
        second = factory.detect_contradiction
        assert first is second


class TestModuleFactoryProperties:

    def test_orchestrator_modules_exist(self, factory):
        for name in (
            'should_ask_human',
            'correlate_findings',
            'detect_contradiction',
        ):
            assert hasattr(factory, name)

    def test_investigator_modules_exist(self, factory):
        for name in (
            'classify_attack',
            'decompose_question',
            'assess_completeness',
            'generate_followup',
        ):
            assert hasattr(factory, name)

    def test_other_modules_exist(self, factory):
        for name in (
            'compile_report',
            'craft_query',
            'classify_request',
            'answer_quickly',
            'explore_schema',
            'ask_windows_expert',
            'ask_macos_expert',
            'ask_linux_expert',
            'extract_learning',
            'extract_sketch_facts',
            'consult_case_knowledge',
            'plan_action',
        ):
            assert hasattr(factory, name)


class TestModuleFactoryGet:

    def test_get_known_module(self, factory):
        module = factory.get('should_ask_human')
        assert module is factory.should_ask_human

    def test_get_unknown_raises(self, factory):
        with pytest.raises(AttributeError, match='Unknown'):
            factory.get('nonexistent_module')

    def test_get_returns_cached(self, factory):
        first = factory.get('craft_query')
        second = factory.get('craft_query')
        assert first is second


class TestModuleFactoryCacheIntegration:

    def test_off_mode_skips_wrapper(self, config, tmp_path):
        cache = LLMResponseCache(
            db_path=tmp_path / 'c.db', ttl_seconds=60,
        )
        try:
            factory = ModuleFactory(
                config,
                llm_cache=cache,
                cache_mode=CACHE_MODE_OFF,
            )
            module = factory.craft_query
            assert not isinstance(module, CachedModule)
        finally:
            cache.close()

    def test_readwrite_wraps_modules(
        self, config, tmp_path,
    ):
        cache = LLMResponseCache(
            db_path=tmp_path / 'c.db', ttl_seconds=60,
        )
        try:
            factory = ModuleFactory(
                config,
                llm_cache=cache,
                cache_mode=CACHE_MODE_READWRITE,
            )
            module = factory.craft_query
            assert isinstance(module, CachedModule)
        finally:
            cache.close()

    def test_set_cache_audit_attaches_logger(
        self, config, tmp_path,
    ):
        cache = LLMResponseCache(
            db_path=tmp_path / 'c.db', ttl_seconds=60,
        )
        try:
            factory = ModuleFactory(
                config,
                llm_cache=cache,
                cache_mode=CACHE_MODE_READWRITE,
            )
            sentinel = mock.Mock()
            factory.set_cache_audit(sentinel)
            assert cache._audit is sentinel
        finally:
            cache.close()

    def test_set_cache_audit_noop_without_cache(
        self, config,
    ):
        factory = ModuleFactory(config)
        factory.set_cache_audit(mock.Mock())
