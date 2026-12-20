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
"""Unit tests for configurable parameters (Phase 8)."""

from pathlib import Path

import pytest
import yaml

from ghost_investigator.config import (
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
    PersistenceConfig,
    VerifierConfig,
    load_config,
)


# -----------------------------------------------------------------
# InvestigationConfig defaults
# -----------------------------------------------------------------


class TestInvestigationConfigDefaults:

    def test_original_defaults_unchanged(self):
        cfg = InvestigationConfig()
        assert cfg.max_iterations == 8
        assert cfg.sample_size == 10
        assert cfg.max_sub_questions == 6
        assert cfg.max_followup_questions == 3
        assert cfg.completeness_confidence_threshold == 0.7

    def test_new_defaults(self):
        cfg = InvestigationConfig()
        assert cfg.skip_keyword_overlap == 0.5
        assert cfg.dedup_threshold_high == 0.6
        assert cfg.fast_path_threshold == 100
        assert cfg.max_findings_for_llm == 24
        assert cfg.max_entities_for_followup == 25

    def test_api_rate_limiting_defaults(self):
        cfg = InvestigationConfig()
        assert cfg.event_batch_size == 500
        assert cfg.results_limit == 10_000
        assert cfg.search_depth == 4
        assert cfg.api_retry_backoff_base == 1.0
        assert cfg.api_max_retries == 3

    def test_overrides(self):
        cfg = InvestigationConfig(
            skip_keyword_overlap=0.3,
            dedup_threshold_high=0.8,
            fast_path_threshold=50,
            api_max_retries=5,
        )
        assert cfg.skip_keyword_overlap == 0.3
        assert cfg.dedup_threshold_high == 0.8
        assert cfg.fast_path_threshold == 50
        assert cfg.api_max_retries == 5


# -----------------------------------------------------------------
# InvestigatorConfig construction
# -----------------------------------------------------------------


class TestInvestigatorConfig:

    def test_minimal_construction(self):
        cfg = InvestigatorConfig(
            default_model=ModelConfig(
                provider='openai',
                model='gpt-4',
            ),
            investigation=InvestigationConfig(),
        )
        assert cfg.default_model.model == 'gpt-4'
        assert cfg.investigation.max_iterations == 8
        assert cfg.investigation.api_max_retries == 3

    def test_custom_investigation_config(self):
        cfg = InvestigatorConfig(
            default_model=ModelConfig(
                provider='anthropic',
                model='claude-3',
            ),
            investigation=InvestigationConfig(
                max_iterations=4,
                results_limit=5000,
                search_depth=2,
            ),
        )
        assert cfg.investigation.max_iterations == 4
        assert cfg.investigation.results_limit == 5000
        assert cfg.investigation.search_depth == 2


# -----------------------------------------------------------------
# PersistenceConfig + YAML round-trip
# -----------------------------------------------------------------


class TestPersistenceConfig:

    def test_defaults_are_none(self):
        pc = PersistenceConfig()
        assert pc.memory_db_path is None
        assert pc.sketch_context_db_path is None
        assert pc.session_cache_path is None

    def test_investigator_config_default_persistence(self):
        cfg = InvestigatorConfig(
            default_model=ModelConfig(
                provider='openai', model='gpt-4',
            ),
            investigation=InvestigationConfig(),
        )
        assert isinstance(
            cfg.persistence, PersistenceConfig
        )
        assert cfg.persistence.memory_db_path is None

    def test_yaml_loads_persistence_block(self, tmp_path):
        config_path = tmp_path / 'cfg.yaml'
        memory_db = tmp_path / 'mem.db'
        sketch_dir = tmp_path / 'sketches'
        cache_dir = tmp_path / 'cache'
        config_path.write_text(yaml.safe_dump({
            'default_model': {
                'provider': 'openai',
                'model': 'gpt-4',
                'api_key_env': 'OPENAI_API_KEY',
            },
            'persistence': {
                'memory_db_path': str(memory_db),
                'sketch_context_db_path': str(
                    sketch_dir
                ),
                'session_cache_path': str(cache_dir),
            },
        }))
        cfg = load_config(str(config_path))
        assert cfg.persistence.memory_db_path == memory_db
        assert (
            cfg.persistence.sketch_context_db_path
            == sketch_dir
        )
        assert (
            cfg.persistence.session_cache_path
            == cache_dir
        )

    def test_yaml_omits_persistence_block(self, tmp_path):
        config_path = tmp_path / 'cfg.yaml'
        config_path.write_text(yaml.safe_dump({
            'default_model': {
                'provider': 'openai',
                'model': 'gpt-4',
                'api_key_env': 'OPENAI_API_KEY',
            },
        }))
        cfg = load_config(str(config_path))
        assert cfg.persistence.memory_db_path is None
        assert (
            cfg.persistence.sketch_context_db_path is None
        )
        assert cfg.persistence.session_cache_path is None

    def test_yaml_partial_persistence_block(self, tmp_path):
        config_path = tmp_path / 'cfg.yaml'
        memory_db = tmp_path / 'mem.db'
        config_path.write_text(yaml.safe_dump({
            'default_model': {
                'provider': 'openai',
                'model': 'gpt-4',
                'api_key_env': 'OPENAI_API_KEY',
            },
            'persistence': {
                'memory_db_path': str(memory_db),
            },
        }))
        cfg = load_config(str(config_path))
        assert cfg.persistence.memory_db_path == memory_db
        assert (
            cfg.persistence.sketch_context_db_path is None
        )
        assert cfg.persistence.session_cache_path is None


# -----------------------------------------------------------------
# VerifierConfig
# -----------------------------------------------------------------


class TestVerifierConfig:

    def test_defaults(self):
        cfg = VerifierConfig()
        assert cfg.enabled is True
        assert cfg.max_remediation_rounds == 1
        assert cfg.hitl_on_failure is True

    @pytest.mark.parametrize('rounds', [0, 1, 2])
    def test_in_range_rounds_accepted(self, rounds):
        cfg = VerifierConfig(max_remediation_rounds=rounds)
        assert cfg.max_remediation_rounds == rounds

    @pytest.mark.parametrize('bad', [-1, 3, 99])
    def test_out_of_range_rounds_rejected(self, bad):
        with pytest.raises(ValueError) as excinfo:
            VerifierConfig(max_remediation_rounds=bad)
        assert 'verifier.max_remediation_rounds' in str(
            excinfo.value,
        )

    def test_top_level_config_default_factory(self):
        cfg = InvestigatorConfig(
            default_model=ModelConfig(
                provider='openai', model='gpt-4',
            ),
            investigation=InvestigationConfig(),
        )
        assert isinstance(cfg.verifier, VerifierConfig)
        assert cfg.verifier.enabled is True


class TestVerifierConfigYAML:

    def _write_minimal(self, tmp_path, verifier_block=None):
        config_path = tmp_path / 'cfg.yaml'
        payload = {
            'default_model': {
                'provider': 'openai',
                'model': 'gpt-4',
                'api_key_env': 'OPENAI_API_KEY',
            },
        }
        if verifier_block is not None:
            payload['verifier'] = verifier_block
        config_path.write_text(yaml.safe_dump(payload))
        return config_path

    def test_yaml_loads_full_block(self, tmp_path):
        path = self._write_minimal(tmp_path, {
            'enabled': False,
            'max_remediation_rounds': 2,
            'hitl_on_failure': False,
        })
        cfg = load_config(str(path))
        assert cfg.verifier.enabled is False
        assert cfg.verifier.max_remediation_rounds == 2
        assert cfg.verifier.hitl_on_failure is False

    def test_yaml_omits_verifier_block(self, tmp_path):
        path = self._write_minimal(tmp_path)
        cfg = load_config(str(path))
        assert cfg.verifier.enabled is True
        assert cfg.verifier.max_remediation_rounds == 1
        assert cfg.verifier.hitl_on_failure is True

    def test_yaml_partial_block(self, tmp_path):
        # Only one knob set; the others fall back to defaults.
        path = self._write_minimal(tmp_path, {
            'max_remediation_rounds': 0,
        })
        cfg = load_config(str(path))
        assert cfg.verifier.enabled is True
        assert cfg.verifier.max_remediation_rounds == 0
        assert cfg.verifier.hitl_on_failure is True

    def test_yaml_invalid_value_raises(self, tmp_path):
        path = self._write_minimal(tmp_path, {
            'max_remediation_rounds': 5,
        })
        with pytest.raises(ValueError):
            load_config(str(path))
