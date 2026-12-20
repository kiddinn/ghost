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
"""Tests for resource management and exception narrowing."""

import sqlite3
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

from ghost_investigator.config import (  # noqa: E402
    InvestigationConfig,
    InvestigatorConfig,
    ModelConfig,
    PersistenceConfig,
)


def _config(persistence=None):
    return InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test',
        ),
        investigation=InvestigationConfig(),
        persistence=persistence or PersistenceConfig(),
    )


def _factory(config):
    from ghost_investigator.module_factory import (
        ModuleFactory,
    )
    return ModuleFactory(config)


def _cfg_and_factory():
    cfg = _config()
    return cfg, _factory(cfg)


class TestMemoryAgentResourceManagement:

    def test_close_sets_conn_none(self, tmp_path):
        db_path = tmp_path / 'test_memory.db'
        with mock.patch.dict(
            'os.environ',
            {'FORENSIC_MEMORY_DB': str(db_path)},
        ):
            from ghost_investigator.agents.memory_agent import (
                MemoryAgent,
            )
            agent = MemoryAgent(*_cfg_and_factory())
            assert agent._conn is not None
            agent.close()
            assert agent._conn is None

    def test_double_close_safe(self, tmp_path):
        db_path = tmp_path / 'test_memory.db'
        with mock.patch.dict(
            'os.environ',
            {'FORENSIC_MEMORY_DB': str(db_path)},
        ):
            from ghost_investigator.agents.memory_agent import (
                MemoryAgent,
            )
            agent = MemoryAgent(*_cfg_and_factory())
            agent.close()
            agent.close()
            assert agent._conn is None

    def test_context_manager(self, tmp_path):
        db_path = tmp_path / 'test_memory.db'
        with mock.patch.dict(
            'os.environ',
            {'FORENSIC_MEMORY_DB': str(db_path)},
        ):
            from ghost_investigator.agents.memory_agent import (
                MemoryAgent,
            )
            with MemoryAgent(*_cfg_and_factory()) as agent:
                assert agent._conn is not None
            assert agent._conn is None

    def test_no_check_same_thread(self, tmp_path):
        db_path = tmp_path / 'test_memory.db'
        with mock.patch.dict(
            'os.environ',
            {'FORENSIC_MEMORY_DB': str(db_path)},
        ):
            from ghost_investigator.agents.memory_agent import (
                MemoryAgent,
            )
            agent = MemoryAgent(*_cfg_and_factory())
            assert agent._conn is not None
            agent.close()

    def test_config_path_overrides_default(self, tmp_path):
        # Config-supplied path is used without any env var.
        db_path = tmp_path / 'config_memory.db'
        cfg = _config(
            PersistenceConfig(memory_db_path=db_path)
        )
        from ghost_investigator.module_factory import (
            ModuleFactory,
        )
        from ghost_investigator.agents.memory_agent import (
            MemoryAgent,
        )
        with mock.patch.dict(
            'os.environ', {}, clear=False,
        ):
            __import__('os').environ.pop(
                'FORENSIC_MEMORY_DB', None,
            )
            agent = MemoryAgent(cfg, ModuleFactory(cfg))
            try:
                assert agent._db_path == db_path
                assert db_path.exists()
            finally:
                agent.close()

    def test_config_path_overrides_env(self, tmp_path):
        # When both config and env are set, config wins.
        config_db = tmp_path / 'config_memory.db'
        env_db = tmp_path / 'env_memory.db'
        cfg = _config(
            PersistenceConfig(memory_db_path=config_db)
        )
        from ghost_investigator.module_factory import (
            ModuleFactory,
        )
        from ghost_investigator.agents.memory_agent import (
            MemoryAgent,
        )
        with mock.patch.dict(
            'os.environ',
            {'FORENSIC_MEMORY_DB': str(env_db)},
        ):
            agent = MemoryAgent(cfg, ModuleFactory(cfg))
            try:
                assert agent._db_path == config_db
                assert config_db.exists()
                assert not env_db.exists()
            finally:
                agent.close()


class TestSketchContextResourceManagement:

    def test_config_path_overrides_default(self, tmp_path):
        from ghost_investigator.module_factory import (
            ModuleFactory,
        )
        from ghost_investigator.agents.sketch_context import (
            SketchContextAgent,
        )
        db_dir = tmp_path / 'sketch_dir'
        cfg = _config(
            PersistenceConfig(
                sketch_context_db_path=db_dir,
            )
        )
        with mock.patch.dict(
            'os.environ', {}, clear=False,
        ):
            __import__('os').environ.pop(
                'SKETCH_CONTEXT_DB_DIR', None,
            )
            agent = SketchContextAgent(
                cfg, ModuleFactory(cfg),
            )
            assert agent._db_dir == db_dir

    def test_config_path_overrides_env(self, tmp_path):
        from ghost_investigator.module_factory import (
            ModuleFactory,
        )
        from ghost_investigator.agents.sketch_context import (
            SketchContextAgent,
        )
        config_dir = tmp_path / 'config_dir'
        env_dir = tmp_path / 'env_dir'
        cfg = _config(
            PersistenceConfig(
                sketch_context_db_path=config_dir,
            )
        )
        with mock.patch.dict(
            'os.environ',
            {'SKETCH_CONTEXT_DB_DIR': str(env_dir)},
        ):
            agent = SketchContextAgent(
                cfg, ModuleFactory(cfg),
            )
            assert agent._db_dir == config_dir

    def test_env_used_when_config_absent(self, tmp_path):
        from ghost_investigator.module_factory import (
            ModuleFactory,
        )
        from ghost_investigator.agents.sketch_context import (
            SketchContextAgent,
        )
        env_dir = tmp_path / 'env_dir'
        cfg = _config()
        with mock.patch.dict(
            'os.environ',
            {'SKETCH_CONTEXT_DB_DIR': str(env_dir)},
        ):
            agent = SketchContextAgent(
                cfg, ModuleFactory(cfg),
            )
            assert agent._db_dir == env_dir


class TestWindowsExpertResourceManagement:

    def test_close_and_context_manager(self, tmp_path):
        from ghost_investigator.agents.experts.windows import (
            WindowsExpertAgent,
        )
        with mock.patch.dict(
            'os.environ',
            {'WINDOWS_EVENTS_DB': str(
                tmp_path / 'nonexistent.db'
            )},
        ):
            agent = WindowsExpertAgent(*_cfg_and_factory())
            assert agent._conn is None
            agent.close()
            assert agent._conn is None

    def test_context_manager_protocol(self, tmp_path):
        from ghost_investigator.agents.experts.windows import (
            WindowsExpertAgent,
        )
        with WindowsExpertAgent(*_cfg_and_factory()) as agent:
            pass
        assert agent._conn is None


class TestMacOSExpertResourceManagement:

    def test_close_and_context_manager(self):
        from ghost_investigator.agents.experts.macos import (
            MacOSExpertAgent,
        )
        with MacOSExpertAgent(*_cfg_and_factory()) as agent:
            pass
        assert agent._conn is None


class TestLinuxExpertResourceManagement:

    def test_close_and_context_manager(self):
        from ghost_investigator.agents.experts.linux import (
            LinuxExpertAgent,
        )
        with LinuxExpertAgent(*_cfg_and_factory()) as agent:
            pass
        assert agent._conn is None


class TestExceptionNarrowing:

    def test_should_ask_human_catches_value_error(self):
        from ghost_investigator.analyst_feedback import (
            should_ask_human,
        )
        module = mock.MagicMock(
            side_effect=ValueError('bad input'),
        )
        result = should_ask_human(
            'test', 'situation',
            lambda q, o: '', module, _config(),
        )
        assert result == (False, '', [])

    def test_should_ask_human_propagates_keyboard(self):
        from ghost_investigator.analyst_feedback import (
            should_ask_human,
        )
        module = mock.MagicMock(
            side_effect=KeyboardInterrupt,
        )
        with pytest.raises(KeyboardInterrupt):
            should_ask_human(
                'test', 'situation',
                lambda q, o: '', module, _config(),
            )
