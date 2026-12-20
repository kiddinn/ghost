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
"""Unit tests for path utilities."""

from pathlib import Path
from unittest import mock

from ghost_investigator.paths import (
    find_latest_session,
    new_session_cache_dir,
    resolve_persistence_path,
)


_ENV_VAR = 'GHOST_TEST_PATH_VAR'


class TestResolvePersistencePath:

    def test_default_when_neither_set(self, tmp_path):
        default = tmp_path / 'default.db'
        with mock.patch.dict(
            'os.environ', {}, clear=False,
        ):
            if _ENV_VAR in __import__('os').environ:
                del __import__('os').environ[_ENV_VAR]
            result = resolve_persistence_path(
                None, _ENV_VAR, default,
            )
        assert result == default

    def test_env_when_only_env_set(self, tmp_path):
        env_path = tmp_path / 'env.db'
        default = tmp_path / 'default.db'
        with mock.patch.dict(
            'os.environ',
            {_ENV_VAR: str(env_path)},
        ):
            result = resolve_persistence_path(
                None, _ENV_VAR, default,
            )
        assert result == env_path

    def test_config_when_only_config_set(self, tmp_path):
        config_path = tmp_path / 'config.db'
        default = tmp_path / 'default.db'
        with mock.patch.dict(
            'os.environ', {}, clear=False,
        ):
            if _ENV_VAR in __import__('os').environ:
                del __import__('os').environ[_ENV_VAR]
            result = resolve_persistence_path(
                config_path, _ENV_VAR, default,
            )
        assert result == config_path

    def test_config_overrides_env(self, tmp_path):
        config_path = tmp_path / 'config.db'
        env_path = tmp_path / 'env.db'
        default = tmp_path / 'default.db'
        with mock.patch.dict(
            'os.environ',
            {_ENV_VAR: str(env_path)},
        ):
            result = resolve_persistence_path(
                config_path, _ENV_VAR, default,
            )
        assert result == config_path

    def test_empty_env_treated_as_unset(self, tmp_path):
        default = tmp_path / 'default.db'
        with mock.patch.dict(
            'os.environ',
            {_ENV_VAR: ''},
        ):
            result = resolve_persistence_path(
                None, _ENV_VAR, default,
            )
        assert result == default

    def test_returns_path_instance_for_string_config(
        self, tmp_path,
    ):
        # Even if a caller passes a string, the helper
        # normalises to Path.
        config_value = str(tmp_path / 'string.db')
        result = resolve_persistence_path(
            Path(config_value), 'NOPE', tmp_path / 'd.db',
        )
        assert isinstance(result, Path)
        assert result == Path(config_value)


class TestSessionCacheBaseDir:

    def test_new_session_cache_uses_base_dir(
        self, tmp_path,
    ):
        base = tmp_path / 'custom_cache'
        cache_dir = new_session_cache_dir(
            42, base_dir=base,
        )
        assert cache_dir.exists()
        assert cache_dir.parent == base
        assert cache_dir.name.endswith('_42')

    def test_find_session_uses_base_dir(self, tmp_path):
        base = tmp_path / 'custom_cache'
        assert find_latest_session(7, base_dir=base) is None
        older = base / 'session_20260101_000000_7'
        newer = base / 'session_20260102_000000_7'
        starting = base / 'session_20260103_000000_7'
        for session_dir in (older, newer, starting):
            session_dir.mkdir(parents=True)
        for session_dir in (older, newer):
            (session_dir / 'graph_state.db').write_text('')
        # The newest session with saved state; one still starting
        # up (no state yet) is skipped.
        assert find_latest_session(7, base_dir=base) == newer
        assert find_latest_session(70, base_dir=base) is None
