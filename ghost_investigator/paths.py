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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Platform-aware paths for persistent data files."""

import datetime
import os
import sys
from pathlib import Path

_APP_NAME = 'ghost-investigator'


def user_data_dir() -> Path:
    """Return the platform-appropriate user data directory.

    Creates the directory if it does not already exist.

    Platform conventions:
      macOS   ~/Library/Application Support/
              ghost-investigator/
      Windows %APPDATA%\\ghost-investigator\\
      Linux   $XDG_DATA_HOME/ghost-investigator/
              (defaults to ~/.local/share/
              ghost-investigator/)

    Returns:
        Path to the data directory, guaranteed to exist.
    """
    if sys.platform == 'win32':
        base = Path(
            os.environ.get('APPDATA', Path.home())
        )
    elif sys.platform == 'darwin':
        base = (
            Path.home() / 'Library'
            / 'Application Support'
        )
    else:
        xdg = os.environ.get('XDG_DATA_HOME', '')
        base = (
            Path(xdg)
            if xdg
            else Path.home() / '.local' / 'share'
        )

    data_dir = base / _APP_NAME
    data_dir.mkdir(parents=True, exist_ok=True)
    return data_dir


def _default_session_cache_base() -> Path:
    """Return the default parent directory for session caches."""
    return user_data_dir() / 'cache'


def new_session_cache_dir(
    sketch_id: str,
    base_dir: Path | None = None,
) -> Path:
    """Create and return a fresh session cache directory.

    Each investigation session gets its own timestamped
    subdirectory under ``base_dir`` so concurrent sessions
    do not collide.  The caller is responsible for deleting
    the directory when the session ends.

    Args:
        sketch_id (str): Timesketch sketch ID, included
            in the directory name for easy identification.
        base_dir: Optional override for the parent directory.
            Defaults to ``user_data_dir() / 'cache'``.

    Returns:
        Path to the newly created (empty) session cache
        directory.
    """
    timestamp = datetime.datetime.now().strftime(
        '%Y%m%d_%H%M%S'
    )
    parent = base_dir or _default_session_cache_base()
    cache_dir = parent / 'session_{0:s}_{1!s}'.format(
        timestamp, sketch_id,
    )
    cache_dir.mkdir(parents=True, exist_ok=True)
    return cache_dir


SESSION_STATE_FILENAME = 'graph_state.db'


def find_latest_session(
    sketch_id: str,
    base_dir: Path | None = None,
) -> Path | None:
    """Return the newest session directory for a sketch with saved state.

    A session directory counts once its run has saved state
    (``graph_state.db``), so a session that is still starting up is
    skipped.

    Args:
        sketch_id (str): Timesketch sketch ID.
        base_dir: Optional override for the parent directory.
            Defaults to ``user_data_dir() / 'cache'``.

    Returns:
        The session directory, or None.
    """
    cache_base = base_dir or _default_session_cache_base()
    if not cache_base.exists():
        return None
    suffix = '_{0!s}'.format(sketch_id)
    candidates = sorted(
        (
            session_dir for session_dir in cache_base.iterdir()
            if session_dir.is_dir()
            and session_dir.name.endswith(suffix)
            and (session_dir / SESSION_STATE_FILENAME).exists()
        ),
        key=lambda d: d.name, reverse=True,
    )
    return candidates[0] if candidates else None


def last_job_path(sketch_id: str, base_dir: Path | None = None) -> Path:
    """Where the summary of the sketch's last investigation is kept.

    Older Timesketch stored it as a sketch attribute; the current
    server has no attributes, so it lives in Ghost's data folder.
    """
    parent = base_dir or user_data_dir() / 'last_jobs'
    return parent / '{0!s}.json'.format(sketch_id)


def feedback_path() -> Path:
    """Return the path to the feedback JSONL file.

    Creates the parent directory if it does not exist.

    Returns:
        Path to ``feedback.jsonl`` in the user data dir.
    """
    return user_data_dir() / 'feedback.jsonl'


def resolve_persistence_path(
    config_value: Path | None,
    env_var: str,
    default: Path,
) -> Path:
    """Resolve a persistence path with config > env > default.

    The first non-empty source wins. ``config_value`` is the
    optional override carried on ``InvestigatorConfig`` —
    ``None`` means "look at env". ``env_var`` is the
    historical environment-variable name; an empty string in
    the environment is treated the same as unset.

    Args:
        config_value: Optional path supplied via configuration.
        env_var: Name of the environment variable to consult
            when ``config_value`` is ``None``.
        default: Final fallback when neither config nor env
            supplies a value.

    Returns:
        The resolved ``Path``.
    """
    if config_value is not None:
        return Path(config_value)
    env_value = os.environ.get(env_var, '')
    if env_value:
        return Path(env_value)
    return default
