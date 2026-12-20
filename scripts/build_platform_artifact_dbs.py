#!/usr/bin/env python3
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
"""Build macOS and Linux artefact reference databases.

Reads YAML definitions from ghost_investigator/data/
and produces SQLite databases in the user data directory:

    macOS:  macos_artifacts.db
    Linux:  linux_artifacts.db

Run once from the project root:

    python scripts/build_platform_artifact_dbs.py

Optional flags:
    --macos-db PATH   Override macOS database path.
    --linux-db PATH   Override Linux database path.
"""

import argparse
import sqlite3
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).parent.parent))
from ghost_investigator.paths import (  # noqa: E402
    user_data_dir,
)

_DATA_DIR = (
    Path(__file__).parent.parent
    / 'ghost_investigator'
    / 'data'
)

_CREATE_TABLE_SQL = '''
CREATE TABLE IF NOT EXISTS platform_artifacts (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    name              TEXT    NOT NULL UNIQUE,
    data_type         TEXT    NOT NULL DEFAULT '',
    path              TEXT    NOT NULL DEFAULT '',
    description       TEXT    NOT NULL,
    category          TEXT    NOT NULL DEFAULT '',
    mitre_techniques  TEXT    NOT NULL DEFAULT ''
)
'''

_CREATE_INDEX_SQL = (
    'CREATE INDEX IF NOT EXISTS idx_artifact_desc '
    'ON platform_artifacts(description)'
)


def _init_db(db_path: Path) -> sqlite3.Connection:
    """Create or open the database and ensure schema.

    Args:
        db_path (Path): Path to the SQLite database file.

    Returns:
        An open sqlite3.Connection.
    """
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path))
    conn.execute(_CREATE_TABLE_SQL)
    conn.execute(_CREATE_INDEX_SQL)
    conn.commit()
    return conn


def _seed_from_yaml(
    conn: sqlite3.Connection,
    yaml_path: Path,
) -> int:
    """Load artefacts from a YAML file into the database.

    Existing entries (matched by name) are updated with
    the latest data from the YAML file.

    Args:
        conn (sqlite3.Connection): Open database connection.
        yaml_path (Path): Path to the YAML file.

    Returns:
        Number of artefacts loaded.
    """
    with open(yaml_path, encoding='utf-8') as fh:
        data = yaml.safe_load(fh)
    artifacts = data.get('artifacts', [])
    count = 0
    for entry in artifacts:
        name = entry['name']
        conn.execute(
            'INSERT OR REPLACE INTO platform_artifacts '
            '(name, data_type, path, description, '
            'category, mitre_techniques) '
            'VALUES (?, ?, ?, ?, ?, ?)',
            (
                name,
                entry.get('data_type', ''),
                entry.get('path', ''),
                entry.get('description', ''),
                entry.get('category', ''),
                entry.get('mitre_techniques', ''),
            ),
        )
        count += 1
    conn.commit()
    return count


def main() -> None:
    """Build macOS and Linux artefact databases."""
    parser = argparse.ArgumentParser(
        description=__doc__,
    )
    default_data = user_data_dir()
    parser.add_argument(
        '--macos-db',
        default=str(default_data / 'macos_artifacts.db'),
        help='Output path for macOS database.',
    )
    parser.add_argument(
        '--linux-db',
        default=str(default_data / 'linux_artifacts.db'),
        help='Output path for Linux database.',
    )
    args = parser.parse_args()

    macos_yaml = _DATA_DIR / 'macos_artifacts.yaml'
    linux_yaml = _DATA_DIR / 'linux_artifacts.yaml'

    if macos_yaml.exists():
        db_path = Path(args.macos_db)
        print('Building macOS DB: {0!s}'.format(db_path))
        with _init_db(db_path) as conn:
            count = _seed_from_yaml(conn, macos_yaml)
        print(
            '  Loaded {0:d} artefacts.'.format(count)
        )
    else:
        print(
            'WARNING: {0!s} not found.'.format(
                macos_yaml
            ),
            file=sys.stderr,
        )

    if linux_yaml.exists():
        db_path = Path(args.linux_db)
        print('Building Linux DB: {0!s}'.format(db_path))
        with _init_db(db_path) as conn:
            count = _seed_from_yaml(conn, linux_yaml)
        print(
            '  Loaded {0:d} artefacts.'.format(count)
        )
    else:
        print(
            'WARNING: {0!s} not found.'.format(
                linux_yaml
            ),
            file=sys.stderr,
        )

    print('Done.')


if __name__ == '__main__':
    main()
