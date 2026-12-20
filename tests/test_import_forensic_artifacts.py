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
"""Tests for the ForensicArtifacts importer and its vendored output.

The importer's pure conversion logic is unit-tested on synthetic
artefact dicts (no upstream clone required). The committed
``data/artifacts.d/forensic_artifacts.yaml`` (Option B) is checked
for shape, required fields, and end-to-end recall behaviour through
the artefact store.
"""

import sqlite3

import yaml

from scripts import import_forensic_artifacts as imp
from ghost_investigator.memory import artifact_store


def _windows_file_artifact():
    return {
        'name': 'WindowsActiveDirectoryDatabaseFile',
        'aliases': ['WindowsActiveDirectoryDatabase'],
        'doc': 'Windows Active Directory database (ntds.dit).',
        'sources': [{
            'type': 'FILE',
            'attributes': {
                'paths': [
                    '%%environ_systemroot%%\\ntds\\ntds.dit',
                ],
            },
        }],
        'supported_os': ['Windows'],
    }


class TestConvertArtifact:
    """Pure conversion of upstream artefacts to store entries."""

    def test_single_os_file_artifact(self):
        entries = imp.convert_artifact(
            _windows_file_artifact()
        )
        assert len(entries) == 1
        e = entries[0]
        assert e['platform'] == 'windows'
        assert e['artifact_type'] == 'file_path'
        assert (
            e['artifact_name']
            == 'WindowsActiveDirectoryDatabaseFile'
        )
        assert e['opensearch_query'] == 'filename:"ntds.dit"'
        assert e['source'] == 'forensic_artifacts'
        # ntds keyword -> credential_access bucket.
        assert e['category'] == 'credential_access'

    def test_required_fields_always_present(self):
        e = imp.convert_artifact(
            _windows_file_artifact()
        )[0]
        for field in (
            'platform', 'category', 'artifact_name',
            'artifact_type', 'description',
        ):
            assert e.get(field), (
                'missing/empty field: {0}'.format(field)
            )

    def test_multi_os_expands_with_unique_suffixed_names(self):
        art = {
            'name': 'BashShellHistoryFile',
            'doc': 'Bash history file.',
            'sources': [{
                'type': 'FILE',
                'attributes': {
                    'paths': ['%%users.homedir%%/.bash_history'],
                },
            }],
            'supported_os': ['Linux', 'Darwin'],
        }
        entries = imp.convert_artifact(art)
        platforms = {e['platform'] for e in entries}
        names = {e['artifact_name'] for e in entries}
        assert platforms == {'linux', 'macos'}
        # Names stay unique via the [platform] suffix.
        assert len(names) == 2
        assert all('[' in n for n in names)

    def test_registry_query_synthesis(self):
        art = {
            'name': 'WindowsRunKeys',
            'doc': 'Run/RunOnce autostart keys.',
            'sources': [{
                'type': 'REGISTRY_KEY',
                'attributes': {
                    'keys': [
                        'HKEY_USERS\\%%users.sid%%\\Software'
                        '\\Microsoft\\Windows'
                        '\\CurrentVersion\\Run',
                    ],
                },
            }],
            'supported_os': ['Windows'],
        }
        e = imp.convert_artifact(art)[0]
        assert e['artifact_type'] == 'registry_key'
        assert e['opensearch_query'] == 'key_path:*Run*'
        assert e['category'] == 'persistence'

    def test_unqueryable_source_is_skipped(self):
        art = {
            'name': 'SomeGroup',
            'doc': 'A grouping artefact.',
            'sources': [{
                'type': 'ARTIFACT_GROUP',
                'attributes': {'names': ['A', 'B']},
            }],
            'supported_os': ['Windows'],
        }
        assert imp.convert_artifact(art) == []

    def test_unmodelled_os_is_skipped(self):
        art = {
            'name': 'EsxiThing',
            'doc': 'An ESXi config.',
            'sources': [{
                'type': 'FILE',
                'attributes': {'paths': ['/etc/vmware/x']},
            }],
            'supported_os': ['ESXi'],
        }
        assert imp.convert_artifact(art) == []

    def test_conversion_is_deterministic(self):
        art = _windows_file_artifact()
        assert (
            imp.convert_artifact(art)
            == imp.convert_artifact(art)
        )


class TestHelpers:
    """Edge cases in the path / query helpers."""

    def test_clean_leaf_strips_kb_vars(self):
        assert (
            imp._clean_leaf(
                '%%environ_systemroot%%\\ntds\\ntds.dit'
            )
            == 'ntds.dit'
        )

    def test_clean_leaf_rejects_wildcard(self):
        assert imp._clean_leaf('C:\\Windows\\*.pf') is None

    def test_clean_leaf_rejects_no_extension(self):
        assert imp._clean_leaf('/var/log/secure') is None

    def test_registry_leaf_skips_wildcards_and_guids(self):
        key = (
            'HKLM\\Software\\Microsoft\\Windows'
            '\\CurrentVersion\\Run\\*'
        )
        assert imp._registry_leaf(key) == 'Run'

    def test_camel_tokens(self):
        assert imp._camel_tokens('WindowsRunKeys') == [
            'windows', 'run', 'keys',
        ]


class TestVendoredOutput:
    """The committed forensic_artifacts.yaml drop-in."""

    def _load(self):
        path = (
            artifact_store._ARTIFACTS_DROP_IN_DIR
            / 'forensic_artifacts.yaml'
        )
        assert path.is_file(), (
            'vendored importer output is missing'
        )
        with open(path, encoding='utf-8') as fh:
            return yaml.safe_load(fh)['artifacts']

    def test_parses_and_is_non_trivial(self):
        entries = self._load()
        assert isinstance(entries, list)
        assert len(entries) > 200

    def test_every_entry_has_required_fields(self):
        required = {
            'platform', 'category', 'artifact_name',
            'artifact_type', 'description',
        }
        for e in self._load():
            assert not (required - set(e)), (
                'entry {0!r} missing fields'.format(
                    e.get('artifact_name', '?')
                )
            )
            assert e['platform'] in (
                'windows', 'macos', 'linux',
            )

    def test_entries_are_attributed(self):
        for e in self._load():
            assert e['source'] == 'forensic_artifacts'
            assert e['upstream_name']

    def test_artifact_names_unique(self):
        names = [e['artifact_name'] for e in self._load()]
        assert len(names) == len(set(names))

    def test_confidence_below_curated_builtins(self):
        # Imported rows must not outrank hand-curated knowledge
        # (recall orders by confidence DESC).
        for e in self._load():
            assert e['confidence'] < 0.85


class TestVendoredRecall:
    """End-to-end recall through a seeded artefact store."""

    def _seeded_conn(self):
        conn = sqlite3.connect(':memory:')
        conn.row_factory = sqlite3.Row
        artifact_store.init_db(conn)
        return conn

    def test_known_artifact_recalled_on_its_platform(self):
        conn = self._seeded_conn()
        out = artifact_store.recall(
            conn,
            sub_question='ntds.dit active directory database',
            schema_description='',
            platform='windows',
        )
        conn.close()
        assert 'WindowsActiveDirectoryDatabaseFile' in out

    def test_platform_filter_excludes_other_os(self):
        conn = self._seeded_conn()
        out = artifact_store.recall(
            conn,
            sub_question='ntds.dit active directory database',
            schema_description='',
            platform='linux',
        )
        conn.close()
        # A Windows-only artefact must not surface for Linux.
        assert (
            'WindowsActiveDirectoryDatabaseFile' not in out
        )
