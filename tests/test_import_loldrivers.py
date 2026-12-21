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
"""Tests for the LOLDrivers importer and its vendored output.

LOLDrivers is the only one of the three "living-off-the-land"
sources in plan Step 3 that is Apache-2.0; LOLBAS and GTFOBins
are GPL-3.0 and were deliberately excluded (no GPL-derived data
in this Apache-2.0 codebase). The importer's pure conversion is
unit-tested on synthetic driver dicts; the committed
``data/templates.d/loldrivers_templates.yaml`` is checked for
shape and end-to-end recall through ``QueryTemplateLibrary``.
"""

import re

import yaml

from scripts import import_loldrivers as imp
from ghost_investigator.forensic_knowledge import (
    QueryTemplateLibrary,
    _DATA_DIR,
)

_VENDORED = (
    _DATA_DIR / 'templates.d' / 'loldrivers_templates.yaml'
)


def _driver(**over):
    base = {
        'Id': '00561455-9da1-4f0c-8564-e4c99b716a74',
        'Category': 'malicious',
        'MitreID': 'T1068',
        'Commands': {'Description': 'Elevate privileges.'},
        'KnownVulnerableSamples': [{
            'OriginalFilename': 'RWTKrl.sys',
            'Filename': '',
            'SHA256': 'a' * 64,
        }],
    }
    base.update(over)
    return base


def _query(template: dict) -> str:
    """The template's query as TSQ."""
    from ghost_investigator.backends import filters
    from ghost_investigator.backends.timesketch.dialect import compile_tsq
    return compile_tsq(filters.from_dict(template['filter']))


class TestConvertDriver:
    """Pure conversion of an upstream driver to a template."""

    def test_filename_and_hash_query(self):
        t = imp.convert_driver(_driver())
        assert t['source'] == 'loldrivers'
        assert t['category'] == 'privilege_escalation'
        assert t['mitre_techniques'] == ['T1068']
        assert '"filename":*RWTKrl.sys*' in _query(t)
        assert '"message":*{0}*'.format('a' * 64) in _query(t)
        assert t['forensic_weight'] == 0.5
        assert t['data_types'] == [
            'windows:evtx:record', 'winreg',
        ]

    def test_hash_only_driver(self):
        d = _driver(KnownVulnerableSamples=[{
            'OriginalFilename': '', 'Filename': '',
            'SHA256': 'b' * 64,
        }])
        t = imp.convert_driver(d)
        assert _query(t) == '"message":*{0}*'.format('b' * 64)

    def test_placeholder_filename_excluded(self):
        # driver_<hex>.sys is an upstream placeholder, not a
        # real telemetry name -> not used; hash still carries.
        d = _driver(KnownVulnerableSamples=[{
            'Filename': 'driver_090d409f.sys',
            'SHA256': 'c' * 64,
        }])
        t = imp.convert_driver(d)
        assert 'driver_090d409f' not in _query(t)
        assert '"filename":' not in _query(t)
        assert '"message":' in _query(t)

    def test_no_indicators_skipped(self):
        d = _driver(KnownVulnerableSamples=[{
            'Filename': 'driver_090d409f.sys',
            'SHA256': 'not-a-hash',
        }])
        assert imp.convert_driver(d) is None

    def test_comma_joined_mitre_ids(self):
        t = imp.convert_driver(_driver(MitreID='T1542, T1068'))
        assert t['mitre_techniques'] == ['T1542', 'T1068']
        # Primary technique drives the category.
        assert t['category'] == 'persistence'

    def test_category_mapping_defense_evasion(self):
        t = imp.convert_driver(_driver(MitreID='T1014'))
        assert t['category'] == 'defense_evasion'

    def test_commands_as_list(self):
        d = _driver(Commands=[
            {'Description': 'First.'},
            {'Description': 'Second.'},
        ])
        t = imp.convert_driver(d)
        assert 'First.' in t['description']

    def test_deterministic(self):
        assert (
            imp.convert_driver(_driver())
            == imp.convert_driver(_driver())
        )


class TestHelpers:
    """Edge cases in the extraction helpers."""

    def test_parse_techniques_dedup(self):
        assert imp._parse_techniques('T1068, T1068, T1014') \
            == ['T1068', 'T1014']

    def test_collect_indicators_caps_and_filters(self):
        samples = [
            {'Filename': 'a{0}.sys'.format(i),
             'SHA256': '{0:064d}'.format(i)}
            for i in range(10)
        ]
        files, hashes = imp._collect_indicators(samples)
        assert len(files) == imp._MAX_FILENAMES
        assert len(hashes) == imp._MAX_HASHES

    def test_build_query_length_cap_drops_hashes(self):
        files = ['x.sys']
        hashes = ['{0:064x}'.format(i) for i in range(20)]
        q = imp._build_query(files, hashes)
        assert q == imp.filters.text('x.sys', field='filename')

    def test_make_name_unique_suffix(self):
        n = imp._make_name(['RWTKrl.sys'], 'abcd1234-xx')
        assert n == 'loldrivers_rwtkrl_sys_abcd1234'

    def test_normalise_category(self):
        assert imp._normalise_category('vulnerable driver') \
            == 'vulnerable'
        assert imp._normalise_category('malicious') \
            == 'malicious'


class TestVendoredOutput:
    """The committed loldrivers_templates.yaml drop-in."""

    def _load(self):
        assert _VENDORED.is_file(), (
            'vendored importer output is missing'
        )
        with open(_VENDORED, encoding='utf-8') as fh:
            return yaml.safe_load(fh)['templates']

    def test_parses_and_non_trivial(self):
        templates = self._load()
        assert len(templates) > 200

    def test_required_template_fields(self):
        tech_re = re.compile(r'^T\d{4}(\.\d{3})?$')
        for t in self._load():
            for field in (
                'name', 'description', 'filter',
                'data_types', 'mitre_techniques', 'category',
            ):
                assert t.get(field), (
                    '{0!r} missing {1}'.format(
                        t.get('name', '?'), field,
                    )
                )
            assert t['source'] == 'loldrivers'
            for tech in t['mitre_techniques']:
                assert tech_re.match(tech), tech

    def test_names_unique(self):
        names = [t['name'] for t in self._load()]
        assert len(names) == len(set(names))

    def test_weight_below_curated(self):
        for t in self._load():
            assert t['forensic_weight'] < 0.7


class TestVendoredRecall:
    """Recall behaviour through QueryTemplateLibrary."""

    def _focused_lib(self, tmp_path):
        # Load ONLY the vendored LOLDrivers file (empty drop-in
        # dir) for deterministic assertions.
        return QueryTemplateLibrary(
            yaml_path=_VENDORED, drop_in_dir=tmp_path,
        )

    def test_technique_index_includes_loldrivers(self):
        # The real default library (all drop-ins) must index
        # T1068 -> at least one LOLDrivers template.
        lib = QueryTemplateLibrary()
        hits = lib.recall_by_technique('T1068')
        assert any(t.source == 'loldrivers' for t in hits)

    def test_recalled_on_windows_schema(self, tmp_path):
        lib = self._focused_lib(tmp_path)
        out = lib.recall(
            'vulnerable malicious driver byovd',
            schema_data_types=['windows:evtx:record'],
        )
        assert out
        assert all(t.source == 'loldrivers' for t in out)

    def test_filtered_out_on_linux_schema(self, tmp_path):
        lib = self._focused_lib(tmp_path)
        out = lib.recall(
            'vulnerable malicious driver byovd',
            schema_data_types=['syslog', 'bash:history'],
        )
        # Windows-gated templates must not surface for Linux.
        assert out == []
