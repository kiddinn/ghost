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
"""Shipped query templates are portable across backends."""

import pathlib

import pytest
import yaml

from evals.engine import backend as memory_backend
from evals.engine import lucene
from ghost_investigator.backends import filters
from ghost_investigator.backends.opensearch import compile_lucene

_DATA = (pathlib.Path(__file__).resolve().parent.parent
         / 'ghost_investigator' / 'data')
_FILES = [_DATA / 'query_templates.yaml',
          _DATA / 'templates.d' / 'loldrivers_templates.yaml',
          _DATA / 'templates.d' / 'sigma_templates.yaml']


def _templates(path):
    return (yaml.safe_load(path.read_text(encoding='utf-8')) or {}).get(
        'templates', [])


@pytest.mark.parametrize('path', _FILES, ids=lambda p: p.name)
def test_filters_compile_in_both_dialects(path):
    other = memory_backend.FilterJsonDialect()
    with_filter = [t for t in _templates(path) if t.get('filter')]
    assert with_filter
    for template in with_filter:
        expr = filters.from_dict(template['filter'])
        lucene.compile_query_string(compile_lucene(expr))
        assert other.parse(other.compile(expr)) == expr


@pytest.mark.parametrize('path', _FILES, ids=lambda p: p.name)
def test_native_only_templates_are_rare(path):
    templates = _templates(path)
    native = [t['name'] for t in templates if not t.get('filter')]
    assert len(native) <= max(1, len(templates) // 20), native


def test_library_renders_filter_templates():
    from ghost_investigator.forensic_knowledge import (
        QueryTemplateLibrary,
    )
    library = QueryTemplateLibrary()
    # pylint: disable=protected-access
    library._load()
    rendered = {t.name: t.query_string for t in library._templates}
    assert rendered['phishing_email_attachment'].startswith(
        '"data_type":("macos:quarantine" OR')


def test_sigma_template_attribution():
    from ghost_investigator.forensic_knowledge import QueryTemplate

    rule = QueryTemplate(
        name='sigma_x', description='', native_query='',
        data_types=(), mitre_techniques=(), category='detection',
        source='sigma', filter=filters.eq('event_identifier', 1102),
        title='Security Eventlog Cleared', author='Jane Doe',
        reference='https://example.invalid/rule.yml', license='DRL-1.1',
    )
    ours = QueryTemplate(
        name='ours', description='', native_query='event_identifier:1102',
        data_types=(), mitre_techniques=(), category='x',
    )
    assert ours.attribution == ''
    assert 'by Jane Doe (DRL-1.1, https://example.invalid/rule.yml)' in (
        rule.attribution)


def test_sigma_templates_carry_drl_attribution():
    templates = _templates(_DATA / 'templates.d' / 'sigma_templates.yaml')
    assert templates
    for template in templates:
        assert template['author'] and template['license'] == 'DRL-1.1'
        assert template['reference'].startswith(
            'https://github.com/SigmaHQ/sigma/blob/')


def test_templates_use_plaso_field_names():
    """``event_id`` is not a Plaso field; it silently broadens queries."""
    for path in _FILES:
        for template in _templates(path):
            if template.get('filter'):
                fields = filters.fields_of(
                    filters.from_dict(template['filter']))
                assert 'event_id' not in fields, template['name']
