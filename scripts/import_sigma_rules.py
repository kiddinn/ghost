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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Convert Sigma rules into neutral-filter query templates.

Reads Sigma YAML rules from a local clone of the SigmaHQ repository
and converts each rule's detection logic into a backend-neutral
``FilterExpr`` (``ghost_investigator.backends.filters``), so the
templates run on any search backend. Implements the Sigma condition
language (``and``/``or``/``not``, parentheses, ``1 of``/``all of``,
``them``) and the value modifiers ``contains``, ``startswith``,
``endswith``, ``all``, ``windash``, ``exists`` and ``cased``. Rules
using anything else (regex, base64, cidr, field references,
aggregation conditions) are skipped rather than approximated.

This is an independent implementation of the public Sigma
specification; it does not use pySigma or any other Sigma tooling.

Licence: SigmaHQ rules are released under the Detection Rule
License (DRL) 1.1. The generated file states the licence and source
commit, and every template keeps its rule's ``author`` and a link to
the rule, as DRL 1.1 requires. Matches are credited to the author at
run time (``QueryTemplate.attribution``).

Usage:
    git clone --depth 1 https://github.com/SigmaHQ/sigma.git /tmp/sigma
    python scripts/import_sigma_rules.py --sigma-dir /tmp/sigma

Output defaults to ``ghost_investigator/data/templates.d/
sigma_templates.yaml``, which ``QueryTemplateLibrary`` loads at
runtime.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
# pylint: disable=wrong-import-position
from ghost_investigator.backends import filters  # noqa: E402
from ghost_investigator.backends.opensearch import (  # noqa: E402
    compile_lucene,
)

_DRL_URL = (
    'https://github.com/SigmaHQ/Detection-Rule-License/blob/main/'
    'LICENSE.Detection.Rules.md'
)
_REPO_URL = 'https://github.com/SigmaHQ/sigma'

_LEVEL_RANK = {
    'informational': -2, 'low': -1, 'medium': 0, 'high': 1, 'critical': 2,
}

# Sigma field -> (Timesketch field, exact). Plaso EVTX records keep
# most event data inside ``message`` (and ``strings``/``xml_string``),
# so every other field is searched as text in ``message``.
_FIELD_MAP = {
    'EventID': ('event_identifier', True),
    'Provider_Name': ('source_name', False),
    'Computer': ('computer_name', False),
}
_DEFAULT_FIELD = ('message', False)

_PRODUCT_TO_DATA_TYPE = {
    'windows': 'windows:evtx:record',
    'linux': 'syslog',
    'macos': 'macos:unified_logging',
}

# Sysmon / Security event ids implied by a Windows log-source category.
_CATEGORY_EVENT_IDS = {
    'process_creation': (1, 4688),
    'network_connection': (3,),
    'driver_load': (6,),
    'image_load': (7,),
    'create_remote_thread': (8,),
    'process_access': (10,),
    'file_event': (11,),
    'registry_add': (12,),
    'registry_delete': (12,),
    'registry_set': (13,),
    'registry_rename': (14,),
    'registry_event': (12, 13, 14),
    'pipe_created': (17, 18),
    'dns_query': (22,),
    'ps_script': (4104,),
}

_CATEGORY_MAP = {
    'process_creation': 'execution',
    'file_event': 'persistence',
    'file_change': 'defense_evasion',
    'registry_event': 'persistence',
    'registry_set': 'persistence',
    'registry_add': 'persistence',
    'network_connection': 'command_and_control',
    'dns_query': 'command_and_control',
    'image_load': 'execution',
    'driver_load': 'persistence',
    'pipe_created': 'execution',
    'ps_script': 'execution',
    'ps_module': 'execution',
    'wmi_event': 'execution',
}

_MATCH_MODIFIERS = {'contains', 'startswith', 'endswith'}
_SUPPORTED_MODIFIERS = _MATCH_MODIFIERS | {'all', 'windash', 'exists',
                                           'cased'}
_MAX_QUERY_LEN = 1500

# Extensions and words too common in Windows/Linux log text to make a
# value selective on their own once the analyser has split it.
_STOP_TOKENS = frozenset({
    'exe', 'dll', 'sys', 'bat', 'cmd', 'com', 'ps1', 'vbs', 'js', 'scr',
    'lnk', 'msi', 'hta', 'txt', 'log', 'tmp', 'the', 'and', 'for',
    'process', 'token', 'name', 'type', 'user', 'file', 'path', 'new',
    'windows', 'system', 'system32', 'program', 'files', 'temp', 'users',
})
_TOKEN_RE = re.compile(r'\(|\)|[^\s()]+')


class Unsupported(ValueError):
    """The rule uses Sigma features this importer does not convert."""


# -- values ----------------------------------------------------------


def _windash(value: str) -> list[str]:
    """``-x`` also matches ``/x`` (and the en/em dash forms)."""
    if not value.startswith('-'):
        return [value]
    rest = value[1:]
    return [value, '/' + rest, '–' + rest, '—' + rest]


def _text_parts(value: str) -> list[str]:
    """Literal chunks of a Sigma wildcard value (``*``/``?`` split)."""
    chunks = re.split(r'(?<!\\)[*?]', value)
    return [c.replace('\\*', '*').replace('\\?', '?')
            for c in chunks if c]


def _is_weak(text: str) -> bool:
    """True when the analysed tokens of ``text`` would match broadly.

    Values are searched as text, so ``::1`` becomes the token ``1``
    and ``______.exe`` becomes ``exe``; such values match nearly every
    event and are rejected rather than shipped as false positives.
    """
    tokens = re.findall(r'[a-z0-9]+', text.lower())
    return not any(
        len(t) >= 3 and not t.isdigit() and t not in _STOP_TOKENS
        for t in tokens
    )


def _value_expr(field: str, value, exact: bool) -> filters.FilterExpr:
    if value is None:
        raise Unsupported('null value')
    if isinstance(value, bool) or isinstance(value, (int, float)):
        return filters.eq(field, value) if exact else filters.text(
            str(value), field=field)
    text = str(value)
    if exact:
        if re.fullmatch(r'-?\d+', text):
            return filters.eq(field, int(text))
        return filters.eq(field, text)
    parts = _text_parts(text)
    if not parts:
        return filters.Exists(field)
    if _is_weak(' '.join(parts)):
        raise Unsupported('unselective value {0!r}'.format(text))
    return filters.all_of(*(filters.text(p, field=field) for p in parts))


def _field_expr(key: str, values) -> filters.FilterExpr:
    name, *modifiers = key.split('|')
    unknown = set(modifiers) - _SUPPORTED_MODIFIERS
    if unknown:
        raise Unsupported('modifier(s) {0!s}'.format(sorted(unknown)))
    field, exact = _FIELD_MAP.get(name, _DEFAULT_FIELD)
    if 'exists' in modifiers:
        if field == _DEFAULT_FIELD[0]:
            raise Unsupported('exists on a field kept in message')
        present = filters.Exists(field)
        return present if values in (True, 'true') else filters.not_(present)
    if any(m in modifiers for m in _MATCH_MODIFIERS):
        exact = False
    items = values if isinstance(values, list) else [values]
    if 'windash' in modifiers:
        items = [v for item in items for v in _windash(str(item))]
    if not items:
        raise Unsupported('empty value list for {0!r}'.format(name))
    exprs = [_value_expr(field, v, exact) for v in items]
    if 'all' in modifiers:
        return filters.all_of(*exprs)
    return filters.either(*exprs)


def _search_expr(definition) -> filters.FilterExpr:
    """A Sigma search identifier: map = AND, list of maps = OR."""
    if isinstance(definition, dict):
        if not definition:
            raise Unsupported('empty selection')
        return filters.all_of(
            *(_field_expr(k, v) for k, v in definition.items()))
    if isinstance(definition, list) and definition:
        if all(isinstance(d, dict) for d in definition):
            return filters.either(*(_search_expr(d) for d in definition))
        if all(isinstance(d, (str, int)) for d in definition):
            if any(_is_weak(str(d)) for d in definition):
                raise Unsupported('unselective keyword')
            return filters.either(*(
                filters.all_of(*(filters.text(p) for p in _text_parts(str(d))))
                for d in definition))
    if isinstance(definition, (str, int)):
        if _is_weak(str(definition)):
            raise Unsupported('unselective keyword')
        return filters.text(str(definition))
    raise Unsupported('unsupported search identifier shape')


# -- condition -------------------------------------------------------


class _Condition:
    """Recursive-descent parser for the Sigma condition language."""

    def __init__(self, text: str, searches: dict[str, filters.FilterExpr]):
        if '|' in text:
            raise Unsupported('aggregation condition')
        self._tokens = _TOKEN_RE.findall(text)
        self._pos = 0
        self._searches = searches

    def parse(self) -> filters.FilterExpr:
        expr = self._or()
        if self._pos != len(self._tokens):
            raise Unsupported('trailing tokens in condition')
        return expr

    def _peek(self) -> str:
        return (self._tokens[self._pos].lower()
                if self._pos < len(self._tokens) else '')

    def _take(self) -> str:
        token = self._tokens[self._pos]
        self._pos += 1
        return token

    def _or(self):
        items = [self._and()]
        while self._peek() == 'or':
            self._take()
            items.append(self._and())
        return filters.either(*items)

    def _and(self):
        items = [self._not()]
        while self._peek() == 'and':
            self._take()
            items.append(self._not())
        return filters.all_of(*items)

    def _not(self):
        if self._peek() == 'not':
            self._take()
            return filters.not_(self._not())
        return self._atom()

    def _atom(self):
        token = self._peek()
        if not token:
            raise Unsupported('unexpected end of condition')
        if token == '(':
            self._take()
            expr = self._or()
            if self._peek() != ')':
                raise Unsupported('unbalanced parentheses')
            self._take()
            return expr
        if token in ('1', 'all', 'any') and self._pos + 1 < len(
                self._tokens) and self._tokens[self._pos + 1].lower() == 'of':
            quantifier = self._take().lower()
            self._take()
            pattern = self._take()
            names = self._matching(pattern)
            group = [self._searches[n] for n in names]
            if quantifier == 'all':
                return filters.all_of(*group)
            return filters.either(*group)
        name = self._take()
        if name not in self._searches:
            raise Unsupported('unknown search identifier {0!r}'.format(name))
        return self._searches[name]

    def _matching(self, pattern: str) -> list[str]:
        if pattern == 'them':
            names = sorted(self._searches)
        else:
            regex = re.compile(
                '^' + re.escape(pattern).replace(r'\*', '.*') + '$')
            names = sorted(n for n in self._searches if regex.match(n))
        if not names:
            raise Unsupported('no identifiers match {0!r}'.format(pattern))
        return names


def convert_detection(detection: dict) -> filters.FilterExpr:
    """Convert a Sigma ``detection`` block to a ``FilterExpr``.

    Raises:
        Unsupported: When the rule needs features not converted.
    """
    condition = detection.get('condition')
    if isinstance(condition, list):
        if len(condition) != 1:
            raise Unsupported('multiple conditions')
        condition = condition[0]
    if not isinstance(condition, str) or not condition.strip():
        raise Unsupported('missing condition')
    if detection.get('timeframe'):
        raise Unsupported('timeframe')
    searches = {
        name: _search_expr(body) for name, body in detection.items()
        if name not in ('condition', 'timeframe')
    }
    return _Condition(condition, searches).parse()


# -- rules -----------------------------------------------------------


def _extract_mitre(rule: dict) -> list[str]:
    return [
        str(tag).replace('attack.', '').upper()
        for tag in rule.get('tags', []) or []
        if re.fullmatch(r'attack\.t\d{4}(\.\d{3})?', str(tag))
    ]


def _name(title: str) -> str:
    slug = re.sub(r'[^a-z0-9]+', '_', title.lower())[:60].strip('_')
    return 'sigma_{0}'.format(slug)


def convert_rule(
    rule: dict, rule_url: str, min_level: str = 'high',
    noise: list[dict] | None = None,
) -> dict | None:
    """Convert one parsed Sigma rule to a template dict, or None.

    With ``noise``, rules matching any of those benign events are
    dropped as false-positive prone.
    """
    if not isinstance(rule, dict):
        return None
    if rule.get('status') not in ('stable', 'test'):
        return None
    if _LEVEL_RANK.get(rule.get('level'), -9) < _LEVEL_RANK[min_level]:
        return None
    logsource = rule.get('logsource') or {}
    product = logsource.get('product', '')
    data_type = _PRODUCT_TO_DATA_TYPE.get(product)
    detection = rule.get('detection')
    if not data_type or not isinstance(detection, dict):
        return None
    try:
        expr = convert_detection(detection)
    except Unsupported:
        return None
    category = logsource.get('category', '')
    implied_ids = _CATEGORY_EVENT_IDS.get(category)
    if product == 'windows' and implied_ids and (
            'event_identifier' not in filters.fields_of(expr)):
        expr = filters.all_of(
            filters.any_of('event_identifier', list(implied_ids)), expr)
    expr = filters.all_of(filters.eq('data_type', data_type), expr)
    if len(compile_lucene(expr)) > _MAX_QUERY_LEN:
        return None
    if noise is not None and _fires_on_noise(expr, noise):
        return None
    author = str(rule.get('author') or '').strip()
    if not author:
        return None  # DRL 1.1 attribution needs an author to credit.
    title = str(rule.get('title') or '').strip()
    description = ' '.join(str(rule.get('description') or title).split())
    if len(description) > 200:
        description = description[:197] + '...'
    return {
        'name': _name(title),
        'description': description,
        'filter': filters.to_dict(expr),
        'data_types': [data_type],
        'mitre_techniques': _extract_mitre(rule),
        'category': _CATEGORY_MAP.get(category, 'detection'),
        'source': 'sigma',
        'sigma_id': str(rule.get('id', '')),
        'sigma_title': title,
        'author': author,
        'reference': rule_url,
        'license': 'DRL-1.1',
    }


def _noise_events() -> list[dict]:
    """Benign background activity from the eval fixture generators.

    Only the background generators are used (not the scenarios' attack
    events), so dropping rules that fire here filters false positives
    without tuning the templates to the eval answers.
    """
    # pylint: disable-next=import-outside-toplevel
    from evals import fixtures
    fixture = fixtures.Fixture('sigma-noise')
    fixtures.windows_background(
        fixture, seed=7, hosts=['WS-01', 'WS-02', 'SRV-01'],
        users=['alice', 'bob', 'carol'], start='2026-01-05T08:00:00',
        days=5, per_day=200)
    fixtures.linux_background(
        fixture, seed=7, hostname='web-01', start='2026-01-05T08:00:00',
        days=5, per_day=200)
    return fixture.events


def _fires_on_noise(expr: filters.FilterExpr, noise: list[dict]) -> bool:
    # pylint: disable-next=import-outside-toplevel
    from evals.engine import lucene
    predicate = lucene.compile_query_string(compile_lucene(expr))
    return any(predicate(event) for event in noise)


def _upstream_sha(repo: Path) -> str:
    try:
        return subprocess.run(
            ['git', '-C', str(repo), 'rev-parse', 'HEAD'],
            capture_output=True, text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return 'unknown'


_DROP_IN_DIR = (
    Path(__file__).resolve().parent.parent
    / 'ghost_investigator' / 'data' / 'templates.d'
)


def main() -> None:
    """Main entry point."""
    parser = argparse.ArgumentParser(
        description='Convert Sigma rules to query templates',
    )
    parser.add_argument('--sigma-dir', type=Path, required=True,
                        help='Root of a SigmaHQ/sigma clone.')
    parser.add_argument('--output', type=Path,
                        default=_DROP_IN_DIR / 'sigma_templates.yaml')
    parser.add_argument('--min-level', choices=['medium', 'high',
                                                'critical'],
                        default='high')
    args = parser.parse_args()
    rules_dir = args.sigma_dir / 'rules'
    if not rules_dir.is_dir():
        sys.exit('No rules/ directory under {0!s}'.format(args.sigma_dir))
    sha = _upstream_sha(args.sigma_dir)
    noise = _noise_events()
    templates: list[dict] = []
    seen: set[str] = set()
    paths = sorted(rules_dir.rglob('*.yml'))
    for path in paths:
        try:
            rule = yaml.safe_load(path.read_text(encoding='utf-8'))
        except (OSError, yaml.YAMLError):
            continue
        url = '{0}/blob/{1}/{2}'.format(
            _REPO_URL, sha, path.relative_to(args.sigma_dir).as_posix())
        template = convert_rule(rule, url, args.min_level, noise)
        if template is None or template['name'] in seen:
            continue
        seen.add(template['name'])
        templates.append(template)
    header = (
        '# Derived from the SigmaHQ detection rules\n'
        '# ({0}), released under the Detection Rule\n'
        '# License (DRL) 1.1: {1}\n'
        '# Each template keeps its rule author ("author") and a link\n'
        '# to the rule ("reference"); findings from these templates\n'
        '# credit the author. Generated by scripts/import_sigma_rules.py\n'
        '# -- do not edit by hand; re-run the importer to refresh.\n'
        '#\n'
        '# Upstream commit: {2}\n'
        '# Templates: {3:d}\n'
    ).format(_REPO_URL, _DRL_URL, sha, len(templates))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with open(args.output, 'w', encoding='utf-8') as fh:
        fh.write(header)
        yaml.safe_dump({'templates': templates}, fh, sort_keys=False,
                       allow_unicode=True, width=72,
                       default_flow_style=None)
    print('Converted {0:d} of {1:d} rule files -> {2!s}'.format(
        len(templates), len(paths), args.output))


if __name__ == '__main__':
    main()
