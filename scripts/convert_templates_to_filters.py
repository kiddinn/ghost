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
"""Rewrite query templates from Lucene text to the neutral filter form.

For each template with a ``query_string``, parse it into a
``FilterExpr`` and accept the conversion only if it is faithful:
the compiled Lucene must re-parse to the same expression, and the
original and compiled queries must match the same events in every
eval scenario's fixture corpus. Accepted entries get a ``filter:``
block in place of ``query_string``; the rest keep their Lucene text
(it still works on OpenSearch). Edits are textual, so comments and
layout in hand-written files survive.

Usage:
    python scripts/convert_templates_to_filters.py FILE [FILE ...]
    python scripts/convert_templates_to_filters.py --check FILE
"""

import argparse
import pathlib
import re
import sys

import yaml

_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT))

# pylint: disable=wrong-import-position
from evals import scenarios  # noqa: E402
from evals.engine import lucene  # noqa: E402
from evals.engine import matching  # noqa: E402
from ghost_investigator.backends import filters  # noqa: E402
from ghost_investigator.backends.opensearch import (  # noqa: E402
    compile_lucene,
    lucene_parse,
)

_KEY_RE = re.compile(r'^(?P<indent>\s*)(?:- )?query_string:')


def _corpus() -> list[dict]:
    events = []
    for name in scenarios.SCENARIOS:
        events.extend(scenarios.build(name).fixture.events)
    return events


def _matches(query: str, events: list[dict]) -> frozenset | None:
    try:
        predicate = lucene.compile_query_string(query)
    except (matching.QueryParseError, matching.UnsupportedQueryError):
        return None
    return frozenset(i for i, e in enumerate(events) if predicate(e))


def convert(query: str, events: list[dict]):
    """Return ``(expr, reason)``; ``expr`` is None when rejected."""
    try:
        expr = lucene_parse.parse(query)
    except lucene_parse.Unconvertible as exception:
        return None, str(exception)
    compiled = compile_lucene(expr)
    try:
        if lucene_parse.parse(compiled) != expr:
            return None, 'round trip changed the expression'
    except lucene_parse.Unconvertible as exception:
        return None, 'compiled form does not re-parse: {0!s}'.format(
            exception)
    original = _matches(query, events)
    if original is None:
        return None, 'original does not parse in the eval engine'
    if _matches(compiled, events) != original:
        return None, 'matches different events'
    return expr, ''


def _block_end(lines: list[str], start: int, indent: int) -> int:
    """Index after the value lines of the key at ``start``."""
    end = start + 1
    while end < len(lines):
        line = lines[end]
        if line.strip() and (len(line) - len(line.lstrip())) <= indent:
            break
        end += 1
    while end > start + 1 and not lines[end - 1].strip():
        end -= 1
    return end


def rewrite(path: pathlib.Path, check: bool) -> tuple[int, int]:
    """Convert one file; returns ``(converted, kept)``."""
    text = path.read_text(encoding='utf-8')
    entries = (yaml.safe_load(text) or {}).get('templates', [])
    queries = [e.get('query_string') for e in entries
               if isinstance(e, dict) and e.get('query_string')]
    events = _corpus()
    lines = text.splitlines(keepends=True)
    out: list[str] = []
    converted = kept = 0
    position = 0
    i = 0
    while i < len(lines):
        match = _KEY_RE.match(lines[i])
        if not match:
            out.append(lines[i])
            i += 1
            continue
        key_indent = len(match.group('indent')) + (
            2 if lines[i].lstrip().startswith('- ') else 0)
        end = _block_end(lines, i, key_indent)
        query = queries[position]
        position += 1
        expr, reason = convert(query, events)
        if expr is None:
            kept += 1
            print('keep  {0:s}: {1:s}'.format(query[:70], reason))
            out.extend(lines[i:end])
        else:
            converted += 1
            dumped = yaml.safe_dump(
                {'filter': filters.to_dict(expr)}, sort_keys=False,
                default_flow_style=None, width=72,
            )
            prefix = lines[i][:len(lines[i]) - len(lines[i].lstrip())]
            if lines[i].lstrip().startswith('- '):
                prefix += '- '
            pad = ' ' * key_indent
            body = dumped.splitlines(keepends=True)
            out.append(prefix + body[0])
            out.extend(pad + line for line in body[1:])
        i = end
    if position != len(queries):
        raise SystemExit('{0!s}: matched {1:d} of {2:d} query_string keys'
                         .format(path, position, len(queries)))
    if not check:
        path.write_text(''.join(out), encoding='utf-8')
    return converted, kept


def main() -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('files', nargs='+', type=pathlib.Path)
    parser.add_argument('--check', action='store_true',
                        help='Report only; do not write.')
    args = parser.parse_args()
    for path in args.files:
        converted, kept = rewrite(path, args.check)
        print('{0!s}: {1:d} converted, {2:d} kept as Lucene'.format(
            path, converted, kept))
    return 0


if __name__ == '__main__':
    sys.exit(main())
