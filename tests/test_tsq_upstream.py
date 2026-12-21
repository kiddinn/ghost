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
"""Check Ghost's TSQ against upstream's parser and compiler.

Covers compiled filters, backend pipe stages, the prompt reference,
Lucene translations, repaired LLM output, the whole knowledge base and
every shipped filter template.

Opt-in, because it needs a Timesketch checkout and a Python >= 3.14
environment with the server's dependencies (pydantic,
clickhouse-connect, sqlalchemy, fastapi):

    GHOST_TSQ_SERVER=/path/to/timesketch/server \\
    GHOST_TSQ_PYTHON=/path/to/py314/bin/python \\
    pytest tests/test_tsq_upstream.py
"""

import json
import os
import subprocess

import pytest

from ghost_investigator.backends import filters
from ghost_investigator.backends.timesketch import dialect
from ghost_investigator.backends.timesketch import reference

from tests import test_from_lucene
from tests import test_template_filters
from tests import test_tsq_dialect
from tests import test_tsq_hygiene

SERVER = os.environ.get('GHOST_TSQ_SERVER')
PYTHON = os.environ.get('GHOST_TSQ_PYTHON')

pytestmark = pytest.mark.skipif(
    not (SERVER and PYTHON),
    reason='set GHOST_TSQ_SERVER and GHOST_TSQ_PYTHON to run',
)

_CHECK = '''
import json, sys
sys.path.insert(0, sys.argv[1])
from lib.query import parse_query, compile_parsed_search
from lib.query.sql.pipeline import compile_pipeline, PIPELINE_MAX_ROWS
out = {}
for q in json.load(sys.stdin):
    try:
        parsed, lang = parse_query(q, language_id="tsq")
        if parsed.operations:
            compile_pipeline(parsed, language_id=lang, case_sensitive=False,
                excluded_timelines=[], order="asc",
                include_timestamp_raw=False, max_rows=PIPELINE_MAX_ROWS,
                known_fields=None, columns=())
        else:
            compile_parsed_search(parsed, language_id=lang,
                case_sensitive=False, known_fields=frozenset())
        out[q] = None
    except Exception as e:
        out[q] = "%s: %s" % (type(e).__name__, getattr(e, "message", e))
print(json.dumps(out))
'''

# Pipe queries the backend builds (backend.py).
BACKEND_QUERIES = [
    '| stats min(timestamp) as first, max(timestamp) as last',
    '| top 50 data_type',
    '| stats distinct(user) as n0, values(user) as v0',
    'x | fields timestamp, timeline_id, event_id, message, data_type, '
    'user, "User Name" | head 1000',
    'x | count by bucket(timestamp, 1h) as bucket | sort bucket',
    '| stats distinct("User Name") as count',
    '| count by user, "Source IP" | sort -count | head 20',
    '| top 10 "User Name"',
    '"data_type":("a" OR "b") | stats count() as count, min(timestamp) '
    'as first, max(timestamp) as last by data_type',
    '(user:alice) AND datetime:["2026-01-01T00:00:00" TO *] | top 5 x',
]


def _reference_examples():
    """Example queries from the TERMS and PIPES sections.

    In those sections each indented line starts with a query, followed
    by two or more spaces and its description.
    """
    examples, section = [], None
    for line in reference.TSQ_REFERENCE.splitlines():
        if line and not line.startswith(' '):
            section = line.split()[0]
            continue
        if section not in ('TERMS', 'PIPES') or not line.startswith('  '):
            continue
        if line.strip().startswith(('Functions:', 'url_decode', 'parse_path')):
            continue
        query = line.strip().split('  ')[0].strip()
        if query:
            examples.append(query)
    return examples


def _filter_templates():
    """Every shipped ``filter:`` template, compiled to TSQ."""
    out = []
    # pylint: disable-next=protected-access
    for path in test_template_filters._FILES:
        # pylint: disable-next=protected-access
        for template in test_template_filters._templates(path):
            if template.get('filter'):
                out.append(dialect.compile_tsq(
                    filters.from_dict(template['filter'])))
    return out


def test_ghost_tsq_parses_upstream():
    queries = [q for _, q in test_tsq_dialect.COMPILED]
    queries += BACKEND_QUERIES + _reference_examples()
    queries += [q for _, q in test_from_lucene.TRANSLATIONS]
    queries += [q for _, q in test_tsq_hygiene.SANITIZED]
    queries += [q for _, q in test_from_lucene._data_queries() if q.strip()]
    queries += _filter_templates()
    queries = list(dict.fromkeys(queries))
    env = dict(os.environ, TIMESKETCH_SERVER_SETTINGS=os.path.join(
        SERVER, 'settings_example.toml'))
    proc = subprocess.run(
        [PYTHON, '-I', '-c', _CHECK, os.path.join(SERVER, 'src')],
        input=json.dumps(queries), capture_output=True, text=True,
        env=env, check=True, timeout=120,
    )
    failures = {q: e for q, e in json.loads(proc.stdout).items() if e}
    assert not failures
