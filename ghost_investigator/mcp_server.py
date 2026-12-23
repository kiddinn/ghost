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
"""Zero-dependency MCP stdio server exposing Ghost's guarded DFIR tools.

Lets interactive agents (Antigravity, Claude Code, Cursor, etc.) query
and annotate Timesketch sketches through Ghost's deterministic safety
and epistemic guardrails without running the full batch graph:

- ``untrusted.mark`` on every attacker-controlled event and schema line
- TSQ Lucene-habit sanitization, preflight validation, and 400 span errors
- ``RefLedger`` tracking so ``fetch_events`` and ``record_finding`` only
  cite events actually returned in this session
- ``coverage()`` enforcement for absence claims
- ``DedupingBackend`` in-session query and coverage reuse
- Agent-attributed annotations (``by_agent: true``) for tags, stars,
  and comments
"""

from __future__ import annotations

import argparse
import dataclasses
import json
import logging
import sys
from collections.abc import Callable
from typing import Any, TextIO

from ghost_investigator import evidence
from ghost_investigator import untrusted
from ghost_investigator.agentic import toolbox
from ghost_investigator.backends import base
from ghost_investigator.backends import caching
from ghost_investigator.backends import registry
from ghost_investigator.forensic_knowledge import QueryTemplateLibrary

logger = logging.getLogger(__name__)

PROTOCOL_VERSION = '2024-11-05'
SERVER_NAME = 'ghost-forensics'
SERVER_VERSION = '1.0.0'
STAR_LABEL = '__ts_star'

_SERVER_INSTRUCTIONS = (
    'Forensic investigation tools backed by Ghost and Timesketch (TSQ). '
    'Start with describe_sketch to inspect fields, data types, time bounds, '
    'and TSQ syntax traps. Every event ref is `timeline_id/event_id`. '
    'Before claiming an activity did NOT occur, verify the relevant '
    'data_type exists with check_coverage. ' + untrusted.CLAUSE
)

_TOOL_SPECS: list[dict[str, Any]] = [
    {
        'name': 'describe_sketch',
        'description': (
            'Describe a Timesketch sketch: total events, time range, '
            'available data_types, field names with sample values, and '
            'the TSQ query syntax reference (traps first).'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {
                    'type': 'string',
                    'description': '10-character sketch public ID.',
                },
            },
            'required': ['sketch_id'],
        },
    },
    {
        'name': 'tsq_search',
        'description': (
            'Search events with TSQ. Automatically sanitizes common Lucene '
            'habits (when sanitize=true), validates syntax, deduplicates '
            'identical queries, marks attacker-controlled text untrusted, '
            'and records returned event refs in the session RefLedger.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'query': {
                    'type': 'string',
                    'description': 'TSQ query string (supports pipes).',
                },
                'start': {
                    'type': 'string',
                    'description': 'Optional ISO-8601 UTC lower time bound.',
                },
                'end': {
                    'type': 'string',
                    'description': 'Optional ISO-8601 UTC upper time bound.',
                },
                'fields': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': 'Optional fields to project per event.',
                },
                'sanitize': {
                    'type': 'boolean',
                    'description': (
                        'Rewrite common Lucene habits to TSQ before sending '
                        '(default true).'
                    ),
                },
            },
            'required': ['sketch_id', 'query'],
        },
    },
    {
        'name': 'tsq_aggregate',
        'description': (
            'Run a backend aggregation: count_by (top values of field), '
            'histogram (bucketed over timestamp), distinct_count, or '
            'composite (comma-separated fields).'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'kind': {
                    'type': 'string',
                    'enum': [
                        'count_by', 'histogram', 'distinct_count', 'composite',
                    ],
                },
                'field': {
                    'type': 'string',
                    'description': (
                        'Field name (or comma-separated fields for composite).'
                    ),
                },
                'query': {
                    'type': 'string',
                    'description': 'Optional TSQ filter (default "*").',
                },
                'interval': {
                    'type': 'string',
                    'description': 'Histogram bucket size (e.g. 1h, 1d).',
                },
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 200},
                'start': {'type': 'string'},
                'end': {'type': 'string'},
            },
            'required': ['sketch_id', 'kind'],
        },
    },
    {
        'name': 'field_stats',
        'description': (
            'Return distinct count and top values for one field in a sketch.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'field': {'type': 'string'},
                'query': {'type': 'string'},
                'limit': {'type': 'integer', 'minimum': 1, 'maximum': 100},
            },
            'required': ['sketch_id', 'field'],
        },
    },
    {
        'name': 'fetch_events',
        'description': (
            'Fetch full attributes for specific event refs previously '
            'returned by tsq_search (format: "timeline_id/event_id").'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'refs': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': 'Event refs ("timeline_id/event_id").',
                },
                'fields': {
                    'type': 'array',
                    'items': {'type': 'string'},
                },
            },
            'required': ['sketch_id', 'refs'],
        },
    },
    {
        'name': 'check_coverage',
        'description': (
            'Check whether specific data_type values exist in the sketch and '
            'their earliest/latest timestamps and counts. Required before '
            'claiming absence in record_finding.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'data_types': {
                    'type': 'array',
                    'items': {'type': 'string'},
                },
                'start': {'type': 'string'},
                'end': {'type': 'string'},
            },
            'required': ['sketch_id', 'data_types'],
        },
    },
    {
        'name': 'recall_templates',
        'description': (
            'Recall proven forensic TSQ query templates (built-in, Sigma, '
            'LOLDrivers) matching a topic and filtered to data types present '
            'in the sketch.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'topic': {'type': 'string'},
            },
            'required': ['sketch_id', 'topic'],
        },
    },
    {
        'name': 'record_finding',
        'description': (
            'Validate and record a forensic finding through Ghost\'s '
            'epistemic gate: observed requires cited_events seen in this '
            'session; absent_in_covered_source requires absent_data_types '
            'verified present via check_coverage.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'status': {
                    'type': 'string',
                    'enum': [
                        'answered', 'partial', 'negative',
                        'unanswered', 'insufficient_data',
                    ],
                },
                'basis': {
                    'type': 'string',
                    'enum': [
                        'observed', 'inferred',
                        'absent_in_covered_source', 'not_tested',
                    ],
                },
                'summary': {'type': 'string'},
                'cited_events': {
                    'type': 'array',
                    'items': {'type': 'string'},
                },
                'absent_data_types': {
                    'type': 'array',
                    'items': {'type': 'string'},
                },
                'stance': {
                    'type': 'string',
                    'enum': ['supports', 'refutes', 'unclear'],
                },
            },
            'required': ['sketch_id', 'status', 'basis', 'summary'],
        },
    },
    {
        'name': 'annotate_events',
        'description': (
            'Write agent-attributed annotations (tags, star, and/or comment) '
            'to events in Timesketch.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'refs': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': 'Event refs ("timeline_id/event_id").',
                },
                'tags': {
                    'type': 'array',
                    'items': {'type': 'string'},
                },
                'star': {'type': 'boolean'},
                'comment': {'type': 'string'},
            },
            'required': ['sketch_id', 'refs'],
        },
    },
    {
        'name': 'sketch_link',
        'description': (
            'Generate a Timesketch web UI deep link (/sketch/<id>/events?q=) '
            'for a TSQ query.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {'type': 'string'},
                'query': {'type': 'string'},
            },
            'required': ['sketch_id', 'query'],
        },
    },
]


@dataclasses.dataclass
class ForensicSession:
    """Per-sketch stateful session backing MCP tool calls."""

    sketch_id: str
    backend: caching.DedupingBackend
    ledger: evidence.RefLedger
    schema: dict[str, Any]
    box: toolbox.WorkerToolbox


class GhostMCPServer:
    """MCP JSON-RPC 2.0 server exposing Ghost's guarded forensic tools."""

    def __init__(
        self,
        *,
        server_url: str | None = None,
        config_path: str | None = None,
        backend_factory: Callable[[str], base.SearchBackend] | None = None,
        template_library: Any = None,
        rows_per_search: int = 20,
        max_queries: int = 1000,
    ) -> None:
        self._server_url = server_url
        self._config_path = config_path
        self._backend_factory = backend_factory
        self._templates = template_library
        self._rows_per_search = rows_per_search
        self._max_queries = max_queries
        self._sessions: dict[str, ForensicSession] = {}

    def _template_library(self) -> Any:
        if self._templates is None:
            try:
                self._templates = QueryTemplateLibrary()
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning('Could not load QueryTemplateLibrary: %s', exc)
                self._templates = False
        return self._templates or None

    def _open_backend(self, sketch_id: str) -> base.SearchBackend:
        if self._backend_factory is not None:
            return self._backend_factory(sketch_id)
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.cli.setup import _connect
        sketch = _connect(sketch_id, self._server_url, self._config_path)
        return sketch.backend()

    def session(self, sketch_id: str) -> ForensicSession:
        """Return (or lazily open) the ``ForensicSession`` for ``sketch_id``."""
        key = (sketch_id or '').strip()
        if not key:
            raise ValueError('sketch_id is required')
        existing = self._sessions.get(key)
        if existing is not None:
            registry.activate(existing.backend.dialect)
            return existing
        raw = self._open_backend(key)
        registry.activate(raw.dialect)
        dedup = caching.DedupingBackend(raw)
        schema = dedup.describe_schema()
        ledger = evidence.RefLedger()
        fields = [
            f['name'] for f in (schema.get('fields') or [])
            if isinstance(f, dict) and f.get('name')
        ]
        data_types = list(schema.get('data_sources') or [])
        box = toolbox.WorkerToolbox(
            dedup,
            ledger,
            schema_fields=fields,
            template_library=self._template_library(),
            schema_data_types=data_types,
            caps=toolbox.Caps(
                max_queries=self._max_queries,
                max_tokens=0,
                rows_per_search=self._rows_per_search,
            ),
            sub_question='mcp:{0:s}'.format(key),
        )
        sess = ForensicSession(
            sketch_id=key, backend=dedup, ledger=ledger,
            schema=schema, box=box,
        )
        self._sessions[key] = sess
        return sess

    # -- tool implementations -----------------------------------------

    def _tool_describe_sketch(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        schema = sess.schema
        time_range = schema.get('time_range') or {}
        lines = [
            'Sketch: {0:s}'.format(sess.sketch_id),
            'Total events: {0}'.format(schema.get('total_events', '?')),
            'Time range: {0} to {1}'.format(
                time_range.get('min') or '?',
                time_range.get('max') or '?',
            ),
        ]
        sources = schema.get('data_sources') or []
        if sources:
            lines.append('Data types ({0:d}):'.format(len(sources)))
            lines.append(untrusted.mark(', '.join(str(s) for s in sources)))
        fields = schema.get('fields') or []
        if fields:
            lines.append('Fields ({0:d}):'.format(len(fields)))
            for fld in fields[:50]:
                name = fld.get('name', '')
                card = fld.get('cardinality')
                samples = fld.get('sample_values') or []
                desc = name
                if card is not None:
                    desc += ' (distinct={0})'.format(card)
                if samples:
                    preview = ', '.join(str(v)[:60] for v in samples[:5])
                    desc += ': ' + untrusted.mark(preview)
                lines.append('  - ' + desc)
        lines.append('')
        lines.append(sess.backend.dialect.reference())
        return '\n'.join(lines)

    def _tool_tsq_search(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        query = str(args.get('query') or '').strip()
        if not query:
            raise ValueError('query is required')
        note = ''
        if args.get('sanitize', True):
            sanitized = sess.backend.dialect.sanitize(query)
            if sanitized != query:
                note = 'Sanitized query: {0:s}\n'.format(sanitized)
                query = sanitized
        result = sess.box.search(
            query=query,
            start=str(args.get('start') or ''),
            end=str(args.get('end') or ''),
            fields=list(args.get('fields') or []) or None,
        )
        return note + result

    def _tool_tsq_aggregate(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        return sess.box.aggregate(
            kind=str(args.get('kind') or ''),
            field=str(args.get('field') or ''),
            query=str(args.get('query') or '*'),
            interval=str(args.get('interval') or '1d'),
            limit=int(args.get('limit') or 20),
            start=str(args.get('start') or ''),
            end=str(args.get('end') or ''),
        )

    def _tool_field_stats(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        return sess.box.field_stats(
            field=str(args.get('field') or ''),
            query=str(args.get('query') or '*'),
            limit=int(args.get('limit') or 15),
        )

    def _tool_fetch_events(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        refs = list(args.get('refs') or [])
        if not refs:
            raise ValueError('refs must be a non-empty list')
        return sess.box.fetch_events(
            refs=refs,
            fields=list(args.get('fields') or []) or None,
        )

    def _tool_check_coverage(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        data_types = list(args.get('data_types') or [])
        if not data_types:
            raise ValueError('data_types must be a non-empty list')
        return sess.box.coverage(
            data_types=data_types,
            start=str(args.get('start') or ''),
            end=str(args.get('end') or ''),
        )

    def _tool_recall_templates(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        return sess.box.recall_templates(str(args.get('topic') or ''))

    def _tool_record_finding(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        return sess.box.record_finding(
            status=str(args.get('status') or ''),
            basis=str(args.get('basis') or ''),
            summary=str(args.get('summary') or ''),
            cited_events=list(args.get('cited_events') or []) or None,
            absent_data_types=(
                list(args.get('absent_data_types') or []) or None
            ),
            stance=str(args.get('stance') or 'unclear'),
        )

    def _tool_annotate_events(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        raw_refs = list(args.get('refs') or [])
        if not raw_refs:
            raise ValueError('refs must be a non-empty list')
        refs: list[base.EventRef] = []
        for raw in raw_refs:
            parsed = toolbox.parse_ref(str(raw))
            if parsed is None:
                raise ValueError(
                    'Invalid event ref {0!r}; expected timeline_id/event_id'
                    .format(raw)
                )
            refs.append(parsed[0])
        tags = [str(t).strip() for t in (args.get('tags') or []) if str(t).strip()]
        star = bool(args.get('star', False))
        comment = str(args.get('comment') or '').strip()
        if not (tags or star or comment):
            raise ValueError('Provide at least one of tags, star, or comment')
        actions: list[str] = []
        try:
            if tags:
                sess.backend.tag_events(refs, tags)
                actions.append('tagged {0:d} event(s) with {1}'.format(
                    len(refs), ', '.join(tags)))
            if star:
                sess.backend.label_events(refs, STAR_LABEL)
                actions.append('starred {0:d} event(s)'.format(len(refs)))
            if comment:
                sess.backend.comment_events(refs, comment)
                actions.append('commented on {0:d} event(s)'.format(len(refs)))
        except NotImplementedError:
            return (
                'Server does not support event annotations yet; '
                'no write-backs were applied.'
            )
        return '; '.join(actions) + '.'

    def _tool_sketch_link(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        query = str(args.get('query') or '')
        return sess.backend.link_for(query)

    # -- JSON-RPC 2.0 dispatch ----------------------------------------

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        """Invoke one MCP tool by name and return its plain-text result."""
        dispatch = {
            'describe_sketch': self._tool_describe_sketch,
            'tsq_search': self._tool_tsq_search,
            'tsq_aggregate': self._tool_tsq_aggregate,
            'field_stats': self._tool_field_stats,
            'fetch_events': self._tool_fetch_events,
            'check_coverage': self._tool_check_coverage,
            'recall_templates': self._tool_recall_templates,
            'record_finding': self._tool_record_finding,
            'annotate_events': self._tool_annotate_events,
            'sketch_link': self._tool_sketch_link,
        }
        handler = dispatch.get(name)
        if handler is None:
            raise KeyError('Unknown tool: {0:s}'.format(name))
        return handler(arguments or {})

    def handle_message(self, message: dict[str, Any]) -> dict[str, Any] | None:
        """Handle one JSON-RPC 2.0 request/notification."""
        method = message.get('method')
        msg_id = message.get('id')
        params = message.get('params') or {}

        # Notifications have no id and expect no reply.
        if msg_id is None:
            return None

        if method == 'initialize':
            return _result(msg_id, {
                'protocolVersion': PROTOCOL_VERSION,
                'capabilities': {'tools': {}},
                'serverInfo': {
                    'name': SERVER_NAME,
                    'version': SERVER_VERSION,
                },
                'instructions': _SERVER_INSTRUCTIONS,
            })
        if method == 'ping':
            return _result(msg_id, {})
        if method == 'tools/list':
            return _result(msg_id, {'tools': _TOOL_SPECS})
        if method == 'tools/call':
            tool_name = str(params.get('name') or '')
            tool_args = params.get('arguments') or {}
            try:
                text = self.call_tool(tool_name, tool_args)
                return _result(msg_id, {
                    'content': [{'type': 'text', 'text': text}],
                    'isError': False,
                })
            except KeyError as exc:
                return _error(msg_id, -32601, str(exc))
            except Exception as exc:  # pylint: disable=broad-except
                logger.exception('MCP tool %s failed', tool_name)
                return _result(msg_id, {
                    'content': [{
                        'type': 'text',
                        'text': '{0:s}: {1!s}'.format(type(exc).__name__, exc),
                    }],
                    'isError': True,
                })
        return _error(msg_id, -32601, 'Method not found: {0!s}'.format(method))

    def serve_stdio(
        self,
        stdin: TextIO | None = None,
        stdout: TextIO | None = None,
    ) -> None:
        """Run the newline-delimited JSON-RPC 2.0 stdio loop."""
        inp = stdin or sys.stdin
        out = stdout or sys.stdout
        for raw_line in inp:
            line = raw_line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError as exc:
                reply = _error(None, -32700, 'Parse error: {0!s}'.format(exc))
            else:
                if not isinstance(message, dict):
                    reply = _error(None, -32600, 'Invalid Request')
                else:
                    reply = self.handle_message(message)
            if reply is not None:
                out.write(json.dumps(reply, ensure_ascii=False) + '\n')
                out.flush()


def _result(msg_id: Any, payload: dict[str, Any]) -> dict[str, Any]:
    return {'jsonrpc': '2.0', 'id': msg_id, 'result': payload}


def _error(msg_id: Any, code: int, message: str) -> dict[str, Any]:
    return {
        'jsonrpc': '2.0',
        'id': msg_id,
        'error': {'code': code, 'message': message},
    }


def main(argv: list[str] | None = None) -> None:
    """CLI entry point for ``ghost-mcp``."""
    parser = argparse.ArgumentParser(
        prog='ghost-mcp',
        description='MCP stdio server for Ghost forensic tools over Timesketch.',
    )
    parser.add_argument(
        '--server', '--host', dest='server', default=None,
        help='Timesketch server URL (defaults to TIMESKETCH_SERVER_URL).',
    )
    parser.add_argument(
        '--config', dest='config_path', default=None,
        help='Optional path to Ghost investigator YAML config.',
    )
    parser.add_argument(
        '--rows-per-search', type=int, default=20,
        help='Max events returned per tsq_search call (default 20).',
    )
    ns = parser.parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.WARNING)
    server = GhostMCPServer(
        server_url=ns.server,
        config_path=ns.config_path,
        rows_per_search=ns.rows_per_search,
    )
    server.serve_stdio()


if __name__ == '__main__':
    main()
