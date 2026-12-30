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
import re
import sys
from collections.abc import Callable
from typing import Any, TextIO

from ghost_investigator import anti_forensics
from ghost_investigator import evidence
from ghost_investigator import forensic_knowledge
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
    'Use list_sketches to discover available sketch IDs, and start with '
    'describe_sketch to inspect per-timeline bounds, data types, '
    'evidence visibility caveats (missing artifact classes), prioritized '
    'fields, and TSQ syntax traps. Every event ref is '
    '`timeline_id/event_id`. When both host and network timelines exist, '
    'run check_clock_skew to check TimeZoneInformation and cross-timeline '
    'UTC offsets before building a chronology. Before claiming an activity '
    'did NOT occur, verify the relevant data_type exists with '
    'check_coverage. In record_finding, separate direct observed_facts from '
    'inferred_claims (such as timing/size correlation over opaque/encrypted '
    'traffic) and attach caveats. Before compiling a final report, call '
    'audit_session to check for protocol/persistence/clock-skew/overclaim '
    'warnings and collect mandatory Evidence Boundaries caveats. '
    + untrusted.CLAUSE
)

_TOOL_SPECS: list[dict[str, Any]] = [
    {
        'name': 'list_sketches',
        'description': (
            'List Timesketch sketches accessible to the configured API key, '
            'returning each sketch\'s 10-character public ID, name, '
            'description, event/timeline counts, and metadata. Pass optional '
            'query to filter sketches by ID, name, or description.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'query': {
                    'type': 'string',
                    'description': (
                        'Optional case-insensitive substring filter on '
                        'sketch ID, name, or description.'
                    ),
                },
                'limit': {
                    'type': 'integer',
                    'minimum': 1,
                    'maximum': 200,
                    'description': (
                        'Maximum number of sketches to return (default 50).'
                    ),
                },
            },
        },
    },
    {
        'name': 'describe_sketch',
        'description': (
            'Describe a Timesketch sketch: total events, per-timeline event '
            'counts and exact timestamp bounds, available data_types, '
            'evidence visibility caveats (missing artifact classes), '
            'DFIR-prioritized fields with sample values, and the TSQ query '
            'syntax reference (traps first). Pass optional field_filter to '
            'list all matching fields beyond the prioritized summary.'
        ),
        'inputSchema': {
            'type': 'object',
            'properties': {
                'sketch_id': {
                    'type': 'string',
                    'description': '10-character sketch public ID.',
                },
                'field_filter': {
                    'type': 'string',
                    'description': (
                        'Optional case-insensitive substring to list matching '
                        'field names across ALL fields in the sketch.'
                    ),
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
            'verified present via check_coverage. Separate direct '
            'observed_facts from inferred_claims (timing/size correlation '
            'over encrypted/opaque streams) and attach caveats.'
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
                'observed_facts': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': (
                        'Facts directly visible in cited event fields.'
                    ),
                },
                'inferred_claims': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': (
                        'Timing/size correlations or attributions not '
                        'directly observed in plaintext logs or payloads.'
                    ),
                },
                'caveats': {
                    'type': 'array',
                    'items': {'type': 'string'},
                    'description': (
                        'Missing artifact classes, encrypted streams, or '
                        'scope limits qualifying this finding.'
                    ),
                },
            },
            'required': ['sketch_id', 'status', 'basis', 'summary'],
        },
    },
    {
        'name': 'audit_session',
        'description': (
            'Run Ghost\'s deterministic pre-report audit on the current '
            'session: lists all recorded findings (split into observed_facts '
            'vs inferred_claims and caveats), flags epistemic/completeness '
            'warnings (port-vs-TLS mismatches, opaque C2 payload overclaims, '
            'unswept Autoruns/Run persistence, unverified NTFS move paths, '
            '"etc." enumerations, unchecked clock skew), and outputs '
            'mandatory Evidence Boundaries caveats.'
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
        'name': 'check_clock_skew',
        'description': (
            'Inspect Windows TimeZoneInformation registry entries and '
            'correlate host vs. network timeline anchors (HTTP downloads, '
            'RDP logons, HTTP Date headers) to detect clock skew and '
            'identify the authoritative True UTC reference.'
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
    timelines: list[dict[str, Any]] | None = None
    clock_skew: anti_forensics.ClockSkewReport | None = None


_HTTPS_CLAIM_RE = re.compile(r'\b(?:https|t1071\.001)\b', re.IGNORECASE)
_ETC_RE = re.compile(r'\betc\.(?!\w)', re.IGNORECASE)
_C2_CONTEXT_RE = re.compile(
    r'\b(?:c2|meterpreter|beacon|encrypted|tls|https)\b', re.IGNORECASE,
)
_OPAQUE_CMD_RE = re.compile(
    r'(?:issued\s+a\s+\w+\s+command|\brm\s+\S+|command\s+sent|'
    r'decrypted\s+\w+|exfiltrated\s+payload|\b\d[\d,]*\s*(?:b|bytes?)\b'
    r'.{0,30}payload)',
    re.IGNORECASE,
)
_PERSISTENCE_CLAIM_RE = re.compile(
    r'\b(?:persistence|eradication|7045|windows\s+service|service\s+installed|'
    r'coreupdater)\b',
    re.IGNORECASE,
)
_SYSTEM32_DL_RE = re.compile(
    r'download\w*.{0,80}(?:system32|\\windows\\)', re.IGNORECASE,
)


def _lint_finding_item(
    finding: toolbox.RecordedFinding,
    *,
    data_sources_lower: set[str],
    missing_visibility: set[str],
    query_log: list[dict[str, Any]],
) -> list[str]:
    """Run deterministic epistemic lint rules on one recorded finding."""
    warnings: list[str] = []
    observed_blob = ' '.join([finding.summary, *finding.observed_facts])
    full_blob = ' '.join(
        [finding.summary, *finding.observed_facts, *finding.inferred_claims]
    )

    if _HTTPS_CLAIM_RE.search(full_blob) and any(
        'network:tls' in src for src in data_sources_lower
    ):
        tls_verified = any(
            'network:tls' in str(entry.get('query', '')).lower()
            and int(entry.get('hits') or 0) > 0
            for entry in query_log
        )
        if not tls_verified:
            warnings.append(
                'WARNING [protocol_unverified]: Finding cites HTTPS / '
                'T1071.001, but no network:tls query with hits verified a '
                'TLS handshake in this session. Port 443 alone does not '
                'prove HTTPS (could be raw TCP / T1095 / T1571).'
            )

    if (
        'packet_payloads_and_decryption' in missing_visibility
        and finding.basis.value == 'observed'
        and not finding.inferred_claims
        and _C2_CONTEXT_RE.search(observed_blob)
        and _OPAQUE_CMD_RE.search(observed_blob)
    ):
        warnings.append(
            'WARNING [opaque_payload_overclaim]: Sketch lacks decrypted '
            'network payloads (packet_payloads_and_decryption missing). '
            'Command or payload attribution over encrypted/opaque C2 '
            'streams must be listed in inferred_claims (timing/size '
            'correlation), not stated as observed plaintext.'
        )

    if _ETC_RE.search(full_blob):
        warnings.append(
            'WARNING [unverified_enumeration]: Finding uses "etc." — '
            'run tsq_aggregate(count_by) and state the exact distinct set '
            'instead of extrapolating.'
        )

    if _SYSTEM32_DL_RE.search(observed_blob) and any(
        'usn' in src for src in data_sources_lower
    ):
        usn_checked = any(
            any(
                tok in str(entry.get('query', '')).lower()
                for tok in ('rename', 'partial', 'downloads', 'usn')
            )
            for entry in query_log
        )
        if not usn_checked:
            warnings.append(
                'WARNING [ntfs_move_unverified]: Finding states a file was '
                'downloaded directly into System32/Windows, but same-volume '
                'NTFS moves preserve $SI timestamps. Check USN $J rename / '
                '.partial / Downloads records before claiming the original '
                'download path.'
            )

    return warnings


def _lint_session(sess: ForensicSession) -> list[str]:
    """Run all deterministic finding-level and session-level audit checks."""
    sources = [str(s).lower() for s in (sess.schema.get('data_sources') or ())]
    sources_set = set(sources)
    visibility = (
        sess.schema.get('visibility')
        or forensic_knowledge.assess_visibility(sources)
    )
    missing_vis = set(visibility.get('missing') or ())
    present_vis = set(visibility.get('present') or ())
    query_log = sess.box.query_log
    warnings: list[str] = []

    for idx, finding in enumerate(sess.box.findings, 1):
        for warn in _lint_finding_item(
            finding,
            data_sources_lower=sources_set,
            missing_visibility=missing_vis,
            query_log=query_log,
        ):
            warnings.append('Finding #{0:d}: {1:s}'.format(idx, warn))

    # Session-level persistence completeness check.
    has_run_or_autoruns = any(
        'autoruns' in src or 'registry:run' in src for src in sources_set
    )
    mentions_persistence = any(
        _PERSISTENCE_CLAIM_RE.search(
            ' '.join([f.summary, *f.observed_facts, *f.inferred_claims])
        )
        for f in sess.box.findings
    )
    if has_run_or_autoruns and mentions_persistence:
        swept = any(
            any(
                tok in str(entry.get('query', '')).lower()
                for tok in (
                    'autoruns', 'registry:run', 'currentversion',
                    'entry_location',
                )
            )
            for entry in query_log
        )
        if not swept:
            warnings.append(
                'WARNING [persistence_sweep_incomplete]: Sketch contains '
                'Autoruns / registry Run-key timelines, which were not '
                'queried in this session. Do not claim a complete '
                'persistence sweep or full eradication IOC list without '
                'checking Run keys and Autoruns.'
            )

    # Session-level clock-skew check.
    has_both_clocks = 'network_metadata' in present_vis and (
        'host_event_logs' in present_vis
        or 'filesystem_timeline' in present_vis
    )
    if has_both_clocks:
        if sess.clock_skew is None:
            warnings.append(
                'WARNING [clock_skew_unchecked]: Sketch contains both host '
                'and network timelines, and check_clock_skew has not been '
                'run. Run check_clock_skew before compiling a chronology '
                'and normalize every section to ONE canonical True UTC clock.'
            )
        elif sess.clock_skew.skew_detected:
            offset_s = sess.clock_skew.median_offset_seconds or 0.0
            warnings.append(
                'REMINDER [clock_skew_active]: Host-vs-network clock skew '
                'of {0:+.1f}s ({1:+.2f} min) was detected. Ensure EVERY '
                'timestamp across Chronology, IOCs, MITRE ATT&CK, and Notes '
                'uses ONE canonical True UTC clock and labels any raw skewed '
                'host timestamp explicitly.'.format(offset_s, offset_s / 60.0)
            )

    return warnings


class GhostMCPServer:
    """MCP JSON-RPC 2.0 server exposing Ghost's guarded forensic tools."""

    def __init__(
        self,
        *,
        server_url: str | None = None,
        config_path: str | None = None,
        backend_factory: Callable[[str], base.SearchBackend] | None = None,
        list_sketches_fn: Callable[[], list[dict[str, Any]]] | None = None,
        template_library: Any = None,
        rows_per_search: int = 20,
        max_queries: int = 1000,
    ) -> None:
        self._server_url = server_url
        self._config_path = config_path
        self._backend_factory = backend_factory
        self._list_sketches_fn = list_sketches_fn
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

    def _fetch_sketches(self) -> list[dict[str, Any]]:
        if self._list_sketches_fn is not None:
            return list(self._list_sketches_fn() or [])
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.cli.setup import _connect_client
        client = _connect_client(self._server_url, self._config_path)
        return list(client.sketches() or [])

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
        all_fields = list(schema.get('all_fields') or [])
        if not all_fields:
            all_fields = [
                f['name'] for f in (schema.get('fields') or [])
                if isinstance(f, dict) and f.get('name')
            ]
        data_types = list(schema.get('data_sources') or [])
        box = toolbox.WorkerToolbox(
            dedup,
            ledger,
            schema_fields=all_fields,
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

    def _session_timelines(self, sess: ForensicSession) -> list[dict[str, Any]]:
        """Lazily load and cache per-timeline bounds when backend supports it."""
        if sess.timelines is not None:
            return sess.timelines
        fn = getattr(sess.backend, 'describe_timelines', None)
        if callable(fn):
            try:
                sess.timelines = list(fn() or [])
            except Exception as exc:  # pylint: disable=broad-except
                logger.warning('describe_timelines failed: %s', exc)
                sess.timelines = []
        else:
            sess.timelines = []
        return sess.timelines

    # -- tool implementations -----------------------------------------

    def _tool_list_sketches(self, args: dict[str, Any]) -> str:
        sketches = self._fetch_sketches()
        query = str(args.get('query') or '').strip()
        raw_limit = args.get('limit')
        limit = 50 if raw_limit is None else max(1, min(int(raw_limit), 200))

        if query:
            needle = query.lower()
            filtered = []
            for item in sketches:
                sid = str(item.get('id') or '')
                name = str(item.get('display_name') or item.get('name') or '')
                desc = str(item.get('description') or '')
                if (
                    needle in sid.lower()
                    or needle in name.lower()
                    or needle in desc.lower()
                ):
                    filtered.append(item)
            sketches = filtered

        total = len(sketches)
        if not total:
            if query:
                return 'No sketches matching {0!r}.'.format(query)
            return 'No sketches available.'

        shown = sketches[:limit]
        header = 'Sketches ({0:d}'.format(len(shown))
        if total > len(shown):
            header += ' of {0:d}'.format(total)
        if query:
            header += ' matching {0!r}'.format(query)
        header += '):'
        lines = [header]

        for item in shown:
            sid = str(item.get('id') or '?').splitlines()[0]
            name = str(
                item.get('display_name') or item.get('name') or ''
            ).strip()
            desc = str(item.get('description') or '').strip()
            meta: list[str] = []
            events = item.get('events')
            if events is None:
                events = item.get('total_events')
            if events is not None:
                meta.append('events={0}'.format(events))
            timelines = item.get('timelines')
            if isinstance(timelines, list):
                meta.append('timelines={0:d}'.format(len(timelines)))
            elif timelines is not None:
                meta.append('timelines={0}'.format(timelines))
            user = item.get('user')
            owner = (
                user.get('username')
                if isinstance(user, dict)
                else (user if isinstance(user, str) else None)
            )
            if owner:
                owner_clean = ' '.join(str(owner).splitlines()).strip()
                if owner_clean:
                    meta.append('owner={0:s}'.format(owner_clean))
            role = item.get('role')
            if role:
                role_clean = ' '.join(str(role).splitlines()).strip()
                if role_clean:
                    meta.append('role={0:s}'.format(role_clean))
            status = item.get('status')
            if status:
                status_clean = ' '.join(str(status).splitlines()).strip()
                if status_clean:
                    meta.append('status={0:s}'.format(status_clean))
            created = item.get('created_at')
            if created:
                created_clean = ' '.join(str(created).splitlines()).strip()
                if created_clean:
                    meta.append('created={0:s}'.format(created_clean))
            suffix = ' ({0:s})'.format(', '.join(meta)) if meta else ''
            entry = '  - id={0:s}{1:s}'.format(sid, suffix)
            lines.append(entry)
            if name:
                lines.append(untrusted.mark('name: ' + name))
            if desc:
                lines.append(untrusted.mark('description: ' + desc))
        return '\n'.join(lines)

    def _tool_describe_sketch(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        schema = sess.schema
        all_fields = list(schema.get('all_fields') or [])
        field_filter = str(args.get('field_filter') or '').strip()
        if field_filter:
            needle = field_filter.lower()
            pool = all_fields or [
                f['name'] for f in (schema.get('fields') or [])
                if isinstance(f, dict) and f.get('name')
            ]
            matches = [name for name in pool if needle in name.lower()]
            if not matches:
                return (
                    'No fields matching {0!r} across {1:d} total fields '
                    'in sketch {2:s}.'
                ).format(field_filter, len(pool), sess.sketch_id)
            return (
                'Fields matching {0!r} ({1:d} of {2:d} total in sketch '
                '{3:s}):\n  ' + ', '.join(matches)
            ).format(field_filter, len(matches), len(pool), sess.sketch_id)

        time_range = schema.get('time_range') or {}
        lines = [
            'Sketch: {0:s}'.format(sess.sketch_id),
            'Total events: {0}'.format(schema.get('total_events', '?')),
            'Overall time range: {0} to {1}'.format(
                time_range.get('min') or '?',
                time_range.get('max') or '?',
            ),
        ]
        timelines = self._session_timelines(sess)
        if timelines:
            lines.append('Timelines ({0:d}):'.format(len(timelines)))
            for tl in timelines:
                span = ''
                if tl.get('first') or tl.get('last'):
                    span = ' [{0} .. {1}]'.format(
                        tl.get('first') or '?', tl.get('last') or '?',
                    )
                lines.append(
                    '  - {0} (id={1}, events={2}){3}'.format(
                        untrusted.mark(str(tl.get('name') or tl.get('id'))),
                        tl.get('id', '?'),
                        tl.get('count', '?'),
                        span,
                    )
                )
        sources = schema.get('data_sources') or []
        if sources:
            lines.append('Data types ({0:d}):'.format(len(sources)))
            lines.append(untrusted.mark(', '.join(str(s) for s in sources)))
        visibility = (
            schema.get('visibility')
            or forensic_knowledge.assess_visibility(sources)
        )
        if visibility:
            missing_labels = visibility.get('missing_labels') or []
            caveats = visibility.get('caveats') or []
            present = set(visibility.get('present') or ())
            if missing_labels:
                lines.append(
                    'Evidence visibility — missing artifact classes '
                    '(cite as caveats in reports):'
                )
                for label in missing_labels:
                    lines.append('  - Missing: ' + label)
            if caveats:
                lines.append('Visibility caveats:')
                for caveat in caveats:
                    lines.append('  - ' + caveat)
            if 'network_metadata' in present and (
                'host_event_logs' in present
                or 'filesystem_timeline' in present
            ):
                lines.append(
                    'Clock-skew check recommended: sketch contains both host '
                    'and network timelines — run check_clock_skew to verify '
                    'TimeZoneInformation and establish authoritative True UTC.'
                )
        fields = schema.get('fields') or []
        total_field_count = len(all_fields) if all_fields else len(fields)
        if fields:
            shown = fields[:50]
            if total_field_count > len(shown):
                lines.append(
                    'Fields (showing {0:d} of {1:d} total, DFIR-prioritized; '
                    'pass field_filter to search all {1:d}):'.format(
                        len(shown), total_field_count,
                    )
                )
            else:
                lines.append('Fields ({0:d}):'.format(len(shown)))
            for fld in shown:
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
        before = len(sess.box.findings)
        result = sess.box.record_finding(
            status=str(args.get('status') or ''),
            basis=str(args.get('basis') or ''),
            summary=str(args.get('summary') or ''),
            cited_events=list(args.get('cited_events') or []) or None,
            absent_data_types=(
                list(args.get('absent_data_types') or []) or None
            ),
            stance=str(args.get('stance') or 'unclear'),
            observed_facts=list(args.get('observed_facts') or []) or None,
            inferred_claims=list(args.get('inferred_claims') or []) or None,
            caveats=list(args.get('caveats') or []) or None,
        )
        if len(sess.box.findings) > before:
            sources = [
                str(s).lower()
                for s in (sess.schema.get('data_sources') or ())
            ]
            visibility = (
                sess.schema.get('visibility')
                or forensic_knowledge.assess_visibility(sources)
            )
            lints = _lint_finding_item(
                sess.box.findings[-1],
                data_sources_lower=set(sources),
                missing_visibility=set(visibility.get('missing') or ()),
                query_log=sess.box.query_log,
            )
            if lints:
                result += '\n' + '\n'.join(lints)
        return result

    def _tool_audit_session(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        timelines = self._session_timelines(sess)
        sources = list(sess.schema.get('data_sources') or [])
        visibility = (
            sess.schema.get('visibility')
            or forensic_knowledge.assess_visibility(sources)
        )
        warnings = _lint_session(sess)

        lines = [
            'Session Pre-Report Audit: sketch {0:s}'.format(sess.sketch_id),
            'Queries run: {0:d} | Recorded findings: {1:d} | '
            'Clock skew checked: {2!s}'.format(
                sess.box.queries,
                len(sess.box.findings),
                sess.clock_skew is not None,
            ),
        ]

        if sess.box.findings:
            lines.append('')
            lines.append('Recorded Findings:')
            for idx, finding in enumerate(sess.box.findings, 1):
                lines.append(
                    '  #{0:d} [{1:s} | basis={2:s} | stance={3:s} | '
                    'cited={4:d}]: {5:s}'.format(
                        idx, finding.status.value, finding.basis.value,
                        finding.stance.value, len(finding.evidence),
                        finding.summary,
                    )
                )
                if finding.observed_facts:
                    lines.append('    Observed facts:')
                    for item in finding.observed_facts:
                        lines.append('      - ' + item)
                if finding.inferred_claims:
                    lines.append(
                        '    Inferred claims (label as inferred in report):'
                    )
                    for item in finding.inferred_claims:
                        lines.append('      - ' + item)
                if finding.caveats:
                    lines.append('    Caveats:')
                    for item in finding.caveats:
                        lines.append('      - ' + item)
        else:
            lines.append('Recorded Findings: none yet.')

        lines.append('')
        if warnings:
            lines.append('Audit Warnings ({0:d}):'.format(len(warnings)))
            for warn in warnings:
                lines.append('  - ' + warn)
        else:
            lines.append('Audit Warnings: none (0 issues flagged).')

        lines.append('')
        lines.append('Evidence Boundaries & Mandatory Report Caveats:')
        if timelines:
            for tl in timelines:
                span = ''
                if tl.get('first') or tl.get('last'):
                    span = ' [{0} .. {1}]'.format(
                        tl.get('first') or '?', tl.get('last') or '?',
                    )
                lines.append(
                    '  - Timeline: {0} (events={1}){2}'.format(
                        untrusted.mark(str(tl.get('name') or tl.get('id'))),
                        tl.get('count', '?'),
                        span,
                    )
                )
        for label in visibility.get('missing_labels') or ():
            lines.append('  - Not ingested: ' + label)
        for caveat in visibility.get('caveats') or ():
            lines.append('  - Caveat: ' + caveat)

        return '\n'.join(lines)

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

    def _tool_check_clock_skew(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        timelines = self._session_timelines(sess)
        report = anti_forensics.detect_clock_skew(
            sess.backend, schema=sess.schema, timelines=timelines,
        )
        sess.clock_skew = report
        return report.format_text()

    def _tool_sketch_link(self, args: dict[str, Any]) -> str:
        sess = self.session(str(args.get('sketch_id', '')))
        query = str(args.get('query') or '')
        return sess.backend.link_for(query)

    # -- JSON-RPC 2.0 dispatch ----------------------------------------

    def call_tool(self, name: str, arguments: dict[str, Any]) -> str:
        """Invoke one MCP tool by name and return its plain-text result."""
        dispatch = {
            'list_sketches': self._tool_list_sketches,
            'describe_sketch': self._tool_describe_sketch,
            'tsq_search': self._tool_tsq_search,
            'tsq_aggregate': self._tool_tsq_aggregate,
            'field_stats': self._tool_field_stats,
            'fetch_events': self._tool_fetch_events,
            'check_coverage': self._tool_check_coverage,
            'recall_templates': self._tool_recall_templates,
            'record_finding': self._tool_record_finding,
            'audit_session': self._tool_audit_session,
            'annotate_events': self._tool_annotate_events,
            'check_clock_skew': self._tool_check_clock_skew,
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
