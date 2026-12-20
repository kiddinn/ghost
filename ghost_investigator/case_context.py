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
"""Case intake -- the analyst's tasking (analyst_methodology_v1 Step 4).

A real investigation starts from a lead: the alert that fired, an
IOC handed over, a known-bad time window. ``CaseContext`` carries
that tasking so the tool expands *from the anchors* instead of
enumerating the kill chain in the abstract. Every field maps to a
consumer that already exists:

- ``iocs``           -> seed ``state.entities_discovered`` (typed)
                        so IOC pivots + entity follow-ups fire on
                        iteration 1 (``run_ioc_pivots``).
- ``incident_summary`` + ``time_anchors`` -> the ``case_anchors``
                        input field of ``DecomposeQuestion`` (soft
                        prior) + ``playbook_library.match()``.

The schema is deliberately tiny (three keys). Anything omitted
from a YAML file is asked interactively at the start of an
interactive-CLI run (see ``cli`` intake gate).
"""

from __future__ import annotations

import datetime
import enum
from pathlib import Path

import pydantic
import yaml

from ghost_investigator.sigs.common_models import EntityRef


class IOCType(str, enum.Enum):
    """Indicator types, aligned to the entity types the tool acts on.

    The first six match ``_IOC_ENTITY_TYPES`` (what
    ``run_ioc_pivots`` searches); ``account`` and ``host`` are the
    prime scope anchors the entity extractor surfaces.
    """

    PROCESS = 'process'
    TOOL = 'tool'
    IP_ADDRESS = 'ip_address'
    DOMAIN = 'domain'
    HASH = 'hash'
    FILENAME = 'filename'
    ACCOUNT = 'account'
    HOST = 'host'


# Friendly input spellings normalised to the canonical IOCType so a
# seeded IOC's (entity_type, canonical) matches EntityRef keying.
_IOC_ALIASES = {
    'ip': 'ip_address',
    'ipaddress': 'ip_address',
    'ip_addr': 'ip_address',
    'user': 'account',
    'username': 'account',
    'user_name': 'account',
    'hostname': 'host',
    'computer': 'host',
    'sha256': 'hash',
    'sha1': 'hash',
    'md5': 'hash',
    'imphash': 'hash',
    'file': 'filename',
    'filepath': 'filename',
    'path': 'filename',
    'binary': 'process',
    'exe': 'process',
    'url': 'domain',
}

_MAX_SUMMARY = 600
_MAX_ANCHORS_BLOCK = 1200


def _to_str(value):
    """Coerce YAML-native scalars (datetime, int) to a string.

    YAML resolves an unquoted ``2026-05-30T14:00:00Z`` to a
    ``datetime`` and an all-digit hash/IP to an ``int``; analysts
    should not have to quote every value, so normalise here.
    """
    if value is None:
        return value
    if isinstance(value, (datetime.datetime, datetime.date)):
        return value.isoformat()
    return str(value)


class IOC(pydantic.BaseModel):
    """One typed indicator of compromise / relevance."""

    type: IOCType
    value: str
    note: str = ''

    @pydantic.field_validator('type', mode='before')
    @classmethod
    def _normalise_type(cls, raw):
        if isinstance(raw, IOCType):
            return raw
        key = str(raw).strip().lower().replace('-', '_')
        return _IOC_ALIASES.get(key, key)

    @pydantic.field_validator('value', 'note', mode='before')
    @classmethod
    def _coerce_value(cls, raw):
        return _to_str(raw)


class TimeAnchor(pydantic.BaseModel):
    """A known-relevant time window (``end`` optional -> a point)."""

    start: str
    end: str | None = None
    label: str = ''

    @pydantic.field_validator(
        'start', 'end', 'label', mode='before',
    )
    @classmethod
    def _coerce_time(cls, raw):
        return _to_str(raw)


class CaseContext(pydantic.BaseModel):
    """Structured tasking that seeds and biases an investigation."""

    incident_summary: str = ''
    time_anchors: list[TimeAnchor] = pydantic.Field(
        default_factory=list,
    )
    iocs: list[IOC] = pydantic.Field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict | None) -> 'CaseContext':
        """Build from a plain dict (YAML / JSON / skill payload)."""
        return cls.model_validate(data or {})

    @classmethod
    def from_yaml(cls, path: str | Path) -> 'CaseContext':
        """Load and validate a case-context YAML file.

        Normalises parse / validation failures to ``ValueError``
        so callers need only guard ``OSError`` (open) +
        ``ValueError``.
        """
        try:
            with open(path, encoding='utf-8') as fh:
                data = yaml.safe_load(fh) or {}
        except yaml.YAMLError as exc:
            raise ValueError(
                'case-context YAML parse error: {0}'.format(exc),
            ) from exc
        if not isinstance(data, dict):
            raise ValueError(
                'case-context file must be a YAML mapping',
            )
        try:
            return cls.from_dict(data)
        except pydantic.ValidationError as exc:
            raise ValueError(
                'invalid case-context: {0}'.format(exc),
            ) from exc

    def is_empty(self) -> bool:
        """True when no tasking was supplied at all."""
        return not (
            self.incident_summary.strip()
            or self.time_anchors
            or self.iocs
        )

    def to_entity_refs(self) -> list[EntityRef]:
        """Map IOCs to deduplicated typed ``EntityRef`` seeds.

        Keyed on ``(entity_type, canonical)`` so they merge cleanly
        with entities the investigation later discovers.
        """
        seen: set[tuple[str, str]] = set()
        refs: list[EntityRef] = []
        for ioc in self.iocs:
            value = ioc.value.strip()
            if not value:
                continue
            key = (ioc.type.value, value)
            if key in seen:
                continue
            seen.add(key)
            refs.append(
                EntityRef(
                    entity_type=ioc.type.value,
                    canonical=value,
                )
            )
        return refs

    def primary_time_window(self) -> str | None:
        """``'start,end'`` for the first fully-bounded anchor, else None."""
        for anchor in self.time_anchors:
            if anchor.start and anchor.end:
                return '{0},{1}'.format(
                    anchor.start, anchor.end,
                )
        return None

    def anchors_prompt(self) -> str:
        """Bounded text block for the decomposer's ``case_anchors``.

        Empty string when no tasking was supplied (so decomposition
        is byte-identical to the no-context path).
        """
        if self.is_empty():
            return ''
        parts: list[str] = []
        if self.incident_summary.strip():
            parts.append(
                'Incident: {0}'.format(
                    self.incident_summary.strip()[:_MAX_SUMMARY],
                )
            )
        if self.time_anchors:
            windows = '; '.join(
                _format_anchor(a) for a in self.time_anchors[:5]
            )
            parts.append('Time window(s): {0}'.format(windows))
        if self.iocs:
            indicators = '; '.join(
                '{0}={1}'.format(i.type.value, i.value)
                for i in self.iocs[:25]
            )
            parts.append(
                'Known indicators: {0}'.format(indicators)
            )
        return '\n'.join(parts)[:_MAX_ANCHORS_BLOCK]


def _format_anchor(anchor: TimeAnchor) -> str:
    label = '{0}: '.format(anchor.label) if anchor.label else ''
    if anchor.end:
        return '{0}{1} to {2}'.format(
            label, anchor.start, anchor.end,
        )
    return '{0}{1}'.format(label, anchor.start)


def load_case_context_dict(path: str | Path) -> dict:
    """Read + validate a case-context YAML, returning the raw dict.

    Validates by constructing a ``CaseContext`` (so malformed input
    is rejected up front) but returns the raw mapping so the
    interactive intake can tell which top-level keys were actually
    supplied. Normalises all failures to ``ValueError``.
    """
    try:
        with open(path, encoding='utf-8') as fh:
            data = yaml.safe_load(fh) or {}
    except yaml.YAMLError as exc:
        raise ValueError(
            'case-context YAML parse error: {0}'.format(exc),
        ) from exc
    if not isinstance(data, dict):
        raise ValueError(
            'case-context file must be a YAML mapping',
        )
    try:
        CaseContext.from_dict(data)
    except pydantic.ValidationError as exc:
        raise ValueError(
            'invalid case-context: {0}'.format(exc),
        ) from exc
    return data


# ── Interactive intake (Step 4b) ──────────────────────────────

_SKIP_ANSWERS = frozenset({
    '', 'none', 'unknown', 'n/a', 'na', 'skip', '-', 'no',
})

_Q_INCIDENT = (
    'What triggered this investigation — the alert, tip, or '
    'report? Include your working theory if you have one. '
    '(Enter to skip.)'
)
_Q_TIME = (
    'What time window is relevant? ISO format, e.g. '
    '"2026-05-30T14:00:00Z..2026-05-30T18:00:00Z" (or a single '
    'time, or "unknown").'
)
_Q_IOCS = (
    'Any known indicators? Format: "type:value", '
    'comma-separated. Types: account, host, ip, domain, hash, '
    'filename, process, tool. (Or "none".)'
)

_KNOWN_IOC_KEYS = (
    {t.value for t in IOCType} | set(_IOC_ALIASES)
)


def _ask_text(human_query_fn, question: str) -> str:
    """Prompt the analyst; '' for any skip/blank answer."""
    try:
        answer = human_query_fn(question, None) or ''
    except (EOFError, KeyboardInterrupt):
        return ''
    answer = answer.strip()
    if answer.lower() in _SKIP_ANSWERS:
        return ''
    return answer


def _parse_time_anchors(answer: str) -> list[dict]:
    """Parse a free-text window answer into anchor dicts."""
    if not answer:
        return []
    if '..' in answer:
        start, _, end = answer.partition('..')
        start, end = start.strip(), end.strip()
        if start:
            anchor = {'start': start}
            if end:
                anchor['end'] = end
            return [anchor]
        return []
    # A single token: treat as a point-in-time anchor when it
    # looks like a timestamp (has a digit and a separator).
    token = answer.strip()
    if any(c.isdigit() for c in token) and (
        '-' in token or ':' in token
    ):
        return [{'start': token}]
    return []


def _parse_iocs(answer: str) -> list[dict]:
    """Parse ``type:value, ...`` into IOC dicts, skipping junk."""
    iocs: list[dict] = []
    for chunk in answer.split(','):
        if ':' not in chunk:
            continue
        raw_type, _, value = chunk.partition(':')
        key = raw_type.strip().lower().replace('-', '_')
        value = value.strip()
        if not value or key not in _KNOWN_IOC_KEYS:
            continue
        iocs.append({'type': key, 'value': value})
    return iocs


def interactive_intake(
    raw: dict | None,
    human_query_fn,
) -> CaseContext:
    """Ask the analyst for any case-context fields not supplied.

    The tasking interview (Step 4b): when a human is reachable
    (``human_query_fn`` set -- interactive CLI only) and a
    top-level field was not present in ``raw``, ask for it. Every
    question is skippable. When ``human_query_fn`` is ``None``
    (service mode, the skill, ``--json-output``, single-question
    runs) this NEVER prompts and just builds from ``raw``.

    A field present-but-empty in ``raw`` (e.g. ``iocs: []``) counts
    as "answered: none" and is not re-asked.
    """
    data = dict(raw or {})
    if human_query_fn is None:
        return CaseContext.from_dict(data)

    if 'incident_summary' not in data:
        answer = _ask_text(human_query_fn, _Q_INCIDENT)
        if answer:
            data['incident_summary'] = answer

    if 'time_anchors' not in data:
        anchors = _parse_time_anchors(
            _ask_text(human_query_fn, _Q_TIME),
        )
        if anchors:
            data['time_anchors'] = anchors

    if 'iocs' not in data:
        iocs = _parse_iocs(
            _ask_text(human_query_fn, _Q_IOCS),
        )
        if iocs:
            data['iocs'] = iocs

    try:
        return CaseContext.from_dict(data)
    except pydantic.ValidationError:
        # A parsed answer slipped through invalid; fall back to
        # the validated file content rather than aborting intake.
        return CaseContext.from_dict(raw or {})
