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
"""evtx extractor: read Windows Event Log records.

Pattern grammar (LLM-authored): ``Key=Value[:Key=Value]*``. Keys are
the well-known Windows event metadata fields:

- ``EventID``    -- numeric event identifier (e.g. 4624)
- ``Channel``    -- channel name (Security, System, ...)
- ``Provider``   -- emitting provider name (e.g.
  ``Microsoft-Windows-Sysmon``)

Each match renders as a compact one-line summary; the LLM uses
``available_workers`` plus the artefact-type domain hints to pick
EventIDs relevant to the question.
"""

from __future__ import annotations

import logging
import re

from .base import EXTRACTION_READ_BYTE_CAP
from .registry import register


logger = logging.getLogger(__name__)


_EVTX_MAGIC = b'ElfFile\x00'
_EVTX_PROBE_BYTES = 8

# XML field regexes -- evtx records are XML, but we parse with
# narrowly-scoped regexes to avoid the cost of a full ElementTree
# parse for every record. The Windows event schema is rigid enough
# that this is reliable.
_RE_EVENT_ID = re.compile(r'<EventID(?:\s[^>]*)?>(\d+)</EventID>')
_RE_CHANNEL = re.compile(r'<Channel>([^<]+)</Channel>')
_RE_PROVIDER = re.compile(r'<Provider\s+Name="([^"]+)"')
_RE_TIME = re.compile(
    r'<TimeCreated\s+SystemTime="([^"]+)"',
)
_RE_EVENT_DATA = re.compile(
    r'<EventData>(.*?)</EventData>', flags=re.DOTALL,
)
_RE_USER_DATA = re.compile(
    r'<UserData>(.*?)</UserData>', flags=re.DOTALL,
)
_RE_DATA_NAMED = re.compile(
    r'<Data Name="([^"]+)">([^<]*)</Data>',
)


def _parse_selector(pattern: str) -> dict[str, str]:
    """Parse ``Key=Value[:Key=Value]*`` into a dict.

    Empty pattern yields an empty dict (matches every record up to
    the output budget). Unknown keys are kept (the filter loop
    silently ignores them with a warning so the LLM gets feedback
    via logs, not via runtime failure).
    """
    out: dict[str, str] = {}
    if not pattern:
        return out
    for pair in pattern.split(':'):
        pair = pair.strip()
        if '=' not in pair:
            continue
        key, _, value = pair.partition('=')
        key = key.strip()
        value = value.strip()
        if key and value:
            out[key] = value
    return out


def _summarise_record(xml: str) -> str:
    """Render one evtx record as a single line of compact metadata."""
    eid = _RE_EVENT_ID.search(xml)
    channel = _RE_CHANNEL.search(xml)
    provider = _RE_PROVIDER.search(xml)
    time = _RE_TIME.search(xml)
    eid_text = eid.group(1) if eid else '?'
    channel_text = channel.group(1) if channel else '?'
    provider_text = provider.group(1) if provider else '?'
    time_text = time.group(1) if time else '?'
    # Compact EventData -- the named-data fields are usually the
    # answer for "what username", "what process", etc.
    data_pairs: list[str] = []
    for block_match in (
        _RE_EVENT_DATA.search(xml), _RE_USER_DATA.search(xml),
    ):
        if block_match is None:
            continue
        for k, v in _RE_DATA_NAMED.findall(block_match.group(1)):
            v_stripped = v.strip()
            if not v_stripped:
                continue
            data_pairs.append('{0}={1}'.format(k, v_stripped))
            if len(data_pairs) >= 8:
                break
    data_text = ' '.join(data_pairs)
    return (
        'EventID={0} | Channel={1} | Provider={2} | '
        'TimeCreated={3}{4}'
    ).format(
        eid_text,
        channel_text,
        provider_text,
        time_text,
        ' | ' + data_text if data_text else '',
    )


def _record_matches(
    xml: str, selector: dict[str, str],
) -> bool:
    """Apply the parsed selector (AND across keys)."""
    if not selector:
        return True
    if 'EventID' in selector:
        m = _RE_EVENT_ID.search(xml)
        if not m or m.group(1) != selector['EventID']:
            return False
    if 'Channel' in selector:
        m = _RE_CHANNEL.search(xml)
        if not m or m.group(1) != selector['Channel']:
            return False
    if 'Provider' in selector:
        m = _RE_PROVIDER.search(xml)
        if not m or m.group(1) != selector['Provider']:
            return False
    return True


@register
class EvtxExtractor:
    """Read Windows Event Log records by event id / channel / provider."""

    name = 'evtx'
    description = (
        'Read Windows Event Log (.evtx) records by event id / '
        'channel / provider.'
    )
    pattern_help = (
        'Selector. Examples: "EventID=4624" (logon success), '
        '"Channel=Security:EventID=4624", '
        '"Provider=Microsoft-Windows-Sysmon:EventID=1". '
        'Multiple Key=Value pairs separated by ":" AND together. '
        'Empty pattern returns the first few records.'
    )

    def applies_to(self, local_path: str) -> bool:
        try:
            with open(local_path, 'rb') as fh:
                head = fh.read(_EVTX_PROBE_BYTES)
        except OSError:
            return False
        return head == _EVTX_MAGIC

    def extract(
        self,
        *,
        local_path: str,
        pattern: str,
        params: dict,
        max_output_chars: int,
    ) -> str:
        del params  # evtx ignores case_insensitive / min_len
        try:
            import Evtx.Evtx as _Evtx  # noqa: N813
        except ImportError:
            logger.warning(
                'evtx: python-evtx not installed; plugin disabled.',
            )
            return ''
        selector = _parse_selector(pattern)
        matches: list[str] = []
        budget = max_output_chars
        try:
            with _Evtx.Evtx(local_path) as ev:
                for record in ev.records():
                    try:
                        xml = record.xml()
                    except Exception:  # noqa: BLE001 -- per-record
                        continue
                    if not _record_matches(xml, selector):
                        continue
                    line = _summarise_record(xml)
                    matches.append(line)
                    budget -= len(line) + 1
                    if budget <= 0:
                        break
                    if len(matches) >= 20:
                        # Avoid unbounded record walks; first 20
                        # is plenty for analyst lookup.
                        break
        except Exception as exc:  # noqa: BLE001 -- best-effort
            logger.warning(
                'evtx: parse failed for %s: %r', local_path, exc,
            )
            return ''
        if not matches:
            return ''
        return '\n'.join(matches)[:max_output_chars]


# Suppress an unused-import linter complaint for EXTRACTION_READ_BYTE_CAP --
# the evtx plugin doesn't need the read cap because python-evtx streams.
_ = EXTRACTION_READ_BYTE_CAP
