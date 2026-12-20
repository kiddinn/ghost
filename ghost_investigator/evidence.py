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
"""The cited evidence model: what a finding may claim, enforced in code.

A finding states its ``basis``. The model may *propose* one; the
harness settles it here:

- ``observed`` stands only with at least one ``EvidenceLine`` whose
  event a search in this run returned (the ``RefLedger``);
  otherwise it falls back to ``inferred``.
- ``absent_in_covered_source`` stands only when a coverage check
  showed the source present over the window; otherwise it becomes
  ``not_tested``.

Lines citing events no search returned are dropped, so a finding
can never quote an event the run did not see.
"""

from __future__ import annotations

import re
import threading
from collections.abc import Iterable, Mapping
from typing import Any

from ghost_investigator import untrusted
from ghost_investigator.backends import base
from ghost_investigator.sigs.common_models import (
    EvidenceBasis,
    EvidenceLine,
)

# Fields tried in order when choosing the one value to quote.
QUOTE_FIELDS = (
    'message', 'command_line', 'commandline', 'process_command_line',
    'filename', 'path', 'url', 'username', 'user', 'source_ip',
    'display_name', 'strings',
)
_SKIP_FIELDS = frozenset({
    'datetime', 'timestamp', 'timestamp_desc', '__ts_timeline_id',
    '_id', '_index', 'tag', 'label', 'data_type',
})
DEFAULT_MAX_LINES = 5


class RefLedger:
    """Every event ref a search returned in this investigation.

    Thread-safe; shared by the workers of one run.
    """

    def __init__(self) -> None:
        self._seen: set[tuple[str, str]] = set()
        self._lock = threading.Lock()

    def add(self, refs: Iterable[base.EventRef]) -> None:
        """Record refs returned by a search."""
        with self._lock:
            self._seen.update((r.collection, r.event_id) for r in refs)

    def __contains__(self, key: object) -> bool:
        if isinstance(key, base.EventRef):
            key = (key.collection, key.event_id)
        if isinstance(key, EvidenceLine):
            key = key.ref_key
        with self._lock:
            return key in self._seen

    def __len__(self) -> int:
        with self._lock:
            return len(self._seen)

    def __deepcopy__(self, memo: dict) -> 'RefLedger':
        # One ledger per run: copies of the state share it.
        return self

    def __getstate__(self) -> dict:
        with self._lock:
            return {'seen': set(self._seen)}

    def __setstate__(self, state: dict) -> None:
        self._seen = set(state.get('seen', ()))
        self._lock = threading.Lock()


def quote_field(row: Mapping[str, Any], prefer: Iterable[str] = ()) -> str:
    """The field to quote from ``row``; ``''`` when none has a value."""
    for name in (*prefer, *QUOTE_FIELDS):
        if _has_value(row.get(name)):
            return name
    for name, value in row.items():
        if name not in _SKIP_FIELDS and not name.startswith('_') and (
                _has_value(value)):
            return name
    return ''


def _has_value(value: Any) -> bool:
    if value is None or isinstance(value, (dict, list)):
        return False
    text = str(value).strip()
    return bool(text) and text.lower() != 'nan'


def line_for(
    ref: base.EventRef, row: Mapping[str, Any], field: str = '',
) -> EvidenceLine | None:
    """An evidence line quoting ``field`` (or the best field) of ``row``."""
    field = field if field and _has_value(row.get(field)) else (
        quote_field(row))
    if not field:
        return None
    return EvidenceLine(
        collection=ref.collection, event_id=ref.event_id, field=field,
        value=row.get(field), datetime=str(row.get('datetime') or ''),
    )


def lines_from_rows(
    rows: Iterable[tuple[base.EventRef, Mapping[str, Any]]],
    prefer: Iterable[str] = (),
    limit: int = DEFAULT_MAX_LINES,
) -> list[EvidenceLine]:
    """Evidence lines for the first ``limit`` distinct events."""
    prefer = tuple(p for p in prefer if p not in _SKIP_FIELDS)
    lines: list[EvidenceLine] = []
    seen: set[tuple[str, str]] = set()
    for ref, row in rows:
        key = (ref.collection, ref.event_id)
        if key in seen:
            continue
        field = quote_field(row, prefer)
        line = line_for(ref, row, field)
        if line is not None:
            seen.add(key)
            lines.append(line)
        if len(lines) >= limit:
            break
    return lines


def settle_basis(
    claimed: EvidenceBasis,
    evidence: list[EvidenceLine],
    ledger: RefLedger | Iterable[tuple[str, str]],
    covered: bool = False,
) -> tuple[EvidenceBasis, list[EvidenceLine]]:
    """Apply the evidence rules to a proposed basis.

    Args:
        claimed: The basis the finding asserts.
        evidence: Lines it cites.
        ledger: Refs searches in this run returned.
        covered: Whether a coverage check showed the relevant
            source present over the window.

    Returns:
        ``(basis, kept_lines)``: lines for unseen events dropped,
        and the basis downgraded when its rule is not met.
    """
    if not isinstance(ledger, RefLedger):
        keys = set(ledger)
        kept = [line for line in evidence if line.ref_key in keys]
    else:
        kept = [line for line in evidence if line in ledger]
    if claimed == EvidenceBasis.OBSERVED and not kept:
        return EvidenceBasis.INFERRED, kept
    if claimed == EvidenceBasis.ABSENT_IN_COVERED_SOURCE and not covered:
        return EvidenceBasis.NOT_TESTED, kept
    return claimed, kept


def confidence_for_basis(
    basis: EvidenceBasis, line_count: int = 0,
) -> float:
    """Display confidence derived from the basis and citation count."""
    if basis == EvidenceBasis.OBSERVED:
        return min(0.9, 0.6 + 0.1 * max(1, min(line_count, 3)))
    if basis == EvidenceBasis.ABSENT_IN_COVERED_SOURCE:
        return 0.7
    if basis == EvidenceBasis.INFERRED:
        return 0.4
    return 0.0


def format_lines(lines: list[EvidenceLine], marked: bool = True) -> str:
    """Render lines for a prompt (marked untrusted) or a report."""
    rendered = []
    for line in lines:
        value = untrusted.mark(line.value) if marked else line.value
        head = '[{0:s}/{1:s}]{2:s} {3:s}='.format(
            line.collection, line.event_id,
            ' ' + line.datetime if line.datetime else '', line.field,
        )
        rendered.append(
            '{0:s}\n{1:s}'.format(head, value) if marked
            else '{0:s}{1:s}'.format(head, value)
        )
    return '\n'.join(rendered)


_TOTAL_RESULTS_RE = re.compile(r'Total results: (\d+)')


def hit_count(finding: Any) -> int:
    """Events a finding's queries returned.

    Uses the saved evidence views when there are any, then cited
    events (the agentic worker saves no views), else the
    ``Total results`` header the result summariser writes (views
    are not saved when artefact saving is off).
    """
    saved = sum(
        ref.event_count for ref in getattr(finding, 'evidence_refs', ())
    )
    if saved:
        return saved
    cited = len(getattr(finding, 'evidence', None) or [])
    if cited:
        return cited
    totals = _TOTAL_RESULTS_RE.findall(
        getattr(finding, 'evidence_summary', '') or '')
    return max((int(t) for t in totals), default=0)
