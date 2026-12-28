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
"""Tools the agentic sub-question worker calls.

Every tool works through the ``SearchBackend`` contract, so the
worker runs unchanged on any backend. Tool output is plain text for
the model: event values are marked untrusted, errors explain how to
fix the call, and once a budget runs out every tool says so and asks
for ``record_finding``. Nothing here tags or otherwise changes the
sketch.
"""

from __future__ import annotations

import dataclasses
import difflib
import logging
import threading
from collections.abc import Callable
from typing import Any

from ghost_investigator import evidence
from ghost_investigator import untrusted
from ghost_investigator import usage
from ghost_investigator.backends import base
from ghost_investigator.sigs.common_models import (
    EvidenceBasis,
    EvidenceLine,
    FindingStatus,
    HypothesisStance,
)

logger = logging.getLogger(__name__)

_VALUE_LIMIT = 160
_FETCH_VALUE_LIMIT = 200
_ROW_FIELDS = 4
_MAX_FETCH = 20
_TEMPLATES_SHOWN = 4
_STATUS_NAMES = {s.value: s for s in FindingStatus}
_BASIS_NAMES = {b.value: b for b in EvidenceBasis}
_STANCE_NAMES = {s.value: s for s in HypothesisStance}
# Web activity is recorded by browser or proxy data, not by process
# logs: an absence about it must name such a source.
_WEB_ACTIVITY_WORDS = ('download', 'browse', 'browsing', 'url', 'website',
                       'web page', 'visited')
_WEB_DATA_TYPE_HINTS = ('browser', 'chrome', 'firefox', 'safari', 'msie',
                        'edge', 'webcache', 'webhist', 'proxy', 'squid',
                        'http', 'url', 'download')
_BUDGET_TEXT = (
    'BUDGET EXHAUSTED: no more searches. Call record_finding with what '
    'you have found (cite the events you saw), then submit.'
)


@dataclasses.dataclass
class Caps:
    """Per-worker limits."""

    max_queries: int = 10
    max_tokens: int = 150_000
    rows_per_search: int = 15


@dataclasses.dataclass
class RecordedFinding:
    """One ``record_finding`` call, after the evidence rules."""

    status: FindingStatus
    basis: EvidenceBasis
    summary: str
    evidence: list[EvidenceLine]
    derived_from: list[str]
    claimed_basis: EvidenceBasis
    stance: HypothesisStance = HypothesisStance.UNCLEAR
    observed_facts: list[str] = dataclasses.field(default_factory=list)
    inferred_claims: list[str] = dataclasses.field(default_factory=list)
    caveats: list[str] = dataclasses.field(default_factory=list)


@dataclasses.dataclass
class Lead:
    """Something worth following outside this sub-question."""

    entity: str
    why: str


def parse_ref(text: str) -> tuple[base.EventRef, str] | None:
    """``collection/event_id[:field]`` -> ``(EventRef, field)``."""
    text = str(text or '').strip().strip('[]`')
    collection, sep, rest = text.partition('/')
    if not sep or not rest:
        return None
    event_id, _, field = rest.partition(':')
    return base.EventRef(collection, event_id), field


def _clip(value: Any, limit: int) -> str:
    text = ' '.join(str(value).split())
    return text if len(text) <= limit else text[:limit - 1] + '…'


def _window(start: str, end: str) -> base.TimeWindow | None:
    return base.TimeWindow.parse('{0:s},{1:s}'.format(
        start or '*', end or '*'))


class WorkerToolbox:
    """State and tools for one sub-question worker.

    Args:
        backend: The run's ``SearchBackend``.
        ledger: The run's ``RefLedger``.
        schema_fields: Field names in the sketch, for hints.
        template_library: ``QueryTemplateLibrary`` or None.
        schema_data_types: ``data_type`` values in the sketch.
        caps: Limits.
        run_log: The investigation's query log, shared by workers
            (``prior_queries``); entries are appended here too.
        sub_question: The sub-question, for ``run_log`` entries.
    """

    def __init__(
        self,
        backend: base.SearchBackend,
        ledger: evidence.RefLedger,
        schema_fields: list[str] | None = None,
        template_library: Any = None,
        schema_data_types: list[str] | None = None,
        caps: Caps | None = None,
        run_log: list[dict] | None = None,
        run_log_lock: threading.Lock | None = None,
        sub_question: str = '',
    ):
        self._backend = backend
        self._ledger = ledger
        self._fields = sorted(set(schema_fields or []))
        self._templates = template_library
        self._data_types = list(schema_data_types or [])
        self.caps = caps or Caps()
        self.queries = 0
        self.rows: dict[base.EventRef, dict] = {}
        self.coverage_seen: dict[str, base.Coverage] = {}
        self.findings: list[RecordedFinding] = []
        self.leads: list[Lead] = []
        self.query_log: list[dict] = []
        self.recalled_templates: list[Any] = []
        self._run_log = run_log if run_log is not None else []
        self._run_log_lock = run_log_lock or threading.Lock()
        self._sub_question = sub_question
        self.recheck_requested = False
        self.absence_refused = False
        self.web_source_refused = False
        self.suggested_follow_ups: set[str] = set()

    # -- budget -------------------------------------------------------

    def _tokens_used(self) -> int:
        return usage.open_call_tokens()

    def exhausted(self) -> bool:
        """Whether the query or token budget is spent."""
        return (
            self.queries >= self.caps.max_queries
            or (self.caps.max_tokens
                and self._tokens_used() >= self.caps.max_tokens)
        )

    def _spend(self) -> str | None:
        if self.exhausted():
            return _BUDGET_TEXT
        self.queries += 1
        return None

    def _budget_note(self) -> str:
        left = self.caps.max_queries - self.queries
        if left <= 0:
            return '\n' + _BUDGET_TEXT
        if left <= 2:
            return '\n({0:d} search(es) left; record findings soon.)'.format(
                left)
        return ''

    # -- helpers ------------------------------------------------------

    def _log(self, entry: dict) -> None:
        self.query_log.append(entry)
        with self._run_log_lock:
            self._run_log.append({**entry, 'sub_question': self._sub_question})

    def _zero_hit_searches(self) -> int:
        return len({
            self._backend.dialect.normalize(e['query'])
            for e in self.query_log
            if e.get('hits') == 0 and not e.get('agg')
        })

    def _field_hint(self, query: str) -> str:
        if not self._fields:
            return ''
        try:
            used = self._backend.dialect.fields_in(query)
        except (ValueError, TypeError):
            return ''
        hints = []
        for name in used:
            if name in self._fields or name.startswith('_'):
                continue
            close = difflib.get_close_matches(name, self._fields, n=3)
            hints.append('`{0:s}` is not a field in this sketch{1:s}.'.format(
                name, '; did you mean ' + ', '.join(
                    '`{0:s}`'.format(c) for c in close) if close else ''))
        return ' '.join(hints)

    def _row_line(self, ref: base.EventRef, row: dict,
                  fields: list[str]) -> str:
        shown = [f for f in fields if f in row][:_ROW_FIELDS + 2]
        if not shown:
            quote = evidence.quote_field(row)
            shown = [f for f in ('datetime', 'data_type', quote) if f]
            shown += [
                f for f in row if f not in shown and not f.startswith('_')
                and f not in ('tag', 'label', 'timestamp',
                              'timestamp_desc', '__ts_timeline_id')
            ][:max(0, _ROW_FIELDS + 2 - len(shown))]
        values = '; '.join(
            '{0:s}={1:s}'.format(f, _clip(row.get(f), _VALUE_LIMIT))
            for f in shown if row.get(f) not in (None, '')
        )
        return '{0!s} {1:s}'.format(ref, untrusted.mark(values))

    # -- tools --------------------------------------------------------

    def search(
        self, query: str, start: str = '', end: str = '',
        fields: list[str] | None = None,
    ) -> str:
        """Search events with a native query.

        Args:
            query: Query in this datastore's dialect.
            start: Optional ISO-8601 lower time bound.
            end: Optional ISO-8601 upper time bound.
            fields: Optional fields to show per event.

        Returns:
            Hit count and the first events, each prefixed with its
            ref (``collection/event_id``) for citing.
        """
        problems = self._backend.dialect.validate(query)
        if problems:
            return 'Query rejected before sending: {0:s} {1:s}'.format(
                '; '.join(problems), self._field_hint(query)).strip()
        refused = self._spend()
        if refused:
            return refused
        window = _window(start, end)
        try:
            result = self._backend.search(
                query, time_window=window, return_fields=fields or None,
            )
        except Exception as exception:  # pylint: disable=broad-except
            # Tool boundary: the model gets the reason, not a crash.
            self._log({'query': query, 'hits': -1})
            return 'Query failed: {0:s} {1:s}'.format(
                self._backend.dialect.describe_error(exception),
                self._field_hint(query)).strip()
        self._ledger.add(result.refs)
        for ref, (_, row) in zip(result.refs, result.frame.iterrows()):
            self.rows[ref] = {
                k: v for k, v in row.to_dict().items()
                if v is not None and str(v) != 'nan'
            }
        first = ''
        if result.refs:
            first_row = self.rows.get(result.refs[0]) or {}
            field = evidence.quote_field(first_row)
            first = _clip(first_row.get(field, ''), 80) if field else ''
        self._log({
            'query': query, 'hits': result.total,
            'window': window.key() if window else '', 'first': first,
        })
        if not result.refs:
            hint = self._field_hint(query)
            return (
                '0 events matched. {0:s} Before concluding absence, '
                'check the source exists with coverage() and try a '
                'different field or wording.{1:s}'.format(
                    hint, self._budget_note()).replace('  ', ' ')
            )
        shown = list(zip(result.refs, result.frame.to_dict('records')))
        shown = shown[:self.caps.rows_per_search]
        lines = ['{0:d} events matched{1:s}; showing {2:d}:'.format(
            result.total, '+' if result.truncated else '', len(shown))]
        lines += [
            self._row_line(ref, self.rows.get(ref, row), list(fields or []))
            for ref, row in shown
        ]
        return '\n'.join(lines) + self._budget_note()

    def aggregate(
        self, kind: str, field: str = '', query: str = '*',
        interval: str = '1d', limit: int = 20, start: str = '',
        end: str = '',
    ) -> str:
        """Count events, grouped or bucketed.

        Args:
            kind: ``count_by`` (top values of ``field``),
                ``histogram`` (events per ``interval`` over time) or
                ``distinct_count`` (number of distinct ``field``
                values).
            field: Field to group or count.
            query: Native query restricting the events.
            interval: Histogram bucket such as ``1h`` or ``1d``.
            limit: Maximum buckets.
            start: Optional ISO-8601 lower time bound.
            end: Optional ISO-8601 upper time bound.

        Returns:
            One line per bucket. Aggregates are not citable events;
            search for the events themselves to cite them.
        """
        try:
            agg_kind = base.AggregationKind(kind)
        except ValueError:
            return 'Unknown kind {0!r}; use count_by, histogram or ' \
                'distinct_count.'.format(kind)
        if agg_kind != base.AggregationKind.HISTOGRAM and not field:
            return '{0:s} needs a field.'.format(kind)
        refused = self._spend()
        if refused:
            return refused
        spec = base.AggregationSpec(
            kind=agg_kind, fields=(field,) if field else (),
            where=query or '*', interval=interval or '1d',
            limit=max(1, min(int(limit or 20), 100)),
            time_window=_window(start, end),
        )
        try:
            frame = self._backend.aggregate(spec)
        except Exception as exception:  # pylint: disable=broad-except
            self._log({'query': query, 'agg': kind, 'hits': -1})
            return 'Aggregation failed: {0:s} {1:s}'.format(
                self._backend.dialect.describe_error(exception),
                self._field_hint(query)).strip()
        self._log({
            'query': query, 'agg': kind, 'field': field,
            'hits': int(frame['count'].sum()) if 'count' in frame else 0,
        })
        if frame.empty:
            return 'No buckets: nothing matched.' + self._budget_note()
        rows = [
            ' | '.join(_clip(v, _VALUE_LIMIT) for v in record.values())
            for record in frame.to_dict('records')
        ]
        header = ' | '.join(str(c) for c in frame.columns)
        return '{0:s}\n{1:s}{2:s}'.format(
            header, untrusted.mark('\n'.join(rows)), self._budget_note())

    def field_stats(self, field: str, query: str = '*') -> str:
        """Distinct count and top values of one field.

        Args:
            field: The field.
            query: Native query restricting the events.

        Returns:
            Distinct-value count and the ten commonest values.
        """
        refused = self._spend()
        if refused:
            return refused
        try:
            distinct = self._backend.aggregate(base.AggregationSpec(
                kind=base.AggregationKind.DISTINCT_COUNT, fields=(field,),
                where=query or '*'))
            top = self._backend.aggregate(base.AggregationSpec(
                kind=base.AggregationKind.COUNT_BY, fields=(field,),
                where=query or '*', limit=10))
        except Exception as exception:  # pylint: disable=broad-except
            return 'field_stats failed: {0:s} {1:s}'.format(
                self._backend.dialect.describe_error(exception),
                self._field_hint('{0:s}:x'.format(field))).strip()
        count = int(distinct['count'].iloc[0]) if not distinct.empty else 0
        values = '\n'.join(
            '{0:s} ({1:d})'.format(_clip(r[field], _VALUE_LIMIT),
                                   int(r['count']))
            for r in top.to_dict('records')
        )
        return '{0:s}: {1:d} distinct values. Top:\n{2:s}{3:s}'.format(
            field, count, untrusted.mark(values), self._budget_note())

    def fetch_events(
        self, refs: list[str], fields: list[str] | None = None,
    ) -> str:
        """Read events already returned by a search, in full.

        Args:
            refs: Event refs (``collection/event_id``) from search
                results.
            fields: Optional fields to return (default: all).

        Returns:
            Each event's fields.
        """
        wanted = []
        for text in list(refs or [])[:_MAX_FETCH]:
            parsed = parse_ref(text)
            if parsed is None or parsed[0] not in self._ledger:
                continue
            wanted.append(parsed[0])
        if not wanted:
            return ('None of those refs came from a search in this run; '
                    'copy refs exactly from search results.')
        missing = [r for r in wanted if r not in self.rows]
        if missing:
            try:
                frame = self._backend.fetch_events(missing, fields)
                for ref, row in zip(missing, frame.to_dict('records')):
                    self.rows[ref] = row
            except Exception as exception:  # pylint: disable=broad-except
                return 'fetch_events failed: {0:s}'.format(
                    self._backend.dialect.describe_error(exception))
        out = []
        for ref in wanted:
            row = self.rows.get(ref) or {}
            keep = [f for f in (fields or row) if f in row]
            values = '\n'.join(
                '{0:s}: {1:s}'.format(f, _clip(row[f], _FETCH_VALUE_LIMIT))
                for f in keep if not f.startswith('_')
            )
            out.append('{0!s}\n{1:s}'.format(ref, untrusted.mark(values)))
        return '\n\n'.join(out)

    def coverage(
        self, data_types: list[str], start: str = '', end: str = '',
    ) -> str:
        """Whether sources exist, and over which period.

        Call this before concluding that something did not happen.

        Args:
            data_types: ``data_type`` values to check.
            start: Optional ISO-8601 lower bound.
            end: Optional ISO-8601 upper bound.

        Returns:
            Per data type: present or absent, first/last event time
            and count.
        """
        data_types = [d for d in (data_types or []) if d][:10]
        if not data_types:
            return 'Give at least one data_type. Known: {0:s}'.format(
                ', '.join(self._data_types[:40]))
        try:
            result = self._backend.coverage(data_types, _window(start, end))
        except Exception as exception:  # pylint: disable=broad-except
            return 'coverage failed: {0:s}'.format(
                self._backend.dialect.describe_error(exception))
        lines = []
        for data_type in data_types:
            cov = result.get(data_type) or base.Coverage(present=False)
            self.coverage_seen[data_type] = cov
            if cov.present:
                lines.append('{0:s}: present, {1:d} events, {2:s} to {3:s}'
                             .format(data_type, cov.count, cov.first or '?',
                                     cov.last or '?'))
            else:
                close = difflib.get_close_matches(
                    data_type, self._data_types, n=3, cutoff=0.5)
                lines.append('{0:s}: ABSENT{1:s}'.format(
                    data_type, ' (similar: {0:s})'.format(', '.join(close))
                    if close else ''))
        return '\n'.join(lines)

    def recall_templates(self, topic: str) -> str:
        """Known detection queries for a topic.

        Args:
            topic: What you are looking for, in a few words.

        Returns:
            Matching templates with ready-to-run queries.
        """
        if self._templates is None:
            return 'No template library available.'
        scored = self._templates.recall_with_scores(
            topic, schema_data_types=self._data_types or None,
        )
        templates = [t for _, t in scored][:_TEMPLATES_SHOWN]
        if not templates:
            return 'No templates match; write the query yourself.'
        self.recalled_templates.extend(templates)
        return self._templates.format_for_prompt(templates)

    def record_finding(
        self,
        status: str,
        basis: str,
        summary: str,
        cited_events: list[str] | None = None,
        absent_data_types: list[str] | None = None,
        derived_from: list[str] | None = None,
        stance: str = 'unclear',
        observed_facts: list[str] | None = None,
        inferred_claims: list[str] | None = None,
        caveats: list[str] | None = None,
    ) -> str:
        """Record a finding. Call it as soon as you establish something.

        Args:
            status: ``answered``, ``partial``, ``negative`` (data
                present, the event did not happen), ``unanswered`` or
                ``insufficient_data`` (the sketch lacks the source).
            basis: ``observed`` (you cite events showing it),
                ``inferred`` (reasoning from aggregates or other
                findings), ``absent_in_covered_source`` (coverage()
                showed the source present and searches found nothing)
                or ``not_tested``.
            summary: Two or three sentences: what happened, who,
                where, when. Name the evidence.
            cited_events: Refs (``collection/event_id``, optionally
                ``:field`` to choose the quoted field) copied from
                search results. Up to 5, the most telling first.
            absent_data_types: Required for an absence: the data types
                that would have recorded the event if it happened, each
                checked with coverage(). If any is not collected, the
                finding becomes insufficient_data.
            derived_from: Ids of earlier findings this builds on.
            stance: How the evidence bears on the hypothesis:
                ``supports`` (it confirms the hypothesis as stated),
                ``refutes`` (it shows the hypothesis is false, e.g.
                events that rule it out, or absence of what it
                claims happened) or ``unclear``. Judge against the
                hypothesis wording: absence supports a hypothesis
                that something did NOT happen.
            observed_facts: Optional list of facts directly visible in
                the cited event fields (no extrapolation).
            inferred_claims: Optional list of timing/size correlations
                or attributions not directly visible in plaintext logs
                or decrypted payloads (must be labeled inferred in
                reports).
            caveats: Optional list of missing-source or scope caveats
                that qualify this finding.

        Returns:
            What was recorded, and why the basis changed if it did.
        """
        status_value = _STATUS_NAMES.get(str(status).lower().strip())
        claimed = _BASIS_NAMES.get(str(basis).lower().strip())
        if status_value is None or claimed is None:
            return ('status must be one of {0:s}; basis one of {1:s}.'
                    .format(', '.join(_STATUS_NAMES),
                            ', '.join(_BASIS_NAMES)))
        lines = []
        cited_rows: list[dict] = []
        unknown = 0
        for text in list(cited_events or [])[:evidence.DEFAULT_MAX_LINES]:
            parsed = parse_ref(text)
            row = self.rows.get(parsed[0]) if parsed else None
            if row is None:
                unknown += 1
                continue
            cited_rows.append(row)
            line = evidence.line_for(parsed[0], row, parsed[1])
            if line is not None:
                lines.append(line)
        absence = claimed == EvidenceBasis.ABSENT_IN_COVERED_SOURCE
        named = list(dict.fromkeys(
            str(d).strip() for d in (absent_data_types or [])
            if str(d).strip()
        ))
        unchecked = [d for d in named if d not in self.coverage_seen]
        if absence and (not named or unchecked) and not self.absence_refused:
            # An absence must name the sources that would have recorded
            # the event, each checked with coverage(). Refused once.
            self.absence_refused = True
            return (
                'Not recorded yet: an absence must name absent_data_types, '
                'the data types that would have recorded the event if it '
                'happened (e.g. browser history for a download), and each '
                'must be checked with coverage() first.{0:s}'.format(
                    ' Unchecked: {0:s}.'.format(', '.join(unchecked))
                    if unchecked else ''))
        missing = [
            d for d in named
            if d in self.coverage_seen and not self.coverage_seen[d].present
        ]
        if absence and _needs_web_source(
                self._sub_question + ' ' + str(summary), named):
            if not self.web_source_refused:
                self.web_source_refused = True
                return (
                    'Not recorded yet: this absence is about web activity, '
                    'which browser history or proxy data records, not '
                    'process or logon logs. Name those data types in '
                    'absent_data_types and check them with coverage().')
            missing.append('browser or proxy history')
        # Covered only when every named source was checked and present:
        # a present EVTX log says nothing about an uncollected browser
        # history.
        covered = bool(named) and not unchecked and not missing
        if absence and missing:
            status_value = FindingStatus.INSUFFICIENT_DATA
        settled, lines = evidence.settle_basis(
            claimed, lines, self._ledger, covered=covered,
        )
        if (settled == EvidenceBasis.ABSENT_IN_COVERED_SOURCE
                and not self.recheck_requested
                and self._zero_hit_searches() < 2):
            # A tentative negative: one discriminating re-check first.
            self.recheck_requested = True
            return (
                'Not recorded yet: before concluding absence, run one '
                're-check that would find the event if it happened - a '
                'different field, data type or wording - then call '
                'record_finding again.')
        clean_observed = [
            str(item).strip() for item in (observed_facts or [])
            if str(item).strip()
        ]
        clean_inferred = [
            str(item).strip() for item in (inferred_claims or [])
            if str(item).strip()
        ]
        clean_caveats = [
            str(item).strip() for item in (caveats or [])
            if str(item).strip()
        ]
        self.findings.append(RecordedFinding(
            status=status_value, basis=settled, summary=str(summary),
            evidence=lines, derived_from=list(derived_from or []),
            claimed_basis=claimed,
            stance=_STANCE_NAMES.get(
                str(stance).lower().strip(), HypothesisStance.UNCLEAR),
            observed_facts=clean_observed,
            inferred_claims=clean_inferred,
            caveats=clean_caveats,
        ))
        note = 'Recorded ({0:s}, {1:s}, {2:d} cited event(s)).'.format(
            status_value.value, settled.value, len(lines))
        if clean_inferred:
            note += (
                ' Includes {0:d} inferred claim(s) — label them explicitly '
                'as inferred (not direct observation) in reports.'
            ).format(len(clean_inferred))
        if clean_caveats:
            note += ' Recorded {0:d} caveat(s).'.format(len(clean_caveats))
        if unknown:
            note += (' {0:d} cited ref(s) were not in any search result '
                     'and were dropped.'.format(unknown))
        if settled != claimed:
            note += {
                EvidenceBasis.INFERRED: (
                    ' Basis lowered to inferred: observed needs a cited '
                    'event from a search result.'),
                EvidenceBasis.NOT_TESTED: (
                    ' Basis lowered to not_tested: an absence needs every '
                    'named absent_data_type checked and present.{0:s}'
                    .format(' Not collected: {0:s}, so this is a '
                            'collection gap.'.format(', '.join(missing))
                            if missing else '')),
            }.get(settled, '')
        return note + self._follow_up_note(cited_rows)

    def _follow_up_note(self, rows: list[dict]) -> str:
        """Name the templates an analyst runs next for cited events."""
        if self._templates is None or not rows:
            return ''
        fresh = [t for t in self._templates.follow_ups(rows)
                 if t.name not in self.suggested_follow_ups][:2]
        if not fresh:
            return ''
        self.suggested_follow_ups.update(t.name for t in fresh)
        return (' Analysts usually check next (note_lead it if it is '
                'off this sub-question):\n' +
                self._templates.format_for_prompt(fresh))

    def prior_queries(self, text: str = '') -> str:
        """Queries already run in this investigation, by any worker.

        Check before searching, to reuse what others learned
        (including queries that matched nothing).

        Args:
            text: Words to match in the query or sub-question;
                empty lists the latest.

        Returns:
            Up to 15 entries: query, hit count, first result.
        """
        words = [w for w in str(text or '').lower().split() if len(w) > 2]
        with self._run_log_lock:
            snapshot = list(self._run_log)
        entries = [
            e for e in snapshot
            if not words or any(
                w in (e.get('query', '') + ' ' + e.get('sub_question', ''))
                .lower() for w in words)
        ][-15:]
        if not entries:
            return 'No matching queries yet.'
        lines = []
        for entry in entries:
            hits = entry.get('hits', 0)
            lines.append('{0:s}{1:s} -> {2:s}{3:s}'.format(
                '[{0:s}] '.format(entry['agg']) if entry.get('agg') else '',
                _clip(entry.get('query', ''), 200),
                'error' if hits < 0 else '{0} hits'.format(hits),
                '; first: ' + entry['first'] if entry.get('first') else '',
            ))
        return untrusted.mark('\n'.join(lines))

    def note_lead(self, entity: str, why: str) -> str:
        """Note a lead outside this sub-question for later follow-up.

        Do not chase it yourself.

        Args:
            entity: The user, host, IP, file or process.
            why: One sentence on why it matters.

        Returns:
            Confirmation.
        """
        self.leads.append(Lead(str(entity)[:200], str(why)[:300]))
        return 'Noted.'

    def tools(self) -> list[Callable]:
        """The native tool callables exposed to the worker loop."""
        return [
            self.search, self.aggregate, self.field_stats,
            self.fetch_events, self.coverage, self.recall_templates,
            self.prior_queries, self.record_finding, self.note_lead,
        ]


def _needs_web_source(text: str, named: list[str]) -> bool:
    """True if ``text`` is about web activity and no web source is named."""
    lowered = text.lower()
    if not any(word in lowered for word in _WEB_ACTIVITY_WORDS):
        return False
    return not any(hint in d.lower() for d in named
                   for hint in _WEB_DATA_TYPE_HINTS)
