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
"""Local pandas-based data processing tools.

All methods operate on DataFrames and produce concise text summaries safe
for LLM prompts. Token consumption is minimised by summarising locally
before any data reaches an agent.
"""

import json
import logging

import pandas as pd

from ghost_investigator import untrusted
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.sigs.common_models import QueryType
from ghost_investigator.sigs.query import QuerySpec

logger = logging.getLogger(
    'ghost_investigator.tools.pandas_tools'
)

_MAX_CELL_LENGTH = 200
_DATETIME_COLUMN = 'datetime'
_MAX_DISTRIBUTION_COLUMNS = 8
# Columns with no forensic content for the model: storage ids and
# the epoch duplicate of ``datetime``.
_INTERNAL_COLUMNS = frozenset({'_id', '_index', 'timestamp'})
_INTERNAL_PREFIX = '__ts_'
# Shown first in each event so a truncated summary keeps them.
_LEADING_COLUMNS = ('datetime', 'message')


class PandasTools:
    """Local data-processing helper used after query execution.

    No LLM calls are made here. Results are transformed into compact,
    token-efficient text summaries for agent consumption.
    """

    def __init__(self, config: InvestigatorConfig):
        """Initialise with investigation configuration.

        Args:
            config (InvestigatorConfig): Top-level investigator
                configuration.
        """
        self._config = config

    def summarize_results(
        self, df: pd.DataFrame, query_spec: QuerySpec
    ) -> str:
        """Produce a concise evidence summary from a query result.

        Args:
            df (pd.DataFrame): Query results -- one row per event
                or aggregation bucket.
            query_spec (QuerySpec): The QuerySpec that produced
                the DataFrame.

        Returns:
            Multi-line text summary suitable for an LLM prompt.
            Everything after the count line comes from event
            content and is marked untrusted.
        """
        if df.empty:
            return 'Query returned no results.'

        header = 'Total results: {0:d}'.format(len(df))
        lines: list[str] = []

        if query_spec.query_type in (
            QueryType.TERMS_AGGREGATION,
            QueryType.DATE_HISTOGRAM,
            QueryType.COMPOSITE_AGGREGATION,
        ):
            lines.append(
                self._format_aggregation_table(df)
            )
        else:
            df = _without_internal_columns(df)
            lines.append(self._format_time_range(df))
            if len(df) > self._config.investigation.sample_size:
                lines.append(
                    self._format_field_distributions(df)
                )
                lines.append(
                    self._format_rare_values(df)
                )
            # A small result set is shown whole: distributions of
            # one or two values only push the events out of the
            # truncated summary.
            lines.append(
                self._format_sample_events(df)
            )

        body = untrusted.mark(
            '\n'.join(line for line in lines if line),
        )
        return '\n'.join(part for part in (header, body) if part)

    def _format_aggregation_table(
        self, df: pd.DataFrame
    ) -> str:
        """Format aggregation buckets as a compact table."""
        display = df.head(50).copy()
        return (
            'Aggregation results '
            '(top {0:d} buckets):\n'
            '{1:s}'.format(
                len(display),
                display.to_string(index=False),
            )
        )

    def _format_time_range(
        self, df: pd.DataFrame
    ) -> str:
        """Return time range string if a datetime column exists."""
        if _DATETIME_COLUMN not in df.columns:
            return ''

        dt_col = pd.to_datetime(
            df[_DATETIME_COLUMN], errors='coerce', utc=True
        )
        dt_clean = dt_col.dropna()
        if dt_clean.empty:
            return ''

        return (
            'Time range: {0:s} to {1:s}'.format(
                dt_clean.min().isoformat(),
                dt_clean.max().isoformat(),
            )
        )

    def _format_field_distributions(
        self, df: pd.DataFrame
    ) -> str:
        """Return top-value counts for informative categorical columns.

        Caps at _MAX_DISTRIBUTION_COLUMNS to bound token output
        regardless of how many fields the query returned.
        """
        candidate_cols = [
            c for c in df.columns if c != _DATETIME_COLUMN
        ]
        lines: list[str] = []
        for col in candidate_cols:
            if len(lines) >= _MAX_DISTRIBUTION_COLUMNS:
                break
            try:
                if (
                    df[col].dtype == object
                    or df[col].nunique() < 50
                ):
                    top = df[col].value_counts().head(5)
                    entries = ', '.join(
                        '{0!r}: {1:d}'.format(k, v)
                        for k, v in top.items()
                    )
                    lines.append(
                        '  {0:s}: {1:s}'.format(col, entries)
                    )
            except TypeError:
                continue

        if lines:
            return (
                'Field distributions:\n'
                + '\n'.join(lines)
            )
        return ''

    def get_rare_values(
        self,
        df: pd.DataFrame,
        field: str,
        max_count: int = 1,
        top_n: int = 10,
    ) -> list[tuple[object, int]]:
        """Return the long-tail (rarest) values of a field.

        The stacking / least-frequency-of-occurrence primitive
        (analyst_methodology_v1 Step 3): values occurring
        ``<= max_count`` times -- the anomalies that the top-N
        most-common view actively hides. Sorted rarest-first.

        Args:
            df (pd.DataFrame): Source DataFrame.
            field (str): Column to analyse.
            max_count (int): Maximum occurrences to count as rare
                (default 1 -- singletons).
            top_n (int): Cap on returned values.

        Returns:
            List of ``(value, count)`` pairs, rarest first; empty
            when the field is absent or uncountable.
        """
        if field not in df.columns:
            return []
        try:
            counts = df[field].value_counts()
        except TypeError:
            return []
        rare = counts[counts <= max_count].sort_values()
        return [
            (value, int(count))
            for value, count in rare.items()
        ][:top_n]

    def _format_rare_values(
        self, df: pd.DataFrame
    ) -> str:
        """Surface the long tail (singleton values) per column.

        Reports singleton values for fields that show *contrast* --
        at least two distinct values, with singletons a minority of
        the rows -- so a lone outlier (one ``evil.exe`` among many
        ``explorer.exe``) surfaces, while id-like fields (most
        values unique) and all-same fields are skipped. Anomaly
        hunting reads the tail; ``_format_field_distributions``
        only shows the head.
        """
        candidate_cols = [
            c for c in df.columns if c != _DATETIME_COLUMN
        ]
        lines: list[str] = []
        for col in candidate_cols:
            if len(lines) >= _MAX_DISTRIBUTION_COLUMNS:
                break
            try:
                counts = df[col].value_counts()
            except TypeError:
                continue
            if not (
                df[col].dtype == object or len(counts) < 50
            ):
                continue
            if len(counts) < 2:
                continue
            singletons = counts[counts == 1]
            if singletons.empty:
                continue
            # Skip id-like fields where singletons dominate the
            # rows -- there "rare" is trivially everything.
            if len(singletons) >= len(df) / 2:
                continue
            entries = ', '.join(
                '{0!r}'.format(value)
                for value in singletons.index[:5]
            )
            lines.append(
                '  {0:s}: {1:s}'.format(col, entries)
            )
        if lines:
            return (
                'Rare values (long tail — possible outliers):\n'
                + '\n'.join(lines)
            )
        return ''

    def _format_sample_events(
        self, df: pd.DataFrame
    ) -> str:
        """Return a diversity-sampled set of events.

        Instead of taking the first N rows (which are
        often near-identical consecutive events), groups
        by the most informative categorical column and
        samples up to 2 rows per group.  This shows the
        LLM one representative of each event *type*,
        producing better signal per token.
        """
        sample_size = (
            self._config.investigation.sample_size
        )
        sample = self._diversity_sample(
            df, sample_size,
        )

        for col in sample.select_dtypes(
            include='object'
        ).columns:
            sample[col] = (
                sample[col]
                .astype(str)
                .str[:_MAX_CELL_LENGTH]
            )

        leading = [c for c in _LEADING_COLUMNS if c in sample.columns]
        sample = sample[
            leading + [c for c in sample.columns if c not in leading]
        ]
        records = sample.to_dict(orient='records')
        lines = [
            json.dumps(r, default=str) for r in records
        ]
        return (
            'Sample events ({0:d}):\n'.format(len(lines))
            + '\n'.join(lines)
        )

    @staticmethod
    def _pick_grouping_column(
        df: pd.DataFrame,
    ) -> str | None:
        """Choose the best column for diversity grouping.

        Prefers columns with 2–20 unique values — enough
        variety to be meaningful, few enough that sampling
        per group stays small.  Falls back to any object
        column with >1 unique value.

        Args:
            df: Source DataFrame.

        Returns:
            Column name, or None if no suitable column.
        """
        best: str | None = None
        best_score = -1

        for col in df.columns:
            if col == _DATETIME_COLUMN:
                continue
            try:
                nunique = df[col].nunique()
            except TypeError:
                continue
            if nunique < 2:
                continue
            if 2 <= nunique <= 20:
                score = 20 - abs(nunique - 8)
                if score > best_score:
                    best_score = score
                    best = col
            elif (
                best is None
                and nunique <= 100
                and df[col].dtype == object
            ):
                best = col
                best_score = 0

        return best

    def _diversity_sample(
        self,
        df: pd.DataFrame,
        max_rows: int,
    ) -> pd.DataFrame:
        """Sample up to max_rows with group diversity.

        Args:
            df: Full result DataFrame.
            max_rows: Maximum rows to return.

        Returns:
            DataFrame with at most max_rows rows,
            representing diverse event types.
        """
        if len(df) <= max_rows:
            return df.copy()

        group_col = self._pick_grouping_column(df)
        if group_col is None:
            return df.head(max_rows).copy()

        per_group = max(1, max_rows // min(
            df[group_col].nunique(), max_rows,
        ))
        try:
            sampled = (
                df.groupby(group_col, sort=False)
                .head(per_group)
            )
        except (TypeError, ValueError):
            return df.head(max_rows).copy()

        if len(sampled) > max_rows:
            sampled = sampled.head(max_rows)

        return sampled.copy()

    def summarise_chronological(
        self, df: pd.DataFrame, max_rows: int | None = None,
    ) -> str:
        """Time-ordered digest of events across data types.

        The timeline-scrub summariser (analyst_methodology_v1
        Step 2): unlike ``summarize_results`` (which reports field
        *distributions*), this lays events on a timeline and reads
        them in order, so an analyst -- or the follow-up generator
        -- can see what sat *next to* an anchor event. When the
        window holds more than ``max_rows`` events, the head and
        tail are shown with an elided middle so the window's shape
        (what started it, what ended it) survives the cap. Raw
        events never leave this method; only the compact digest is
        returned.

        Args:
            df (pd.DataFrame): Events in the window.
            max_rows (int | None): Cap on rendered rows; defaults
                to ``investigation.sample_size``.

        Returns:
            Multi-line chronological digest, or a no-events note.
        """
        if df is None or df.empty:
            return 'No events in the window.'
        cap = max_rows or self._config.investigation.sample_size
        cap = max(2, cap)

        work = df.copy()
        if 'datetime' in work.columns:
            work['_dt'] = pd.to_datetime(
                work['datetime'], errors='coerce', utc=True,
            )
            work = work.sort_values('_dt', kind='stable')
        total = len(work)

        if total > cap:
            head = cap // 2
            tail = cap - head
            shown = pd.concat([work.head(head), work.tail(tail)])
            elided = total - cap
        else:
            shown = work
            elided = 0

        type_col = (
            'data_type' if 'data_type' in work.columns else None
        )
        msg_col = (
            'message' if 'message' in work.columns else None
        )
        lines: list[str] = []
        for pos, (_idx, row) in enumerate(shown.iterrows()):
            if elided and pos == (cap // 2):
                lines.append(
                    '  ... {0:d} more events elided ...'.format(
                        elided,
                    )
                )
            ts = (
                str(row['datetime'])
                if 'datetime' in shown.columns
                else '?'
            )
            dtype = (
                str(row[type_col]) if type_col else ''
            )
            msg = (
                str(row[msg_col])[:_MAX_CELL_LENGTH]
                if msg_col else ''
            )
            lines.append(
                '  {0} [{1}] {2}'.format(ts, dtype, msg).rstrip()
            )
        return 'Timeline ({0:d} events):\n{1}'.format(
            total, untrusted.mark('\n'.join(lines)),
        )

    def get_field_distribution(
        self, df: pd.DataFrame, field: str, top_n: int = 10
    ) -> str:
        """Return the top-N value distribution for a single field.

        Args:
            df (pd.DataFrame): Source DataFrame.
            field (str): Column name to analyse.
            top_n (int): Number of top values to include.

        Returns:
            Human-readable distribution string, or empty string
            if the field is absent.
        """
        if field not in df.columns:
            return ''

        try:
            counts = df[field].value_counts().head(top_n)
        except TypeError:
            return ''

        entries = ', '.join(
            '{0!r}: {1:d}'.format(k, v)
            for k, v in counts.items()
        )
        return '{0:s} top-{1:d} values: {2:s}'.format(
            field, top_n, entries
        )

    def get_time_histogram(
        self, df: pd.DataFrame, interval: str = '1h'
    ) -> str:
        """Return an event-count histogram bucketed by time.

        Args:
            df (pd.DataFrame): Source DataFrame. Must contain
                a 'datetime' column.
            interval (str): pandas frequency alias
                (e.g. '1h', '1D', '15min').

        Returns:
            String representation of the histogram, or empty
            string when no datetime column is present.
        """
        if _DATETIME_COLUMN not in df.columns:
            return ''

        dt = pd.to_datetime(
            df[_DATETIME_COLUMN], errors='coerce', utc=True
        )
        clean = dt.dropna()
        if clean.empty:
            return ''

        histogram = (
            clean.dt.floor(interval)
            .value_counts()
            .sort_index()
        )
        lines = [
            '{0:s}: {1:d}'.format(ts.isoformat(), count)
            for ts, count in histogram.items()
        ]
        return (
            'Time histogram ({0:s}):\n'.format(interval)
            + '\n'.join(lines)
        )

    def filter_to_relevant(
        self,
        df: pd.DataFrame,
        field: str,
        value: str,
        case_sensitive: bool = False,
    ) -> pd.DataFrame:
        """Return rows where a field contains a given value.

        Args:
            df (pd.DataFrame): Source DataFrame.
            field (str): Column to filter on.
            value (str): Substring to search for.
            case_sensitive (bool): Whether the match is
                case-sensitive.

        Returns:
            Filtered DataFrame, or empty DataFrame if the field
            is absent.
        """
        if field not in df.columns:
            return pd.DataFrame()

        mask = (
            df[field]
            .astype(str)
            .str.contains(
                value,
                case=case_sensitive,
                na=False,
                regex=False,
            )
        )
        return df[mask].copy()

    def deduplicate(
        self,
        df: pd.DataFrame,
        subset: list[str] | None = None,
    ) -> pd.DataFrame:
        """Remove duplicate rows from a DataFrame.

        Args:
            df (pd.DataFrame): Source DataFrame.
            subset (list[str] | None): Columns to consider.
                Defaults to all columns.

        Returns:
            DataFrame with duplicates removed.
        """
        return df.drop_duplicates(
            subset=subset
        ).reset_index(drop=True)


def _without_internal_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Drop storage ids and epoch timestamps from a display copy."""
    drop = [
        c for c in df.columns
        if c in _INTERNAL_COLUMNS or str(c).startswith(_INTERNAL_PREFIX)
    ]
    return df.drop(columns=drop) if drop else df

