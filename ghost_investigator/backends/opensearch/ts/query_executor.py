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
"""QueryExecutor: search and aggregation execution for the investigator.

Wraps the timesketch_api_client search/aggregation flow with:
  - Recursive time-range splitting when the result count hits
    the configured ``results_limit``.
  - Time-window injection from ``QuerySpec.time_window`` for
    SEARCH queries.
  - Two-phase API: ``execute_query_raw`` returns the data plus a
    ``PendingEvidence`` handle; ``EvidencePersister.save_evidence``
    materialises the persistence.
  - Per-query CSV cache with a manifest in the session cache
    directory; cache hits skip the API call entirely.
  - In-memory reuse within one investigation: an identical query
    (same normalised text, fields and time window) returns the
    earlier result without another API call, cache on or off.
"""

import dataclasses
import logging
import re

import pandas as pd
import requests

from timesketch_api_client import search as ts_search
from ghost_investigator.backends.opensearch.backend import (
    aggregation_dsl,
)
from ghost_investigator.sigs.common_models import (
    EvidenceRef,
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
)
from ghost_investigator.backends.opensearch.ts.client import TimesketchClient
from ghost_investigator.backends.opensearch.ts.evidence import (
    PendingEvidence,
)

logger = logging.getLogger(
    'ghost_investigator.backends.opensearch.ts.query_executor'
)


_QUERY_SYNTAX_MARKERS = (
    'too_many_nested_clauses',
    'query_shard_exception',
    'parse_exception',
    'parsing_exception',
    'failed to parse query',
)


def _is_query_syntax_error(exception: Exception) -> bool:
    """Return True for errors the LLM can fix by rewriting.

    Distinguishes Lucene/OpenSearch parse and clause-cap
    errors (which the query expert can recover from with
    error_context) from transient or environmental failures
    (network, auth, 5xx) where retry on the same query would
    just hit the same wall.
    """
    msg = str(exception).lower()
    return any(m in msg for m in _QUERY_SYNTAX_MARKERS)


def diagnose_query_error(exception: Exception) -> str:
    """Return targeted remediation guidance for a query failure.

    The runner only retries once, so the rewrite has to land a
    fundamentally different approach -- the same shape will fail
    the same way. This dispatcher tells the query expert exactly
    which strategy is dead and which to try instead.
    """
    msg = str(exception).lower()
    if 'too_many_nested_clauses' in msg:
        return (
            'The previous query expanded to more than 1024 '
            'bool clauses (OpenSearch hard cap). DO NOT '
            'rebuild it as a DSL bool/should array, and DO '
            'NOT reuse the same alternation pattern in a '
            'query_string -- that will fail the same way. '
            'Switch strategy entirely: (a) start with a '
            'terms_aggregation on data_type or source_short '
            'to confirm what artefacts exist (zero clauses); '
            '(b) if a search is still needed, use a Lucene '
            'query_string with at most 8 OR alternatives per '
            'parenthesised group and pin to a single '
            'data_type; (c) split the question into multiple '
            'narrower sub-queries by time window or '
            'data_type rather than one mega-OR.'
        )
    if (
        'query_shard_exception' in msg
        or 'parse_exception' in msg
        or 'parsing_exception' in msg
        or 'failed to parse query' in msg
    ):
        return (
            'The previous query failed to parse. The '
            'structure is broken, not just under-targeted, '
            'so retrying the same shape will fail again. '
            'Common causes: an unquoted value containing '
            'colons (e.g. data_type:windows:recycle_bin '
            'must be data_type:"windows:recycle_bin"), '
            'unbalanced parentheses, a leading wildcard, '
            'or a malformed range. Switch strategy: '
            'rewrite as a simple query_string using quoted '
            'keyword groups against message, or run a '
            'terms_aggregation first to inspect what data '
            'is actually present.'
        )
    return (
        'The previous query failed. Pick a fundamentally '
        'different approach: search the message field with '
        'quoted keywords, or use a terms_aggregation to '
        'check what data is present before searching its '
        'contents.'
    )


@dataclasses.dataclass
class _SeenResult:
    """A query result kept for reuse within one investigation."""

    result_df: pd.DataFrame
    event_count: int
    cache_name: str
    raw_events: list[dict]
    search_obj: ts_search.Search | None


class QueryExecutor:
    """Executes searches and aggregations against a sketch."""

    def __init__(self, client: TimesketchClient):
        """Initialise with a configured TimesketchClient.

        Args:
            client (TimesketchClient): Shared sketch handle and
                cache infrastructure.
        """
        self._client = client
        self._query_idx = 0
        # Results already fetched in this investigation, by cache
        # key. The client lives for one investigation, so an
        # identical query later in the same run reuses the result
        # instead of searching again. In memory only, never saved.
        self._seen: dict[str, _SeenResult] = {}
        self.queries_deduplicated = 0

    def execute_search_raw(
        self,
        query_spec: QuerySpec,
        start_dt: str | None = None,
        end_dt: str | None = None,
        depth: int = 0,
    ) -> tuple[
        pd.DataFrame,
        list[dict],
        ts_search.Search | None,
    ]:
        """Execute a search and return raw event objects.

        Public interface to the internal search
        implementation.  See ``_execute_search_raw`` for
        full documentation.

        Args:
            query_spec: Search query specification.
            start_dt: Optional ISO datetime range start.
            end_dt: Optional ISO datetime range end.
            depth: Recursion depth for time-range
                splitting.

        Returns:
            Tuple of (DataFrame, raw event dicts,
            Search instance).
        """
        return self._execute_search_raw(
            query_spec, start_dt, end_dt, depth,
        )

    def execute_query_raw(
        self, query_spec: QuerySpec, sub_question: str,
    ) -> tuple[pd.DataFrame, PendingEvidence]:
        """Execute a query without persisting evidence artefacts.

        Runs the query and returns the result DataFrame plus a
        ``PendingEvidence`` handle.  Call ``save_evidence`` on the
        handle to actually label events and save the view -- this
        lets the caller gate persistence on relevance validation.

        Args:
            query_spec (QuerySpec): Query specification produced
                by the Query Expert.
            sub_question (str): Human-readable sub-question the
                query answers.

        Returns:
            Tuple of (result DataFrame, PendingEvidence handle).
        """
        client = self._client
        tag = client._make_tag(sub_question)
        view_name = 'AI: {0:s}'.format(
            sub_question[:80]
        )

        cache_key = client._query_cache_key(query_spec)
        seen = self._seen.get(cache_key)
        if seen is not None:
            self.queries_deduplicated += 1
            logger.info(
                'Identical query already run in this investigation; '
                'reusing its %d results for %r.',
                seen.event_count, sub_question[:80],
            )
            return seen.result_df.copy(), PendingEvidence(
                query_spec=query_spec,
                sub_question=sub_question,
                tag=tag,
                view_name=view_name,
                event_count=seen.event_count,
                cache_key=cache_key,
                cache_name=seen.cache_name,
                raw_events=list(seen.raw_events),
                search_obj=seen.search_obj,
            )
        if (
            client._cache_dir is not None
            and cache_key in client._manifest
        ):
            entry = client._manifest[cache_key]
            cached_csv = (
                client._cache_dir / entry['file']
            )
            if cached_csv.exists():
                try:
                    result_df = pd.read_csv(cached_csv)
                    logger.debug(
                        'Query cache hit for %r'
                        ' -- skipping API call.',
                        entry.get(
                            'sub_question',
                            sub_question,
                        ),
                    )
                    cached_ref = EvidenceRef(
                        view_name=entry['view_name'],
                        tag=entry['tag'],
                        event_count=(
                            entry['event_count']
                        ),
                        query_description=(
                            entry['query_description']
                        ),
                    )
                    return result_df, PendingEvidence(
                        query_spec=query_spec,
                        sub_question=sub_question,
                        tag=tag,
                        view_name=cached_ref.view_name,
                        event_count=cached_ref.event_count,
                        cache_key=cache_key,
                        cache_name=entry['file'],
                        cached_ref=cached_ref,
                    )
                except (  # pylint: disable=broad-except
                    OSError,
                    Exception,
                ) as exception:
                    logger.debug(
                        'Cache CSV read failed,'
                        ' re-fetching: %s',
                        exception,
                    )

        tw_start: str | None = None
        tw_end: str | None = None
        if query_spec.time_window:
            parts = query_spec.time_window.split(',', 1)
            if len(parts) == 2:
                raw_start = parts[0].strip()
                raw_end = parts[1].strip()
                if raw_start and raw_start != '*':
                    tw_start = raw_start
                else:
                    tw_start = '1970-01-01T00:00:00'
                if raw_end and raw_end != '*':
                    tw_end = raw_end
                else:
                    tw_end = '2099-12-31T23:59:59'
                logger.debug(
                    'Injecting time_window: '
                    '%s to %s',
                    tw_start, tw_end,
                )

        raw_events: list[dict] = []
        search_obj: ts_search.Search | None = None
        if query_spec.query_type == QueryType.SEARCH:
            result_df, raw_events, search_obj = (
                self._execute_search_raw(
                    query_spec,
                    start_dt=tw_start,
                    end_dt=tw_end,
                )
            )
            event_count = len(raw_events)
        else:
            if tw_start or tw_end:
                logger.warning(
                    'time_window is not applied to '
                    'aggregation queries; ignoring.',
                )
            result_df = self._execute_aggregation(
                query_spec
            )
            if (
                not result_df.empty
                and 'count' in result_df.columns
            ):
                event_count = int(
                    result_df['count'].sum()
                )
            else:
                event_count = len(result_df)

        self._query_idx += 1
        slug = re.sub(
            r'[^a-z0-9]+', '_', sub_question.lower()
        )[:40].strip('_')
        cache_name = (
            'query_{0:03d}_{1:s}_{2:s}.csv'.format(
                self._query_idx,
                query_spec.query_type.value,
                slug,
            )
        )
        client._cache_df(cache_name, result_df)
        self._seen[cache_key] = _SeenResult(
            result_df=result_df.copy(),
            event_count=event_count,
            cache_name=cache_name,
            raw_events=raw_events,
            search_obj=search_obj,
        )

        return result_df, PendingEvidence(
            query_spec=query_spec,
            sub_question=sub_question,
            tag=tag,
            view_name=view_name,
            event_count=event_count,
            cache_key=cache_key,
            cache_name=cache_name,
            raw_events=raw_events,
            search_obj=search_obj,
        )

    def execute_query(
        self, query_spec: QuerySpec
    ) -> pd.DataFrame:
        """Execute an OpenSearch query via the Timesketch API.

        Routes to the appropriate execution path based on query
        type.

        Args:
            query_spec (QuerySpec): Query specification produced
                by the Query Expert agent.

        Returns:
            pandas DataFrame with results. Empty DataFrame on
            error or no data.
        """
        if query_spec.query_type == QueryType.SEARCH:
            return self._execute_search(query_spec)
        return self._execute_aggregation(query_spec)

    def _execute_search(
        self, query_spec: QuerySpec
    ) -> pd.DataFrame:
        """Execute a standard search query as a DataFrame."""
        df, _, _ = self._execute_search_raw(query_spec)
        return df

    def _execute_search_raw(
        self,
        query_spec: QuerySpec,
        start_dt: str | None = None,
        end_dt: str | None = None,
        depth: int = 0,
    ) -> tuple[
        pd.DataFrame,
        list[dict],
        ts_search.Search | None,
    ]:
        """Execute a search query and return raw event objects.

        When the result count hits the Timesketch
        hard limit, the time range is split in half and each half
        is queried separately using DateRangeChip, recursing up
        to the configured search depth limit.

        Returns the top-level Search instance so callers can
        reuse it (e.g. to save a view) without a second API call.

        Args:
            query_spec (QuerySpec): Search query specification.
            start_dt (str | None): ISO datetime string for the
                time-range start (pagination).
            end_dt (str | None): ISO datetime string for the
                time-range end (pagination).
            depth (int): Current recursion depth; stops splitting
                at the configured search depth.

        Returns:
            Tuple of (DataFrame, list of raw event dicts,
            Search instance). On error the DataFrame is empty,
            the list is empty, and the Search instance is None.
        """
        try:
            search = ts_search.Search(
                sketch=self._client.sketch
            )
            search.query_string = (
                query_spec.query_string or '*'
            )

            fields = query_spec.return_fields
            search.return_fields = (
                ','.join(fields) if fields else '*'
            )

            if start_dt and end_dt:
                chip = ts_search.DateRangeChip()
                chip.start_time = start_dt
                chip.end_time = end_dt
                search.add_chip(chip)

            result_df = search.table
            raw_response = (  # pylint: disable=protected-access
                search._raw_response
            )
            if raw_response is None and depth == 0:
                logger.warning(
                    'Search completed but'
                    ' _raw_response is None; events'
                    ' will not be labelled. This may'
                    ' indicate an API client version'
                    ' mismatch.'
                )
            raw_events: list[dict] = (
                raw_response.get('objects', [])
                if raw_response
                else []
            )
        except (
            ValueError,
            AttributeError,
            requests.exceptions.RequestException,
        ) as exception:
            if _is_query_syntax_error(exception):
                # Surface to the runner so it can rerun the
                # query expert with error_context. Silent
                # empty-result returns hide the syntax error
                # behind a misleading "0 events matched".
                raise RuntimeError(
                    'Query syntax error: {0!s}'.format(
                        exception,
                    )
                ) from exception
            logger.warning(
                'Search query failed: %s', exception
            )
            return pd.DataFrame(), [], None

        if (
            len(result_df) >= self._client._results_limit
            and depth < self._client._search_max_depth
            and 'datetime' in result_df.columns
        ):
            datetimes = pd.to_datetime(
                result_df['datetime'], errors='coerce'
            ).dropna()
            if len(datetimes) > 1:
                mid_ts = (
                    datetimes.min()
                    + (
                        datetimes.max()
                        - datetimes.min()
                    )
                    / 2
                )
                fmt = '%Y-%m-%dT%H:%M:%S'
                df1, ev1, _ = (
                    self._execute_search_raw(
                        query_spec,
                        datetimes.min().strftime(fmt),
                        mid_ts.strftime(fmt),
                        depth + 1,
                    )
                )
                mid_excl = (
                    mid_ts
                    + pd.Timedelta(seconds=1)
                )
                df2, ev2, _ = (
                    self._execute_search_raw(
                        query_spec,
                        mid_excl.strftime(fmt),
                        datetimes.max().strftime(fmt),
                        depth + 1,
                    )
                )
                combined = pd.concat(
                    [df1, df2], ignore_index=True
                )
                try:
                    combined = combined.drop_duplicates()
                except TypeError:
                    pass
                return combined, ev1 + ev2, search

        return result_df, raw_events, search

    def _execute_aggregation(
        self, query_spec: QuerySpec
    ) -> pd.DataFrame:
        """Execute an aggregation query via the aggregation API.

        Builds the OpenSearch request from the spec's neutral
        aggregation and sends it to the sketch aggregation
        explore endpoint.

        Args:
            query_spec (QuerySpec): Aggregation query
                specification.

        Returns:
            DataFrame of aggregation buckets, one row per bucket,
            or an empty DataFrame if no buckets were returned.
        """
        try:
            dsl = aggregation_dsl(query_spec.aggregation_spec())
        except ValueError as exception:
            logger.warning(
                'Aggregation request is incomplete: %s', exception,
            )
            return pd.DataFrame()

        aggs = self._client.run_aggregation_dsl(dsl)
        if not aggs:
            return pd.DataFrame()

        metric = aggs.get('agg') or {}
        if 'value' in metric and 'buckets' not in metric:
            return pd.DataFrame([{
                'key': 'distinct {0:s}'.format(
                    ', '.join(query_spec.aggregation.fields)
                ),
                'count': int(metric.get('value') or 0),
            }])

        result_df = self._buckets_to_dataframe(aggs)
        if result_df is None:
            return pd.DataFrame()
        return result_df

    def _buckets_to_dataframe(
        self, aggs: dict
    ) -> pd.DataFrame | None:
        """Convert raw aggregation response to a DataFrame."""
        agg_name = next(iter(aggs), None)
        if agg_name is None:
            return

        buckets = aggs[agg_name].get('buckets', [])
        if not buckets:
            return

        rows = []
        for bucket in buckets:
            row = {
                'key': bucket.get(
                    'key_as_string', bucket.get('key')
                ),
                'count': bucket.get('doc_count', 0),
            }
            for sub_key, sub_val in bucket.items():
                if sub_key not in (
                    'key',
                    'key_as_string',
                    'doc_count',
                ):
                    if (
                        isinstance(sub_val, dict)
                        and 'value' in sub_val
                    ):
                        row[sub_key] = sub_val['value']
            rows.append(row)

        return pd.DataFrame(rows)
