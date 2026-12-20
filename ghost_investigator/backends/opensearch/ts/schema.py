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
"""SchemaDiscovery: field, time-range, and data-source discovery.

Issues a small number of read-only Timesketch API calls to
characterise a sketch (field mappings, total event count, time
range, distinct data sources, top sample values).  Per-field
sample-value lookups are cached in memory across the session.
"""

import json
import logging

import requests

from timesketch_api_client import search as ts_search
from ghost_investigator.backends.opensearch.ts.client import TimesketchClient

logger = logging.getLogger(
    'ghost_investigator.backends.opensearch.ts.schema'
)

_TIMESKETCH_INTERNAL_FIELDS = frozenset({
    '__ts_timeline_id',
    '__ts_emojis',
    'timesketch_label',
    'timestamp',
})


class SchemaDiscovery:
    """Read-only sketch schema characterisation."""

    def __init__(self, client: TimesketchClient):
        """Initialise with a configured TimesketchClient.

        Args:
            client (TimesketchClient): Shared sketch handle and
                cache infrastructure.
        """
        self._client = client
        self._field_sample_cache: dict[str, dict] = {}

    def discover_fields(self) -> dict:
        """Discover fields, data sources, and event counts.

        Issues exactly three Timesketch API calls:
          1. sketch.data -- field mappings from metadata.
          2. Search.expected_size -- approximate event count.
          3. A single batched aggregation DSL -- time range,
             data sources, and top sample values for every
             selected field in one round-trip.

        No LLM calls are made here -- only the summary reaches
        agents.

        Returns:
            Dict with keys:
              - 'total_events': int
              - 'time_range': {'min': str, 'max': str}
              - 'fields': list of {name, type, cardinality,
                sample_values}
              - 'data_sources': list of distinct data_type values
        """
        cached = self._load_cached_field_stats()
        if cached is not None:
            return cached

        basic = self.discover_fields_basic()

        field_names = [
            f['name'] for f in basic['fields']
            if f.get('type') not in ('date',)
        ]
        samples = self.discover_field_samples(
            field_names,
        )
        for field in basic['fields']:
            name = field['name']
            if name in samples:
                field['sample_values'] = (
                    samples[name]['sample_values']
                )
                field['cardinality'] = (
                    samples[name]['cardinality']
                )

        self._client._cache_json(
            'field_stats.json', basic,
        )
        return basic

    def _load_cached_field_stats(
        self,
    ) -> dict | None:
        """Load field_stats.json from session cache."""
        cache_dir = self._client._cache_dir
        if cache_dir is None:
            return None
        cached_path = cache_dir / 'field_stats.json'
        if not cached_path.exists():
            return None
        try:
            with open(
                cached_path, encoding='utf-8',
            ) as fh:
                data = json.load(fh)
            logger.debug(
                'Schema loaded from session cache.'
            )
            return data
        except (
            OSError, json.JSONDecodeError,
        ) as exception:
            logger.debug(
                'Cache read failed for'
                ' field_stats.json: %s',
                exception,
            )
            return None

    def discover_fields_basic(self) -> dict:
        """Lightweight schema: fields, types, time range, sources.

        Issues two Timesketch API calls plus one aggregation
        for time range and data sources only.  No per-field
        sample aggregations.

        Returns:
            Dict with the same structure as discover_fields
            but fields have no sample_values or cardinality.
        """
        field_map = self._get_field_mappings()
        total_events = self._count_events()

        config = self._client._config
        max_fields = config.investigation.schema_max_fields
        selected_fields = [
            f for f in field_map
            if f['name'] not in _TIMESKETCH_INTERNAL_FIELDS
        ][:max_fields]

        aggs: dict = {
            '__time_range': {
                'date_histogram': {
                    'field': 'datetime',
                    'calendar_interval': 'year',
                }
            },
            '__data_sources': {
                'terms': {
                    'field': 'data_type',
                    'size': (
                        config.investigation.schema_top_values
                    ),
                }
            },
        }
        raw_aggs = self._run_agg_dsl({
            'query': {'match_all': {}},
            'size': 0,
            'aggs': aggs,
        })

        time_range = self._parse_time_range(raw_aggs)
        data_sources = self._parse_data_sources(
            raw_aggs,
        )

        field_stats: list[dict] = [
            {
                'name': f['name'],
                'type': f.get('type', 'unknown'),
            }
            for f in selected_fields
        ]

        return {
            'total_events': total_events,
            'time_range': time_range,
            'fields': field_stats,
            'data_sources': data_sources,
        }

    def discover_field_samples(
        self,
        field_names: list[str],
    ) -> dict[str, dict]:
        """Fetch sample values for specific fields on demand.

        Issues a single aggregation DSL covering only the
        requested fields.  Results are cached in memory so
        the same field is never sampled twice per session.

        Args:
            field_names: Field names to sample.

        Returns:
            Dict mapping field name to
            {'sample_values': [...], 'cardinality': int}.
        """
        needed = [
            name for name in field_names
            if name not in self._field_sample_cache
        ]
        if not needed:
            return {
                name: self._field_sample_cache[name]
                for name in field_names
                if name in self._field_sample_cache
            }

        top_n = (
            self._client._config
            .investigation.schema_top_values
        )
        aggs: dict = {}
        for name in needed:
            aggs['f__{0:s}'.format(name)] = {
                'terms': {
                    'field': name,
                    'size': top_n,
                }
            }

        raw_aggs = self._run_agg_dsl({
            'query': {'match_all': {}},
            'size': 0,
            'aggs': aggs,
        })

        for name in needed:
            agg_key = 'f__{0:s}'.format(name)
            agg_data = raw_aggs.get(agg_key, {})
            buckets = agg_data.get('buckets', [])
            samples = [
                str(b['key'])
                for b in buckets
                if 'key' in b
            ]
            entry = {
                'sample_values': samples,
                'cardinality': (
                    len(samples) if samples else None
                ),
            }
            self._field_sample_cache[name] = entry

        return {
            name: self._field_sample_cache[name]
            for name in field_names
            if name in self._field_sample_cache
        }

    @staticmethod
    def _parse_time_range(raw_aggs: dict) -> dict:
        """Extract time range from raw aggregation response."""
        try:
            buckets = (
                raw_aggs
                .get('__time_range', {})
                .get('buckets', [])
            )
            if buckets:
                key = (
                    'key_as_string'
                    if 'key_as_string' in buckets[0]
                    else 'key'
                )
                return {
                    'min': str(
                        buckets[0].get(key, '')
                    ),
                    'max': str(
                        buckets[-1].get(key, '')
                    ),
                }
        except (KeyError, IndexError) as exception:
            logger.warning(
                'Time range parsing failed: %s',
                exception,
            )
        return {}

    @staticmethod
    def _parse_data_sources(
        raw_aggs: dict,
    ) -> list[str]:
        """Extract data source list from raw aggregations."""
        try:
            ds_buckets = (
                raw_aggs
                .get('__data_sources', {})
                .get('buckets', [])
            )
            return [
                str(b['key'])
                for b in ds_buckets
                if 'key' in b
            ]
        except (KeyError, TypeError) as exception:
            logger.warning(
                'Data sources parsing failed: %s',
                exception,
            )
        return []

    def _get_field_mappings(self) -> list[dict]:
        """Return field mappings from sketch metadata.

        Normalises the API response so each entry always has a
        'name' key, regardless of whether the server returns
        'name' or 'field'.
        """
        try:
            data = self._client.sketch.data
            raw = (
                data.get('meta', {}).get('mappings', [])
            )
            normalised = []
            for f in raw:
                name = f.get('name') or f.get('field')
                if name:
                    normalised.append({
                        'name': name,
                        'type': f.get(
                            'type', 'unknown'
                        ),
                    })
            return normalised
        except (KeyError, AttributeError):
            return []

    def _count_events(self) -> int:
        """Return approximate total event count."""
        try:
            search = ts_search.Search(
                sketch=self._client.sketch
            )
            search.query_string = '*'
            return search.expected_size
        except (
            ValueError,
            AttributeError,
            requests.exceptions.RequestException,
        ) as exception:
            logger.warning(
                'Event count failed: %s', exception
            )
            return 0

    def _run_agg_dsl(self, dsl: dict) -> dict:
        """Execute an aggregation DSL and return buckets.

        Delegates to ``TimesketchClient.run_aggregation_dsl``,
        which uses the aggregation explore endpoint rather than
        run_aggregator(), which is not supported on all
        Timesketch deployments.

        Args:
            dsl (dict): Full OpenSearch DSL with an 'aggs' key
                and 'size': 0.

        Returns:
            Raw aggregations dict from the response, or empty
            dict on failure.
        """
        return self._client.run_aggregation_dsl(dsl)
