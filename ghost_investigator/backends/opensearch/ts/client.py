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
"""TimesketchClient: thin sketch handle, retry, cache infrastructure.

Owns the shared state every other ``ts/`` collaborator reads:
the configured ``ts_sketch.Sketch`` instance, the session cache
directory, the query manifest dict, retry/backoff policy, and
batch-size knobs.  Provides the small infrastructure helpers
that have no business living in any one specialised collaborator
(retry wrapper, cache-key minting, tag minting, JSON/CSV writes).
"""

import hashlib
import json
import logging
import re
import time
from pathlib import Path

import pandas as pd
import requests

from timesketch_api_client import aggregation as ts_aggregation
from timesketch_api_client import sketch as ts_sketch
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.sigs.query import QuerySpec

logger = logging.getLogger(
    'ghost_investigator.backends.opensearch.ts.client'
)

_TAG_PREFIX = 'ai-inv'


def _split_top_level_and(query: str) -> list[str] | None:
    """Split ``query`` on ``AND`` outside quotes and parentheses.

    Returns None when the query has a top-level ``OR`` or ``NOT``,
    or unbalanced quotes or parentheses: reordering is then not
    safe, and the caller keeps the query as written.
    """
    parts: list[str] = []
    depth = 0
    in_quote = False
    start = 0
    i = 0
    while i < len(query):
        char = query[i]
        if char == '\\':
            i += 2
            continue
        if char == '"':
            in_quote = not in_quote
        elif not in_quote and char == '(':
            depth += 1
        elif not in_quote and char == ')':
            depth -= 1
            if depth < 0:
                return None
        elif not in_quote and depth == 0:
            for word in (' OR ', ' NOT '):
                if query.startswith(word, i):
                    return None
            if query.startswith(' AND ', i):
                parts.append(query[start:i])
                start = i + len(' AND ')
                i = start
                continue
        i += 1
    if in_quote or depth:
        return None
    parts.append(query[start:])
    return parts


def normalize_query_string(query: str) -> str:
    """Normalise a query string so equivalent queries compare equal.

    Collapses whitespace outside quotes and, when the query is a
    plain conjunction, sorts its top-level ``AND`` terms. Anything
    else is left in its original order.

    Args:
        query: Query string in the backend dialect.

    Returns:
        The normalised string.
    """
    collapsed = re.sub(
        r'"[^"]*"|\s+',
        lambda m: m.group(0) if m.group(0).startswith('"') else ' ',
        query.strip(),
    )
    parts = _split_top_level_and(collapsed)
    if not parts or len(parts) == 1:
        return collapsed
    return ' AND '.join(sorted(part.strip() for part in parts))


class TimesketchClient:
    """Sketch handle, retry policy, cache infrastructure.

    Constructed once per investigation by ``pipeline.py``; every
    other ``ts/`` collaborator (``SchemaDiscovery``,
    ``QueryExecutor``, ``EvidencePersister``, ``SketchMutator``)
    receives this instance and reads shared state through it.
    """

    def __init__(
        self,
        config: InvestigatorConfig,
        sketch: ts_sketch.Sketch,
        cache_dir: Path | None = None,
        save_artifacts: bool = True,
    ):
        """Initialise with configuration and a sketch handle.

        Args:
            config (InvestigatorConfig): Top-level investigator
                configuration.
            sketch (ts_sketch.Sketch): A timesketch_api_client
                sketch instance.
            cache_dir (Path | None): Directory where raw API
                results are written for post-session analysis.
                Cleaned up by the pipeline on exit.
            save_artifacts (bool): Whether to persist views,
                labels, and stories to Timesketch. When False,
                queries still execute and return data but
                nothing is written to the sketch.
        """
        self._config = config
        inv = config.investigation
        self._tag_batch_size = inv.event_batch_size
        self._max_tagged_events = inv.max_tagged_events_per_query
        self._results_limit = inv.results_limit
        self._search_max_depth = inv.search_depth
        self._retry_backoff = inv.api_retry_backoff_base
        self._max_retries = inv.api_max_retries
        self._save_artifacts = save_artifacts
        self._sketch = sketch
        self._cache_dir = cache_dir

        self._manifest: dict = {}
        if cache_dir is not None:
            self._manifest_path = (
                cache_dir / 'query_manifest.json'
            )
            if self._manifest_path.exists():
                try:
                    with open(
                        self._manifest_path,
                        encoding='utf-8',
                    ) as fh:
                        self._manifest = json.load(fh)
                    logger.debug(
                        'Loaded %d cached queries from'
                        ' manifest.',
                        len(self._manifest),
                    )
                except (
                    OSError,
                    json.JSONDecodeError,
                ) as exception:
                    logger.debug(
                        'Failed to load cache manifest:'
                        ' %s',
                        exception,
                    )
        else:
            self._manifest_path = None

    @property
    def sketch(self) -> ts_sketch.Sketch:
        """The underlying Timesketch sketch instance."""
        return self._sketch

    def _api_call_with_retry(self, fn, *args, **kwargs):
        """Execute an API call with exponential backoff retry.

        Args:
            fn: Callable to execute.
            *args: Positional arguments for fn.
            **kwargs: Keyword arguments for fn.

        Returns:
            Result of fn(*args, **kwargs).

        Raises:
            The last exception if all retries are exhausted.
        """
        last_exc = None
        for attempt in range(self._max_retries + 1):
            try:
                return fn(*args, **kwargs)
            except (
                ConnectionError,
                TimeoutError,
                OSError,
            ) as exc:
                last_exc = exc
                if attempt < self._max_retries:
                    wait = (
                        self._retry_backoff
                        * (2 ** attempt)
                    )
                    logger.warning(
                        'API call failed (attempt '
                        '%d/%d): %s. Retrying in '
                        '%.1fs.',
                        attempt + 1,
                        self._max_retries + 1,
                        exc,
                        wait,
                    )
                    time.sleep(wait)
        raise last_exc

    def _query_cache_key(
        self, query_spec: QuerySpec
    ) -> str:
        """Return a stable cache key for a query specification.

        Args:
            query_spec (QuerySpec): Query specification to hash.

        Returns:
            Hex digest string that uniquely identifies the
            query.
        """
        key_str = (
            '{0:s}|{1:s}|{2:s}|{3:s}|{4:s}'.format(
                query_spec.query_type.value,
                normalize_query_string(
                    query_spec.query_string or '',
                ),
                json.dumps(
                    query_spec.aggregation.model_dump()
                    if query_spec.aggregation else {},
                    sort_keys=True,
                ),
                ','.join(
                    sorted(query_spec.return_fields)
                ),
                (query_spec.time_window or '').replace(' ', ''),
            )
        )
        return hashlib.md5(key_str.encode()).hexdigest()

    def _save_manifest(self) -> None:
        """Persist the query manifest to disk."""
        if self._manifest_path is None:
            return
        try:
            with open(
                self._manifest_path,
                'w',
                encoding='utf-8',
            ) as fh:
                json.dump(self._manifest, fh, indent=2)
        except OSError as exception:
            logger.debug(
                'Manifest write failed: %s', exception
            )

    def _cache_json(
        self, name: str, data: object
    ) -> None:
        """Write data as JSON to the session cache directory."""
        if self._cache_dir is None:
            return
        try:
            with open(
                self._cache_dir / name,
                'w',
                encoding='utf-8',
            ) as fh:
                json.dump(data, fh, default=str, indent=2)
        except OSError as exception:
            logger.debug(
                'Cache write failed for %r: %s',
                name,
                exception,
            )

    def _cache_df(
        self, name: str, df: pd.DataFrame
    ) -> None:
        """Write a DataFrame as CSV to the session cache."""
        if self._cache_dir is None or df.empty:
            return
        try:
            df.to_csv(
                self._cache_dir / name, index=False
            )
        except OSError as exception:
            logger.debug(
                'Cache write failed for %r: %s',
                name,
                exception,
            )

    def run_aggregation_dsl(self, dsl: dict) -> dict:
        """Execute a raw aggregation DSL and return its aggregations.

        Uses the sketch aggregation explore endpoint via
        ``Aggregation.from_manual``. The search explore endpoint is
        not used because it never returns caller-supplied
        aggregation results, only its own histogram counters.

        Args:
            dsl (dict): OpenSearch DSL with an 'aggs' (or
                'aggregations') key and an optional 'query'.

        Returns:
            The raw aggregations dict keyed by aggregation name, or
            an empty dict if the request failed or returned no
            aggregations.
        """
        aggregation = ts_aggregation.Aggregation(
            sketch=self._sketch
        )
        try:
            self._api_call_with_retry(
                aggregation.from_manual, json.dumps(dsl)
            )
        except (
            ValueError,
            RuntimeError,
            requests.exceptions.RequestException,
        ) as exception:
            logger.warning(
                'Aggregation DSL request failed: %s', exception
            )
            return {}

        objects = (aggregation.resource_data or {}).get(
            'objects', []
        )
        for obj in objects:
            if isinstance(obj, dict) and obj:
                return obj
        return {}

    def _make_tag(self, text: str) -> str:
        """Generate a short, Timesketch-safe tag from text.

        Args:
            text (str): Source text (e.g. a sub-question) to
                derive the tag from.

        Returns:
            Tag string like 'ai-inv-lateral-movement-ab1c2d'.
        """
        slug = re.sub(
            r'[^a-z0-9]+', '-', text.lower()
        )[:24].strip('-')
        suffix = hashlib.md5(
            text.encode()
        ).hexdigest()[:6]
        return '{0:s}-{1:s}-{2:s}'.format(
            _TAG_PREFIX, slug, suffix
        )
