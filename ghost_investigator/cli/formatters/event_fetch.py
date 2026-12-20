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
"""Event re-fetch helper shared by markdown / json / html formatters.

Standalone report artifacts (markdown / json / html) cannot
include a Timesketch saved-search link the way the ``story``
format does -- the consumer may have no Timesketch access. The
formatters re-query Timesketch at render time via the
``tag:<EvidenceRef.tag>`` filter (the tag was applied to every
matching event during the investigation, so it directly
recovers the events that produced the finding) and inline a
configurable sample of rows into the output.

This keeps ``InvestigationResult`` lean (raw events never live
on the in-memory result, preserving the raw-events-never-leave
invariant within the agent / LLM context) while still
producing self-contained output artifacts.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from ghost_investigator import backends
from ghost_investigator.backends import filters
from ghost_investigator.sigs.common_models import QueryType
from ghost_investigator.sigs.query import QuerySpec

if TYPE_CHECKING:
    from ghost_investigator.sigs.common_models import (
        EvidenceRef,
    )
    from ghost_investigator.backends.opensearch.tools import (
        TimesketchTools,
    )


logger = logging.getLogger(__name__)


def fetch_events_for_ref(
    ts_tools: 'TimesketchTools',
    ref: 'EvidenceRef',
    sample_size: int,
) -> tuple[list[dict], str | None]:
    """Re-query Timesketch for events behind an ``EvidenceRef``.

    Builds a ``tag:<ref.tag>`` SEARCH query, executes it, and
    returns up to ``sample_size`` raw event dicts.

    Args:
        ts_tools: ``TimesketchTools`` for the authenticated
            sketch.
        ref: The ``EvidenceRef`` produced by the investigation.
            Its ``tag`` is the query key.
        sample_size: Cap on returned events. ``0`` short-circuits
            to ``([], None)`` so callers can opt out of inlining
            without conditional branches.

    Returns:
        Tuple of ``(events, error)``:
            - ``events``: list of event dicts (each a flat dict
              of field name -> value, suitable for table
              rendering). Empty on failure or on a tag with
              zero matches.
            - ``error``: ``None`` on success; a one-line message
              when the re-query failed (sketch deleted, tag
              missing, server error, etc.). Formatters render
              the error inline rather than raising.
    """
    if sample_size <= 0:
        return [], None
    if not ref.tag:
        return [], 'EvidenceRef has no tag; cannot re-query.'

    query_string = backends.compile_filter(filters.eq('tag', ref.tag))
    spec = QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=query_string,
        return_fields=[],  # '*' -> all fields, formatter selects
        rationale=(
            'Re-query for inline event sample in report.'
        ),
    )
    try:
        # ``execute_search_raw`` returns (df, raw_events, search).
        # The raw event dicts are what we want for table
        # rendering; the DataFrame would force a second pass to
        # reconstruct per-row dicts.
        _, raw_events, _ = (
            ts_tools._executor.execute_search_raw(spec)
        )
    except (
        ValueError, RuntimeError, AttributeError, OSError,
    ) as exception:
        logger.warning(
            'Event re-query failed for tag %r: %s',
            ref.tag, exception,
        )
        return [], 'Re-query failed: {0!s}'.format(exception)

    events = [_flatten_event(e) for e in raw_events[:sample_size]]
    return events, None


_OPENSEARCH_META_KEYS: frozenset[str] = frozenset({
    '_index', '_type', '_score', '_routing', '_version',
})


def _flatten_event(event: dict) -> dict:
    """Lift the OpenSearch ``_source`` wrapper to top level.

    Timesketch ``_raw_response['objects']`` entries are shaped
    like ``{'_index': ..., '_id': ..., '_source': {...fields...}}``.
    Formatters want the real fields at the top level; the
    OpenSearch metadata is mostly noise except for ``_id`` which
    is useful for stable row identity.

    When ``_source`` is present and dict-shaped: lifts its keys
    to the top, preserves ``_id``, drops other metadata.
    When ``_source`` is missing (event already flat): returns
    a copy with OpenSearch metadata stripped.
    """
    source = event.get('_source')
    if isinstance(source, dict):
        out = dict(source)
        event_id = event.get('_id')
        if event_id is not None and '_id' not in out:
            out['_id'] = event_id
        return out
    return {
        k: v for k, v in event.items()
        if k not in _OPENSEARCH_META_KEYS
    }
