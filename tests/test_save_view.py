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
"""Unit tests for ``EvidencePersister._save_view``.

The Timesketch UI rejects saved searches whose ``query_string`` is
"too complex" (broad free-text without a field qualifier), even
when those queries executed fine via the explore endpoint.  Since
matching events are tagged at execution time, the saved view's
query is rewritten to ``tag:"<tag>"`` so the view always opens
cleanly and shows exactly the cited evidence.  These tests pin
that rewrite.
"""
from unittest import mock

from ghost_investigator.sigs.common_models import (
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
)
from ghost_investigator.backends.opensearch.ts import evidence as ts_evidence
from ghost_investigator.backends.opensearch.ts.evidence import (
    EvidencePersister,
)


class _StubSearch:
    """Minimal stand-in for ``ts_search.Search``."""

    def __init__(self, sketch=None):
        self._sketch = sketch
        self.query_string = ''
        self.query_dsl = ''
        self.return_fields = ''
        self.name = ''
        self.description = ''
        self.saved = False

    def save(self):
        self.saved = True


def _make_persister() -> EvidencePersister:
    persister = EvidencePersister.__new__(EvidencePersister)
    client = mock.MagicMock()
    client._save_artifacts = True
    client.sketch = mock.MagicMock()
    persister._client = client
    persister._executor = mock.MagicMock()
    persister._saved_views = {}
    persister._raw_events_by_view = {}
    return persister


def _make_query_spec() -> QuerySpec:
    return QuerySpec(
        query_type=QueryType.SEARCH,
        query_string=(
            '"how to steal identities" OR '
            '"steal identities"'
        ),
        rationale='Look for the searched phrase.',
        return_fields=['message', 'url'],
    )


def test_save_view_with_tag_uses_tag_query():
    """A tag turns the saved query into ``tag:"<tag>"``."""
    persister = _make_persister()
    with mock.patch.object(
        ts_evidence.ts_search, 'Search', _StubSearch,
    ):
        view = persister._save_view(
            'AI: identity theft',
            _make_query_spec(),
            tag='ai-inv-foo',
        )
    assert view == 'AI: identity theft'
    saved = persister._saved_views['AI: identity theft']
    assert saved.query_string == 'tag:"ai-inv-foo"'
    # Original query stays visible to analysts via description.
    assert (
        '"how to steal identities"' in saved.description
    )
    assert saved.saved is True


def test_save_view_without_tag_keeps_original_query():
    """No tag → original query string is preserved."""
    persister = _make_persister()
    with mock.patch.object(
        ts_evidence.ts_search, 'Search', _StubSearch,
    ):
        persister._save_view(
            'AI: identity theft', _make_query_spec(),
        )
    saved = persister._saved_views['AI: identity theft']
    assert saved.query_string == (
        '"how to steal identities" OR '
        '"steal identities"'
    )


def test_save_view_with_tag_overrides_reused_search():
    """Reusing an executed Search still rewrites the query."""
    persister = _make_persister()
    reused = _StubSearch()
    reused.query_string = (
        '"how to steal identities" OR '
        '"steal identities"'
    )
    with mock.patch.object(
        ts_evidence.ts_search, 'Search', _StubSearch,
    ):
        persister._save_view(
            'AI: identity theft',
            _make_query_spec(),
            search=reused,
            tag='ai-inv-foo',
        )
    assert reused.query_string == 'tag:"ai-inv-foo"'
    assert reused.query_dsl == ''


def _pending(count: int) -> ts_evidence.PendingEvidence:
    return ts_evidence.PendingEvidence(
        query_spec=_make_query_spec(),
        sub_question='q',
        tag='ai-inv-foo',
        view_name='AI: foo',
        event_count=count,
        cache_key='k',
        cache_name='n',
        raw_events=[
            {'_id': str(i), '_index': 'i'} for i in range(count)
        ],
    )


def test_broad_result_set_is_viewed_not_tagged():
    """Over the cap: no tags, and the view keeps the real query."""
    persister = _make_persister()
    persister._client._max_tagged_events = 20
    persister._client._tag_batch_size = 500
    persister._client._cache_dir = None
    with mock.patch.object(
        ts_evidence.ts_search, 'Search', _StubSearch,
    ):
        persister.save_evidence(_pending(21))
        persister.save_evidence(_pending(20))
    tag_calls = persister._client.sketch.tag_events.call_args_list
    assert len(tag_calls) == 1
    assert len(tag_calls[0].kwargs['events']) == 20
    assert persister._saved_views['AI: foo'].query_string == (
        'tag:"ai-inv-foo"'
    )


def test_tag_cap_zero_means_no_cap():
    persister = _make_persister()
    persister._client._max_tagged_events = 0
    assert not persister._too_many_to_tag([{}] * 10_000)
