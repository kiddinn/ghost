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
"""Where an eval run's events live, per search backend.

A target pairs the object handed to the investigator with the event
store the metrics read afterwards (``events`` with their ``tag``
lists, and the ``query_log``). Scenario fixtures are plain event
dicts, so a new backend's fake only needs a target factory here to
reuse the whole scenario corpus.
"""

from __future__ import annotations

import collections.abc
import contextlib
import dataclasses
from typing import Any, Protocol

from evals.engine.sketch import InMemorySketch
from evals.engine.sketch import patch_timesketch_api


class EventStore(Protocol):
    """What the metrics read after a run."""

    events: list[dict]
    query_log: list


@dataclasses.dataclass
class Target:
    """One run's backend fake.

    Attributes:
        sketch: Passed to the investigator as its sketch handle.
        store: Read by the metrics after the run.
        activate: Context manager that routes the investigator's
            datastore calls to the fake for the duration of the run.
    """

    sketch: Any
    store: EventStore
    activate: collections.abc.Callable[[], contextlib.AbstractContextManager]


def opensearch_target(events: list[dict]) -> Target:
    """The OpenSearch fake: real ``backends/opensearch`` code over
    ``InMemorySketch`` via a patched ``timesketch_api_client``."""
    sketch = InMemorySketch(events)
    return Target(
        sketch=sketch, store=sketch,
        activate=lambda: patch_timesketch_api(sketch),
    )


TARGETS: dict[str, collections.abc.Callable[[list[dict]], Target]] = {
    'opensearch': opensearch_target,
}


def build(backend: str, events: list[dict]) -> Target:
    """The target for ``backend``.

    Raises:
        ValueError: When no fake exists for that backend.
    """
    factory = TARGETS.get(backend)
    if factory is None:
        raise ValueError('No eval target for backend {0!r}; known: {1!s}'
                         .format(backend, ', '.join(sorted(TARGETS))))
    return factory(events)
