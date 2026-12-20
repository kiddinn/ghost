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
"""Narrow Timesketch tool collaborators.

Splits the historical god-class ``TimesketchTools`` into focused
classes by responsibility:

  - ``TimesketchClient`` — sketch handle, retry policy, cache
    infrastructure, tag minting.
  - ``SchemaDiscovery`` — field discovery, time-range / data-source
    aggregations, sample-value sampling.
  - ``QueryExecutor`` — search and aggregation execution, cache
    lookup, time-window injection.
  - ``EvidencePersister`` — two-phase ``execute_query_raw`` →
    ``save_evidence`` flow, tag/view persistence,
    ``PendingEvidence`` handle.
  - ``SketchMutator`` — labels, stories, sketch attribute writes.

``TimesketchTools`` (in ``backends/opensearch/tools.py``) remains the
historical entry point and composes these collaborators.
"""

from ghost_investigator.backends.opensearch.ts.client import TimesketchClient
from ghost_investigator.backends.opensearch.ts.evidence import (
    EvidencePersister,
    PendingEvidence,
)
from ghost_investigator.backends.opensearch.ts.mutator import SketchMutator
from ghost_investigator.backends.opensearch.ts.query_executor import (
    QueryExecutor,
)
from ghost_investigator.backends.opensearch.ts.schema import SchemaDiscovery

__all__ = [
    'TimesketchClient',
    'EvidencePersister',
    'PendingEvidence',
    'QueryExecutor',
    'SchemaDiscovery',
    'SketchMutator',
]
