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
"""Search-backend seam: the contract, neutral filters and plugins.

See ``base`` for the contract, ``filters`` for code-built queries,
``registry`` for backend selection and ``caching`` for
per-investigation query reuse.
"""

from ghost_investigator.backends.base import (
    AggregationKind,
    AggregationSpec,
    BackendError,
    Capabilities,
    Coverage,
    EventRef,
    PreflightResult,
    QueryDialect,
    QueryErrorKind,
    SearchBackend,
    SearchResult,
    TimeWindow,
)
from ghost_investigator.backends.caching import DedupingBackend
from ghost_investigator.backends.registry import (
    active_dialect,
    compile_filter,
    create,
    dialect_for,
    names,
    register,
    using_dialect,
)

__all__ = [
    'AggregationKind', 'AggregationSpec', 'BackendError', 'Capabilities',
    'Coverage', 'DedupingBackend', 'EventRef', 'PreflightResult',
    'QueryDialect',
    'QueryErrorKind', 'SearchBackend', 'SearchResult', 'TimeWindow',
    'active_dialect', 'compile_filter', 'create', 'dialect_for', 'names',
    'register', 'using_dialect',
]
