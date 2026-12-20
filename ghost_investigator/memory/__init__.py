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
"""Per-store SQLite memory packages.

The ``MemoryAgent`` previously fused four unrelated stores
behind one god-class.  Each module here owns one schema and
exposes a narrow set of pure functions taking a
``sqlite3.Connection`` as their first argument.  The agent
keeps the connection-lifecycle responsibility and forwards
its public surface to these modules.
"""

import hashlib


def schema_signature(schema_data_types: list[str]) -> str:
    """Compute a short hash for a set of data types.

    Used by every store that records per-schema state
    (query outcomes, decomposition outcomes, finding
    annotations, investigation profiles).  Lives on the
    package so each store can import it without taking a
    dependency on a sibling.
    """
    return hashlib.md5(
        ','.join(sorted(schema_data_types)).encode(),
        usedforsecurity=False,
    ).hexdigest()[:12]
