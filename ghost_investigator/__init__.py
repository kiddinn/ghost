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
"""Timesketch AI Investigator.

Standalone multi-agent forensic investigation tool.

Talks to Timesketch only through its REST API; no direct
database access is required.

Typical usage as a library::

    from ghost_investigator import run_investigation
    from ghost_investigator.backends.timesketch import connect

    # Server and API key default to TIMESKETCH_SERVER_URL and
    # TIMESKETCH_API_KEY.
    sketch = connect('AB12CD34EF')
    result = run_investigation(sketch=sketch, question='...')

CLI usage::

    ghost --sketch-id AB12CD34EF \
        --question "Were there any lateral movement events?"
"""

from ghost_investigator.config import (
    InvestigatorConfig,
    load_config,
)
from ghost_investigator.graph.state import InvestigationResult
from ghost_investigator.pipeline import run_investigation

__all__ = [
    'InvestigationResult',
    'InvestigatorConfig',
    'load_config',
    'run_investigation',
]
