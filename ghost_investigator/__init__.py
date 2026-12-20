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

Communicates exclusively via the timesketch_api_client; no direct
OpenSearch or database access is required.

Typical usage as a library::

    from timesketch_api_client import config as ts_config
    from ghost_investigator import run_investigation

    api = ts_config.get_client()
    sketch = api.get_sketch(42)
    result = run_investigation(sketch=sketch, question='...')

CLI usage::

    ghost --sketch-id 42 \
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
