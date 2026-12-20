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
"""Plugin layer for OpenRelik artefact extraction workers.

Each plugin = one module that ``@register``s an
:class:`ExtractionWorker`. The registry feeds two consumers:

- ``ghost_investigator.sigs.artifact_extract.ExtractFromArtefact``
  -- the LLM sees the worker list and their pattern semantics, and
  authors a ``(worker_name, pattern)`` pair.
- ``ghost_investigator.tools.openrelik_tools.extract_from_artifact``
  -- looks up the worker by name and runs ``.extract(...)``.

Adding a new worker = add one new module file. No edits to the
sig, the dispatcher, or any consumer of the registry.
"""

# Trigger ``@register`` side effects so the registry is populated
# whenever someone imports the package.
from . import (  # noqa: F401
    evtx_extractor,
    grep,
    json_extractor,
    pe_extractor,
    plist_binary_extractor,
    strings,
    xml_extractor,
)
from .base import EXTRACTION_READ_BYTE_CAP, ExtractionWorker
from .registry import (
    all_workers,
    applicable_workers,
    format_for_llm,
    lookup,
    names,
    register,
)


__all__ = [
    'EXTRACTION_READ_BYTE_CAP',
    'ExtractionWorker',
    'all_workers',
    'applicable_workers',
    'format_for_llm',
    'lookup',
    'names',
    'register',
]
