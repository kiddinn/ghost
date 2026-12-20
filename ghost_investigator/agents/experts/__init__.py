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
"""Plugin layer for platform expert agents.

Each plugin = one module that ``@register``s a
:class:`PlatformExpert`. The registry feeds three consumers:

- ``platform_detection.detect_all_platforms`` -- scores the
  question + schema across every registered platform.
- ``manager.create_default_agents`` -- iterates registered
  experts to optionally construct each expert agent.
- ``pipeline._build_run_context`` -- assembles the
  ``platform_experts`` dict passed to ``SubQuestionRunner``.

Adding a new platform = add one new module file under this
package and add its name to the import tuple below. No edits to
detection, the manager, the pipeline, or the runner.
"""

# Trigger ``@register`` side effects so the registry is populated
# whenever someone imports the package.
from . import (  # noqa: F401
    linux,
    macos,
    windows,
)
from .base import PlatformExpert, PlatformExpertBase
from .registry import (
    all_experts,
    clear_registry,
    lookup,
    names,
    register,
    score_all,
)

__all__ = [
    'PlatformExpert',
    'PlatformExpertBase',
    'all_experts',
    'clear_registry',
    'lookup',
    'names',
    'register',
    'score_all',
]
