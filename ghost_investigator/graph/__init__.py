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
"""Graph-based orchestrator package.

Step 1 ships ``GraphState`` + ``RunContext`` scaffolding only.
Subsequent steps add nodes (Step 2), edges (Step 3), the
``iteration_step`` wrapper (Step 4), the Burr build factory
(Step 5), HITL pause/resume (Step 6), the checkpoint migration
adapter (Step 7), and finally the orchestrator facade swap
(Step 8).
"""

from ghost_investigator.graph.state import (
    GraphState,
    RunContext,
)


__all__ = [
    'GraphState',
    'RunContext',
]
