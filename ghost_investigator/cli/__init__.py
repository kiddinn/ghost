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
"""CLI package for the ghost tool.

Re-exports the click entry point and helpers used by the tests
and the setup.py console_scripts entry.
"""
from __future__ import annotations

from ghost_investigator.cli.json_payload import (
    _build_three_section_payload,
    _emit_json_result,
    _finding_to_details_dict,
)
from ghost_investigator.cli.main import main
from ghost_investigator.cli.print import _print_report

__all__ = [
    '_build_three_section_payload',
    '_emit_json_result',
    '_finding_to_details_dict',
    '_print_report',
    'main',
]
