#!/usr/bin/env bash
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
#
# Run the full Timesketch Investigator test suite.
#
# Usage:
#   ./run_tests.sh              # run all tests
#   ./run_tests.sh -v           # verbose output
#   ./run_tests.sh tests/test_checkpoint.py  # single file
#   ./run_tests.sh -k "test_range"           # keyword filter

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$SCRIPT_DIR"

# Activate virtualenv if not already active.
if [[ -z "${VIRTUAL_ENV:-}" ]]; then
    if [[ -f "$HOME/tsenv/bin/activate" ]]; then
        # shellcheck disable=SC1091
        source "$HOME/tsenv/bin/activate"
    else
        echo "Warning: no virtualenv found at ~/tsenv." \
             "Running with system Python." >&2
    fi
fi

echo "Python : $(python --version 2>&1)"
echo "pytest : $(python -m pytest --version 2>&1 | head -1)"
echo "Working: $SCRIPT_DIR"
echo "─────────────────────────────────────────────"

python -m pytest tests/ "$@"
