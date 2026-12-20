#!/usr/bin/env bash
# Run the MemoryAgent unit tests in isolation.
#
# Activates the project virtualenv (~/tsenv) if present and runs the
# focused test module covering schema migration, duplicate-bump, and
# the case-specific entity rejection guard.
set -euo pipefail

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
PROJECT_ROOT=$(cd -- "${SCRIPT_DIR}/.." && pwd)

if [[ -z "${VIRTUAL_ENV:-}" && -f "${HOME}/tsenv/bin/activate" ]]; then
    # shellcheck disable=SC1091
    source "${HOME}/tsenv/bin/activate"
fi

cd "${PROJECT_ROOT}"
exec pytest tests/test_memory_agent.py -v "$@"
