#!/usr/bin/env python3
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
"""Run live-model evals. Spends real API money.

Example:
    python scripts/run_live_evals.py --profiles shipped-defaults \\
        --scenarios tiny_logon,rdp_bruteforce_chain --repeats 3
"""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))

# pylint: disable-next=wrong-import-position
from evals.runner import main  # noqa: E402


if __name__ == '__main__':
    sys.exit(main())
