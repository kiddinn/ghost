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
"""Structured JSONL audit logging for investigations."""

from __future__ import annotations

import datetime
import json
import logging
from pathlib import Path

from ghost_investigator.logging_config import (
    get_context,
)


logger = logging.getLogger(
    'ghost_investigator.audit'
)


class AuditLogger:
    """Writes structured JSONL audit records.

    No-op when no path is configured.  Each record contains
    a UTC timestamp, investigation_id, step name, agent
    name, and input/output dicts.

    The investigation_id is read from the global
    InvestigationContext so all audit records within a
    single investigation are correlated.

    Args:
        path: Filesystem path for the JSONL log.
            Pass None to disable audit logging.
    """

    def __init__(self, path: Path | None = None) -> None:
        self._path = path

    @property
    def path(self) -> Path | None:
        return self._path

    def __call__(
        self,
        step: str,
        agent: str,
        inputs: dict,
        outputs: dict,
    ) -> None:
        """Write one audit record.

        Args:
            step: Pipeline step name.
            agent: Agent or component name.
            inputs: Key input values.
            outputs: Key output values.
        """
        if self._path is None:
            return
        ctx = get_context()
        record = {
            'timestamp': (
                datetime.datetime.now(
                    tz=datetime.timezone.utc
                ).isoformat()
            ),
            'investigation_id': ctx.investigation_id,
            'iteration': ctx.iteration,
            'step': step,
            'agent': agent,
            'inputs': inputs,
            'outputs': outputs,
        }
        ctx.step = step
        ctx.agent = agent
        try:
            with open(
                self._path, 'a', encoding='utf-8'
            ) as fh:
                fh.write(
                    json.dumps(record, default=str)
                )
                fh.write('\n')
        except OSError as exception:
            logger.debug(
                'Audit write failed: %s', exception,
            )
