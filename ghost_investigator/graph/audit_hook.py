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
"""Burr lifecycle hook that emits one audit record per state transition.

Wires the project's :class:`AuditLogger` (audit.py) into Burr's
``post_run_step`` callback so every node completion produces exactly
one structured JSONL record. With Burr there is no replay-safety
concern: actions run once per ``app.run`` call, so the hook never
double-emits.

Per-action node bodies still emit their own legacy ``_audit(...)``
calls (e.g. ``schema_exploration``, ``decompose_question``,
``verification_round``) -- those carry richer per-step inputs/outputs
than the hook can. Step 8b's helper-lift will retire the legacy calls
once the iteration adapter no longer delegates back to the orchestrator.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from burr.lifecycle import PostRunStepHook

if TYPE_CHECKING:
    from burr.core import Action, State

    from ghost_investigator.audit import AuditLogger


logger = logging.getLogger(__name__)


class GraphAuditHook(PostRunStepHook):
    """Emit one audit record per Burr action completion.

    Records the action name, the partition/app/sequence identifiers
    Burr supplies, the action's result dict (private ``_*`` keys
    stripped to keep audit log size bounded), and the exception
    repr if the action raised.
    """

    def __init__(self, audit_logger: 'AuditLogger') -> None:
        """Construct with a configured ``AuditLogger``.

        ``audit_logger`` may be a no-op (path is ``None``); in that
        case the hook still calls through but the underlying writer
        does nothing. Keeping the hook unconditional lets us reason
        about it as a pure structural component.
        """
        self._audit_logger = audit_logger

    def post_run_step(
        self,
        *,
        app_id: str,
        partition_key: str,
        sequence_id: int,
        state: 'State',
        action: 'Action',
        result: 'dict[str, Any] | None',
        exception: Exception | None,
        **future_kwargs: Any,
    ) -> None:
        del state, future_kwargs  # state is large; we record metadata.
        try:
            outputs: dict = {
                'sequence_id': sequence_id,
                'app_id': app_id,
                'partition_key': partition_key,
            }
            if exception is not None:
                outputs['exception'] = repr(exception)
            elif result is not None:
                # Strip private keys ('_investigation_result' etc.)
                # so the audit log doesn't explode with InvestigationResult
                # repr; record their presence as bool flags instead.
                public_result_keys = sorted(
                    k for k in result.keys()
                    if not k.startswith('_')
                )
                private_result_keys = sorted(
                    k for k in result.keys() if k.startswith('_')
                )
                outputs['result_keys'] = public_result_keys
                if private_result_keys:
                    outputs['result_keys_private'] = (
                        private_result_keys
                    )
                # The node's LLM usage (small, flat dict).
                if '_usage' in result:
                    outputs['usage'] = result['_usage']
            self._audit_logger(
                'graph_action_complete',
                action.name,
                {},
                outputs,
            )
        except (
            OSError, ValueError, RuntimeError, TypeError,
        ) as exc:
            # Audit emission must never break the graph run.
            logger.debug(
                'GraphAuditHook emission failed for action %r: %s',
                action.name, exc,
            )
