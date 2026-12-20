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
"""Action agent: translates user commands into Timesketch operations."""

from __future__ import annotations

import dataclasses
import json
import logging
from typing import TYPE_CHECKING

from ghost_investigator.base_agent import (
    BaseInvestigatorAgent,
)
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.manager import AgentManager
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.sigs.action import (
    ActionPlan,
)
from ghost_investigator.sigs.common_models import (
    QueryType,
)
from ghost_investigator.sigs.query import (
    QuerySpec,
    SchemaSummary,
)

if TYPE_CHECKING:
    from ghost_investigator.backends.opensearch.ts.mutator import (
        SketchMutator,
    )
    from ghost_investigator.backends.opensearch.ts.query_executor import (
        QueryExecutor,
    )

logger = logging.getLogger(
    'ghost_investigator.agents.action_agent'
)

_SUPPORTED_ACTION_TYPES = frozenset({
    'label_events',
    'remove_label',
    'create_view',
})

# Sink gating: a mutation runs only if the analyst's own command
# backs it. The planner also sees schema values drawn from event
# content, so its choice of action and label is not trusted alone.
_ACTION_VERBS = {
    'label_events': ('label', 'tag', 'mark', 'flag'),
    'remove_label': (
        'remove', 'unlabel', 'untag', 'delete', 'clear', 'strip',
    ),
    'create_view': ('view', 'save'),
}
_DEFAULT_LABEL = 'ai-action'


def _normalise(text: str) -> str:
    return ''.join(ch for ch in text.lower() if ch.isalnum())


def policy_violation(command: str, plan: ActionPlan) -> str | None:
    """Return why ``plan`` is not backed by ``command``, or None.

    Deterministic checks, independent of the LLM:
      * the command contains a verb for the planned action type;
      * a label to add or remove appears in the command
        (compared without case, spaces or punctuation).

    Args:
        command: The analyst's command.
        plan: The planner's output.

    Returns:
        A refusal reason, or None when the plan may run.
    """
    lowered = command.lower()
    verbs = _ACTION_VERBS.get(plan.action_type, ())
    if not any(verb in lowered for verb in verbs):
        return (
            'The command does not ask for {0!r} (expected one of: '
            '{1}).'.format(plan.action_type, ', '.join(verbs))
        )
    label = (plan.label_name or '').strip()
    if (
        plan.action_type in ('label_events', 'remove_label')
        and label and label != _DEFAULT_LABEL
        and _normalise(label) not in _normalise(command)
    ):
        return (
            'Label {0!r} does not appear in the command; name the '
            'label explicitly.'.format(label)
        )
    return None


@dataclasses.dataclass
class ActionResult:
    """Result of executing a user action command."""

    command: str
    action_type: str
    description: str
    events_affected: int
    success: bool
    error: str | None = None


class ActionAgent(BaseInvestigatorAgent):
    """Translates natural-language commands into sketch mutations.

    Responsible for:
      - Planning an action from a user command using the
        PlanAction DSPy signature.
      - Executing the plan via the narrow ``QueryExecutor``
        (search) and ``SketchMutator`` (label, view creation)
        collaborators.
    """

    NAME = 'action'

    def __init__(
        self,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ):
        """Initialise the agent with its DSPy module.

        Args:
            config (InvestigatorConfig): Top-level
                investigator configuration.
            factory: Shared module factory.  Required so
                DSPy modules are instantiated (and cached)
                exactly once per investigation.
        """
        super().__init__(config)
        self._plan_module = factory.plan_action

    def plan_and_execute(
        self,
        command: str,
        schema: SchemaSummary,
        query_executor: QueryExecutor,
        sketch_mutator: SketchMutator,
    ) -> ActionResult:
        """Translate a command into an action plan and execute it.

        Uses the PlanAction DSPy signature to produce an
        ActionPlan, then dispatches to the narrow
        ``QueryExecutor`` / ``SketchMutator`` collaborators.

        Args:
            command (str): Natural-language action command
                from the user.
            schema (SchemaSummary): Summary of data available
                in the sketch.
            query_executor: Used to run the planned search
                before applying labels.
            sketch_mutator: Used to apply / remove labels and
                save views.

        Returns:
            ActionResult describing what was done or the
            error encountered.
        """
        plan = self._build_plan(command, schema)
        if plan is None:
            return ActionResult(
                command=command,
                action_type='unknown',
                description='Failed to generate action plan.',
                events_affected=0,
                success=False,
                error='LLM call failed during planning.',
            )

        if plan.action_type not in _SUPPORTED_ACTION_TYPES:
            return ActionResult(
                command=command,
                action_type=plan.action_type,
                description=plan.description,
                events_affected=0,
                success=False,
                error='Unsupported action type: {0!r}.'.format(
                    plan.action_type
                ),
            )

        refusal = policy_violation(command, plan)
        if refusal is not None:
            logger.warning('Action refused: %s', refusal)
            return ActionResult(
                command=command,
                action_type=plan.action_type,
                description=plan.description,
                events_affected=0,
                success=False,
                error='Refused by action policy: {0}'.format(refusal),
            )

        if plan.action_type == 'label_events':
            return self._execute_label(
                command, plan,
                query_executor, sketch_mutator,
            )
        if plan.action_type == 'remove_label':
            return self._execute_remove_label(
                command, plan,
                query_executor, sketch_mutator,
            )
        return self._execute_create_view(
            command, plan,
            query_executor, sketch_mutator,
        )

    def _build_plan(
        self,
        command: str,
        schema: SchemaSummary,
    ) -> ActionPlan | None:
        """Invoke the PlanAction signature to create a plan.

        Args:
            command (str): The user command text.
            schema (SchemaSummary): Sketch schema summary.

        Returns:
            ActionPlan on success, None if the LLM call
            raises an exception.
        """
        available_fields = json.dumps(
            [f.name for f in schema.key_fields]
        )
        with self._use_lm():
            try:
                result = self._plan_module(
                    user_command=command,
                    schema_description=(
                        schema.description[:800]
                    ),
                    available_fields=available_fields,
                )
                return result.action_plan
            except (ValueError, RuntimeError) as exception:
                logger.warning(
                    'PlanAction call failed: %s',
                    exception,
                )
                return None

    def _make_query_spec(
        self, plan: ActionPlan
    ) -> QuerySpec:
        """Build a QuerySpec from the action plan fields.

        Args:
            plan (ActionPlan): The structured action plan.

        Returns:
            QuerySpec suitable for ``QueryExecutor``.
        """
        query_type = QueryType.SEARCH
        return QuerySpec(
            query_type=query_type,
            query_string=plan.query_string,
            return_fields=['message', 'datetime'],
            rationale=plan.description,
        )

    def _execute_label(
        self,
        command: str,
        plan: ActionPlan,
        query_executor: QueryExecutor,
        sketch_mutator: SketchMutator,
    ) -> ActionResult:
        """Run query and label matching events.

        Args:
            command: Original user command.
            plan: Action plan with query and label details.
            query_executor: Used to run the planned search.
            sketch_mutator: Used to apply the label.

        Returns:
            ActionResult with label outcome.
        """
        label = plan.label_name or _DEFAULT_LABEL
        query_spec = self._make_query_spec(plan)
        try:
            df, raw_events, _ = (
                query_executor.execute_search_raw(query_spec)
            )
        except (
            ValueError,
            RuntimeError,
        ) as exception:
            return ActionResult(
                command=command,
                action_type='label_events',
                description=plan.description,
                events_affected=0,
                success=False,
                error='Query failed: {0}'.format(
                    exception
                ),
            )

        event_count = len(raw_events)
        if raw_events:
            sketch_mutator.label_events(raw_events, label)

        return ActionResult(
            command=command,
            action_type='label_events',
            description=plan.description,
            events_affected=event_count,
            success=True,
        )

    def _execute_remove_label(
        self,
        command: str,
        plan: ActionPlan,
        query_executor: QueryExecutor,
        sketch_mutator: SketchMutator,
    ) -> ActionResult:
        """Run query and remove a label from matching events.

        Args:
            command: Original user command.
            plan: Action plan with query and label details.
            query_executor: Used to run the planned search.
            sketch_mutator: Used to remove the label.

        Returns:
            ActionResult with removal outcome.
        """
        label = plan.label_name or _DEFAULT_LABEL
        query_spec = self._make_query_spec(plan)
        try:
            df, raw_events, _ = (
                query_executor.execute_search_raw(query_spec)
            )
        except (
            ValueError,
            RuntimeError,
        ) as exception:
            return ActionResult(
                command=command,
                action_type='remove_label',
                description=plan.description,
                events_affected=0,
                success=False,
                error='Query failed: {0}'.format(
                    exception
                ),
            )

        event_count = len(raw_events)
        if raw_events:
            try:
                sketch_mutator.remove_label_from_events(
                    raw_events, label,
                )
            except (
                ValueError,
                RuntimeError,
            ) as exception:
                return ActionResult(
                    command=command,
                    action_type='remove_label',
                    description=plan.description,
                    events_affected=0,
                    success=False,
                    error=(
                        'Label removal failed: {0}'.format(
                            exception
                        )
                    ),
                )

        return ActionResult(
            command=command,
            action_type='remove_label',
            description=plan.description,
            events_affected=event_count,
            success=True,
        )

    def _execute_create_view(
        self,
        command: str,
        plan: ActionPlan,
        query_executor: QueryExecutor,
        sketch_mutator: SketchMutator,
    ) -> ActionResult:
        """Save a named view for the given query.

        Args:
            command: Original user command.
            plan: Action plan with query and view name.
            query_executor: Unused (signature parity with
                sibling executors); kept so future planners
                can validate the query before save.
            sketch_mutator: Used to save the view.

        Returns:
            ActionResult with view creation outcome.
        """
        del query_executor  # Reserved for future validation.
        view_name = plan.view_name or 'AI Action View'
        query_spec = self._make_query_spec(plan)
        try:
            saved_name = sketch_mutator.save_view(
                view_name, query_spec
            )
        except (
            ValueError,
            RuntimeError,
        ) as exception:
            return ActionResult(
                command=command,
                action_type='create_view',
                description=plan.description,
                events_affected=0,
                success=False,
                error='View creation failed: {0}'.format(
                    exception
                ),
            )

        return ActionResult(
            command=command,
            action_type='create_view',
            description=(
                'Created view {0!r}: {1}'.format(
                    saved_name, plan.description
                )
            ),
            events_affected=0,
            success=True,
        )


AgentManager.register_agent(ActionAgent)
