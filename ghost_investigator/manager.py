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
"""Registry and factory for Investigator agents."""

import logging

from ghost_investigator.base_agent import (
    BaseInvestigatorAgent,
)
from ghost_investigator.config import InvestigatorConfig
from ghost_investigator.module_factory import (
    ModuleFactory,
)

logger = logging.getLogger(
    'ghost_investigator.manager'
)


class AgentManager:
    """Registry and factory for investigator agents.

    Uses the class-level registry pattern: agent modules
    call :meth:`register_agent` at import time to add
    themselves to ``_registry``.  This is intentional
    mutable module-level state following the standard
    Python plugin-registry idiom.  Test isolation is
    supported via :meth:`clear_registry`.
    """

    _registry: dict[
        str, type[BaseInvestigatorAgent]
    ] = {}

    @classmethod
    def register_agent(
        cls,
        agent_class: type[BaseInvestigatorAgent],
    ) -> None:
        """Register an agent class.

        Args:
            agent_class (type[BaseInvestigatorAgent]): A
                subclass of BaseInvestigatorAgent with a
                unique NAME.

        Raises:
            KeyError: If an agent with the same NAME is
                already registered.
            ValueError: If NAME is empty.
        """
        if not agent_class.NAME:
            raise ValueError(
                'Agent class {0:s} has an empty '
                'NAME.'.format(agent_class.__name__)
            )
        name = agent_class.NAME.lower()
        if name in cls._registry:
            raise KeyError(
                'Agent already registered for '
                'name: {0!r}.'.format(agent_class.NAME)
            )
        cls._registry[name] = agent_class
        logger.debug(
            'Registered investigator agent: %s',
            agent_class.NAME,
        )

    @classmethod
    def get_agent_class(
        cls, name: str
    ) -> type[BaseInvestigatorAgent]:
        """Retrieve a registered agent class by name.

        Args:
            name (str): The agent NAME (case-insensitive).

        Returns:
            The registered agent class.

        Raises:
            KeyError: If no agent is registered with that
                name.
        """
        key = name.lower()
        if key not in cls._registry:
            raise KeyError(
                'No investigator agent registered '
                'for name: {0!r}.'.format(name)
            )
        return cls._registry[key]

    @classmethod
    def get_registered_agents(cls) -> list[str]:
        """Return sorted names of all registered agents.

        Returns:
            Sorted list of registered agent names.
        """
        return sorted(cls._registry.keys())

    @classmethod
    def create_agents(
        cls,
        config: InvestigatorConfig,
        names: list[str],
        factory: ModuleFactory,
    ) -> dict[str, BaseInvestigatorAgent]:
        """Instantiate a set of agents by name.

        Args:
            config (InvestigatorConfig): Top-level
                investigator configuration.
            names (list[str]): Names of the agents to
                instantiate.
            factory: Shared module factory.  Required so
                DSPy modules are compiled once and reused
                across every agent built here.

        Returns:
            Dict mapping agent name to agent instance.

        Raises:
            KeyError: If any requested agent is not
                registered.
        """
        return {
            name: cls.get_agent_class(name)(
                config, factory=factory,
            )
            for name in names
        }

    @classmethod
    def create_default_agents(
        cls,
        config: InvestigatorConfig,
        factory: ModuleFactory,
    ) -> dict[str, BaseInvestigatorAgent]:
        """Instantiate all built-in agents.

        Imports each agent module to trigger
        self-registration if not yet done.  The four core
        agents (schema_explorer, investigator,
        query_expert, reporter) are always created.  The
        optional agents (every registered platform expert
        plus ``memory`` and ``sketch_context``) are created
        when available; failures are logged and silently
        skipped so the investigation can proceed without
        them.

        Args:
            config (InvestigatorConfig): Top-level
                investigator configuration.
            factory: Shared module factory.  Every agent
                built here reuses it, and the caller
                (typically ``run_investigation``) passes
                the same factory to the orchestrator so
                DSPy modules are compiled exactly once per
                investigation.

        Returns:
            Dict with keys for all successfully created
            agents.
        """
        # pylint: disable=import-outside-toplevel
        from ghost_investigator.agents import (
            action_agent,
            investigator_agent,
            memory_agent,
            query_expert,
            reporter,
            schema_explorer,
            sketch_context,
            verifier,
        )
        # Importing the ``experts`` package registers every
        # platform plugin (windows/macos/linux/...) and their
        # underlying expert agent classes with ``AgentManager``.
        from ghost_investigator.agents import experts

        _ = (
            action_agent,
            experts,
            investigator_agent,
            memory_agent,
            query_expert,
            reporter,
            schema_explorer,
            sketch_context,
            verifier,
        )

        agents = cls.create_agents(
            config,
            [
                'schema_explorer',
                'investigator',
                'query_expert',
                'reporter',
                'verifier',
            ],
            factory=factory,
        )

        optional_names = [
            '{0:s}_expert'.format(expert.name)
            for expert in experts.all_experts()
        ]
        optional_names.extend(('memory', 'sketch_context'))
        for name in optional_names:
            try:
                agents[name] = (
                    cls.get_agent_class(name)(
                        config, factory=factory,
                    )
                )
            except (
                OSError, ValueError, RuntimeError,
                TypeError, AttributeError, ImportError,
            ) as exception:
                logger.warning(
                    'Optional agent %r could not be '
                    'created: %s',
                    name,
                    exception,
                )

        return agents

    @classmethod
    def clear_registry(cls) -> None:
        """Remove all registered agents.

        Intended for testing only.
        """
        cls._registry.clear()
