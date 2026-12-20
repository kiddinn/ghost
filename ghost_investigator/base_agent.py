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
"""Abstract base class for all Investigator agents."""

import abc
import contextlib
from collections.abc import Generator

import dspy

from ghost_investigator.config import (
    InvestigatorConfig,
    get_agent_lm,
)


class BaseInvestigatorAgent(abc.ABC):
    """Abstract base class for Investigator agents.

    Subclasses declare a NAME and implement their
    agent-specific logic. The base class handles DSPy LM
    context switching so each agent runs with its
    individually configured language model.

    Attributes:
        NAME: Unique string identifier used to look up
            per-agent model config.
    """

    NAME: str = ''

    def __init__(self, config: InvestigatorConfig):
        """Initialise the agent with its configured DSPy LM.

        Args:
            config (InvestigatorConfig): Top-level
                investigator configuration.
        """
        self._config = config
        self._lm = get_agent_lm(config, self.NAME)

    @contextlib.contextmanager
    def _use_lm(self) -> Generator[None, None, None]:
        """Activate this agent's LM for DSPy calls.

        Yields:
            Nothing; all DSPy calls within the block use
            this agent's LM.
        """
        with dspy.context(lm=self._lm):
            yield

    def get_config(self) -> InvestigatorConfig:
        """Return the investigator configuration.

        Returns:
            The InvestigatorConfig used to construct this
            agent.
        """
        return self._config

    def __repr__(self) -> str:
        return '{0:s}(name={1!r})'.format(
            self.__class__.__name__, self.NAME
        )
