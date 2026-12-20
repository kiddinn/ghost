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
"""Reusable fixtures for end-to-end investigator tests.

Provides a minimal ``InvestigatorConfig`` with tight loop bounds and a
``run_scenario`` driver that wires the real orchestrator against a
``FakeSketch`` + ``FakeDSPyModule`` stack.

LM construction is neutralised by patching ``build_lm`` and
``get_agent_lm`` at each consuming module (``config``, ``base_agent``,
``orchestrator``) to return ``MagicMock`` instances; the real DSPy
modules on each agent are then replaced with ``FakeDSPyModule`` via
``wire_scenario`` so the LM itself is never invoked.
"""

import contextlib
import json
from typing import Any
from typing import Callable
from unittest import mock

import pytest

from tests.conftest import E2EScenario
from tests.conftest import FakeSearch
from tests.conftest import FakeSketch
from tests.conftest import build_query_router
from tests.conftest import wire_scenario
from tests.e2e import scripted_worker


@pytest.fixture
def e2e_config():
    """Return a minimal ``InvestigatorConfig`` for e2e scenarios.

    Uses tight loop bounds so tests fail fast and produce a small
    number of LLM call expectations to enumerate.
    """
    from ghost_investigator.config import (
        InvestigationConfig,
        InvestigatorConfig,
        ModelConfig,
    )

    default_model = ModelConfig(
        provider='openai',
        model='gpt-test',
    )
    investigation = InvestigationConfig(
        max_iterations=3,
        max_sub_questions=4,
        max_followup_questions=2,
        sample_size=5,
    )
    return InvestigatorConfig(
        default_model=default_model,
        investigation=investigation,
    )


def _fake_search_factory(
    fake_sketch: FakeSketch,
) -> Callable[..., FakeSearch]:
    """Return a callable that produces ``FakeSearch`` instances.

    The real ``ts_search.Search`` constructor takes a ``sketch=``
    kwarg; the factory binds every search to the provided fake
    sketch so all queries route through the scenario.
    """
    def _make(*args: Any, **kwargs: Any) -> FakeSearch:
        del args, kwargs
        return FakeSearch(sketch=fake_sketch)
    return _make


@contextlib.contextmanager
def _patch_llm_layer():
    """Neutralise all LM construction sites used by the orchestrator.

    Patches every import-site binding of ``build_lm`` and
    ``get_agent_lm`` because the consumers import the names at module
    load time, so patching only the source module is insufficient.
    """
    patches = [
        mock.patch(
            'ghost_investigator.config.build_lm',
            return_value=mock.MagicMock(),
        ),
        mock.patch(
            'ghost_investigator.config.get_agent_lm',
            return_value=mock.MagicMock(),
        ),
        mock.patch(
            'ghost_investigator.base_agent.get_agent_lm',
            return_value=mock.MagicMock(),
        ),
        # Step 6b deleted ``agents.orchestrator``; the legacy
        # in-module reference no longer exists.
    ]
    with contextlib.ExitStack() as stack:
        for patch in patches:
            stack.enter_context(patch)
        yield


@contextlib.contextmanager
def _patch_ts_search(fake_sketch: FakeSketch):
    """Patch ``ts_search.Search`` and ``DateRangeChip`` in ts_tools."""
    with mock.patch(
        'ghost_investigator.backends.opensearch.tools'
        '.ts_search.Search',
        side_effect=_fake_search_factory(fake_sketch),
    ), mock.patch(
        'ghost_investigator.backends.opensearch.tools'
        '.ts_search.DateRangeChip',
        new=mock.MagicMock,
    ):
        yield


@contextlib.contextmanager
def _patch_agentic_worker(scenario: E2EScenario):
    """Swap the worker's ReAct loop for the scenario's tool scripts."""
    from ghost_investigator import pipeline

    original = pipeline._agentic_runner

    def _scripted(*args: Any, **kwargs: Any):
        runner = original(*args, **kwargs)
        runner._react_factory = scripted_worker.react_factory(
            scenario.worker_scripts,
        )
        runner._lm = mock.MagicMock()
        return runner

    sources = set(
        getattr(getattr(scenario.schema_summary, 'schema_summary', None),
                'data_sources', None) or [])

    def _aggregation(self, dsl: dict) -> dict:
        """Answer ``coverage()``'s by-type aggregation from the schema."""
        del self
        by_type = (dsl.get('aggs') or {}).get('by_type')
        if not by_type:
            return {}
        query = json.dumps(dsl.get('query'))
        return {'by_type': {'buckets': [
            {'key': d, 'doc_count': 1,
             'first': {'value_as_string': '2026-01-01T00:00:00Z'},
             'last': {'value_as_string': '2026-12-31T23:59:59Z'}}
            for d in sorted(sources) if d in query
        ]}}

    with mock.patch.object(pipeline, '_agentic_runner', _scripted), \
            mock.patch(
                'ghost_investigator.backends.opensearch.ts.client'
                '.TimesketchClient.run_aggregation_dsl', _aggregation):
        yield


@pytest.fixture
def run_scenario(e2e_config):
    """Return a driver callable that runs ``scenario`` end-to-end.

    The driver builds a ``FakeSketch`` from the scenario's query
    results and field mappings, neutralises the LM layer, patches
    ``ts_search.Search``/``DateRangeChip``, constructs the real
    ``TimesketchTools``/``PandasTools``/``InvestigatorOrchestrator``
    against fake sketch, wires the scenario's canned DSPy responses
    onto the real agents, and returns
    ``orchestrator.run(sketch_id, question)``.

    The worker's ReAct loop is replaced by
    ``scenario.worker_scripts`` (real tool calls against the fake
    sketch); ``coverage()`` reads the scenario schema's
    ``data_sources``.

    Yields:
        A callable ``(scenario: E2EScenario) -> InvestigationResult``.
    """
    def _driver(scenario: E2EScenario):
        config = e2e_config
        router = build_query_router(scenario)
        fake_sketch = FakeSketch(
            query_router=router,
            field_mappings=scenario.field_mappings,
            sketch_id=scenario.sketch_id,
        )
        with _patch_llm_layer(), _patch_ts_search(fake_sketch), \
                _patch_agentic_worker(scenario):
            from ghost_investigator.manager import AgentManager
            from ghost_investigator.module_factory import (
                ModuleFactory,
            )
            from ghost_investigator.pipeline import (
                _dispatch_investigation,
            )
            from ghost_investigator.tools.pandas_tools import (
                PandasTools,
            )
            from ghost_investigator.backends.opensearch.tools import (
                TimesketchTools,
            )

            factory = ModuleFactory(config)
            agents = AgentManager.create_agents(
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
            ts_tools = TimesketchTools(
                config,
                fake_sketch,
                cache_dir=None,
                save_artifacts=False,
            )
            pandas_tools = PandasTools(config)
            # ``wire_scenario`` previously mutated DSPy modules on
            # both the agents and the legacy orchestrator instance.
            # Step 6b deleted the orchestrator class; the scenario
            # wires DSPy modules onto the factory so the lifted
            # free functions pick them up via ``ctx.*_module``.
            wire_scenario(agents, factory, scenario)
            from ghost_investigator.logging_config import (
                investigation_scope,
            )
            with investigation_scope():
                return _dispatch_investigation(
                    question=scenario.question,
                    sketch_id=scenario.sketch_id,
                    config=config,
                    module_factory=factory,
                    ts_tools=ts_tools,
                    pd_tools=pandas_tools,
                    agents=agents,
                    learn_enabled=False,
                )

    return _driver
