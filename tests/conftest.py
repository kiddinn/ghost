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
"""Shared pytest infrastructure for unit and end-to-end tests.

Consolidates the timesketch_api_client mock bootstrap that used to be
copy-pasted across every test file, and provides the Fake* classes
plus wiring helpers that e2e tests use to drive the real orchestrator
loop without any network or LLM calls.

The mock bootstrap uses ``sys.modules.setdefault`` so existing
per-file bootstraps in the legacy unit tests remain compatible -- the
first registration wins and subsequent ``setdefault`` calls are
no-ops.
"""

import hashlib
import sys
import types
from dataclasses import dataclass
from dataclasses import field as dc_field
from pathlib import Path
from typing import Any
from typing import Callable
from unittest import mock

import pandas as pd


# Make the project importable when pytest is invoked from the repo
# root or any subdirectory.
_PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))


# ---------------------------------------------------------------------
# timesketch_api_client mock bootstrap.
# ---------------------------------------------------------------------


_TS_MOCK = types.ModuleType('timesketch_api_client')
_TS_MOCK.search = types.ModuleType(
    'timesketch_api_client.search'
)
_TS_MOCK.sketch = types.ModuleType(
    'timesketch_api_client.sketch'
)
_TS_MOCK.config = types.ModuleType(
    'timesketch_api_client.config'
)
_TS_MOCK.aggregation = types.ModuleType(
    'timesketch_api_client.aggregation'
)
_TS_MOCK.search.Search = mock.MagicMock
_TS_MOCK.search.DateRangeChip = mock.MagicMock
_TS_MOCK.sketch.Sketch = mock.MagicMock
_TS_MOCK.config.get_client = mock.MagicMock
_TS_MOCK.aggregation.Aggregation = mock.MagicMock
sys.modules.setdefault(
    'timesketch_api_client', _TS_MOCK
)
sys.modules.setdefault(
    'timesketch_api_client.search', _TS_MOCK.search
)
sys.modules.setdefault(
    'timesketch_api_client.sketch', _TS_MOCK.sketch
)
sys.modules.setdefault(
    'timesketch_api_client.config', _TS_MOCK.config
)
sys.modules.setdefault(
    'timesketch_api_client.aggregation', _TS_MOCK.aggregation
)


# ---------------------------------------------------------------------
# Fake Timesketch API objects for e2e tests.
# ---------------------------------------------------------------------


QueryRouter = Callable[
    [str, dict | None, list[str] | None],
    tuple[pd.DataFrame, list[dict]],
]


def _empty_router(
    query_string: str,
    query_dsl: dict | None,
    return_fields: list[str] | None,
) -> tuple[pd.DataFrame, list[dict]]:
    """Default router used when no scenario router is supplied."""
    del query_string, query_dsl, return_fields
    return pd.DataFrame(), []


class FakeSearch:
    """Stand-in for ``timesketch_api_client.search.Search``.

    Delegates every query to a ``query_router`` callable attached to
    the enclosing ``FakeSketch``, so scenarios can control what each
    query returns based on the query string or DSL.
    """

    def __init__(self, sketch: 'FakeSketch | None' = None):
        """Initialise the fake search.

        Args:
            sketch (FakeSketch | None): The fake sketch this search
                is bound to; its ``_query_router`` attribute is used
                to resolve results.
        """
        self._sketch = sketch
        self._query_router: QueryRouter = getattr(
            sketch, '_query_router', _empty_router,
        )
        self.query_string: str = ''
        self.query_dsl: dict | None = None
        self.return_fields: list[str] | None = None
        self.name: str = ''
        self.description: str = ''
        self.chips: list[Any] = []
        self._last_df: pd.DataFrame = pd.DataFrame()
        self._last_objects: list[dict] = []

    def _route(self) -> None:
        df, objects = self._query_router(
            self.query_string,
            self.query_dsl,
            self.return_fields,
        )
        if not df.empty and '_id' not in df.columns:
            # Real hits always carry ``_id``/``_index``; the agentic
            # worker cites events by them. Content-hashed, so the
            # same row gets the same id from every query.
            df = df.copy()
            df['_id'] = [
                hashlib.sha1(repr(sorted(
                    (k, str(v)) for k, v in row.items()
                )).encode()).hexdigest()[:12]
                for row in df.to_dict('records')
            ]
            df['_index'] = 'fake-index'
        self._last_df = df
        self._last_objects = objects

    @property
    def expected_size(self) -> int:
        """Return len of the last result (routed on demand)."""
        self._route()
        return len(self._last_df)

    @property
    def table(self) -> pd.DataFrame:
        """Return the result DataFrame (routed on demand)."""
        self._route()
        return self._last_df

    @property
    def _raw_response(self) -> dict:
        """Return a minimal ``{objects, meta}`` raw response dict."""
        self._route()
        return {
            'objects': self._last_objects,
            'meta': {},
        }

    def add_chip(self, chip: Any) -> None:
        """Record chip additions (otherwise a no-op)."""
        self.chips.append(chip)

    def from_manual(
        self,
        query_dsl: dict | None = None,
        return_fields: str | list[str] | None = None,
        max_entries: int | None = None,
    ) -> None:
        """Populate the search from a manual DSL specification."""
        del max_entries
        self.query_dsl = query_dsl
        if isinstance(return_fields, str):
            self.return_fields = [
                f.strip()
                for f in return_fields.split(',')
                if f.strip()
            ]
        else:
            self.return_fields = return_fields
        self._route()

    def save(self) -> None:
        """No-op save; present so saved-view code paths succeed."""
        return None


class FakeStory:
    """Captures the mutations the reporter makes to a Story.

    Tests use the recorded ``texts`` and ``saved_searches`` lists to
    assert the story was populated as expected.
    """

    def __init__(self, title: str = ''):
        """Initialise an empty fake story.

        Args:
            title (str): Title the reporter passed to
                ``create_story()``.
        """
        self.title = title
        self.texts: list[tuple[str, int | None]] = []
        self.saved_searches: list[Any] = []
        self.saved: bool = False

    def add_text(
        self, text: str, index: int | None = None,
    ) -> None:
        """Record a text block written to the story."""
        self.texts.append((text, index))

    def add_saved_search(self, search: Any) -> None:
        """Record a saved search embedded in the story."""
        self.saved_searches.append(search)

    def save(self) -> None:
        """Mark the story as saved."""
        self.saved = True


class FakeApi:
    """Minimal stand-in for ``sketch.api``.

    Exposes ``api_root`` and a ``session`` whose ``post`` returns a
    200 response with empty ``objects``/``meta`` so aggregation code
    paths degrade to "no data" rather than crashing.
    """

    def __init__(self):
        """Initialise a fake API client."""
        self.api_root = 'http://fake:5000/api/v1'
        self.session = mock.MagicMock()
        response = mock.MagicMock()
        response.status_code = 200
        response.json.return_value = {
            'objects': [],
            'meta': {},
        }
        response.raise_for_status.return_value = None
        self.session.post.return_value = response


class FakeSketch:
    """Stand-in for a ``timesketch_api_client`` Sketch object.

    Wraps a ``query_router`` and a list of field mappings so the
    orchestrator's schema-discovery, query-execution, and
    labelling/story code paths all succeed without network access.
    """

    def __init__(
        self,
        query_router: QueryRouter,
        field_mappings: list[dict],
        sketch_id: int = 42,
    ):
        """Initialise the fake sketch.

        Args:
            query_router (QueryRouter): Callable resolving
                ``(query_string, query_dsl, return_fields)`` to a
                ``(DataFrame, list[dict])`` pair.
            field_mappings (list[dict]): Field mappings returned via
                ``sketch.data``.
            sketch_id (int): Sketch identifier.
        """
        self._query_router = query_router
        self.id = sketch_id
        self.data = {
            'meta': {'mappings': list(field_mappings)},
        }
        self.api = FakeApi()
        self.stories: list[FakeStory] = []
        self.labelled: list[dict] = []
        self.tagged: list[dict] = []
        self.attributes: list[dict] = []

    def label_events(self, events: Any, label: Any) -> None:
        """Record labels applied to events."""
        self.labelled.append(
            {'events': events, 'label': label}
        )

    def tag_events(self, events: Any, tag: Any) -> None:
        """Record tags applied to events."""
        self.tagged.append(
            {'events': events, 'tag': tag}
        )

    def add_attribute(
        self, *args: Any, **kwargs: Any,
    ) -> None:
        """Record attribute mutations (otherwise a no-op)."""
        self.attributes.append(
            {'args': args, 'kwargs': kwargs}
        )

    def create_story(self, title: str) -> FakeStory:
        """Create and track a ``FakeStory``."""
        story = FakeStory(title=title)
        self.stories.append(story)
        return story


# ---------------------------------------------------------------------
# Fake DSPy module.
# ---------------------------------------------------------------------


class FakeDSPyModule:
    """Drop-in replacement for ``dspy.Predict``/``ChainOfThought``.

    Returns canned response objects in call order; once exhausted,
    keeps returning the last response so incidental extra calls (for
    example from retry paths) degrade gracefully. Captured ``calls``
    let tests assert what kwargs the orchestrator passed.
    """

    def __init__(self, responses: list[Any]):
        """Initialise with one or more canned responses.

        Args:
            responses (list[Any]): Objects the fake returns in order.
                Must be non-empty.

        Raises:
            ValueError: If ``responses`` is empty.
        """
        if not responses:
            raise ValueError(
                'FakeDSPyModule requires at least one response'
            )
        self._responses: list[Any] = list(responses)
        self.calls: list[dict] = []

    def __call__(self, **kwargs: Any) -> Any:
        """Return the next canned response.

        Args:
            **kwargs: Captured in ``self.calls`` for assertions.

        Returns:
            The next queued response, or the last response once the
            queue is exhausted.
        """
        self.calls.append(kwargs)
        idx = min(
            len(self.calls) - 1,
            len(self._responses) - 1,
        )
        return self._responses[idx]


# ---------------------------------------------------------------------
# E2E scenario container.
# ---------------------------------------------------------------------


@dataclass
class E2EScenario:
    """All canned data needed to drive one end-to-end investigation.

    Scenario fields hold either a single pre-built DSPy-style result
    object (for modules called exactly once) or a list of them (for
    modules called once per iteration / sub-question). Callers must
    construct each response so it exposes the attributes the real
    orchestrator reads (e.g. ``.schema_summary``, ``.investigation_plan``,
    ``.is_relevant``).
    """
    question: str
    sketch_id: int = 42
    total_events: int = 0
    field_mappings: list[dict] = dc_field(
        default_factory=list,
    )
    query_results: dict[
        str, tuple[pd.DataFrame, list[dict]],
    ] = dc_field(default_factory=dict)

    # SchemaExplorerAgent.
    schema_summary: Any = None

    # InvestigatorAgent.
    tactic_ids: Any = None
    investigation_plan: Any = None
    assessment_responses: list[Any] = dc_field(
        default_factory=list,
    )
    followup_responses: list[Any] = dc_field(
        default_factory=list,
    )

    # InvestigatorOrchestrator.
    correlate_responses: list[Any] = dc_field(
        default_factory=list,
    )
    detect_contradiction_responses: list[Any] = dc_field(
        default_factory=list,
    )
    should_ask_human_responses: list[Any] = dc_field(
        default_factory=list,
    )

    # ReporterAgent.
    report: Any = None

    # Agentic runner: tool-call scripts keyed by a sub-question
    # substring (see ``tests/e2e/scripted_worker.py``).
    worker_scripts: dict[str, list[Any]] = dc_field(
        default_factory=dict,
    )


# ---------------------------------------------------------------------
# Wiring helpers.
# ---------------------------------------------------------------------


def build_query_router(
    scenario: E2EScenario,
) -> QueryRouter:
    """Return a router callable backed by ``scenario.query_results``.

    Matches keys case-insensitively as substrings of the query string
    or the stringified DSL, in insertion order. Falls back to an
    empty result when nothing matches.

    Args:
        scenario (E2EScenario): Source of query results.

    Returns:
        A ``QueryRouter`` callable.
    """
    def _route(
        query_string: str,
        query_dsl: dict | None,
        return_fields: list[str] | None,
    ) -> tuple[pd.DataFrame, list[dict]]:
        del return_fields
        qs = (query_string or '').lower()
        dsl_str = str(query_dsl or '').lower()
        for key, result in scenario.query_results.items():
            needle = key.lower()
            if not needle:
                continue
            if needle in qs or needle in dsl_str:
                return result
        return pd.DataFrame(), []
    return _route


# (target_name, attribute_name, scenario_field_name) triples for the
# DSPy modules the scenario can override.
_MODULE_WIRE_MAP: list[tuple[str, str, str]] = [
    ('schema_explorer', '_explore', 'schema_summary'),
    (
        'investigator',
        '_classify_attack_module',
        'tactic_ids',
    ),
    (
        'investigator',
        '_decompose_module',
        'investigation_plan',
    ),
    (
        'investigator',
        '_assess_module',
        'assessment_responses',
    ),
    (
        'investigator',
        '_followup_module',
        'followup_responses',
    ),
    ('reporter', '_compile_module', 'report'),
    (
        'orchestrator',
        '_correlate_module',
        'correlate_responses',
    ),
    (
        'orchestrator',
        '_detect_contradiction_module',
        'detect_contradiction_responses',
    ),
    (
        'orchestrator',
        '_should_ask_human_module',
        'should_ask_human_responses',
    ),
]


def build_orchestrator(
    sketch_id: int = 42,
    query_router: QueryRouter | None = None,
    field_mappings: list[dict] | None = None,
    learn_enabled: bool = False,
) -> tuple[Any, dict, 'FakeSketch']:
    """Build a SimpleNamespace stub mimicking the legacy
    ``InvestigatorOrchestrator`` attribute + forwarder surface.

    Step 6b of ``plans/graph_migration_finish_v1.md`` deleted the
    ``InvestigatorOrchestrator`` class. Production now dispatches
    via ``pipeline.run_investigation`` directly. Tests that still
    do ``orch._foo(...)`` keep working through the lambdas wired
    below — each one calls the lifted free function that owned
    the body before Step 2.

    Args:
        sketch_id: Sketch identifier for the fake sketch.
        query_router: Optional custom query router.
        field_mappings: Optional field mappings for the sketch.
        learn_enabled: Whether the memory agent learns.

    Returns:
        Tuple of (orchestrator-stub, agents, fake_sketch).
    """
    from types import SimpleNamespace
    from ghost_investigator.audit import AuditLogger
    from ghost_investigator.config import (
        InvestigationConfig,
        InvestigatorConfig,
        ModelConfig,
    )
    from ghost_investigator.module_factory import (
        ModuleFactory,
    )
    from ghost_investigator.pipeline import make_tools
    from ghost_investigator.tools.pandas_tools import (
        PandasTools,
    )
    from ghost_investigator.forensic_knowledge import (
        PlaybookLibrary,
        QueryTemplateLibrary,
    )

    config = InvestigatorConfig(
        default_model=ModelConfig(
            provider='openai', model='test-model',
        ),
        investigation=InvestigationConfig(),
    )

    router = query_router or _empty_router
    sketch = FakeSketch(
        query_router=router,
        field_mappings=field_mappings or [],
        sketch_id=sketch_id,
    )

    ts_tools = make_tools(config, sketch)
    pd_tools = PandasTools(config=config)

    agents: dict[str, Any] = {
        'schema_explorer': mock.MagicMock(),
        'investigator': mock.MagicMock(),
        'query_expert': mock.MagicMock(),
        'reporter': mock.MagicMock(),
        'verifier': mock.MagicMock(),
    }

    factory = ModuleFactory(config)
    audit_logger = AuditLogger()
    notify_fn = mock.MagicMock()

    orch = SimpleNamespace(
        _config=config,
        _module_factory=factory,
        _ts_tools=ts_tools,
        _pd_tools=pd_tools,
        _schema_explorer=agents['schema_explorer'],
        _investigator=agents['investigator'],
        _query_expert=agents['query_expert'],
        _reporter=agents['reporter'],
        _verifier=agents['verifier'],
        _memory_agent=None,
        _sketch_context_agent=None,
        _audit_logger=audit_logger,
        _notify_fn=notify_fn,
        _human_query_fn=None,
        _learn_enabled=learn_enabled,
        _template_library=QueryTemplateLibrary(),
        _playbook_library=PlaybookLibrary(),
        _correlate_module=factory.correlate_findings,
        _detect_contradiction_module=factory.detect_contradiction,
        _should_ask_human_module=factory.should_ask_human,
        _evaluate_hypothesis_module=factory.evaluate_hypothesis,
        _openrelik_tools=None,
    )

    # ── Method-like shims (call lifted free functions) ──────────
    def _audit(step, agent, inputs, outputs):
        orch._audit_logger(step, agent, inputs, outputs)
    orch._audit = _audit

    def _should_skip_sub_question(sub_q, state, idx):
        from ghost_investigator.loop_driver import (
            should_skip_sub_question,
        )
        return should_skip_sub_question(
            sub_q, state, idx, orch._config,
        )
    orch._should_skip_sub_question = _should_skip_sub_question

    def _detect_contradictions(state, idx):
        from ghost_investigator.contradiction import (
            detect_contradictions,
        )
        detect_contradictions(
            state, idx,
            arbiter_module=orch._detect_contradiction_module,
            config=orch._config,
            audit_logger=orch._audit,
        )
    orch._detect_contradictions = _detect_contradictions

    def _maybe_summarise_iteration(state):
        from ghost_investigator.graph.iteration import (
            maybe_summarise_iteration,
        )
        maybe_summarise_iteration(
            state,
            investigator=orch._investigator,
            config=orch._config,
            audit_logger=orch._audit,
        )
    orch._maybe_summarise_iteration = _maybe_summarise_iteration

    def _blocking_anomalies(state):
        from ghost_investigator.contradiction import (
            blocking_anomalies,
        )
        return blocking_anomalies(state, orch._config)
    orch._blocking_anomalies = _blocking_anomalies

    return orch, agents, sketch


_FACTORY_MODULE_RENAME = {
    '_correlate_module': 'correlate_findings',
    '_detect_contradiction_module': 'detect_contradiction',
    '_should_ask_human_module': 'should_ask_human',
    '_evaluate_hypothesis_module': 'evaluate_hypothesis',
}


def wire_scenario(
    agents: dict,
    factory_or_orchestrator: Any,
    scenario: E2EScenario,
) -> None:
    """Replace DSPy modules on agents + factory (or orchestrator stub) with fakes.

    Only modules whose scenario field is populated are replaced;
    missing responses leave the real module in place so that
    unexpected invocations surface as test failures rather than being
    silently absorbed.

    Step 6b accepts either a ``ModuleFactory`` (preferred — E2E
    path) or the legacy ``SimpleNamespace`` orchestrator stub.
    Attributes like ``_correlate_module`` are translated to
    their unprefixed factory counterparts (``correlate_findings``)
    when wiring onto a factory.

    Args:
        agents: Agent registry keyed by short name.
        factory_or_orchestrator: ``ModuleFactory`` instance for
            E2E runs, or the SimpleNamespace orchestrator stub.
        scenario: Canned response data.
    """
    targets: dict[str, Any] = dict(agents)
    targets['orchestrator'] = factory_or_orchestrator
    # Detect whether ``factory_or_orchestrator`` is the factory by
    # checking for one of its canonical (unprefixed) attribute
    # names; orchestrator stubs use the ``_foo_module`` form.
    is_factory = hasattr(
        factory_or_orchestrator, 'correlate_findings',
    ) and not hasattr(
        factory_or_orchestrator, '_correlate_module',
    )
    for target_name, attr, scenario_field in _MODULE_WIRE_MAP:
        target = targets.get(target_name)
        if target is None:
            continue
        responses = getattr(scenario, scenario_field)
        if responses is None:
            continue
        if not isinstance(responses, list):
            responses = [responses]
        if not responses:
            continue
        fake = FakeDSPyModule(responses)
        if target_name == 'orchestrator' and is_factory:
            # ``ModuleFactory`` exposes module properties backed by
            # a ``_cache`` dict; seed the cache with the fake so the
            # property short-circuits without trying to set an
            # unsettable property.
            cache_name = _FACTORY_MODULE_RENAME.get(attr)
            if cache_name is None:
                continue
            target._cache[cache_name] = fake
            continue
        if not hasattr(target, attr):
            continue
        setattr(target, attr, fake)

    # The verifier runs after the investigation loop and would
    # otherwise hit the real LLM. Stub it with a passing no-op
    # when present. Tests that exercise the real verifier inject
    # their own.
    from ghost_investigator.sigs.verification import (
        VerificationOutcome,
    )
    verifier_stub = mock.MagicMock()
    verifier_stub.verify_findings.return_value = VerificationOutcome(
        round_number=0,
        verifications=[],
        passed=True,
        unresolved=[],
    )
    if hasattr(factory_or_orchestrator, '_verifier'):
        factory_or_orchestrator._verifier = verifier_stub
    if 'verifier' in agents:
        agents['verifier'] = verifier_stub


def _make_finding(
    sub_question: str = 'Did X happen?',
    status: Any = None,
    confidence: float = 0.9,
    evidence_summary: str = 'evidence text',
    confidence_explanation: str = 'ok',
    evidence_refs: list | None = None,
    attempted_queries: list[str] | None = None,
    data_gap_notes: str = '',
):
    """Construct a SubQuestionFinding for tests with sane defaults.

    The defaults produce a high-confidence ANSWERED finding with
    one evidence ref. Callers override only the fields the test
    cares about. Lazy-imports the signatures module so importing
    ``conftest`` doesn't require the full project graph.
    """
    from ghost_investigator.sigs.common_models import (
        EvidenceRef,
        FindingStatus,
    )
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )
    if status is None:
        status = FindingStatus.ANSWERED
    if evidence_refs is None:
        evidence_refs = [EvidenceRef(
            view_name='view-1',
            tag='tag-1',
            event_count=5,
            query_description='example query',
        )]
    return SubQuestionFinding(
        sub_question=sub_question,
        status=status,
        evidence_summary=evidence_summary,
        confidence=confidence,
        confidence_explanation=confidence_explanation,
        evidence_refs=evidence_refs,
        attempted_queries=attempted_queries or [],
        data_gap_notes=data_gap_notes,
    )


# ---------------------------------------------------------------------
# Active query dialect.
# ---------------------------------------------------------------------

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _fresh_active_dialect():
    """Each test starts on the default dialect.

    ``make_tools`` activates its backend's dialect for the rest of the
    context; without this, one test's backend would decide how the
    next test's code-built queries compile.
    """
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.backends import registry
    # pylint: disable-next=protected-access
    token = registry._ACTIVE_DIALECT.set(None)
    yield
    # pylint: disable-next=protected-access
    registry._ACTIVE_DIALECT.reset(token)


@pytest.fixture
def lucene_dialect():
    """Compile code-built queries to Lucene (OpenSearch-era tests)."""
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator import backends
    with backends.using_dialect(
            backends.registry.dialect_for('opensearch')) as dialect:
        yield dialect
