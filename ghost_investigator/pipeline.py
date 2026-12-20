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
"""Top-level pipeline for running an investigation."""

from __future__ import annotations

import atexit
import collections.abc
import datetime
import json
import logging
from pathlib import Path
import re
import shutil
import sys
from typing import TYPE_CHECKING, Literal

import dspy

from ghost_investigator.graph.state import (
    GraphState,
    InvestigationResult,
    QuickAnswerResult,
    RunContext,
)
from ghost_investigator import hints as analyst_hints
from ghost_investigator.audit import AuditLogger
from ghost_investigator.forensic_knowledge import (
    PlaybookLibrary,
    QueryTemplateLibrary,
)
from ghost_investigator.logging_config import (
    get_context as _get_log_context,
)
from ghost_investigator.backends import caching as backend_caching
from ghost_investigator.backends import registry as backend_registry

# Eagerly import every agent module so ``AgentManager`` is populated
# before ``create_default_agents`` runs (Step 6b moved this from the
# deleted ``agents/orchestrator.py``).
from ghost_investigator.agents import (  # noqa: F401
    action_agent,
    investigator_agent,
    memory_agent,
    query_expert,
    quick_answer,
    reporter,
    schema_explorer,
    sketch_context,
    verifier,
)

# Importing the ``experts`` package registers every platform
# plugin (windows, macos, linux, ...) via their ``@register``
# decorators and also registers the underlying expert agent
# classes with ``AgentManager``.
from ghost_investigator.agents import experts  # noqa: F401
from ghost_investigator.config import (
    InvestigatorConfig,
    build_lm,
    load_config,
)
from ghost_investigator.graph.state import HumanQueryFn
from ghost_investigator.logging_config import (
    investigation_scope,
)
from ghost_investigator.manager import AgentManager
from ghost_investigator.module_factory import (
    ModuleFactory,
)
from ghost_investigator.llm_cache import (
    CACHE_MODE_OFF,
    LLMResponseCache,
)
from ghost_investigator.paths import (
    last_job_path,
    new_session_cache_dir,
    resolve_persistence_path,
    user_data_dir,
)
from ghost_investigator.sigs.action import (
    RequestType,
)
from ghost_investigator.tools.pandas_tools import (
    PandasTools,
)
from ghost_investigator.sketch_tools import SketchTools

if TYPE_CHECKING:
    from ghost_investigator.agents.action_agent import (
        ActionResult,
    )

logger = logging.getLogger(
    'ghost_investigator.pipeline'
)

_NO_SAVE_PATTERNS = re.compile(
    r'(?i)\b(?:'
    r'do\s+not\s+(?:create|save|generate)\s+'
    r'(?:a\s+)?(?:story|stories|views?|saved?\s+'
    r'(?:views?|searches?))'
    r"|don'?t\s+(?:create|save|generate)\s+"
    r'(?:a\s+)?(?:story|stories|views?|saved?\s+'
    r'(?:views?|searches?))'
    r'|no\s+(?:story|stories|saved?\s+'
    r'(?:views?|searches?))'
    r')\b'
)


_SAVE_PREVIOUS_PATTERNS = re.compile(
    r'(?i)(?:create|save|generate)\s+'
    r'(?:a\s+)?(?:story|views?|saved?\s+'
    r'(?:views?|searches?))\s+'
    r'(?:from|for|of)\s+'
    r'(?:the\s+)?(?:previous|last|prior)'
)


def make_tools(
    config: InvestigatorConfig,
    sketch: object,
    cache_dir: Path | None = None,
    save_artifacts: bool = True,
) -> SketchTools:
    """The ``SketchTools`` for ``sketch``.

    ``sketch`` is a ``backends.timesketch.Sketch`` (the rewritten
    server). Objects from the legacy ``timesketch_api_client`` still
    run on the OpenSearch backend until it is removed.
    """
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.backends.timesketch.sketch import Sketch
    if isinstance(sketch, Sketch):
        backend = sketch.backend()
    else:
        # pylint: disable-next=import-outside-toplevel
        from ghost_investigator.backends.opensearch.tools import (
            TimesketchTools,
        )
        client = TimesketchTools(
            config=config, sketch=sketch, cache_dir=cache_dir,
            save_artifacts=save_artifacts,
        )
        backend = backend_registry.create('opensearch', tools=client)
    # Code-built queries (FilterExprs) compile to this backend's dialect.
    backend_registry.activate(backend.dialect)
    return SketchTools(
        backend, config, cache_dir=cache_dir,
        save_artifacts=save_artifacts,
    )


def _parse_directives(
    question: str,
) -> tuple[str, bool | None]:
    """Strip meta-directives from the user question.

    Args:
        question (str): Raw user input.

    Returns:
        Tuple of (cleaned question, save_artifacts flag).
        save_artifacts is True for explicit save, False
        for explicit no-save, or None when the user has
        not indicated a preference.
    """
    match = _NO_SAVE_PATTERNS.search(question)
    if match:
        cleaned = (
            question[:match.start()]
            + question[match.end():]
        )
        cleaned = ' '.join(cleaned.split())
        return cleaned.strip(' .,;'), False
    return question, None


def classify_request(
    question: str,
    config: InvestigatorConfig,
) -> tuple[RequestType, str, bool | None]:
    """Classify a user request and extract directives.

    Args:
        question (str): Raw user input.
        config (InvestigatorConfig): Investigator config.

    Returns:
        Tuple of (request type, cleaned question,
        save_artifacts flag). save_artifacts is True for
        explicit save, False for explicit no-save, or
        None when the user has not indicated a preference.
    """
    cleaned, save_artifacts = _parse_directives(question)

    lm = build_lm(config.default_model)
    factory = ModuleFactory(config)
    classifier = factory.classify_request
    with dspy.context(lm=lm):
        result = classifier(user_request=cleaned)

    return result.request_type, cleaned, save_artifacts


def is_save_previous_request(question: str) -> bool:
    """Check whether the user is asking to save a prior result.

    Args:
        question (str): Raw user input.

    Returns:
        True if the request asks to create a story or views
        from a previous investigation.
    """
    return bool(_SAVE_PREVIOUS_PATTERNS.search(question))


def run_investigation(
    sketch: object,
    question: str,
    config_path: str | None = None,
    config: InvestigatorConfig | None = None,
    previous_result: InvestigationResult | None = None,
    progress_callback: (
        collections.abc.Callable[[str, dict], None]
        | None
    ) = None,
    save_artifacts: bool = True,
    explain: bool = False,
    resume: bool = False,
    human_query_fn: HumanQueryFn | None = None,
    learn_enabled: bool = True,
    enable_openrelik: bool = False,
    openrelik_folder_id: int | None = None,
    case_context: object | None = None,
    hints: list[str] | None = None,
) -> InvestigationResult:
    """Run a full investigation against a Timesketch sketch.

    All communication with Timesketch goes through its REST
    API; there is no direct database access.

    Args:
        sketch (object): A configured
            ``backends.timesketch.Sketch`` (see ``sketch.connect``).
        question (str): The forensic investigation question
            to answer.
        config_path (str | None): Path to a YAML
            investigator config file.  Defaults to the
            built-in template or INVESTIGATOR_CONFIG env
            var.
        previous_result (InvestigationResult | None):
            Result from a prior investigation session.
            Schema discovery is skipped and prior findings
            inform the new decomposition when provided.
        progress_callback (Callable | None): Callable
            invoked with (event_name, data) tuples at
            major pipeline steps for real-time progress
            reporting.
        save_artifacts (bool): Whether to persist views,
            labels, stories, and attributes to
            Timesketch. Defaults to True.
        hints (list[str] | None): Analyst hints to start with. More
            can be added while the run is going (``hints`` module).

    Returns:
        InvestigationResult containing all findings and
        the compiled report.

    Raises:
        FileNotFoundError: If the config file does not
            exist.
        ValueError: If the sketch has no accessible
            timelines.
    """
    if config is None:
        config = load_config(config_path)

    cache_dir = new_session_cache_dir(
        sketch.id,
        base_dir=config.persistence.session_cache_path,
    )

    if explain:
        print(
            'Explain mode: session cache preserved at {0}'
            .format(cache_dir),
            file=sys.stderr,
            flush=True,
        )

    analyst_hints.append(cache_dir, list(hints or []))
    session_meta = {
        'sketch_id': sketch.id,
        'question': question,
        'started_at': (
            datetime.datetime.now().isoformat()
        ),
    }
    try:
        with open(
            cache_dir / 'session_info.json',
            'w',
            encoding='utf-8',
        ) as fh:
            json.dump(session_meta, fh, indent=2)
    except OSError:
        pass

    def _cleanup_cache() -> None:
        if cache_dir.exists():
            shutil.rmtree(
                cache_dir, ignore_errors=True
            )

    if not explain:
        atexit.register(_cleanup_cache)

    llm_cache = None
    if config.cache.mode != CACHE_MODE_OFF:
        cache_path = resolve_persistence_path(
            config.cache.db_path,
            'LLM_CACHE_DB',
            user_data_dir() / 'llm_cache.db',
        )
        llm_cache = LLMResponseCache(
            db_path=cache_path,
            ttl_seconds=config.cache.ttl_seconds,
        )

    try:
        factory = ModuleFactory(
            config,
            llm_cache=llm_cache,
            cache_mode=config.cache.mode,
        )
        agents = AgentManager.create_default_agents(
            config, factory=factory,
        )
        ts_tools = make_tools(
            config=config,
            sketch=sketch,
            cache_dir=cache_dir,
            save_artifacts=save_artifacts,
        )
        pd_tools = PandasTools(config=config)

        openrelik_tools = _maybe_build_openrelik_tools(
            config=config,
            enable_flag=enable_openrelik,
            cache_dir=cache_dir,
            sketch_id=sketch.id,
            folder_override=openrelik_folder_id,
            human_query_fn=human_query_fn,
        )

        # Step 5 removed the legacy ``checkpoint.json``-driven resume
        # path; resume now happens via Burr's ``SQLitePersister``, so
        # the ``resume`` flag is a no-op until that wiring lands.
        del resume  # ack the param
        resumed_state = None

        with investigation_scope():
            result = _dispatch_investigation(
                question=question,
                sketch_id=sketch.id,
                config=config,
                module_factory=factory,
                ts_tools=ts_tools,
                pd_tools=pd_tools,
                agents=agents,
                openrelik_tools=openrelik_tools,
                human_query_fn=human_query_fn,
                learn_enabled=learn_enabled,
                progress_callback=progress_callback,
                explain=explain,
                previous_result=previous_result,
                resumed_state=resumed_state,
                case_context=case_context,
            )
            # Story write is no longer the pipeline's concern --
            # the CLI dispatcher invokes ``StoryFormatter`` when
            # ``--report story`` is selected. The pipeline still
            # writes the resume-state attribute when artifacts
            # were persisted so ``--resume`` knows where to pick
            # up.
            if save_artifacts:
                _save_resume_state(ts_tools, result)
            # ``artifacts_saved`` is now set by ``StoryFormatter``
            # itself after a successful save; the pipeline only
            # initialises it to False so legacy readers (cli
            # status messages, tests) see a sane value.
            result.artifacts_saved = False
            return result
    finally:
        if not explain:
            _cleanup_cache()
            atexit.unregister(_cleanup_cache)


def _dispatch_investigation(
    *,
    question: str,
    sketch_id: str,
    config: InvestigatorConfig,
    module_factory: ModuleFactory,
    ts_tools: 'SketchTools',
    pd_tools: 'PandasTools',
    agents: dict,
    openrelik_tools: object | None = None,
    human_query_fn: HumanQueryFn | None = None,
    learn_enabled: bool = True,
    progress_callback: (
        collections.abc.Callable[[str, dict], None] | None
    ) = None,
    explain: bool = False,
    previous_result: InvestigationResult | None = None,
    resumed_state: object | None = None,
    case_context: object | None = None,
) -> InvestigationResult:
    """Build a ``RunContext`` + initial ``GraphState`` and dispatch.

    Step 6b of ``plans/graph_migration_finish_v1.md`` inlined this
    body from the deleted ``InvestigatorOrchestrator.run``. Builds
    every collaborator the graph nodes / iteration adapter need
    (agents, tools, libraries, DSPy modules, callbacks, a freshly
    built agentic sub-question runner), constructs the initial state per
    the resume hierarchy, then calls ``build_graph`` and
    ``run_with_hitl``.
    """
    from ghost_investigator.graph.build import build_graph
    from ghost_investigator.graph.hitl import run_with_hitl

    cache_dir = ts_tools.cache_dir
    if explain and cache_dir:
        audit_path = cache_dir / 'audit_log.jsonl'
        audit_logger = AuditLogger(audit_path)
        logger.info(
            'Explain mode: audit log at %s', audit_path,
        )
    else:
        audit_logger = AuditLogger()
    module_factory.set_cache_audit(audit_logger)

    def _notify(event: str, data: dict) -> None:
        if progress_callback:
            try:
                progress_callback(event, data)
            except (
                OSError, ValueError, RuntimeError, TypeError,
            ) as exception:
                logger.debug(
                    'Progress callback error: %s', exception,
                )

    log_ctx = _get_log_context()
    investigation_id = log_ctx.new_investigation()
    log_ctx.iteration = (
        resumed_state.iteration if resumed_state else 0
    )

    logger.info(
        'Starting investigation %s for sketch %s: %r',
        investigation_id, sketch_id, question,
    )

    initial_state = _build_initial_graph_state(
        question, sketch_id, previous_result, resumed_state,
        case_context=case_context,
    )
    analyst_hints.ingest(initial_state, cache_dir)

    ctx = _build_run_context(
        investigation_id=investigation_id,
        config=config,
        module_factory=module_factory,
        ts_tools=ts_tools,
        pd_tools=pd_tools,
        agents=agents,
        openrelik_tools=openrelik_tools,
        human_query_fn=human_query_fn,
        learn_enabled=learn_enabled,
        notify_fn=_notify,
        audit_logger=audit_logger,
        cache_dir=cache_dir,
    )

    db_path = (
        cache_dir / 'graph_state.db' if cache_dir else None
    )

    app = build_graph(
        'burr', ctx, initial_state, db_path=db_path,
    )
    result = run_with_hitl(app, ctx)
    if result is None:
        raise RuntimeError(
            'Graph terminated without producing an '
            'InvestigationResult.',
        )
    return result


def _build_initial_graph_state(
    question: str,
    sketch_id: str,
    previous_result: InvestigationResult | None,
    resumed_state: object | None,
    case_context: object | None = None,
) -> GraphState:
    """Construct the initial ``GraphState`` for a run.

    Resume hierarchy:
        1. ``resumed_state`` -> bridge to GraphState; mark
           ``resumed_from_checkpoint`` if schema is set.
        2. ``previous_result`` -> fresh state with its schema
           pre-populated so ``explore_schema`` short-circuits.
        3. Otherwise -> fresh state with only question/sketch_id.

    When ``case_context`` is supplied it is attached to the state
    and its IOCs seed ``entities_discovered`` so IOC pivots and
    entity follow-ups fire from the first iteration
    (analyst_methodology_v1 Step 4).
    """
    if resumed_state is not None:
        graph_state = GraphState.from_investigation_state(
            resumed_state,
        )
        if graph_state.schema is not None:
            graph_state.resumed_from_checkpoint = True
    else:
        graph_state = GraphState(
            question=question, sketch_id=sketch_id,
        )
        if (
            previous_result is not None
            and previous_result.schema is not None
        ):
            graph_state.schema = previous_result.schema

    if case_context is not None:
        graph_state.case_context = case_context
        seeds = case_context.to_entity_refs()
        if seeds:
            existing = {
                (e.entity_type, e.canonical)
                for e in graph_state.entities_discovered
            }
            for ref in seeds:
                key = (ref.entity_type, ref.canonical)
                if key not in existing:
                    existing.add(key)
                    graph_state.entities_discovered.append(ref)
    return graph_state


def _build_run_context(
    *,
    investigation_id: str,
    config: InvestigatorConfig,
    module_factory: ModuleFactory,
    ts_tools: 'SketchTools',
    pd_tools: 'PandasTools',
    agents: dict,
    openrelik_tools: object | None,
    human_query_fn: HumanQueryFn | None,
    learn_enabled: bool,
    notify_fn,
    audit_logger,
    cache_dir,
) -> RunContext:
    """Construct a ``RunContext`` exposing every collaborator the
    graph nodes / iteration adapter need.

    Step 6b of ``plans/graph_migration_finish_v1.md`` extracted
    this from ``InvestigatorOrchestrator._build_run_context``.
    """
    investigator = agents['investigator']
    query_expert = agents['query_expert']
    schema_explorer = agents['schema_explorer']
    reporter = agents['reporter']
    verifier = agents['verifier']
    memory_agent = agents.get('memory')
    sketch_context_agent = agents.get('sketch_context')

    template_library = QueryTemplateLibrary()
    playbook_library = PlaybookLibrary()

    runner = _agentic_runner(
        ts_tools, config, module_factory, template_library,
        query_expert, audit_logger, notify_fn,
    )

    ctx = RunContext(
        investigation_id=investigation_id,
        config=config,
        module_factory=module_factory,
        ts_tools=ts_tools,
        pandas_tools=pd_tools,
        investigator=investigator,
        query_expert=query_expert,
        reporter=reporter,
        verifier=verifier,
        schema_explorer=schema_explorer,
        memory_agent=memory_agent,
        sketch_context_agent=sketch_context_agent,
        notify_fn=notify_fn,
        audit_logger=audit_logger,
        human_query_fn=human_query_fn,
        learn_enabled=learn_enabled,
        cache_dir=cache_dir,
        openrelik_tools=openrelik_tools,
    )
    ctx.playbook_library = playbook_library
    ctx.search_backend = runner.backend
    # pylint: disable-next=protected-access
    ctx.tag_cited_evidence = bool(ts_tools.save_artifacts)
    ctx.template_library = template_library
    ctx.correlate_module = module_factory.correlate_findings
    ctx.detect_contradiction_module = (
        module_factory.detect_contradiction
    )
    ctx.should_ask_human_module = module_factory.should_ask_human
    ctx.evaluate_hypothesis_module = (
        module_factory.evaluate_hypothesis
    )
    ctx.sub_question_runner = runner
    return ctx


def _save_resume_state(
    ts_tools: SketchTools,
    result: InvestigationResult,
) -> None:
    """Record a summary of this run for ``--resume``.

    Written to Ghost's data folder (``paths.last_job_path``); the
    current Timesketch server has no sketch attributes to hold it.
    """
    del ts_tools  # Kept for callers; nothing is written to the sketch.
    job_record = {
        'question': result.question,
        'is_complete': (
            result.assessment.is_complete
            if result.assessment
            else False
        ),
        'confidence': (
            result.assessment.confidence
            if result.assessment
            else 0.0
        ),
        'iterations': result.iterations_used,
        'findings_count': len(result.findings),
        'finished_at': datetime.datetime.now().isoformat(),
    }
    path = last_job_path(result.sketch_id)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(job_record, indent=2), encoding='utf-8')
    except OSError as exception:
        logger.warning('Could not save the run summary to %s: %s',
                       path, exception)


def save_results_after(
    sketch: object,
    result: InvestigationResult,
    config_path: str | None = None,
) -> None:
    """Save a Timesketch Story for a previously-run investigation.

    Use this when the user initially chose not to write a
    Story (e.g. ran with ``--report markdown`` or skipped the
    post-run prompt) but later decides they want one. Builds a
    transient ``SketchTools`` and invokes the
    ``StoryFormatter`` directly so the title construction and
    save logic live in exactly one place.
    """
    # pylint: disable=import-outside-toplevel
    from ghost_investigator.cli.formatters.story import (
        StoryFormatter,
    )

    config = load_config(config_path)
    ts_tools = make_tools(
        config=config,
        sketch=sketch,
        save_artifacts=True,
    )
    StoryFormatter().render(
        result, sketch=sketch, ts_tools=ts_tools,
    )
    _save_resume_state(ts_tools, result)


def run_action(
    sketch: object,
    command: str,
    config_path: str | None = None,
    config: InvestigatorConfig | None = None,
) -> 'ActionResult':
    """Execute a direct action command on a sketch.

    Args:
        sketch (object): Timesketch Sketch instance.
        command (str): The action command to execute.
        config_path (str | None): Optional config path.

    Returns:
        ActionResult with execution details.
    """
    from ghost_investigator.agents.action_agent import (
        ActionAgent,
        ActionResult,
    )
    from ghost_investigator.agents.schema_explorer import (
        SchemaExplorerAgent,
    )

    if config is None:
        config = load_config(config_path)
    factory = ModuleFactory(config)
    ts_tools = make_tools(
        config=config,
        sketch=sketch,
        save_artifacts=True,
    )
    schema_agent = SchemaExplorerAgent(config, factory=factory)
    field_stats = ts_tools.discover_fields()
    schema = schema_agent.explore(field_stats, command)

    action_agent = ActionAgent(config, factory=factory)
    return action_agent.plan_and_execute(
        command=command,
        schema=schema,
        tools=ts_tools,
    )


def run_quick_answer(
    sketch: object,
    question: str,
    config_path: str | None = None,
    config: InvestigatorConfig | None = None,
    save_artifacts: bool = False,
    human_query_fn: HumanQueryFn | None = None,
    explain: bool = False,
) -> QuickAnswerResult:
    """Answer a single factual question without the full investigation loop.

    Composes existing primitives — schema exploration, sketch
    context recall, memory recall, query crafting, query
    execution, local summarisation, answer synthesis — under the
    hard budget of <= 2 LLM calls (craft + synthesise) and <= 1
    Timesketch query. No checkpoint, no atexit cleanup, no story,
    no labels (unless ``save_artifacts=True`` opts in to one
    saved view).

    Args:
        sketch (object): Timesketch Sketch instance.
        question (str): The factual question to answer.
        config_path (str | None): Optional config path.
        config (InvestigatorConfig | None): Pre-loaded config.
        save_artifacts (bool): When True, persist a saved view for
            the underlying query. Defaults to False (ephemeral).
        human_query_fn: Optional HITL callback. Unused by the quick
            path today but reserved for future escalation prompts.

    Returns:
        QuickAnswerResult with the synthesised answer, confidence,
        evidence refs, and escalation recommendation.
    """
    del human_query_fn  # Reserved; quick path does not prompt.

    from ghost_investigator.agents.memory_agent import (
        MemoryAgent,
    )
    from ghost_investigator.agents.query_expert import (
        QueryExpertAgent,
    )
    from ghost_investigator.agents.quick_answer import (
        QuickAnswerAgent,
    )
    from ghost_investigator.agents.schema_explorer import (
        SchemaExplorerAgent,
    )
    from ghost_investigator.agents.sketch_context import (
        SketchContextAgent,
    )
    from ghost_investigator.tools.pandas_tools import (
        PandasTools,
    )

    if config is None:
        config = load_config(config_path)

    audit_logger: object = AuditLogger()
    if explain:
        cache_dir = new_session_cache_dir(
            sketch.id,
            base_dir=config.persistence.session_cache_path,
        )
        print(
            'Explain mode: session cache preserved at {0}'
            .format(cache_dir),
            file=sys.stderr,
            flush=True,
        )
        audit_logger = AuditLogger(
            cache_dir / 'audit_log.jsonl',
        )

    factory = ModuleFactory(config)
    ts_tools = make_tools(
        config=config,
        sketch=sketch,
        save_artifacts=save_artifacts,
    )
    pd_tools = PandasTools(config=config)

    schema_agent = SchemaExplorerAgent(config, factory=factory)
    field_stats = ts_tools.discover_fields()
    schema = schema_agent.explore(field_stats, question)

    sketch_context_agent = SketchContextAgent(
        config, factory=factory,
    )
    memory_agent = MemoryAgent(config, factory=factory)
    query_expert_agent = QueryExpertAgent(
        config, factory=factory,
    )
    quick_agent = QuickAnswerAgent(config, factory=factory)

    return quick_agent.answer(
        question=question,
        schema=schema,
        ts_tools=ts_tools,
        pd_tools=pd_tools,
        query_expert=query_expert_agent,
        sketch_id=sketch.id,
        sketch_context=sketch_context_agent,
        memory=memory_agent,
        save_artifacts=save_artifacts,
        audit_logger=audit_logger,
    )


def run_request(
    sketch: object,
    question: str,
    config_path: str | None = None,
    previous_result: InvestigationResult | None = None,
    progress_callback: (
        collections.abc.Callable[[str, dict], None]
        | None
    ) = None,
    save_artifacts: bool | None = None,
    explain: bool = False,
    resume: bool = False,
    human_query_fn: HumanQueryFn | None = None,
    learn_enabled: bool = True,
    force_path: Literal['quick', 'full'] | None = None,
    enable_openrelik: bool = False,
    openrelik_folder_id: int | None = None,
    case_context: object | None = None,
    hints: list[str] | None = None,
) -> 'InvestigationResult | ActionResult | QuickAnswerResult':
    """Route a user request to the appropriate handler.

    Classifies the request as an investigation, action, or
    quick-answer command, strips meta-directives (e.g. 'no
    story'), and delegates to the appropriate execution path.

    Args:
        sketch (object): Timesketch Sketch instance.
        question (str): Raw user input.
        config_path (str | None): Optional config path.
        previous_result (InvestigationResult | None):
            Prior result for follow-up context.
        progress_callback (Callable | None): Optional
            progress reporting callable.
        save_artifacts (bool | None): Override for the
            save-artifacts flag. When None the flag is
            determined from the user request text.
        force_path: When set to 'quick' or 'full', bypasses
            ClassifyRequest and routes to the corresponding
            handler. 'quick' forces run_quick_answer(); 'full'
            forces run_investigation().  ACTION routing is
            never overridable this way -- explicit action
            commands stay LLM-classified.

    Returns:
        InvestigationResult, ActionResult, or QuickAnswerResult
        depending on the routed path.
    """
    config = load_config(config_path)

    if force_path is not None:
        cleaned, parsed_save = _parse_directives(question)
        request_type = (
            RequestType.QUICK_ANSWER
            if force_path == 'quick'
            else RequestType.INVESTIGATION
        )
    else:
        request_type, cleaned, parsed_save = (
            classify_request(question, config)
        )

    if save_artifacts is None:
        save_artifacts = parsed_save

    if request_type == RequestType.ACTION:
        return run_action(
            sketch, cleaned, config=config,
        )

    if request_type == RequestType.QUICK_ANSWER:
        return run_quick_answer(
            sketch,
            cleaned,
            config=config,
            save_artifacts=bool(save_artifacts),
            human_query_fn=human_query_fn,
            explain=explain,
        )

    effective_save = (
        save_artifacts if save_artifacts is not None
        else True
    )
    return run_investigation(
        sketch,
        cleaned,
        config=config,
        previous_result=previous_result,
        progress_callback=progress_callback,
        save_artifacts=effective_save,
        explain=explain,
        resume=resume,
        human_query_fn=human_query_fn,
        learn_enabled=learn_enabled,
        enable_openrelik=enable_openrelik,
        openrelik_folder_id=openrelik_folder_id,
        case_context=case_context,
        hints=hints,
    )


def _resolve_openrelik_folder_id(
    *,
    cfg,
    sketch_id: str | None,
    folder_override: int | None,
    human_query_fn: HumanQueryFn | None,
) -> int | None:
    """Resolve which OpenRelik folder this sketch maps to.

    Three-tier resolution, returning the first hit:

    1. ``folder_override`` (the CLI ``--openrelik-folder-id``
       value). Takes precedence so the operator can override the
       YAML mapping for a one-off run.
    2. ``cfg.folders[sketch_id]`` -- a durable per-sketch mapping
       baked into the config file.
    3. HITL prompt via ``human_query_fn`` when interactive. The
       prompt asks the analyst for an integer folder id;
       responses that don't parse as an integer (including empty
       responses) downgrade to ``None``.

    Returns ``None`` when no folder resolves. The caller treats
    that as "OpenRelik disabled for this run" with a clear stderr
    warning rather than crashing -- the investigation completes
    without file retrieval.
    """
    if folder_override is not None:
        return int(folder_override)
    if sketch_id is not None and cfg.folders:
        # Keys are sketch ids as text; tolerate ints from code.
        folders = {str(k): v for k, v in cfg.folders.items()}
        if str(sketch_id) in folders:
            return int(folders[str(sketch_id)])
    if human_query_fn is None:
        return None
    situation = (
        'OpenRelik is enabled but no folder id is mapped to '
        'sketch {0}. Reply with the integer id of the '
        'OpenRelik folder holding this sketch\'s artefacts '
        '(run `openrelik folder list` to see options), or '
        'press Enter to skip OpenRelik for this run.'.format(
            sketch_id,
        )
    )
    try:
        response = human_query_fn(situation, None)
    except Exception:  # noqa: BLE001 -- non-fatal prompt
        return None
    if response is None:
        return None
    response = str(response).strip()
    if not response:
        return None
    try:
        return int(response)
    except ValueError:
        print(
            'WARNING: OpenRelik folder response {0!r} is not '
            'an integer; skipping OpenRelik for this run.'
            .format(response),
            file=sys.stderr, flush=True,
        )
        return None


def _maybe_build_openrelik_tools(
    *,
    config: InvestigatorConfig,
    enable_flag: bool,
    cache_dir,
    sketch_id: str | None = None,
    folder_override: int | None = None,
    human_query_fn: HumanQueryFn | None = None,
):
    """Construct ``RealOpenRelikTools`` when openrelik is opted in.

    Effective enabled = ``enable_flag`` (CLI ``--enable-openrelik``)
    OR ``config.openrelik.enabled`` (YAML opt-in). When effectively
    disabled, returns ``None`` and the graph short-circuits all
    OpenRelik nodes.

    Folder resolution (Phase 1 of openrelik_wiring_fixes_v2.md):
    OpenRelik stores artefact files under server-side *folders*.
    Submissions need a folder id. Resolution order:

      1. ``folder_override`` (CLI ``--openrelik-folder-id``).
      2. ``config.openrelik.folders[sketch_id]`` mapping.
      3. ``human_query_fn`` HITL prompt at startup.

    When effectively enabled but construction or auth verification
    fails (binary missing, no active server, server_url mismatch),
    logs WARNING and returns ``None`` -- the investigation
    proceeds without OpenRelik rather than crashing. The operator
    sees the warning in logs and can fix their CLI auth state then
    re-run. Same downgrade applies when no folder can be resolved.
    """
    effective_enabled = bool(
        enable_flag or config.openrelik.enabled,
    )
    if not effective_enabled:
        return None
    # Lazy: avoid pulling subprocess + spec when openrelik is off.
    from ghost_investigator.tools.openrelik_tools import (
        OpenRelikAuthError,
        RealOpenRelikTools,
    )
    cfg = config.openrelik
    folder_id = _resolve_openrelik_folder_id(
        cfg=cfg,
        sketch_id=sketch_id,
        folder_override=folder_override,
        human_query_fn=human_query_fn,
    )
    if folder_id is None:
        print(
            'WARNING: OpenRelik is enabled but no folder id '
            'could be resolved for this sketch. Pass '
            '--openrelik-folder-id, set openrelik.folders in '
            'your config, or run interactively to be prompted. '
            'The investigation will proceed WITHOUT file '
            'retrieval.',
            file=sys.stderr, flush=True,
        )
        return None
    try:
        tools = RealOpenRelikTools(
            cli_path=cfg.cli_path,
            server_url=cfg.server_url,
            cache_dir=cache_dir,
            api_token_env_var=cfg.api_token_env_var,
            folder_id=folder_id,
            templates=dict(cfg.templates),
        )
        tools.verify_auth()
        print(
            'OpenRelik enabled and authenticated; '
            'file retrieval available (folder id {0:d}).'
            .format(folder_id),
            file=sys.stderr, flush=True,
        )
        return tools
    except OpenRelikAuthError as exc:
        print(
            'WARNING: OpenRelik is enabled in config but the '
            'CLI auth check failed: {0!s}. The investigation '
            'will proceed WITHOUT file retrieval. Run '
            '`openrelik auth login` and retry, or set '
            '`openrelik.enabled: false` in your config to '
            'suppress this warning.'.format(exc),
            file=sys.stderr, flush=True,
        )
        logger.warning(
            'OpenRelik auth check failed: %s', exc,
        )
        return None
    except Exception as exc:  # noqa: BLE001 -- non-fatal opt-in
        print(
            'WARNING: OpenRelik is enabled but construction '
            'failed: {0!r}. The investigation will proceed '
            'WITHOUT file retrieval. Check that the openrelik '
            'CLI is installed and on PATH (or set '
            '`openrelik.cli_path` explicitly).'.format(exc),
            file=sys.stderr, flush=True,
        )
        logger.warning(
            'OpenRelik construction failed: %r', exc,
        )
        return None


def _agentic_runner(
    ts_tools, config, module_factory, template_library, query_expert,
    audit_logger, notify_fn,
):
    """The Step 6 tool-using sub-question runner over the backend."""
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.agentic.worker import (
        AgenticSubQuestionRunner,
    )
    backend = backend_caching.DedupingBackend(ts_tools.backend)
    return AgenticSubQuestionRunner(
        backend=backend,
        config=config,
        template_library=template_library,
        evaluate_hypothesis_module=module_factory.evaluate_hypothesis,
        audit_logger=audit_logger,
        notify_fn=notify_fn,
        fields_builder=query_expert.build_fields_json,
    )
