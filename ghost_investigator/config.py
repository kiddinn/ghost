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
"""Configuration loading and DSPy LM factory."""

import dataclasses
import logging
import os
from pathlib import Path

import dspy
import yaml

from ghost_investigator import model_fallback
from ghost_investigator import model_traits
from ghost_investigator import usage

logger = logging.getLogger(
    'ghost_investigator.config'
)

_DEFAULT_CONFIG_PATH = (
    Path(__file__).parent / 'investigator_config.yaml'
)

_PROVIDER_PREFIX_MAP = {
    'openai': 'openai',
    'anthropic': 'anthropic',
    'google': 'gemini',
    'ollama': 'ollama_chat',
    'openai_compatible': 'openai',
}


@dataclasses.dataclass
class ModelConfig:
    """Configuration for a single LLM model."""

    provider: str
    model: str
    api_key_env: str | None = None
    api_base: str | None = None
    # None omits the parameter. Current reasoning models reject
    # sampling parameters; build_lm drops them for those models.
    temperature: float | None = None
    # None lets the provider pick (the model's output ceiling on
    # current models). Output is billed by use, not by this cap.
    max_tokens: int | None = None
    # One of model_traits.REASONING_EFFORTS; None is the provider
    # default.
    reasoning_effort: str | None = None
    # DSPy's response cache. Off so identical prompts in separate
    # runs are answered fresh.
    cache: bool = False
    # Models tried in order when this one's provider fails (bad
    # credentials, no credit, rate limits, outages). Empty: no
    # fallback. See ``model_fallback``.
    fallback_models: list['ModelConfig'] = dataclasses.field(
        default_factory=list)


@dataclasses.dataclass
class InvestigationConfig:
    """Behavioural settings for the investigation loop."""

    max_iterations: int = 8
    # Hard cap on total sub-question queries across all
    # iterations and verifier remediation rounds. Acts as a
    # last-resort circuit breaker when the soft stops
    # (assessor, stagnation detector, terminal-findings
    # override) fail to converge. Default sized for an 8x6
    # main loop plus headroom for remediation.
    max_total_queries: int = 80
    # Optional LLM spend caps (0 = off). When hit, the loop stops
    # and the investigation goes straight to reporting.
    max_total_tokens: int = 0
    max_cost_usd: float = 0.0
    # Queries with more hits than this are saved as views but their
    # events are not tagged as evidence (0 = no cap).
    max_tagged_events_per_query: int = 20
    sample_size: int = 10
    max_sub_questions: int = 6
    max_followup_questions: int = 3
    completeness_confidence_threshold: float = 0.7
    min_evidence_length_for_context: int = 80
    schema_top_values: int = 10
    schema_max_fields: int = 50
    hitl_timeout_seconds: int = 120
    skip_keyword_overlap: float = 0.5
    dedup_threshold_high: float = 0.6
    fast_path_threshold: int = 100
    max_findings_for_llm: int = 24
    max_entities_for_followup: int = 25
    event_batch_size: int = 500
    results_limit: int = 10_000
    search_depth: int = 4
    api_retry_backoff_base: float = 1.0
    api_max_retries: int = 3
    retrieval_enabled: bool = True
    retrieval_top_k: int = 24
    summarise_after_iteration: int = 3
    # Agentic worker caps, per sub-question.
    worker_max_turns: int = 12
    worker_max_queries: int = 10
    worker_max_tokens: int = 150_000
    worker_rows_per_search: int = 15
    # Max sub-question workers run concurrently within a priority
    # tier (1 = strictly sequential).
    worker_max_parallel: int = 4
    # Outer orchestrator: 'planner' (Lead Investigator ReAct loop +
    # parallel workers) or 'graph' (legacy Burr state machine).
    orchestrator_mode: str = 'planner'


@dataclasses.dataclass
class ContradictionConfig:
    """Knobs for cross-iteration contradiction detection."""

    enable_entity_state_disjoint: bool = True
    enable_event_count_conflict: bool = True
    enable_tactic_mutex: bool = True
    max_arbiter_calls_per_iteration: int = 3
    max_resolution_iterations: int = 1


@dataclasses.dataclass
class AntiForensicsConfig:
    """Knobs for the anti-forensics one-shot scanner (Step 10).

    The scanner runs once per investigation, before the main loop.
    Each detector is independently toggleable so an operator can
    silence a noisy detector without disabling the rest. Numeric
    thresholds err on the conservative side — a missed signal
    silently allows a NEGATIVE finding through, but a false signal
    inflates every NEGATIVE finding's caveats.
    """

    enable_log_cleared: bool = True
    enable_log_service_interrupted: bool = True
    enable_temporal_cliff: bool = True
    enable_parser_errors: bool = True
    enable_browser_private_mode: bool = True
    enable_timestamp_anomalies: bool = True
    log_cleared_lookback_hours: int = 24
    temporal_cliff_hours: int = 24
    parser_error_min_per_source: int = 5
    max_signals_per_kind: int = 50
    gate_mode: str = 'caveat'
    continuous_sources: list[str] = dataclasses.field(
        default_factory=lambda: [
            'windows:evtx:record',
            'syslog:line',
        ],
    )


@dataclasses.dataclass
class VerifierConfig:
    """Knobs for the verifier agent and remediation loop.

    The verifier runs between investigation completion and
    report compilation. For each finding it returns one of
    ``GROUNDED`` / ``UNSUPPORTED`` / ``CONTRADICTED``. When a
    round ends with non-grounded verdicts the orchestrator may
    rerun the flagged sub-questions up to
    ``max_remediation_rounds`` times before giving up and
    demoting unresolved findings to the inconclusive tier.

    ``hitl_on_failure`` gates the post_verification analyst
    prompt independently of the global HITL flag, so service
    mode that has a callback wired can still skip this
    specific decision.

    Confidence caps applied during demotion are intentionally
    not exposed here -- they are coupled to ``finding_tier()``
    in ``signatures.helpers`` and changing them without
    changing the tier function would silently break the
    inconclusive-tier routing.
    """

    enabled: bool = True
    max_remediation_rounds: int = 1
    hitl_on_failure: bool = True

    def __post_init__(self) -> None:
        if not 0 <= self.max_remediation_rounds <= 2:
            raise ValueError(
                'verifier.max_remediation_rounds must be '
                'in [0, 2], got {0!r}.'.format(
                    self.max_remediation_rounds,
                ),
            )


@dataclasses.dataclass
class CacheConfig:
    """Settings for the wire-level LLM response cache.

    The cache is content-addressed (sha256 of signature
    qualname + canonical kwargs + LM fingerprint) and stored
    in SQLite.

    Modes:
      ``off``       - cache is bypassed (default).
      ``read``      - read hits; write nothing on miss.
      ``readwrite`` - read hits and write on miss.
    """

    mode: str = 'off'
    ttl_seconds: int = 7 * 24 * 3600
    db_path: Path | None = None


@dataclasses.dataclass
class PersistenceConfig:
    """Filesystem locations for persistent state.

    Each field is an optional override for a path that the tool
    would otherwise compute from ``user_data_dir()``. ``None``
    means "fall back to the env-var override or the platform
    default" — see ``resolve_persistence_path`` in ``paths.py``
    for the precedence rule (config > env > default).
    """

    memory_db_path: Path | None = None
    sketch_context_db_path: Path | None = None
    session_cache_path: Path | None = None


@dataclasses.dataclass
class OpenRelikConfig:
    """Knobs for the OpenRelik graph integration (Steps 10b/10c/11).

    Defaults aim for a conservative interactive experience:

    - ``enabled=False`` -- opt in via config or
      ``--enable-openrelik`` at the CLI. When False the build
      factory leaves ``RunContext.openrelik_tools=None`` and the
      graph short-circuits every OpenRelik node (10a discover
      doesn't run; 10b assess never fires; 10c dispatch hooks
      no-op).
    - ``cli_path`` -- defaults to the constant in
      :mod:`openrelik_cli_spec`; override here for non-Homebrew
      installs.
    - ``server_url`` -- when set, the auth check at construction
      requires the active CLI server to match. Catches the case
      where the operator's CLI got pointed at a different server
      between investigations.
    - ``api_token_env_var`` -- forwarded to the CLI subprocess so
      it can pick up a token from a non-default env var (the CLI
      itself reads its own auth file by default; this is for
      headless CI scenarios).
    - ``max_polls=3`` and ``poll_interval_s=60`` -- bound the 10b
      data-sufficiency poll loop (~3 minutes per batch) before
      forcing TIMED_OUT.
    - ``max_gather_minutes=15`` -- absolute ceiling on a single
      synchronous worker invocation; passed to the CLI subprocess
      as the ``timeout_s`` argument when the more specific
      ``inline_timeout_s`` doesn't apply (i.e., 10b collection
      submissions).
    - ``inline_timeout_s=60`` -- caps how long the runner blocks on
      cheap/medium retrieval+analysis dispatch (10c).
    - ``gate_inline=False`` -- cheap/medium analyses skip HITL by
      default (per the 10c design decision); set True for skittish
      operators who want to gate every OpenRelik call.
    - ``deferred_final_pass_timeout_s=300`` -- when the iteration
      cap hits with deferred analyses outstanding, the final
      HITL #5a prompt defaults to ``cancel-all`` after this many
      seconds with no analyst response (10c).
    """

    enabled: bool = False
    cli_path: str | None = None
    server_url: str | None = None
    api_token_env_var: str | None = None
    max_polls: int = 3
    poll_interval_s: int = 60
    max_gather_minutes: int = 15
    inline_timeout_s: int = 60
    gate_inline: bool = False
    deferred_final_pass_timeout_s: int = 300
    # Per-sketch folder mapping. OpenRelik organises files into
    # folders (server-side artefact containers); a Timesketch
    # ``sketch_id`` typically corresponds to one OpenRelik folder.
    # Populate this map to skip the HITL folder-resolution prompt
    # at investigation start. Example::
    #     openrelik:
    #       folders:
    #         AB12CD34EF: 1   # Timesketch sketch -> OpenRelik folder 1
    #         XY98ZW76VU: 7
    folders: dict[str, int] = dataclasses.field(
        default_factory=dict,
    )
    # Worker → template_id mapping. ``workflow create`` requires
    # a template id pointing at a pre-existing server-side spec;
    # we can't derive it from the worker name alone. Operator
    # creates templates in the OpenRelik UI, then maps each
    # worker queue name to its template id here. Example::
    #     openrelik:
    #       templates:
    #         openrelik-worker-plaso: 3        # log2timeline, psort
    #         openrelik-worker-extraction: 4   # image_export
    # Looked up by ``worker_short_name`` (the queue name).
    # Submissions for unmapped workers surface a clear error.
    templates: dict[str, int] = dataclasses.field(
        default_factory=dict,
    )
    # v4 Phase 9.8 -- Cost-class budgeting for the Phase 8
    # ``ExtractFromArtefact`` LLM-authored extraction step plus
    # local plugin invocations. Defaults are generous; tighten if a
    # live investigation surfaces runaway behaviour. Counters live
    # on ``GraphState`` and are checked in
    # ``graph.openrelik_dispatch._run_artefact_extraction``.
    #
    # ``max_extraction_calls_per_investigation``: cap on the total
    # number of ``ExtractFromArtefact`` LLM calls + plugin
    # invocations across a single investigation. With multi-pass
    # retry (Phase 9.2) each artefact can spend up to 2 LLM calls
    # and 2 plugin runs, so the default 32 covers up to 16
    # artefacts per investigation -- well above any observed run.
    # Returns '' + WARNING when exhausted; investigation continues.
    max_extraction_calls_per_investigation: int = 32
    # ``max_extraction_total_seconds``: wall-clock cap on extraction
    # work for a single investigation. Each plugin's local
    # execution is bounded by the 4 MiB read cap (sub-second on
    # typical artefacts) but the LLM calls can stall.
    max_extraction_total_seconds: int = 300


@dataclasses.dataclass
class TimesketchConfig:
    """How to reach the Timesketch server.

    The API key is never read from the config file: it comes from the
    ``TIMESKETCH_API_KEY`` environment variable (or ``--api-key``), so
    it does not end up in a file that gets shared.

    - ``server_url`` -- API server, e.g. ``https://ts.example.com``.
      ``--server`` and ``TIMESKETCH_SERVER_URL`` take precedence.
    - ``ui_url`` -- web UI base for evidence links, when it differs
      from the API server.
    - ``verify_tls`` -- ``false`` to skip TLS verification, or a path
      to a CA bundle.
    """

    server_url: str | None = None
    ui_url: str | None = None
    verify_tls: bool | str = True


@dataclasses.dataclass
class InvestigatorConfig:
    """Top-level investigator configuration."""

    default_model: ModelConfig
    investigation: InvestigationConfig
    agent_models: dict = dataclasses.field(
        default_factory=dict
    )
    contradictions: ContradictionConfig = dataclasses.field(
        default_factory=ContradictionConfig,
    )
    anti_forensics: AntiForensicsConfig = dataclasses.field(
        default_factory=AntiForensicsConfig,
    )
    verifier: VerifierConfig = dataclasses.field(
        default_factory=VerifierConfig,
    )
    persistence: PersistenceConfig = dataclasses.field(
        default_factory=PersistenceConfig,
    )
    cache: CacheConfig = dataclasses.field(
        default_factory=CacheConfig,
    )
    openrelik: OpenRelikConfig = dataclasses.field(
        default_factory=OpenRelikConfig,
    )
    timesketch: TimesketchConfig = dataclasses.field(
        default_factory=TimesketchConfig,
    )


def _parse_model_config(data: dict) -> ModelConfig:
    """Parse a raw dict into a ModelConfig.

    Raises:
        ValueError: On an unknown ``reasoning_effort``.
    """
    temperature = data.get('temperature')
    max_tokens = data.get('max_tokens')
    effort = data.get('reasoning_effort')
    if effort is not None:
        effort = str(effort).lower()
        if effort not in model_traits.REASONING_EFFORTS:
            raise ValueError(
                'Unknown reasoning_effort {0!r}. Valid values: '
                '{1!s}'.format(effort, list(model_traits.REASONING_EFFORTS))
            )
    return ModelConfig(
        provider=data['provider'],
        model=data['model'],
        api_key_env=data.get('api_key_env'),
        api_base=data.get('api_base'),
        temperature=(
            float(temperature) if temperature is not None else None
        ),
        max_tokens=int(max_tokens) if max_tokens is not None else None,
        reasoning_effort=effort,
        cache=bool(data.get('cache', False)),
        fallback_models=[
            _parse_model_config(entry)
            for entry in data.get('fallback_models') or []
        ],
    )


def load_config(
    path: str | None = None,
) -> InvestigatorConfig:
    """Load investigator configuration from a YAML file.

    Resolution order:
      1. Explicit ``path`` argument.
      2. ``INVESTIGATOR_CONFIG`` environment variable.
      3. Built-in default template shipped with the package.

    Args:
        path (str | None): Filesystem path to a YAML config
            file.

    Returns:
        Populated InvestigatorConfig instance.

    Raises:
        FileNotFoundError: If the resolved config file does
            not exist.
        yaml.YAMLError: If the config file cannot be parsed.
        KeyError: If required config keys are missing.
    """
    config_path = Path(
        path
        or os.environ.get(
            'INVESTIGATOR_CONFIG',
            str(_DEFAULT_CONFIG_PATH),
        )
    )

    with open(config_path) as fh:
        raw = yaml.safe_load(fh)

    default_model = _parse_model_config(
        raw['default_model']
    )

    investigation_data = raw.get('investigation', {})
    if (investigation_data or {}).get(
        'sub_question_runner', 'agentic',
    ) != 'agentic':
        logger.warning(
            'investigation.sub_question_runner=%r is no longer '
            'supported; the classic runner was removed and the '
            'agentic runner is used.',
            investigation_data['sub_question_runner'],
        )
    if investigation_data:
        known_fields = {
            f.name
            for f in dataclasses.fields(InvestigationConfig)
        }
        filtered = {
            k: v
            for k, v in investigation_data.items()
            if k in known_fields
        }
        investigation = InvestigationConfig(**filtered)
    else:
        investigation = InvestigationConfig()

    agent_models: dict[str, ModelConfig] = {}
    default_as_dict = dataclasses.asdict(default_model)
    for agent_name, agent_data in (
        raw.get('agents') or {}
    ).items():
        if agent_data:
            merged = {**default_as_dict, **agent_data}
            agent_models[agent_name] = (
                _parse_model_config(merged)
            )

    persistence_data = raw.get('persistence') or {}
    persistence = PersistenceConfig(
        memory_db_path=(
            Path(persistence_data['memory_db_path'])
            if persistence_data.get('memory_db_path')
            else None
        ),
        sketch_context_db_path=(
            Path(
                persistence_data['sketch_context_db_path']
            )
            if persistence_data.get(
                'sketch_context_db_path'
            )
            else None
        ),
        session_cache_path=(
            Path(persistence_data['session_cache_path'])
            if persistence_data.get('session_cache_path')
            else None
        ),
    )

    cache_data = raw.get('cache') or {}
    cache = CacheConfig(
        mode=str(cache_data.get('mode', 'off')),
        ttl_seconds=int(
            cache_data.get('ttl_seconds', 7 * 24 * 3600),
        ),
        db_path=(
            Path(cache_data['db_path'])
            if cache_data.get('db_path')
            else None
        ),
    )

    verifier_data = raw.get('verifier') or {}
    verifier_kwargs: dict = {}
    if 'enabled' in verifier_data:
        verifier_kwargs['enabled'] = bool(
            verifier_data['enabled'],
        )
    if 'max_remediation_rounds' in verifier_data:
        verifier_kwargs['max_remediation_rounds'] = int(
            verifier_data['max_remediation_rounds'],
        )
    if 'hitl_on_failure' in verifier_data:
        verifier_kwargs['hitl_on_failure'] = bool(
            verifier_data['hitl_on_failure'],
        )
    verifier = VerifierConfig(**verifier_kwargs)

    openrelik_data = raw.get('openrelik') or {}
    openrelik_kwargs: dict = {}
    if 'enabled' in openrelik_data:
        openrelik_kwargs['enabled'] = bool(
            openrelik_data['enabled'],
        )
    if 'cli_path' in openrelik_data:
        openrelik_kwargs['cli_path'] = (
            str(openrelik_data['cli_path'])
            if openrelik_data['cli_path'] is not None else None
        )
    if 'server_url' in openrelik_data:
        openrelik_kwargs['server_url'] = (
            str(openrelik_data['server_url'])
            if openrelik_data['server_url'] is not None else None
        )
    if 'api_token_env_var' in openrelik_data:
        openrelik_kwargs['api_token_env_var'] = (
            str(openrelik_data['api_token_env_var'])
            if openrelik_data['api_token_env_var'] is not None
            else None
        )
    if 'max_polls' in openrelik_data:
        openrelik_kwargs['max_polls'] = int(
            openrelik_data['max_polls'],
        )
    if 'poll_interval_s' in openrelik_data:
        openrelik_kwargs['poll_interval_s'] = int(
            openrelik_data['poll_interval_s'],
        )
    if 'max_gather_minutes' in openrelik_data:
        openrelik_kwargs['max_gather_minutes'] = int(
            openrelik_data['max_gather_minutes'],
        )
    if 'inline_timeout_s' in openrelik_data:
        openrelik_kwargs['inline_timeout_s'] = int(
            openrelik_data['inline_timeout_s'],
        )
    if 'gate_inline' in openrelik_data:
        openrelik_kwargs['gate_inline'] = bool(
            openrelik_data['gate_inline'],
        )
    if 'deferred_final_pass_timeout_s' in openrelik_data:
        openrelik_kwargs['deferred_final_pass_timeout_s'] = int(
            openrelik_data['deferred_final_pass_timeout_s'],
        )
    if 'folders' in openrelik_data:
        folders_raw = openrelik_data.get('folders') or {}
        if not isinstance(folders_raw, dict):
            raise ValueError(
                'openrelik.folders must be a mapping of sketch_id '
                'to folder_id (got {0!r}).'.format(
                    type(folders_raw).__name__,
                ),
            )
        openrelik_kwargs['folders'] = {
            str(k): int(v) for k, v in folders_raw.items()
        }
    if 'templates' in openrelik_data:
        templates_raw = openrelik_data.get('templates') or {}
        if not isinstance(templates_raw, dict):
            raise ValueError(
                'openrelik.templates must be a mapping of worker '
                'name to template_id (got {0!r}).'.format(
                    type(templates_raw).__name__,
                ),
            )
        openrelik_kwargs['templates'] = {
            str(k): int(v) for k, v in templates_raw.items()
        }
    openrelik = OpenRelikConfig(**openrelik_kwargs)

    timesketch_data = raw.get('timesketch') or {}
    if 'api_key' in timesketch_data:
        raise ValueError(
            'timesketch.api_key is not read from the config file; set '
            'the TIMESKETCH_API_KEY environment variable instead.')
    verify_tls = timesketch_data.get('verify_tls', True)
    timesketch = TimesketchConfig(
        server_url=timesketch_data.get('server_url') or None,
        ui_url=timesketch_data.get('ui_url') or None,
        verify_tls=(verify_tls if isinstance(verify_tls, bool)
                    else str(verify_tls)),
    )

    return InvestigatorConfig(
        default_model=default_model,
        investigation=investigation,
        agent_models=agent_models,
        verifier=verifier,
        persistence=persistence,
        cache=cache,
        openrelik=openrelik,
        timesketch=timesketch,
    )


def build_lm(model_config: ModelConfig) -> dspy.LM:
    """Construct a DSPy LM object from a ModelConfig.

    Args:
        model_config (ModelConfig): The model configuration
            to use.

    Returns:
        Configured dspy.LM instance.

    Raises:
        ValueError: If the provider is not recognised.
    """
    prefix = _PROVIDER_PREFIX_MAP.get(
        model_config.provider
    )
    if prefix is None:
        raise ValueError(
            'Unknown provider {0!r}. '
            'Valid providers: {1!s}'.format(
                model_config.provider,
                list(_PROVIDER_PREFIX_MAP),
            )
        )

    model_string = '{0:s}/{1:s}'.format(
        prefix, model_config.model
    )
    traits = model_traits.model_traits(model_config.model)
    kwargs: dict = {'cache': model_config.cache}

    if model_config.temperature is not None:
        if traits.rejects_sampling:
            logger.warning(
                'Ignoring temperature=%s for %r: the model rejects '
                'sampling parameters.',
                model_config.temperature, model_string,
            )
        else:
            kwargs['temperature'] = model_config.temperature

    max_tokens = model_config.max_tokens
    if (
        max_tokens is not None
        and traits.min_max_tokens is not None
        and max_tokens < traits.min_max_tokens
    ):
        logger.warning(
            'Raising max_tokens from %d to %d for %r (reasoning '
            'models spend output tokens on thinking).',
            max_tokens, traits.min_max_tokens, model_string,
        )
        max_tokens = traits.min_max_tokens
    if max_tokens is not None:
        kwargs['max_tokens'] = max_tokens

    if model_config.reasoning_effort is not None:
        kwargs['reasoning_effort'] = model_config.reasoning_effort

    if model_config.api_key_env:
        api_key = os.environ.get(model_config.api_key_env)
        if api_key:
            kwargs['api_key'] = api_key
        else:
            logger.warning(
                'Environment variable %r is not set. '
                'The %r/%r model may fail to '
                'authenticate.',
                model_config.api_key_env,
                model_config.provider,
                model_config.model,
            )

    if model_config.api_base:
        kwargs['api_base'] = model_config.api_base

    if model_config.fallback_models:
        return model_fallback.FallbackLM(
            model_string,
            [build_lm(f) for f in model_config.fallback_models],
            **kwargs,
        )
    return usage.UsageRecordingLM(model_string, **kwargs)


def get_agent_lm(
    config: InvestigatorConfig, agent_name: str
) -> dspy.LM:
    """Return the DSPy LM configured for a given agent.

    Falls back to the default model when no agent-specific
    override exists.

    Args:
        config (InvestigatorConfig): Top-level investigator
            configuration.
        agent_name (str): Name of the agent (e.g.
            'investigator', 'query_expert').

    Returns:
        Configured dspy.LM instance.
    """
    model_config = config.agent_models.get(
        agent_name, config.default_model
    )
    return build_lm(model_config)
