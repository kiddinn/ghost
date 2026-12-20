# Architecture

```
ghost_investigator/
├── config.py              # YAML → InvestigatorConfig; builds dspy.LM per agent
├── signatures.py          # DSPy Signatures + Pydantic output models, finding_tier()
├── forensic_knowledge.py  # _DATA_TYPE_MAP, TACTIC_TO_ARTEFACTS, QueryTemplateLibrary, TIMESKETCH_QUERY_REFERENCE
├── base_agent.py          # Abstract BaseInvestigatorAgent with _use_lm() context manager
├── manager.py             # AgentManager registry & factory (register/instantiate agents)
├── module_factory.py      # Centralized DSPy module creation; CoT only for non-reasoning models
├── model_fallback.py      # Fallback chain for model entries with fallback_models, process-wide circuit breaker
├── hints.py               # Analyst hints: hints.txt in the session dir, read at each iteration boundary
├── side_question.py       # --ask: one LLM call over the latest saved run state (read-only)
├── model_traits.py        # Per-model request shaping (sampling params, native reasoning, token floor)
├── adapters.py            # Structured-output JSON adapter: portable schema + bound repair
├── usage.py               # Per-call token/cost/latency accounting, tagged by graph node + signature
├── untrusted.py           # Untrusted-content boundary: per-line marking + prompt clause (see threat_model.md)
├── llm_calls.py           # Opt-in JSONL capture of every LLM call (--record-llm-calls; on in evals)
├── evidence.py            # Cited evidence model: EvidenceLine, RefLedger, settle_basis (see design_decisions.md)
├── lineage.py             # Follow-up lineage: (intent, entities) dedup and finding chains
├── ioc_pivots.py          # Searches discovered IOCs in other sources after a strong finding
├── learning.py            # Records outcomes and profiles in forensic memory after a run
├── agentic/               # Sub-question runner: tool-using worker with cited findings
│   ├── toolbox.py         #   Worker tools over the SearchBackend: search, aggregate, field_stats, fetch_events, coverage, recall_templates, record_finding, note_lead
│   └── worker.py          #   dspy.ReAct worker (native tool calling), finding merge, hypothesis resolution
├── pipeline.py            # run_investigation() — top-level programmatic entry point
├── cli/                   # ghost CLI (click)
│   ├── main.py            # Click entry point, --report dispatch + deprecation aliases
│   ├── runner.py          # Single-question dispatch, _dispatch_formats() loop
│   ├── interactive.py     # Interactive session, per-question dispatch
│   ├── formatters/        # Report formatter plugin layer (one file per format)
│   │   ├── base.py        # ReportFormatter Protocol with capability flags
│   │   ├── registry.py    # @register decorator, lookup/all_formatters/names
│   │   ├── event_fetch.py # Shared tag:<name> re-query helper
│   │   ├── story.py       # Write Timesketch Story (default; server-side)
│   │   ├── markdown.py    # Standalone markdown with inline event tables
│   │   ├── json_format.py # Structured JSON payload + inline events per ref
│   │   └── html.py        # Self-contained HTML report with Plotly charts
├── service.py             # Service mode: continuous job processing via BaseJobSource
├── paths.py               # Platform-aware data directory paths
├── text_utils.py          # keyword_similarity() for follow-up dedup
├── platform_detection.py  # Platform keyword sets, regex builders, detect_platform/detect_all_platforms
├── correlation.py         # Mid-iteration and end-of-iteration finding correlation
├── hypothesis_tracker.py  # Per-sub-question Hypothesis lifecycle: init from plan, resolve per finding, aggregate
├── analyst_feedback.py    # HITL gating: ShouldAskHuman, analyst consultation, guidance summarisation
├── audit.py               # Structured JSONL audit logging with investigation context correlation
├── logging_config.py      # InvestigationContext singleton, StructuredFormatter, InvestigationFilter
├── investigator_config.yaml  # Default config — copy and customise
│
├── data/
│   ├── query_templates.yaml       # ~75 proven forensic query templates (manual)
│   ├── templates.d/               # Drop-in directory for additional templates (e.g. Sigma-derived)
│   ├── investigation_playbooks.yaml # Pre-built investigation playbooks
│   ├── macos_artifacts.yaml       # macOS forensic artefact reference
│   └── linux_artifacts.yaml       # Linux forensic artefact reference
│
├── agents/
│   ├── orchestrator.py        # InvestigatorOrchestrator — iteration loop coordination, InvestigationState
│   ├── investigator_agent.py  # ATT&CK-aware decomposition, gap assessment, strategic follow-up with LLM dedup
│   ├── schema_explorer.py     # Single batched API call → SchemaSummary with data_coverage_summary
│   ├── query_expert.py        # Crafts QuerySpec; cardinality hints; validate_query_spec w/ fuzzy match, range/regex/tag support
│   ├── reporter.py            # Compiles SubQuestionFindings → InvestigationReport + Story (tiered); appends Verification Notes
│   ├── verifier.py            # One batched verdict call per round before reporting; drives bounded remediation loop
│   ├── action_agent.py        # Direct sketch mutations: label, remove label, create view
│   ├── quick_answer.py        # Single-shot factual lookups; ≤2 LLM calls, ≤1 query; recommends escalation when evidence is thin
│   ├── experts/               # Platform expert plugin layer (one file per OS)
│   │   ├── base.py            # PlatformExpert Protocol + PlatformExpertBase scoring mixin
│   │   ├── registry.py        # @register decorator, lookup/all_experts/score_all
│   │   ├── windows.py         # Windows Event ID + Sysmon DB with MITRE technique mapping (optional)
│   │   ├── macos.py           # macOS forensics knowledge with artefact DB (optional)
│   │   └── linux.py           # Linux forensics knowledge with artefact DB (optional)
│   ├── memory_agent.py        # Cross-case forensic pattern memory, ~60 built-in artifacts (optional)
│   └── sketch_context.py      # Per-sketch case knowledge, list_entities(), 90-day TTL (optional)
│
├── backends/              # Search-backend seam (OpenSearch today, ClickHouse later); see design_decisions.md
│   ├── base.py                # SearchBackend / QueryDialect protocols, EventRef, SearchResult, AggregationSpec, Coverage
│   ├── filters.py             # FilterExpr: neutral filter IR for code-built queries (compiled per dialect)
│   ├── registry.py            # @register('name') backend factories; create(name, **kw)
│   ├── caching.py             # DedupingBackend: per-investigation query reuse keyed on the dialect's normalised query
│   └── opensearch/            # Everything OpenSearch/Lucene-specific (import-boundary enforced)
│       ├── backend.py             # OpenSearchBackend adapter; aggregation_dsl() for neutral aggregations
│       ├── dialect.py             # LuceneDialect: compile_lucene(), reference, validate, repair
│       ├── lucene_parse.py        # Lucene text -> FilterExpr (template conversion)
│       ├── legacy.py              # Upgrades pre-seam QuerySpec dicts carrying query_dsl
│       ├── preflight.py           # Stage A clause estimates + Stage B luqum grammar check (dialect.preflight)
│       ├── hygiene.py             # Deterministic Lucene repair of LLM queries (dialect.repair / sanitize / fields_in)
│       ├── aliases.py             # Entity-alias query expansion (dialect.expand_aliases)
│       ├── tools.py               # TimesketchTools facade; two-phase execute_query_raw + save_evidence; time_window injection; backoff retry
│       └── ts/                    # client, query_executor, evidence, schema, mutator collaborators
│
└── tools/
    ├── pandas_tools.py        # Local result summarisation (raw events never sent to LLM)
    ├── openrelik_tools.py     # OpenRelik integration: Protocol + MockOpenRelikTools (test/dev) + RealOpenRelikTools (Step 11, shells out to `openrelik` Go CLI)
    └── openrelik_cli_spec.py  # Pinned CLI surface (commands, JSON keys, worker → capability taxonomy); future-proofing layer, only file to edit on CLI upgrades. See .claude/docs/openrelik.md

scripts/
├── build_windows_event_db.py      # Build Windows Event ID + Sysmon SQLite DB
├── build_platform_artifact_dbs.py # Build macOS + Linux artefact SQLite DBs
└── import_sigma_rules.py          # Convert SigmaHQ rules → query_templates.yaml entries

.claude/skills/investigate/
└── SKILL.md                   # Claude Code skill that shells out to `ghost --json-output`
```
