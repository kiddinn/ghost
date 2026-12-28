# Architecture

```
ghost_investigator/
├── config.py              # YAML → InvestigatorConfig; builds LLMClient per agent
├── llm_runtime.py         # Thin native multi-provider HTTP client, parallel tool loop, PromptSpec, StructuredCaller
├── mcp_server.py          # Zero-dependency JSON-RPC 2.0 stdio MCP server (ghost-mcp)
├── sigs/                  # PromptSpec schemas + Pydantic output models (query, decomposition, assessment, report, ...)
├── forensic_knowledge.py  # _DATA_TYPE_MAP, TACTIC_TO_ARTEFACTS, QueryTemplateLibrary, PlaybookLibrary
├── sketch_tools.py        # SketchTools: backend-neutral query dispatch, in-run dedup, session cache, evidence tagging
├── base_agent.py          # Abstract BaseInvestigatorAgent with _use_lm() context manager
├── manager.py             # AgentManager registry & factory (register/instantiate agents)
├── module_factory.py      # Centralized StructuredCaller creation and optional response caching
├── model_fallback.py      # Fallback chain for model entries with fallback_models, process-wide circuit breaker
├── hints.py               # Analyst hints: hints.txt in the session dir, read at each iteration boundary
├── side_question.py       # --ask: one LLM call over the latest saved run state (read-only)
├── model_traits.py        # Per-model request shaping (sampling params, native reasoning, token floor)
├── adapters.py            # Portable JSON-schema sanitization (strip_unsupported_keywords) + bound repair (repair_bounds)
├── usage.py               # Per-call token/cost/latency accounting, tagged by graph node + signature
├── untrusted.py           # Untrusted-content boundary: per-line marking + prompt clause (see threat_model.md)
├── llm_calls.py           # Opt-in JSONL capture of every LLM call (--record-llm-calls; on in evals)
├── evidence.py            # Cited evidence model: EvidenceLine, RefLedger, settle_basis (see design_decisions.md)
├── lineage.py             # Follow-up lineage: (intent, entities) dedup and finding chains
├── ioc_pivots.py          # Searches discovered IOCs in other sources after a strong finding
├── learning.py            # Records outcomes and profiles in forensic memory after a run
├── agentic/               # Lead Investigator planner + parallel tool-using sub-question workers
│   ├── planner.py         #   Lead Investigator native tool-calling loop, parallel batch dispatch, mandatory exit gates
│   ├── toolbox.py         #   Worker tools over SearchBackend: search, aggregate, field_stats, fetch_events, coverage, recall_templates, prior_queries, record_finding, note_lead
│   └── worker.py          #   Thread-safe AgenticSubQuestionRunner (execute/commit), finding merge, settlement, hypothesis resolution
├── pipeline.py            # run_investigation(), make_tools() — top-level programmatic entry points
├── graph/                 # Shared state models (GraphState, RunContext) and pure step functions (nodes.py, _helpers.py, openrelik_dispatch.py)
├── cli/                   # ghost CLI (click)
│   ├── main.py            # Click entry point, --report dispatch + deprecation aliases
│   ├── runner.py          # Single-question dispatch, _dispatch_formats() loop
│   ├── interactive.py     # Interactive session, per-question dispatch
│   ├── formatters/        # Report formatter plugin layer (one file per format)
│   │   ├── base.py        # ReportFormatter Protocol with capability flags
│   │   ├── registry.py    # @register decorator, lookup/all_formatters/names
│   │   ├── event_fetch.py # Shared tag:<name> re-query helper
│   │   ├── story.py       # Default: Timesketch Story where the server has stories, else the markdown report
│   │   ├── markdown.py    # Standalone markdown with inline event tables
│   │   ├── json_format.py # Structured JSON payload + inline events per ref
│   │   └── html.py        # Self-contained HTML report with Plotly charts
├── service.py             # Service mode: continuous job processing via BaseJobSource
├── paths.py               # Platform-aware data directory paths
├── text_utils.py          # keyword_similarity() for follow-up dedup
├── platform_detection.py  # Platform keyword sets, regex builders, detect_platform/detect_all_platforms
├── hypothesis_tracker.py  # Per-sub-question Hypothesis lifecycle: init from plan, resolve per finding, aggregate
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
│   ├── schema_explorer.py     # Backend schema description (a few TSQ pipe queries) → SchemaSummary
│   ├── query_expert.py        # Crafts QuerySpec; cardinality hints; validate_query_spec w/ fuzzy match, range/regex/tag support
│   ├── reporter.py            # Compiles SubQuestionFindings → InvestigationReport (three sections)
│   ├── verifier.py            # One batched verdict call per round before reporting; drives bounded remediation loop
│   ├── action_agent.py        # Direct sketch mutations: tag, untag, link to a view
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
├── backends/              # Search-backend seam; see design_decisions.md
│   ├── base.py                # SearchBackend / QueryDialect protocols, EventRef, SearchResult, AggregationSpec, Coverage
│   ├── filters.py             # FilterExpr: neutral filter IR for code-built queries (compiled per dialect)
│   ├── registry.py            # @register('name') backend factories; active dialect (ContextVar)
│   ├── caching.py             # DedupingBackend: per-investigation query reuse keyed on the dialect's normalised query
│   ├── aliases.py             # Entity-alias query expansion (dialect.expand_aliases)
│   ├── fields.py              # Fuzzy field-name matching
│   └── timesketch/            # The rewritten Timesketch server (ClickHouse, TSQ); import-boundary enforced
│       ├── sketch.py              # connect(sketch_id, server, key) -> Sketch; Sketch.backend()
│       ├── client.py              # REST client: Bearer tak_/JWT auth + legacy/Timeclick refresh fallback, retries, ApiError(status, message, span)
│       ├── backend.py             # TimesketchBackend: paged search, pipe aggregations/coverage, annotations (tags, comments)
│       ├── dialect.py             # TsqDialect: compile_tsq(), scanner, validate, describe_error (400 span)
│       ├── reference.py           # TSQ prompt reference (traps first)
│       ├── hygiene.py             # Deterministic repair of LLM-written TSQ (Lucene habits, balance, unknown fields)
│       └── from_lucene.py         # Lucene -> TSQ (luqum), for pre-TSQ memory databases and drop-ins
│
└── tools/
    ├── pandas_tools.py        # Local result summarisation (raw events never sent to LLM)
    ├── openrelik_tools.py     # OpenRelik integration: Protocol + MockOpenRelikTools (test/dev) + RealOpenRelikTools (Step 11, shells out to `openrelik` Go CLI)
    └── openrelik_cli_spec.py  # Pinned CLI surface (commands, JSON keys, worker → capability taxonomy); future-proofing layer, only file to edit on CLI upgrades. See docs/dev/openrelik.md

scripts/
├── build_windows_event_db.py      # Build Windows Event ID + Sysmon SQLite DB
├── build_platform_artifact_dbs.py # Build macOS + Linux artefact SQLite DBs
├── import_sigma_rules.py          # Convert SigmaHQ rules → templates.d/sigma_templates.yaml
├── import_loldrivers.py           # Convert LOLDrivers → templates.d/loldrivers_templates.yaml
└── import_forensic_artifacts.py   # Convert ForensicArtifacts → data/artifacts.d/

evals/                         # Live-model evals: scenarios, metrics, judge
└── engine/                    # Fake Timesketch REST server (server.py) + in-memory TSQ engine (tsq.py)

plugin/                        # Portable Antigravity plugin package (zero hardcoded paths/secrets)
├── plugin.json                # Plugin manifest (name, version, logo, skill & MCP wiring)
├── mcp_config.json            # ghost-forensics MCP server definition with UI-configured variables
├── assets/logo.png            # 512x512 plugin logo
├── skills/investigate/
│   └── SKILL.md               # Antigravity /investigate skill (includes report attribution rules)
└── README.md                  # Plugin installation and configuration guide

.agents/skills/investigate/
└── SKILL.md                   # Cross-agent skill that shells out to `ghost --json-output`
```
