# GHOST -- Gervigreind hraðar öllum skráðum tímalínum 
(for those that don't yet understand Icelandic, this means "AI speeds up all logged timelines.")

## TL/DR:
This is essentially an AI powered Timesketch Investigator...

## Longer Version
An AI-powered multi-agent forensic investigation tool for [Timesketch](https://github.com/timesketch/timesketch). Given a sketch ID and a forensic question, it autonomously plans an investigation, queries the timeline data, labels matching events, creates saved views, and writes a structured report — both to your terminal and as a Timesketch Story.

The tool runs **independently** of the Timesketch server. All communication happens through the `timesketch_api_client`.

---

## How it works

The investigator breaks a forensic question into a structured, iterative loop:

```
Question
   │
   ▼
Schema Explorer  ── discovers fields, data sources, and time range via the API
   │                (single batched aggregation call; result cached for the session)
   ▼
Investigator Agent  ── decomposes the question into prioritised sub-questions
   │
   ▼
┌─ per iteration ─────────────────────────────────────────────────────────────┐
│  ┌─ for each sub-question ──────────────────────────────────────────────┐  │
│  │  Memory Agent  ── keyword recall of cross-case forensic patterns     │  │
│  │  Sketch Context Agent  ── LLM-filtered case knowledge consultation   │  │
│  │  Platform Expert  ── OS-specific guidance (Windows / macOS / Linux)  │  │
│  │  Query Expert  ── crafts an OpenSearch query_string or aggregation   │  │
│  │  TimesketchTools  ── executes the query, labels events, saves view   │  │
│  │  PandasTools  ── summarises results locally (no raw events to LLM)   │  │
│  │  → SubQuestionFinding (status, confidence + explanation, EvidenceRef)│  │
│  │  Memory Agent  ── learns cross-case forensic patterns                │  │
│  │  Sketch Context Agent  ── learns case-specific facts                 │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
│                                                                             │
│  Investigator Agent  ── assesses whether the question is answered           │
│    ├── complete → Reporter Agent → report + Timesketch Story               │
│    └── gaps remain → generate follow-up questions → next iteration         │
└─────────────────────────────────────────────────────────────────────────────┘
   ▼
InvestigationResult
```

Each iteration can generate follow-up questions to fill gaps. The loop stops when the investigator agent declares the question answered, or when the configured iteration limit is reached.

### Evidence trail

Every sub-question finding carries an `EvidenceRef`:

- **Saved view** — a named search saved in Timesketch so an analyst can open it and inspect the raw events.
- **Event label** — a short label (e.g. `ai-inv-lateral-movement-ab1c2d`) applied to every matching event in the timeline so they are permanently tagged and filterable.

The final Timesketch Story contains the full narrative report as structured blocks, with saved searches embedded inline alongside the findings — so analysts can verify AI conclusions without leaving the Story view. Only saved searches with at least one matching event are embedded.

### Token efficiency

Raw events are never sent to any LLM. `PandasTools` summarises query results locally (value distributions, event counts, sample rows) and only the summary reaches the agents.

Schema discovery issues a single batched aggregation request covering time range, data sources, and all field samples simultaneously — no per-field API calls.

Case knowledge consultation happens per sub-question — an LLM call selects only the stored facts relevant to that specific question, producing targeted query hints.

---

## Architecture

```
investigator/
├── setup.py
├── requirements.txt
└── ghost_investigator/
    ├── investigator_config.yaml    # Default config — copy and customise
    ├── config.py                   # YAML → InvestigatorConfig; builds dspy.LM per agent
    ├── signatures.py               # DSPy Signatures + Pydantic output models
    ├── forensic_knowledge.py       # _DATA_TYPE_MAP, TACTIC_TO_ARTEFACTS, QueryTemplateLibrary, TIMESKETCH_QUERY_REFERENCE
    ├── base_agent.py               # BaseInvestigatorAgent with _use_lm() context manager
    ├── manager.py                  # AgentManager registry
    ├── paths.py                    # Platform-aware data directory paths
    ├── text_utils.py               # keyword_similarity() for follow-up dedup
    ├── pipeline.py                 # run_investigation() — top-level entry point
    ├── cli.py                      # ghost CLI (click)
    ├── data/
    │   ├── query_templates.yaml    # ~65 proven forensic query templates (MITRE-tagged)
    │   ├── macos_artifacts.yaml    # macOS forensic artefact reference
    │   └── linux_artifacts.yaml    # Linux forensic artefact reference
    ├── agents/
    │   ├── orchestrator.py         # InvestigatorOrchestrator — iteration loop, HITL hooks, entity tracking, hypothesis management
    │   ├── schema_explorer.py      # Discovers fields via API + one LLM call → SchemaSummary with data_coverage_summary
    │   ├── investigator_agent.py   # ATT&CK-aware decomposition, gap assessment, strategic follow-up with LLM dedup
    │   ├── query_expert.py         # Crafts OpenSearch queries with cardinality hints; fuzzy field-name validation; range/regex/tag support
    │   ├── reporter.py             # Compiles tiered Markdown report + Story
    │   ├── action_agent.py         # Direct sketch mutations: label / unlabel / create view
    │   ├── experts/                # Platform expert plugin layer (one file per OS)
    │   │   ├── base.py             # PlatformExpert Protocol + PlatformExpertBase scoring mixin
    │   │   ├── registry.py         # @register decorator, lookup/all_experts/score_all
    │   │   ├── windows.py          # Windows Event ID + Sysmon DB with MITRE technique mapping (SQLite + LLM)
    │   │   ├── macos.py            # macOS forensics expert (SQLite artefact DB + LLM)
    │   │   └── linux.py            # Linux forensics expert (SQLite artefact DB + LLM)
    │   ├── memory_agent.py         # Cross-case forensic memory — reusable patterns across investigations
    │   └── sketch_context.py       # Case knowledge — per-sketch facts with LLM consult + TTL cleanup
    └── tools/
        ├── timesketch_tools.py     # All Timesketch API calls; two-phase execute_query_raw + save_evidence; time_window injection
        └── pandas_tools.py         # Local result summarisation — no LLM calls

.claude/skills/investigate/
└── SKILL.md                       # Claude Code skill: shells out to ghost --json-output
```

### Key components

| Component | Role |
|-----------|------|
| `InvestigatorOrchestrator` | Runs the investigation loop; coordinates all agents and tools |
| `SchemaExplorerAgent` | Issues one batched API call covering time range, data sources, and all field samples; one LLM call to produce a `SchemaSummary` |
| `InvestigatorAgent` | ATT&CK-aware decomposition (classifies tactics, builds kill-chain checklist), assesses completeness, generates strategic follow-ups with temporal/causal/blast-radius pivots |
| `QueryExpertAgent` | Produces a `QuerySpec` (Lucene query_string or aggregation DSL) for each sub-question; validates range queries, regex, tags/labels; recalls proven templates from `QueryTemplateLibrary` |
| `WindowsExpertAgent` | Optional. Combines a local SQLite database of Windows Security + Sysmon Event IDs (with MITRE technique mapping) with LLM knowledge |
| `MacOSExpertAgent` | Optional. Combines a SQLite artefact database (~80 macOS artefacts) with LLM forensic knowledge |
| `MemoryAgent` | Optional. **Cross-case forensic memory** — maintains a SQLite database of generalizable patterns pre-seeded with ~60 built-in artifacts covering Windows, macOS, and Linux. Keyword-based recall (no LLM) hints the query expert; LLM-based learning persists novel, case-agnostic findings for future investigations |
| `SketchContextAgent` | Optional. **Case knowledge agent** — stores case-specific facts (usernames, hostnames, paths, tools) discovered during investigation. Per-sub-question `consult()` uses an LLM call to select only relevant facts and produce query refinement hints. Learning happens every iteration. Entries expire after a configurable TTL (default 90 days) |
| `ReporterAgent` | Compiles all `SubQuestionFinding` objects into an `InvestigationReport` with executive summary and recommendations |
| `TimesketchTools` | Executes searches and aggregations, applies event labels, saves named views, creates the final multi-block Story, and maintains a per-session query cache |
| `PandasTools` | Summarises DataFrames locally; the only thing the LLM sees is the summary |

### Two operating modes

**Standalone (CLI / script)**

```python
from ghost_investigator.service import InvestigationService

service = InvestigationService(config_path='my_config.yaml')
result  = service.run_once(sketch, "Were there any lateral movement events?")

# Follow-up reusing the same schema
result2 = service.run_followup(sketch, "Which accounts were involved?", previous_result=result)
```

**Service mode (continuous job processing)**

```python
from ghost_investigator.service import BaseJobSource, InvestigationService

class MyQueue(BaseJobSource):
    def next_job(self): ...
    def on_complete(self, job, result): ...
    def on_error(self, job, error): ...

service = InvestigationService()
service.run_service(MyQueue(), poll_interval=5.0)
```

---

## Installation

```bash
cd investigator
pip install -e .
```

The entry point `ghost` is registered automatically.

---

## Configuration

Copy the bundled template and edit it:

```bash
cp ghost_investigator/investigator_config.yaml ~/my_investigator_config.yaml
```

Point the tool at your config via `--config` or the `INVESTIGATOR_CONFIG` environment variable.

### Supported LLM providers

| Provider | `provider` value | Notes |
|----------|-----------------|-------|
| Anthropic | `anthropic` | `claude-sonnet-5-5`, `claude-haiku-5-5`, `claude-opus-5-5`, etc. |
| OpenAI | `openai` | `gpt-5`, `gpt-5-mini`, etc. |
| Google | `google` | `gemini-2.5-pro`, `gemini-2.5-flash`, etc. |
| Ollama (local) | `ollama` | Requires a running Ollama server |
| Any OpenAI-compatible endpoint | `openai_compatible` | LM Studio, vLLM, corporate proxies |

Each agent can use a **different model**. A common pattern is to use a fast, cheap model for schema discovery and a stronger model for query crafting and reporting:

```yaml
default_model:
  provider: anthropic
  model: claude-haiku-5-5
  api_key_env: ANTHROPIC_API_KEY

agents:
  investigator:
    provider: anthropic
    model: claude-sonnet-5-5
    api_key_env: ANTHROPIC_API_KEY
  query_expert:
    provider: anthropic
    model: claude-sonnet-5-5
    api_key_env: ANTHROPIC_API_KEY
    reasoning_effort: medium   # optional; omit for the provider default
```

Model keys besides `provider`/`model`/`api_key_env`/`api_base`:
`reasoning_effort` (`none`…`max`, model-dependent), `max_tokens` (omit to
use the model's ceiling), `temperature` (omit for current models — reasoning
models reject it and it is ignored for them with a warning), and `cache`
(DSPy response cache, default off). Agents on a model that reasons natively
run without a prompt-level chain-of-thought field, and all outputs use the
provider's structured-output mode.

### Investigation tuning

```yaml
investigation:
  max_iterations: 8          # How many question→assess cycles before stopping
  max_total_tokens: 0        # Optional LLM token cap (0 = off); stops and reports when hit
  max_cost_usd: 0            # Optional LLM cost cap in USD (0 = off)
  max_results_per_query: 500 # Events fetched per search query
  max_sub_questions: 6       # Sub-questions produced per decomposition pass
  max_followup_questions: 3  # Follow-up questions generated per gap assessment
  schema_max_fields: 50      # Fields to include in schema summary
  schema_top_values: 10      # Sample values fetched per field during discovery
  sample_size: 10            # Representative events included in LLM context (diversity-sampled)
  completeness_confidence_threshold: 0.7  # Minimum confidence required to stop iterating
  min_evidence_length_for_context: 80     # Minimum evidence summary length before it's carried into next iteration
  hitl_timeout_seconds: 120  # How long to wait for an analyst response when --hitl is active
```

---

## Usage

### Single question

```bash
# Credentials from ~/.timesketchrc
ghost --sketch-id 42 \
    --question "Were there any lateral movement events?"

# Explicit credentials + custom config
ghost --sketch-id 42 \
    --host https://ts.corp.example.com \
    --username analyst \
    --question "Identify all persistence mechanisms used." \
    --config ~/my_investigator_config.yaml
```

### Interactive session

Omit `--question` to enter interactive mode. Each follow-up question reuses the schema from the previous run and passes earlier findings as context, so the agent focuses on what remains unanswered:

```bash
ghost --sketch-id 42

  Interactive investigation session — sketch 42
  Type your forensic question and press Enter. Type 'quit' to exit.

  Question > Were there any lateral movement events?
  ⠋ Discovering schema…
    Schema discovered — 2,847,301 events.
  ...

  Question > Which accounts were used for lateral movement?
    Reusing schema from previous investigation.
  ...

  Question > quit
```

### All CLI flags

| Flag | Default | Description |
|------|---------|-------------|
| `--sketch-id` | required | Timesketch sketch ID |
| `--question` | — | Question to investigate; omit for interactive mode |
| `--host` | `~/.timesketchrc` | Timesketch server URL |
| `--username` | `~/.timesketchrc` | Timesketch username |
| `--password` | `~/.timesketchrc` | Timesketch password |
| `--config` | built-in template | Path to investigator YAML config |
| `--quiet` | off | Suppress progress output |
| `--verbose` | off | Enable debug logging |
| `--explain` | off | Write a JSONL audit log of every LLM decision to the session cache |
| `--resume` | off | Resume from the latest checkpoint for this sketch (iteration, findings, entities carry over) |
| `--hitl / --no-hitl` | `--no-hitl` | Enable human-in-the-loop prompts at post-decomposition, post-finding (confidence ≥ 0.7), and pre-follow-up decision points; requires an interactive TTY |
| `--json-output` | off | Emit the `InvestigationResult` as JSON to stdout instead of pretty-printed Markdown |
| `--output FILE` | — | Write the JSON result to `FILE` (implies structured output) |

---

## Output

For every investigation the tool:

1. **Prints the full report to stdout** — executive summary, detailed findings in Markdown, and recommendations.
2. **Saves a Story to Timesketch** — structured multi-block report with embedded saved searches (only for queries that returned results) alongside the narrative text, for easy analyst review.
3. **Labels matching events** — each finding gets a label like `ai-inv-<slug>-<hash>` applied to every event that matched the query.
4. **Creates named views** — a saved search is created for each sub-question so analysts can open it in the Timesketch UI and independently verify the AI conclusions.

---

## Data storage

All persistent data lives under the platform-appropriate user data directory:

| Platform | Path |
|----------|------|
| macOS | `~/Library/Application Support/ghost-investigator/` |
| Linux | `~/.local/share/ghost-investigator/` |
| Windows | `%APPDATA%\ghost-investigator\` |

### Cross-case forensic memory

`MemoryAgent` stores generalizable, case-agnostic forensic patterns in `forensic_memory.db`. Created automatically on first run and pre-seeded with ~60 built-in artifacts covering Windows, macOS, and Linux execution, persistence, lateral movement, credential access, discovery, and exfiltration. The database grows with every investigation. Only cross-case knowledge is stored — case-specific facts belong in the sketch context.

Override path: `FORENSIC_MEMORY_DB` environment variable.

### Case knowledge (sketch context)

`SketchContextAgent` stores per-sketch case-specific facts in `sketch_context/sketch_<id>.db`. Each sketch gets its own database containing concrete values discovered during investigation: usernames, hostnames, file paths, process names, encryption tools found, etc. Facts are learned from findings every iteration (not just the first).

Before each sub-question query, the agent's `consult()` method uses an LLM call to select only the facts relevant to that specific sub-question and produce a query refinement hint. This ensures queries are targeted without flooding the prompt with irrelevant facts.

Entries expire after 90 days by default. Override TTL with `SKETCH_CONTEXT_TTL_DAYS`. Override the directory with `SKETCH_CONTEXT_DB_DIR` (useful for sharing context across team members pointing at the same network path).

### Windows event database

`WindowsExpertAgent` uses a local SQLite database of Windows Security + Sysmon Event IDs (with MITRE ATT&CK technique mapping) stored at `windows_events.db`. Build it once before first use:

```bash
python scripts/build_windows_event_db.py
```

Pass `--resume` to continue an interrupted run, `--no-fetch` to only seed from the built-in summary list without network requests.

Override path: `WINDOWS_EVENTS_DB` environment variable.

### macOS and Linux artefact databases

`MacOSExpertAgent` and `LinuxExpertAgent` use local SQLite databases (`macos_artifacts.db`, `linux_artifacts.db`) containing curated artefact references with paths, descriptions, and MITRE technique mappings. Build them once:

```bash
python scripts/build_platform_artifact_dbs.py
```

Source YAML files are shipped in `ghost_investigator/data/`.

### Session cache

Each investigation session writes a timestamped cache directory under `cache/session_TIMESTAMP_SKETCHID/`. It contains:

- `session_info.json` — sketch ID, question, start time
- `field_stats.json` — schema discovery result (reused if the session restarts)
- `query_manifest.json` — maps each query's cache key to its CSV file and evidence metadata
- `query_NNN_type_slug.csv` — raw results for each executed query
- `audit_log.jsonl` — JSONL audit log of every agent decision (only when `--explain` is used)

If a query is re-executed within the same session (same type, query, fields), the cached CSV is returned without hitting the API. The cache is deleted automatically when the session ends.

---

## Adding a new agent

1. Create `ghost_investigator/agents/your_agent.py`.
2. Extend `BaseInvestigatorAgent`, set the class-level `NAME` attribute.
3. Call `AgentManager.register_agent(YourAgent)` at module level.
4. Import the module in `AgentManager.create_default_agents()`.

For **platform expert agents** that provide per-sub-question context, implement a `get_context(sub_question, schema) -> PlatformContext` method and register detection keywords in `orchestrator.py`. The orchestrator calls the expert automatically before each query-crafting step.

All agent LLM calls go through `self._use_lm()` — a context manager that activates the agent's configured model for the duration of the DSPy call.

---

## Claude Code integration

A user-invocable skill ships at `.claude/skills/investigate/SKILL.md`. From inside Claude Code you can run `/investigate --sketch 42 Were there lateral movement events?` and the skill shells out to `ghost --json-output`, parses the structured result, and renders findings grouped by confidence tier (Key / Supporting / Inconclusive) directly in the conversation. Follow-up questions in the same session use `--resume` to carry over checkpointed state. HITL prompts are disabled in skill mode because Bash subshells have no TTY — the conversation itself is the human-in-the-loop channel.

---

## Investigation quality features

- **Confidence tiers.** Every `SubQuestionFinding` is classified as `key`, `supporting`, or `inconclusive` via `finding_tier()`. The CLI, report, and Timesketch Story all group findings by tier so analysts see high-confidence results first.
- **Entity-driven follow-ups.** Discovered entities (usernames, hostnames, IPs, process names) accumulate in `state.entities_discovered` across iterations. The follow-up generator uses temporal, causal, and blast-radius pivots on discovered entities.
- **ATT&CK-aware decomposition.** Questions are classified into MITRE ATT&CK tactics; a kill-chain evidence checklist is built from available schema data to guide sub-question generation.
- **Hypothesis tracking.** One hypothesis per ATT&CK tactic, updated every iteration. Contradicted hypotheses are marked but retained. Displayed in the CLI report and Timesketch Story.
- **Query template library.** ~65 proven forensic query templates recalled by keyword and MITRE technique match. Templates are filtered by available schema data types.
- **Mid-iteration correlation.** When ≥3 new findings accumulate, cross-finding correlation runs automatically without waiting for the iteration boundary.
- **Follow-up dedup without an LLM call.** A follow-up with the same intent and entities as a planned question is dropped; entity-less ones are dropped at keyword Jaccard ≥ 0.6.
- **Structured negative findings.** When a query returns nothing, the finding records `attempted_queries` and a `data_gap_notes` explanation that distinguishes "data type not ingested" from "query too narrow" — the schema is consulted locally before declaring a gap.
- **Agentic sub-question worker.** Each sub-question runs a tool-using worker (search, aggregate, coverage, record_finding) with turn, query and token caps. Findings cite the events they rest on, and only cited events are tagged in Timesketch.
- **Direct actions.** `run_request()` classifies input via `ClassifyRequest`; short mutation commands ("label these events as phishing", "create a view for X") route to `ActionAgent` instead of the full investigation loop.
