# GHOST -- Gervigreind hraðar öllum skráðum tímalínum 
(for those that don't yet understand Icelandic, this means "AI speeds up all logged timelines.")

## TL/DR:
This is essentially an AI powered Timesketch Investigator...

## Longer Version
An AI-powered multi-agent forensic investigation tool for [Timesketch](https://github.com/timesketch/timesketch). Given a sketch ID and a forensic question, it autonomously plans an investigation, queries the timeline data, tags the events behind each finding, and writes a structured report with links back to the evidence in Timesketch.

Ghost targets the **rewritten Timesketch server** (FastAPI + ClickHouse). It runs independently of the server and talks to it only through the REST API, writing its queries in TSQ, the server's query language. The older OpenSearch-based Timesketch is not supported.

---

## How it works

The investigator runs a **Planner–Worker** loop with native multi-tool calling and mandatory verification/reporting exit gates:

```
Question
   │
   ▼
Schema Explorer  ── discovers fields, data sources, and time range via the API
   │                (a handful of TSQ pipe queries; result cached for the session)
   ▼
Anti-Forensics Scanner  ── checks for log clears / logging gaps before querying
   │
   ▼
┌─ Lead Investigator (agentic/planner.py) ────────────────────────────────────┐
│  Native tool-calling planner: dispatches 1–4 independent sub-questions      │
│  per batch, checks source coverage, inspects findings, pivots on entities   │
│                                                                             │
│  ┌─ Parallel Sub-Question Workers (agentic/worker.py, up to 4 concurrent) ┐ │
│  │  Each worker runs a native multi-tool-call loop (search, aggregate,    │ │
│  │  field_stats, fetch_events, coverage, recall_templates, prior_queries, │ │
│  │  record_finding, note_lead) with turn, query, and token caps.          │ │
│  │  • RefLedger verifies every cited event came from a real search        │ │
│  │  • coverage() enforces that absence claims check source ingestion      │ │
│  │  • untrusted.mark() isolates log text from instructions                │ │
│  └────────────────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────────────────┘
   │  finish() or budget cap
   ▼
Verifier Agent  ── judicial audit of every finding (GROUNDED / UNSUPPORTED /
   │               CONTRADICTED) + bounded remediation pass + demotions
   ▼
Reporter Agent  ── deterministic three-section report body + grounded executive
   │               summary, recommendations, and evidence links
   ▼
InvestigationResult
```

The Lead Investigator reacts dynamically to what workers uncover (pivoting on discovered users, hosts, IPs, processes, and hashes) and stops when all key angles are answered or the configured iteration/query/token budget is reached.

### Evidence trail

Every sub-question finding carries an `EvidenceRef`:

- **Evidence link** — a link to the Timesketch events page with the query that found the evidence, so an analyst can open it and inspect the raw events.
- **Event tag** — a short tag (e.g. `ai-inv-lateral-movement-ab1c2d`) added to every cited event through the annotations API and marked as written by an agent, so the events stay findable with `tag:"<name>"`.

The markdown, HTML and JSON reports re-query those tags to inline sample events next to each finding, so analysts can verify AI conclusions. (The current server has no saved searches or stories; when a server offers stories, `--report story` writes one.)

### Token efficiency

Raw events are never sent to any LLM. `PandasTools` summarises query results locally (value distributions, event counts, sample rows) and only the summary reaches the agents.

Schema discovery takes five requests (field names, event count, time span, top data types, and one `| stats` query sampling every field) — no per-field API calls.

Case knowledge consultation happens per sub-question — an LLM call selects only the stored facts relevant to that specific question, producing targeted query hints.

---

## Architecture

The full module map is in [`docs/dev/architecture.md`](docs/dev/architecture.md). The parts that matter for orientation:

```
ghost_investigator/
├── pipeline.py              # run_investigation(), make_tools() — programmatic entry points
├── llm_runtime.py           # Thin native multi-provider HTTP client, tool loop, Pydantic structured outputs
├── mcp_server.py            # Zero-dependency JSON-RPC 2.0 stdio MCP server (ghost-mcp)
├── cli/                     # ghost CLI (click) and report formatters (story, markdown, json, html)
├── agentic/                 # Lead Investigator planner (planner.py), parallel workers (worker.py), toolbox (toolbox.py)
├── graph/                   # Shared state models (GraphState, RunContext) and pure step functions (nodes.py)
├── agents/                  # Schema explorer, verifier, reporter, quick answer, action, platform experts, memory
├── sigs/                    # PromptSpec schemas + Pydantic output models (grouped by domain)
├── sketch_tools.py          # Backend-neutral query dispatch, in-run dedup, session cache, evidence tagging
├── backends/
│   ├── base.py, filters.py  # SearchBackend contract and the neutral filter IR
│   └── timesketch/          # The rewritten Timesketch: REST client, TSQ dialect, LLM-query repair
├── tools/pandas_tools.py    # Local result summarisation — no LLM calls
└── data/                    # Query templates, playbooks, artefact references (TSQ / neutral filters)

evals/                       # Live-model evals over a fake Timesketch server that evaluates TSQ
plugin/                      # Portable Antigravity plugin (MCP config with UI variables, logo, skill)
.agents/skills/investigate/  # Cross-agent skill: shells out to ghost --json-output
```

### Key components

| Component | Role |
|-----------|------|
| `llm_runtime.py` | Thin native multi-provider HTTP client (OpenAI, Anthropic, Google Gemini, Ollama, OpenAI-compatible) supporting parallel tool calls per turn, prompt-caching breakpoints, and Pydantic JSON-schema structured outputs |
| `Lead Investigator` (`agentic/planner.py`) | Native tool-calling planner that dispatches parallel sub-question worker batches, checks coverage, pivots on discovered entities, and hands off to the mandatory verification and reporting gates |
| `AgenticSubQuestionRunner` (`agentic/worker.py`) | Thread-safe parallel sub-question worker (`execute()` + main-thread `commit()`) running a native multi-tool-call loop over `WorkerToolbox` with `RefLedger` citation checks and `coverage()` absence enforcement |
| `GhostMCPServer` (`mcp_server.py`) | Stdio MCP server (`ghost-mcp`) exposing Ghost's guarded DFIR tools directly to external agents (Antigravity, Claude Code, Cursor) |
| `SchemaExplorerAgent` | Turns the backend's schema description (fields, sample values, data sources, time range) into a `SchemaSummary` with one LLM call |
| `VerifierAgent` | Judicial audit between investigation completion and reporting: grades every finding (`GROUNDED` / `UNSUPPORTED` / `CONTRADICTED`), triggers bounded remediation, and demotes unresolved findings |
| `ReporterAgent` | Compiles all `SubQuestionFinding` objects into an `InvestigationReport` with a deterministically rendered three-section body, executive summary, and recommendations |
| `WindowsExpertAgent` / `MacOSExpertAgent` / `LinuxExpertAgent` | Optional platform experts combining local SQLite artefact/event-ID databases (with MITRE ATT&CK mapping) and LLM knowledge |
| `MemoryAgent` | Optional **cross-case forensic memory** (`forensic_memory.db`) storing generalizable patterns across investigations |
| `SketchContextAgent` | Optional **case knowledge store** (`sketch_context/sketch_<id>.db`) tracking per-sketch entities and facts (90-day TTL) |
| `TimesketchBackend` | The REST client side: paged search, TSQ pipe aggregations and coverage, `/events/bounds`, event annotations (tags, agent stars, comments) |
| `PandasTools` | Summarises DataFrames locally; raw events are never dumped unfiltered to the LLM |

### TSQ, and why queries get repaired

TSQ looks like Lucene but differs in ways that run without error and return the wrong events: `field:value` matches the *whole* value, an unquoted field name the sketch lacks silently becomes a free-text search, `message:*net user*` means `message:*net AND user*`, and `||` starts a pipe. Models trained on years of Lucene write all of these, so Ghost rewrites them before a query runs (`backends/timesketch/hygiene.py`): free-text fields get substring matches, multi-word substrings become regexes, field names are quoted, and unknown fields are corrected or dropped. The prompt's query reference lists the traps first.

### Two operating modes

**Standalone (CLI / script)**

```python
from ghost_investigator.backends.timesketch import connect
from ghost_investigator.service import InvestigationService

sketch  = connect('AB12CD34EF')   # server and key from TIMESKETCH_SERVER_URL / TIMESKETCH_API_KEY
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
pip install -e .
```

The entry point `ghost` is registered automatically.

### Connecting to Timesketch

Create an API key in the Timesketch web UI (your profile page), then:

```bash
export TIMESKETCH_SERVER_URL=https://timesketch.example.com
export TIMESKETCH_API_KEY=...
```

The server can also come from `--server` or `timesketch.server_url` in the config. The API key is only read from the environment, never from the config file. Ghost authenticates with `Authorization: Bearer <token>` (for `tak_...` API keys and API JWTs) and falls back to legacy Timesketch/Timeclick refresh-token headers for older servers. The sketch ID is the 10-character ID after `/sketch/` in the sketch's URL (e.g. `AB12CD34EF`).

---

## Configuration

Copy the bundled template and edit it:

```bash
cp ghost_investigator/investigator_config.yaml ~/my_investigator_config.yaml
```

Point the tool at your config via `--config` or the `INVESTIGATOR_CONFIG` environment variable.

```yaml
timesketch:
  server_url: https://timesketch.example.com
  ui_url: https://timesketch.example.com   # only if the web UI is on another host
  verify_tls: true                         # false, or a path to a CA bundle
```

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
models reject it and it is ignored for them with a warning), and
`fallback_models` (ordered failover chain backed by a process-wide circuit
breaker). Structured calls use each provider's native JSON-schema mode, and
agentic loops use native parallel tool calling with prompt-caching breakpoints.

### Investigation tuning

```yaml
investigation:
  max_iterations: 8          # Max Lead Investigator worker dispatch batches
  max_total_queries: 80      # Hard cap on total queries across the run
  max_total_tokens: 0        # Optional LLM token cap (0 = off); stops and reports when hit
  max_cost_usd: 0            # Optional LLM cost cap in USD (0 = off)
  worker_max_parallel: 4     # Concurrent sub-question workers per batch (1 = sequential)
  worker_max_turns: 12       # Max tool-calling turns per worker
  worker_max_queries: 10     # Max search/aggregation calls per worker
  worker_max_tokens: 150000  # Max LLM tokens per worker
  worker_rows_per_search: 15 # Events shown per search result
  schema_max_fields: 50      # Fields to include in schema summary
  schema_top_values: 10      # Sample values fetched per field during discovery
  hitl_timeout_seconds: 120  # How long to wait for an analyst response when --hitl is active
```

---

## Usage

### Single question

```bash
# Server and API key from TIMESKETCH_SERVER_URL / TIMESKETCH_API_KEY
ghost --sketch-id AB12CD34EF \
    --question "Were there any lateral movement events?"

# Explicit server, custom config, markdown report to a file
ghost --sketch-id AB12CD34EF \
    --server https://ts.corp.example.com \
    --question "Identify all persistence mechanisms used." \
    --config ~/my_investigator_config.yaml \
    --report markdown --output report.md
```

### Interactive session

Omit `--question` to enter interactive mode. Each follow-up question reuses the schema from the previous run and passes earlier findings as context, so the agent focuses on what remains unanswered:

```bash
ghost --sketch-id AB12CD34EF

  Interactive investigation session — sketch AB12CD34EF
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
| `--sketch-id` | required | Sketch's 10-character ID (from its URL) |
| `--question` | — | Question to investigate; omit for interactive mode |
| `--server` (alias `--host`) | `TIMESKETCH_SERVER_URL`, then `timesketch.server_url` | Timesketch server URL. The API key comes from `TIMESKETCH_API_KEY` |
| `--config` | built-in template | Path to investigator YAML config |
| `--quiet` | off | Suppress progress output |
| `--verbose` | off | Enable debug logging |
| `--explain` | off | Write a JSONL audit log of every LLM decision to the session cache |
| `--resume` | off | Resume from the latest checkpoint for this sketch (iteration, findings, entities carry over) |
| `--hitl / --no-hitl` | `--no-hitl` | Enable human-in-the-loop prompts at post-decomposition, post-finding (confidence ≥ 0.7), and pre-follow-up decision points; requires an interactive TTY |
| `--report FORMAT` | `story` | `story`, `markdown`, `json` or `html`; repeatable. `story` prints the markdown report on servers without stories |
| `--output FILE` | — | Write the chosen format to `FILE` (required for `html`) |
| `--save / --no-save` | full: save, quick: no | Whether to tag evidence in the sketch during the run |
| `--json-output` | off | Deprecated alias for `--report json` |

See [`docs/dev/commands.md`](docs/dev/commands.md) for the rest (`--quick`, `--full`, `--hint`, `--ask`, `--case-context`, OpenRelik flags, ...).

---

## Output

For every investigation the tool:

1. **Prints the report** — overview, per-sub-question investigation and details, with recommendations — or writes it as markdown, HTML or JSON with `--report` / `--output`.
2. **Tags the cited events** — each observed, grounded finding's cited events get tagged (`ai-inv-evidence`, `ai-inv-f1`, ...) through the annotations API, marked as written by an agent (`by_agent: true`; with `--no-save`, nothing is written). Agent starring (`__ts_star` -> `PUT .../star` with `by_agent: true`) is also supported via `annotate_events` / `ActionAgent`.
3. **Links to the evidence** — every evidence reference carries a link that opens the matching events in the Timesketch UI, so analysts can independently verify the AI conclusions.
4. **Records a run summary** locally in `last_jobs/<sketch_id>.json` under the data directory.

If the server does not offer the annotations API yet, Ghost says so once and keeps the evidence in its own report.

---

## Data storage

All persistent data lives under the platform-appropriate user data directory:

| Platform | Path |
|----------|------|
| macOS | `~/Library/Application Support/ghost-investigator/` |
| Linux | `~/.local/share/ghost-investigator/` |
| Windows | `%APPDATA%\ghost-investigator\` |

### Cross-case forensic memory

`MemoryAgent` stores generalizable, case-agnostic forensic patterns in `forensic_memory.db`. Created automatically on first run and pre-seeded with built-in artifacts covering Windows, macOS, and Linux execution, persistence, lateral movement, credential access, discovery, and exfiltration. The database grows with every investigation. Only cross-case knowledge is stored — case-specific facts belong in the sketch context.

Override path: `FORENSIC_MEMORY_DB` environment variable. A database from an OpenSearch-era version is migrated on first open: learned Lucene queries are translated to TSQ once.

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

If a query is re-executed within the same session (same type, normalised query, fields), the cached CSV is returned without hitting the API. The cache is deleted automatically when the session ends (`--explain` keeps it).

---

## Adding a new agent

1. Create `ghost_investigator/agents/your_agent.py`.
2. Extend `BaseInvestigatorAgent`, set the class-level `NAME` attribute.
3. Call `AgentManager.register_agent(YourAgent)` at module level.
4. Import the module in `AgentManager.create_default_agents()`.

For **platform expert agents** that provide per-sub-question context, add a module under `agents/experts/` implementing the `PlatformExpert` protocol and decorate it with `@register`; the loop scores experts against each sub-question and asks the best match before query crafting.

All agent LLM calls go through `self._use_lm()` — a context manager that activates the agent's configured model for the duration of the LLM call.

---

## Agent & MCP integration (Antigravity, Claude Code, Cursor)

Ghost can be used from coding/AI agents in three ways:

1. **Antigravity plugin (`plugin/`)** — a portable, zero-hardcoded-config Antigravity plugin bundling the `ghost-forensics` MCP server, the `/investigate` skill, and the Ghost Forensics logo. Install it directly from this repository:

```bash
agy plugin install /path/to/ghost/plugin
```

Then enable **Ghost Forensics** in **Plugins > Installed** (or `/plugin`) and fill in the UI-prompted variables (`GHOST_PYTHON`, `TIMESKETCH_SERVER_URL`, `TIMESKETCH_API_KEY`). See [`docs/ANTIGRAVITY.md`](docs/ANTIGRAVITY.md) for the full installation, configuration, usage, and troubleshooting guide (and [`plugin/README.md`](plugin/README.md) for the quickstart).

2. **MCP stdio server (`ghost-mcp`)** — exposes Ghost's guarded forensic tools (`describe_sketch`, `tsq_search`, `tsq_aggregate`, `field_stats`, `fetch_events`, `check_coverage`, `check_clock_skew`, `recall_templates`, `record_finding`, `audit_session`, `annotate_events`, `sketch_link`) directly over JSON-RPC 2.0 stdio with `untrusted.mark`, TSQ Lucene-habit sanitization, `RefLedger` citation checks, and `coverage()` absence enforcement. Register it in your MCP client config:

```json
{
  "mcpServers": {
    "ghost-forensics": {
      "command": "/path/to/ghost/.venv/bin/python",
      "args": ["-m", "ghost_investigator.mcp_server"],
      "env": {
        "TIMESKETCH_SERVER_URL": "https://timesketch.example.com",
        "TIMESKETCH_API_KEY": "your-api-key"
      }
    }
  }
}
```

Or run `ghost-mcp --server https://timesketch.example.com` directly after `pip install -e .`.

3. **Batch skill (`.agents/skills/investigate/SKILL.md` or `plugin/skills/investigate/SKILL.md`)** — in any Agent Skills–compatible harness (Antigravity, Claude Code, Codex, Cursor) you can run `/investigate --sketch AB12CD34EF Were there lateral movement events?` and the skill shells out to `ghost --json-output`, parses the structured result, and renders findings directly in the conversation. Follow-up questions in the same session use `--resume` to carry over checkpointed state. HITL prompts are disabled in skill mode because Bash subshells have no TTY — the conversation itself is the human-in-the-loop channel.

---

## Investigation quality features

- **Confidence tiers.** Every `SubQuestionFinding` is classified as `key`, `supporting`, or `inconclusive` via `finding_tier()`. The CLI and reports group findings by tier so analysts see high-confidence results first.
- **Parallel native tool-calling workers.** The Lead Investigator dispatches up to `worker_max_parallel` (default 4) independent sub-question workers concurrently per batch. Each worker can issue multiple parallel tool calls per turn (`search`, `aggregate`, `field_stats`, `fetch_events`, `coverage`, `recall_templates`, `prior_queries`, `record_finding`, `note_lead`) with strict turn, query, and token caps.
- **Per-sub-question hypothesis tracking.** Every dispatched sub-question carries a falsifiable `Hypothesis` that resolves to `PROVED`, `DISPROVED`, or `INCONCLUSIVE` from the worker's settled finding and drives the deterministic report body.
- **Entity-driven pivoting.** Discovered entities (usernames, hostnames, IPs, process names, hashes) accumulate in `state.identity_map` and `state.entities_discovered`, allowing the Lead Investigator to dispatch targeted follow-up workers with `derived_from` lineage links.
- **Judicial verification & bounded remediation.** Before reporting, `VerifierAgent` audits every finding against its cited events, attempted queries, and coverage checks (`GROUNDED` / `UNSUPPORTED` / `CONTRADICTED`), reruns flagged sub-questions up to `max_remediation_rounds`, and demotes unresolved findings.
- **Query template library.** Proven forensic query templates (hand-written, plus imported Sigma and LOLDrivers rules as neutral filters) recalled by keyword and MITRE technique match, filtered by the sketch's data types.
- **Structured negative findings & anti-forensics gating.** Absence claims require `coverage()` verification of the relevant data types; if an anti-forensics signal (log clear, logging gap) overlaps the host/window, negative findings are automatically caveated or downgraded.
- **Direct actions & quick answers.** `run_request()` classifies input via `ClassifyRequest`: short mutation commands route to `ActionAgent`, single-fact timeline lookups route to `QuickAnswerAgent`, and multi-step forensic questions route to the Lead Investigator.
