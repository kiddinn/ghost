# GHOST -- Gervigreind hraðar öllum skráðum tímalínum 
(for those that don't yet understand Icelandic, this means "AI speeds up all logged timelines.")

## TL/DR:
This is essentially an AI powered Timesketch Investigator...

## Longer Version
An AI-powered multi-agent forensic investigation tool for [Timesketch](https://github.com/timesketch/timesketch). Given a sketch ID and a forensic question, it autonomously plans an investigation, queries the timeline data, tags the events behind each finding, and writes a structured report with links back to the evidence in Timesketch.

Ghost targets the **rewritten Timesketch server** (FastAPI + ClickHouse). It runs independently of the server and talks to it only through the REST API, writing its queries in TSQ, the server's query language. The older OpenSearch-based Timesketch is not supported.

---

## How it works

The investigator breaks a forensic question into a structured, iterative loop:

```
Question
   │
   ▼
Schema Explorer  ── discovers fields, data sources, and time range via the API
   │                (a handful of TSQ pipe queries; result cached for the session)
   ▼
Investigator Agent  ── decomposes the question into prioritised sub-questions
   │
   ▼
┌─ per iteration ─────────────────────────────────────────────────────────────┐
│  ┌─ for each sub-question ──────────────────────────────────────────────┐  │
│  │  Memory Agent  ── keyword recall of cross-case forensic patterns     │  │
│  │  Sketch Context Agent  ── LLM-filtered case knowledge consultation   │  │
│  │  Platform Expert  ── OS-specific guidance (Windows / macOS / Linux)  │  │
│  │  Query Expert  ── crafts a TSQ query or a neutral aggregation        │  │
│  │  SketchTools  ── runs it on the backend, tags the cited events       │  │
│  │  PandasTools  ── summarises results locally (no raw events to LLM)   │  │
│  │  → SubQuestionFinding (status, confidence + explanation, EvidenceRef)│  │
│  │  Memory Agent  ── learns cross-case forensic patterns                │  │
│  │  Sketch Context Agent  ── learns case-specific facts                 │  │
│  └──────────────────────────────────────────────────────────────────────┘  │
│                                                                             │
│  Investigator Agent  ── assesses whether the question is answered           │
│    ├── complete → Reporter Agent → report (markdown / HTML / JSON)         │
│    └── gaps remain → generate follow-up questions → next iteration         │
└─────────────────────────────────────────────────────────────────────────────┘
   ▼
InvestigationResult
```

Each iteration can generate follow-up questions to fill gaps. The loop stops when the investigator agent declares the question answered, or when the configured iteration limit is reached.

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

The full module map is in [`.claude/docs/architecture.md`](.claude/docs/architecture.md). The parts that matter for orientation:

```
ghost_investigator/
├── pipeline.py              # run_investigation(), make_tools() — programmatic entry points
├── cli/                     # ghost CLI (click) and report formatters (story, markdown, json, html)
├── graph/                   # The investigation loop as a Burr graph
├── agents/                  # Schema explorer, investigator, query expert, reporter, verifier, platform experts, memory
├── agentic/                 # Tool-using sub-question worker with cited findings
├── sketch_tools.py          # Backend-neutral query dispatch, in-run dedup, session cache, evidence tagging
├── backends/
│   ├── base.py, filters.py  # SearchBackend contract and the neutral filter IR
│   └── timesketch/          # The rewritten Timesketch: REST client, TSQ dialect, LLM-query repair
├── tools/pandas_tools.py    # Local result summarisation — no LLM calls
└── data/                    # Query templates, playbooks, artefact references (TSQ / neutral filters)

evals/                       # Live-model evals over a fake Timesketch server that evaluates TSQ
.claude/skills/investigate/  # Claude Code skill: shells out to ghost --json-output
```

### Key components

| Component | Role |
|-----------|------|
| `SchemaExplorerAgent` | Turns the backend's schema description (fields, sample values, data sources, time range) into a `SchemaSummary` with one LLM call |
| `InvestigatorAgent` | ATT&CK-aware decomposition (classifies tactics, builds kill-chain checklist), assesses completeness, generates strategic follow-ups with temporal/causal/blast-radius pivots |
| `QueryExpertAgent` | Produces a `QuerySpec` (a TSQ query, or a neutral aggregation) for each sub-question; recalls proven templates from `QueryTemplateLibrary`. LLM-written TSQ is repaired in code before it runs (see below) |
| `WindowsExpertAgent` | Optional. Combines a local SQLite database of Windows Security + Sysmon Event IDs (with MITRE technique mapping) with LLM knowledge |
| `MacOSExpertAgent` | Optional. Combines a SQLite artefact database (~80 macOS artefacts) with LLM forensic knowledge |
| `MemoryAgent` | Optional. **Cross-case forensic memory** — maintains a SQLite database of generalizable patterns pre-seeded with built-in artifacts covering Windows, macOS, and Linux. Keyword-based recall (no LLM) hints the query expert; LLM-based learning persists novel, case-agnostic findings for future investigations |
| `SketchContextAgent` | Optional. **Case knowledge agent** — stores case-specific facts (usernames, hostnames, paths, tools) discovered during investigation. Per-sub-question `consult()` uses an LLM call to select only relevant facts and produce query refinement hints. Entries expire after a configurable TTL (default 90 days) |
| `ReporterAgent` | Compiles all `SubQuestionFinding` objects into an `InvestigationReport` with executive summary and recommendations |
| `SketchTools` | Runs searches and aggregations on the sketch's backend, tags evidence, records evidence links, and keeps a per-session query cache |
| `TimesketchBackend` | The REST client side: paged search, TSQ pipe aggregations and coverage, event annotations (tags, comments) |
| `PandasTools` | Summarises DataFrames locally; the only thing the LLM sees is the summary |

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

The server can also come from `--server` or `timesketch.server_url` in the config. The API key is only read from the environment, never from the config file. The sketch ID is the 10-character ID after `/sketch/` in the sketch's URL (e.g. `AB12CD34EF`).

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

See [`.claude/docs/commands.md`](.claude/docs/commands.md) for the rest (`--quick`, `--full`, `--hint`, `--ask`, `--case-context`, OpenRelik flags, ...).

---

## Output

For every investigation the tool:

1. **Prints the report** — overview, per-sub-question investigation and details, with recommendations — or writes it as markdown, HTML or JSON with `--report` / `--output`.
2. **Tags the cited events** — each finding's evidence gets a tag like `ai-inv-<slug>-<hash>` through the annotations API, marked as written by an agent (with `--no-save`, nothing is written). Ghost never stars events (the server reserves stars for people).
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

All agent LLM calls go through `self._use_lm()` — a context manager that activates the agent's configured model for the duration of the DSPy call.

---

## Agent & MCP integration (Antigravity, Claude Code, Cursor)

Ghost can be used from coding/AI agents in two ways:

1. **MCP stdio server (`ghost-mcp`)** — exposes Ghost's guarded forensic tools (`describe_sketch`, `tsq_search`, `tsq_aggregate`, `field_stats`, `fetch_events`, `check_coverage`, `recall_templates`, `record_finding`, `annotate_events`, `sketch_link`) directly over JSON-RPC 2.0 stdio with `untrusted.mark`, TSQ Lucene-habit sanitization, `RefLedger` citation checks, and `coverage()` absence enforcement. Register it in your MCP client config:

```json
{
  "mcpServers": {
    "ghost-forensics": {
      "command": "/path/to/tsenv/bin/python",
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

2. **Batch skill (`.claude/skills/investigate/SKILL.md`)** — from inside Claude Code you can run `/investigate --sketch AB12CD34EF Were there lateral movement events?` and the skill shells out to `ghost --json-output`, parses the structured result, and renders findings directly in the conversation. Follow-up questions in the same session use `--resume` to carry over checkpointed state. HITL prompts are disabled in skill mode because Bash subshells have no TTY — the conversation itself is the human-in-the-loop channel.

---

## Investigation quality features

- **Confidence tiers.** Every `SubQuestionFinding` is classified as `key`, `supporting`, or `inconclusive` via `finding_tier()`. The CLI and reports group findings by tier so analysts see high-confidence results first.
- **Entity-driven follow-ups.** Discovered entities (usernames, hostnames, IPs, process names) accumulate in `state.entities_discovered` across iterations. The follow-up generator uses temporal, causal, and blast-radius pivots on discovered entities.
- **ATT&CK-aware decomposition.** Questions are classified into MITRE ATT&CK tactics; a kill-chain evidence checklist is built from available schema data to guide sub-question generation.
- **Hypothesis tracking.** One hypothesis per ATT&CK tactic, updated every iteration. Contradicted hypotheses are marked but retained. Displayed in the CLI and the reports.
- **Query template library.** Proven forensic query templates (hand-written, plus imported Sigma and LOLDrivers rules as neutral filters) recalled by keyword and MITRE technique match, filtered by the sketch's data types.
- **Mid-iteration correlation.** When ≥3 new findings accumulate, cross-finding correlation runs automatically without waiting for the iteration boundary.
- **Follow-up dedup without an LLM call.** A follow-up with the same intent and entities as a planned question is dropped; entity-less ones are dropped at keyword Jaccard ≥ 0.6.
- **Structured negative findings.** When a query returns nothing, the finding records `attempted_queries` and a `data_gap_notes` explanation that distinguishes "data type not ingested" from "query too narrow" — the schema is consulted locally before declaring a gap.
- **Agentic sub-question worker.** Each sub-question runs a tool-using worker (search, aggregate, coverage, record_finding) with turn, query and token caps. Findings cite the events they rest on, and only cited events are tagged in Timesketch.
- **Direct actions.** `run_request()` classifies input via `ClassifyRequest`; short mutation commands ("label these events as phishing", "create a view for X") route to `ActionAgent` instead of the full investigation loop. Labels are stored as tags; a "view" is an events-page link.
