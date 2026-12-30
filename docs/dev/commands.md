# Commands

**Install (editable):**
```bash
pip install -e .
```

**Connect:** Ghost talks to the rewritten Timesketch server (ClickHouse, TSQ) over its REST API. Create an API key in the Timesketch UI (your profile), then:
```bash
export TIMESKETCH_SERVER_URL=https://timesketch.example.com   # or --server, or timesketch.server_url in the config
export TIMESKETCH_API_KEY=...                                 # only read from the environment
```
`--sketch-id` is the sketch's 10-character public id, the part after `/sketch/` in its URL.

**Run CLI:**
```bash
ghost --sketch-id AB12CD34EF --question "Were there lateral movement events?" --config ~/my_config.yaml
```

**Interactive mode (reuses schema from prior run):**
```bash
ghost --sketch-id AB12CD34EF
```

**Choose output format(s) with `--report`** (default: `story` — a Timesketch Story where the server has stories; the current server does not, so the markdown report is printed):
```bash
# Default: Story where supported, otherwise the markdown report on stdout
ghost --sketch-id AB12CD34EF --question "..."

# Standalone markdown report to stdout
ghost --sketch-id AB12CD34EF --question "..." --report markdown

# Structured JSON to stdout (skill / CI consumption)
ghost --sketch-id AB12CD34EF --question "..." --report json --quiet

# Standalone markdown to a file
ghost --sketch-id AB12CD34EF --question "..." --report markdown --output report.md

# Self-contained HTML with Plotly charts (PATH required)
ghost --sketch-id AB12CD34EF --question "..." --report html --output report.html

# Stack formats: default output AND write JSON to a file
ghost --sketch-id AB12CD34EF --question "..." --report story --report json --output result.json
```

`markdown`, `json`, and `html` re-query Timesketch at render time to inline event tables under each evidence reference. The sample size per reference defaults to 20 — change with `--event-sample-size N` (0 disables inlining; counts only). `--json-output` and bare `--output PATH` remain as deprecated aliases for `--report json`.

**JSON-structured log output (for machine-parseable logging):**
```bash
ghost --sketch-id AB12CD34EF --question "..." --json-logs
```

**Resume a checkpointed investigation:**
```bash
ghost --sketch-id AB12CD34EF --question "..." --resume
```
Checkpoints are versioned (currently v2). Old checkpoint formats are auto-migrated on load.

**Hints and side questions (steer a running investigation):**
```bash
# Start with hints (repeatable)
ghost --sketch-id AB12CD34EF --question "..." --hint "support_svc is suspect"
# From another shell, while it runs: add a hint (read at the next iteration)
ghost --sketch-id AB12CD34EF --hint "also check HOST2"
# Ask what it is doing (one LLM call from the last saved state; read-only)
ghost --sketch-id AB12CD34EF --ask "What are you doing and why?"
```
Both act on the newest session directory for the sketch that has saved state (`graph_state.db`). Hints live in `hints.txt` there, join the analyst guidance, and a mid-run hint becomes a missing aspect for the follow-up planner. The side question's model is the `side_question` agent entry, or `default_model`.

**Human-in-the-loop (TTY only, disabled in skill/service mode):**
```bash
ghost --sketch-id AB12CD34EF --question "..." --hitl
```

**Audit log every LLM decision:**
```bash
ghost --sketch-id AB12CD34EF --question "..." --explain
```
`--record-llm-calls DIR` writes every LLM call (signature, graph node, model, messages as sent, outputs, usage, cost, latency) to `DIR/llm_calls.jsonl`. Event text appears as it was in the prompt (already marked untrusted); credentials are never written. Use it to debug prompts.

Audit records are written as JSONL with `investigation_id` and `iteration` fields for correlation. When `--explain` is set the session cache directory (path printed on stderr) is preserved instead of cleaned up on exit, so the JSONL log persists for post-run inspection.

**Force the quick-answer path (single search, one sentence):**
```bash
ghost --sketch-id AB12CD34EF --question "..." --quick
```
Hard budget: ≤2 LLM calls, ≤1 query. Bypasses the request classifier; mutually exclusive with `--full`. In interactive mode a `?` prefix on the prompt is per-question shorthand for the same routing.

**Force the full investigation:**
```bash
ghost --sketch-id AB12CD34EF --question "..." --full
```
Bypasses the request classifier and routes to the full investigation loop regardless of how the LLM would classify the question.

**Persist (or suppress) per-finding evidence tags:**
```bash
ghost --sketch-id AB12CD34EF --question "..." --quick --save
ghost --sketch-id AB12CD34EF --question "..." --no-save
```
`--save` controls **whether evidence is written back to the sketch during the investigation** (event tags via the annotations API, marked as agent-made) — orthogonal to `--report`. `--save` opts the quick-answer path into tagging (ephemeral by default); `--no-save` keeps the full investigation read-only. Without either flag, the full path tags and the quick path does not. Evidence "views" are links to the Timesketch events page with the query, so they need no write. A server without the annotations API is reported once and the run continues.

**Import Sigma rules into the query template library:**
```bash
git clone https://github.com/SigmaHQ/sigma.git /tmp/sigma
python scripts/import_sigma_rules.py --sigma-dir /tmp/sigma/rules
```
Output defaults to `ghost_investigator/data/templates.d/sigma_templates.yaml` and is automatically loaded at runtime alongside the built-in templates. Use `--output` to write elsewhere. Templates are neutral `filter:` blocks, compiled to TSQ at run time.

**Check Ghost's TSQ against upstream's parser** (opt-in; needs a Timesketch checkout and a Python >= 3.14 env with pydantic, clickhouse-connect, sqlalchemy, fastapi). Run after bumping the pinned upstream commit:
```bash
GHOST_TSQ_SERVER=/path/to/timesketch/server GHOST_TSQ_PYTHON=/path/to/py314/bin/python \
    pytest tests/test_tsq_upstream.py
```

**Install or validate the portable Antigravity plugin (`plugin/`):**
```bash
agy plugin validate --strict /path/to/ghost/plugin
agy plugin install /path/to/ghost/plugin
```
Enable **Ghost Forensics** in Antigravity's Plugins UI and configure `GHOST_PYTHON`, `TIMESKETCH_SERVER_URL`, and `TIMESKETCH_API_KEY` via the prompted setup variables (see `plugin/README.md`).

**Run Ghost as an MCP stdio server (for Antigravity, Claude Code, Cursor, etc.):**
```bash
TIMESKETCH_SERVER_URL=https://ts.example TIMESKETCH_API_KEY=... ghost-mcp
```
MCP client configuration snippet:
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
Exposes 13 guarded DFIR tools (`list_sketches`, `describe_sketch`, `tsq_search`, `tsq_aggregate`, `field_stats`, `fetch_events`, `check_coverage`, `check_clock_skew`, `recall_templates`, `record_finding`, `audit_session`, `annotate_events`, `sketch_link`) over newline-delimited JSON-RPC 2.0 stdio with `untrusted.mark`, TSQ Lucene-habit sanitization, `RefLedger` citation checks, and `coverage()` absence enforcement.

**Run a specific test file** (no test runner config present -- use pytest directly):
```bash
pytest path/to/test_file.py
pytest path/to/test_file.py::test_function_name
```

**Activate virtualenv before running Python:** Something like (depending on where you
store your virtualenv)  `source ~/tsenv/bin/activate`

**Live-model evals** (real LLM calls against synthetic fixtures served by a fake Timesketch server that evaluates TSQ in memory; costs money — see `evals/`):
```bash
# Profiles live in evals/models.yaml; scenarios in evals/scenarios.py.
python scripts/run_live_evals.py --profiles shipped-defaults --repeats 3
python scripts/run_live_evals.py --profiles claude-sonnet-5-5 \
    --scenarios tiny_logon,rdp_bruteforce_chain --no-judge
# Opt-in pytest smoke (skipped unless GHOST_LIVE_EVALS=1):
GHOST_LIVE_EVALS=1 GHOST_LIVE_PROFILE=claude-sonnet-5-5 pytest -m live tests/eval_harness
```
Results land in `evals/results/<timestamp>_<git-sha>/` (`results.json`, `summary.md`, and `llm_calls/<profile>__<scenario>__<repeat>.jsonl` with every LLM call; `--no-record-llm-calls` turns that off). The no-network harness tests (`tests/eval_harness/`) run in the normal suite.
