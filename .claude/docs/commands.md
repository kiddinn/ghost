# Commands

**Install (editable):**
```bash
pip install -e .
```

**Run CLI:**
```bash
ghost --sketch-id 42 --question "Were there lateral movement events?" --config ~/my_config.yaml
```

**Interactive mode (reuses schema from prior run):**
```bash
ghost --sketch-id 42
```

**Choose output format(s) with `--report`** (default: `story` — save to Timesketch):
```bash
# Save a Timesketch Story (default; minimal CLI output)
ghost --sketch-id 42 --question "..."

# Standalone markdown report to stdout
ghost --sketch-id 42 --question "..." --report markdown

# Structured JSON to stdout (skill / CI consumption)
ghost --sketch-id 42 --question "..." --report json --quiet

# Standalone markdown to a file
ghost --sketch-id 42 --question "..." --report markdown --output report.md

# Self-contained HTML with Plotly charts (PATH required)
ghost --sketch-id 42 --question "..." --report html --output report.html

# Stack formats: save Story AND write JSON to a file
ghost --sketch-id 42 --question "..." --report story --report json --output result.json
```

`markdown`, `json`, and `html` re-query Timesketch at render time to inline event tables under each evidence reference. The sample size per reference defaults to 20 — change with `--event-sample-size N` (0 disables inlining; counts only). `--json-output` and bare `--output PATH` remain as deprecated aliases for `--report json`.

**JSON-structured log output (for machine-parseable logging):**
```bash
ghost --sketch-id 42 --question "..." --json-logs
```

**Resume a checkpointed investigation:**
```bash
ghost --sketch-id 42 --question "..." --resume
```
Checkpoints are versioned (currently v2). Old checkpoint formats are auto-migrated on load.

**Hints and side questions (steer a running investigation):**
```bash
# Start with hints (repeatable)
ghost --sketch-id 42 --question "..." --hint "support_svc is suspect"
# From another shell, while it runs: add a hint (read at the next iteration)
ghost --sketch-id 42 --hint "also check HOST2"
# Ask what it is doing (one LLM call from the last saved state; read-only)
ghost --sketch-id 42 --ask "What are you doing and why?"
```
Both act on the newest session directory for the sketch that has saved state (`graph_state.db`). Hints live in `hints.txt` there, join the analyst guidance, and a mid-run hint becomes a missing aspect for the follow-up planner. The side question's model is the `side_question` agent entry, or `default_model`.

**Human-in-the-loop (TTY only, disabled in skill/service mode):**
```bash
ghost --sketch-id 42 --question "..." --hitl
```

**Audit log every LLM decision:**
```bash
ghost --sketch-id 42 --question "..." --explain
```
`--record-llm-calls DIR` writes every LLM call (signature, graph node, model, messages as sent, outputs, usage, cost, latency) to `DIR/llm_calls.jsonl`. Event text appears as it was in the prompt (already marked untrusted); credentials are never written. Use it to debug prompts.

Audit records are written as JSONL with `investigation_id` and `iteration` fields for correlation. When `--explain` is set the session cache directory (path printed on stderr) is preserved instead of cleaned up on exit, so the JSONL log persists for post-run inspection.

**Force the quick-answer path (single search, one sentence):**
```bash
ghost --sketch-id 42 --question "..." --quick
```
Hard budget: ≤2 LLM calls, ≤1 query. Bypasses the request classifier; mutually exclusive with `--full`. In interactive mode a `?` prefix on the prompt is per-question shorthand for the same routing.

**Force the full investigation:**
```bash
ghost --sketch-id 42 --question "..." --full
```
Bypasses the request classifier and routes to the full investigation loop regardless of how the LLM would classify the question.

**Persist (or suppress) per-finding views:**
```bash
ghost --sketch-id 42 --question "..." --quick --save
ghost --sketch-id 42 --question "..." --no-save
```
`--save` controls **per-finding view / label persistence during the investigation** — orthogonal to `--report`. `--save` opts the quick-answer path into creating a saved view for the underlying query (ephemeral by default); `--no-save` suppresses the full investigation's per-finding saved views. Without either flag, the full path saves views and the quick path does not. **Story save** is controlled separately by `--report story` (the default).

**Import Sigma rules into the query template library:**
```bash
git clone https://github.com/SigmaHQ/sigma.git /tmp/sigma
python scripts/import_sigma_rules.py --sigma-dir /tmp/sigma/rules
```
Output defaults to `ghost_investigator/data/templates.d/sigma_templates.yaml` and is automatically loaded at runtime alongside the built-in templates. Use `--output` to write elsewhere.

**Run a specific test file** (no test runner config present -- use pytest directly):
```bash
pytest path/to/test_file.py
pytest path/to/test_file.py::test_function_name
```

**Activate virtualenv before running Python:** Something like (depending on where you
store your virtualenv)  `source ~/tsenv/bin/activate`

**Live-model evals** (real LLM calls against synthetic fixtures; costs money — see `evals/` and `plans/model_modernization_v2.md`):
```bash
# Profiles live in evals/models.yaml; scenarios in evals/scenarios.py.
python scripts/run_live_evals.py --profiles shipped-defaults --repeats 3
python scripts/run_live_evals.py --profiles claude-sonnet-5-5 \
    --scenarios tiny_logon,rdp_bruteforce_chain --no-judge
# Opt-in pytest smoke (skipped unless GHOST_LIVE_EVALS=1):
GHOST_LIVE_EVALS=1 GHOST_LIVE_PROFILE=claude-sonnet-5-5 pytest -m live tests/eval_harness
```
Results land in `evals/results/<timestamp>_<git-sha>/` (`results.json`, `summary.md`, and `llm_calls/<profile>__<scenario>__<repeat>.jsonl` with every LLM call; `--no-record-llm-calls` turns that off). The no-network harness tests (`tests/eval_harness/`) run in the normal suite.
