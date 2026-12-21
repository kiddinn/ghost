# INVESTIGATION.md

This document traces what happens inside **Ghost** when a forensic question is
submitted — from CLI entry through the Lead Investigator Planner–Worker loop,
mandatory verification, and deterministic three-section reporting.

Example question:
> *"Did user foobar copy data to a USB device on a macOS machine?"*

---

## Entry point — `cli/main.py` & `cli/runner.py`

```bash
ghost --sketch-id AB12CD34EF \
    --question "Did user foobar copy data to a USB device on a macOS machine?"
```

1. Click parses CLI flags and connects to the rewritten Timesketch REST API
   (`backends/timesketch/sketch.py:connect`) using `TIMESKETCH_SERVER_URL` and
   `TIMESKETCH_API_KEY`.
2. Progress updates print to **stderr**, keeping **stdout** clean for the final
   report (`--report story|markdown|json|html`).
3. `pipeline.run_request()` classifies the request (`ClassifyRequest`):
   - `ACTION` → `ActionAgent` (tag, untag, star, view link)
   - `QUICK_ANSWER` → `QuickAnswerAgent` (≤2 LLM calls, ≤1 query; `--quick` forces)
   - `INVESTIGATION` → `run_investigation()` (`--full` forces)

---

## Stage 1 — Configuration, tools, and session cache (`pipeline.py`)

1. `load_config()` loads `--config` / `INVESTIGATOR_CONFIG` / bundled
   `investigator_config.yaml` into `InvestigatorConfig`.
2. A per-session cache directory (`cache/session_YYYYMMDD_HHMMSS_<sketch_id>/`)
   is created under the platform user data dir and cleaned up on exit (preserved
   when `--explain` is passed).
3. `make_tools()` wraps `TimesketchBackend` in a thread-safe `DedupingBackend`
   (normalised query reuse within the run), creates `SketchTools` and
   `PandasTools`, and activates the `TsqDialect`.
4. `AgentManager.create_default_agents(config)` instantiates the agents (each
   with its own `LLMClient` from `config.py:get_agent_lm()`), sharing one
   `ModuleFactory` of `StructuredCaller`s.
5. `pipeline._dispatch_investigation()` hands `GraphState` and `RunContext` to
   `agentic/planner.py:run_planner_investigation()`.

---

## Stage 2 — Schema discovery & anti-forensics scan

1. **Schema discovery (`nodes.discover_schema`)**:
   - `TimesketchBackend.describe_schema()` runs a handful of REST/TSQ pipe
     queries (field mappings, total count, `/events/bounds` time range, top
     `data_type`s, and a batched `| stats` sample) — no per-field API calls.
   - `SchemaExplorerAgent.explore()` turns the compact field stats into a
     `SchemaSummary` with one `StructuredCaller` call, enriched locally with
     `data_coverage_summary` from `_DATA_TYPE_MAP`.
2. **Anti-forensics scan (`nodes.scan_anti_forensics`)**:
   - Deterministic one-shot detectors check for cleared logs, logging service
     interruptions, temporal cliffs, parser error spikes, and timestamp
     anomalies before any worker runs. Signals are passed to the planner and
     used by `apply_tampering_gate()` to caveat overlapping absence findings.

---

## Stage 3 — Lead Investigator Planner–Worker loop (`agentic/planner.py`)

The Lead Investigator runs a native multi-tool-calling loop
(`llm_runtime.run_tool_loop`) with prompt-caching breakpoints and five tools
(`PlannerToolbox`):

| Tool | Purpose |
|------|---------|
| `dispatch_workers(sub_questions)` | Dispatches 1–4 independent sub-questions (each with a falsifiable `hypothesis` and optional `derived_from` finding IDs) to parallel workers |
| `check_coverage(data_types)` | Checks which `data_type`s exist in the sketch and their time bounds before dispatching absence questions |
| `read_findings(finding_ids)` | Reads full evidence summaries and attempted queries for earlier findings (`F1`, `F2`, ...) |
| `ask_analyst(question, options)` | Optional interactive HITL prompt (only when `--hitl` and a TTY are active) |
| `finish(conclusion, confidence, missing_aspects)` | Marks the investigation complete once at least one worker batch has run (or the sketch is empty) |

### Parallel sub-question workers (`agentic/worker.py`)

When the Lead Investigator calls `dispatch_workers(...)`, up to
`worker_max_parallel` (default 4) `AgenticSubQuestionRunner.execute()` workers
run concurrently in a `ThreadPoolExecutor`. Each worker runs its own native
multi-tool-calling loop (capable of issuing multiple parallel tool calls per
turn) over `WorkerToolbox`:

| Tool | What it does |
|------|--------------|
| `search` | Runs TSQ (repaired by `hygiene.py`), optional `start`/`end` window; returns hit count + capped, `untrusted.mark()`ed rows with `[collection/event_id]` refs |
| `aggregate`, `field_stats` | Counts, top values, distinct counts, and histograms without pulling raw rows |
| `fetch_events` | Re-reads specific event refs with selected fields |
| `coverage` | Checks whether named data types are collected and their time span |
| `recall_templates` | Recalls proven query templates (including Sigma/LOLDrivers rules) |
| `prior_queries`, `note_lead` | Inspects queries already run across workers; notes out-of-scope leads for the planner |
| `record_finding` | Records a finding with code-enforced citation (`RefLedger`) and coverage rules |

Guardrails enforced in code:
- **Citation verification**: `basis=observed` requires cited event refs that
  actually appeared in a search result during this run (`RefLedger`); uncited
  claims are downgraded.
- **Absence verification**: `basis=absent_in_covered_source` requires naming
  `absent_data_types` checked via `coverage()`. Any uncollected data type turns
  the finding into `INSUFFICIENT_DATA` (a collection gap).
- **Settlement turn**: If a worker hits its turn/query/token cap after seeing
  events without calling `record_finding`, one bounded `SettleSubQuestion`
  structured call states what was established and runs through `record_finding`.
- **Main-thread `commit()`**: Outcomes fold into `GraphState` in deterministic
  order, applying `apply_tampering_gate()`, updating `identity_map` /
  `entities_discovered`, and resolving each sub-question's `Hypothesis`
  (`PROVED` / `DISPROVED` / `INCONCLUSIVE`).

---

## Stage 4 — Mandatory exit gates

1. **Judicial verification (`VerifierAgent`)**:
   - Evaluates all findings in batched `VerifyFindings` calls (chunks of 10),
     returning `GROUNDED`, `UNSUPPORTED`, or `CONTRADICTED` plus optional
     `remediation_directive`s.
   - Non-grounded findings trigger up to `verifier.max_remediation_rounds`
     reruns (default 1, hard cap 2). Anything still non-grounded is demoted to
     `UNANSWERED` with confidence capped at `0.3` (`UNSUPPORTED`) or `0.1`
     (`CONTRADICTED`).
2. **Deterministic reporting & cited-event tagging (`ReporterAgent`)**:
   - Renders the fixed three-section body (`## Overview`, `## Investigation`,
     `## Details`) deterministically from hypotheses, findings, and verifier
     verdicts.
   - `CompileReport` supplies `executive_summary`, `recommendations`,
     `unanswered_aspects`, and direct `answer` (`yes` / `no` / `inconclusive`)
     with `answer_citations`. `enforce_answer_citations()` downgrades uncited
     or verifier-rejected answers to `inconclusive`.
   - `tag_cited_evidence()` tags only the cited events of observed, grounded
     findings in Timesketch (`ai-inv-evidence`, `ai-inv-f1`, ...) with
     `by_agent: true` (skipped with `--no-save`).
3. **Grounded-only learning & packaging**:
   - When `--learn` is enabled, only verifier-`GROUNDED` findings with
     confidence ≥ 0.7 feed `MemoryAgent` and `SketchContextAgent`.
   - Formats output via the requested `--report` plugin(s) (`story`,
     `markdown`, `json`, `html`) and writes the local run summary to
     `last_jobs/<sketch_id>.json`.

---

## Interactive mode

Omitting `--question` starts an interactive session (`cli/interactive.py`).
Follow-up questions reuse the discovered `SchemaSummary` and pass prior
findings as context so the Lead Investigator focuses on what remains
unanswered. Prefix a single prompt with `?` to force `--quick`.
