# INVESTIGATION.md

This document traces exactly what happens inside the Timesketch Investigator when
a question is submitted - from CLI entry to the final report on screen and the
saved Story in Timesketch. It follows a concrete example:

> *"Did user foobar copy data to a USB device on a Mac OS X machine?"*

---

## Entry point - `cli.py`

The user runs:

```bash
ghost --sketch-id 42 \
    --question "Did user foobar copy data to a USB device on a Mac OS X machine?"
```

Click parses the flags. Because `--question` was supplied the tool calls
`_run_single()` (if `--question` is omitted it enters interactive mode instead -
see the [Interactive mode](#interactive-mode) section at the end).

A progress callback is created via `_make_progress_callback()`. It is a closure
that prints spinner-prefixed status lines to **stderr** as each pipeline stage
begins and completes, leaving **stdout** clean for the final report.

`run_investigation()` in `pipeline.py` is called with the sketch object,
question string, optional config path, and the progress callback.

---

## Stage 1 - Configuration, agent initialisation, and session cache

**`pipeline.py` → `run_investigation()`**

1. `load_config()` resolves the YAML file in this order:
   - the `--config` flag value, or
   - the `INVESTIGATOR_CONFIG` environment variable, or
   - the built-in `investigator_config.yaml` shipped with the package.

   The YAML is parsed into an `InvestigatorConfig` dataclass containing one
   `ModelConfig` per agent and an `InvestigationConfig` with loop limits and
   result caps.

2. A per-session cache directory is created under the platform user data dir:
   `cache/session_YYYYMMDD_HHMMSS_<sketch_id>/`. This directory stores all
   raw API results for the duration of the session. It is deleted automatically
   when the investigation ends (via `atexit` + `try/finally`).

3. `AgentManager.create_default_agents(config)` imports all agent modules
   (triggering their `AgentManager.register_agent()` side-effects), then
   instantiates each one. Every agent calls `get_agent_lm()` and constructs its
   own `dspy.LM` object, allowing different models per agent:

   | Agent | Default model | Role |
   |-------|--------------|------|
   | `schema_explorer` | default | Summarises what data exists |
   | `investigator` | default | Decomposes questions, assesses findings, generates follow-ups |
   | `query_expert` | default | Crafts OpenSearch queries |
   | `reporter` | default | Compiles the final narrative report |
   | `windows_expert` | default | Optional. Windows Security Event Log + OS internals context |
   | `macos_expert` | default | Optional. macOS forensic artefacts and plaso data types context |
   | `linux_expert` | default | Optional. Linux forensic artefacts (auditd, syslog, journald, systemd) |
   | `memory` | default | Optional. Global forensic pattern memory |
   | `sketch_context` | default | Optional. Per-sketch case-specific fact memory |

   The four core agents are always created. The optional agents (platform experts,
   memory, sketch_context) are created when available; a failure is logged as a
   warning and skipped.

4. `TimesketchTools` is instantiated with the session cache directory.
   `PandasTools` is instantiated.

5. `InvestigatorOrchestrator` is constructed. Its `__init__` immediately
   validates that all four required agents are present, raising a clear
   `KeyError` listing any missing agents before the investigation starts.

6. `orchestrator.run()` is called.

---

## Stage 2 - Schema discovery (no LLM yet)

**`orchestrator.py` → `_explore_schema()`** calls **`timesketch_tools.py` → `discover_fields()`**

All work here is local data processing and API calls. No LLM token is spent.

If a `field_stats.json` file already exists in the session cache directory (e.g.
the session was interrupted and restarted), it is loaded directly and the API
calls are skipped entirely.

### 2a. Field mappings

`_get_field_mappings()` reads `sketch.data["meta"]["mappings"]` - a single REST
GET to `/sketches/42/`. Returns a list of field descriptors, for example:

```
username     keyword
computer_name  keyword
device_path  keyword
datetime     date
data_type    keyword
filename     keyword
...
```

Fields in `_TIMESKETCH_INTERNAL_FIELDS` (`__ts_timeline_id`, `timesketch_label`,
etc.) are stripped. Up to `schema_max_fields` (default 50) fields are kept.

### 2b. Event count

`_count_events()` creates a `Search` object, sets `query_string='*'`, and reads
`search.expected_size` - one HTTP call.

### 2c. Single batched aggregation - time range, data sources, and field samples

`_discover_all_stats()` builds a **single OpenSearch DSL** containing all
aggregations simultaneously:

- A `date_histogram` on `datetime` with `calendar_interval: year` for the time range
- A `terms` aggregation on `data_type` for data sources
- One `terms` aggregation per non-date field for sample values

This single DSL is posted to the aggregation explore endpoint
(`/sketches/<id>/aggregation/explore/`) in one HTTP call, replacing
what used to be N+2 individual API calls. For 50 fields this reduces API round
trips from ~52 to 3 (field mappings + event count + batched aggregation).

The result is written to `field_stats.json` in the session cache.

### 2d. One LLM call - schema summarisation

**`schema_explorer.py` → `explore()`**

The raw field statistics dict is converted to a compact plain-text summary by
`_compact_field_stats()`:

- Constant fields (cardinality = 1) and fields with no sample values are dropped
- Remaining fields are sorted by an interest score: cardinality 2-100 scores highest
  (informative but not noisy), cardinality 1 scores lowest
- Only the top 20 most interesting fields are passed to the LLM (capped from 50)
- Each field includes at most 2 sample values

This compact text is passed to a `dspy.ChainOfThought(ExploreSchema)` call
alongside the original investigation question. It returns a structured
`SchemaSummary` with a `description` field tuned to what matters for the
question.

`total_events`, `time_range_start/end`, and `data_sources` are patched in
directly from the raw dict - they are facts, not something the LLM should infer.

The `SchemaSummary` also carries a `data_coverage_summary` derived locally from
`_DATA_TYPE_MAP` in `signatures.py`. Each plaso `data_type` (e.g.
`windows:evtx:record`) is mapped to a forensic-artefact category (Windows Event
Logs, Prefetch, Registry, FSEvents, syslog, etc.), so downstream agents can
reason about which artefacts are actually present in this sketch instead of
treating the data type strings as opaque.

Progress output: `  Schema discovered - 2,847,301 events.`

---

## Stage 3 - Question decomposition

**`orchestrator.py` → `_decompose_question()`** calls
**`investigator_agent.py` → `decompose()`**

The decomposition process has two phases:

**Phase 1 — ATT&CK classification.** A `dspy.Predict(ClassifyToAttack)` call
maps the question to MITRE ATT&CK tactic IDs (e.g. `TA0001` Initial Access,
`TA0008` Lateral Movement). The classified tactics are used to:

- Build a `tactic_evidence_checklist` via `build_tactic_checklist()` in
  `forensic_knowledge.py`, filtered by schema data types so the checklist only
  includes artefacts the sketch actually contains.
- Initialise `state.hypotheses` — one `Hypothesis` per tactic with supporting
  data in the schema.
- Store `state.tactic_ids` for use by hypothesis tracking across iterations.

**Phase 2 — Decomposition.** A `dspy.ChainOfThought(DecomposeQuestion)` call
receives:

- `question` - the original forensic question
- `schema_description` - the compact `SchemaSummary.description` string
  enriched with forensic coverage and available artefacts
- `max_sub_questions` - 6 by default
- `previous_findings_summary` - empty string on a fresh investigation; populated
  with `[status] sub_question` lines in follow-up sessions (no evidence text,
  just enough to avoid re-asking answered questions)
- `analyst_guidance` - analyst directives from HITL prompts (if any)
- `tactic_checklist` - the ATT&CK evidence checklist from phase 1, instructing
  the LLM to cover each checklist item in kill-chain order

The decomposition LLM also receives the `data_coverage_summary` so it can
recognise up front when an entire artefact category (e.g. network capture data,
Windows Event Logs) is missing and adjust its sub-questions accordingly.

The LLM returns an `InvestigationPlan`. Sub-questions are sorted by priority
before the plan is returned (alongside the tactic IDs).

Progress output lists each sub-question.

### Optional HITL hook - post-decomposition

If `human_query_fn` is supplied (only the CLI with `--hitl` does this — service
mode and the Claude Code skill leave it `None`), `dspy.Predict(ShouldAskHuman)`
is consulted with the question and proposed plan. When the gating LLM decides
analyst input would meaningfully alter scope, the orchestrator calls the
callback with a question and optional choice list. The analyst's response is
recorded in `state.analyst_guidance` and surfaced in the final report's
"Analyst Guidance" section.

---

## Stage 4 - Investigation loop

The orchestrator enters a `while` loop bounded by `max_iterations` (default 8)
and whether the investigator agent declares the question complete.

### Per-iteration setup

Before the sub-question loop begins, one thing is computed once and shared
across all sub-questions in the iteration:

1. **Fields JSON** - `available_fields` for the query expert is serialised from
   the schema once per iteration (not once per sub-question).

Case knowledge consultation is now done **per sub-question** (see Step A1⁄2 below)
rather than once per iteration, so the query expert receives only the facts
relevant to each specific question.

### For each sub-question - the agentic worker (adaptive queue)

Sub-questions run in priority order; the queue skips near-duplicates of
already-unanswered questions and promotes related ones when a finding
surfaces new evidence terms.

Each sub-question gets one tool-using worker (`agentic/worker.py`), a
`dspy.ReAct` loop over these tools (`agentic/toolbox.py`):

| Tool | What it does |
|---|---|
| `search` | Native query, optional time window; returns the hit count and capped rows, each prefixed with its `collection/event_id` ref |
| `aggregate`, `field_stats` | Counts, top values and histograms without reading rows |
| `fetch_events` | Re-reads specific refs with chosen fields |
| `coverage` | Whether data types are collected, and for which period |
| `recall_templates` | Proven query templates (Sigma ones carry their DRL credit) |
| `prior_queries`, `note_lead` | What was already searched this run; a lead for follow-ups |
| `record_finding` | States the finding: status, basis, summary, cited events, stance |

Raw events never leave the backend: rows reach the model capped and
marked untrusted. Each worker has turn, query and token caps
(`worker_max_turns`, `worker_max_queries`, `worker_max_tokens`).

`record_finding` enforces the evidence rules in code:

- `observed` needs cited events that a search in this run returned;
  otherwise the basis is lowered to `inferred`.
- An absence claim must name the data types it relied on
  (`absent_data_types`), each checked with `coverage()` first. A type
  that is not collected turns the finding into `INSUFFICIENT_DATA` (a
  collection gap, not a "no"). Before the first absence is accepted the
  worker must run one re-check with a different field or wording.
- The worker states whether the evidence supports or refutes the
  sub-question's hypothesis (`stance`).

If the worker stops without recording a finding but saw events, one
bounded `SettleSubQuestion` call states the finding from what it saw.

The finding then passes the tampering gate (a log clear or logging
interruption overlapping an absence makes it unreliable), adds the
users, hosts and SIDs it mentions to `entities_discovered`, keeps its
follow-up lineage (`derived_from`), and resolves its hypothesis:
`observed` and `absent_in_covered_source` resolve deterministically in
the direction of the stance, everything else goes to
`EvaluateHypothesis`.

#### Optional HITL hook - post-finding

Fires only when the finding's confidence is at least 0.7 and an entity
was newly discovered; it asks the analyst whether to pivot.

#### Memory learning

After verification, the learn node stores knowledge from grounded
ANSWERED or PARTIAL findings with confidence at least 0.7: cross-case
patterns (`MemoryAgent.learn_from_finding`) and case facts
(`SketchContextAgent.learn_from_finding`).

### Mid-iteration correlation

After each sub-question finding is recorded, `_maybe_correlate_mid_iteration()`
checks if ≥3 new findings have accumulated since the last correlation run. If so,
`_correlate_findings()` runs immediately on the full finding set without waiting
for the iteration boundary. This catches cross-finding relationships earlier,
especially in iterations with many sub-questions.

### After all sub-questions - cross-finding correlation

When ≥3 findings have status ANSWERED or PARTIAL, the orchestrator runs
`_correlate_findings()` using `dspy.Predict(CorrelateFindings)`. This identifies
temporal, causal, and entity-based relationships across findings and produces an
`attack_timeline` narrative. The correlation is passed to the reporter for
inclusion in the report as a "Timeline / Attack Chain" section.

### Hypothesis update

After correlation, `_update_hypotheses()` runs `dspy.Predict(UpdateHypotheses)`
to re-evaluate all hypotheses against the new findings. Each hypothesis can be
marked `open`, `supported`, `contradicted`, or `inconclusive`. The LLM must
return exactly the same number of hypotheses (it cannot add or remove them).
If the count mismatches, the update is discarded and a WARNING is logged.

### Completeness assessment

**`investigator_agent.py` → `assess()`**

**ALL accumulated findings** across every iteration are compacted and sent,
with a `current_iteration_start` index so the LLM knows which findings are new.
This gives the assessment the full picture rather than just the current
iteration.

Findings are compacted with `compact_finding_for_llm()` which strips
`evidence_refs` and truncates `evidence_summary` to 600 characters.

`dspy.ChainOfThought(AssessInvestigation)` returns an `InvestigationAssessment`:

```python
InvestigationAssessment(
  is_complete      = False,
  missing_aspects  = ["Q2 hit the 500-event result cap - full scope unknown"],
  conclusion  = "USB device mounts confirmed. foobar accessed /Volumes/KINGSTON.",
  confidence  = 0.72
)
```

If `is_complete=True` the loop exits. If gaps remain and iterations allow,
`generate_followup()` is called.

### Entity refresh

After assessment, `_refresh_discovered_entities()` pulls up to
`_MAX_ENTITIES_FOR_FOLLOWUP` entity=value pairs from the SketchContextAgent
into `state.entities_discovered`. These accumulate across iterations.

### Optional HITL hook - pre-followup

When the iteration budget is tight, `ShouldAskHuman` may gate one final
priority prompt before follow-ups are generated, letting the analyst rank
which gaps to chase.

### Follow-up generation

**`investigator_agent.py` → `generate_followup()`**

`dspy.ChainOfThought(GenerateFollowup)` receives the missing aspects,
`schema.compact_summary()`, the accumulated `entities_discovered` list, **and
the current `active_hypotheses`** (excluding contradicted ones).

The signature requires follow-ups to use **temporal, causal, or blast-radius
pivots** on discovered entities (e.g. given `user=ADMIN`, generate "What did
ADMIN do in the 30 minutes after the credential dump finding?" or "What other
hosts did ADMIN authenticate to?"). Each follow-up should target an `open`
hypothesis. It returns up to `max_followup_questions` (default 3) new
`SubQuestion` objects.

Before follow-ups enter the next iteration queue they are deduplicated without
an LLM call. A follow-up that names entities is dropped when its intent and
entities (aliases resolved) match an already planned question. One without
entities is dropped when its keyword Jaccard similarity with a prior question
is at least 0.6 (`dedup_threshold_high`).

The loop continues until `is_complete=True` or `max_iterations` is reached.

---

## Stage 5 - Report compilation

**`reporter.py` → `compile_report()`**

All findings (from all iterations) are serialised using a compact format that
includes `view_names` (so the LLM can cite them in the report) but omits verbose
`query_description`. The `evidence_summary` is truncated to 600 chars.

Each compacted finding now carries a `tier` value computed by
`finding_tier()` in `signatures.py`:

- **`key`** - status `ANSWERED` and confidence ≥ 0.7
- **`supporting`** - status `PARTIAL`, or confidence ≥ 0.4
- **`inconclusive`** - everything else (low confidence or `UNANSWERED`)

`dspy.ChainOfThought(CompileReport)` receives the findings, conclusion, and
`correlation_narrative` (attack timeline from the correlation step - empty when
no correlations were identified). The signature instructs the LLM to organise
the detailed Markdown into three sections (Key Findings, Supporting
Observations, Inconclusive) with the most important findings first. The CLI
report renderer and the Story builder both group by the same tiers, and the
CLI also prints an "Analyst Guidance" section summarising any HITL
interactions recorded during the run.

---

## Stage 6 - Persist to Timesketch

**`pipeline.py` → `_save_results()`** calls **`timesketch_tools.py` → `save_story()`**

The story is built as **structured blocks** rather than a single text blob,
ordered by confidence tier so high-value findings appear first:

1. **Executive summary block** - heading + `executive_summary` text
2. **Data overview block** - total events, time range, data sources
3. **Detailed findings block** - the full `detailed_findings_markdown` narrative
4. **Saved search blocks** - one embedded saved search per finding evidence ref,
   ordered Key → Supporting → Inconclusive, and **only for refs with a non-empty
   `view_name`** (irrelevant queries that were filtered out by Phase 2 of
   execution have no view, and unanswered findings have no events to embed).
   The `Search` objects saved during execution are looked up by view name and
   passed to `story.add_saved_search()`.
5. **Recommendations block** - if any
6. **Investigation summary block** - completeness, confidence, iteration count

`save_attribute("investigator_last_job", json)` saves compact metadata to the
sketch for tooling or dashboards.

Then the session cache is deleted.

---

## Stage 7 - Output to screen

Back in `cli.py` → `_print_report()`, the structured content is printed to
**stdout**: executive summary, detailed findings Markdown, and recommendations.

The final line on stderr reads: `Story saved to sketch 42 in Timesketch.`

---

## What the analyst can verify independently

Every sub-question leaves two permanent artefacts in Timesketch:

**Saved views** - open any view in the Timesketch UI to reproduce exactly the
query the AI ran. The view name, description, and query are all stored. If the AI
drew a wrong conclusion from the data, the analyst can see the raw events.

**Event labels** - every event that matched a query is tagged with a label like
`ai-inv-are-there-fsevents-disk-mo-3f7a2b`. Filter the timeline by that label
to isolate only those events. The labels survive sketch exports.

The Story embeds the saved searches inline alongside the narrative, so analysts
can verify AI conclusions without leaving the Story view.

---

## Token budget - what reaches an LLM and what does not

| Data | Reaches LLM? | How |
|------|-------------|-----|
| Raw event objects (`_id`, `_index`, `_source`) | No | Used only for labelling |
| Full DataFrame rows | No | Processed by pandas locally |
| Field statistics (50 fields × 10 samples) | Compact text - once | `ExploreSchema` call: top 20 interesting fields, 2 samples each, ~80% smaller than raw JSON |
| Schema `compact_summary()` (~80 chars) | Yes | Used by platform experts, follow-up generation, query expert (first attempt) |
| Schema full `description` (capped at 800 chars) | Yes - selectively | Used by decomposition (full) and query expert retry (escalation) |
| Available fields list `{name, type, cardinality, hint, samples[:5]}` | Yes - once per iteration | Pre-serialised before the sub-question loop with cardinality hints |
| Memory hints (global recall results) | Yes - compact | Per sub-question, keyword search only - no LLM in recall |
| Sketch context (case facts) | Yes - compact, LLM-filtered | Per sub-question - `consult()` LLM call selects only relevant facts |
| Platform context (`PlatformContext.to_prompt_string()`) | Yes - compact | Per sub-question when platform detected |
| Windows event DB records | Yes - top 15, 200 chars each | `WindowsExpertAgent._build_event_context()` only |
| `evidence_summary` (pandas output) | Truncated to 600 chars | In `assess()` and `compile_report()` |
| `evidence_refs` full objects | No | Stripped for assess; `view_names` only for `compile_report()` |
| ALL accumulated findings | Yes - compact | `assess()` receives all findings across iterations + current_iteration_start index |
| All findings across iterations | Yes - compact | `compile_report()` with view_names, no query_description |
| `previous_findings` for follow-up sessions | Sub-question + status only | `decompose()` |
| Query results | No - cached | Written to `query_NNN.csv`; re-read from cache on duplicate queries |

---

## Interactive mode

When `--question` is omitted the tool calls `_run_interactive()` instead.
The loop prompts for questions until the user types `quit`. Each answer:

1. If it is the first question, schema discovery runs in full (Stages 2-7 above).
2. For every subsequent question `previous_result` is passed to
   `run_investigation()`. The orchestrator detects it and:
   - Skips schema re-discovery - the `SchemaSummary` from the first run is reused.
   - Passes only `[status] sub_question` lines from all prior findings to the
     decomposition agent so it avoids re-asking what has already been answered.
3. The new investigation runs from Stage 3 onwards, producing its own set of
   views, labels, and a new Story.

---

## LLM call summary

For a two-iteration investigation answering 7 sub-questions on a macOS sketch
(with `MacOSExpertAgent`, `MemoryAgent`, and `SketchContextAgent` configured).
Actual counts are lower than the maximum due to conditional gates (confidence
< 0.7, last iteration, sketch context fact count ≤ 2):

| Call | Agent | Purpose |
|------|-------|---------|
| 1 | schema_explorer | Interpret field statistics into SchemaSummary |
| 2 | investigator | Decompose question into sub-questions |
| - | memory | Recall: keyword search per sub-question, iteration 1 (no LLM, 5 calls) |
| 3-7 | sketch_context | Consult: LLM-filtered case knowledge per sub-question, iteration 1 (0-5 calls) |
| 8-12 | macos_expert | Platform context per sub-question, iteration 1 (5 calls) |
| 13-17 | query_expert | Craft one query per sub-question, iteration 1 (5 calls) |
| 18-22 | memory | Learn from novel findings, iteration 1 (0-5 calls, novelty filter) |
| 23-25 | sketch_context | Learn case facts from findings, iteration 1 (0-3 calls) |
| 18–22 | schema_explorer | Validate finding relevance, iteration 1 (0–5 calls, ≥3 events gate) |
| 23 | investigator | Correlate findings across iteration 1 (0–1 call, ≥3 findings gate) |
| 24 | investigator | Assess completeness after iteration 1 (all findings) |
| 25 | investigator | Generate follow-up questions (deduplicated) |
| - | memory | Recall: keyword search for follow-up questions (no LLM, 2 calls) |
| 28-29 | sketch_context | Consult: LLM-filtered case knowledge for follow-ups (0-2 calls) |
| 30-31 | macos_expert | Platform context for follow-up questions (2 calls) |
| 32-33 | query_expert | Craft follow-up queries (2 calls) |
| 34-35 | sketch_context | Learn case facts from follow-up findings (0-2 calls) |
| 36 | investigator | Correlate findings across iteration 2 (0–1 call) |
| 37 | investigator | Assess completeness after iteration 2 |
| 38 | reporter | Compile final report (with correlation narrative) |

**Total: ~25–40 LLM calls** depending on how many validation, correlation,
memory, and sketch-context calls fire. Conditional gates (confidence < 0.7,
last iteration, dedup, skip heuristics) reduce the actual count. Memory recall
and platform recall are never LLM calls. Without any optional agents the
baseline is ~18 calls.

All data processing, API calls, event labelling, view creation, and result
summarisation happen outside LLM calls.
