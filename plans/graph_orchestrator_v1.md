# Graph-based Orchestrator — v1

Status: **COMPLETE through Step 11** (graph migration shipped: Steps 1–9 graph wiring, 10a/10b/10c OpenRelik integration, 11 real OpenRelik CLI). **Step 8 (orchestrator facade shrink to ~80 lines) was *not* executed** — `agents/orchestrator.py` is still 2,754 lines because the graph's `LoopDriverAdapter` and several nodes still call back into legacy helper methods via `RunContext.legacy_orchestrator`. The facade-shrink work is superseded and broadened by [`graph_migration_finish_v1.md`](graph_migration_finish_v1.md), which lifts every remaining helper and deletes the class outright.
Scope: Replace the 3205-line `InvestigatorOrchestrator` god class (`ghost_investigator/agents/orchestrator.py`) with an explicit graph (nodes for each step, conditional edges, framework-native checkpointing). Keep DSPy as the LLM layer and `ModuleFactory` as the module cache. Reserve graph shape for OpenRelik integration in Steps 10–11 (Step 10 is split into 10a — capability discovery, 10b — collection flow, 10c — retrieval/analysis flow).

## Why now

`orchestrator.py` is 3205 lines, 50+ methods, and still receiving control-flow patches (`0ab7f77` three stop guards, `8aca50e` preflight retry, `4f8c6b7` truncation-robust report). Every new branch costs disproportionately to add safely because lifecycle, control flow, DSPy orchestration, and external I/O are all entangled in one class. Lifting control flow into an explicit graph gives us per-node testability, declarative branching, framework-native HITL pause/resume (replacing hand-rolled checkpointing), and a substrate that can absorb future requirements without re-growing into another god class. The near-term future requirement that motivates getting the substrate right *now* is OpenRelik integration (Steps 10–11): pre-investigation data gathering and deep file-content access. After migration: `orchestrator.py` shrinks to a ~80-line facade; `LoopDriver`, `state.py`, `sigs/`, agents, and tools are untouched.

## Decisions baked in

These were settled in conversation and are not re-litigated below.

1. **Rollout**: full rewrite, single PR (no strangler-fig).
2. **Checkpoints**: framework-native; one-time migration adapter from legacy `checkpoint.json` (state.py schema v10 with v1→v10 migrations preserved via existing `from_checkpoint_dict`).
3. **DSPy**: stays as the LLM layer. `ModuleFactory` is the central module cache; injection point unchanged.
4. **`LoopDriver` is not subgraphed in v1**: `iteration_step` is a single graph node that wraps the existing `LoopDriver.step()` call unchanged. Subgraph-ifying the inner phases is a v2 concern.
5. **Inner-loop HITL gates stay inline in v1**: `_maybe_consult_post_finding` (loop_driver.py:370) and `_maybe_consult_pre_followup` (loop_driver.py:541) remain synchronous callbacks inside `LoopDriver.step()`. Only the **two outer** HITL gates (`consult_post_decomposition`, `consult_post_verification`) get graph-native pause/resume in v1.
6. **Framework: Burr.** Sync-on-calling-thread execution preserves DSPy's `dspy.context(lm=...)` wrapping; no replay-safety burden on audit log emission; no LangChain dep. Build factory pattern (`graph/build.py` dispatching to `build_burr.py` or `build_langgraph.py`) keeps the door open for a LangGraph swap later — particularly if v2 brings multi-agent fan-out where LangGraph's parallel-branch primitives shine. Comparison rationale in §A below.
7. **Concurrency: sync.** Existing codebase is sync end-to-end; agents wrap `dspy.context()` synchronously. Sub-questions inside one iteration share state mutations and aren't independent, so async would be migration cost without performance gain today. Async becomes a clean follow-up *if* and *when* we sub-graph the iteration step in v2 and prove sub-question independence. Comparison rationale in §B below.
8. **OpenRelik integration is the post-migration target.** Steps 1–9 deliver the graph migration; Steps 10a/10b/10c–11 add OpenRelik on top. The graph design in Steps 1–9 reserves seams (`RunContext.openrelik_tools`, `GraphState.openrelik_capabilities/data_requirements/data_gaps/openrelik_jobs/openrelik_artifacts/deferred_openrelik_requests`, a labelled "data sufficiency" branch point between `decompose_question` and `init_hypotheses`, a deferred-analysis exit edge after `iteration_step`) so Step 10 is an addition, not a refactor. See "Forward-looking design hooks for OpenRelik" below.

---

## Why these choices — comparison rationale (reference)

The two framework/concurrency decisions above were made by weighing the alternatives. Tables retained for reference and onboarding.

### A. Framework: Burr (chosen) vs LangGraph

| Axis | LangGraph | Burr |
|---|---|---|
| **Maturity / community** | Large (LangChain ecosystem, LangSmith). Many examples, but API churn between minor versions historically. | Smaller (DAGWorks). Active, simpler, fewer moving parts. |
| **Mental model** | DAG with channels, reducers, replay-safe nodes. Powerful but learning curve. | State machine: `@action` reads/writes state, predicates pick next action. Imperative, low ceremony. |
| **Sync/async fit** | Async-first (`ainvoke`/`astream`); sync supported but second-class. | Sync-first; async supported. Matches existing codebase idiomatically. |
| **DSPy interop** | DSPy uses thread-local `dspy.settings`. LangGraph executors may run nodes off the main thread → must call `dspy.settings.configure(...)` or `with dspy.context(lm=...)` at every node entry. Survivable but a footgun. | Sync execution on calling thread by default → existing `with dspy.context(lm=self._lm):` in `base_agent.py:61` keeps working unchanged. |
| **HITL pause/resume** | Native `interrupt()` + `Command(resume=...)`. Designed for this exact use case. **Catch:** node must be replay-safe — re-runs on resume. Audit-log emission inside a node will double-emit unless `audit.py` deduplicates. | No native interrupt; idiom is `pending_hitl` field + `should_continue` predicate. Host loop reads, calls `human_query_fn`, writes response back, resumes. More host glue, but **no replay** — audit log emits exactly once. |
| **Checkpointing** | `SqliteSaver` / `PostgresSaver` first-class, time-travel debugging. | `SQLitePersister` core; PostgresPersister community. Comparable for our case. |
| **Observability** | LangSmith (paid, hosted) is the marquee feature. OpenTelemetry exporter available. | Burr UI (open, local) — visual state-machine inspector. OpenTelemetry-native. |
| **Dep footprint** | Pulls `langchain-core`, `langchain`-adjacent packages. Non-trivial. | Lightweight: `burr` + adapters. No LangChain. |
| **Software maintenance** | API churn 0.0.x → 0.2.x (state schema, `interrupt` semantics changed). Plan for ~yearly migration cost. | Slower-moving, smaller surface. Lower maintenance risk; counterweight is bus-factor. |
| **Ease of porting** | Replay-safety means every existing side-effect emission (audit, notify, checkpoint write) needs an idempotency review. Estimate +30% migration effort. | Imperative model maps near-1:1 onto current method bodies; HITL gates port almost verbatim. Lower effort. |
| **Performance — today** | No win. Sub-questions in `LoopDriver.step()` are sequential by design and share state mutations. | Same. Cost is in DSPy LLM calls, not framework overhead. |
| **Multi-agent fan-out (future)** | Strong: parallel branches, channels, supervisor patterns are first-class. Likely worth swapping in if/when we fan out per-sub-question. | Possible but more imperative. The build-factory keeps this door open. |

### B. Concurrency: Sync (chosen) vs async

| Axis | Sync | Async |
|---|---|---|
| **Ease of porting** | High. Existing code is sync; agents wrap `dspy.context()` synchronously. No callback rewrites in `cli.py`/`manager.py`/`service.py`. | Low. CLI entry, callbacks (`human_query_fn`, `notify_fn`, `audit_logger`), tests, fixtures need async equivalents. ~2× migration effort. |
| **DSPy compatibility** | Native. `dspy.Predict.__call__` is sync; no event loop concerns. | DSPy's LM calls are blocking. Inside `async def` they block the event loop unless wrapped in `loop.run_in_executor` — at which point we've reintroduced threads and DSPy thread-locals to manage. |
| **Performance — today** | No regression. `LoopDriver.step()` sub-question iteration is sequential by design (loop_driver.py:283–597), not because of sync. | No improvement. Sub-questions in one iteration share state mutations (entity discovery, hypothesis updates, contradiction detection) and aren't independent. Verification rounds are also sequential. |
| **Performance — future** | Cap: cannot parallelize sub-questions inside an iteration without bigger refactor. | Unlocks per-sub-question fan-out *iff* we first prove sub-question independence (we don't have that today). |
| **Software maintenance** | One execution model across orchestrator, CLI, tests, agents. Stack traces are honest. | Two-color function problem: any code touched by graph nodes becomes async; sync utilities need `asyncio.run` shims; deadlocks become possible. |
| **Future maintenance** | Sync → async migration later is mechanical and bounded (one node at a time, behind a flag). | Async → sync is rare; we'd be locked in. |

**Locked in:** Burr + sync. Build factory keeps LangGraph as a future swap target (especially for multi-agent fan-out in v2).

---

## Forward-looking design hooks for OpenRelik

OpenRelik (https://openrelik.org/, https://github.com/openrelik/openrelik-go-client) is a forensic data-gathering and analysis platform. The migration in Steps 1–9 reserves *shape* for OpenRelik so the integration in Steps 10a/10b/10c–11 is an addition, not a refactor.

**Three OpenRelik use cases the graph must support:**

1. **Pre-investigation data sufficiency (collection).** Before answering a question, ask "what data do we need?" → "do we have it?" → if not, gather it. Today `_check_data_coverage` (orchestrator.py:2022) does a partial version against the existing sketch; OpenRelik adds a third option — "we don't have it, but we *can get* it." Output goes back into the sketch as events; schema refresh follows.
2. **Mid-investigation artifact retrieval.** Timeline events carry metadata, not file bodies. The sub-question runner can request the actual bytes for a file path cited in evidence (script content, config, suspicious binary). Output attaches to a finding as evidence; does not enter the sketch.
3. **Mid-investigation artifact analysis.** Run a tool against an artifact (yara, strings, capa, decompiler, volatility plugin, …). Output is a structured report attached to a finding. Cheap analyses dispatch inline from the runner; expensive analyses queue as deferred requests resolved at the iteration boundary.

**Capability negotiation underpins all three.** At run start the investigator queries the OpenRelik server for its manifest (which collection workflows, retrieval workflows, and analysis tools are actually installed), pins that manifest into `GraphState.openrelik_capabilities` for the run, and feeds it into LLM prompts (`DecomposeQuestion`, `AssessDataRequirements`, runner artifact-dispatch) so the planner only proposes things the server can actually do. Resume reads the pinned manifest from checkpoint rather than re-discovering — guarantees decisions are auditable against the toolset that was on offer when made.

**Reservations baked into Steps 1–9** (interface only — no functional code yet; these placeholders make Steps 10a/10b/10c–11 clean additions):

- `RunContext` accepts an optional `openrelik_tools: OpenRelikTools | None = None` field from Step 1 onward. Default `None`; no node calls it in Steps 1–9.
- `GraphState` reserves `openrelik_capabilities: tuple`, `data_requirements: list`, `data_gaps: list`, `openrelik_jobs: list`, `openrelik_artifacts: list`, `deferred_openrelik_requests: list` — all default-empty in Step 1; not written by any node in Steps 1–9.
- `OpenRelikTools` interface stub in Step 1 carries the final capability-aware shape (`discover_capabilities`, `submit_job(capability_name, params)`, `poll_job`, `fetch_results`, `invoke_blocking`) so 10a is implementation, not refactor.
- The graph wiring in `build_burr.py` (Step 5) leaves a labelled "data sufficiency" branch point between `decompose_question` and `init_hypotheses` — implemented as a no-op pass-through edge in v1; replaced by real nodes in Step 10b. Also reserves a "deferred analysis" exit edge after `iteration_step` — also no-op in v1, real in Step 10c.
- File layout reserves `ghost_investigator/tools/openrelik_tools.py` (interface stub), `ghost_investigator/graph/data_sufficiency.py` (no-op pass-through node in v1; collection-flow nodes in 10b), `ghost_investigator/graph/openrelik_capabilities.py` (10a), `ghost_investigator/graph/openrelik_analysis.py` (10c).

This means Step 10's three sub-phases land with no state-schema migration and no interface refactor, and Step 11 wires real implementations into seams that already exist.

---

## Role of the orchestrator after migration

The orchestrator's value redistributes — it doesn't vanish, but it stops being a god class.

| Responsibility | Today | After migration |
|---|---|---|
| Lifecycle / step ordering | `run()` (orchestrator.py:978–1509) | Declarative graph in `graph/build_burr.py` |
| Control-flow branches | `if`/`while`/`break` inside `run()` and `LoopDriver.step()` | Pure predicates in `graph/edges.py` |
| Stop guards A/B/C | Inside `LoopDriver.step()` | Unchanged (still in `LoopDriver`); surfaced as edge conditions |
| HITL gating decisions | `_maybe_consult_*` methods | `graph/nodes.py` (consult_* nodes) + `graph/hitl.py` |
| Checkpointing | Custom `_save_checkpoint` / `load_checkpoint` | Burr `SQLitePersister` |
| State mutations across 50+ methods | Shared mutable `InvestigationState` passed around | Each node returns a partial state update; no shared mutable object |
| DSPy module orchestration | Already lived in agents — unchanged | Unchanged |

**What the orchestrator still does:** ~80 lines. Build `RunContext` (agents, tools, callbacks, config), call `build_graph(framework, ctx)`, invoke graph, return `InvestigationResult`. That's it.

**Cognitive map shift:** today, "how does this work?" means reading `run()` top-to-bottom and chasing side effects. After migration, it means reading the graph definition (one file, declarative) plus the node bodies. More files but less code per file. Burr's UI gives a visual state-machine inspector that the god class never could.

**Honest tradeoff:** the orchestrator's "godness" served one thing — single place to look. After migration, understanding requires reading 4–5 files (`build_burr.py`, `nodes.py`, `edges.py`, `iteration.py`, `hitl.py`). The bet is that declarative + small-files + visual UI > monolithic + imperative.

---

## Architecture — graph state, nodes, edges

### Graph state

Single Pydantic model `GraphState` at `ghost_investigator/graph/state.py`. Round-trips with `InvestigationState.to_checkpoint_dict()` so legacy checkpoints migrate cleanly and existing tests in `tests/test_checkpoint.py` keep working.

**Mapped 1:1 from `InvestigationState` (state.py:90–151):** `question`, `sketch_id`, `schema`, `plan`, `findings`, `queries_executed`, `iteration`, `is_complete`, `final_assessment`, `platform_context_cache`, `correlation_narrative`, `last_correlation_finding_count`, `entities_discovered`, `analyst_guidance`, `analyst_guidance_summary`, `hypotheses`, `tactic_ids`, `contradictions`, `contradiction_resolution_spent`, `tampering_signals`, `iteration_summaries`, `verification_rounds`, `iteration_substantive_counts`.

**New control fields** (currently locals in `run()` — promoted so every node is a pure function of state):
- `pending: list[SubQuestion]` (today: orchestrator.py:1226)
- `all_asked_questions: list[str]` (today: orchestrator.py:1257)
- `fields_json: str` (today: orchestrator.py:1249)
- `fast_path_taken: bool`
- `verification_round: int` (today: for-loop var at orchestrator.py:1316)
- `verifier_demoted_count: int`, `analyst_consulted_in_verify: bool`
- `pending_hitl: dict | None` — `{gate_name, prompt, options, payload}`
- `resumed_from_checkpoint: bool`
- `report: InvestigationReport | None`

**Reserved for OpenRelik (Step 10+; default-empty in Steps 1–9):**
- `openrelik_capabilities: tuple[OpenRelikCapability, ...]` — pinned at run start by `discover_openrelik_capabilities` (10a); read by planner prompts and runner dispatch
- `data_requirements: list[DataRequirement]` — per sub-question or per-question, what data we determined is needed (10b)
- `data_gaps: list[DataGap]` — gaps with `gap_kind: present | absent_but_gatherable | absent_capability_missing | absent_ungatherable`; only `absent_but_gatherable` triggers gathering (10b)
- `openrelik_jobs: list[OpenRelikJob]` — submitted jobs with status; pollable (10b/10c shared)
- `openrelik_artifacts: list[OpenRelikArtifact]` — metadata-only handles to spilled-to-disk artifacts (file bytes / reports / structured output); raw bytes never live in state (10b/10c)
- `deferred_openrelik_requests: list[DeferredAnalysisRequest]` — populated by sub-question runner during `iteration_step`; drained at iteration boundary by `process_deferred_openrelik_requests` (10c)

**`RunContext`** (injected at run start, never mutated) — agents, tools, callbacks, config, `module_factory`, `investigation_id`, `cache_dir`, **`openrelik_tools: OpenRelikTools | None = None`**. Only `GraphState` is checkpointed; `RunContext` is rebuilt per process from CLI + YAML.

### Nodes

| Node | Reads | Writes | DSPy / agents | Side effects |
|---|---|---|---|---|
| `init` | `question`, `sketch_id`, `resumed_from_checkpoint` | initialises state, log context | — | audit init |
| `explore_schema` | `schema`, `sketch_id` | `schema`, `platform_context_cache` | `SchemaExplorerAgent` | `ts_tools.discover_fields()` |
| `scan_anti_forensics` | `schema`, `sketch_id` | `tampering_signals` | anti-forensics module | Timesketch queries |
| `try_fast_path` | `schema`, `question` | maybe `findings`/`final_assessment`/`is_complete`; `fast_path_taken` | `InvestigatorAgent.assess` | one Timesketch query |
| `decompose_question` | `question`, `schema`, `analyst_guidance_summary`, prior `findings` | `plan`, `tactic_ids`, `pending`, `all_asked_questions` | `InvestigatorAgent.decompose` | — |
| `data_sufficiency_check` *(no-op in v1; replaced by 10b's assess/check/consult/submit/poll/route/ingest nodes; 10a adds `discover_openrelik_capabilities` after `init`; 10c adds `process_deferred_openrelik_requests` and `attach_openrelik_artifacts` around `iteration_step`)* | `plan`, `pending`, `schema` | (v1: no writes) | (v1: none) | (v1: none) |
| `init_hypotheses` | `tactic_ids`, `plan` | `hypotheses` | `InvestigatorAgent.hypothesise` | — |
| `consult_post_decomposition` (HITL) | `plan`, `question` | `analyst_guidance(_summary)`; may overwrite `plan` / `pending` | `_should_ask_human_module` | `human_query_fn` |
| `iteration_step` | full state, `pending` | many — wraps `LoopDriver.step()` | many | Timesketch + checkpoint + audit |
| `label_iteration_cap` | `final_assessment`, `iteration` | `final_assessment.completion_reason = ITERATION_CAP` | — | — |
| `synthesise_empty_assessment` | `final_assessment` | default `InvestigationAssessment` if none | — | — |
| `verify_findings` | `findings`, `verification_round` | append to `verification_rounds` | `VerifierAgent.verify_findings` | audit |
| `remediate_flagged` | last verification, `findings` | rewrite `findings`; bump `verification_round` | `QueryExpertAgent`, `InvestigatorAgent.assess` | Timesketch queries |
| `consult_post_verification` (HITL) | last verification | analyst decision (`accept` / `override` / `more`) | `parse_post_verification_response` | `human_query_fn` |
| `apply_verification_demotions` | last verification | maybe demote `findings` confidence | — | — |
| `compile_report` | most state | `report` | `ReporterAgent.compile_report` | — |
| `record_post_investigation` | `findings`, `schema`, `learn_enabled` | — | `MemoryAgent` | SQLite write to `forensic_memory.db` |
| `package_result` | most state | terminal — emits `InvestigationResult` | — | restore `human_query_fn`, final notify |

### Conditional edges

| Source | Condition | Targets |
|---|---|---|
| `init` | `resumed_from_checkpoint` | True → `iteration_step` (regenerate `pending` per orchestrator.py:1095–1126); False → `explore_schema` |
| `try_fast_path` | `fast_path_taken` | True → `compile_report` (skip main loop); False → `decompose_question` |
| `decompose_question` | always | `data_sufficiency_check` (v1 no-op pass-through) |
| `data_sufficiency_check` | v1: always pass-through; Step 10b: `data_gaps` (kind=`absent_but_gatherable`) non-empty AND `openrelik_tools` available AND collection capability present | v1 → `consult_post_decomposition` if HITL conditions, else `init_hypotheses`. Step 10b → `consult_data_gathering` (HITL #5) if gatherable gaps, else current path |
| `init_hypotheses` | `pending` non-empty | True → `iteration_step`; False → `synthesise_empty_assessment` |
| `iteration_step` | `is_complete` OR `iteration >= max` OR `not pending` | exit → `label_iteration_cap` if cap hit, else `synthesise_empty_assessment` if no assessment, else `verify_findings` (or `compile_report` if verifier disabled). Loop → `iteration_step` |
| `verify_findings` | `passed` OR `round == max_remediation_rounds` | exit-verify dispatcher; else → `remediate_flagged` → `verify_findings` |
| exit-verify | `not passed AND unresolved AND human_query_fn AND verifier_cfg.hitl_on_failure` | True → `consult_post_verification`; False → `apply_verification_demotions` |
| `consult_post_verification` | analyst chose `more:` | True → `remediate_flagged`; else → `apply_verification_demotions` |
| `compile_report` | `learn_enabled AND findings AND schema AND memory_agent` | True → `record_post_investigation`; else → `package_result` |
| any HITL gate | `pending_hitl` set | pause (Burr: `should_continue=False`; host reads `pending_hitl`, calls `human_query_fn`, writes response, resumes) |

Edge predicates are pure functions in `graph/edges.py`, individually unit-testable.

### File layout

```
ghost_investigator/
├── agents/
│   └── orchestrator.py          # shrunk to ~80-line facade preserving public run() signature
├── graph/
│   ├── __init__.py              # re-exports build_graph, GraphState, RunContext
│   ├── state.py                 # GraphState (Pydantic), RunContext (dataclass), serde helpers
│   ├── nodes.py                 # every node as free function (state, ctx) -> dict
│   ├── edges.py                 # pure predicate functions
│   ├── iteration.py             # iteration_step wrapper + LoopDriverDeps adapter
│   ├── hitl.py                  # pending_hitl payload helpers, prompt builders
│   ├── data_sufficiency.py      # v1: no-op pass-through node. Step 10b: collection-flow nodes (assess/check/consult/submit/poll/route/ingest)
│   ├── openrelik_capabilities.py # Step 10a: discover node + capability pinning + prompt-injection helper
│   ├── openrelik_analysis.py    # Step 10c: process_deferred + attach_openrelik_artifacts + cancellation policies
│   ├── build.py                 # build_graph(framework, ctx) factory; only place framework leaks
│   ├── build_burr.py            # ApplicationBuilder + SQLitePersister (v1 default)
│   ├── build_langgraph.py       # SqliteSaver + interrupt() (stub; only wired if user picks LangGraph)
│   └── checkpoint_migrate.py    # one-shot legacy v10 → framework-native adapter
├── tools/
│   └── openrelik_tools.py       # v1: interface stub (capability-aware shape) + dataclasses (OpenRelikCapability, OpenRelikArtifact, DeferredAnalysisRequest, JobId, JobStatus, JobResult). Step 10a: MockOpenRelikTools with canned manifest covering all four output_kind values. Step 11: real Go-CLI subprocess implementation
└── (untouched: state.py, loop_driver.py, module_factory.py, sigs/, agents/* except orchestrator, audit.py — except small Hook change in Step 9 — forensic_knowledge.py)
```

`manager.py`, `service.py`, `cli.py` need **no changes** beyond Step 6 — the orchestrator facade preserves `InvestigatorOrchestrator.run(...)`.

---

## Step 1 — `GraphState`, `RunContext`, OpenRelik interface stubs

**Files**: new `ghost_investigator/graph/state.py`, new `ghost_investigator/graph/__init__.py`, new `ghost_investigator/tools/openrelik_tools.py` (interface stub + dataclasses).

- Define `GraphState` Pydantic model with all fields from §Architecture, including default-empty `openrelik_capabilities` (tuple), `data_requirements`, `data_gaps`, `openrelik_jobs`, `openrelik_artifacts`, `deferred_openrelik_requests`.
- Define `RunContext` dataclass with all injected dependencies, including `openrelik_tools: OpenRelikTools | None = None`.
- Define `OpenRelikTools` Protocol in `tools/openrelik_tools.py` with the **final capability-aware shape** (so 10a is implementation, not refactor):

  ```python
  class OpenRelikTools(Protocol):
      def discover_capabilities(self) -> tuple[OpenRelikCapability, ...]: ...
      def submit_job(self, capability_name: str, params: dict) -> JobId: ...
      def poll_job(self, job_id: JobId) -> JobStatus: ...
      def fetch_results(self, job_id: JobId) -> JobResult: ...
      def invoke_blocking(self, capability_name: str, params: dict, timeout_s: int) -> JobResult: ...
  ```

  No implementation in v1; raises `NotImplementedError` if called.

- Define supporting dataclasses (also in `tools/openrelik_tools.py`):

  ```python
  @dataclass(frozen=True)
  class OpenRelikCapability:
      name: str                            # "yara_scan", "capa", "extract_file", "collect_evtx"
      category: Literal["collection", "retrieval", "analysis"]
      input_kind: str                      # "host_target", "file_path", "registry_hive", ...
      output_kind: Literal["events", "file_bytes", "report", "structured"]
      description: str                     # one-line, LLM-facing
      estimated_runtime_s: int
      cost_class: Literal["cheap", "medium", "expensive"]
      input_schema: dict                   # JSONSchema for params

  @dataclass(frozen=True)
  class OpenRelikArtifact:
      artifact_id: str                     # uuid
      capability_name: str
      source_finding_id: str | None        # which finding requested it (None for collection-flow artifacts)
      output_kind: Literal["file_bytes", "report", "structured"]
      on_disk_path: str                    # under ctx.cache_dir/openrelik_artifacts/{sha256}.{ext}
      size_bytes: int
      sha256: str
      llm_summary: str                     # produced by SummariseArtifact DSPy sig (10a-defined, populated in 10b/10c)

  @dataclass(frozen=True)
  class DeferredAnalysisRequest:
      request_id: str
      capability_name: str
      params: dict
      source_finding_id: str
      rationale: str                       # why the runner asked for it (LLM context for later)
  ```

  Plus `JobId` (NewType[str]), `JobStatus` (enum: `PENDING | RUNNING | SUCCEEDED | FAILED | TIMED_OUT`), `JobResult` (dataclass with `job_id`, `status`, `output_kind`, `payload: bytes | dict`).

- Round-trip helpers: `GraphState.from_investigation_state(...)`, `GraphState.to_investigation_state(...)` — used by migration adapter (Step 7) and equivalence tests (Step 8). All OpenRelik fields default-empty in legacy round-trip.
- Tests: new `tests/graph/test_state.py` — round-trip parity with every fixture in `tests/test_checkpoint.py`; assert all six OpenRelik fields default-empty and serialize correctly; assert `OpenRelikCapability` / `OpenRelikArtifact` / `DeferredAnalysisRequest` are frozen and hashable.

No graph framework imported yet. No agent code touched. No node calls `OpenRelikTools` in Steps 1–9.

**Approval gate.** Confirm `GraphState` field set (including all six OpenRelik fields), `RunContext` field set, `OpenRelikTools` interface shape, and `OpenRelikCapability` / `OpenRelikArtifact` / `DeferredAnalysisRequest` dataclass shapes before any node is written.

---

## Step 2 — Node implementations

**File**: new `ghost_investigator/graph/nodes.py`, new `ghost_investigator/graph/data_sufficiency.py` (v1: no-op pass-through).

- Implement all nodes from §Architecture as free functions `def node_name(state: GraphState, ctx: RunContext) -> dict` (returning a partial state update).
- Each node body delegates to existing agent methods on `ctx` — **no agent code moves**.
- Source patterns: `_explore_schema` → `explore_schema` node, `_scan_anti_forensics` → `scan_anti_forensics` node, `_try_fast_path` (orchestrator.py:472–584) → `try_fast_path` node, `_decompose_question` → `decompose_question` node, `_init_hypotheses` (orchestrator.py:2376–2388) → `init_hypotheses` node, etc.
- HITL nodes (`consult_post_decomposition`, `consult_post_verification`) set `state.pending_hitl` and return — they do **not** call `human_query_fn` directly. The host loop (Step 6) handles the actual analyst prompt.
- `data_sufficiency.py`: v1 contains a single `data_sufficiency_check(state, ctx) -> dict` node returning `{}` (no state change). Reserved seam for Step 10.
- Tests: new `tests/graph/test_nodes.py`. For each node assert (i) reads only declared fields, (ii) returns documented partial update, (iii) emits expected `notify_fn` events. Mock agents via existing `tests/conftest.py` patterns (per `tests/test_module_factory.py`).

**Approval gate.** Confirm node signatures and per-node test list before edges are wired.

---

## Step 3 — Edge predicates

**File**: new `ghost_investigator/graph/edges.py`.

- Implement pure predicate functions: `should_take_fast_path(state)`, `should_loop_again(state, max_iter)`, `verifier_post_decision(state, cfg)`, `should_consult_post_decomposition(state, ctx)`, `iteration_exit_target(state, cfg)`, `data_sufficiency_target(state, ctx)` (v1 always returns `init_hypotheses`-or-HITL; reserved for Step 10), etc.
- One predicate per row of the §Architecture conditional-edges table.
- Tests: new `tests/graph/test_edges.py` — feed crafted `GraphState`, assert target. Re-exercise stop-guard A/B/C trigger conditions at edge layer (independent of `tests/test_loop_driver.py` which keeps testing them inside `LoopDriver`).

**Approval gate.** Confirm predicate signatures cover every conditional edge.

---

## Step 4 — `iteration_step` wrapper

**File**: new `ghost_investigator/graph/iteration.py`.

- Define `LoopDriverDeps` adapter class backed by `RunContext` (the `LoopDriver.step()` deps interface is already a Protocol at loop_driver.py:153–270, so no orchestrator class needed).
- `iteration_step(state, ctx)` builds the adapter, calls `LoopDriver.step(state_proxy, pending, deps)`, applies returned `pending` and state mutations to `GraphState`.
- Critically: `LoopDriver.step()` is **not modified**. The two inner HITL gates (post-finding at loop_driver.py:370, pre-followup at loop_driver.py:541) keep firing as inline synchronous callbacks via `ctx.human_query_fn` — exactly as today. Promoting them to graph interrupts is a v2 change.
- Tests: new `tests/graph/test_iteration.py` — equivalence test between direct `LoopDriver.step()` call and the wrapper, on three fixtures lifted from `tests/test_loop_driver.py`.

**Approval gate.** Confirm wrapper byte-equivalent to direct `LoopDriver.step()` call on all fixtures before assembling the full graph.

---

## Step 5 — Build factory + Burr graph

**Files**: new `ghost_investigator/graph/build.py`, new `ghost_investigator/graph/build_burr.py`, stub `ghost_investigator/graph/build_langgraph.py`.

- `build.py`: `build_graph(framework: Literal["burr","langgraph"], ctx: RunContext)` factory dispatching to the framework-specific builder. Only place a framework choice leaks.
- `build_burr.py` (v1 default):
  - `ApplicationBuilder` assembles all nodes from `nodes.py` plus the no-op `data_sufficiency_check` from `data_sufficiency.py`.
  - Conditional transitions wired via `edges.py` predicates.
  - `SQLitePersister` keyed on `partition_key=ctx.investigation_id`, app_id `f"{investigation_id}:{run_attempt}"`.
  - DB at `ctx.cache_dir / "graph_state.db"` so it sits alongside (not replacing) legacy `checkpoint.json` until Step 7 migrates.
- `build_langgraph.py`: stub raising `NotImplementedError("LangGraph backend not wired in v1")`. Reserved for v2 when multi-agent fan-out becomes a goal.
- Tests: new `tests/graph/test_build.py` — graph builds, runs end-to-end on canned fixture in `tests/e2e/scenarios/`, reaches `package_result`, produces an `InvestigationResult`.

**Approval gate.** Confirm one canned scenario runs end-to-end on the new graph before HITL is wired.

---

## Step 6 — HITL pause/resume + CLI host loop

**Files**: new `ghost_investigator/graph/hitl.py`, edit `ghost_investigator/cli.py`.

- `hitl.py`: `build_pending_hitl_payload(gate_name, prompt, options, payload)` and prompt builders extracted from `_maybe_consult_post_decomposition` (orchestrator.py:810–884) and `_consult_post_verification` (orchestrator.py:2770–2877).
- Wire `consult_post_decomposition` and `consult_post_verification` nodes to set `state.pending_hitl` and halt (Burr: `should_continue=False`).
- CLI host loop (in `cli.py`): on graph halt with `pending_hitl` set, call `ctx.human_query_fn(prompt, options)`, write response back via `app.update_state({"pending_hitl": None, ...folded analyst response})`, resume with `app.run(...)`.
- Re-bind callbacks (`human_query_fn`, `notify_fn`, `audit_logger`) on every resume; assert non-None at graph entry.
- Audit log integrity on resume: verify `audit_log.jsonl` ends at a complete JSONL line; truncate to last newline if not.
- Tests: new `tests/graph/test_hitl_resume.py` — one test per outer gate. Existing oracles in `tests/test_analyst_feedback.py` and `tests/test_post_verification_parser.py` give expected post-resume state.

**Approval gate.** Confirm both outer HITL gates pause and resume cleanly with state-equivalent post-resume mutation, on at least one full-investigation fixture per gate.

---

## Step 7 — Checkpoint migration adapter

**File**: new `ghost_investigator/graph/checkpoint_migrate.py`.

- On `run()` entry, if legacy `<cache_dir>/checkpoint.json` exists AND no framework checkpoint for `investigation_id`:
  1. Load legacy via `InvestigationState.from_checkpoint_dict(json.load(fh))` (state.py:644 — handles all v1→v10 migrations).
  2. Convert to `GraphState` via `GraphState.from_investigation_state(...)` (Step 1).
  3. Seed framework checkpointer at synthetic node `init` with `next=("explore_schema",)` if `state.schema is None` else `("iteration_step",)`.
  4. Rename legacy file to `checkpoint.json.legacy-v10` (do not delete).
- Remove orchestrator's per-iteration `_save_checkpoint` (orchestrator.py:586–622) — checkpointing is now framework-driven.
- Keep `load_checkpoint` static method (orchestrator.py:688) for the migration adapter and tests.
- Tests: new `tests/graph/test_checkpoint_migrate.py`. Reuse v1–v10 fixture corpus from `tests/test_checkpoint.py`: load each fixture as legacy `checkpoint.json`, run adapter, assert framework-native checkpoint round-trips into a `GraphState` whose `to_checkpoint_dict()` equals the input after `_migrate(input, version)`.

**Approval gate.** Confirm all legacy schema versions migrate cleanly before the orchestrator facade replaces the legacy run path.

---

## Step 8 — Orchestrator facade + delete legacy run path

**File**: rewrite `ghost_investigator/agents/orchestrator.py`.

- Replace body with ~80-line `InvestigatorOrchestrator` facade: build `RunContext`, call `build_graph("burr", ctx)`, invoke, return `InvestigationResult`. Public `run(...)` signature preserved so `manager.py`, `service.py`, `cli.py` need no changes (beyond Step 6).
- Delete legacy `run()` (orchestrator.py:978–1509), `_save_checkpoint`, all `_maybe_consult_*` methods, `_explore_schema`, `_scan_anti_forensics`, `_decompose_question`, `_try_fast_path`, `_init_hypotheses`. Keep only what nodes still call into via `RunContext` (mostly: nothing — agents own these methods now).
- Equivalence test: new `tests/e2e/test_graph_equivalence.py`. For the four canned scenarios in `tests/e2e/scenarios/`, run through both legacy `InvestigatorOrchestrator` (via git-stashed copy or a tag) and the graph version with the same `LLMCache`. Assert `InvestigationResult.to_dict()` matches modulo non-deterministic list ordering — build a `_canonicalise_for_equivalence(result_dict)` helper that sorts `findings` by `(sub_question, status)` and `entities_discovered` by `canonical`.

**Approval gate.** Full e2e equivalence on all four canned scenarios. After this, the legacy code path is gone.

---

## Step 9 — Recovery, observability, audit-log integrity

**Files**: edit `ghost_investigator/audit.py`, edit `ghost_investigator/graph/build_burr.py`.

- Wrap framework checkpointer calls with corruption recovery: on deserialisation error, log WARNING with `investigation_id`, rename DB file to `<name>.corrupt.<timestamp>`, start fresh thread/partition. Mirrors legacy `load_checkpoint` returning None on corrupt file.
- Wire `audit.py` events to fire from Burr `Hook` (pre/post-action) so each state transition emits exactly one audit event. Replaces the scattered `_audit(...)` side-effect calls inside the legacy orchestrator.
- Tests: new `tests/graph/test_corruption_recovery.py`.

**Approval gate.** Confirm corruption recovery and audit log produce one event per state transition (no duplicates, no gaps) on the four canned scenarios. **Migration is now complete.** Steps 10–11 below add OpenRelik on top.

---

## Step 10 — OpenRelik graph integration (mock backend)

**Goal:** wire real OpenRelik-aware nodes into the graph while keeping `OpenRelikTools` mocked, so the full collection / retrieval / analysis flows are testable before the Go binary lands in Step 11.

Split into three sub-phases, each with its own approval gate:

- **10a** — Capability discovery & manifest plumbing.
- **10b** — Collection flow (data sufficiency).
- **10c** — Retrieval & analysis flow (file content + tool dispatch, with deferred queue for expensive analyses).

The interface shape (`OpenRelikTools`, `OpenRelikCapability`, `OpenRelikArtifact`, `DeferredAnalysisRequest`, `JobId`/`JobStatus`/`JobResult`) and the six reserved `GraphState` fields (`openrelik_capabilities`, `data_requirements`, `data_gaps`, `openrelik_jobs`, `openrelik_artifacts`, `deferred_openrelik_requests`) all land in Step 1, so 10a/10b/10c are pure additions — no state-schema migration, no interface refactor.

---

### Step 10a — Capability discovery & manifest plumbing

**Files**: edit `ghost_investigator/tools/openrelik_tools.py` (add `MockOpenRelikTools`), new `ghost_investigator/graph/openrelik_capabilities.py`, new `ghost_investigator/sigs/artifact_summary.py`, edit `ghost_investigator/graph/edges.py`, edit `ghost_investigator/graph/build_burr.py`.

**`MockOpenRelikTools`** — implements the Step 1 Protocol; ships a canned manifest covering all four `output_kind` values and both ends of `cost_class`:

| name | category | output_kind | cost_class |
|---|---|---|---|
| `collect_proxy_logs` | collection | events | medium |
| `collect_evtx` | collection | events | medium |
| `extract_file` | retrieval | file_bytes | cheap |
| `yara_scan` | analysis | report | cheap |
| `strings_extract` | analysis | structured | cheap |
| `capa_decompile` | analysis | structured | expensive |

Plus deterministic stub responses keyed by `(capability_name, params)` for fixture replay.

**New DSPy signature** (`sigs/artifact_summary.py`):
- `SummariseArtifact` — input: `capability_name`, `output_kind`, `raw_output_excerpt` (capped per `feedback_token_usage_review`). Output: `llm_summary` (one paragraph). Defined in 10a so 10b and 10c can both call it; populated onto `OpenRelikArtifact.llm_summary` whenever an artifact lands.

**Pinning policy:** capabilities are discovered once at run start and frozen in `state.openrelik_capabilities` for the entire run. Resume reads the manifest from checkpoint rather than re-discovering — guarantees the audit trail reflects what was actually on offer when each decision was made. Trade-off: tools added server-side mid-run aren't seen until next run; documented in `.claude/docs/openrelik.md` (added in Step 11).

**New graph node** (`graph/openrelik_capabilities.py`):
- `discover_openrelik_capabilities(state, ctx) -> dict` — runs once after `init`, before `explore_schema`. Skipped if `ctx.openrelik_tools is None`. Calls `discover_capabilities()`, writes `state.openrelik_capabilities`. Failure (server unreachable, malformed manifest) is non-fatal: logs WARNING, returns `{"openrelik_capabilities": ()}`, investigation proceeds as if no OpenRelik available. On resume: skipped if `state.openrelik_capabilities` already populated.

**Capability prompting helper** (`graph/openrelik_capabilities.py`):
- `format_capabilities_for_prompt(caps, category=None) -> str` — emits a compact list of `name | cost_class | one-line description`, optionally filtered by category. Used by `DecomposeQuestion` (all categories), `AssessDataRequirements` (collection only — 10b), and the sub-question runner (retrieval+analysis only — 10c). Hard cap on description length to keep token usage bounded.

**New edges:**
- `init` → `discover_openrelik_capabilities` (if `ctx.openrelik_tools` and not resumed-with-pinned-manifest); else → `explore_schema`
- `discover_openrelik_capabilities` → `explore_schema`

**Tests:** new `tests/graph/test_openrelik_capabilities.py` — discovery node populates state on fresh run; resume path skips re-discovery; failure path returns empty manifest and continues. New `tests/tools/test_mock_openrelik.py` — mock manifest exposes all four output_kind values; deterministic stub responses for fixture replay. New `tests/graph/test_format_capabilities.py` — category filter, length cap, deterministic ordering.

**Approval gate.** Confirm `MockOpenRelikTools` manifest shape, `SummariseArtifact` sig, capability pinning behaviour (including resume), and prompt-injection helper before 10b adds the collection flow.

---

### Step 10b — Collection flow (data sufficiency)

**Files**: edit `ghost_investigator/graph/data_sufficiency.py` (replace v1 no-op with the collection-flow nodes), edit `ghost_investigator/graph/edges.py`, edit `ghost_investigator/graph/build_burr.py`, edit `ghost_investigator/graph/hitl.py`, new `ghost_investigator/sigs/data_requirements.py`.

**New DSPy signatures** (`sigs/data_requirements.py`):
- `AssessDataRequirements` — input: `question`, `plan`, `pending`, `schema`, `available_collection_capabilities` (formatted via `format_capabilities_for_prompt`). Output: `list[DataRequirement]` (data type, required fields, rationale, priority, `suggested_capability_name | None`).
- `ClassifyDataGap` — input: `requirement`, `schema`, `entities_discovered`, `available_collection_capabilities`. Output: one of `present` / `absent_but_gatherable` / `absent_capability_missing` / `absent_ungatherable` plus a justification string. The four kinds are distinguished so the report can tell the analyst what we couldn't get *and why* (no tool registered vs. fundamentally not retrievable).

**New graph nodes** (replace v1 no-op `data_sufficiency_check`):
- `assess_data_requirements(state, ctx) -> dict` — runs `AssessDataRequirements` with collection-only capability filter; writes `state.data_requirements`. DSPy module via `ModuleFactory`.
- `check_data_availability(state, ctx) -> dict` — runs `ClassifyDataGap` per requirement; writes all four `gap_kind` values into `state.data_gaps`. Only `absent_but_gatherable` items gate collection; the other three (including `present` for completeness in audit) are recorded for the final report.
- `consult_data_gathering(state, ctx) -> dict` (**HITL gate #5**) — sets `pending_hitl` with the gatherable gap list, capability names, estimated cost/time per gap, and offers `proceed:[gap_ids]` / `skip` / `modify`. Must gate before submission because collection runs may take minutes-to-hours and may pollute the sketch.
- `submit_openrelik_jobs(state, ctx) -> dict` — **shared with 10c's deferred-analysis dispatcher.** Drains both accepted gaps (10b) and accepted deferred requests (10c), calls `ctx.openrelik_tools.submit_job(capability_name, params)` per item, writes `state.openrelik_jobs` with submitted IDs (each tagged with `source: "data_gap" | "deferred_analysis"` for downstream routing).
- `poll_openrelik_jobs(state, ctx) -> dict` — polls job status with bounded budget (config: `openrelik.max_polls=3`, `openrelik.poll_interval_s=60`); updates `state.openrelik_jobs`. Re-entrant: graph loops back into this node until all jobs terminal or budget exhausted.
- `route_openrelik_results(state, ctx) -> dict` — for each terminal job, looks up the capability's `output_kind` and tags the job entry with its routing target:
  - `events` → `ingest_openrelik_events`
  - `file_bytes` / `report` / `structured` → `attach_openrelik_artifacts` (10c node — defined there, called from both flows)

  Edge predicate fans into both downstreams as needed (one or both may fire per pass).
- `ingest_openrelik_events(state, ctx) -> dict` — fetches `output_kind=events` results, ingests into the sketch via existing Timesketch ingest API (or per OpenRelik's documented Timesketch hand-off), then triggers `explore_schema` to refresh `state.schema` so subsequent nodes see the new data.

**New edges:**
- `decompose_question` → `assess_data_requirements` (only if `state.openrelik_capabilities` non-empty AND any collection capability present); else preserves the current path
- `assess_data_requirements` → `check_data_availability`
- `check_data_availability` → `consult_data_gathering` if any `absent_but_gatherable` gap; else preserves the current path
- `consult_data_gathering` → analyst chose `proceed:` → `submit_openrelik_jobs`; else → `consult_post_decomposition`
- `submit_openrelik_jobs` → `poll_openrelik_jobs`
- `poll_openrelik_jobs` → all terminal → `route_openrelik_results`; budget exhausted → log + `consult_post_decomposition` (with partial-gather annotation in `analyst_guidance`); else → `poll_openrelik_jobs` (loop)
- `route_openrelik_results` → `ingest_openrelik_events` if any events; → `attach_openrelik_artifacts` if any artifacts (both may fire)
- `ingest_openrelik_events` → `explore_schema` (refresh) → `consult_post_decomposition`

**Tests:** new `tests/graph/test_data_sufficiency.py` — full collection loop with `MockOpenRelikTools`. Cover: all four `consult_data_gathering` branches; poll-budget exhaustion (with partial-gather annotation in `analyst_guidance`); ingest-then-explore-schema-refresh; all four `gap_kind` values surfacing correctly in the report; mixed-output-kind job batches (events + artifacts in one submission).

**Approval gate.** Collection loop runs end-to-end against the mock; HITL gate #5 pauses/resumes correctly; all four `gap_kind` values audited and reported; ingest path refreshes schema before subsequent nodes run; mixed-output-kind routing works.

---

### Step 10c — Retrieval & analysis flow

**Files**: edit `ghost_investigator/loop_driver.py` (extend `LoopDriverDeps` Protocol; add capability-aware dispatch in the runner), edit `ghost_investigator/graph/iteration.py` (drain artifact updates back into `GraphState`), new `ghost_investigator/graph/openrelik_analysis.py` (`process_deferred_openrelik_requests`, `attach_openrelik_artifacts`, cancellation policies), edit `ghost_investigator/graph/build_burr.py`, edit `ghost_investigator/graph/edges.py`, edit `ghost_investigator/graph/hitl.py`.

Two dispatch paths, by `cost_class`. Cheap/medium retrieval and analysis dispatch inline from the runner (gate-free) so the LLM has the result available within the same iteration. Expensive analyses queue and run between iterations behind HITL #5a, because they may take minutes-to-hours and a "surprise" analysis run is a worse experience than a "surprise" decompiler bill.

#### Cheap/medium → in-loop synchronous (gate-free)

`LoopDriverDeps` Protocol gets a new optional method (loop_driver.py:153–270):

```python
def openrelik_invoke(
    self,
    capability_name: str,
    params: dict,
    timeout_s: int,
) -> OpenRelikArtifact | None: ...
```

- Default implementation when `ctx.openrelik_tools is None`: returns `None`. Runner code paths that depend on it must handle `None` gracefully (i.e., the finding stands without the artifact).
- Real implementation: calls `invoke_blocking`, spills bytes/report to `ctx.cache_dir/openrelik_artifacts/{sha256}.{ext}`, runs `SummariseArtifact` DSPy sig over the result, returns `OpenRelikArtifact`. The artifact is appended to `state.openrelik_artifacts` via the `iteration_step` wrapper (`graph/iteration.py`) collecting deps-side mutations on return.
- The runner (inside `LoopDriver.step()`) invokes `openrelik_invoke` when a finding's evidence cites a `file_path` AND a matching `retrieval`/`analysis` capability with `cost_class in {"cheap", "medium"}` is registered.
- Hard timeout (config: `openrelik.inline_timeout_s`, default 60). Timeout returns `None`, logs WARNING; iteration continues with the unenriched finding.
- **No HITL gate** for this path (per design decision). Config knob `openrelik.gate_inline=true` available for skittish operators; default off.

This is **inside `LoopDriver.step()`** — the inner-loop module v1 deliberately did not graph-ify. We add capability dispatch *to* the runner's existing logic; we do not graph-ify the iteration in this step.

#### Expensive → deferred queue (HITL #5a)

When the runner identifies a useful capability with `cost_class="expensive"`, it does NOT invoke synchronously. Instead it appends a `DeferredAnalysisRequest` to `state.deferred_openrelik_requests` and records the finding with `pending_analysis: list[request_id]`.

After `iteration_step` returns, a new node fires:

- `process_deferred_openrelik_requests(state, ctx) -> dict` (`graph/openrelik_analysis.py`) — if `state.deferred_openrelik_requests` non-empty:
  - Sets `pending_hitl` for **HITL gate #5a** — analyst confirms the expensive analysis batch:
    - `proceed:[ids]` — selected requests submitted now
    - `skip:[ids]` — selected requests dropped; `pending_analysis` cleared on source findings
    - `defer-to-end` — keep all requests queued; re-prompt only at investigation end
    - `cancel-all` — drop all requests; clear all `pending_analysis`
  - Accepted requests feed into `submit_openrelik_jobs` (shared with 10b, tagged `source="deferred_analysis"`).
  - Goes through the same `poll_openrelik_jobs` → `route_openrelik_results` → `attach_openrelik_artifacts` pipeline.

- `attach_openrelik_artifacts(state, ctx) -> dict` (`graph/openrelik_analysis.py`) — for each terminal artifact-producing job (from either 10b or 10c source): spills bytes/report to disk, runs `SummariseArtifact`, appends `OpenRelikArtifact` to `state.openrelik_artifacts`, attaches `artifact_id` to the source finding's evidence list, clears the corresponding entry from `pending_analysis`.

**Findings-with-pending-analysis policy:**
- `verify_findings` skips findings that still have non-empty `pending_analysis`; once cleared, verification re-fires for those findings on a subsequent pass (the verifier exit edge re-routes to `iteration_step` if any verified-skipped findings exist after `attach_openrelik_artifacts` completes, capped at one re-fire to avoid loops).
- `compile_report` waits: if `deferred_openrelik_requests` is non-empty when reaching the verify-or-compile dispatcher, the graph routes through `process_deferred_openrelik_requests` first. If the iteration cap is hit with deferred outstanding, one final pass through `process_deferred_openrelik_requests` runs before `compile_report`.

**Cancellation policy on terminal-state transitions:**
- Iteration cap reached → one final `process_deferred_openrelik_requests` pass with HITL #5a defaulting to `cancel-all` after a configurable timeout (`openrelik.deferred_final_pass_timeout_s`, default 300).
- Analyst chose `accept` at `consult_post_verification` → cancel outstanding deferred requests; surface `cancelled by analyst acceptance` annotation on each affected finding's `pending_analysis` field (preserved in the report).
- Investigation aborted → cancel outstanding deferred requests; emit audit entries; cleanup of spilled artifacts older than `cache_dir` retention is handled by an existing housekeeping path (no new cleanup code in 10c).

**New edges:**
- `iteration_step` exit → `process_deferred_openrelik_requests` (if `deferred_openrelik_requests` non-empty AND `openrelik_tools` available); else → existing exit dispatcher (verify / synthesise / compile)
- `process_deferred_openrelik_requests` → analyst chose `proceed:` → `submit_openrelik_jobs` (deferred-mode flag set on each job entry)
- `process_deferred_openrelik_requests` → analyst chose `skip` / `cancel-all` / `defer-to-end` → existing exit dispatcher
- `attach_openrelik_artifacts` → if any `pending_analysis` cleared AND verifier-skipped findings now eligible → re-enter `verify_findings` (one re-fire max); else → existing exit dispatcher
- `verify_findings` exit dispatcher → if `deferred_openrelik_requests` non-empty → `process_deferred_openrelik_requests`; else current routing
- `compile_report` entry guard → if `deferred_openrelik_requests` non-empty → `process_deferred_openrelik_requests` (one final pass)

**Tests:** new `tests/graph/test_openrelik_inline.py` — runner dispatches cheap/medium retrieval+analysis via `openrelik_invoke`; timeout returns `None`; `OpenRelikArtifact` metadata appended to state, summary populated, source finding's evidence updated. New `tests/graph/test_openrelik_deferred.py` — deferred queue fills from runner; HITL #5a all four branches; artifacts attach to source findings; `pending_analysis` clears; verification re-fires after clearing (and only once); each cancellation policy fires on the correct terminal-state transition; iteration-cap final-pass timeout defaults to `cancel-all`.

**Approval gate.** Inline cheap/medium dispatch works end-to-end against the mock; expensive dispatch routes through deferred queue + HITL #5a; verification skip-and-rerun works for `pending_analysis` (capped at one re-fire); cancellation policies fire on iteration cap, analyst accept, and abort; report carries `pending_analysis` annotations for cancelled requests.

---

## Step 11 — OpenRelik integration (real Go CLI)

**Goal:** replace `MockOpenRelikTools` with a real implementation that shells out to the OpenRelik Go CLI client.

**Files**: edit `ghost_investigator/tools/openrelik_tools.py`, edit `investigator_config.yaml`, edit CLI / docs.

**Implementation choice (per project memory `feedback_skill_over_mcp`):** shell out to the Go CLI rather than building a Python OpenRelik client or an MCP server. The CLI exposes `--json-output`; we parse JSON.

- `RealOpenRelikTools(OpenRelikTools)`:
  - `__init__(cli_path, server_url, api_token, default_workflow_id)` — paths/credentials from YAML config.
  - `discover_capabilities() -> tuple[OpenRelikCapability, ...]` — calls server's manifest endpoint via the CLI (e.g., `openrelik-go-client capabilities list --json-output`), parses tools/workflows into `OpenRelikCapability` records. Maps server-side categories to our `collection`/`retrieval`/`analysis` taxonomy; unknown categories are logged and skipped.
  - `submit_job(capability_name, params) -> JobId` — `subprocess.run(["openrelik-go-client", "workflow", "run", capability_name, ..., "--json-output"])`, parse stdout, return job ID.
  - `poll_job(job_id) -> JobStatus` — same pattern, status query subcommand.
  - `fetch_results(job_id) -> JobResult` — pull artifact metadata + locations; payload shape determined by the capability's `output_kind`.
  - `invoke_blocking(capability_name, params, timeout_s) -> JobResult` — submit + poll inline with hard timeout; used by the runner's inline dispatch path (10c cheap/medium). For "submit-only" capabilities (no quick-poll mode) raises `TimeoutError` rather than blocking forever.
- Config additions in `investigator_config.yaml`: `openrelik:` block with `enabled`, `cli_path`, `server_url`, `api_token_env_var`, `default_workflow_id`, `max_polls`, `poll_interval_s`, `max_gather_minutes`, `inline_timeout_s`, `gate_inline`, `deferred_final_pass_timeout_s`.
- CLI flag: `--enable-openrelik` (also surfaceable per-question).
- Failure handling: any `subprocess.CalledProcessError` or JSON parse error logs WARNING. Discovery failure → empty manifest, investigation proceeds (no OpenRelik nodes fire). Per-job failure → that job's gap/request is dropped with an annotation; investigation continues without that data.
- Tests:
  - `tests/tools/test_openrelik_tools.py` — mock `subprocess.run`, exercise each Protocol method including `discover_capabilities` and `invoke_blocking`; verify category-mapping fallback for unknown server-side categories.
  - `tests/e2e/test_openrelik_e2e.py` — gated by env var `OPENRELIK_E2E=1`; runs against a real OpenRelik test server if available, otherwise skips. Validates collection (10b), inline retrieval (10c cheap), and deferred analysis (10c expensive) end-to-end with real artifacts.
- Documentation: update `.claude/docs/configuration.md` and `.claude/docs/architecture.md` to cover the OpenRelik integration; add a `.claude/docs/openrelik.md` page covering CLI install, server config, capability-pinning behaviour, supported workflow categories, HITL gates #5 and #5a, failure modes.

**Approval gate.** Real OpenRelik discovery, collection, inline-retrieval, inline-analysis, and deferred-analysis paths all work end-to-end on a representative test sketch; failure paths (CLI missing, server unreachable, manifest malformed, job timeout) degrade gracefully without breaking the investigation.

---

## Verification (end-to-end, before merge of Steps 1–9)

- `~/tsenv/bin/pytest tests/` — full suite passes (per project memory: activate `~/tsenv` first).
- `~/tsenv/bin/pytest tests/graph/ tests/e2e/test_graph_equivalence.py -v` — graph-specific suite green.
- Manual run on a real Timesketch sketch via CLI: `~/tsenv/bin/python -m ghost_investigator.cli investigate --question "..." --sketch-id <N>`. Confirm CLI UX unchanged.
- HITL pause/resume manual test: trigger `consult_post_verification` on a scenario known to fail verification; confirm CLI prompts analyst; confirm investigation resumes correctly with response folded into state.
- Checkpoint migration manual test: take an existing in-flight `checkpoint.json`, run the migrated CLI, confirm investigation resumes from the same iteration with no work lost.
- Token usage spot-check (per project memory `feedback_token_usage_review`): confirm no new uncapped LLM inputs slip in via node-level mutations, no DSPy modules re-instantiated outside `ModuleFactory`.

Steps 10a, 10b, 10c, and 11 each have their own approval gates and verification at the end of their sections.

## Risks (top 5)

1. **Audit log continuity.** Today `_audit(...)` is sprinkled throughout the orchestrator. Step 9 moves audit emission to Burr `Hook` so it fires once per state transition. Confirm against `tests/test_audit.py`.
2. **Callback re-binding on resume.** `human_query_fn`, `notify_fn`, `audit_logger` are not checkpointed. `RunContext` constructor validates non-None; entry node asserts. On resume verify `audit_log.jsonl` ends at a complete JSONL line; truncate to last newline if not.
3. **Checkpoint corruption.** Legacy code recovers gracefully (`load_checkpoint` returns None → fresh start). Framework SQLite may refuse to open. Mitigation in Step 9.
4. **Non-determinism in equivalence tests.** Some legacy code paths produce list orderings that depend on dict iteration / agent module call timing. The equivalence assertion must canonicalise: sort `findings` by `(sub_question, status)`, sort `entities_discovered` by `canonical`. Build into `_canonicalise_for_equivalence(result_dict)` helper in Step 8.
5. **OpenRelik blast radius (Steps 10a/10b/10c–11).** OpenRelik jobs can run long, fail in novel ways, pollute the sketch with low-quality data, or invoke unintended expensive analyses (decompilers, volatility plugins). Mitigations: capability manifest pinned at run start (no surprise tools mid-run), HITL gate #5 before any collection submission, HITL gate #5a before any expensive-analysis batch, bounded poll budget, hard timeout on inline cheap/medium dispatch, deferred-batch final-pass timeout defaulting to `cancel-all`, graceful degradation on discovery failure (empty manifest → no OpenRelik nodes fire), graceful degradation on CLI/server failure (per-job drop + annotation), ingest goes through existing Timesketch APIs (so quality controls there still apply), every OpenRelik artifact and ingested batch tagged in audit log with `capability_name` and `job_id` so downstream readers can trace provenance, artifact bytes spilled to disk (never in checkpointed state) so token-budget regressions cannot sneak in via large reports.

---

## Critical files

- `/Users/kiddi/dev/ghost/ghost_investigator/agents/orchestrator.py` — replaced (facade only, ~80 lines)
- `/Users/kiddi/dev/ghost/ghost_investigator/loop_driver.py` — unchanged in v1; Step 10c extends `LoopDriverDeps` Protocol with `openrelik_invoke(capability_name, params, timeout_s)` and adds capability-aware dispatch in the runner (cheap/medium → inline; expensive → enqueue `DeferredAnalysisRequest`)
- `/Users/kiddi/dev/ghost/ghost_investigator/state.py` — unchanged, reused for migration
- `/Users/kiddi/dev/ghost/ghost_investigator/module_factory.py` — unchanged, injected via `RunContext`
- `/Users/kiddi/dev/ghost/ghost_investigator/audit.py` — small change in Step 9 (Hook-driven emission)
- `/Users/kiddi/dev/ghost/ghost_investigator/cli.py` — small change in Step 6 (HITL host loop); flag added in Step 11
- `/Users/kiddi/dev/ghost/ghost_investigator/tools/openrelik_tools.py` — new in Step 1 (capability-aware Protocol + dataclasses: `OpenRelikCapability`, `OpenRelikArtifact`, `DeferredAnalysisRequest`, `JobId`, `JobStatus`, `JobResult`), `MockOpenRelikTools` added in Step 10a, real `RealOpenRelikTools` in Step 11
- `/Users/kiddi/dev/ghost/ghost_investigator/graph/openrelik_capabilities.py` — new in Step 10a (discover node, capability pinning, prompt-injection helper)
- `/Users/kiddi/dev/ghost/ghost_investigator/graph/data_sufficiency.py` — new in Step 2 (v1 no-op pass-through), expanded in Step 10b with collection-flow nodes (assess/check/consult/submit/poll/route/ingest)
- `/Users/kiddi/dev/ghost/ghost_investigator/graph/openrelik_analysis.py` — new in Step 10c (`process_deferred_openrelik_requests`, `attach_openrelik_artifacts`, cancellation policies)
- `/Users/kiddi/dev/ghost/ghost_investigator/sigs/data_requirements.py` — new in Step 10b (`AssessDataRequirements`, `ClassifyDataGap`)
- `/Users/kiddi/dev/ghost/ghost_investigator/sigs/artifact_summary.py` — new in Step 10a (`SummariseArtifact`)
- `/Users/kiddi/dev/ghost/tests/e2e/conftest.py` — extended for equivalence harness in Step 8
