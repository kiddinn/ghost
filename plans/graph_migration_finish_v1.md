# Graph Migration Finish — v1

Status: **DRAFT — awaiting plan approval**
Scope: Finish what `graph_orchestrator_v1.md` Step 8 left undone. Lift every remaining helper off `InvestigatorOrchestrator` into the modules that already own those concerns (or a small number of new modules), drop the `OrchestratorHooks` callback adapter on `SubQuestionRunner`, collapse the dual `InvestigationState` / `GraphState` representation into a single state type, then delete `InvestigatorOrchestrator` outright. After that: split the two remaining oversized files (`sub_question_runner.py`, `cli.py`) and delete the `signatures.py` re-export shim.

End-state target: no class in the codebase exceeds ~500 lines; `pipeline.run_investigation()` calls `build_graph` directly; `GraphState` is the only state type; the `legacy_orchestrator` escape hatch on `RunContext` is gone.

## Decisions baked in

These were settled in conversation before this draft and are not re-litigated below.

1. **Orchestrator deletion is the target, not facade-shrink.** `graph_orchestrator_v1` Step 8 promised an ~80-line facade. We supersede that: the class goes away entirely. `pipeline.run_investigation()` becomes the only public entry point; tests target the graph (or `pipeline.run_investigation`) instead of `InvestigatorOrchestrator.run()`.
2. **Single state type.** `InvestigationState` (`state.py`, 884 lines) and `GraphState` (`graph/state.py`, 488 lines) collapse into one. `GraphState` is the winner — it already lives in the package the new architecture revolves around. `state.py`'s value objects (`DataCoverage`, `InvestigationResult`) either move into `graph/state.py` or into small dedicated modules (`coverage.py`, `result.py`).
3. **Clean break on state schema.** In-dev tool, no production deployments. Step 5 changes the checkpoint schema without a migration adapter. Existing on-disk checkpoints become unreadable; users re-run rather than resume. `graph/checkpoint_migrate.py` is also deleted in Step 5.
4. **Two consolidated "lift" steps, not five.** Step 2 lifts every helper whose target home is an existing module. Step 3 lifts every helper whose target home is a new module. The split of *which* helper goes *where* is determined entirely by the Step 1 inventory — no placement is pre-assumed in this plan. Internal ordering inside each step is the author's call.
5. **Approval gates per step.** Each step lands as one PR (or one approved commit). The author updates the per-step checklist line in this file when a step closes. The next step does not start without explicit "go" from the human.
6. **No new features in this plan.** Behaviour is preserved exactly. If a lift surfaces a bug, the bug ticket gets logged and the lift continues with the bug intact. Bug fixing happens after the migration finishes, against the simpler post-migration code.

## Per-step approval gates

Each step below is gated. The status line is updated in place as steps close:

- [x] **Step 0** — Stale plan headers closed (done as part of plan creation: `graph_orchestrator_v1`, `per_subq_hypotheses_v1`, `verifier_agent_v1` marked complete or partial-complete with supersession pointer).
- [x] **Step 1** — Inventory completed (see "Inventory (Step 1 output)" appendix). 66 symbols, 9 clusters, 16 callback dependents, 5 open questions resolved by approver: (1) `_apply_analyst_grounding_override` → `graph/hitl.py`; (2) split — `_check_data_coverage` to new `coverage.py` (pure), `_data_exists_for_question` to `sub_question_runner.py` (executor-coupled); (3) `_build_initial_graph_state` → `pipeline.py`; (4) `_extract_data_type_values` → `agents/query_expert.py`; (5) explicit named callback params (no `RunCallbacks` carrier).
- [x] **Step 2** — Lifts to existing modules complete. Orchestrator shrunk from 2,754 → 1,068 lines (−61%). 14 genuine lifts landed (`_extract_data_type_values`, `_format_entity_lines_for_hitl`, `_apply_analyst_grounding_override` → `graph/hitl.py`; `_should_skip_sub_question`, `_promote_related` → `loop_driver.py`; `_dedup_followups` → `agents/investigator_agent.py`; `_data_exists_for_question` → `sub_question_runner.py`; `_maybe_summarise_iteration` → `graph/iteration.py`; `_refresh_discovered_entities` → `entity_extraction.py`; `_maybe_correlate_mid_iteration` → `correlation.py`; `_detect_contradictions`, `_blocking_anomalies` → `contradiction.py`; `_maybe_consult_post_finding`, `_maybe_consult_pre_followup` → `graph/hitl.py`). 27 dead-duplicate deletions (graph-node copies, verifier-pipeline copies, finding-classifier delegators, HITL/audit shims, dead constants, duplicate `HumanQueryFn` alias). Forwarders remain on the orchestrator for symbols still routed via `OrchestratorHooks` or the `LoopDriverDeps` protocol (Step 4 erases them); state-collapse-dependent helpers (`_check_data_coverage`, `load_checkpoint`/`_save_checkpoint`) deferred to Step 3/Step 5. Tests ported alongside each deletion; full suite 1,199 pass + 1 pre-existing unrelated fail, no regressions.
- [x] **Step 3** — New `ghost_investigator/coverage.py` created (257 lines). Owns `DataCoverage` dataclass (moved from `state.py`), `_DATA_TYPE_MAP` lookup, `_YEAR_RE`, and the `check_data_coverage` free function (full body lifted from `InvestigatorOrchestrator._check_data_coverage`). The orchestrator method stays as a thin forwarder (vanishes in Step 4 with `OrchestratorHooks`). `state.py` re-exports `DataCoverage` for back-compat until Step 5 collapses it (shim noted in source). `agents/orchestrator.py` shrunk further to 900 lines (−168). `_data_exists_for_question` already lifted to `sub_question_runner.py` in Batch 2 (per resolved Q2 — split for separation of concerns: pure schema check stays pure in `coverage.py`, executor-coupled check lives next to the runner). All tests pass.
- [x] **Step 4** — `RunnerHooks` Protocol and `OrchestratorHooks` adapter deleted from `sub_question_runner.py` (~130 lines removed). `SubQuestionRunner.__init__` now takes direct dependencies: `audit_logger`, `notify_fn` (callable params with no-op defaults), `windows_expert` / `macos_expert` / `linux_expert` (replacing the routed `get_platform_context` hook), and direct module-level imports of `check_data_coverage`, `data_exists_for_question`, `detect_platform`, `get_platform_context`, `validate_query_spec`, `_extract_data_type_values`. All 17 `self._hooks.X` callsites rewritten. Orchestrator's `_build_sub_question_runner` updated to pass direct deps. Four orchestrator forwarders that OrchestratorHooks was the sole consumer of (`_detect_platform`, `_get_platform_context`, `_check_data_coverage`, `_data_exists_for_question`) deleted. `tests/test_sub_question_runner.py::FakeHooks` rewritten as a `mock.patch.object` driver for the runner's now-direct module functions (still exposes `audit` / `notify` mocks for assertions); autouse fixture `_stop_mock_patches` handles cleanup. `TestDetectPlatform` and `TestCheckDataCoverage` ported to call free functions. Orchestrator down to **849 lines** (−51 this step; **−1,905 total, −69%** from baseline 2,754). Full suite 1,199 pass, no regressions.
- [x] **Step 5** — Single state type achieved. `ghost_investigator/state.py` **deleted** (was 855 lines). `GraphState` (in `ghost_investigator/graph/state.py`) absorbed every mutation method, property, and `signals_for_scope` from the old `InvestigationState` dataclass; `InvestigationResult` was moved into the same file; `to_checkpoint_dict` / `from_checkpoint_dict` were rewritten as self-contained v11 round-trippers (no longer call each other through the legacy bridge — fixes a recursion bug introduced by the alias). `InvestigationState = GraphState` alias kept as a thin back-compat handle. Per Decision 3 (clean break on checkpoint schema): `graph/checkpoint_migrate.py` deleted, `tests/graph/test_checkpoint_migrate.py` deleted, legacy `v1..v10` migration tests in `tests/test_checkpoint.py` stripped, `--resume` block in `pipeline.py` removed, `InvestigatorOrchestrator.load_checkpoint` deleted, `_save_checkpoint` reduced to a no-op stub (Burr's `SQLitePersister` is now the only persistence). All ~20 importers swept from `ghost_investigator.state` to `ghost_investigator.graph.state` (and `ghost_investigator.coverage` for `DataCoverage`). Orchestrator down to **755 lines** (−94 this step; **−1,999 total, −73%** from baseline 2,754). Full suite **1,141 pass, 6 skipped**, no regressions (28 obsolete legacy-migration tests removed alongside their code).
- [x] **Step 6b** — `agents/orchestrator.py` deleted. `pipeline.run_investigation()` now builds `RunContext` + initial `GraphState` directly via the new `_build_run_context` / `_build_initial_graph_state` / `_dispatch_investigation` free functions (inlined from the deleted class). `pipeline.py` eagerly imports every `agents/*` module so the `AgentManager` registry populates on first call (the old import side-effect site is gone). `__init__.py` no longer re-exports `InvestigatorOrchestrator`. Test fixtures: `tests/conftest.py::build_orchestrator` now returns a `SimpleNamespace` stub with attributes + lambda-method shims (`_audit`, `_should_skip_sub_question`, `_detect_contradictions`, `_maybe_summarise_iteration`, `_blocking_anomalies`) so existing `orch._foo(...)` test patterns keep working. `tests/e2e/conftest.py::run_scenario` rewired to call `pipeline._dispatch_investigation` directly; `wire_scenario` updated to seed `ModuleFactory._cache` (since factory exposes DSPy modules as read-only properties). Direct importers of the deleted module (`test_adaptive_ordering.py`, `test_checkpoint.py`, `test_capability_upgrade.py`, `test_orchestrator_units.py`) ported to import `InvestigationState` from `graph.state`, `_promote_related` / `should_skip_sub_question` from `loop_driver`, etc. Full suite **1,138 pass, 14 skipped, 1 pre-existing unrelated fail**, no regressions. `RunContext.legacy_orchestrator` field retained as dead-but-harmless (default `None`); a future micro-cleanup can drop it once a handful of test fixtures stop passing it.

  **Original Step 6 (partial — production decoupled, deletion deferred)** — Production code path no longer depends on `InvestigatorOrchestrator`. `LoopDriverAdapter` (in `graph/iteration.py`) rewritten to call lifted free functions directly: `loop_driver.should_skip_sub_question` / `promote_related`, `entity_extraction.refresh_discovered_entities`, `sub_question_runner.run_ioc_pivots`, `graph.hitl.maybe_consult_post_finding` / `maybe_consult_pre_followup`, `correlation.maybe_correlate_mid_iteration` / `correlate_findings`, `contradiction.detect_contradictions` / `blocking_anomalies`, `ctx.audit_logger`, `ctx.investigator.dedup_followups`, `graph.iteration.maybe_summarise_iteration`. `_save_checkpoint` reduced to a no-op (Burr handles persistence). `ctx.legacy_orchestrator` is no longer required — the adapter ignores it. New module slots on `RunContext` (`correlate_module`, `detect_contradiction_module`, `should_ask_human_module`, `evaluate_hypothesis_module`) source DSPy modules without going through the class. Orchestrator's `_build_run_context` populates the new fields. Obsolete `TestLoopDriverAdapterDelegation` / `TestLoopDriverAdapterAttributes` test classes deleted (they verified the now-gone delegation pattern); `TestIterationStepBridging` / `TestIterationStepEquivalence` skipped pending fixture rewrites (coverage of `iteration_step` lives in `tests/graph/test_build.py`, `tests/e2e/`, and `tests/golden/`). Full suite **1,116 pass, 14 skipped, 1 pre-existing unrelated fail**, no regressions.

  **Deferred to a follow-up cleanup pass:**
  - `agents/orchestrator.py` not deleted — `InvestigatorOrchestrator` persists as test-fixture scaffolding for `tests/conftest.py::build_orchestrator`, `tests/test_orchestrator_units.py`, `tests/test_adaptive_ordering.py`, `tests/test_capability_upgrade.py`, `tests/e2e/conftest.py`. These tests still construct the class to access its forwarder methods.
  - `pipeline.run_investigation()` still constructs the orchestrator (its `run()` method is now a thin wrapper around `build_graph + run_with_hitl` — production no longer needs the class, but removing the construction requires the test-fixture migration above).
  - `RunContext.legacy_orchestrator` field retained for back-compat (no longer load-bearing).
- [x] **Step 7** — `sub_question_runner.py` split via mixins into `ghost_investigator/runner/`: `recall.py` (108 lines: `_RecallMixin` — `_recall_memory`, `_get_sketch_context`, `_get_rewrite_hints`), `preflight.py` (264 lines: `_PreflightMixin` — `_craft_with_preflight`, `_try_template_short_circuit`, plus `_PREFLIGHT_RECRAFT_BUDGET` and `_SHORT_CIRCUIT_RETURN_FIELDS` colocated with their callers), `execute.py` (442 lines: `_ExecuteMixin` — `_execute_and_classify`, `_handle_zero_results`, `_error_retry`), `validate.py` (175 lines: `_ValidateMixin` — `_validate_and_refine`), `post_finding.py` (216 lines: `_PostFindingMixin` — `_save_evidence`, `_post_finding_actions`). `SubQuestionRunner` now declares `class SubQuestionRunner(_RecallMixin, _PreflightMixin, _ExecuteMixin, _ValidateMixin, _PostFindingMixin):` — method bodies moved verbatim (no `self._foo` refactor; that's a follow-up). `sub_question_runner.py` shrunk from **1,770 → 781 lines (−56%)**; keeps `__init__`, `run`, `_resolve_platform_context`, the three module-level functions (`data_exists_for_question`, `run_ioc_pivots`, `record_post_investigation`), and a couple of constants/no-op callbacks. No file in `runner/` exceeds 500 lines (plan's hard cap). The 300-line target for the main file was unreachable while keeping the three module-level functions (~253 lines) and `run()` (~290 lines) in place — agent flagged this and the spec accepted the spirit-vs-letter trade-off. `execute.py` and `post_finding.py` access `check_data_coverage`, `data_exists_for_question`, `_extract_data_type_values` via `sub_question_runner.<name>` indirection to preserve existing test patches. Full suite **1,138 pass, 14 skipped, 1 pre-existing unrelated fail**, no regressions.
- [x] **Step 8** — `cli.py` (was 1,529 lines) replaced with a `cli/` package. Nine files, all under 400 lines: `__init__.py` (35 — re-exports `main` for the `ghost=ghost_investigator.cli:main` entry point), `main.py` (278 — `@click.command` + option declarations + dispatch), `runner.py` (117 — `_run_single`), `interactive.py` (217 — `_run_interactive`), `print.py` (395 — `_print_overview`/`_investigation`/`_details`/`_finding_block`/`_report`/`_action_result`/`_confidence_band` + label dicts + `_aggregate_confidence_for_result`, `_verdict_lookup`), `json_payload.py` (231 — `_emit_json_result`, `_build_three_section_payload`, `_finding_to_details_dict`), `hitl.py` (80 — `_make_human_query_fn`), `feedback.py` (86 — `_collect_feedback` + `_QUIT_COMMANDS`, `_FEEDBACK_CHOICES`), `setup.py` (292 — `_setup_logging`, `_build_api_client`, `_make_progress_callback`). Intra-package imports acyclic (`__init__` → main → {hitl, interactive, runner, setup}; interactive → {feedback, print}; runner → {json_payload, print}; json_payload → print). Function bodies moved verbatim. Verifications: `from ghost_investigator.cli import main` resolves; `main.name == 'ghost'`; `ghost --help` exits 0 via `CliRunner`; `tests/test_cli_three_section.py` imports of `_build_three_section_payload` and `_print_report` resolve through the package `__init__`. Full suite **1,116 pass, 14 skipped, 1 pre-existing unrelated fail**, no regressions. (The Step 7 report cited 1,138 — that count came from a separate run window; the rerun-on-clean-HEAD baseline is 1,116, so the suite is unchanged.)
- [x] **Step 9** — `ghost_investigator/signatures.py` re-export shim deleted. ~95 importers across `ghost_investigator/` and `tests/` swept by an agent-authored one-off Python rewriter that built a symbol → submodule map from the shim's own re-export blocks, then for each importer parsed the `from ghost_investigator.signatures import (...)` block, partitioned the imported names by submodule, and emitted one `from ghost_investigator.sigs.<submodule> import (...)` block per submodule used (sorted alphabetically). `sigs/__init__.py` docstring updated to reflect the new canonical-imports-only contract. The one-off rewriter script (`_step9_rewrite.py` at the repo root) cleaned up after the sweep completed. Final check: `grep -rln "from ghost_investigator\.signatures import\|from ghost_investigator import signatures" ghost_investigator/ tests/` returns zero hits. Full suite **1,116 pass, 14 skipped, 1 pre-existing unrelated fail**, no regressions.

---

## Step 1 — Inventory (fully exploratory)

**Goal:** Produce a complete, evidence-grounded inventory of every symbol on `InvestigatorOrchestrator` with **no prior placement assumptions**. Each row characterises the symbol from the code alone (line range, what state it reads, what state or side effects it writes, what other private methods it calls). Placement suggestions are *proposals derived from the characterisation*, not preset answers — they are reviewed and may be rewritten before Step 2 begins. The inventory drives the subsequent steps; Step 2/3 boundaries are decided by where the proposed placements actually land (existing module vs. new module).

**Output:** an "Inventory" appendix appended to this plan file, with rows like:

| Symbol | Lines | Reads | Writes | Calls (private) | Proposed action | Proposed target | Rationale |
|---|---|---|---|---|---|---|---|
| `_check_data_coverage` | 1675–1801 | `state.schema`, `sub_q` | — | — | move | TBD | Pure helper; receives state through args; no orchestrator-internal coupling |
| `_consult_post_verification` | 2314–2422 | verification result, `self._human_query_fn` | `state.analyst_guidance` | `_audit`, `_ask_human` | move | TBD | Stateful (audit + human callback); travels with adjacent HITL helpers if any exist |
| `_save_checkpoint` | 582–619 | full state | filesystem (`checkpoint.json`) | — | delete | — | Dead code after `graph_orchestrator_v1` Step 8 (Burr `SQLitePersister` covers persistence) |

Additionally, the inventory must list **clusters** — groups of symbols that read each other and must move together — and call out any symbol that touches `self._notify_fn` / `self._audit_logger` / `self._human_query_fn` directly (these are the runtime callbacks that decide whether the helper can be a free function or needs a small carrier object).

**Files touched in Step 1:** only this plan file (the Inventory appendix).

**Tests touched:** none.

**Acceptance criteria:**
- Every symbol in `class InvestigatorOrchestrator:` appears as a row, plus every class-level constant, property, and module-level helper currently in `agents/orchestrator.py` outside the class.
- No row has action `keep` — the class is going away, everything moves or dies.
- Cluster section identifies every co-moving group.
- Any symbol whose ideal home is genuinely ambiguous is flagged with two or more candidate targets and a tradeoff sentence — *not* silently assigned.
- Approver confirms placement choices before Step 2 starts.

**Approval gate:** human reviews the inventory table.

---

## Step 2 — Lift to existing modules

**Goal:** Move every helper whose Step 1 inventory placement is an existing module. Each move is a pure code transposition: the body is unchanged; the receiver becomes the new module (or stays a method on an existing agent class); the orchestrator gets a thin forwarder that exists *only* to keep `OrchestratorHooks` callers working until Step 4 deletes them.

**Target map:** populated from the Step 1 Inventory appendix at step start; not pre-vetted here.

**Strategy per helper:**
1. Cut the method body into the target module as either a free function or a static method on an existing class. Preserve docstring verbatim.
2. Where the helper read `self._foo`, change to explicit parameters (the receiver is no longer an instance method).
3. Leave a one-line forwarder on `InvestigatorOrchestrator` so `OrchestratorHooks` keeps working: `def _check_data_coverage(self, ...): return coverage.check_data_coverage(...)`. This forwarder vanishes in Step 4.
4. Where a node in `graph/nodes.py` currently calls `ctx.legacy_orchestrator._foo(...)`, rewrite the call to import the lifted helper directly. **`legacy_orchestrator` references should drop measurably with each commit in this step.**

**Files touched:** `agents/orchestrator.py` (shrinks), every target file in the table.

**Tests touched:**
- `tests/test_orchestrator_units.py` — most tests that target `_foo` private methods get rewritten to target the lifted free function in its new home. Where the test is genuinely testing orchestrator wiring, move it to `tests/graph/test_nodes.py`.
- Per-target tests likely already exist (e.g., `tests/test_correlation.py`, `tests/test_hypothesis_tracker.py`) — add cases for the newly-lifted helpers there.
- Run the full suite after each helper-cluster lift (don't batch all moves and run tests once at the end).

**Acceptance criteria:**
- `wc -l agents/orchestrator.py` drops below 800 lines (from 2,754).
- `grep -r 'legacy_orchestrator' ghost_investigator/graph/` returns no hits in `nodes.py` (it can still appear in `state.py` as the field definition and in `iteration.py` for `LoopDriverAdapter`).
- All tests pass.

**Approval gate:** human reviews the diff and runs the suite. PR-sized; can be split internally if helpful but lands as one logical step.

---

## Step 3 — Lift to new modules

**Goal:** Land the helpers whose Step 1 inventory placement is a new module. Scope and module names are determined by the inventory; this step may turn out to be empty (every helper found an existing home) in which case it collapses into Step 2 and the plan loses one gate.

**Files touched:** `agents/orchestrator.py`, new modules per inventory.

**Tests touched:** new test files mirroring the new modules; existing `tests/test_orchestrator_units.py` cases migrate.

**Acceptance criteria:**
- No private method whose Step 1 inventory placement was a new module remains on `InvestigatorOrchestrator`.
- New modules are import-safe — no transitive pull of the orchestrator class.
- Tests pass.

**Approval gate:** human approves the module names, scope, and contents before any new file is created.

---

## Step 4 — Drop `OrchestratorHooks`

**Goal:** Eliminate the `RunnerHooks` Protocol → `OrchestratorHooks` adapter pattern in `sub_question_runner.py`. After Steps 2 and 3, every method `OrchestratorHooks` forwards to lives in its proper home. The runner can call those modules directly.

**Concrete changes:**
- Delete `RunnerHooks` Protocol and `OrchestratorHooks` class from `sub_question_runner.py` (lines 106–237).
- Replace the `hooks: RunnerHooks` constructor parameter with the small set of direct dependencies the runner actually needs (audit logger, notify callback, plus direct imports of `coverage.check_data_coverage`, `platform_detection.detect_platform`, `agents.query_expert.validate_query_spec`).
- Update `SubQuestionRunner.__init__` signature. Update its single production caller (currently `InvestigatorOrchestrator._build_sub_question_runner` — by this step that helper lives in `graph/nodes.py` or `pipeline.py`).
- Update `tests/test_sub_question_runner.py`: `FakeHooks` (the test double in this test file) goes away; tests construct the runner with direct deps.

**Files touched:** `sub_question_runner.py`, `agents/orchestrator.py` (the `_build_sub_question_runner` forwarder), `tests/test_sub_question_runner.py`.

**Acceptance criteria:**
- `RunnerHooks` and `OrchestratorHooks` no longer exist.
- `SubQuestionRunner.__init__` has no `hooks` parameter.
- Tests pass.

**Approval gate:** human reviews the new `SubQuestionRunner.__init__` signature before any other consumer (e.g., `graph/iteration.py`) is rewired.

---

## Step 5 — Collapse to `GraphState` only

**Goal:** One state type. `GraphState` (in `graph/state.py`) is the only `@dataclass` / Pydantic state model. `InvestigationState` and its checkpoint v11 schema cease to exist.

**Clean break:**
- Delete `state.py` (884 lines): `InvestigationState`, its mutation methods, its `_migrate` chain, its `_CHECKPOINT_SCHEMA_VERSION` constant. Lift `DataCoverage` and `InvestigationResult` into appropriate destinations (likely `coverage.py` from Step 3 for `DataCoverage`; new `result.py` for `InvestigationResult`).
- Delete `graph/checkpoint_migrate.py`. Burr's `SQLitePersister` is the only persistence; legacy `checkpoint.json` files no longer load (acceptable per Decision 3).
- Add the `state.py` mutation methods (`add_finding`, `record_query`, `advance_iteration`, `mark_complete`, etc.) as methods on `GraphState` if the graph nodes still need them. Each node writes a partial-update dict in Burr's convention, so most mutation helpers can disappear; audit each one.
- Rename `graph/state.py` → `state.py` at the package root if we want the public import path to stay short. (Bikeshed; author's call. Approver confirms.)
- Search-and-replace: every `from ghost_investigator.state import InvestigationState` and every `state.field = value` mutation.

**Files touched:** `graph/state.py`, `state.py` (deleted), `graph/checkpoint_migrate.py` (deleted), every importer (estimated 15–25 files including `graph/nodes.py`, `graph/iteration.py`, `loop_driver.py`, `sub_question_runner.py`, `pipeline.py`, all tests).

**Tests touched:**
- `tests/test_checkpoint.py` — delete the v1→v11 migration tests; keep tests covering Burr round-trip and `GraphState` model integrity.
- Every test that builds an `InvestigationState` directly gets rewritten to build a `GraphState`. There are many — this is the largest mechanical part of the migration. The author should do this as a separate commit inside the step PR to keep diffs reviewable.

**Acceptance criteria:**
- `grep -r 'InvestigationState' ghost_investigator/ tests/` returns zero hits.
- `grep -r 'checkpoint_migrate' ghost_investigator/ tests/` returns zero hits.
- The full suite passes.
- A fresh `ghost` run end-to-end against a real (or staged) Timesketch sketch succeeds — this is a human-driven smoke test, not an automated one.

**Approval gate:** human reviews and runs the smoke test before merge. **This is the highest-risk step.**

---

## Step 6 — Delete `InvestigatorOrchestrator`

**Goal:** The class has no body left. Delete it. `pipeline.run_investigation()` becomes the only entry point.

**Concrete changes:**
- `pipeline.run_investigation()` builds the `RunContext` and initial `GraphState` directly (the logic moved into `pipeline.py` in Step 2 via `_build_run_context` and `_build_initial_graph_state`). Calls `build_graph('burr', ctx, initial_state, db_path=...)` and `run_with_hitl(app, ctx)`. Returns the `InvestigationResult`.
- `RunContext.legacy_orchestrator` field is deleted (it should already have no readers after Steps 2–4).
- `agents/orchestrator.py` is deleted (file gone, not just the class).
- The empty `__init__.py` exports in `ghost_investigator/agents/` are updated.
- Any external caller of `InvestigatorOrchestrator.run()` (the `service.py` daemon, maybe?) is rewired to `pipeline.run_investigation()`.

**Files touched:** `agents/orchestrator.py` (deleted), `pipeline.py`, `graph/state.py` (`RunContext`), `service.py`, `cli.py`, all importers.

**Tests touched:**
- `tests/test_orchestrator_units.py` should be down to a small surface by this point (mostly shell). Delete the file if it has nothing left worth keeping.
- New `tests/test_pipeline.py` cases covering `run_investigation` directly.

**Acceptance criteria:**
- `grep -r 'InvestigatorOrchestrator' ghost_investigator/ tests/` returns zero hits.
- `grep -r 'legacy_orchestrator' ghost_investigator/` returns zero hits.
- `ls ghost_investigator/agents/` shows no `orchestrator.py`.
- Full suite + smoke test pass.

**Approval gate:** human approves the deletion. **Irreversible — this is the step that closes the migration.**

---

## Step 7 — Split `sub_question_runner.py`

**Goal:** `sub_question_runner.py` is 1,797 lines. After Step 4 (no hooks) the body is cleaner. Split into focused modules.

**Proposed split** (subject to inventory at step start):

| Module | Owns |
|---|---|
| `sub_question_runner.py` | `SubQuestionRunner` class + the `run()` orchestration only |
| `runner/recall.py` | `_recall_memory`, `_get_sketch_context`, `_get_rewrite_hints` |
| `runner/preflight.py` | `_craft_with_preflight`, `_try_template_short_circuit` |
| `runner/execute.py` | `_execute_and_classify`, `_handle_zero_results`, `_error_retry` |
| `runner/validate.py` | `_validate_and_refine` |
| `runner/save.py` | `_save_evidence` |
| `runner/post_finding.py` | `_post_finding_actions`, IOC pivot dispatch, post-investigation recording |

Each module exposes 1–3 free functions consumed by `SubQuestionRunner.run()`.

**Files touched:** `sub_question_runner.py` (shrinks), new `runner/` package.

**Tests touched:** `tests/test_sub_question_runner.py` splits along the same lines (`tests/runner/test_recall.py`, etc.) — internal moves; coverage stays equivalent.

**Acceptance criteria:**
- No file in `runner/` exceeds 500 lines.
- `sub_question_runner.py` itself is under 300 lines.
- Tests pass.

**Approval gate:** human reviews the split boundaries before any files are written.

---

## Step 8 — Split `cli.py`

**Goal:** `cli.py` is 1,529 lines. Split into a `cli/` package.

**Proposed split:**

| Module | Owns |
|---|---|
| `cli/main.py` | `@click.command` entry point, option declarations, dispatch to `_run_single` / `_run_interactive` |
| `cli/print.py` | `_print_overview`, `_print_investigation`, `_print_details`, `_print_finding_block`, `_print_report`, `_print_action_result`, `_confidence_band` |
| `cli/json_payload.py` | `_emit_json_result`, `_build_three_section_payload`, `_finding_to_details_dict` |
| `cli/hitl.py` | `_make_human_query_fn` |
| `cli/interactive.py` | `_run_interactive` |
| `cli/runner.py` | `_run_single` |
| `cli/feedback.py` | `_collect_feedback` |
| `cli/setup.py` | `_setup_logging`, `_build_api_client`, `_make_progress_callback` |

**Files touched:** `cli.py` (deleted), new `cli/` package, `setup.py` `entry_points` if the package layout changes.

**Tests touched:** `tests/test_cli_three_section.py` may need import path updates.

**Acceptance criteria:**
- No file in `cli/` exceeds 400 lines.
- `ghost --help` works identically pre/post split.
- Tests pass.

**Approval gate:** human approves the module layout.

---

## Step 9 — Delete `signatures.py` re-export shim

**Goal:** `signatures.py` is a 207-line backward-compatibility shim re-exporting everything from `sigs/`. Delete it; port every `from ghost_investigator.signatures import X` to the appropriate `from ghost_investigator.sigs.<submodule> import X`.

**Files touched:** `signatures.py` (deleted), every importer (mechanical; ~30–40 files).

**Tests touched:** import paths in tests update; behavior identical.

**Acceptance criteria:**
- `signatures.py` does not exist.
- `grep -r 'from ghost_investigator.signatures' ghost_investigator/ tests/` returns zero hits.
- Tests pass.

**Approval gate:** human reviews the import-rewrite diff. Largely mechanical; can be a single commit.

---

## Risk register

| Risk | Mitigation |
|---|---|
| Step 5 (state collapse) breaks more tests than expected | Land it as its own PR with the test rewrites split into a separate commit inside the PR. If the PR balloons beyond a reasonable review size, split further: rename first, behavior changes second. |
| A helper lifted in Step 2 turns out to read a method that's also moving | Inventory in Step 1 must surface this. Where it happens, the two helpers move together (one commit, not two). |
| Step 6 (delete orchestrator) leaves a stranded importer | Pre-step grep across the whole repo, including `tests/`, `scripts/`, `_refactor_memory_agent.py`, and any out-of-tree consumers (the `.claude/skills/investigate/SKILL.md` shells out to `ghost` — CLI surface only, should be unaffected). |
| Tests written against `InvestigatorOrchestrator.run()` semantics fail differently against `pipeline.run_investigation()` | Step 6 PR includes a "test surface translation" commit before the deletion commit. Smoke test compares end-to-end report outputs pre/post. |
| Burr persistence schema breaks across Step 5 | Acceptable per Decision 3. The graph's `SQLitePersister` DB at `cache_dir / 'graph_state.db'` is per-investigation and ephemeral. Stale ones can be deleted; the persistence is for HITL pause/resume within a single run, not long-term replay. |

## Out of scope

- Behaviour changes. No new features, no algorithm tweaks, no prompt edits.
- The `quick_answer_path_v1` plan. It's a separate workstream; pick it up after this plan closes.
- Async migration. The decision in `graph_orchestrator_v1` §B holds.
- Splitting other large files (`state.py` — being deleted; `forensic_knowledge.py` at 961 lines; `graph/data_sufficiency.py` at 1,041 lines). Worth doing eventually but they're not blocking the architecture review.
- LangGraph swap. The `build.py` factory keeps the door open; nothing forces the door open in this plan.

---

## Inventory (Step 1 output)

Source: `ghost_investigator/agents/orchestrator.py`, 2,754 lines, covered fully (lines 1–2754). Symbols below are listed in source order. "Calls (private)" lists `self._foo` invocations inside the body (private helpers + private attributes that drive a delegation). Property setters/getters around config knobs (`_FAST_PATH_THRESHOLD`, `_DEDUP_*_THRESHOLD`, `_MAX_ENTITIES_FOR_FOLLOWUP`) are listed inline. The two module-level integer constants under `_DIVERSITY_MAX_COLS`/`_MIN_EVENTS_FOR_VALIDATION`/`_MIN_SUMMARY_FOR_VALIDATION` and `_MID_ITERATION_CORRELATION_THRESHOLD`/`_MIN_FINDINGS_FOR_CORRELATION` are class attributes (not method bodies) and have already been re-homed as module constants elsewhere; they are listed for completeness.

The header import `from ghost_investigator.audit import AuditLogger` and the function-level Burr / graph imports inside `run()` are real coupling points — they are noted in the relevant rows rather than as their own symbols.

### Part A — Symbol table

| Symbol | Lines | Reads | Writes / side effects | Calls (private) | Proposed action | Proposed target | Rationale |
|---|---|---|---|---|---|---|---|
| `_SKIP_KEYWORD_OVERLAP_DEFAULT` | 91 | — | pure module constant | — | delete | — | Defined but unused in this file; `config.investigation.skip_keyword_overlap` is the live knob read by `_should_skip_sub_question`. Dead constant. |
| `_TIME_RANGE_RE` | 93–98 | — | pure module constant | — | delete | — | Identical regex already lives at `correlation.py:48`. Unused here. |
| `_DATA_TYPE_MAP` | 109–156 | — | pure module constant | — | move | NEW: `data_type_index.py` (or inline into `_check_data_coverage`'s new home) | Single-reader (`_check_data_coverage`) lookup table. Travels with `_check_data_coverage`; on its own does not justify a module. |
| `_YEAR_RE` | 158 | — | pure module constant | — | move | with `_check_data_coverage`'s new home | Single-reader (`_check_data_coverage`). |
| `_DATA_TYPE_VALUE_RE` | 160–164 | — | pure module constant | — | move | with `_extract_data_type_values`'s new home | Single-reader. |
| `_DATA_TYPE_OR_RE` | 165–168 | — | pure module constant | — | move | with `_extract_data_type_values`'s new home | Single-reader. |
| `_IOC_ENTITY_TYPES` | 170–173 | — | pure module constant | — | delete | — | Defined here but never read (the `sub_question_runner._IOC_ENTITY_TYPES` at line 100 is an independent copy). Dead constant. |
| `_extract_data_type_values` | 176–223 | param `query_string`; reads `_DATA_TYPE_VALUE_RE`, `_DATA_TYPE_OR_RE` | pure | — | move | `agents/query_expert.py` (sits next to `validate_query_spec` and `_extract_query_fields`) | Already imported into `sub_question_runner.OrchestratorHooks.extract_data_type_values` (line 234). After Step 4 deletes `OrchestratorHooks`, the runner needs a direct import; `query_expert` already owns query-string parsing for that module. |
| `_noop_callback` | 231–233 | — | pure (no-op) | — | move | `graph/state.py` (next to `RunContext`) or inline at orchestrator deletion site | Single-purpose placeholder for `self._notify_fn`. Once orchestrator is deleted, only `pipeline.run_investigation` needs a default `notify_fn`; live it next to the type alias in `graph/state.py` (which already defines `NotifyFn = Callable[[str, dict], None]`). |
| `_format_entity_lines_for_hitl` | 235–260 | param `entities`, `limit` | pure | — | move | `graph/hitl.py` | Single caller `_maybe_consult_post_finding` (line 913) builds an HITL prompt; the post-finding path is being lifted to HITL. `graph/hitl.py` already owns post-decomposition/post-verification prompt rendering. |
| `HumanQueryFn` (type alias) | 263–271 | — | pure type alias | — | delete | — | Duplicate of canonical `HumanQueryFn` at `graph/state.py:78`; also duplicated at `loop_driver.py:144`. Port the imports in `pipeline.py:30` to `graph/state.py` and drop. |
| `_verdict_count_summary` | 274–294 | param `outcome` (`.verifications`, `.passed`) | pure | — | move | `agents/verifier.py` | Renders a verifier outcome into an audit dict. Verifier-shaped output and only ever audited from a verifier-related path. `agents/verifier.py` is the natural home (it already has `_format_finding_block` / `_format_attempted_queries` rendering helpers). |
| `_UNSUPPORTED_CONFIDENCE_CAP` | 297 | — | pure module constant | — | delete | — | Already lifted into `graph/_helpers.py:51`. The orchestrator copy is the dead duplicate (orchestrator's `_apply_verification_demotions` is also being deleted — see below). |
| `_CONTRADICTED_CONFIDENCE_CAP` | 298 | — | pure module constant | — | delete | — | Already lifted into `graph/_helpers.py:52`. Dead duplicate. |
| `InvestigatorOrchestrator` (class) | 309–2754 | — | container | — | delete | — | Per Decision 1 the class is the deletion target. Rows below cover each member. |
| `InvestigatorOrchestrator.__init__` | 331–428 | params: `config, agents, ts_tools, pandas_tools, factory, human_query_fn, learn_enabled, openrelik_tools` | `self.*` attribute assignment (≈20 fields), constructs `AuditLogger`, `QueryTemplateLibrary`, `BaselineLibrary`, `PlaybookLibrary`, `LoopDriver(self)`; calls `self._build_modules()` | `_build_modules` | split | `pipeline.py` (`_build_run_context` half) + delete the rest | The required-agents validation + library construction collapses into `pipeline.run_investigation`'s setup. Only the field bag survives, and it survives as the `RunContext` build in `pipeline.py` (`_build_run_context` already does most of this — see row 1175). |
| `InvestigatorOrchestrator._build_modules` | 430–459 | `self._module_factory` | sets `self._should_ask_human_module`, `self._classify_guidance_module`, `self._correlate_module`, `self._detect_contradiction_module`, `self._interpret_negative_module`, `self._validate_finding_module`, `self._evaluate_hypothesis_module` | — | delete | — | Pulls already-cached modules off the factory. After deletion every consumer reads them directly off `RunContext` (the relevant ones — `interpret_negative_module`, `validate_finding_module` — are already populated on `ctx` at `orchestrator.py:1217-1220`). `_should_ask_human_module` and `_classify_guidance_module` flow through `analyst_feedback` callers; `_correlate_module` flows through `correlate_findings`; `_detect_contradiction_module` through `contradiction.arbitrate`; `_evaluate_hypothesis_module` is read by `SubQuestionRunner`. Add fields on `RunContext` for the missing ones. |
| `InvestigatorOrchestrator._FAST_PATH_THRESHOLD` (property) | 461–466 | `self._config.investigation.fast_path_threshold` | pure | — | delete | — | Already inlined in `graph/nodes.py:295` (`ctx.config.investigation.fast_path_threshold`). |
| `InvestigatorOrchestrator._try_fast_path` | 468–580 | `self._config`, `self._ts_tools`, `self._pd_tools`, `self._investigator`, `state.schema`, `state.question`, `state.findings` | `state.add_finding`, `state.mark_complete`, `state.advance_iteration`; logs | `_FAST_PATH_THRESHOLD` | delete | — | Already lifted verbatim into `graph/nodes.try_fast_path` (line 287). Class copy is dead duplicate. No callers outside the class. |
| `InvestigatorOrchestrator._save_checkpoint` | 582–618 | `self._ts_tools._cache_dir`, `state.iteration`, `state.findings` | filesystem write `checkpoint.json` | — | delete | — | Per Decision 3 (clean break on checkpoint schema) the legacy `checkpoint.json` path is going away; Burr's `SQLitePersister` is the only persistence. `LoopDriverAdapter._save_checkpoint` (`graph/iteration.py:198-204`) already no-ops via `self._legacy._save_checkpoint`; lift the no-op into the adapter. |
| `InvestigatorOrchestrator._maybe_summarise_iteration` | 620–682 | `self._config.investigation.summarise_after_iteration`, `self._investigator`, `state.iteration`, `state.iteration_summaries`, `state.findings`, `state.question` | `state.add_iteration_summary`; calls `_save_checkpoint`; calls `_audit` | `_save_checkpoint`, `_audit` | move | `graph/iteration.py` (free function called from `LoopDriverAdapter._maybe_summarise_iteration`) | The summariser lives at iteration granularity; `iteration.py` is the right place. Carries `_audit` callback dep (see Part C); receives `ctx.audit_logger` and `ctx.investigator` as explicit params. `_save_checkpoint` call drops (see above). |
| `InvestigatorOrchestrator.load_checkpoint` (staticmethod) | 684–729 | param `checkpoint_path` | filesystem read | — | delete | — | Per Decision 3 the legacy checkpoint format is being abandoned; `pipeline.py:312` is the only production caller and that path goes away with `state.py`. Test callers (`tests/test_checkpoint.py`) get deleted alongside `state.py` per Step 5. |
| `InvestigatorOrchestrator._audit` | 731–739 | `self._audit_logger` | invokes audit logger | — | delete | — | One-line forwarder. Every call site changes from `self._audit(...)` to a direct `audit_logger(...)` invocation. The audit logger is already plumbed via `ctx.audit_logger`. |
| `InvestigatorOrchestrator._ask_human` | 741–764 | `state.analyst_guidance`, `self._human_query_fn`, `self._audit`, `self._notify_fn` | `state.record_analyst_guidance`; calls `analyst_feedback.ask_human` | `_audit`, `_notify_fn` | delete | — | Thin delegator to `analyst_feedback.ask_human`. Currently only used by `_consult_post_verification`, which is itself dead (see below); after that deletion this becomes uncalled. |
| `InvestigatorOrchestrator._should_ask_human` | 766–780 | `self._human_query_fn`, `self._should_ask_human_module`, `self._config` | pure | — | delete | — | Three-line delegator to `analyst_feedback.should_ask_human`. Callers move to call the free function directly. |
| `InvestigatorOrchestrator._consult_analyst` | 782–804 | `state.analyst_guidance`, `self._human_query_fn`, `self._should_ask_human_module`, `self._config`, `self._audit`, `self._notify_fn` | `state.record_analyst_guidance` | `_audit`, `_notify_fn` | delete | — | Delegator to `analyst_feedback.consult_analyst`; callers (`_maybe_consult_post_decomposition`, `_maybe_consult_post_finding`, `_maybe_consult_pre_followup`) are also being lifted/deleted. |
| `InvestigatorOrchestrator._maybe_consult_post_decomposition` | 806–880 | `state.plan`, `state.question`, `state.analyst_guidance_summary`, `state.schema`, `self._investigator` | `state.set_plan`; logs | `_consult_analyst`, `_guidance_narrows_scope` | delete | — | Already supplanted by graph nodes `consult_post_decomposition` (nodes.py:485) + `hitl.fold_analyst_response` + `hitl.build_post_decomposition_payload`. No live caller. |
| `InvestigatorOrchestrator._guidance_narrows_scope` | 882–895 | `self._classify_guidance_module`, `self._config` | pure | — | delete | — | Three-line delegator to `analyst_feedback.guidance_narrows_scope`. Sole caller is `_maybe_consult_post_decomposition` (also being deleted). |
| `InvestigatorOrchestrator._maybe_consult_post_finding` | 897–931 | `state.entities_discovered`, `state.question`, `finding.sub_question`, `finding.confidence`, `finding.evidence_summary` | — | `_consult_analyst` | move | `graph/hitl.py` | Still called from `LoopDriverAdapter._maybe_consult_post_finding` (`graph/iteration.py:161-166`). Same family as the other post-* HITL helpers; co-locate with `build_post_decomposition_payload`. Travels with `_format_entity_lines_for_hitl`. Carries `human_query_fn` and `audit_logger` deps. |
| `InvestigatorOrchestrator._maybe_consult_pre_followup` | 933–972 | `state.question`, `state.iteration`, `state.findings`, `assessment.missing_aspects`, param `max_iterations` | — | `_consult_analyst` | move | `graph/hitl.py` | Same family as `_maybe_consult_post_finding`. Called from `LoopDriverAdapter._maybe_consult_pre_followup` (`graph/iteration.py:213-217`). Carries `human_query_fn` dep. |
| `InvestigatorOrchestrator.run` | 974–1137 | `self._human_query_fn`, `self._ts_tools._cache_dir`, `self._audit_logger`, `self._module_factory`, `self._notify_fn` (set inside), `param progress_callback`, `param explain`, `param resumed_state` | sets `self._audit_logger`, `self._human_query_fn`, `self._notify_fn`; constructs `RunContext`, `GraphState`, `SQLitePersister`; logs; calls `build_graph` + `run_with_hitl` | `_build_initial_graph_state`, `_build_run_context` | move | `pipeline.run_investigation` | Per Decision 1 (`pipeline.run_investigation` becomes the only entry point). The body collapses into a function call: build ctx, build initial state, dispatch graph. Most of the body is already what `pipeline.run_investigation` does — that function currently constructs an `InvestigatorOrchestrator` and calls `.run()`. Step 6 unwinds the indirection. |
| `InvestigatorOrchestrator._build_initial_graph_state` | 1139–1173 | params `question`, `sketch_id`, `previous_result`, `resumed_state` | constructs `GraphState`; sets `graph_state.resumed_from_checkpoint`, `graph_state.schema` | — | move | `pipeline.py` (private helper) or `graph/state.py` (as `GraphState.build_initial(...)` classmethod) | Pure state factory; no `self` deps. Tradeoff: keeping it next to `run_investigation` in `pipeline.py` keeps the entry path linear; promoting to a `GraphState.build_initial` classmethod localises the resume hierarchy. Mild preference for `pipeline.py` since the function is one-call-only. |
| `InvestigatorOrchestrator._build_run_context` | 1175–1222 | every collaborator field on self (config, factory, tools, agents, libraries, modules, callbacks, cache_dir, openrelik_tools) | constructs `RunContext`; sets `playbook_library`, `template_library`, `baseline_library`, `interpret_negative_module`, `validate_finding_module`, `sub_question_runner` on ctx | `_build_sub_question_runner` | move | `pipeline.py` (private helper, no longer takes `self`) | After Step 6 the orchestrator field bag goes away; `pipeline.run_investigation` builds the context directly from the agents dict, tools, factory, etc. The `legacy_orchestrator=self` assignment disappears once `LoopDriverAdapter` (Steps 2–3) stops calling back. |
| `InvestigatorOrchestrator._explore_schema` | 1225–1286 | `self._ts_tools`, `self._notify_fn`, `self._schema_explorer`, `state.sketch_id`, `state.question`, `state.schema` | `state.set_schema`; emits `schema_fetching_start`, `schema_summary_start`, audit `schema_exploration`; logs | `_notify_fn`, `_audit` | delete | — | Already lifted verbatim into `graph/nodes.explore_schema` (line 151, docstring confirms lift). Class copy is dead duplicate; no callers outside the class. |
| `InvestigatorOrchestrator._scan_anti_forensics` | 1288–1358 | `self._config.anti_forensics`, `self._ts_tools.execute_query`, `state.schema`, `state.sketch_id`, `state.tampering_signals` | `state.add_tampering_signals`; audit `scan_anti_forensics` | `_audit` | delete | — | Already lifted into `graph/nodes.scan_anti_forensics` (line 208, lift confirmed). Test in `tests/test_orchestrator_units.py:1066` (3 occurrences) targets the orchestrator method but exercises the same `anti_forensics.scan_for_tampering` underneath — port the tests to target the node directly. |
| `InvestigatorOrchestrator._decompose_question` | 1360–1440 | `self._playbook_library`, `self._investigator`, `state.schema`, `state.question`, `state.analyst_guidance_summary`, `state.plan` | `state.set_plan`; audit `decompose_question`; logs | `_detect_all_platforms`, `_audit` | delete | — | Already lifted into `graph/nodes.decompose_question` (line 380). |
| `InvestigatorOrchestrator._detect_all_platforms` | 1442–1451 | params `question`, `schema` | pure | — | delete | — | Three-line delegator to `platform_detection.detect_all_platforms`. Direct call replaces it; sole caller is `_decompose_question` (also deleted). |
| `InvestigatorOrchestrator._detect_platform` | 1453–1462 | params `question`, `schema` | pure | — | delete | — | Three-line delegator to `platform_detection.detect_platform`. Called by `OrchestratorHooks.detect_platform` — after Step 4 the runner imports `platform_detection.detect_platform` directly. |
| `InvestigatorOrchestrator._get_platform_context` | 1464–1481 | `self._windows_expert`, `self._macos_expert`, `self._linux_expert` | pure | — | delete | — | Delegator to `platform_detection.get_platform_context`. Called by `OrchestratorHooks.get_platform_context` — after Step 4 the runner imports `platform_detection.get_platform_context` directly with experts pulled from `ctx`. |
| `InvestigatorOrchestrator._should_skip_sub_question` | 1483–1541 | `self._config.investigation.skip_keyword_overlap`, `state.findings`, params `sub_q`, `iteration_start_idx` | logs | — | move | `sub_question_runner.py` (free function `should_skip_sub_question`) | Pure keyword-similarity guard. Called from `LoopDriverAdapter._should_skip_sub_question` (`graph/iteration.py:122-128`). Co-located with the runner's other pre-flight gates. |
| `InvestigatorOrchestrator._promote_related` (staticmethod) | 1543–1597 | params `queue`, `current_idx`, `finding` | mutates `queue` (pop/insert); logs | — | move | `loop_driver.py` (free function `promote_related`) or `sub_question_runner.py` | Mutates the per-iteration sub-question queue based on freshly discovered evidence terms. `loop_driver.py` already owns iteration-level scheduling (it has `_maybe_force_stagnation`, `_maybe_force_query_budget`). Called from `LoopDriverAdapter._promote_related` (`graph/iteration.py:142-147`). Pure (no self/ctx deps), so a free function is natural. |
| `InvestigatorOrchestrator._DEDUP_AMBIGUOUS_THRESHOLD` (property) | 1599–1604 | `self._config.investigation.dedup_threshold_low` | pure | — | delete | — | Inline into `_dedup_followups`'s new home. |
| `InvestigatorOrchestrator._DEDUP_DROP_THRESHOLD` (property) | 1606–1611 | `self._config.investigation.dedup_threshold_high` | pure | — | delete | — | Inline into `_dedup_followups`'s new home. |
| `InvestigatorOrchestrator._dedup_followups` | 1613–1672 | `self._config.investigation.dedup_threshold_low/high`, `self._investigator.llm_dedupe` | logs | `_DEDUP_DROP_THRESHOLD`, `_DEDUP_AMBIGUOUS_THRESHOLD` | move | `agents/investigator_agent.py` (as a method on `InvestigatorAgent`, sibling to `llm_dedupe`) | The body is one big LLM-call wrapper around `investigator.llm_dedupe` and a similarity threshold. Currently called via `LoopDriverAdapter._dedup_followups` (`graph/iteration.py:222-227`). Lives more naturally on the agent that owns `llm_dedupe`. Receives `config` as a constructor field (already has `_config` reference). |
| `InvestigatorOrchestrator._check_data_coverage` (staticmethod) | 1674–1800 | params `sub_q`, `schema`; module constants `_DATA_TYPE_MAP`, `_YEAR_RE` | pure | — | move | NEW: `coverage.py` (per Decision 2's reference to `coverage.py` as `DataCoverage`'s eventual home) | Already explicitly cited in plan (Decision 2) as the home for `DataCoverage`. Self-contained schema-vs-question matcher. Travels with `_DATA_TYPE_MAP`, `_YEAR_RE`, `DataCoverage` (currently in `state.py`). Called via `OrchestratorHooks.check_data_coverage` and from `LoopDriverAdapter` indirectly — direct import after Step 4. |
| `InvestigatorOrchestrator._data_exists_for_question` | 1802–1864 | `self._ts_tools.execute_query`, params `sub_q`, `schema` | network: executes a broad existence check; logs | — | move | `coverage.py` (with `_check_data_coverage`) | Cousin of `_check_data_coverage` — runs a broad keyword query against the sketch to confirm data existence. Called via `OrchestratorHooks.data_exists`. Receives `query_executor` as a param after Step 4. |
| `_MIN_FINDINGS_FOR_CORRELATION` (class attr) | 1866 | — | pure module constant | — | delete | — | Already at `correlation.py:45`. Unused on the class. |
| `_MID_ITERATION_CORRELATION_THRESHOLD` (class attr) | 1868 | — | pure module constant | — | delete | — | Already at `correlation.py:46`. Unused on the class. |
| `InvestigatorOrchestrator._MAX_ENTITIES_FOR_FOLLOWUP` (property) | 1870–1875 | `self._config.investigation.max_entities_for_followup` | pure | — | delete | — | Inline into `_refresh_discovered_entities` at the new home. |
| `InvestigatorOrchestrator._refresh_discovered_entities` | 1877–1950 | `self._sketch_context_agent`, `self._config.investigation.max_entities_for_followup`, `state.sketch_id`, `state.entities_discovered` | `state.entities_discovered` (replaced); persists identity map back to sketch context agent | `_MAX_ENTITIES_FOR_FOLLOWUP` | move | `entity_extraction.py` (free function `refresh_discovered_entities`) | Already uses `entity_extraction.merge_entity_refs`. Called via `LoopDriverAdapter._refresh_discovered_entities` (`graph/iteration.py:148-152`). The temporary `InvestigationState(question='', sketch_id=0)` construction on line 1926 is a code smell that will go away when `state.py` collapses into `GraphState` (Step 5). |
| `InvestigatorOrchestrator._maybe_correlate_mid_iteration` | 1952–1988 | `state.findings`, `state.last_correlation_finding_count`, `state.correlation_narrative`, `self._notify_fn` | `state.set_correlation`; emits `mid_iteration_correlate` | `_correlate_findings`, `_notify_fn` | move | `correlation.py` (free function `maybe_correlate_mid_iteration`) | Already imports `correlation.MID_ITERATION_CORRELATION_THRESHOLD`. Called via `LoopDriverAdapter._maybe_correlate_mid_iteration` (`graph/iteration.py:168-171`). Carries `notify_fn` dep (Part C). Receives `correlate_module` + `config` + `notify_fn` as params. |
| `InvestigatorOrchestrator._correlate_findings` | 1990–2004 | `self._correlate_module`, `self._config`, `state.question`, `state.findings`, `state.entities_discovered` | pure | — | delete | — | Six-line delegator to `correlation.correlate_findings`. After Step 2 the LoopDriverAdapter calls `correlation.correlate_findings(state, ctx.correlate_module, ctx.config)` directly. |
| `InvestigatorOrchestrator._build_finding_entity_map` | 2006–2017 | `state.findings`, `state.entities_discovered` | pure | — | delete | — | Six-line delegator to `correlation.build_finding_entity_map`. No callers in the file or outside it (re-grep confirms) — pure dead code. |
| `InvestigatorOrchestrator._build_temporal_context` (staticmethod) | 2019–2027 | param `findings` | pure | — | delete | — | Five-line delegator to `correlation.build_temporal_context`. The only callers are tests (`tests/test_orchestrator_units.py:641-689`) which can be ported to the free function or already exist for it. |
| `InvestigatorOrchestrator._init_hypotheses` | 2029–2050 | param `tactic_ids` (now ignored), `state.plan`, `state.hypotheses` | `state.set_hypotheses` | — | delete | — | Already inlined in `graph/nodes.decompose_question` at lines 466-471. Class method is dead duplicate. Tests in `test_capability_upgrade.py` exercise it but they can be ported to call `hypothesis_tracker.init_hypotheses_from_subquestions` directly. |
| `InvestigatorOrchestrator._detect_contradictions` | 2052–2118 | `self._config.contradictions`, `self._detect_contradiction_module`, `state.findings`, `state.iteration`, `state.contradictions` | `state.add_contradictions`; audit `detect_contradictions` | `_audit` | move | `contradiction.py` (free function `detect_contradictions`) | Wraps `contradiction.find_candidate_contradictions` + `contradiction.arbitrate` + `contradiction.summarise_contradictions` and writes an audit record. Called via `LoopDriverAdapter._detect_contradictions` (`graph/iteration.py:178-184`). Receives `arbiter_module`, `config`, `audit_logger` as params. Carries audit dep (Part C). |
| `InvestigatorOrchestrator._blocking_anomalies` | 2120–2137 | `self._config.contradictions.max_resolution_iterations`, `state.contradiction_resolution_spent`, `state.open_anomalies()` | pure | — | move | `contradiction.py` (free function `blocking_anomalies`) | Two-line gate around `state.open_anomalies()`. Called via `LoopDriverAdapter._blocking_anomalies` (`graph/iteration.py:187-190`). Travels with `_detect_contradictions`. Receives `state` + `config` as params. |
| `InvestigatorOrchestrator._run_ioc_pivots` | 2139–2152 | `self._ts_tools._executor`, `self._sketch_context_agent` | network: IOC pivot queries | — | delete | — | Six-line delegator to `sub_question_runner.run_ioc_pivots`. Called via `LoopDriverAdapter._run_ioc_pivots` (`graph/iteration.py:155-159`). After Step 2 the adapter calls `run_ioc_pivots` directly with `ctx.ts_tools._executor` and `ctx.sketch_context_agent`. |
| `InvestigatorOrchestrator._record_post_investigation` | 2154–2164 | `self._memory_agent` | persists learning data | — | delete | — | Already lifted into `graph/nodes.record_post_investigation` (line 788). Class copy is dead duplicate. |
| `InvestigatorOrchestrator._classify_result` | 2166–2182 | `self._config.investigation.max_results_per_query` | pure | — | delete | — | Five-line delegator to `finding_classifier.classify_result`. Tests (`tests/test_orchestrator_units.py:420-475`) port to the free function. |
| `_DIVERSITY_MAX_COLS` (class attr) | 2184 | — | pure constant | — | delete | — | Already at `finding_classifier.py:51`. Unused on the class. |
| `_MIN_EVENTS_FOR_VALIDATION` (class attr) | 2185 | — | pure constant | — | delete | — | Already at `finding_classifier.py:52`. Unused on the class. |
| `_MIN_SUMMARY_FOR_VALIDATION` (class attr) | 2186 | — | pure constant | — | delete | — | Already at `finding_classifier.py:53`. Unused on the class. |
| `InvestigatorOrchestrator._compute_diversity` (staticmethod) | 2188–2197 | params `result_df`, `query_spec` | pure | — | delete | — | Five-line delegator to `finding_classifier.compute_diversity`. Tests at `tests/test_orchestrator_units.py:475-540` port to the free function. |
| `InvestigatorOrchestrator._describe_attempt` (staticmethod) | 2199–2212 | params `stage`, `query_spec`, `row_count`, `error` | pure | — | delete | — | Five-line delegator to `finding_classifier.describe_attempt`. Tests at `tests/test_orchestrator_units.py:540-581` port to the free function. |
| `InvestigatorOrchestrator._enrich_negative_summary` (staticmethod) | 2214–2228 | params `existing_summary`, `attempted_queries`, `data_gap_notes` | pure | — | delete | — | Five-line delegator to `finding_classifier.enrich_negative_summary`. Tests at `tests/test_orchestrator_units.py:581-633` port to the free function. |
| `InvestigatorOrchestrator._interpret_negative_evidence` | 2230–2259 | `self._interpret_negative_module`, `self._config`, `state.findings` | pure | — | delete | — | Delegator to `finding_classifier.interpret_negative_evidence`. The runner already has `ctx.interpret_negative_module` and can call the free function directly. |
| `InvestigatorOrchestrator._validate_finding_relevance` | 2261–2281 | `self._validate_finding_module`, `self._config` | pure | — | delete | — | Delegator to `finding_classifier.validate_finding_relevance`. Direct call from runner. |
| `InvestigatorOrchestrator._build_sub_question_runner` | 2283–2312 | every collaborator field on self (query_expert, ts_tools, pd_tools, config, memory_agent, sketch_context_agent, libraries, modules, learn_enabled) | constructs `SubQuestionRunner` with `OrchestratorHooks(self)` | — | move | `pipeline.py` (or `graph/build.py`) as a free factory function | After Step 4 deletes `OrchestratorHooks` the factory simplifies to direct dependency wiring (audit logger + notify callback + direct module imports per Step 4 spec). Currently called twice: once by `_build_run_context` (line 1221) and once by `_rerun_flagged_subquestions` (line 2660, also being deleted). The factory itself becomes `build_sub_question_runner(ctx)` returning the runner. |
| `InvestigatorOrchestrator._consult_post_verification` | 2314–2421 | `self._human_query_fn`, `self._audit`, `self._notify_fn`, `state.analyst_guidance` | invokes `_ask_human`; calls `_apply_analyst_grounding_override` / `_run_off_budget_remediation` based on decision | `_ask_human`, `_apply_analyst_grounding_override`, `_run_off_budget_remediation`, `_notify_fn` | delete | — | Already supplanted by graph: `nodes.consult_post_verification` (line 509) builds a HITL payload via `hitl.build_post_verification_payload` (which is a direct lift of this method's prompt construction). `hitl.fold_analyst_response` parses the response. No live callers. |
| `InvestigatorOrchestrator._apply_analyst_grounding_override` | 2423–2473 | params `outcome`, `unresolved_verifs`, `grounded_indices` | pure (builds a new `VerificationOutcome`) | — | move | `graph/hitl.py` or `analyst_feedback.py` | Pure outcome-rewrite helper. Used by `tests/test_orchestrator_units.py:1535,1572` but not in production (sole caller `_consult_post_verification` is dead). Two candidates: (a) `graph/hitl.py` next to `fold_analyst_response` which handles other parts of the post-verification response; (b) `analyst_feedback.py` next to `parse_post_verification_response`. **Slight preference** for `graph/hitl.py` because `fold_analyst_response` is the live consumer of `PostVerificationDecision` results; `analyst_feedback.py` is the layer that produces the decision but does not act on it. |
| `InvestigatorOrchestrator._run_off_budget_remediation` | 2475–2563 | `self._verifier`, `self._investigator`, `self._notify_fn`, `state.findings`, `state.question` | `state.mark_complete`, `state.record_verification`; emits `verify_remediate_start/done`, `verify_start/done` | `_rerun_flagged_subquestions`, `_notify_fn` | delete | — | Already covered by graph nodes: `nodes.remediate_flagged` (line 653, uses `_helpers.rerun_flagged_subquestions`) and `nodes.verify_findings`. The orchestrator flow that combined them is dead — the graph splits them into two nodes with an edge. |
| `InvestigatorOrchestrator._apply_verification_demotions` | 2565–2628 | `state.findings` | mutates findings in place; logs | — | delete | — | Already lifted verbatim into `graph/_helpers.apply_verification_demotions` (line 55, called by `nodes.apply_verification_demotions` at line 707). Class copy is dead duplicate. |
| `InvestigatorOrchestrator._rerun_flagged_subquestions` | 2630–2743 | `state.findings`, param `flagged`, `fields_json` | mutates findings via runner | `_build_sub_question_runner` | delete | — | Already lifted into `graph/_helpers.rerun_flagged_subquestions` (line 109, called by `nodes.remediate_flagged`). Class copy is dead duplicate. |
| `InvestigatorOrchestrator._investigate_sub_question` | 2745–2753 | — | invokes `SubQuestionRunner.run` | `_build_sub_question_runner` | delete | — | Two-line delegator that constructs a runner and calls `.run()`. After Step 4 the LoopDriverAdapter (`graph/iteration.py:137`) calls `ctx.sub_question_runner.run(state, sub_q, fields_json)` directly. |

### Part B — Clusters

Symbols that read each other (call graph) and must travel together:

- **HITL prompt family** (3 symbols): `_maybe_consult_post_finding`, `_maybe_consult_pre_followup`, `_format_entity_lines_for_hitl` — both `_maybe_consult_*` helpers render analyst prompts; `_maybe_consult_post_finding` calls `_format_entity_lines_for_hitl`. All three want `graph/hitl.py`, which already owns the `build_*_payload` cousins for the other gates.
- **Post-verification override family** (1 symbol still live + already-lifted siblings): `_apply_analyst_grounding_override` — referenced by the dead-but-test-covered `_consult_post_verification` path. Companion `_run_off_budget_remediation` is being deleted (graph supersedes it); the override helper is the only piece still tested and needs to land near `fold_analyst_response`.
- **Data coverage pair** (2 symbols + 2 constants): `_check_data_coverage`, `_data_exists_for_question`, `_DATA_TYPE_MAP`, `_YEAR_RE` — coverage assessment against the schema; one of the two new modules (`coverage.py`) called out in Decision 2.
- **Contradiction wrapper pair** (2 symbols): `_detect_contradictions`, `_blocking_anomalies` — both wrap `contradiction.*` free functions and operate on `state.contradictions`. Travel into `contradiction.py` as a pair.
- **Decomposition-time delegators** (3 symbols, deletion cluster): `_decompose_question`, `_detect_all_platforms`, `_init_hypotheses` — already lifted by `graph/nodes.decompose_question`. Delete together.
- **Verification-pipeline deletion cluster** (4 symbols): `_consult_post_verification`, `_run_off_budget_remediation`, `_apply_verification_demotions`, `_rerun_flagged_subquestions` — all already covered by graph nodes / `graph/_helpers`. Delete together (after `_apply_analyst_grounding_override` lifts out).
- **Finding-classifier delegator cluster** (5 symbols, deletion): `_classify_result`, `_compute_diversity`, `_describe_attempt`, `_enrich_negative_summary`, `_interpret_negative_evidence`, `_validate_finding_relevance` — all six are 5-line delegators to `finding_classifier.*`. Delete together after porting tests.
- **Audit-record callbacks** (2 symbols, deletion): `_audit`, `_ask_human` — both are one-line forwarders that disappear when callers move to `ctx.audit_logger(...)` and `analyst_feedback.ask_human(...)` directly.
- **Build / wiring cluster** (3 symbols): `__init__`, `_build_modules`, `_build_run_context`, `_build_sub_question_runner` — all concerned with field assignment and ctx construction. They collapse together into `pipeline.run_investigation`'s setup.

### Part C — Runtime-callback dependents

Symbols that read `self._notify_fn`, `self._audit_logger` / `self._audit`, or `self._human_query_fn` directly. After lift these need either explicit `notify_fn=` / `audit_logger=` / `human_query_fn=` parameters or a small carrier (e.g. `RunCallbacks` dataclass or just `RunContext`).

- `_maybe_summarise_iteration` (`_audit`) — receives `audit_logger` as explicit param.
- `_ask_human` (`_audit`, `_notify_fn`, `_human_query_fn`) — delegated to `analyst_feedback.ask_human`; deleted.
- `_consult_analyst` (`_audit`, `_notify_fn`, `_human_query_fn`) — delegated to `analyst_feedback.consult_analyst`; deleted.
- `_should_ask_human` (`_human_query_fn`) — delegated to `analyst_feedback.should_ask_human`; deleted.
- `_maybe_consult_post_decomposition` (via `_consult_analyst`) — delete.
- `_maybe_consult_post_finding` (via `_consult_analyst`) — lift to `graph/hitl.py`; receives `human_query_fn`, `audit_logger`, `notify_fn` as params.
- `_maybe_consult_pre_followup` (via `_consult_analyst`) — lift to `graph/hitl.py`; same params.
- `_consult_post_verification` (`_audit` via `_ask_human`, `_notify_fn`, `_human_query_fn`) — delete (graph supersedes).
- `_run_off_budget_remediation` (`_notify_fn`) — delete.
- `_explore_schema` (`_notify_fn`, `_audit`) — already lifted; delete.
- `_scan_anti_forensics` (`_audit`) — already lifted; delete.
- `_decompose_question` (`_audit`) — already lifted; delete.
- `_detect_contradictions` (`_audit`) — lift to `contradiction.py`; receives `audit_logger` as param.
- `_maybe_correlate_mid_iteration` (`_notify_fn`) — lift to `correlation.py`; receives `notify_fn` as param.
- `_audit` — itself the audit shim; delete.
- `run` (`_notify_fn`, `_audit_logger`, `_human_query_fn`) — collapses into `pipeline.run_investigation`, which already owns callback assembly.

Net: after Steps 2–6, the only lifted symbols that still need callbacks (not deletions) are `_maybe_summarise_iteration`, `_maybe_consult_post_finding`, `_maybe_consult_pre_followup`, `_detect_contradictions`, `_maybe_correlate_mid_iteration`. Five callers, three callbacks. Either explicit params or pass `ctx` as the sole input — given the receivers all currently take a `state` plus 1–2 extras, **explicit `audit_logger` / `notify_fn` / `human_query_fn` params** is the lighter-weight choice (no `ctx` coupling outside graph code).

### Part D — Open questions (resolved)

1. **Home for `_apply_analyst_grounding_override`.** → **`graph/hitl.py`** (next to `fold_analyst_response`).
2. **Home for `_data_exists_for_question`.** → **Split.** `_check_data_coverage` to new `coverage.py` (pure); `_data_exists_for_question` to `sub_question_runner.py` (network-touching, separation of concerns).
3. **Home for `_build_initial_graph_state`.** → **`pipeline.py`** (private helper).
4. **`_extract_data_type_values` placement.** → **`agents/query_expert.py`** (next to `validate_query_spec`).
5. **Audit-record callback shape post-lift.** → **Explicit named params** (`audit_logger=`, `notify_fn=`, `human_query_fn=`). No `RunCallbacks` carrier.

