# Plan: Per-Sub-Question Hypotheses + Three-Section Reports (v1)

Status: **COMPLETE** — `Hypothesis` model with `HypothesisOutcome` enum in `sigs/assessment.py`, 1:1 seeding via `init_hypotheses_from_subquestions` (`hypothesis_tracker.py`), deterministic `finding_status_to_outcome` mapping in `sigs/helpers.py` with `EvaluateHypothesis` LLM fallback only on the mid-confidence band, lockstep follow-up extension via `extend_hypotheses_for_followups`, `aggregate_outcome` rollup, hypothesis-coverage early-exit override in `agents/investigator_agent.py:_apply_hypothesis_coverage_override`, three-section deterministic Markdown body in `agents/reporter.py:render_three_section_markdown` (Overview / Investigation / Details).

## Context

Today's investigation flow decomposes a question into sub-questions, runs each one to produce a `SubQuestionFinding`, and tracks **tactic-keyed** hypotheses on the side (one hypothesis per MITRE ATT&CK tactic, with optional `FALSIFICATION` sub-questions targeting them). Reports group findings into Key / Supporting / Inconclusive tiers and append a separate Hypotheses section and Verification Notes block.

We're shifting to a hypothesis-first model:
- Every sub-question carries **exactly one** hypothesis the investigation will try to prove or disprove.
- A hypothesis lands in one of four states: `OPEN` (in-flight), `PROVED` (evidence confirms), `DISPROVED` (evidence contradicts, OR all required data was available and produced no confirming evidence), `INCONCLUSIVE` (required data unavailable).
- Hypotheses → answer their sub-question → answer the original investigative question.
- Reports get rewritten into a fixed three-section format: **Overview** (question, executive summary, overall confidence), **Investigation** (sub-questions with hypothesis + outcome + per-hypothesis confidence, verifier verdicts inline), **Details** (full evidence list with saved searches grouped by hypothesis).

The existing tactic-keyed hypothesis system, `GenerateFalsificationQueries`, `RefineHypotheses`, the `FALSIFICATION` sub-question intent, and the tactic-coverage early-exit gate are all removed — replaced by per-sub-question hypothesis tracking.

## Per-step approval gates

Each step ships independently and waits for explicit approval before the next step begins. After completing a step, summarise the diff, run the relevant tests, and pause.

---

## Step 1 / 9 — Data model + outcome enum

**Goal:** Introduce the new outcome enum and reshape `Hypothesis` and `SubQuestion`. No behavior change yet — old call sites stub the new fields.

**Changes:**
- `ghost_investigator/sigs/assessment.py`
  - Add `HypothesisOutcome(StrEnum)` with `OPEN`, `PROVED`, `DISPROVED`, `INCONCLUSIVE`.
  - Rewrite `Hypothesis` Pydantic model:
    - Required: `statement: str`, `outcome: HypothesisOutcome = OPEN`, `confidence: float = 0.0`, `sub_question_idx: int` (1:1 link), `rationale: str = ''` (one-sentence why).
    - Drop: `supporting_techniques`, `falsification_attempts`, `falsification_status`, `supporting_findings`, `contradicting_findings`. Replace with `evidence_finding_idx: int | None` (the finding that resolved it; same as sub-question's finding once resolved).
- `ghost_investigator/sigs/decomposition.py`
  - `SubQuestion`: add `hypothesis: str` (required, non-empty). Drop `intent` and `falsifies_hypothesis_idx`.
  - Drop `SubQuestionIntent` enum (search and remove all imports).
- `ghost_investigator/state.py`
  - `InvestigationState.hypotheses` stays `list[Hypothesis]`; index always equals `sub_question_idx`.
  - Bump checkpoint `schema_version` to v3; add migration in `_migrate()` that:
    - For v2 checkpoints, drops the legacy hypothesis list (cannot retrofit per-sub-question hypotheses) and emits a one-line warning.
- `ghost_investigator/sigs/helpers.py`
  - `format_hypothesis_line()`: re-key icon map to the new outcome strings.
- Add a small helper `finding_status_to_outcome(status, confidence) -> HypothesisOutcome` in `sigs/helpers.py` (used in Step 4):
  - `INSUFFICIENT_DATA` → `INCONCLUSIVE`
  - `NEGATIVE` → `DISPROVED`
  - `UNANSWERED` (data present, absence not significant) → `DISPROVED`
  - `ANSWERED` or `PARTIAL` with `confidence >= proved_threshold` → `PROVED`
  - else → `OPEN` (will be re-evaluated; should never persist past final assessment)

**Verification:**
- `~/tsenv/bin/python -m pytest tests/test_state.py tests/test_signatures.py -x`
- Confirm v2 → v3 checkpoint migration warning fires on a fixture checkpoint.

---

## Step 2 / 9 — `DecomposeQuestion` signature update

**Goal:** Make the decomposer emit `(sub_question, hypothesis)` pairs in one shot.

**Changes:**
- `ghost_investigator/sigs/decomposition.py`
  - Update `DecomposeQuestion` docstring + honesty rules: each `SubQuestion.hypothesis` must be a single declarative, falsifiable statement that the sub-question is designed to test (good: "User `svc-backup` authenticated to HOST-A via RDP within the incident window." Bad: open-ended question, multiple claims, or hedged wording).
  - Update output validator: reject `SubQuestion`s with empty `hypothesis`.
- `ghost_investigator/agents/investigator_agent.py`
  - `decompose()`: no signature change to the public method, but update the prompt-priming context (tactic checklist still useful as scope guidance — keep it, just don't translate tactics to hypotheses).
  - Drop the `init_hypotheses()` post-decompose call (will be replaced in Step 3 — for this step, immediately after `decompose()` returns, build `state.hypotheses` from the sub-question hypotheses inline so downstream code keeps working).

**Verification:**
- DSPy unit test on `DecomposeQuestion` with a few canonical questions; assert every `SubQuestion` has a non-empty `hypothesis`.
- `~/tsenv/bin/python -m pytest tests/test_investigator_agent.py -x`.

---

## Step 3 / 9 — Strip tactic-keyed init + falsification machinery

**Goal:** Delete the now-orphaned hypothesis-related code. This is mostly subtractive.

**Changes (delete or strip):**
- `ghost_investigator/hypothesis_tracker.py`
  - Remove `init_hypotheses()` (tactic-driven init), `enqueue_falsification_subquestions()`, `apply_falsification_outcomes()`, `_resolve_falsification_target()`, `_classify_falsification_outcome()`, `refine_hypotheses()`.
  - Replace `update_hypotheses()` with a deterministic resolver (Step 4 fills it in).
- `ghost_investigator/sigs/assessment.py`
  - Delete `UpdateHypotheses`, `RefineHypotheses`, `GenerateFalsificationQueries` signatures and their Pydantic helper models.
- `ghost_investigator/loop_driver.py`
  - Remove calls to `_refine_hypotheses`, `_apply_falsification_outcomes`, `_enqueue_falsification`. Keep the single hypothesis update hook (rewired in Step 4).
- `ghost_investigator/agents/orchestrator.py`
  - Strip the legacy `_init_hypotheses` / `_refine_hypotheses` / `_apply_falsification_outcomes` / `_enqueue_falsification` adapter methods.
  - Drop the **tactic-coverage early-exit gate** (rewired to hypothesis-coverage in Step 6).
- `ghost_investigator/graph/nodes.py`
  - Remove the `init_hypotheses` graph node.
- `ghost_investigator/sub_question_runner.py`
  - Drop any `intent == FALSIFICATION` branching.
- `ghost_investigator/module_factory.py`
  - Drop the cached modules for the deleted DSPy signatures.

**Verification:**
- `grep -rn "FALSIFICATION\|falsifies_hypothesis_idx\|GenerateFalsificationQueries\|RefineHypotheses\|UpdateHypotheses\|init_hypotheses\|enqueue_falsification\|supporting_techniques\|TACTIC_TO_ARTEFACTS.*hypothesis" ghost_investigator/ tests/` returns zero hits in production code.
- `~/tsenv/bin/python -m pytest -x` — expect failures in tests that asserted on the old signatures; mark them for deletion in Step 9.

---

## Step 4 / 9 — Per-sub-question hypothesis evaluation

**Goal:** Wire the deterministic `finding_status_to_outcome()` mapping into the per-sub-question lifecycle, with one targeted LLM call for the ambiguous ANSWERED/PARTIAL cases.

**Changes:**
- `ghost_investigator/sub_question_runner.py`
  - After `state.add_finding(finding)` (around line 530), call the new resolver:
    1. Compute `outcome = finding_status_to_outcome(finding.status, finding.confidence)`.
    2. If `outcome == OPEN` (mid-confidence ANSWERED/PARTIAL where direction is unclear), call a new lightweight `EvaluateHypothesis` DSPy module (Step 4 sub-task).
    3. Mutate `state.hypotheses[sub_q_idx]` in place: set `outcome`, `confidence` (= finding confidence, possibly adjusted by the LLM judgement), `evidence_finding_idx`, and `rationale`.
- `ghost_investigator/sigs/assessment.py`
  - Add `EvaluateHypothesis` DSPy signature:
    - **Inputs:** `hypothesis: str`, `evidence_summary: str`, `confidence_explanation: str`, `data_gap_notes: str`, `attempted_queries: str` (joined). All structured fields, no raw events.
    - **Outputs:** `outcome: HypothesisOutcome`, `confidence: float`, `rationale: str`.
    - Honesty rules: must pick `INCONCLUSIVE` only when data was missing; must pick `DISPROVED` when data was present but evidence absent or contradictory.
- `ghost_investigator/hypothesis_tracker.py`
  - New `resolve_hypothesis(state, sub_q_idx, finding, evaluate_module)` — owns the resolver logic above. Called from `sub_question_runner.py`. No iteration-batched updates; resolution happens at the moment the finding is recorded.
- `ghost_investigator/loop_driver.py`
  - The old `deps._update_hypotheses(state, iteration_start_idx)` hook is removed (resolution is now per-finding, not per-iteration).
- `ghost_investigator/module_factory.py`
  - Add cached `EvaluateHypothesis` module.

**Token discipline:** the LLM call only fires for the ambiguous mid-confidence band; deterministic mapping handles the unambiguous majority of findings.

**Verification:**
- New unit tests for `finding_status_to_outcome()` covering each `FindingStatus`.
- Integration test: a fake sub-question runner cycle with stubbed findings produces the expected outcome on each branch.

---

## Step 5 / 9 — HypothesisTracker simplification + overall confidence

**Goal:** Replace the lifecycle methods with a thin tracker plus aggregation helpers used by the reporter and assessor.

**Changes:**
- `ghost_investigator/hypothesis_tracker.py`
  - Public surface becomes:
    - `resolve_hypothesis(state, sub_q_idx, finding, evaluate_module)` (from Step 4).
    - `aggregate_outcome(hypotheses) -> tuple[HypothesisOutcome, float]` — overall investigation outcome + weighted confidence (weight = per-hypothesis confidence × priority weight; INCONCLUSIVE drags overall confidence down only when it dominates).
    - `coverage_complete(hypotheses) -> bool` — True iff every hypothesis has a non-`OPEN` outcome.
  - Delete `_TERMINAL_STATUSES` and any falsification helpers.
- `ghost_investigator/state.py`
  - Add `InvestigationState.overall_confidence` (computed property) backed by `aggregate_outcome`.

**Verification:**
- Unit tests in `tests/test_hypothesis_tracker.py` (rewritten from scratch in Step 9; for now, add a small new test file `tests/test_hypothesis_tracker_v2.py` covering `aggregate_outcome` and `coverage_complete`).

---

## Step 6 / 9 — Assessment + early-exit rewiring

**Goal:** Replace the tactic-coverage gate with a hypothesis-coverage gate.

**Changes:**
- `ghost_investigator/sigs/assessment.py`
  - `AssessInvestigation` signature: drop tactic-coverage inputs; add `hypothesis_outcomes_summary: str` (compact JSON: `[{idx, outcome, confidence}]`).
  - Update honesty rules: don't mark complete while any hypothesis is `OPEN`. `INCONCLUSIVE` outcomes do not block completion (data is gone) but do cap overall confidence.
- `ghost_investigator/agents/investigator_agent.py`
  - `assess()`: pass the summarised outcomes; remove tactic-coverage override.
  - New override: if `coverage_complete(state.hypotheses)` is False, force `is_complete = False` regardless of LLM verdict.
- `ghost_investigator/agents/orchestrator.py` / `loop_driver.py`
  - Update early-exit predicate to `coverage_complete && (assessment.is_complete OR aggregate confidence >= threshold)`.
  - Drop the tactic-coverage early-exit code path.
- Follow-up generation (`GenerateFollowup`): replace `active_hypotheses` payload with the summarised per-sub-question hypotheses (specifically the `OPEN` and `INCONCLUSIVE` ones — those are the gaps to attack with new sub-questions; the new sub-questions also carry their own hypotheses per Step 2 rules).

**Verification:**
- Integration test with mock LLM: investigation with one `OPEN` hypothesis must not exit early; flipping it to `PROVED` allows exit.
- `~/tsenv/bin/python -m pytest tests/test_orchestrator.py -x`.

---

## Step 7 / 9 — Reporter three-section rewrite + Story mirror

**Goal:** Replace the current section soup with the fixed Overview / Investigation / Details structure.

**Changes:**
- `ghost_investigator/sigs/report.py`
  - `CompileReport` signature: drop `claims` machinery (no more tier-grouped claims). New outputs:
    - `executive_summary: str` (Overview)
    - `overall_confidence: float`
    - `per_hypothesis_rationale: list[HypothesisRationale]` — one per sub-question: `{sub_q_idx, outcome_summary, evidence_highlights, caveats}`.
  - Add `HypothesisRationale` Pydantic model.
  - `InvestigationReport` model: Overview/Investigation/Details fields directly (executive_summary, overall_confidence, investigation_blocks, evidence_blocks).
- `ghost_investigator/agents/reporter.py`
  - Rewrite `compile_report()` and `render_claims_markdown()` to produce the three-section markdown deterministically:
    - **Overview:** original question, executive summary, overall confidence (formatted as percent + qualitative band).
    - **Investigation:** ordered list per sub-question. Each entry shows: sub-question text, hypothesis statement, outcome badge (`PROVED` / `DISPROVED` / `INCONCLUSIVE`), per-hypothesis confidence, one-sentence rationale, and inline verifier verdict (e.g. `[GROUNDED]`, `[UNSUPPORTED]`) pulled from `state.verification_rounds`.
    - **Details:** evidence list, grouped by sub-question (mirrors the Investigation order), with each finding's `evidence_summary`, attempted queries, data gaps, and the saved-search references (`EvidenceRef` list).
  - Delete `_render_hypotheses_section`, `_render_falsification_block`, `_render_verification_section`, `_TIER_ORDER`, `_HYPOTHESIS_TERMINAL_STATUSES` and the tier-grouped renderers (Actors & Assets, Conflicting Evidence, Evidence Reliability sections — keep them only if they fit naturally inside Details as sub-blocks; otherwise drop).
  - **Reuse:** `format_hypothesis_line()` (updated in Step 1) for the Investigation badge line. `EvidenceRef` rendering helper for the Details section.
- `ghost_investigator/tools/ts/mutator.py`
  - Rewrite `_populate_story_blocks()` to mirror the three sections:
    1. `## Overview` block (question + summary + confidence)
    2. `## Investigation` block — per sub-question, one text block with the hypothesis + outcome + rationale.
    3. `## Details` block — per sub-question, the evidence summary text plus `add_saved_search()` calls for each non-empty `EvidenceRef`.

**Token discipline:** Reporter LLM call sees only structured per-hypothesis summaries (statement, outcome, confidence, rationale, evidence_summary, attempted_queries) — not raw findings. The deterministic renderer assembles the markdown; the LLM only writes the executive summary and (optionally) per-hypothesis evidence_highlights when there are >5 evidence refs.

**Verification:**
- Snapshot test: feed a synthetic `InvestigationState` with mixed PROVED/DISPROVED/INCONCLUSIVE hypotheses and assert the rendered markdown has exactly three top-level `##` sections in the right order.
- Manual run end-to-end (Step 9 verification block) and inspect a real Timesketch Story.

---

## Step 8 / 9 — CLI pretty-print + JSON output schema

**Goal:** Bring CLI rendering and `--json-output` in line with the new report shape.

**Changes:**
- `ghost_investigator/cli.py`
  - Rewrite `_print_report()` to emit Overview / Investigation / Details mirroring the markdown.
  - Drop `_TIER_HEADERS`, `_print_sub_question_details()` (old tier grouping), and the standalone Hypotheses block (now folded into Investigation).
  - `_emit_json_result()`: new schema —
    ```
    {
      "overview": {"question": ..., "executive_summary": ..., "overall_confidence": ...},
      "investigation": [{"sub_question": ..., "hypothesis": ..., "outcome": ..., "confidence": ..., "rationale": ..., "verifier_verdict": ...}, ...],
      "details": [{"sub_question_idx": ..., "evidence_summary": ..., "attempted_queries": [...], "data_gap_notes": ..., "evidence_refs": [...]}, ...]
    }
    ```
- `ghost_investigator/audit.py`
  - Update event names: `hypothesis.resolved` carries `{sub_q_idx, outcome, confidence}`. Drop the `hypothesis.falsified` events.
- `.claude/skills/investigate/SKILL.md`
  - Update the JSON schema documentation to match the new shape, plus the example rendering.

**Verification:**
- Snapshot test on `_emit_json_result()` output.
- Run `ghost --json-output` against a fixture sketch (Step 9 verification block).

---

## Step 9 / 9 — Tests, docs, and end-to-end verification

**Goal:** Update the test suite, refresh docs, and prove the new flow works on a real investigation.

**Changes:**
- Tests:
  - Delete `tests/test_hypothesis_tracker.py` and replace with the new tracker tests started in Step 5; add coverage for `resolve_hypothesis`, `aggregate_outcome`, `coverage_complete`, `finding_status_to_outcome`.
  - Update `tests/test_reporter.py`, `tests/test_cli.py`, `tests/test_orchestrator.py` to expect the three-section output and the new outcome enum.
  - Search for and delete any tests asserting on `falsification_*`, `supporting_techniques`, tier headers, or `intent == FALSIFICATION`.
- Docs:
  - `.claude/docs/investigation_loop.md`: rewrite steps 4, 8, 12, 13, 14 to describe per-sub-question hypothesis resolution, hypothesis-coverage early exit, and the three-section report.
  - `.claude/docs/design_decisions.md`: replace the "Hypothesis tracking" bullet, "Tactic-coverage-aware early exit" bullet, and "Verification before reporting" Verification Notes mention. Add a "Per-sub-question hypotheses" decision.
  - `CLAUDE.md`: no change (it just points at the docs).
- Run the full pytest suite: `~/tsenv/bin/python -m pytest -x`.
- End-to-end smoke: `~/tsenv/bin/python -m ghost_investigator.cli --sketch-id <fixture> --question "<canonical question>" --json-output` and inspect the JSON for the new schema. Then re-run with the interactive CLI and read the rendered three-section report.

---

## Critical files (modified)

- `ghost_investigator/sigs/assessment.py` — Hypothesis model, EvaluateHypothesis (new), drop UpdateHypotheses/RefineHypotheses/GenerateFalsificationQueries
- `ghost_investigator/sigs/decomposition.py` — SubQuestion gains `hypothesis`, drops `intent`/`falsifies_hypothesis_idx`
- `ghost_investigator/sigs/report.py` — CompileReport rewrite, InvestigationReport reshape
- `ghost_investigator/sigs/helpers.py` — `finding_status_to_outcome`, updated `format_hypothesis_line`
- `ghost_investigator/sigs/validation.py` — drop `falsification_outcome` field on `SubQuestionFinding`
- `ghost_investigator/state.py` — checkpoint v3 migration, `overall_confidence`
- `ghost_investigator/hypothesis_tracker.py` — rewrite to thin tracker
- `ghost_investigator/sub_question_runner.py` — call `resolve_hypothesis` after `add_finding`
- `ghost_investigator/agents/investigator_agent.py` — assess() rewiring, drop tactic-coverage override
- `ghost_investigator/agents/orchestrator.py` — drop legacy hypothesis adapters, new early-exit predicate
- `ghost_investigator/agents/reporter.py` — three-section rewrite
- `ghost_investigator/loop_driver.py` — strip falsification hooks
- `ghost_investigator/graph/nodes.py` — drop `init_hypotheses` node
- `ghost_investigator/module_factory.py` — drop deleted modules, add `EvaluateHypothesis`
- `ghost_investigator/tools/ts/mutator.py` — Story builder mirror of three sections
- `ghost_investigator/cli.py` — `_print_report` rewrite, JSON schema
- `ghost_investigator/audit.py` — new hypothesis event names
- `.claude/skills/investigate/SKILL.md` — JSON schema doc update
- `.claude/docs/investigation_loop.md`, `.claude/docs/design_decisions.md` — doc rewrites

## Verification (whole-feature)

After Step 9:
1. `~/tsenv/bin/python -m pytest -x` — all green.
2. End-to-end against a fixture sketch with `--json-output`; assert JSON has `overview`, `investigation`, `details` keys; assert every `investigation[*].outcome` is one of `proved`/`disproved`/`inconclusive`; assert every sub-question has a non-empty hypothesis.
3. Open the generated Timesketch Story in the UI and confirm three top-level sections render in order with saved-search links intact.
4. Spot-check audit log: `hypothesis.resolved` events fire one-per-finding with the expected outcome distribution.
