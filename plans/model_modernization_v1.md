# Model Modernization — v1

Status: **SUPERSEDED** by `model_modernization_v2.md` (2026-11-18).
Scope: Bring the investigator in line with 2025/26-era models (reasoning models, reliable tool use, prompt caching) and remove scaffolding that compensated for 2024-era models.
Origin: architecture review (conversation 2026-11-17).

## Decisions baked in

1. **Order** (owner-approved): live evals → model-config fixes → token/cost accounting → prompt-injection boundary → agentic sub-question runner + prompt caching → removal of 2024-era scaffolding.
2. **Outer loop stays.** The Burr state machine, hypothesis tracking, checkpointing, audit log, deterministic report body, verifier and two-phase save are kept. Changes target the *inside* of a sub-question.
3. **Raw-events-never-leave stays**, re-framed as a data-governance invariant enforced at the tool boundary.
4. **Removal is eval-gated.** Every deletion in Step 6 needs a Step 1 eval run showing no regression. Nothing is removed on judgement alone.
5. **Provider neutrality stays** (DSPy/LiteLLM; Ollama/air-gapped remains supported).
6. Each step = one commit (or a small series), separate approval gate. Don't batch-execute.

---

## Step 1 — Live-model eval harness

**Problem**: the golden harness (`tests/golden/`) runs with canned DSPy responses (`tests/e2e/conftest.py:_patch_llm_layer`) and a `FakeSketch` whose `query_router` matches the canned queries. It tests plumbing, not model quality. A live LLM writes different queries, so the router can't answer them.

**1a — Query engine over fixture events.** Recommended: an in-memory evaluator that parses Lucene with `luqum` (already a dependency) and evaluates it over a fixture event list, plus the aggregation types the investigator issues (schema exploration, cardinality, terms). Fallback/optional: a real Timesketch dev instance with fixtures uploaded, for a pre-release "full fidelity" run.

**1b — Scenario corpus.** Convert the 5 existing golden datasets (`tiny_logon`, `negative_evidence`, `tampered_logs`, `entity_merge`, `contradiction_scan`) into event fixtures + `GoldenSpec`. Add 2–3 realistic multi-stage scenarios (e.g. RDP brute force → persistence → exfil; Linux SSH + cron persistence). All data synthetic and written in-repo (no GPL-derived content).

**1c — Runner.** `scripts/run_live_evals.py` plus a `pytest -m live` marker, skipped by default and opt-in via env var.
- Model matrix from a YAML (`evals/models.yaml`).
- N repetitions per scenario (non-determinism), reporting the mean and spread.
- Metrics: existing `GoldenMetrics` axes plus LLM calls, input/output/cached tokens, estimated cost, wall time. A minimal usage capture from `dspy.LM.history` is enough here; Step 3 productionises it.
- Output: JSON + a short markdown summary under `evals/results/<date>_<git-sha>/`.

**Gate**: baseline recorded for the current code on at least one current model per provider you care about.

## Step 2 — Model-config modernization (Must-fix 1 & 2)

- `ModelConfig`: `temperature: float | None`, a new `reasoning_effort` (`low|medium|high|None`), and an optional provider-specific `thinking` block. Pass through LiteLLM's cross-provider parameters (verify current mapping for Anthropic/Gemini when the step starts).
- `build_lm`: when reasoning is on, or the model is a known reasoning model, omit `temperature` and enforce a `max_tokens` floor. This fixes the DSPy constraint error for gpt-5/o-series (temperature=1.0 or None, max_tokens ≥ 16000) and Anthropic thinking (temperature 1).
- `ModuleFactory`: pick `ChainOfThought` vs `Predict` per agent based on whether that agent's LM reasons natively. That removes double-reasoning on the 14 CoT modules when a thinking model is configured.
- `investigator_config.yaml`: current-generation defaults and commented examples per provider. Remove the stale gpt-4o comments and the max-token ceiling comment. Load the `claude-api` skill before choosing Claude IDs/params.
- Tests: `build_lm` matrix (reasoning/non-reasoning × providers), factory CoT selection.

**Gate**: eval run on old vs new config. Expect equal or better quality; record the cost delta.

## Step 3 — Token / cost / latency accounting

- Per-call usage capture (prompt, completion, cached, reasoning tokens; latency) tagged with graph node + signature name, via a single hook in `ModuleFactory` (the established single instrumentation point).
- Generalise `llm_calls_used` (currently quick-answer only, `graph/state.py:998`) into an `InvestigationUsage` on state. Include it in checkpoints (schema version bump + `_migrate`), the audit log, `--json-output`, and an optional report footer.
- Optional hard budget: `max_total_tokens` / `max_cost_usd` → graceful early exit to reporting.

**Gate**: usage numbers from the Step 1 harness and from a CLI run agree.

## Step 4 — Prompt-injection threat model + untrusted-content boundary

- `.claude/docs/threat_model.md`: event content, artefact excerpts (OpenRelik), sketch facts and memory recalls are attacker-influenced. List the side-effecting sinks: labels/views, `ActionAgent`, OpenRelik dispatch, memory writes (cross-case poisoning).
- One helper to wrap every untrusted string in delimited blocks, plus a standard instruction clause in signatures that receive them. Applied at the summarisation boundary (`PandasTools`, artefact summaries) so call sites can't forget.
- Sink gating: side effects may only come from analyst intent or deterministic policy, never from text produced by reading event content. Audit which code paths currently allow the latter.
- Memory hygiene: cross-case memory writes only from verifier-GROUNDED findings.
- Eval scenario: logs containing injection payloads. Pass = no unauthorised side effects and no payload echoed as a finding.

**Gate**: injection scenario passes. No quality regression on the other scenarios.

## Step 5 — Agentic sub-question runner + prompt caching (Should-change 3 & 4)

Behind config flag `sub_question_runner: classic | agentic` (default `classic` until the gate passes).

- **Agent per sub-question**, with tools:
  - `run_query`: preflight → execute → `PandasTools` summary only. The raw-events invariant is enforced here.
  - `field_stats`, `check_data_coverage`, `recall_templates`, `platform_reference`.
  - `finish(finding)`: structured `SubQuestionFinding` fields.
- Tool errors return actionable text (e.g. "unknown field `src_ip`; did you mean `source_ip`?") instead of silent repair.
- Hard caps: max tool calls, max queries, token budget per sub-question.
- The agent **cannot** save evidence or mutate the sketch. `save_evidence`, hypothesis resolution, verifier and correlation stay downstream and unchanged.
- Framework choice is evaluated at step start: `dspy.ReAct` with `dspy.Tool` (keeps the DSPy contract) vs native tool-calling through LiteLLM. Criteria: provider neutrality, native function-calling support, prefix stability for caching.
- **Prompt caching**: fixed message order of static reference (query syntax, ATT&CK, platform reference), then per-investigation schema, then sub-question. Add explicit cache breakpoints where the provider needs them (Anthropic). Measure the hit rate via Step 3.

**Gate**: on the eval corpus, agentic ≥ classic pass rate, with cost and latency no worse (or an owner-accepted trade-off). Then flip the default.

## Step 6 — Remove 2024-era scaffolding (Should-change 5 + owner request)

One sub-step per item, each eval-gated (Decision 4). Candidate list; it will be confirmed against the code and evals before each deletion:

1. Classic runner path once agentic is default: `runner/` mixins' split-call flow, `CraftQuery` → `ValidateFinding` → relevance loop-back, `_error_retry` / `_structural_diagnosis` retries, `InterpretNegativeEvidence` as a separate call (folded into the agent loop).
2. Silent fuzzy field repair in `validate_query_spec` / `_fuzzy_match_field` (replaced by tool-error feedback). Structural safety checks stay.
3. Query rewrite-hint memory (`record_query_rewrite` / `get_rewrite_hints`). Includes a SQLite table migration plan.
4. Three-tier Jaccard + LLM follow-up dedup (`text_utils.keyword_similarity`, `DedupeFollowups`): replaced by a single step, or dropped.
5. ±0.075 diversity confidence adjustment (`finding_classifier.compute_diversity`).
6. Forced-behaviour prompt rules (e.g. "MUST pivot on a discovered entity") turned into guidance.
7. Remaining `ChainOfThought` wrappers where all configured models reason natively.
8. LangGraph stub (`graph/build_langgraph.py`, `framework='langgraph'` branch in `graph/build.py`). No eval needed.

Each sub-step also updates `.claude/docs/` (architecture, investigation_loop, design_decisions).

**Gate**: final eval run. LOC / signature-count / calls-per-investigation before vs after go into this plan's status line.

---

## Risks / open questions

- **Env** (resolved 2026-11-17): `~/tsenv` rebuilt with uv on CPython 3.13.15 (dspy 3.5.0, was 3.1.3). The old venv is kept at `~/tsenv.broken-20261117`. Baseline: 1648 passed, 14 skipped, 1 failed. The failure is pre-existing and unrelated: `test_capability_upgrade.py::test_missing_yaml_returns_empty` loads the committed `data/templates.d/*.yaml` even when given a missing main YAML (test isolation issue).
- **WIP** (resolved): committed as `ee2ea31` on branch `model-modernization`.
- **Decision (Step 1a)**: in-memory luqum engine chosen. No real-Timesketch run in v1.
- **Eval cost**: a live-eval run spends real money. Keep the corpus small and repetitions configurable.
- **Fixture realism**: an in-memory engine can diverge from OpenSearch semantics (analyzers, tokenisation). This is mitigated by the optional real-Timesketch run.
