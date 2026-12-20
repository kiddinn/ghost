# Quick Answer Path — v1

Status: **DRAFT — awaiting plan approval**
Scope: Add a third request path (alongside `INVESTIGATION` and `ACTION`) that answers simple factual lookups in one shot, with a hard cost budget and an explicit escalation contract.

## Motivation

The full investigation loop (`agents/orchestrator.py`, ~12 steps documented in `.claude/docs/investigation_loop.md` — schema → ATT&CK decomposition → per-sub-question iterations → correlation → hypothesis update → verifier → reporter → story) is overkill for questions like:

- "what user is behind email john.doe@example.com"
- "what hostname did 10.1.2.3 resolve to"
- "show me the username for UID 1000"
- "is process foo.exe present in this sketch"

These need one search and one sentence — not a tiered Markdown report or a Timesketch Story.

## Decisions baked in

These were settled in conversation and are not re-litigated below.

1. **Trigger**: auto-classify via `ClassifyRequest` (LLM picks `QUICK_ANSWER` for obvious factual lookups) **plus** explicit `--quick` / `--full` CLI flags and a `?` prefix in interactive mode for forced override. The classifier's docstring biases toward `INVESTIGATION` when in doubt.
2. **Hard budget**: ≤ 2 LLM calls inside the agent (craft + synthesise) plus the upstream classify call, and ≤ 1 Timesketch query. Enforced by `assert` inside the agent and by a regression test.
3. **Escalation**: never auto-escalates. Low-confidence answers return with `escalation_recommended=True` and a one-sentence reason; the analyst re-runs with `--full`. Preserves the cost saving and result-shape contract.
4. **Persistence**: ephemeral by default. No labels, no saved view, no story. Opt-in with `--save` flag.
5. **No partial-finding transfer to full path** in v1. Verifier and reporter assume the full `SubQuestionFinding` shape; bridging shapes for marginal cost saving is out of scope.
6. **Reuse over rewrite**: every step composes existing primitives — `SchemaExplorerAgent`, `SketchContextAgent`, `MemoryAgent`, `QueryExpertAgent.apply_post_craft_hygiene`, `TimesketchTools.execute_query_raw`, `pandas_tools.summarise`. Net new code: one agent, one signature, one route, one dataclass.

## Result model

A single new dataclass:

- `QuickAnswerResult(kind='quick_answer', sketch_id, question, answer, confidence, escalation_recommended, escalation_reason, evidence_refs, queries_executed, llm_calls_used, cached_only, elapsed_seconds)`.
- `kind` is the discriminator the Claude Code skill switches on — distinguishes a quick answer from an `InvestigationResult` in the same JSON output stream.

The agent does **not** propose status demotions or write a story. It is purely a one-shot answerer.

---

## Step 1 — Routing (enum + classifier + dispatch)

**Files**:
- `ghost_investigator/sigs/action.py` (lines 29–55): add `QUICK_ANSWER = 'quick_answer'` to `RequestType`. Update `ClassifyRequest` docstring to define the third class with 2–3 few-shot examples ("who is behind email X" → quick; "did the user pivot to lateral movement" → investigation). Bias toward `INVESTIGATION` when scope is unclear.
- `ghost_investigator/signatures.py` (line 27 area): re-export the new enum value (already wildcard-safe).
- `ghost_investigator/pipeline.py` (lines 457–510): in `run_request()`, add a third dispatch arm `if request_type == RequestType.QUICK_ANSWER: return run_quick_answer(...)`. Add a `force_path: Literal['quick','full',None] = None` parameter that bypasses `classify_request()` when set.

This step is routing only — no new agent yet. With Steps 1 alone landed, `run_quick_answer` is a stub that raises `NotImplementedError`.

**Approval gate.** Confirm enum name (`QUICK_ANSWER`) and the `force_path` parameter shape before touching code.

---

## Step 2 — `AnswerQuickly` DSPy signature

**File**: new `ghost_investigator/sigs/quick_answer.py`, re-exported from `signatures.py`.

```python
class AnswerQuickly(dspy.Signature):
    """Synthesise a short factual answer from cached facts + one query result.

    Honesty rules (binding):
      - If cached_facts and query_summary together do not contain a clear
        answer, you MUST set confidence ≤ 0.3 and escalation_recommended=True.
        Do NOT invent entities, values, or relationships.
      - Cite the evidence_refs that ground the answer. Empty refs → low
        confidence.
      - One- or two-sentence answer. No kill-chain narrative, no
        recommendations, no Markdown lists.
    """
    question: str = dspy.InputField()
    cached_facts: str = dspy.InputField(
        desc='Facts already known about this sketch (from SketchContextAgent.recall).')
    query_summary: str = dspy.InputField(
        desc='Local summary of the single query result (from PandasTools).')
    evidence_refs: list[str] = dspy.InputField(
        desc='Saved view names / event references backing the answer. May be empty.')

    answer: str = dspy.OutputField(
        desc='One- or two-sentence factual answer, or "Insufficient evidence" verbatim.')
    confidence: float = dspy.OutputField(
        desc='0.0–1.0. Cap at 0.3 when evidence is missing or ambiguous.')
    escalation_recommended: bool = dspy.OutputField()
    escalation_reason: str = dspy.OutputField(
        desc='Empty when not recommended. One sentence when True.')
```

Add `answer_quickly` lazy property to `module_factory.py` (around line 260, mirroring `classify_request`).

**No `ExtractQuestionTargets` signature.** Target extraction reuses the regex-based `entity_extraction.extract_entities_from_finding()` (entity_extraction.py:148) via a thin wrapper that synthesises a one-field finding-shaped record from the question. If the wrapper extracts zero entity candidates, the agent falls back to the LLM craft path (still one call, still in budget).

**Approval gate.** Confirm signature shape and the "no separate target-extraction signature" decision.

---

## Step 3 — `QuickAnswerResult` dataclass

**File**: `ghost_investigator/state.py` (next to `InvestigationResult` around line 758).

```python
@dataclasses.dataclass
class QuickAnswerResult:
    kind: str = 'quick_answer'
    sketch_id: int
    question: str
    answer: str
    confidence: float
    escalation_recommended: bool
    escalation_reason: str
    evidence_refs: list[str]
    queries_executed: list[dict]
    llm_calls_used: int
    cached_only: bool
    elapsed_seconds: float

    def to_dict(self) -> dict: ...
```

`to_dict()` mirrors `InvestigationResult.to_dict()` style. The `kind` field is the JSON discriminator.

**Approval gate.** Confirm field set and the `kind` discriminator name.

---

## Step 4 — `QuickAnswerAgent`

**File**: new `ghost_investigator/agents/quick_answer.py`. Registered with `AgentManager.register_agent(QuickAnswerAgent)` at module bottom (mirrors `action_agent.py:388`).

```python
class QuickAnswerAgent(BaseInvestigatorAgent):
    NAME = 'quick_answer'
    MAX_LLM_CALLS = 2     # craft + synthesise; classify is upstream
    MAX_QUERIES = 1

    def answer(self, question, schema, ts_tools,
               sketch_context=None, memory=None) -> QuickAnswerResult:
        """Single-shot factual lookup. Budget: ≤2 LLM calls, ≤1 query."""
```

Internal flow (composing existing primitives):
1. **Cache lookup (zero LLM)** — `SketchContextAgent.recall(sketch_id, sub_question=question)` (sketch_context.py:273) and optional `MemoryAgent.recall(question, schema_description, platform)` (memory_agent.py:119). If the cached facts are sufficient (heuristic: contain a token from the question that resolves to a single value), skip Phase 2 entirely and go straight to synthesis.
2. **Single query (1 LLM call)** — `QueryExpertAgent.craft_query()` (query_expert.py:606), then `apply_post_craft_hygiene()` (query_expert.py:745, zero-LLM), then `TimesketchTools.execute_query_raw(query_spec, sub_question=question)` (timesketch_tools.py:150). Local summarisation via `pandas_tools.summarise(df, max_rows=5)` — raw events never reach the LLM (preserves the `.claude/docs/design_decisions.md` invariant).
3. **Synthesise (1 LLM call)** — `AnswerQuickly` signature with cached facts + query summary + evidence_refs.
4. **Budget assertion** — `assert llm_calls <= self.MAX_LLM_CALLS` and `assert queries <= self.MAX_QUERIES` before returning.

**File** (driver): `ghost_investigator/pipeline.py` — implement the `run_quick_answer()` stub from Step 1. Mirrors `run_action()` (pipeline.py:412–454, ~40 lines): build config → `ModuleFactory` → `TimesketchTools` → `SchemaExplorerAgent.explore(field_stats)` → `QuickAnswerAgent(config, factory).answer(...)` → return. No checkpoint, no atexit cleanup, no story.

**Approval gate.** Confirm the agent interface (`answer(question, schema, ts_tools, sketch_context=None, memory=None)`), the cache-hit heuristic, and the budget invariant before implementation.

---

## Step 5 — CLI surface

**File**: `ghost_investigator/cli.py`.

Flags to add to `main()` (around the `--explain` / `--hitl` block, lines 796–833):
- `--quick / --no-quick` — force the quick path, bypassing `ClassifyRequest`. Mutually exclusive with `--full` (Click `Mutex` or manual check at top of `main`).
- `--full / --no-full` — force the full investigation, bypassing the classifier.
- `--save / --no-save` — explicit persistence override for the quick path. Default `--no-save`. For investigation path, `_NO_SAVE_PATTERNS` parsing in `pipeline.py:77–122` continues to apply.

Threading:
- `_run_single` (cli.py:1067) and `_run_interactive` (cli.py around 940–965) take a new `force_path` arg and pass it to `run_request()`.
- Interactive mode: a `?` prefix on the prompt is shorthand for `--quick`. Strip the `?`, set `force_path='quick'`, document in the prompt help line.

JSON emit:
- `_emit_json_result()` (cli.py:967) needs **no change** — it already detects `to_dict` on dataclasses. Downstream consumers branch on `kind`.

**Approval gate.** Confirm flag names (`--quick`, `--full`, `--save`), the mutual-exclusion rule, and the `?` interactive shorthand.

---

## Step 6 — Claude Code skill rendering

**File**: `.claude/skills/investigate/SKILL.md`.

Add a new "Step 3a — Quick-answer rendering" section above the existing "Step 3 — Parse and present the result". Skill detects `payload['kind'] == 'quick_answer'` and renders compact form:

```
**Q:** <question>
**A:** <answer>  *(confidence: 0.85)*
Evidence: <view names, comma-separated>
[if escalation_recommended] ⚠ <escalation_reason> — re-run with `--full` for a deeper investigation.
```

No tier grouping, no methodology, no recommendations section, no correlation timeline, no verifier section. Those are full-investigation concepts.

The skill's CLI invocation (Step 2 of the skill) is unchanged: still `ghost --json-output --quiet`. The skill never passes `--quick` or `--full`; it lets the classifier decide. (If the analyst writes "give me a quick answer: …" the classifier sees the wording in `user_request`.)

**Approval gate.** Confirm the rendered shape (Q/A/Evidence/escalation hint).

---

## Step 7 — Tests

**File**: new `tests/test_quick_answer.py`. All tests stub LLM and Timesketch via `unittest.mock`, matching the pattern in `tests/test_action_agent.py`.

1. `test_request_type_includes_quick_answer` — `RequestType.QUICK_ANSWER` exists; round-trips through `to_dict()`.
2. `test_classify_routes_factual_lookup_to_quick` — stub the classifier to return `QUICK_ANSWER`; assert `run_request()` calls `run_quick_answer()`.
3. `test_force_path_quick_overrides_classifier` — pass `force_path='quick'` for a question the classifier returns `INVESTIGATION` for; assert quick path runs.
4. `test_force_path_full_overrides_classifier` — symmetric: classifier returns `QUICK_ANSWER`, `force_path='full'`, assert full investigation runs.
5. `test_quick_answer_cache_hit_zero_queries` — pre-populate `SketchContextAgent` SQLite with the answer fact; assert `QuickAnswerResult.queries_executed == []` and `cached_only is True`.
6. **`test_quick_answer_budget_invariant`** — instrument the stubbed LM and ts_tools; run end-to-end; assert `llm_calls_used <= 2` and `len(queries_executed) <= 1`. **Load-bearing test.** Fails loudly if anyone sneaks a third LLM call into the path.
7. `test_quick_answer_escalates_on_no_results` — stub query to return empty DataFrame; assert `escalation_recommended is True` and `confidence <= 0.3`.
8. `test_quick_answer_no_persistence_by_default` — assert `SketchMutator` is never invoked (no labels, no views, no story).
9. `test_save_flag_opts_into_persistence` — with `--save`, assert one saved view is created when the query has results; story is still not written.
10. `test_emit_json_result_quick_answer_kind` — serialise a `QuickAnswerResult` via `_emit_json_result()`; assert `kind: "quick_answer"` and the expected keys.

Run via `~/tsenv/bin/activate && bash run_tests.sh`.

**Approval gate.** Confirm the 10-test list — particularly the budget invariant and the persistence assertions.

---

## Step 8 — Audit + service mode

**File**: `ghost_investigator/audit.py` and `ghost_investigator/service.py`.

- Audit logger: emit a `quick_answer_start` event with the question, and a `quick_answer_complete` event with `{llm_calls_used, queries_executed_count, confidence, escalation_recommended, cached_only, elapsed_seconds}`. Investigation context already correlates these via the singleton.
- `service.py:219` (`InvestigationService.run_request()`): no code change needed — it calls `pipeline.run_request()` which now dispatches the third path automatically. Confirm the service's resilience loop catches `QuickAnswerResult` returns just like `InvestigationResult` and `ActionResult` (they share no base class today; verify the return-value handling).

**Approval gate.** Confirm audit event names and the service-mode handling.

---

## Step 9 — Docs

Update:
- `.claude/docs/architecture.md` — add `quick_answer.py` to the agents tree.
- `.claude/docs/investigation_loop.md` — add a leading note: "The investigation loop below describes `RequestType.INVESTIGATION` only. `RequestType.QUICK_ANSWER` is a separate flow (see `quick_answer.py`) that bypasses this loop entirely."
- `.claude/docs/design_decisions.md` — new entry: "Quick-answer path." Document the budget invariant, the escalation contract (recommend, never auto-escalate), and the ephemeral-by-default persistence rule.
- `.claude/docs/configuration.md` — note the new `--quick`, `--full`, `--save` flags.
- `.claude/docs/commands.md` — same flag documentation in the CLI reference.

**Approval gate.** Final review.

---

## Risks & open questions

- **Classifier mis-routing.** A deep question routed to `QUICK_ANSWER` returns "Insufficient evidence" and burns trust. Mitigations layered: (a) `--full` override; (b) `escalation_recommended=True` with explicit "re-run with --full" hint; (c) classifier docstring biases toward `INVESTIGATION` when scope is unclear; (d) budget test (#6) guarantees bounded cost even when wrong.
- **Quick vs full disagreement on the same question.** Possible if the quick path's single query misses evidence. Documented in the agent docstring as "best-effort, one-shot"; the full path remains the source of truth. Confidence is surfaced so the analyst sees the uncertainty.
- **Cache-hit heuristic.** Step 4's "is this cached fact sufficient" check is the trickiest piece. v1 will use a simple substring/token-overlap rule (cached fact contains all entity candidates extracted from the question). If this proves too permissive in practice we can revisit with a tiny LLM-judged check (still inside budget — it would replace the synthesis call when there's a clean cache hit).
- **No partial-finding transfer.** Considered passing `QuickAnswerResult` into `previous_result` for `run_investigation()`, rejected: verifier/reporter assume the full `SubQuestionFinding` shape and bridging risks honesty violations downstream. Cost saving is one query — not worth the complexity in v1.
- **Why a third `RequestType` and not just a CLI flag?** Auto-classification is the ergonomic default; the flag is the escape hatch. The third enum value also keeps routing visible in audit logs (`request_type` is recorded at classification time).
- **Why not auto-escalate?** Considered and rejected (per user choice). Silent escalation blows the cost budget invisibly and produces a surprising result shape (analyst asked for a fast answer, got a 50-line Markdown report). Recommend-and-return preserves analyst agency.

---

## Critical files (modify or create)

Modify:
- `ghost_investigator/sigs/action.py`
- `ghost_investigator/signatures.py`
- `ghost_investigator/pipeline.py`
- `ghost_investigator/module_factory.py`
- `ghost_investigator/state.py`
- `ghost_investigator/cli.py`
- `ghost_investigator/audit.py`
- `.claude/skills/investigate/SKILL.md`
- `.claude/docs/architecture.md`
- `.claude/docs/investigation_loop.md`
- `.claude/docs/design_decisions.md`
- `.claude/docs/configuration.md`
- `.claude/docs/commands.md`

Create:
- `ghost_investigator/sigs/quick_answer.py`
- `ghost_investigator/agents/quick_answer.py`
- `tests/test_quick_answer.py`
