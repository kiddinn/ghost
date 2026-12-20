# Post-Migration Bug Fixes — v1

Status: **DRAFT — awaiting plan approval**
Scope: Four real bugs surfaced during the graph migration. Per Decision 6 of [`graph_migration_finish_v1.md`](graph_migration_finish_v1.md) — "if a lift surfaces a bug, the bug ticket gets logged and the lift continues with the bug intact; bug fixing happens after the migration finishes, against the simpler post-migration code" — this plan tracks the deferred work and adds one user-observed failure that's adjacent to the same class of issues.

The four bugs are independent of each other (different code paths, different agents, no shared state). Each step can be approved and worked in any order, or in parallel.

## Decisions baked in

These were settled in the diagnostic conversation that produced this plan and are not re-litigated below.

1. **Don't paper over root causes with threshold tweaks.** For the query-bloat issue specifically: just lowering `MAX_CLAUSES` from 500 to ~300 (the original "fix shape") was rejected. The real question is *why is the LLM emitting hundreds of OR alternatives in the first place?* — and the fix has to push the LLM toward regex/terms-array/wildcard alternatives, plus enforce the cap structurally rather than warning past it.
2. **Schema fields are not optional.** The query-expert MUST NOT ship a query that references fields not in the discovered schema. Auto-fix via fuzzy match where possible; drop the leaf otherwise. Never pass an unknown field to the server.
3. **Start with diagnostics, not fixes, for the hypothesis-lookup bug.** The current warning truncates the sub-question text to 80 characters, hiding the actual string-mismatch. Step 1 just makes the warning loud enough to identify the root cause; the actual fix lands in a follow-up once we know what's drifting.
4. **The "quick answer" misroute is a classifier problem, not a missing handler.** A question that needs OpenRelik file retrieval + content parsing isn't a quick lookup, even when it sounds like one ("what is X for Y"). The fix is to route such questions to a multi-step path; it is not to "implement `run_quick_answer` to do everything".
5. **Run order.** Step 1 first (it's a one-line diagnostic that tells us if Step 4's hypothesis-lookup bug is the trivial cause we suspect or something deeper). Other steps can run in any order. Each is its own PR with its own approval gate.

## Per-step approval gates

- [x] **Step 1 follow-up — verifier-remediation hypothesis lookup fix.** Step 1's diagnostic dump pinpointed the cause in one live run: `rerun_flagged_subquestions` (in `graph/_helpers.py`) builds a new `SubQuestion` with `[Verifier remediation: <directive>]` appended to `.question` and a generic placeholder in `.hypothesis`, so neither the position-keyed lookup nor the statement-fallback in `_locate_hypothesis` matched the original plan entry. New `_strip_remediation_suffix` helper in `hypothesis_tracker.py` strips that suffix before the comparison; `_locate_hypothesis` calls it. Rerun findings now correctly update the hypothesis the verifier flagged. ~25 lines added.
- [x] **Step 1** — `resolve_hypothesis` warning in `hypothesis_tracker.py` rewritten as a multi-line dump: `sub_q.question` and `sub_q.hypothesis` via `repr()` (so trailing whitespace / smart quotes / other silent normalisation drift surfaces), plus `iteration`, `hypotheses_count`, `plan_sub_questions_count`, and the full `(idx, planned.question)` list from `state.plan.sub_questions` so any mismatch is one log-group away from being identifiable. Behaviour unchanged — function still returns `None`; this is pure observability. `plan_revision` counter deferred because the iteration count + the repr-of-planned-questions dump should be enough to spot a mid-iteration plan replacement without adding a new GraphState field. Full suite **1,116 pass, 14 skipped, 1 pre-existing unrelated fail**.
- [x] **Step 2 follow-up — `_drop_field_leaf` paren-balance regression fix.** Step 2's first live-run audit caught a regression I introduced: the `value_pat` in `_drop_field_leaf` ended in `\S+` (greedy non-whitespace), which **ate the closing `)`** of an enclosing parens group when the dropped leaf was inside one. Concrete trace from `[a94e6be77d97]`: `'(parser:usnjrnl) AND message:"RECYCLE.BIN"'` → `'(message:"RECYCLE.BIN"'` (lost the `)`). Stage A then rejected the corrupted query as "unbalanced parens", which masked the actual fix. Three changes: (a) tightened `value_pat`'s bare-token branch from `\S+` to `[^\s)(]+` so it never eats structural parens; (b) added bracket-range support (`\[[^\]]*\]`) for `field:[start TO end]` shapes; (c) extended the cleanup loop with three empty-group patterns (`() AND `, ` AND ()`, bare `()`) so a drop that empties an enclosing group cascades cleanly; (d) safety net — if the result is still unbalanced after all passes, the function returns the **original** query unchanged (logged at WARNING) so a regex miss can't ship corrupted Lucene to the server. Smoke-tested against the exact patterns from the live log plus seven other shapes (bracket ranges, wildcards, nested groups); all balance correctly. ~35 lines changed.
- [x] **Step 2** — Unknown-field enforcement landed in two halves. (a) `agents/query_expert.py:_validate_fields_against_schema` rewritten with a three-tier policy: known field → keep; unknown with fuzzy match → in-place rewrite (silent debug log, the typo case); unknown with no fuzzy match → **drop the leaf entirely** via the new `_drop_field_leaf` helper plus a structured `field_drop:` warning carrying `unknown`, `known_count`, `fuzzy_match=None`, and the before/after query previews. `_drop_field_leaf` strips the leaf plus one adjacent boolean operator (handling `field:(v1 OR v2)`, `field:"quoted"`, and `field:bare` value shapes), runs leading/trailing/bare passes to fixedpoint, and tidies collateral (whitespace, dangling outer parens). (b) `query_preflight.py:stage_a_validate` gains an empty-query rejection that fires when a SEARCH spec's `query_string` is empty/whitespace after validation — closes the loop by forcing the LLM to recraft when every leaf was hallucinated rather than letting an empty query reach the server. The recraft sees the explicit `reason` text "Query is empty after schema-field validation. The previous draft referenced field name(s) that are not present in the discovered schema..." so the next attempt has the diagnosis in `error_context`. One test fixture (`_schema_with_evtx` in `tests/test_sub_question_runner.py`) was unrealistically sparse (only `datetime`); after this change template-short-circuit tests that emit `event_id:4624` need `event_id` and `message` declared as known fields, so the fixture was expanded to match what a real EVTX sketch exposes. Full suite **1,116 pass, 14 skipped, 1 pre-existing unrelated fail** — no regressions.
- [x] **Step 3 (Phase 3a — instrument)** — `query_preflight.py` gained two new public functions: `analyse_query_clauses(query_spec) -> dict` (returns `estimated_clauses`, `string_clauses`, `dsl_clauses`, `field_leaf_count`, `string_or_branches`, `top_or_group`, and a 300-char `query_preview`) and `_largest_or_group_size` (helper that returns the alternative count of the single largest parenthesised `OR` group — distinct from the existing total-across-the-query count, so a one-giant-enum case is distinguishable from a many-small-groups case in the audit log). New module-level constant `QUERY_BLOAT_AUDIT_THRESHOLD = 200` (deliberately below the 500 hard cap so we catch bloat in the diagnostic zone before preflight rejects). `runner/preflight.py:_craft_with_preflight` audits a `query_bloat_observed` event via `self._audit_logger` whenever a query that **cleared preflight** has `estimated_clauses >= QUERY_BLOAT_AUDIT_THRESHOLD`. The audit payload carries the breakdown dict; the inputs carry `sub_question` (first 120 chars) and `preflight_attempt`. Zero behaviour change — this is pure instrumentation. Phase 3b is gated on data from real runs: collect ~10 audit events, sort by `top_or_group`, read the queries, then decide whether Phase 3b targets long-enum-to-`terms`-array rewrites, prefix-to-wildcard collapse, deterministic regex conversion, or just `CraftQuery` signature guidance.
- [x] **Step 3 (Phase 3b — enforce + LLM guidance)** — landed across five sub-phases (visibility fix; phrase tokenization in estimator; Stage A unscoped-OR rejection; `CraftQuery` signature guidance; structural diagnosis in retry-hint). Live verification on session `20260517_160245_1`: **zero `too_many_nested_clauses` rejections** on the same investigation that previously fired several. Plan + detail: [`step_3b_query_bloat_v1.md`](step_3b_query_bloat_v1.md).
- [x] **Step 4** — Request routing for descriptive-but-multi-step questions (the email-offset case). Landed in two phases (Phase 1: ClassifyRequest docstring + "needs file content" examples; Phase 2: `scope_hint` on `DecomposeQuestion` + `_is_narrow_artefact_lookup` heuristic in `InvestigatorAgent` capping decomposition at ≤ 2 sub-questions). Phase 3 deferred (existing `assess_completeness` exit handles early-stop naturally). Plan + detail: [`step_4_descriptive_lookup_routing_v1.md`](step_4_descriptive_lookup_routing_v1.md). Side-quest fixes that fell out of verification: HITL gate auto-default when no human channel, DSPy LM context wrapper around data-sufficiency module calls, `NameError` in submit_openrelik_jobs audit. Follow-up: OpenRelik wiring fixes in [`openrelik_wiring_fixes_v1.md`](openrelik_wiring_fixes_v1.md).

---

## Step 1 — Hypothesis-lookup diagnostics

**Symptom observed.** Interactive log:

```
2026-05-16 10:11:34,330 WARNING ghost_investigator.hypothesis_tracker
  [c8f53741e231 i1]: No hypothesis found for sub-question
  'Are there any Recycle Bin metadata events ($I file records) in the dataset, and ';
  finding will not contribute to hypothesis resolution.
```

Three of these warnings fired in iteration 1 of a single investigation. Every truncated string in the log ends mid-word at exactly 80 characters — the warning at `hypothesis_tracker.py:317` formats `sub_q.question[:80]`, so we can't tell from the log whether the *real* sub-question text mismatches what's in `state.plan.sub_questions`, or by how much, or in what way.

**Why this matters.** `_locate_hypothesis` (`hypothesis_tracker.py:181`) is a position-keyed lookup that falls back to exact-string equality on the hypothesis statement. When it returns `-1`, the finding never updates a hypothesis — so the per-sub-question outcome tracking silently misses entries, the aggregate confidence skews, and the hypothesis-coverage early-exit override can't reach `complete=True` because some hypotheses stay `OPEN` forever. This is a *correctness* bug, not a performance bug.

**What this step does.**

1. Change the warning at `hypothesis_tracker.py:317` to log:
   - The full `sub_q.question` (no `[:80]`).
   - The full `sub_q.hypothesis` (the statement-fallback target).
   - The list of `(idx, planned.question)` from `state.plan.sub_questions` — so the diff is visible inline.
   - `len(state.hypotheses)` (so we can tell if it's a length mismatch).
2. Add a `state.plan_revision` counter (or equivalent — could reuse iteration count if it's the only thing that changes `state.plan`) and log it alongside, so we can see whether `state.plan` was replaced between dispatch and resolve.
3. Leave behaviour unchanged. The function still returns `-1`; the finding still doesn't update a hypothesis. This step *only* surfaces the data needed to write the real fix.

**Files touched:** `ghost_investigator/hypothesis_tracker.py` (the one warning + maybe a new field on `GraphState` if we go the revision-counter route).

**Acceptance criteria:**
- One mismatched run in interactive mode produces a log entry that shows *exactly* which two strings failed to compare equal and what `state.plan.sub_questions` looked like.
- No regression in test counts.

**Approval gate:** human reads one such log line and decides whether the root cause is (a) whitespace/normalisation drift, (b) plan-replacement mid-iteration, (c) a bug in `init_hypotheses_from_subquestions`, or (d) something else. The real fix is a separate step authored against that diagnosis.

---

## Step 2 — Unknown-field enforcement

**Symptom observed.** Interactive log:

```
WARNING ghost_investigator.agents.query_expert
  [c8f53741e231 i1]: Field validation: unknown field(s) in query:
  source_short. Schema has 10 known fields.
... and the query still got executed.
```

Later in the same session: `source_type`, `parser`, `filename` — all not in schema. All shipped to the server. All contributed to the resulting `too_many_nested_clauses` failure (the server fans wildcards out across `_all` for unknown fields, which explodes the clause count).

**Current behaviour.** `agents/query_expert.py:_repair_field_names` (around line 305) walks the query, tries `_fuzzy_match_field` for each unknown field; on hit, rewrites the field name in place; on miss, *appends a warning to the log* and lets the query through unchanged.

**Why this matters.** Beyond the immediate symptom (the LLM hallucinating a `source_short` field), this is a violation of a core invariant: *queries reference only fields that exist in the discovered schema*. Letting unknown fields through:
- Wastes server execution (fan-out across `_all`).
- Indirectly causes Step 3's clause explosion (the bloat is partly server-side wildcard expansion of unknown fields).
- Hides LLM hallucinations that should be loud failures, not quiet successes.

**What this step does.**

1. Change `_repair_field_names` so that an unknown field with no fuzzy match is *removed from the query leaf*, not just warned about. Concretely: rewrite `unknown_field:value` to `value` (a free-text term against `_all`) — or, more conservatively, drop the leaf entirely if the surrounding bool clause can survive without it.
2. If the leaf is the *only* leaf in its parent bool (i.e., dropping it would produce an empty query), fail the preflight (return `PreflightResult(passed=False, stage='a', reason='all fields unknown')`). This makes the LLM's recraft path the recovery mechanism rather than the server.
3. Emit one structured audit log line per drop with `{from_field, to_term_or_dropped, fuzzy_candidates_considered}` so we can see how often the LLM hallucinates and against which schemas.

**Files touched:** `ghost_investigator/agents/query_expert.py` (the repair function), `ghost_investigator/query_preflight.py` (the "all leaves dropped" preflight failure), possibly `tests/test_validate_query_spec.py` for new behaviour coverage.

**Acceptance criteria:**
- A query with one unknown field that has no fuzzy match either ships *without* that field, or fails preflight.
- A query whose every field is unknown fails preflight (does not ship as free-text noise).
- Audit log shows the drop with the considered fuzzy candidates.
- Existing tests pass; new tests cover the two new branches (drop-with-survivors, fail-when-empty).

**Approval gate:** human reviews the drop-vs-rewrite-vs-fail policy on a sample of past offending queries before the PR lands.

---

## Step 3 — Query bloat (root cause, not threshold tuning)

**Symptom observed.** Two `too_many_nested_clauses` rejections in one interactive session at `[400]` server-side. The current `MAX_CLAUSES = 500` preflight (`query_preflight.py:64`) failed to catch these because Lucene rewrite expansion at server execution time is exceeding the 2× safety margin the cap was designed around — likely a wildcard / unknown-field / unbounded-range explosion.

**Why the obvious fix is wrong.** Lowering `MAX_CLAUSES` from 500 → 300 was the first-draft suggestion. It's a threshold tweak that papers over the actual question: *why is the LLM emitting massive OR alternations in the first place?* — which is the real bug. Capping the leaf count without changing the LLM's behaviour just shifts the failure from server-reject to preflight-reject, both of which trigger an LLM recraft that produces a similarly bloated query.

**What we think is actually happening.**

When the LLM wants to match many candidate values for a field, it generates `field:("v1" OR "v2" OR ... OR "vN")`. As N grows past ~50, the query is wasting clauses on something that has a more compact representation. Three structural alternatives the LLM is *not* using:

| Pattern | What we get today | What we should get |
|---|---|---|
| Long enum match | `username:("alice" OR "bob" OR ... OR "zach")` (hundreds of leaves) | DSL `terms` query: `{"terms": {"username": ["alice", ..., "zach"]}}` — one clause, server-optimised |
| Prefix match | `host:("WS01" OR "WS02" OR ... OR "WS99")` (99 leaves) | Wildcard: `host:WS*` (1 clause) |
| Bounded enum with substructure | `path:("C:\\Users\\..." OR "C:\\Windows\\...")` | Regex: `path:/C:\\\\(Users|Windows)\\\\.+/` (1 clause, server-resolved) |

**What this step does.**

This is the largest step in the plan and intentionally has *two* phases — instrumentation first, then the structural fix. Approve them separately if you want even smaller gates.

**Phase 3a — Instrument the bloat.**
1. Add an audit event `query_bloat_observed` that fires every time `_estimate_query_string_clauses` returns ≥ 200. Payload: `{estimated_clauses, top_or_count, field_leaf_count, query_preview}`.
2. After ~10 real investigations, sort the audit events by `top_or_count` and read the actual queries to see *which pattern* (long enum, prefix, regex-able structure) dominates. This is data, not a fix.
3. Approval gate: human looks at the data before deciding which pattern Phase 3b targets first.

**Phase 3b — Structural enforcement + LLM guidance.**

Based on what Phase 3a reveals, do the corresponding subset:

- **`CraftQuery` signature update.** Add an instruction to the DSPy signature: *"When matching more than 8 alternatives for the same field, emit a DSL `terms` query, a wildcard pattern, or a regex — not a long OR alternation."* Provide one example for each shape so the LLM has demonstrations.
- **Validation enforcement.** Make `_warn_or_clause_cap` *enforce* by:
  - **(a)** Hard-failing preflight when an OR clause exceeds the soft cap. The recraft pipeline gets the explicit error `"OR clause has N alternatives (cap is 8); use terms-array or regex instead"` so the LLM knows what to fix.
  - **(b)** Or, if Phase 3a shows the bloat is dominated by one pattern (e.g., prefix-able hosts), add a deterministic rewrite step that detects the pattern and converts it to wildcard/regex without an LLM round-trip. Cheaper and more reliable than asking the LLM to re-craft.
- **Retry hint specificity.** The error-retry path at `runner/execute.py:144-184` currently feeds the LLM a generic `"server rejected: too_many_nested_clauses"`. Replace with the actual cap-violation reason from preflight, plus an instruction: *"Reduce alternatives via regex or terms-array, not by removing values."*

**Files touched:** `ghost_investigator/agents/query_expert.py` (validation enforcement), `ghost_investigator/sigs/query.py` (signature update), `ghost_investigator/query_preflight.py` (enforcement + better reason strings), `ghost_investigator/runner/execute.py` (retry hint), tests for each.

**Out of scope for this step:**
- *Implementing* the DSL `terms`-query emission path in `tools/ts/query_executor.py` if it doesn't exist yet. If Phase 3a shows we need it, that becomes its own step in this plan or a follow-up.
- Multi-LLM round-trip optimisation. The retry-from-server-error path is fine for now; we just need the LLM to do the right thing once.

**Acceptance criteria (Phase 3b):**
- Recreating the same investigation that produced the original `too_many_nested_clauses` errors no longer hits them.
- Audit log shows the LLM emitting `terms` queries or regex patterns for the same intents (prove the LLM learned the pattern).
- Preflight clause count for those queries is consistently under 50, not under 500-by-luck.

**Approval gate:** Phase 3a stops at "we have data"; Phase 3b starts only after human reviews the data and chooses which pattern(s) to target.

---

## Step 4 — Request routing for descriptive-but-multi-step questions

**Symptom observed.** Interactive log:

```
Question > What is the destination time zone offset from UTC for email
  "447018D5-00000006.eml" received by Jimmy Wilson?

Investigation failed: run_quick_answer is not implemented yet; landing in a
subsequent step of the quick-answer plan (plans/quick_answer_path_v1.md).
You may continue with another question.
```

The user's correct read: this question isn't a quick lookup. Answering it requires three sequential steps:

1. **Locate the artifact in the timeline.** Find the timeline event(s) for `447018D5-00000006.eml`. This is a normal Timesketch query.
2. **Fetch the file content via OpenRelik.** The timeline event carries metadata, not the email body. OpenRelik retrieves the `.eml` bytes.
3. **Parse the file content.** Read the email headers, extract `Date:` (or `Received:`-chain timestamps), compute the timezone offset from UTC.

None of these are "investigation" in the open-ended-question sense, but it's also not a one-search-one-sentence lookup. The current `ClassifyRequest` correctly identified it as factual ("`QUICK_ANSWER`"); the routing then dispatched to `run_quick_answer`, which is `NotImplementedError`.

**Why this matters.** This is a real class of questions that lands in a routing dead zone. Other examples that hit the same shape:

- "What user-agent was logged for the request that downloaded `tools.zip`?" (timeline → fetch HTTP log content → parse user-agent header)
- "What command-line arguments did `payload.exe` execute with?" (timeline → fetch the process-creation event's command line or, if not stored verbatim, fetch Sysmon EID 1 raw content)
- "What is the SHA-256 of `suspicious.bin`?" (timeline → fetch file via OpenRelik → hash)

Each one is *descriptive* (single concrete answer, no judgement needed) and *multi-step* (needs file retrieval + parsing).

**What this step does.**

This needs design work, not just code. The decision before writing code is: where does the new route live?

Three candidate shapes:

- **(A) Extend `run_quick_answer`** to detect "needs retrieval" and escalate to a multi-step internal flow. Pro: one entry point per request type, predictable from the CLI. Con: `run_quick_answer` becomes a non-trivial pipeline of its own, not the "one search, one sentence" thing its name implies.

- **(B) Add a fourth `RequestType`** — call it `DESCRIPTIVE_LOOKUP` or `ARTEFACT_QUERY` — and a dedicated `run_descriptive_lookup` handler. Pro: each handler has one job. Con: the LLM classifier (`ClassifyRequest`) needs a third bucket and we need rules for when factual = quick vs factual = descriptive-multi-step.

- **(C) Promote the full investigation pipeline** to handle these too, just with a scope hint that says "you have one concrete artefact and one concrete attribute to extract; don't decompose into more than 1–2 sub-questions". Pro: reuses everything (decompose → run → report); the only new thing is the OpenRelik retrieval step inside one of the sub-question runs, which already exists. Con: spins up the full machinery for what could be a 5-line answer.

The author proposes **(C)** as the leanest path: the investigation pipeline already supports OpenRelik retrieval mid-iteration (Step 10c of the original `graph_orchestrator_v1.md`). What's missing is:

1. **The classifier needs a "factual but needs retrieval" bucket** that routes here instead of to `run_quick_answer`. Either add a third `RequestType` (the (B) approach for the classifier) but route it to the full investigation, OR teach `run_quick_answer` to detect retrieval-needed and call `run_investigation` internally with a `max_iterations=1` and a "stay narrow" hint (the (A) approach for the handler).
2. **A "scope hint" in `DecomposeQuestion`** that tells the planner *"this is a descriptive lookup against one named artefact; produce ≤ 2 sub-questions, prioritise the one that locates the artefact, expect to call OpenRelik"*. Without this, the decomposer would over-decompose a question like the email-offset one into 5 hypotheticals and waste iterations.
3. **A confidence-and-stop short-circuit** so that once the artefact is fetched and parsed, the loop exits without going through full correlation / verifier / story / saved-views. The current loop optimises for "investigation with multiple sub-questions"; a one-shot factual answer should exit early.

**Files touched (estimated for path C):**
- `ghost_investigator/sigs/action.py` — possibly add a third `RequestType` value.
- `ghost_investigator/pipeline.py` — `run_request` / `classify_request` routing.
- `ghost_investigator/sigs/decomposition.py` — `DecomposeQuestion` signature gains a scope-hint input.
- `ghost_investigator/agents/investigator_agent.py` — passes the scope hint through.
- `ghost_investigator/loop_driver.py` (or `graph/edges.py`) — an additional early-exit predicate for the descriptive-lookup case.
- `run_quick_answer` and `plans/quick_answer_path_v1.md` stay in scope. The descriptive-multi-step path is a sibling tier (factual but needs retrieval), not a replacement for the quick-answer path (factual, single search). Both coexist; the classifier picks.

**Out of scope:**
- Designing a *new* signature for the email-header parser, hash extractor, etc. The OpenRelik retrieval + analysis flow is already wired (Step 10c) — this step routes requests *into* it, not implementing it from scratch.
- The classifier's prompt engineering. We may iterate on `ClassifyRequest` prompts later, but the structural routing decision is the prerequisite.

**Acceptance criteria:**
- The email-offset question runs end-to-end and returns a concrete answer (or a clear "couldn't fetch the file" / "the file doesn't carry that header" report).
- The full investigation loop is *not* spun up for a one-search-one-sentence question that the existing `try_fast_path` would have handled — i.e., the descriptive-lookup path is distinct from the small-sketch fast-path.
- The quick-answer path (`plans/quick_answer_path_v1.md`) **stays in scope as a distinct, faster tier** — single-search factual lookups (e.g. "what user is behind email X") still route there. The new descriptive-multi-step path is a *sibling*, not a replacement: same factual-question flavour, but needs OpenRelik retrieval + parsing, so it takes a few extra steps. Both tiers coexist; the classifier (or a follow-up signal inside `run_quick_answer`) decides which one a given question lands in.

**Approval gate:** human picks one of (A)/(B)/(C) — or rejects all three and proposes (D) — before any code lands.

---

## Risks and notes across all steps

- **No checkpoint compatibility risk.** None of these touch state schema. Step 5 of the migration already did the clean break; bug-fixes don't need to reopen it.
- **No production user impact.** This is an in-dev tool. Each fix can ship as soon as it's approved.
- **Independent.** Steps 1–4 can interleave or run in parallel. The only ordering preference is Step 1 first because its diagnostic output is cheap and may inform the real fix for the hypothesis-lookup bug.

## Out of scope for this plan

- Performance tuning of `tools/ts/query_executor.py` (separate concern from query *construction*).
- LLM-cache improvements.
- Anything in `graph_migration_finish_v1.md` that's still open (Step 9). This plan starts *after* the migration finishes, per Decision 6 of that plan.
