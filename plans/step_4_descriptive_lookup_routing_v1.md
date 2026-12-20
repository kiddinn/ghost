# Step 4 — Descriptive-Multi-Step Routing

Status: **DRAFT — awaiting plan approval**
Parent plan: [`post_migration_bugfixes_v1.md`](post_migration_bugfixes_v1.md) Step 4.
Sibling tier: [`quick_answer_path_v1.md`](quick_answer_path_v1.md) (now fully landed).

## Why the original plan needs recalibration

The original Step 4 was authored when `run_quick_answer` raised `NotImplementedError`. The email-offset question — "What is the destination time zone offset from UTC for email 447018D5-00000006.eml received by Jimmy Wilson?" — therefore crashed.

After `quick_answer_path_v1.md` landed, that question no longer crashes:

1. Classifier → `QUICK_ANSWER`.
2. `QuickAnswerAgent.answer()` → cache (empty) → 1 query → 1 synthesise.
3. Synthesiser sees the timeline event but **no email body content**, applies the honesty rules, returns `confidence ≤ 0.3`, `escalation_recommended=True`, escalation reason "the timeline carries metadata, not the email body; re-run with --full".

The crash is gone. What's left is a **two-hop UX**: the analyst must read the escalation hint, then re-run with `--full`. The fix is to either (a) classify these questions to `INVESTIGATION` in the first place, (b) auto-escalate the quick-answer's recommend, or (c) both.

## Decisions baked in

1. **Decision 4 (from the parent plan) still applies.** The "quick-answer misroute" is a classifier problem, not a missing handler. Push the fix into `ClassifyRequest` first; auto-escalation is the last resort, not the first.
2. **No new `RequestType`.** Two types of factual-flavour question — single-search and multi-step-retrieval — are *handled* differently (quick vs full), but a fourth enum value buys nothing the classifier docstring cannot already encode.
3. **Reuse, don't bolt on.** The full investigation pipeline already supports OpenRelik retrieval mid-iteration (`graph/iteration.py:366` `_enrich_finding_with_openrelik`, plus the dispatch / analysis modules). Step 4 routes *into* it; it does not implement a parallel "descriptive lookup" handler.
4. **Scope hint, not new signature.** `DecomposeQuestion` already accepts `max_sub_questions` as an input field. The hint is a config-driven cap + a one-paragraph guidance addition to the decompose signature, not a new signature.

## What this step does NOT do

- Build a fourth `RequestType` (option B of the original plan).
- Touch `run_quick_answer` (it already does the right thing — recommends escalation).
- Add an OpenRelik primitive that doesn't already exist.

---

## Phase 0 — Baseline live capture

**Why first.** Confirm the post-quick-answer behaviour matches the model above before changing any code. If the quick-answer path now actually answers the email-offset question (e.g. from cached facts), Step 4 may have nothing to do.

**What.**
1. User runs `ghost --sketch-id 1 --question "What is the destination time zone offset from UTC for email '447018D5-00000006.eml' received by Jimmy Wilson?" --explain`.
2. Capture: which path the classifier chose, what answer/confidence/escalation_recommended came back, what the `audit_log.jsonl` shows.
3. Decision point: if `escalation_recommended=True` and the synthesiser correctly identified "needs file content beyond timeline metadata" as the gap, proceed to Phase 1. If something else surfaces, re-plan.

**Approval gate.** User confirms the baseline before any code change.

---

## Phase 1 — Classifier docstring: explicit "needs file content" rule  ✅ DONE

`ClassifyRequest` in `sigs/action.py` gained a new INVESTIGATION example block: questions whose answer requires inspecting file content (email headers, command-line arguments, file hashes, certificate fields, browser cookie values, registry value data) route to INVESTIGATION even when phrased as a single fact. Four concrete examples included. The "prefer INVESTIGATION when in doubt" rule was strengthened with the cost-asymmetry rationale. Suite stays at 1147 pass.

**Original spec below for reference.**

**Why.** The signature today distinguishes QUICK_ANSWER ("one search, one fact") from INVESTIGATION ("multi-stage causal reasoning"). It does not name the *third* shape — single-fact questions that need **file content** beyond timeline metadata. The classifier therefore puts the email-offset case in QUICK_ANSWER.

**What.**
1. Update `ClassifyRequest` docstring in `ghost_investigator/sigs/action.py` to add a third class of examples under INVESTIGATION:

   > Questions whose answer requires inspecting file *content* (email headers, command-line arguments, file hashes, certificate fields, browser cookie values, etc.) are INVESTIGATION even when phrased as a single fact. The timeline carries metadata, not content; answering requires file retrieval (OpenRelik) plus parsing. Examples:
   > - "what timezone offset is in email X's headers" → INVESTIGATION
   > - "what command line did payload.exe run with" → INVESTIGATION
   > - "what SHA-256 is suspicious.bin" → INVESTIGATION
   > - "what user-agent downloaded tools.zip" → INVESTIGATION

2. Keep the existing "when in doubt, prefer INVESTIGATION" bias. Strengthen it: explicitly note that the cost of mis-routing a content-needs-file question to QUICK_ANSWER is *guaranteed* low confidence (1 LLM call wasted) while the cost of mis-routing a metadata-only question to INVESTIGATION is one extra iteration (~30 seconds).

**Files.** `ghost_investigator/sigs/action.py` (docstring only).
**Tests.** Already covered structurally by `test_classify_routes_factual_lookup_to_quick` — that the routing dispatch works. A new test would have to stub the classifier's LLM judgement, which is what we're trying to change, so no useful test exists. Phase 4 verifies live.
**Approval gate.** Read the proposed docstring wording before it lands.

---

## Phase 2 — Decompose scope hint for narrow factual questions  ✅ DONE

`sigs/decomposition.py:DecomposeQuestion` gained an optional `scope_hint` input field. `agents/investigator_agent.py` got a module-level `_is_narrow_artefact_lookup(question)` predicate (three conjuncts: length ≤ 120 chars; what/which/how/where/when/who framing; filename-like / hash-like / quoted-token artefact mention) and a `_NARROW_SCOPE_HINT` constant that asks the planner to produce at most 2 sub-questions with at least one focused on artefact retrieval. When the predicate fires, `decompose()` forwards the hint and caps `max_sub_questions` at 2. 11 new tests (8 heuristic parametrised cases + 2 decompose forwarding cases + the existing 1 in the new test class); full suite 1158 pass.

**Original spec below for reference.**

**Why.** Even when Phase 1 routes the email-offset case to INVESTIGATION, the decomposer would happily expand "what's the timezone offset in this email's headers" into 5 sub-questions ("when was the email received", "who sent it", "from what IP", "was it spoofed", ...). A narrow factual question needs ≤ 2 sub-questions, prioritising the retrieval one.

**What.**
1. Add an *optional* `scope_hint: str` input field to `DecomposeQuestion` in `ghost_investigator/sigs/decomposition.py`. Default `''`. Docstring:

   > Optional caller-supplied guidance for how broadly to decompose. When non-empty, treat as a soft constraint — e.g. "this is a narrow factual lookup against one named artefact; produce at most 2 sub-questions, prioritise the one that retrieves the artefact". Empty string when no hint applies.

2. In `InvestigatorAgent.decompose_question()` (in `agents/investigator_agent.py`), build the hint deterministically from the question shape:
   - If the question mentions a specific named artefact (regex: filename-like, hash-like, email-id-like patterns) **and** contains "what/which/how" framing **and** is under ~120 characters → emit a "narrow factual lookup" hint.
   - Otherwise → empty.
3. Pass the hint to `DecomposeQuestion` via the existing input plumbing.

**Files.**
- `ghost_investigator/sigs/decomposition.py` — new optional input field.
- `ghost_investigator/agents/investigator_agent.py` — heuristic + plumbing.
- `tests/test_investigator_agent.py` (or a new file) — unit test for the regex heuristic; integration test stubbing the decomposer to verify the hint is forwarded.

**Tests.**
- `test_scope_hint_emitted_for_narrow_artefact_question` — feeds the email-offset question, asserts hint is non-empty.
- `test_scope_hint_empty_for_open_ended_question` — feeds a typical investigation question, asserts hint is empty.
- `test_hint_forwarded_to_decompose_signature` — stubs the DSPy module, asserts it received the `scope_hint`.

**Approval gate.** Heuristic regex set + the wording of the hint string before they land.

---

## Phase 3 — Confidence-and-stop short-circuit (deferred)

**Why deferred.** The original plan listed this as a third pillar — early-exit predicate so a one-shot factual answer doesn't go through full correlation / verifier / story / saved-views.

The current investigation loop already runs `assess_completeness` after each iteration and exits when `is_complete=True`. If Phase 2's scope hint produces 1-2 sub-questions and the iteration answers them, the assess step will see complete coverage and exit naturally. **Hypothesis**: no new short-circuit predicate is needed.

Phase 4 will verify. If the loop *does* run extra iterations on a narrow question, this phase becomes its own follow-up step.

---

## Phase 4 — Live verification  ✅ DONE

Email-offset question rerun on session `20260517_173757_1` then `20260517_175307_1`. Outcomes:

- **Classifier routed to INVESTIGATION** (Phase 1 working). Decomposer's own reasoning echoed the scope hint verbatim: *"narrow factual lookup targeting a single named email artefact"* (Phase 2 working).
- **Loop exited via natural `assess_completeness` predicate** in 1 iteration (Phase 3 hypothesis confirmed; no separate short-circuit needed).
- **OpenRelik engaged** for the first time (Phase 0 baseline: it didn't, because the YAML had no `openrelik:` section — fixed by adding `openrelik.enabled: true`).

Three side-quest bugs uncovered along the way, all fixed because they were blocking verification:

1. `HITL gate ... fired but ctx.human_query_fn is None` — fatal crash when --hitl off. Fixed in `graph/hitl.py`: when no human channel is bound, log a warning and synthesise an empty response (every gate parser treats empty as a safe non-destructive default — `'skip'` for gathering, `'defer-to-end'` for deferred analysis).
2. `AssessDataRequirements failed: No LM is loaded` — `module_factory.assess_data_requirements` and `module_factory.classify_data_gap` were called without a DSPy LM context. Wrapped both in `dspy.context(lm=get_agent_lm(ctx.config, 'investigator'))`.
3. `NameError: 'accepted_ids' is not defined` — typo at `data_sufficiency.py:635`. Fixed; audit count now sums `accepted_gap_ids + accepted_request_ids`.

Plus a UX fix: `--hitl` now defaults to on in interactive mode (no `--question`) when stdin is a TTY. Single-question, piped, and service-mode paths stay off-by-default.

**Step 4's scope is done.** The remaining gap — OpenRelik retrieves the wrong paths, the gate re-fires, and the analyst sees no progress while jobs poll — is in the OpenRelik wiring proper, not the descriptive-lookup routing. Tracked separately in [`openrelik_wiring_fixes_v1.md`](openrelik_wiring_fixes_v1.md).

---

## Out of scope

- **Auto-escalation from quick-answer to full.** Considered, rejected for v1: it surprises the user (they asked for fast, got slow) and silently inflates the cost budget. The escalation hint + a flag re-run preserves analyst agency. If the analyst rerun friction proves significant in real use, revisit as a follow-up.
- **A `--smart` / `--auto` flag that picks the path post-hoc.** Premature; classifier biasing covers it.
- **Implementing `_print_quick_answer` for ActionResult-flavoured artefact lookups.** Already covered by Step 5 of the quick-answer plan.
- **Anything in the OpenRelik retrieval flow itself.** Already wired (Step 10b/10c of the migration). Step 4 routes into it.

---

## Risks and open questions

- **Classifier still mis-routes after Phase 1.** Possible if the LLM doesn't generalise from the four examples to other "needs file content" shapes. Mitigation: Phase 4 reveals which shape, and we extend the example list. Fallback: add Phase 3-equivalent auto-escalation as a follow-up.
- **Phase 2's heuristic over-fires.** A question like "what user logged in to host X" matches the artefact-name + what-framing shape but is *not* a narrow factual lookup needing retrieval. Mitigation: the hint is a *soft* constraint on `max_sub_questions`; over-narrow decomposition still produces an answer, just possibly an underspecified one. Worst case is one wasted iteration.
- **Scope hint suppressed by `max_iterations`.** `max_iterations` in config defaults to 8. The scope hint biases *decomposition*, not iterations; if the decomposer still produces 2 sub-questions that fail in iteration 1, the loop tries again in iteration 2-8. That's fine — it's the existing safety net.
