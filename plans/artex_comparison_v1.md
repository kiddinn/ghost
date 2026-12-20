# ARTEX vs ghost: architecture comparison and lessons (v1, 2026-11-27)

Source studied: `github.com/jiwoochris/artex-global` at `06b36d7` (2026-11-20), a localized fork of `Autumn-27/ARTEX`.

**Licence: AGPL-3.0.** Nothing from it (code, prompt text, data, schemas) may enter this Apache-2.0 repo. Everything below is a description of *design ideas*, re-expressed in our own terms.

**Scope.** ARTEX is an autonomous offensive pentest system, so its attack tooling (MITM proxy, exploitation flow, scope expansion) is out of scope here. This review covers only its agent-engine design: planning, memory, epistemics, context, LLM operations and human control.

## 1. What ARTEX is, structurally

A Go backend (~11k LOC in `agent/`) on PostgreSQL, built on the `norma` agent SDK (a tool-loop harness like the Claude Agent SDK). Four roles:

| Role | Job | Shape |
|---|---|---|
| goals | Decompose the user goal, extract scope | one-shot |
| **planner** | Read the situation, judge goals, emit 0..N *intents* | tool-using agent, **fresh session every wake**, event-driven |
| **worker** ×N | Claim **one** intent, run real tools, write facts and findings back, stop | tool-using agent, concurrent |
| main agent | Human chat: set goals, add hints, steer | tool-using agent |

The state is a **dual graph**:
- **Exploration graph** (per task): `goal → intent → fact → finding` nodes, joined by `spawns` / `derived_from` / `yields` / `proves` edges.
- **Asset graph** (shared across tasks): what the target is.
- **Anchors** pin intents, facts and findings to assets.

Every graph change wakes the planner after a debounce. The planner sees an exact **trigger** ("worker #12 finished; its conclusion: …") plus a prefetched graph overview. When the planner proves the last goal, the task completes.

## 2. What ghost is, structurally (for contrast)

A Python package (~48k LOC) built on DSPy signatures (33 of them) inside a Burr graph:
- The flow is fixed: schema, decompose, then per sub-question a pipeline of single-shot LLM calls (memory, sketch context, platform expert, craft query, classify, negative evidence, ACH, baseline, scrub, hypothesis evaluation). Then assess and follow up, verify, report.
- One `tiny_logon` run makes about 76 LLM calls. Verification is about 55% of the cost (`verify_finding` and `cross_check_verdicts` lead; `craft_query` is next).
- State is lists in `GraphState` (findings, hypotheses, entities), linked by index.

## 3. Where ARTEX is ahead (lessons, ranked by expected impact)

### L1. Epistemic labels on every fact, with tentative negatives (fixes the root of findings 7 and 13)
Every fact carries:
- a **one-line evidence** field: the command plus the one or two output lines that prove it;
- **`confidence: observed | inferred`**: seen directly, or deduced.

Negative conclusions ("port closed", "not injectable") must be written as an *observation plus a tentative reading*. They are `inferred` unless the methods were exhausted. The planner treats an unproven negative as *not yet established*, and re-verifies a given negative direction **at most once**. If it is still negative with sound evidence, the planner accepts it.

We have spent two gate rounds patching the symptoms of not having this. Zero hits read as disproof (finding 7). Count-based float confidence penalised a single decisive event (finding 13). Both come from a float `confidence` computed by `classify_result` from hit counts, which the model then over-reads.

**Adopt:**
- Replace the count-based float on `SubQuestionFinding` with a categorical `basis: observed | inferred | absent_in_covered_source | not_tested`, plus a required `evidence_line` (event id plus the quoted field).
- Keep a float only as a derived display value.
- Add the "re-verify a negative once, then respect it" rule as code, not prose: one discriminating retry per negative, with a different field or wording.

→ Step 6 (agentic runner) data model; replaces `finding_classifier` scoring (Step 7 removal list).

### L2. Completion requires citing evidence (strengthens the new direct answer)
`prove_goal(goal_id, evidence_id, reason)` refuses unless `evidence_id` is an existing fact or finding node, and the task completes only through these citations.

We just made the reporter emit `answer` and `answer_confidence`, but that answer is uncited prose.

**Adopt:** `answer` must cite the decisive finding indices or event ids. The code checks that:
- they exist;
- they are not verifier-UNSUPPORTED;
- for "no", they are `absent_in_covered_source` findings.

An uncited "yes" or "no" is downgraded to "inconclusive". This also makes the eval measure evidence-backed answers, not phrasing. Small change, high value. **Recommend doing it first**, as a hardening of Step 4.

### L3. Agentic worker: one sub-question, a tool loop, write back as you go, then stop (validates our Step 6)
An ARTEX worker gets one intent and runs a tool loop (query, look, refine) until done.
- It records facts **as it finds them**, not at the end ("what isn't written to the graph doesn't count").
- It notes leads outside its intent for the planner instead of chasing them.
- It does not set the overall direction.

Our per-sub-question pipeline makes ~10 single-shot calls whose order is fixed by code. The model cannot react to a result inside a sub-question, except through the zero-hit retry we keep patching.

**Adopt:** this is Step 6's design. ARTEX confirms the shape:
- a narrow per-sub-question agent with `search` / `aggregate` / `fetch_events` tools (from the Step 5 backend);
- `record_finding` as the only way out;
- a hard turn and token budget.

Many of today's fixed stages (ACH, baseline, scrub, the negative-evidence check) become tools or instructions that the worker uses when they fit, instead of always-on calls. That is where most of the 76 calls per run can be saved.

### L4. Budget-aware wrap-up ("settlement")
When a worker hits its turn or time budget, the harness injects one final instruction: stop probing, write back everything found, end with a one-line summary. Wrap-up gets its own small turn budget, so a timeout never loses findings.

We have global stops (`max_total_queries`, the new spend caps) that jump to the report, but no per-unit settlement.

**Adopt** in the Step 6 runner. With `dspy.ReAct` or our own loop, add a final forced `record_finding` turn when the budget runs out.

### L5. Static system prompt, situation in the user turn, "what changed" triggers (prompt caching, Step 6)
ARTEX moved all situational content out of the system prompt, explicitly so it stays byte-stable for caching. Each planner wake gets:
- a static role prompt (cached);
- a **trigger block** naming exactly what changed (which unit finished, its conclusion capped at 800 characters);
- the prefetched overview.

Deeper detail is pulled on demand through tools (`node_detail`, `list_facts`, …) rather than pushed into every prompt.

**Adopt:**
- For Step 6 prompt caching, order every prompt as: role instructions + `untrusted.CLAUSE` + the dialect reference (static, cached prefix), then state.
- In the follow-up and assessment steps, send *deltas* ("finding 4 is new: …") and give tools to read older findings, instead of re-sending all compacted findings every iteration.

Today `compact_finding_for_llm` re-sends up to 24 findings to several signatures per iteration.

### L6. Within-investigation trace search (stop re-running the same query)
Workers can search other workers' execution traces (`search_all_worker_traces(q)`, then `get_worker_trace(id, steps)`). An observation one worker made but never recorded as a fact is still reusable.

Our logs show the same query issued 2–3 times per run, and sub-questions can't see each other's raw query results, only findings.

**Adopt:** give the query-crafting step (and the Step 6 worker) a `prior_queries(q)` tool over this investigation's query log: query, hits, a one-line result. Add a hard dedup: an identical normalized query within one investigation returns the cached summary. This is cheap and saves tokens immediately; it could land before Step 6.

### L7. Explicit lineage between units
Intents carry `parent_ids` (the facts they derive from) and `asset_ids` (what they test), and edges record `yields` and `proves`. The planner deduplicates new directions against open, running and done intents through this lineage. It knows a direction is covered, not merely similar.

We deduplicate follow-ups by keyword similarity (`skip_keyword_overlap`, `dedup_threshold_*`) and link by list index.

**Adopt (medium):**
- Follow-up sub-questions record `derived_from: [finding ids]` and `entities: [entity ids]`.
- Dedup is "same entities + same intent class and not yet answered", not text overlap.

This also gives the report a real chain: "this login (F2) led to this command (F5)". → Step 6/7.

### L8. LLM failover chain with a shared circuit breaker
`llmpool` chains provider profiles with a process-wide breaker:
- Deterministic failures (no credit, revoked key) trip on the first error.
- Transient ones (429/5xx) trip after N consecutive failures, with a 1 min, then 5 min, then 30 min backoff ladder.
- A member is abandoned only before it has streamed anything.

We just hit this: the key ran out of credit mid-suite, and every remaining run errored separately.

**Adopt, two small pieces:**
- **Eval runner fail-fast** (now, trivial): abort the suite on non-retryable auth or credit errors, instead of recording N `run_error`s.
- **Optional fallback chain in `config.py`:** LiteLLM, which DSPy uses underneath, supports fallbacks. Allow `fallback_models:` per agent, e.g. Anthropic API → Bedrock/Vertex for the same model family.

### L9. Human steering of a live run
- Humans add **hints** or goals mid-run; each becomes a node and wakes the planner as a trigger.
- The planner can `steer_work` (inject a correction into a running worker) or `kill_work`.
- The **`/btw` side question** answers a human question from a *snapshot* of an agent's current context, in a separate single call. It never touches the main run.

Our HITL is approval gates, plus a resume path.

**Adopt (later, UX):** an analyst-hint channel that is queued and read at the next iteration boundary. Possibly a cheap "what are you doing and why" side question against `GraphState` plus the latest findings, for the CLI and skill. Both are low-risk; hints from the analyst are trusted input and are not marked.

### L10. Background compaction of cold context into digests
Graph regions inactive for 6 or more planner rounds are folded into digests in the background, off the hot path. A content signature lets unchanged blocks keep their digest without an LLM call. `expand_digest` restores the detail on demand.

We have `summarise_after_iteration` and retrieval top-k.

**Adopt only if** investigations get long (the agentic runner may make them longer). Note the useful sub-ideas:
- compaction off the critical path;
- signature-based reuse;
- reversible (expandable) digests.

### L11. Full LLM call capture
Every call's request and response (and optionally the raw wire bytes) is recorded per lane. Spend can be attributed to e.g. the judge lane.

Step 3 gave us per-node and per-signature usage. **Adopt:** an opt-in `--record-llm-calls DIR` that writes each DSPy history entry (prompt, response, usage) as JSONL per run, for debugging prompt regressions. The eval runner would turn it on by default.

## 4. Where ghost is ahead (keep; don't regress toward ARTEX)

- **Ground-truth evaluation.** We have seeded fixtures with hidden truth labels, an LLM judge, key-evidence recall, over-tagging and cost per run, all in-repo and cheap. ARTEX validates against an external CTF benchmark, plus unit tests. Ours is what lets us gate every step; keep it central.
- **Prompt-injection boundary.** ARTEX feeds raw tool output (attacker-controlled web responses) to its planner and workers unmarked. Only its approval judge is told to treat embedded instructions as data. Our per-line `untrusted.mark`, `CLAUSE`, deterministic sink gating and grounded-only memory are stronger, and the `injected_logs` eval measures them.
- **Deterministic sink gating.** ARTEX gates side effects with user regex rules plus an **LLM fallback judge**, and an LLM judge can itself be steered by injected text. Our `policy_violation` is code. Keep the deterministic gate; never move a sink decision onto a model.
- **Raw events never leave the host.** Summaries go to the model; ARTEX sends tool output verbatim. Keep this, but with the summary layout fixed today (`1eac241`) so decisive event text actually survives truncation.
- **A separate verifier pass.** ARTEX trusts the worker's `observed` label. Our verifier is costly (55%), but it is the main hallucination control. Step 6 should make it cheaper (verify only cited evidence; see L2), not remove it.

## 5. Not worth adopting

- DB-editable prompts with code-owned tails. For a DSPy codebase, the prompt-tuning path is signatures plus optimisation. We already keep the safety clause code-owned.
- A single binary with an embedded web UI, multilingual output, the MITM traffic recorder, and asset-graph scope management. These are product surface specific to pentesting.
- Event-driven concurrency of N workers. It is useful later for latency, but our sub-questions are few and short. Get the agentic worker right first, then parallelise under `asyncio` (DSPy already supports async).

## 6. Proposed sequencing (for approval, one gate each)

1. **Now, small (Step 4 hardening):**
   - L2: cited answer, validated in code; an uncited yes/no becomes inconclusive.
   - L8a: eval fail-fast on credit or auth errors.
   - L6 dedup: identical query in one investigation returns the cached summary.
2. **Step 5** as planned (backend seam). Its `search` / `aggregate` / `fetch_events` become the worker's tools.
3. **Step 6, re-scoped with ARTEX's lessons:**
   - L3: per-sub-question agent with tools.
   - L1: categorical evidence basis plus evidence line.
   - L4: settlement.
   - L5: static prefix, deltas and pull tools, prompt caching.
   - L6: `prior_queries` tool.
   - Gate: agentic ≥ classic on the eval, with fewer calls.
4. **Step 7 removals** informed by Step 6. Candidates:
   - `classify_result` scoring;
   - the always-on ACH, baseline and scrub stages, which become worker tools;
   - keyword dedup, replaced by L7 lineage.
5. **Later:** L9 analyst hints and side questions, L11 call capture, L8b fallback chain, L10 compaction if runs grow long.

## 7. Open questions for the owner

- Accept categorical evidence basis (L1) as the Step 6 finding model? It changes the checkpoint schema and the report.
- Should a cited-but-unverified answer still be allowed as "yes" (L2), or require the verifier's GROUNDED verdict?
- Is a cross-provider fallback chain (L8b) wanted, given data-handling rules for where summaries may be sent?

**Resolved 2026-11-27:** the owner chose to adopt the lessons where ARTEX is ahead. The defaults for the three questions above, and the sequencing, are in `model_modernization_v3.md` (Steps 4b, 5 additions, 6 re-scope, 7 additions, 8).
