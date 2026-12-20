# Step 3b — Query Bloat Enforcement + LLM Guidance

Status: **DRAFT — awaiting plan approval, phase-by-phase**
Parent plan: [`post_migration_bugfixes_v1.md`](post_migration_bugfixes_v1.md) Step 3.

Phase 3a (instrumentation) shipped. Phase 3b was gated on diagnostic data from a live run. We now have that data — but from a different source than expected. The user ran `--explain` and the persisted `audit_log.jsonl` didn't survive process exit (a separate bug in the cache-cleanup atexit hook, fixed in pipeline.py:283; orthogonal). The smoking gun ended up being the pre-existing `runner/execute.py:153` warning — "Server rejected too_many_nested_clauses for query that PASSED Stage A preflight; estimator likely undercounted" — which fired with the actual offending query string in plain stderr.

## Diagnostic evidence

One live log line from the [d57ca661c035 i1] session:

```
Server rejected too_many_nested_clauses for query that PASSED Stage A preflight;
estimator likely undercounted.
Query: message:"$RECYCLE.BIN" AND
       ("BillyBob" OR "S-1-5-21-1171287513-3642516788-2358256967-1001" OR "-1001")
```

That query has:
- **1** scoped field leaf (`message:"$RECYCLE.BIN"`).
- **3** unscoped alternatives in a parenthesised OR group.
- Our `_estimate_query_string_clauses` returns max(1, 3, 2, 1) = **3 clauses**.
- Server reports **>1024 clauses** after Lucene rewrite.

That's a 340× undercount. Two structural factors the estimator misses:

1. **Unscoped alternations multiply across the index.** The `("BillyBob" OR ...)` group has no `field:` prefix on its alternatives. Lucene applies each unscoped alternative against the default field, which in a Timesketch sketch is typically `_all` (multi-field expansion) or against every indexed field. A sketch with several timelines has 100+ indexed fields. So `3 alternatives × 100 fields = 300+ clauses` from this one group alone.

2. **Quoted phrases with separator characters tokenize.** The SID `"S-1-5-21-1171287513-3642516788-2358256967-1001"` tokenizes on `-` into 9 terms → `SpanNearQuery` with 9 clauses for that one phrase. `$RECYCLE.BIN` tokenizes on `.` and special chars. The estimator counts these as 1 clause each.

Combined: `~3 × 100 × ~5 tokens = ~1500 clauses`. Matches the observed `>1024`.

## What this changes about the original Step 3b shape

The parent plan's Phase 3b sketched four candidate enforcement directions: long-enum-to-`terms`-array rewrite, prefix-to-wildcard collapse, deterministic regex conversion, and CraftQuery signature guidance. The live data does **not** support the long-enum hypothesis as the dominant cause. The failing query has only 3 alternatives — but unscoped, against a multi-field default. So the enforcement targets are different than originally planned:

- **Drop** (or de-prioritise): long-enum rewrites, prefix-to-wildcard collapse, regex conversion. These may still help, but they don't fix the dominant failure mode.
- **Keep + sharpen**: signature guidance, retry-hint specificity, and a soft cap on alternatives — but with the understanding that the *real* cap that matters is on unscoped alternatives, not just count.
- **Add (new)**: phrase-tokenization cost in the estimator, and an explicit rejection for unscoped OR alternations.

## Phase 0 — Visibility fix for audit path  ✅ DONE

Landed in `pipeline.py`: the `Explain mode: session cache preserved at <path>` line now goes to stderr via `print()` (independent of log level) and fires right after `new_session_cache_dir` is called, before any LLM work. The redundant `logger.info` further down was removed. Tests: 1120 pass, 14 skipped — no change from baseline.

---

## Phase 1 — Estimator: phrase tokenization cost  ✅ DONE

`query_preflight.py` gained `_phrase_token_cost` and `_sum_phrase_token_costs`; `_estimate_query_string_clauses` now folds the phrase-token sum into its `max(...)`, and `analyse_query_clauses` carries `phrase_token_total` in its payload. The diagnostic offending query now estimates at 13 clauses (was 3). Tests added (`test_hyphen_rich_phrase_counted_per_token`, `test_dotted_phrase_counted_per_token`, `test_plain_phrase_counts_as_one`, `test_phrase_dominates_when_structural_low`); full suite 1124 pass.

---

## Phase 2 — Stage A: reject unscoped OR alternations  ✅ DONE

`query_preflight.py` gained `_split_top_level_or`, `_alternative_is_scoped`, and `_unscoped_or_groups`. `stage_a_validate` now rejects any spec whose `query_string` contains an OR group whose alternatives lack a `field:` prefix and the group isn't inherited from an outer `field:` scope. The rejection message quotes the offending group verbatim. Three new tests; full suite 1127 pass.

**Original spec below for reference.**

**Why.** This is the dominant bloat shape from the live data. Multi-field expansion is the 100× multiplier; we have to cut it off at the source.

**What.**
1. New helper `_unscoped_or_groups(query_string: str) -> list[str]` in `query_preflight.py`. Walks parenthesised groups; for each, if any alternative inside it lacks a `field:` prefix (i.e., the alternative starts with a quoted string or bare token without an unquoted `:` separator earlier in it), the group counts as unscoped.
2. New Stage A rejection: if `_unscoped_or_groups` returns non-empty, return `PreflightResult(passed=False, stage='a', reason=...)` with a concrete remediation message: *"Parenthesised OR group `(...)` contains alternatives without a `field:` prefix. Lucene expands these across every indexed field, which trips the clause cap. Scope each alternative explicitly — e.g., `message:(\"a\" OR \"b\" OR \"c\")` instead of `(\"a\" OR \"b\" OR \"c\")`."*
3. Edge case: a fully-scoped group like `(message:"a" OR username:"b" OR message:"c")` is fine and must not be flagged. The check is per-alternative, not per-group.

**Files.** `query_preflight.py`, `tests/test_query_preflight.py`.
**Acceptance.**
- The offending query above fails Stage A with the unscoped-group reason.
- A query with a fully scoped OR group passes.
- A field-scoped OR group like `message:("a" OR "b" OR "c")` (i.e., the group is the value of a single field) passes — that's not an unscoped alternation.
- The recraft path (`_craft_with_preflight`) sees the explicit reason in `error_context` and the LLM has the diagnosis on the next attempt.
**Approval gate.** Confirm the false-positive rate is acceptable on a representative set of historical queries before this lands.

---

## Phase 3 — LLM signature guidance  ✅ DONE

`CraftQuery` in `sigs/query.py` gained a "Forbidden shapes" block covering unscoped alternations and long hyphen/dot-rich phrases in unscoped position, with concrete bad/good examples for each. No behavioral test (LLM prompt change); verified by full suite still 1127 pass.

**Original spec below for reference.**

**Why.** Static enforcement catches the symptom. Signature guidance changes the LLM's default, which reduces recraft cycles (each preflight rejection burns a craft attempt; the recraft budget is 3 before we ship anyway).

**What.**
1. Update `CraftQuery` signature in `ghost_investigator/sigs/query.py` — extend the `query_string` field description with a "Forbidden shapes" block:
   - "Unscoped OR alternations like `(\"a\" OR \"b\" OR \"c\")` — Lucene expands these across every indexed field and trips the clause cap. Always scope: `message:(\"a\" OR \"b\" OR \"c\")`."
   - "Quoted phrases with many separator characters (`-`, `.`, `/`, `\\`) tokenize into one clause per separator. A long SID like `\"S-1-5-21-...-1001\"` is 9 clauses, not 1. Prefer field-specific scoping (e.g., `username:\"BillyBob\"`) over unscoped phrase searches when possible."
2. Add one example for each forbidden shape to the signature docstring so the LLM has demonstrations.

**Files.** `ghost_investigator/sigs/query.py`. Possibly `agents/query_expert.py` if the signature is composed there.
**Tests.** None directly — this is LLM behavior. Verified in Phase 5.
**Approval gate.** Read the proposed docstring changes; confirm the wording before they ship.

---

## Phase 4 — Retry hint specificity  ✅ DONE

`runner/execute.py` gained `_structural_diagnosis(query_spec)` — uses Phase 1/2 helpers (`analyse_query_clauses`, `_unscoped_or_groups`) to produce a per-shape message listing detected unscoped OR groups, high phrase-tokenization totals (≥10), and long OR groups (>8 alternatives). `_error_retry` prepends this to the LLM's `error_msg` so the recraft sees the structural diagnosis on top of the existing generic guidance from `diagnose_query_error`. New test file `tests/test_structural_diagnosis.py` with five cases; full suite 1132 pass.

**Original spec below for reference.**

**Why.** When the server rejects with `too_many_nested_clauses`, the current error-retry path at `runner/execute.py:150-160` logs but the retry's `error_context` is the raw exception string. The LLM then has no structural diagnosis — it just knows "the query failed".

**What.**
1. In `runner/execute.py` (around line 150), when the server rejection is `too_many_nested_clauses`, prepend the retry `error_context` with the analyzed shape: which fields, which OR groups, whether unscoped alternations are present, the estimated vs observed clause count.
2. The retry hint should be a structural prescription, not a description — e.g., *"Scope every alternative with `field:`, replace long OR enumerations with `terms` queries, and avoid hyphen-rich quoted phrases in unscoped position."*

**Files.** `runner/execute.py`. Possibly `query_preflight.py` if the analysis is best built there and called from execute.
**Acceptance.** A live retry after `too_many_nested_clauses` shows the structural diagnosis in the LLM's recraft context.
**Approval gate.** Inspect one such log line to confirm the hint is actionable.

---

## Phase 5 — Live verification  ✅ DONE

Rerun on session `20260517_160245_1` (same investigation, same question as the diagnostic session). **Zero `query_executed_failure` events. Zero `too_many_nested_clauses` rejections.** Sub-question outcomes also improved (3 answered in i=0 vs 1 previously) but that's likely run-to-run LLM variance, not a structural gain. The structural failure pattern Step 3b targeted is gone.

`query_bloat_observed` did not fire either — every crafted query estimated under the 200-clause audit threshold. That's consistent with Phase 3's signature guidance pushing the LLM toward smaller, scoped shapes from the start, rather than crafting bloated specs that preflight rejects on the recraft. Threshold tuning is unnecessary at this point.

---

## Out of scope for this step

- **Long-enum-to-`terms`-array rewrite.** The diagnostic data does not show long enumerations are the dominant cause. Defer until we have evidence.
- **Prefix-to-wildcard collapse.** Same — no evidence.
- **DSL bool-depth analysis.** The failing queries are `query_string`, not DSL; no change needed in `_count_dsl_clauses`.
- **MAX_CLAUSES tuning.** Phase 1's tokenization fix already increases estimates substantially. We'll see where MAX_CLAUSES should land after Phase 1 ships and we observe how the existing 500 cap behaves with corrected estimates. Threshold tuning is a follow-up, not part of this plan.
- **`query_bloat_observed` audit threshold.** Same as above — re-tune after Phase 1 estimates are realistic.

## Risks

- **Phase 2's unscoped-detector false positives** could over-block legitimate queries. Mitigation: the rejection path triggers a recraft, not a hard fail; if the LLM can't recraft to a scoped shape, the recraft budget exhausts and the original spec ships (current behavior), so the worst case is "extra LLM calls", not "investigation fails".
- **Phase 1 over-counts** for phrases that the analyzer doesn't actually tokenize aggressively (e.g., `keyword`-typed fields). Mitigation: the estimator is *conservative by design* — over-counting triggers more recrafts, never fewer; the only cost is LLM cycles, not correctness.

## Run order

Phase 0 → Phase 1 → Phase 2 → Phase 3 → Phase 4 → Phase 5.

Phases 1 and 2 are the load-bearing ones. Phase 0 is a one-off visibility fix. Phases 3-4 are quality-of-life improvements that reduce LLM churn. Phase 5 is the verification gate.

Approve phase-by-phase. Each phase is a small change.
