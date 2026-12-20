# OpenRelik Wiring Fixes — v1

Status: **DRAFT — awaiting plan approval, phase-by-phase**
Source incident: Step 4 of `post_migration_bugfixes_v1.md` verification, sessions `20260517_175307_1` / `20260517_175704_1`.

## Why this plan exists

Step 4 (descriptive-lookup routing) closed out cleanly: the classifier and decomposer now do the right thing for "what is X about file Y?" questions, and the investigation pipeline correctly engages OpenRelik mid-iteration. But once OpenRelik **engaged** for the first time on the email-offset case, three independent wiring bugs surfaced that prevent the retrieval from actually completing:

1. **Path extraction fragments a single path into 11 candidates.** The dispatch's `find_candidate_paths` regex matches every backslash-separated substring; one .eml path (`NTFS:\\USERS\\Jimmy Wilson\\AppData\\Local\\Microsoft\\Windows Live Mail\\Gmail (wils 48a)\\Inbox\\447018D5-00000006.eml`) becomes 11 separate analysis requests — `\\USERS\\Jimmy`, `\\AppData\\Local\\Microsoft\\Windows`, `\\Gmail`, `\\Inbox\\447018D` (truncated!), etc. The analyst sees a wall of redundant prompts.

2. **`consult_deferred_analysis` gate re-fires after an accepted response.** Same 11-request prompt appeared twice; the analyst answered `proceed` both times. The state-fold for deferred-analysis acceptance isn't filtering already-prompted-and-accepted requests on the next iteration entry.

3. **Data-gap submission has no `params["path"]`.** Separate from the deferred-analysis flow: when the analyst approves a data-gap (10b), `_build_submit_params` emits abstract requirement fields but no file path. The real OpenRelik wrapper's `build_run_args` requires `params['path']`. Both `psort` and `log2timeline` submissions failed (`build_run_args requires params["path"]`).

Plus a UX gap:

4. **No progress feedback during the poll loop.** `poll_openrelik_jobs` does `time.sleep(60)` between polls. Without a `notify_fn` heartbeat the terminal appears frozen for minutes.

## Decisions baked in

1. **Don't redesign the dispatch.** All four bugs are in code that's already in place; fixes are surgical.
2. **Phase order matters here.** Fix path extraction first (bug 1) because it makes the analyst-facing data look sane; then gate dedup (bug 2) because it makes the analyst loop stop infinite-prompting; then path threading (bug 3) which is the deepest because it requires plumbing finding-discovered paths into requirements; then polling UX (bug 4) which is independent and cheap.
3. **`MockOpenRelikTools` keeps test coverage cheap.** All four bugs are testable without the real CLI.

---

## Phase 1 — Path extraction: filter fragments  ✅ DONE

`graph/openrelik_dispatch.py` gained `_normalize_path_for_dedup`, `_is_trivial_fragment`, `_dedup_candidate_paths`. `find_candidate_paths` now calls the deduper before returning. Also tightened `_WINDOWS_PATH_RE` with a negative lookbehind so `path:/var/log/auth.log` no longer false-matches as `h:/var/log/auth.log` (this was a latent bug exposed once the new deduper started keeping the longer of overlapping matches). Five new tests in `tests/graph/test_openrelik_dispatch.py` including the live-evidence repro. Full suite **1163 pass, 14 skipped** (was 1158; +5 new tests, no regressions). Live verification: the 11-fragment dispatch from session `20260517_175704_1` reduces to 3 distinct max-length candidates on the synthetic reproduction.

**Original spec below for reference.**

**Why first.** Without this, every other prompt the analyst sees is noise. Every fix downstream looks correct but the input data is garbage.

**What.**
1. In `graph/openrelik_dispatch.py`, audit `find_candidate_paths` and the three path regexes (`_POSIX_PATH_RE`, `_WINDOWS_PATH_RE`, `_UNC_PATH_RE`). Confirm the bug is over-matching (likely: greedy split or matching every backslash-separated component).
2. Add a post-extraction dedup + filter step:
   - **Subpath dedup**: when path B is a prefix of path A, drop B. The 11 fragments from the live run all collapse to one.
   - **Length floor**: a "candidate" must be ≥ 12 characters and contain at least one path separator AND one non-separator segment. Single-segment fragments like `\\Gmail` are filtered out.
   - **Truncation guard**: any fragment that ends mid-token (e.g., `447018D` instead of `447018D5-00000006.eml`) is dropped. Detection: ends in alphanumeric without an extension/separator AND a longer fragment with the same prefix exists.
3. Write tests at `tests/graph/test_openrelik_dispatch.py` (or extend existing) for each filter case.

**Files.** `ghost_investigator/graph/openrelik_dispatch.py`, `tests/graph/test_openrelik_dispatch.py`.
**Acceptance.** On the live evidence-summary text from session `20260517_175704_1`, the new extractor returns 1 candidate path (the canonical `\\Inbox\\447018D5-00000006.eml` or its longest prefix) instead of 11.
**Approval gate.** Show the dedup logic + the test fixtures before they land.

---

## Phase 2 — Deferred-analysis gate dedup  ✅ DONE

Two complementary fixes:

- `graph/openrelik_analysis.py:process_deferred_openrelik_requests` now calls the new `_already_decided_request_ids(state)` helper, which scans every `consult_deferred_analysis` entry in `analyst_guidance` (not just the most recent one) and unions all `accepted_request_ids` + `skipped_request_ids` excluding `defer-to-end` entries. The gate prompt is built only from requests not yet decided on.
- `graph/data_sufficiency.py:submit_openrelik_jobs` now drains `accepted_request_ids` from `state.deferred_openrelik_requests` even on submission failure — the analyst already decided, and `analyst_guidance` carries the audit trail. This stops the queue from growing across iterations and re-triggering the gate.

Three new tests in `test_openrelik_analysis.py` (`test_filters_already_decided_when_other_gate_fires_after`, `test_prompts_only_for_undecided_requests`, `test_defer_to_end_does_not_dedup`) plus one updated assertion in `test_collection_flow.py:TestSubmitDrainsDeferredQueue::test_skips_unknown_capability`. Full suite **1166 pass, 14 skipped** (was 1163; +3 new tests, no regressions).

**Original spec below for reference.**

**Why second.** With Phase 1 reducing 11 prompts to 1, the loop body is far smaller, but the state-fold still needs to mark already-handled requests so the gate doesn't re-prompt.

**What.**
1. In `graph/openrelik_analysis.py`, audit `parse_deferred_analysis_response` and the state update logic. The current "accepted_request_ids" recording goes into `analyst_guidance`; the next entry into `consult_deferred_analysis` needs to **filter against this list** before showing the prompt.
2. In `graph/data_sufficiency.py` (or wherever the gate's `pending_hitl` payload is built), exclude requests whose id appears in any prior `analyst_guidance` entry's `accepted_request_ids`.
3. Test: synthesize a state with one already-accepted request, run the gate-builder, assert the payload is empty / the gate doesn't fire.

**Files.** `graph/openrelik_analysis.py`, `graph/data_sufficiency.py`, related tests.
**Acceptance.** A second call into the gate after a `proceed` response on the first does not re-prompt.
**Approval gate.** Show the filter logic + the state shape it reads from.

---

## Phase 3 — Data-gap submission: thread `params['path']`  ✅ DONE

Three coordinated changes:

- `sigs/data_requirements.py:DataRequirement` gained an optional `source_artefact_paths: list[str]` field (defaults to `[]`).
- `graph/data_sufficiency.py:assess_data_requirements` now harvests path-shape tokens from every existing finding via a new helper `_discovered_paths_across_findings(state)` that reuses `find_candidate_paths` (Phase 1 dedup applies) and caps at 3 distinct paths. The harvest populates `source_artefact_paths` on each requirement whose own list is empty — the LLM's explicit value, if any, wins.
- `graph/data_sufficiency.py:_build_submit_params` now writes `params['path'] = gap.requirement.source_artefact_paths[0]` when non-empty. Omits the key when no path is known so the existing try/except records the skip.

Six new tests across `tests/graph/test_data_sufficiency.py` (round-trip, defaults, populate-from-findings, no-overwrite, build-params-with-path, build-params-without-path). Full suite **1172 pass, 14 skipped** (was 1166; +6 new tests, no regressions).

**Original spec below for reference.**

**Why third.** Once the analyst flow is sane and non-redundant, the actual submission has to include a usable file path. Today the data-gap flow has none.

**What.**
1. Add an optional `source_artefact_paths: list[str]` field to `DataRequirement` (default `[]`).
2. When `AssessDataRequirements` produces a requirement, post-process: scan recent findings (or the deferred analysis context) for path candidates via the `find_candidate_paths` (Phase 1-cleaned) helper, populate the field with up to 3 best candidates.
3. Update `_build_submit_params` in `data_sufficiency.py:682` to include `params['path']` = `gap.requirement.source_artefact_paths[0]` when non-empty.
4. When the requirement has zero candidate paths, log a structured warning (`openrelik_no_path_for_submission`) and skip submission for that gap.
5. Tests: fixture a `DataGap` with a path; assert `_build_submit_params` carries it; fixture one without; assert it's skipped with a warning.

**Files.** `sigs/data_requirements.py`, `graph/data_sufficiency.py`, related tests.
**Acceptance.** On the email-offset case, the analyst-approved psort/log2timeline submissions actually receive the .eml path and submit successfully (or surface a clear "no path discoverable" reason).
**Approval gate.** Show the path-population logic and the `_build_submit_params` change.

---

## Phase 4 — Polling UX heartbeat  ✅ DONE

`graph/data_sufficiency.py:poll_openrelik_jobs` now chunks the pre-poll `time.sleep(poll_interval_s)` into <= 15s ticks, emitting `openrelik_poll_tick` on each chunk-boundary with `{pending_count, elapsed_seconds, wait_seconds}`. `cli/setup.py:_make_progress_callback` surfaces five new event types:

- `openrelik_poll_tick` -> `OpenRelik poll: N pending, waiting E/W s…`
- `openrelik_polling_round` -> `OpenRelik poll round complete: T/N jobs terminal.`
- `openrelik_jobs_submitted` -> `N OpenRelik job(s) submitted.`
- `openrelik_submission_failed` -> `⚠ OpenRelik submission failed (cap): err`
- `hitl_auto_default` -> `⚠ HITL gate 'X' auto-defaulted (re-run with --hitl to be prompted).`

One new test `tests/graph/test_collection_flow.py::TestPollOpenRelikJobs::test_emits_poll_tick_during_sleep` stubs `time.sleep` to verify the chunked emission. Full suite **1173 pass, 14 skipped** (was 1172; +1 new test, no regressions).

**Original spec below for reference.**

**Why last.** Independent and cheap; the user-visible "is anything happening?" question.

**What.**
1. In `graph/data_sufficiency.py:poll_openrelik_jobs`, emit a `notify_fn('openrelik_poll_tick', {...})` event on each poll pass with `{pass_number, pending_count, terminal_count, sleep_seconds_remaining}`.
2. In `cli/runner.py` (or wherever the progress callback is built), surface the tick as a one-line stderr message: `OpenRelik poll #1/3: 2 pending, sleeping 60s…`.
3. Optional: when `time.sleep(poll_interval_s)` is in progress, emit a brief mid-sleep tick every 15s so the terminal doesn't go quiet between poll passes.

**Files.** `graph/data_sufficiency.py`, `cli/runner.py` (or wherever the progress callback dispatcher lives).
**Acceptance.** During the poll wait, the terminal prints at least one progress line every 30s.
**Approval gate.** Show the message format before it lands.

---

## Phase 5 — Live verification

**Acceptance**:
- Email-offset question, no flag → classifier routes to INVESTIGATION; decomposer stays narrow (≤ 2 sub-questions); OpenRelik dispatch fires with ≤ 2 *deduped* candidate paths.
- `consult_deferred_analysis` gate fires **once**; analyst response is recorded; the loop advances.
- Submissions actually go to OpenRelik with `params['path']` populated.
- Poll loop prints visible progress.
- Final report either includes the timezone offset extracted from the email headers (via OpenRelik) or a clear "OpenRelik retrieved the file but no `Date:` header was parseable" report.

**Approval gate.** User confirms.

---

## Out of scope

- **Building schema-aware per-capability param mapping.** Phase 3 adds a single `path` field; per-capability param shape (which fields each worker wants) is a follow-up. Today the path is enough for psort/log2timeline.
- **Reducing analyst prompt fatigue beyond dedup.** If the analyst is still seeing too many prompts after Phase 1+2, that's a routing-policy concern (do we always need to confirm cheap operations?), not a wiring bug.
- **Re-engineering the data-gap → deferred-analysis split.** Today there are two distinct paths to OpenRelik (10b data-gap; 10c deferred-analysis). They probably *should* be unified, but that's an architecture decision, not a bug fix.

---

## Risks

- **Phase 1's filter is too aggressive.** Drops legitimate paths. Mitigation: comprehensive test fixtures covering Windows/POSIX/UNC/quoted-path shapes from real evidence_summary strings.
- **Phase 3's path source is wrong.** The investigation may not have discovered the path at requirement-generation time; the path lives in a later finding. Mitigation: the population step runs against ALL findings accumulated so far, not just the current one.
- **Phase 4's heartbeat noise.** Too many ticks clutter the stderr. Mitigation: only emit when count changes or every N seconds, not every internal loop iteration.
