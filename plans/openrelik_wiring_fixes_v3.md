# OpenRelik Wiring Fixes — v3

Status: **DRAFT — awaiting plan approval, phase-by-phase**
Predecessor: [`openrelik_wiring_fixes_v2.md`](openrelik_wiring_fixes_v2.md) (closed; switched to `openrelik run --file <id>`, fixed worker param translation, prepend-fixed the 1500-char truncation race).

## What v2 left on the table

v2 made the email-offset investigation *acquire* the `.eml` (image_export → bytes spilled to disk, summariser ran). But the `-0800 (PST)` answer still doesn't reach the reporter because:

1. The artefact's `llm_summary` is a one-paragraph DSPy synopsis ("Outlook .eml from a Gmail inbox, ~12KB, mostly headers") — useful, but **does not quote the Date header**.
2. The fallback raw-byte excerpt (`_artifact_raw_excerpt`, 900 chars off the first 3600) does carry the `-0800 (PST)` line, but it competes with the Timesketch pandas summary for the 1500-char `evidence_summary` budget and loses on the remediation pass.
3. Even with v2's prepend fix preserving the excerpt, dumping 900 raw bytes per artefact into context is wasteful — the LLM only needs the `Date:` line.

The user's manual demo proves the right primitive already exists server-side:

```
openrelik run image_export --filenames 447018D5-00000006.eml \
  --then grep --regex 'Date:'
```

`grep` returns ~80 bytes of `Date: Sun, 16 Feb 2014 09:55:13 -0800 (PST)`. That is *the* evidence line.

## Design — LLM-authored extraction step

After `make_artifact` produces an artefact for a sub-question, run an **extra LLM call** that proposes a follow-up extraction worker (`grep --regex`, `strings --pattern`) targeted at the specific question. Run the worker synchronously against the same `file_id`, capture stdout (≤600 chars), fold it into the artefact's `llm_summary` as a clearly delimited section. Downstream, the existing `_maybe_append_ambient_artifacts` hook surfaces this naturally; the 900-char raw-byte excerpt becomes a fallback for cases where extraction is unavailable or returns nothing.

```
make_artifact()
  → spill bytes
  → SummariseArtifact (unchanged — produces llm_summary)
  → IF extraction_question + file_id + grep-capable wrapper:
       ExtractFromArtefact(sub_question, summary, excerpt, available_workers)
         → {should_extract, worker_name, worker_params, rationale}
       IF should_extract AND worker in allow-list:
         stdout = extract_from_artifact(file_id, worker, params)
         llm_summary += "\n\n[Extracted via grep(regex=...):]\n" + stdout
  → return OpenRelikArtifact (frozen model unchanged)
```

## Decisions baked in

1. **One extra LLM call per artefact.** Cheap (~200 input tokens, ~50 output) and only fires when an extraction question is in scope. Skipped silently for non-`file_bytes` artefacts and for cases where neither `grep` nor `strings` is in the server's worker list.
2. **Allow-list: `['grep', 'strings']`.** Both are O(file-size) read-only line filters. We do not let the LLM author `psort`, `image_export`, etc. as extraction workers — those belong to the data-gap flow, not to artefact post-processing.
3. **No `--then` chaining.** The user's manual demo chained `image_export --then grep` server-side. We could mirror that, but two separate `openrelik run` calls (first one already ran in 10b, second runs now against the resulting `file_id`) lets the LLM react to the first worker's output before authoring the second. More flexible, only marginally slower.
4. **Frozen `OpenRelikArtifact` stays frozen.** Extraction output goes into `llm_summary` as an appended section, not a new dataclass field. Keeps schema migrations out of scope.
5. **Extraction is best-effort.** On any failure (worker not available, bad regex, empty stdout) the artefact returns with just the summariser's paragraph — same shape as today. No new failure modes added to the graph state.

---

## Phase 8.1 — `ExtractFromArtefact` DSPy signature

**Why first.** The sig is the contract everything else depends on. Easy to unit-test in isolation.

**Files.**
- `ghost_investigator/sigs/artifact_extract.py` — new
- `tests/sigs/test_artifact_extract.py` — new

**Sig shape.**
- Inputs: `sub_question: str`, `artifact_summary: str`, `artifact_excerpt: str` (the 600-char sample we already feed the summariser), `available_workers: list[dict]` (`{name, description}` records, filtered to allow-list).
- Outputs: `should_extract: bool`, `worker_name: str` (empty when `should_extract=False`), `worker_params: dict[str, str]` (e.g. `{'regex': '^Date:', 'case_insensitive': 'true'}`), `rationale: str`.
- Docstring guidance: "Only set should_extract=True when the sub-question asks for a specific named field, timestamp, address, or identifier present in the excerpt. For binary or unstructured payloads, prefer strings over grep. Leave should_extract=False when the summary already directly answers the question."

**Tests.** Sig compiles. `should_extract=False` path returns empty worker_name without breaking downstream consumers.

**Approval gate.** Stop after this step; show the sig diff + unit test to user.

---

## Phase 8.2 — Sync extraction worker helper

**Why next.** Self-contained — exercises the existing `openrelik run --file <id>` plumbing with a different worker. Independently unit-testable with a fake wrapper.

**File.** `ghost_investigator/tools/openrelik_tools.py` (extend).

**Helper.**

```
def extract_from_artifact(
    *, file_id: str, worker: str, params: dict,
    wrapper: RealOpenRelikTools, max_output_chars: int = 600,
) -> str
```

- Calls `wrapper.submit_job(worker, {**params, 'file_id': file_id})` and `wrapper.poll_job` (synchronous wrapper, same path image_export uses).
- On terminal-success, retrieves the worker's output via the existing result-download path, decodes UTF-8 with `errors='replace'`.
- Truncates to `max_output_chars` and returns the string.
- Returns `''` on any exception or non-success terminal state. Logs at warning level. Adds no new fields to the graph state.

**Tests.** Fake wrapper that produces a fixed stdout blob; happy-path + worker-not-supported failure path.

**Approval gate.**

---

## Phase 8.3 — Wire `ExtractFromArtefact` into `make_artifact`

**Why.** Core integration point. Once this lands, every newly-built artefact carries the extracted line in its summary.

**File.** `ghost_investigator/graph/openrelik_dispatch.py` (extend `make_artifact`).

**New params.**

- `extraction_question: str | None` — the sub-question text driving the artefact request. None ⇒ skip extraction.
- `file_id: str | None` — the OpenRelik file_id of the just-saved artefact. None ⇒ skip.
- `wrapper: Any | None` — the OpenRelik wrapper (for the helper to call).
- `available_extraction_workers: list[dict] | None` — None ⇒ skip.
- `extract_module: Any | None` — the `ExtractFromArtefact` DSPy module from `ModuleFactory`. None ⇒ skip.

**Flow inside `make_artifact`.** After summariser block:

1. If any of the five extraction inputs is None or `output_kind != 'file_bytes'`, skip.
2. Run `extract_module(...)` inside the existing `dspy.context(lm=lm)`.
3. If `prediction.should_extract` and `prediction.worker_name in {'grep', 'strings'}`, call `extract_from_artifact(...)`.
4. If the returned string is non-empty, set:
   ```
   summary = summary + (
       f"\n\n[Extracted via {worker}({params}):]\n{stdout}"
   )
   ```
5. On any exception, log and leave summary unchanged.

**Tests.** Existing `make_artifact` tests stay green. New test monkey-patches `extract_module` to return `should_extract=True, worker='grep', params={'regex': '^Date:'}` and asserts the artefact's `llm_summary` ends with the `[Extracted via grep(...)]` block.

**Approval gate.**

---

## Phase 8.4 — Plumb extraction through dispatch sites

**Why.** `make_artifact` now accepts extraction params, but the two call sites still pass None. This phase wires them up.

**Files.**
- `ghost_investigator/graph/openrelik_dispatch.py` (`dispatch_inline` — 10b data-gap flow).
- `ghost_investigator/graph/openrelik_analysis.py` (`attach_openrelik_artifacts` — 10c deferred flow).
- `ghost_investigator/module_factory.py` (expose `extract_module`).

**At each dispatch site:**
- Resolve `extract_module = ctx.module_factory.extract_module()` (lazy; built once per investigation).
- Determine `extraction_question` = the sub-question text the deferred request / dispatch is satisfying.
- Determine `file_id` from the wrapper's submission record.
- Resolve `available_extraction_workers` by calling `wrapper.list_workers()` once per dispatch batch and filtering to `{'grep', 'strings'}` (cached on the wrapper if not already).
- Pass all four to `make_artifact`.

**Tests.** Integration-level: stub the wrapper so `list_workers` returns `['image_export', 'grep']`, dispatch a sub-question, assert the artefact's summary contains the extracted block.

**Approval gate.**

---

## Phase 8.5 — Live verification on the email-offset question

**Why last.** Confirms the chain works on the real server with the real `.eml` file.

**Procedure.**
1. Re-run with `--openrelik-folder-id 1` and the email-offset question.
2. Verify via sqlite that the offset sub-question's evidence_summary contains an `[Extracted via grep(regex=...)]` line carrying `-0800 (PST)`.
3. Verify the final report quotes the answer in the conclusion section.
4. Verify token-usage delta vs v2 is within +200 tokens per artefact (the extra ExtractFromArtefact call).

**Done when.** Final report contains the literal string `-0800` and cites the email's Date header.

**Approval gate.** Plan closes.

---

## Out of scope (deferred to v4 if needed)

- Chaining a *third* extraction worker (grep → strings to widen). The current design fires at most one extraction per artefact; if the LLM picks badly, we fall back to the 900-char raw excerpt.
- Server-side `--then` chaining. Tracked as an optimisation, not a correctness fix.
- Cost-class budgeting for extraction. Both allowed workers are cheap; budget pressure can be added later if grep latency on E01 images surprises us.
- Caching extraction results across runs. The artefact's sha256 plus the extraction params would make a clean cache key, but the current single-investigation use case does not need it.
