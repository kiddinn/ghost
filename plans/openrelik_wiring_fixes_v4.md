# OpenRelik Wiring Fixes — v4

Status: **DRAFT — awaiting plan approval, phase-by-phase**
Predecessor: [`openrelik_wiring_fixes_v3.md`](openrelik_wiring_fixes_v3.md) (closed; plugin layer + grep / strings / json / xml plugins + forensic_knowledge YAML integration; email-offset case live-tested green with verbatim answer in the final report).

## Scope of v4

v3 made one question against one artefact type (`.eml` via `image_export`) work end-to-end. v4 widens that across three dimensions:

1. **More artefact types** — PE-aware extraction, binary plists, evtx.
2. **Better LLM consumers of extraction blocks** — verifier and reporter prompts that recognise `[Extracted via ...]` blocks as direct artefact quotes.
3. **Robustness and reuse** — multi-pass retry when the first pattern misses, optional caching, server-side chaining for big artefacts, learning successful patterns into forensic memory.

v4 is intentionally larger than v3. **Phases ship in order with per-step approval gates** so we can stop early if any phase's value doesn't pan out.

## Phase ordering rationale

Order (set by explicit user direction):

1. **PE first + multi-pass second** — both are quick wins motivated by concrete value (PE is the second most-common forensic artefact; multi-pass addresses the LLM-picks-wrong-pattern failure mode we saw live).
2. **Plist + the two prompt fixes** — cheap, high-confidence.
3. **Decomp dedup + server-side `--then`** — architecturally clean, no live failure motivating them yet.
4. **Cost budgeting + caching + memory-learning** — speculative; implement only if the earlier phases reveal a need.
5. **evtx last** — biggest artefact-type plugin with the heaviest external dependency (`python-evtx`); defer until the rest is settled.
6. **Live verification** — exercises all the artefact-type plugins + prompt fixes in one pass.

## Phase confidence labels

- **🟢 firm** — motivated by an observed live failure or concrete forensic value; clear implementation path.
- **🟡 likely** — strong architectural rationale, no live failure yet — implement but expect to revisit shape during the work.
- **🔴 speculative** — value depends on patterns we haven't yet seen at scale; implement only if we keep wanting it after the earlier phases land. Plan can be cut here.

## Design philosophy (carried over from v3)

- One plugin per file, registered via decorator. Adding an artefact type is a YAML edit + a plugin file, no other plumbing changes.
- Pure-Python where the stdlib supports it; named external deps (`pefile`, `python-evtx`) where it does not.
- Plugins are stateless singletons. `applies_to` decides applicability cheaply.
- Domain knowledge for new artefact types lives in `data/artefact_field_hints.yaml`.

---

## Phase 9.1 — PE-aware extractor plugin 🟢

**Why first.** PE binaries are the second most-common forensic artefact after Windows event logs. `strings` works but produces a mountain of noise. A PE-aware extractor surfaces the question-relevant field directly. Quick scope: one new file, one YAML profile rewrite, one stable external dep (`pefile`).

**Files.**
- `ghost_investigator/tools/extractors/pe_extractor.py` — new
- `tests/test_pe_extractor.py` — new
- `ghost_investigator/data/artefact_field_hints.yaml` — replace `pe_binary` profile to direct the LLM toward `worker=pe` with named field paths
- `pyproject.toml` — add `pefile>=2024.8.26`

**Plugin shape.**

```python
class PeExtractor:
    name = 'pe'
    description = 'Targeted accessors for Windows PE (.exe / .dll / .sys) artefacts.'
    pattern_help = (
        'Named field. One of: "authenticode_signer" (X.509 subject DN '
        'of the embedded code-signing cert), "version_info.<Key>" (e.g. '
        '"version_info.FileDescription"), "imports" (list of imported '
        'DLLs and symbols), "sections" (sections + sizes), "pdb_path" '
        '(embedded PDB string), "timestamp" (compile timestamp).'
    )
```

- `applies_to`: file starts with `MZ` AND a PE signature is reachable (parse first 1 KiB just enough to confirm; falls back to False on parse error).
- `extract`: dispatch on the field name. `pefile.PE(local_path, fast_load=True)` then targeted access:
  - `authenticode_signer` → parse the cert from `DIRECTORY_ENTRY_SECURITY`; return X.509 subject CN/O.
  - `version_info.<Key>` → walk `FileInfo` / `StringTable` for the named key.
  - `imports` → join `dll!symbol` pairs, capped at output_chars.
  - `sections` → `name=<n> vsize=<x> rsize=<y> entropy=<z>` per section.
  - `pdb_path` → `DIRECTORY_ENTRY_DEBUG[i].entry.PdbFileName`.
  - `timestamp` → `pe.FILE_HEADER.TimeDateStamp` as ISO 8601.
- All paths return '' on parse failure / missing fields. Plugin MUST NOT raise.

**YAML profile rewrite.**

```yaml
pe_binary:
  match_extensions: ['.exe', '.dll', '.sys', '.scr', '.cpl', '.ocx']
  match_first_bytes_hex: '4d5a'
  hints:
    - 'Code signer: worker=pe, pattern="authenticode_signer".'
    - 'Version metadata: worker=pe, pattern="version_info.FileDescription" / "version_info.OriginalFilename" / "version_info.CompanyName" / "version_info.FileVersion".'
    - 'Compile timestamp: worker=pe, pattern="timestamp".'
    - 'Imports list: worker=pe, pattern="imports".'
    - 'For unanchored substring lookups, fall back to worker=strings.'
```

**Tests.** Two fixtures: a signed Microsoft binary (small, e.g. a test DLL stub) and an unsigned hello-world PE. Cases: signer extraction; missing-signer returns ''; version_info field lookup; imports list; non-PE rejected by `applies_to`.

**Approval gate.**

---

## Phase 9.2 — Multi-pass extraction 🟢

**Why second.** v3's single-pass model failed once in our live run (LLM authored `^Delivered-To:` when the answer was on `^Date:`). One retry with a "the previous pattern returned nothing useful — try again" hint would have saved the run. Cheap to implement, directly addresses an observed failure.

**Files.**
- `ghost_investigator/sigs/artifact_extract.py` — add input field `previous_attempt` (empty on first call, populated with `worker / pattern / stdout-length / rationale` on retry) and an honesty rule about not repeating a failed pattern.
- `ghost_investigator/graph/openrelik_dispatch.py` — `_run_artefact_extraction` retries once when the first pass returned an empty stdout AND `should_extract` was True (the LLM thought there was an answer; the pattern just missed).
- `tests/test_extract_from_artifact.py` / `tests/graph/test_openrelik_dispatch.py` — extend with a fake DSPy module that returns a bad pattern on call 1 and a good pattern on call 2.

**Retry budget.** Hard-coded at **1 retry** (≤ 2 LLM calls + ≤ 2 worker calls per artefact). Documented as `_EXTRACTION_RETRY_BUDGET = 1`. No exponential backoff, no cost tracking — that's Phase 9.8's job if we need it.

**Honesty addition to sig.**

> On retry calls (`previous_attempt` non-empty), study what the previous worker / pattern was and why it returned no matches. Do NOT repeat the same `worker` + `pattern` combination. If you cannot author a meaningfully different attempt, set `should_extract=False` and explain in `rationale`.

**Approval gate.**

---

## Phase 9.3 — Plist binary plugin 🟢

**Why.** Apple has shipped binary plists by default for over a decade. Today the xml plugin's `applies_to` rejects `bplist00` and the file falls to `strings`.

**Files.**
- `ghost_investigator/tools/extractors/plist_binary_extractor.py` — new
- `tests/test_plist_binary_extractor.py` — new
- `ghost_investigator/data/artefact_field_hints.yaml` — extend `plist_apple` to handle both magics
- `ghost_investigator/forensic_knowledge.py` — extend the YAML loader to accept `match_first_bytes_hex_alt` (a list of additional magics)

**Plugin shape.**

```python
class PlistBinaryExtractor:
    name = 'plist_binary'
    description = 'Read Apple binary property lists by dotted path.'
    pattern_help = (
        'Dotted path with [N] indexing (same shape as the json '
        'extractor). Examples: "CFBundleIdentifier", '
        '"LSEnvironment.PATH", "ProgramArguments[0]".'
    )
```

- `applies_to`: file starts with `bplist00`.
- `extract`: `plistlib.loads()`, reuse `_tokenize_path` / `_walk` from `json_extractor.py` (extract to a shared util — duplication is now real). Plist value types: `datetime` → ISO 8601, `bytes` → hex prefix, primitives → `str()`.

**Loader change.** `_profile_matches` in `forensic_knowledge.py` already OR's three conditions. Add support for `match_first_bytes_hex_alt: list[str]` — any element matching counts as a hit.

**Tests.** Real bplist sample via `plistlib.dumps(..., fmt=PL_FORMAT_BINARY)`. Cases: top-level key, nested path, array index, missing path returns ''.

**Approval gate.**

---

## Phase 9.4 — Verifier prompt update 🟢

**Why.** Cheapest win (docstring change). Removes a failure mode we observed live: verifier rejects findings whose only evidence is an extraction block.

**File.** `ghost_investigator/sigs/verification.py` — extend `VerifyFinding`'s HONESTY RULES.

**Rule to add.**

> When `evidence_summary` contains a `[Extracted via <worker>(...)]` block, the lines that follow until the next blank line are DIRECT VERBATIM QUOTES from a forensic artefact — they are not paraphrased LLM output. Treat these lines as PRIMARY EVIDENCE on par with cited events. A finding grounded in such a block is GROUNDED even when `evidence_ref_count == 0`; the artefact extraction is the evidence, not a Timesketch event. Do NOT downgrade a finding because the answer came from artefact bytes rather than indexed events — that is exactly the intended pattern when OpenRelik fills a data gap.

**Tests.** New verifier test: synthetic finding with `evidence_ref_count=0` and an `[Extracted via grep(pattern='^Date:')]\nDate: ... -0500` block — verifier should return GROUNDED. Existing tests must stay green (the new rule narrows, never expands, what counts as not-grounded).

**Approval gate.**

---

## Phase 9.5 — Reporter prompt update 🟢

**Why.** Last failure mode we observed live: reporter saw `-0500` in evidence and hedged in the final report.

**File.** `ghost_investigator/sigs/report.py` — extend `CompileReport`'s HONESTY RULES.

**Rule to add.**

> When a finding's `evidence_summary` starts with a `[Extracted via <worker>(...)]` block, the lines that follow until the next blank line are VERBATIM QUOTES from the source artefact. The final report MUST quote these lines literally when they answer the original question — no paraphrase, no hedging language like "appears to contain" or "exists within the artifact but cannot be definitively stated". The extraction has already been verified; quote it.

**Tests.** New reporter test: synthetic finding with extraction block → assert resulting report's executive summary or claims contain the literal extracted value.

**Approval gate.**

---

## Phase 9.6 — Decomposition dedup for narrow-lookup questions 🟢

**Why.** In the email-offset live runs the decomposer split the question into two sub-questions that targeted the same artefact (`What are the header fields...?` + `Are there any timeline events referencing... that include UTC offset?`). Both got the same artefact, the same extraction, and the same answer. Duplicate evidence — extra tokens, no extra information.

**Files.**
- `ghost_investigator/sigs/decomposition.py` — add a post-decomposition check (or new `DedupeNarrowSubQuestions` signature) that detects when two sub-questions target the same named artefact + same field family.
- `ghost_investigator/agents/investigator_agent.py` — invoke the dedup step on narrow factual lookups (already detected by `_narrow_factual_lookup`). Collapse duplicates to the single most-targeted sub-question.
- Tests: collapse case (two near-duplicates → one), no-collapse case (genuinely distinct → unchanged).

**Scope guard.** Only fires for `narrow_factual_lookup` classifications. Kill-chain / pattern-of-life investigations keep their broad decomposition.

**Approval gate.**

---

## Phase 9.7 — Server-side `--then` worker chaining 🟢

**Why.** Today extraction runs locally against the spilled artefact bytes. That works for small artefacts (the .eml spilled to disk was 2.6 KB). It does NOT work when the original artefact is too big to spill locally (a full disk image, a multi-GB .plaso). In that case we'd want to run `image_export --then grep --regex 'X'` server-side and only download the grep stdout.

**Files.**
- `ghost_investigator/tools/openrelik_cli_spec.py` — extend `build_run_args` to accept a `--then <worker> [worker_params...]` suffix.
- `ghost_investigator/tools/openrelik_tools.py` — add `invoke_blocking_chained(primary_capability, primary_params, secondary_worker, secondary_params, timeout_s)`. Returns the FINAL stdout (from the secondary worker).
- `ghost_investigator/graph/openrelik_dispatch.py` — when the primary's summariser excerpt is larger than `_LOCAL_EXTRACTION_BUDGET_BYTES` (4 MiB), route through the chained server-side path instead of local-grep.
- Tests with `MockOpenRelikTools` extended to record `--then` invocations.

**Scope.** Adds the option; default stays local-execution. Server-side routing is the fallback for large artefacts.

**Approval gate.**

---

## Phase 9.8 — Cost-class budgeting for extraction 🔴

**Why.** Multi-pass (9.2) increases LLM calls per artefact. Server-side chaining (9.7) adds worker-server time. A per-investigation cap stops a runaway test case from burning budget.

**Files.**
- `ghost_investigator/config.py` — `extraction.max_calls_per_investigation` (default 8) and `extraction.max_total_seconds` (default 300).
- `ghost_investigator/graph/openrelik_dispatch.py` — increment a counter on graph state; return '' when budget exhausted, log WARNING with budget snapshot.
- `ghost_investigator/graph/state.py` — new `GraphState.extraction_calls_used: int`.
- Tests asserting budget enforcement.

**🔴 confidence note.** Today the cost of extraction is trivial. This is a "before-we-have-a-problem" guardrail. If 9.2 lands and live runs don't show runaway behaviour, skip this phase.

**Approval gate.**

---

## Phase 9.9 — Caching extraction results across runs 🟢

**Why.** Same investigation re-runs the same artefact + same pattern → same answer. Useful for case re-investigation or when an artefact appears in many sub-questions.

**Files.**
- `ghost_investigator/tools/extraction_cache.py` — new SQLite-backed key→value store at `~/Library/Application Support/ghost-investigator/extraction_cache.db`. Schema: `(artefact_sha256, worker, pattern, params_json)` → `(stdout, created_at)`.
- `ghost_investigator/tools/openrelik_tools.py` — `extract_from_artifact` checks the cache before invoking the plugin; writes on success.
- TTL: 7 days; configurable. Stale entries evicted on read.
- Tests with `tmp_path`-backed cache.

**🔴 confidence note.** The current usage pattern doesn't hit the same artefact-pattern combo twice within one investigation. Solves a non-problem until investigations get longer or re-runs are common.

**Approval gate.**

---

## Phase 9.10 — Memory-learning of extraction patterns 🟢

**Why.** When grep succeeds with `^Date:` on an .eml for a timezone question, that's a generalisable fact. YAML hints cover cases we've thought about; memory-learning would capture the long tail we haven't.

**Files.**
- `ghost_investigator/agents/memory_agent.py` — write learned extraction patterns: `(artefact_profile_name, sub_question_keywords) → (worker, pattern, success_count)`.
- `ghost_investigator/forensic_knowledge.py` — `artefact_field_hints` also pulls learned patterns from memory (annotated "Previously successful: ..." so the LLM distinguishes curated YAML from learned guidance).
- `ghost_investigator/graph/openrelik_dispatch.py` — on successful extraction, record the win.
- Tests for write/read round-trip.

**🔴 confidence note.** Most speculative item. YAML profiles cover the known cases. Defer until live runs show YAML coverage is insufficient.

**Approval gate.**

---

## Phase 9.11 — evtx plugin 🟢

**Why last.** Highest forensic value of any single artefact type, but biggest external dep (`python-evtx`) and the most testing surface. Lands after multi-pass (9.2) is in place so any "first pattern misses" surprises on evtx benefit from the retry logic.

**Files.**
- `ghost_investigator/tools/extractors/evtx_extractor.py` — new
- `tests/test_evtx_extractor.py` — new
- `ghost_investigator/data/artefact_field_hints.yaml` — append `windows_evtx` profile
- `pyproject.toml` — add `python-evtx>=0.7.4`

**Plugin shape.**

```python
class EvtxExtractor:
    name = 'evtx'
    description = 'Read Windows Event Log (.evtx) records by event id / channel.'
    pattern_help = (
        'Selector. Examples: "EventID=4624", '
        '"Channel=Security:EventID=4624", '
        '"Provider=Microsoft-Windows-Sysmon:EventID=1".'
    )
```

- `applies_to`: file starts with `ElfFile\x00` (8 bytes).
- `extract`: parse via `Evtx.Evtx.Evtx`, filter by selector, render up to N matching records as `EventID=<id> | Channel=<channel> | TimeCreated=<ts> | <EventData JSON head>`. Honour `max_output_chars`.
- Selector grammar: `Key=Value(:Key=Value)*`. Keys: `EventID`, `Channel`, `Provider`. Multiple pairs AND'd.

**YAML profile.**

```yaml
windows_evtx:
  match_extensions: ['.evtx']
  match_first_bytes_hex: '456c6646696c6500'  # ElfFile\x00
  hints:
    - 'Logon events: EventID=4624 (success) / 4625 (fail) / 4634 (logoff). Channel=Security.'
    - 'Process creation: EventID=4688 (Security) or EventID=1 (Microsoft-Windows-Sysmon).'
    - 'Service install: EventID=7045. Channel=System.'
    - 'Account changes: EventID=4720/4722/4738. Channel=Security.'
```

**Tests.** Synthetic .evtx fixture (use one from `python-evtx`'s test suite via `importlib.resources`). Cases: match by EventID alone; match by Channel+EventID; non-evtx file rejected; unknown key ignored with warning.

**Approval gate.**

---

## Phase 9.12 — Live verification

**Why.** Confirms the new plugins + prompts work against the real OpenRelik server.

**Procedure.**

Run three questions back-to-back:

1. **Authenticode signer question** — exercises 9.1 + 9.4 + 9.5.
   *e.g.* "Who signed C:\\Windows\\System32\\drivers\\suspicious.sys?"
2. **macOS plist question** — exercises 9.3 + 9.4 + 9.5.
   *e.g.* "What is the CFBundleIdentifier of /Applications/Suspicious.app?"
3. **Windows event-log question** — exercises 9.11 + 9.4 + 9.5.
   *e.g.* "What account name appears in the most recent 4624 (logon success) event on host JIMMYWILSON-PC?"

If 9.2 (multi-pass) landed, design at least one question where the first pattern attempt will obviously miss, to confirm the retry kicks in.

**Done when.** All three reports quote the literal answer values verbatim. Verifier passes on round 0 for each. If any 🔴 phase landed, observe whether its instrumentation fires — that's the data we'd use to decide whether to keep it.

**Approval gate.** v4 closes.

---

## Out of scope (deferred to v5+)

- Real-time / streaming extraction (artefacts that grow during the investigation).
- Cross-artefact extraction (correlating answers across multiple artefacts via a single LLM call).
- Non-text binary plugins beyond PE / EVTX / plist (Mach-O internals, ELF specifics, MFT $MFT parsing, OST/PST mailboxes, registry hive parsing via regipy).
- LLM-authored pattern tuning (the LLM tweaks its OWN pattern based on partial-match feedback rather than retry-and-replace).
- Quality metric on per-plugin extraction success rates surfaced in the report.
