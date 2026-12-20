# Forensic Knowledge Expansion — v1

Status: **DRAFT — awaiting plan approval, step-by-step**
Scope: Increase the tool's forensic knowledge **without enlarging the LLM prompt budget**. Two levers: (a) grow the retrieval corpora, which is token-neutral because recall is hard-capped and schema-filtered; (b) make the fixed top-N selection *smarter* by ranking on learned success signals you already record but don't yet consume. Plus two smaller follow-ons: push LLM inference into deterministic lookups, and audit which learned signals actually feed back into recall.

## The load-bearing invariant

Knowledge injection here is **already decoupled from prompt size**:

- `QueryTemplateLibrary.recall_with_scores` slices to `_MAX_RECALL_RESULTS = 5` (`forensic_knowledge.py:44`, `:886`).
- The artifact store caps at `_MAX_RECALL_RESULTS = 8` (`memory/artifact_store.py:45`).
- `format_for_prompt` truncates each template to 120-char description + 200-char query (`forensic_knowledge.py:927-932`).
- Schema-data-type filtering prunes non-matching templates *before* scoring (`forensic_knowledge.py:867-876`).

**Consequence:** the corpora can grow arbitrarily and the prompt stays the same size. The only things that add tokens are (1) new LLM *calls* or (2) widening a cap. This plan does neither. Every step below is annotated with its token impact, and the target for all of them is **zero or negative**.

## Decisions baked in

These were settled in conversation and are not re-litigated below.

1. **Token-neutrality is a hard constraint, not an aspiration.** No step widens `_MAX_RECALL_RESULTS`, lengthens `format_for_prompt`, or adds an LLM call on the hot path. Steps that *remove* a call are preferred. Each step carries an explicit token-impact line; a step that can't hit zero/negative gets re-scoped or dropped.
2. **Re-ranking changes *which* N, never *how many* N.** Step 1 reorders candidates before the existing slice; the prompt still receives ≤5 templates / ≤8 artifacts. Verified by asserting result-list length is unchanged.
3. **Corpus growth lands as data, not code.** New knowledge enters through importer scripts writing to `data/templates.d/` and `data/artifacts.d/` (already auto-loaded). No hot-path code edits to ingest more knowledge.
4. **Importers are reproducible and attributed.** Every imported entry carries a `source` and a stable upstream id (mirroring the existing `source: sigma` / `sigma_id` convention, `design_decisions.md:29`). Re-running an importer is idempotent — it overwrites its own output file, never hand-maintained files.
5. **Licence hygiene on external corpora (hard rule).** Verify each upstream LICENSE *before* ingesting. Only permissive licences (Apache-2.0, MIT, BSD, CC0) may be vendored, with attribution and derived (not verbatim) entries. **GPL / any copyleft is excluded outright** — not vendored, not in `data/`, and no importer is shipped that targets it for committed output; converting/extracting facts does not launder the licence. This repo is Apache-2.0. Codified in CLAUDE.md (`## Licensing constraint`) and `feedback_no_gpl_code`.
6. **Step-by-step approval gates.** Each step lands as one PR/commit. The status checklist below is updated in place as steps close. The next step does not start without an explicit "go".
7. **Order is by leverage, not dependency.** Step 1 (re-ranking) ships first as the fastest high-value win and is fully independent of the corpus steps. Step 2 (ForensicArtifacts) is the biggest coverage jump. Steps 3–5 are incremental.

## Per-step approval gates

- [x] **Step 1** — Learned **success-rate** re-ranking of the fixed top-N (token-neutral). **Scoping refinement:** `forensic_weight` was *dropped* from the composite (deferred) because folding the static prior into ranking would reorder equal-overlap templates even when `success_rates=None`, breaking the byte-identical-with-None golden test (Decision 2). Step 1 therefore consumes the *learned* signal only — which is the actual point of the step. Landed: `_success_bonus()` (continuous, clamped `[-1,+1]`, neutral at 0.5) + optional `success_rates` param on `QueryTemplateLibrary.recall_with_scores`/`recall` (forensic_knowledge.py); composite governs ordering only, the returned first tuple element stays the raw `int` overlap so the short-circuit threshold (`preflight.py:239`) keeps its semantics; the `≥3`-observation floor is enforced upstream in SQL (`query_memory.py:139`). Wired at the single hot-path callsite via new guarded `_RecallMixin._get_template_success_rates` (recall.py) → `sub_question_runner.py`. 12 new tests (`TestTemplateSuccessReranking`, `TestSuccessBonus`). Full suite **1482 pass, 14 skipped, 1 pre-existing unrelated fail** (`test_capability_upgrade.py::...::test_missing_yaml_returns_empty` — fails identically on clean HEAD; test overrides `yaml_path` but not `drop_in_dir`, so it picks up the real `templates.d/sigma_templates.yaml`). Token impact: **zero** (SQLite read only, result length unchanged). *Fastest high-leverage win.*
- [x] **Step 2** — ForensicArtifacts importer → `data/artifacts.d/` (token-neutral), **Option B (vendored derived output)**. *Biggest coverage jump.* Landed: `scripts/import_forensic_artifacts.py` (modeled on `import_sigma_rules.py`) converts the upstream multi-doc YAML (`name`/`doc`/`sources[].type+attributes`/`supported_os`) into artefact-store rows — OS-filtered to {windows,macos,linux}, queryable-source-filtered (REGISTRY_KEY/VALUE, FILE/PATH, COMMAND, WMI; ARTIFACT_GROUP etc. skipped), coarse category inference, conservative `filename:`/`key_path:` query synthesis, CamelCase-derived tags, attributed (`source: forensic_artifacts` + `upstream_name`), seeded at confidence **0.7** (below curated 0.85–0.95 so curated knowledge still ranks first). Multi-OS artefacts expand to one `[platform]`-suffixed row each for unique names + platform-precise recall. **No loader change needed** — the store already globs `artifacts.d/*.yaml` (artifact_store.py:128). Vendored output committed: `data/artifacts.d/forensic_artifacts.yaml` — **784 entries** (353 win / 205 mac / 226 linux) from 731 upstream artefacts (59 skipped), upstream commit `161c551`, Apache-2.0 (derived rows + attribution only, no upstream tree vendored). **Perf:** the 14× corpus growth pushed the once-per-process artefact YAML parse to ~382ms, mitigated to ~56ms by switching `_load_artifact_yaml` to libyaml `CSafeLoader` with a pure-Python fallback (benefits all artefact loading). 19 new importer tests (`test_import_forensic_artifacts.py`: pure conversion, helpers, vendored-file shape/attribution/uniqueness, seeded-store recall incl. platform-filter exclusion). Full suite **1501 pass, 14 skipped, 1 pre-existing unrelated fail**. Token impact: **zero** (recall capped at 8, schema-filtered, imported entries lower-confidence).
- [x] **Step 3** — **LOLDrivers only** importer → `data/templates.d/` + technique index (token-neutral). **Licence correction + scope change:** the plan's original Step 3 note wrongly claimed these sources were MIT. They are not — **LOLBAS and GTFOBins are GPL-3.0**, incompatible with vendoring into this Apache-2.0 repo (copyleft is one-way; Apache→GPL only). Per owner decision ("LOLDrivers only") **LOLBAS and GTFOBins were dropped entirely** — no importers, no data, nothing GPL-derived enters the codebase. This is now a hard rule in CLAUDE.md (`## Licensing constraint`) and memory (`feedback_no_gpl_code`). **LOLDrivers (Apache-2.0)** landed: `scripts/import_loldrivers.py` converts each driver YAML → a query template matching by real `*.sys` filename(s) (placeholder `driver_<hex>.sys` names excluded) and/or capped sample SHA-256 hashes, `data_types: [windows:evtx:record, winreg]` (BYOVD = Sysmon EID 6 + service-key registration), `mitre_techniques` parsed from `MitreID` (comma-join aware) which densifies the technique index, category mapped from the primary technique, `forensic_weight 0.5` (below curated/Sigma), attributed (`source: loldrivers` + `upstream_id`). Vendored: `data/templates.d/loldrivers_templates.yaml` — **623 templates**, upstream commit `d4c2c72`. **Perf:** applied libyaml `CSafeLoader` (pure-Python fallback) to the template loader too — the corpus grew to 2069 templates; load dropped 948ms→120ms. 20 new tests (`test_import_loldrivers.py`). Full suite **1521 pass, 14 skipped, 1 pre-existing unrelated fail**. Token impact: **zero** (recall capped at 5, schema-gated to Windows, lower weight).
- [~] **Step 4** — Push mid-confidence hypothesis resolution toward deterministic lookups (token-negative). **INSTRUMENTED — rule-change deliberately deferred (data-gated).** Two findings on starting the measurement: (1) **no corpus** — this environment has no persisted investigation audit logs to measure; (2) the existing `hypothesis_resolved` audit event recorded only the *post*-resolution outcome, so it **could not** distinguish deterministic vs LLM-resolved nor expose the pre-resolution signals (the plan wrongly assumed it sufficed). Also clarified: the fall-through band is precisely **ANSWERED/PARTIAL with `confidence < proved_threshold (0.4)`** (`finding_status_to_outcome`, hypothesis_tracker.py:401), and is *ambiguous by construction* (relevant-but-weak evidence is the judgment the LLM exists for) — so forcing a deterministic rule now would be exactly the "forcing" this step warns against. **Delivered (measurement apparatus, no resolution-behaviour change):** (a) enriched the `hypothesis_resolved` audit event with `resolution_method` (`llm`/`deterministic`, recomputed from the deterministic mapping), `finding_status`, `finding_confidence`, `had_data_gap` (sub_question_runner.py); (b) `scripts/analyze_hypothesis_band.py` — reads the audit JSONL, reports band-fire rate and per-signal outcome concentration, and flags candidate deterministic sub-bands (≥`min-share` dominant, ≥`min-obs` n) vs. genuinely-ambiguous cells; (c) tests — `TestFindingStatusToOutcomeBand` (closed a real gap: `finding_status_to_outcome` had **zero** prior tests; pins the exact band the label keys off), `TestHypothesisResolvedInstrumentation` (audit payload), `test_analyze_hypothesis_band.py` (analysis logic + CLI). 19 new tests. Full suite **1540 pass, 14 skipped, 1 pre-existing unrelated fail**. **Gate:** the behaviour-changing half (extending `finding_status_to_outcome` with any proven sub-band) is **not** done — it requires running `analyze_hypothesis_band.py` over a real accrued corpus; if cells stay split, this step is *dropped* rather than forced. Token impact so far: **zero** (audit fields only); the deferred rule change would be token-negative.
- [x] **Step 5** — Learning-loop audit complete; all three orphans wired (owner opted into token cost). **Audit (signal → writer → reader → consumer):** five loops are live — template success rates (`get_template_success_rates` → Step-1 ranking), query rewrites (`get_rewrite_hints` → CraftQuery), false-positive patterns (`get_false_positive_patterns` → ValidateFinding), extraction patterns (`recall_extraction_patterns` → forensic_knowledge), artifact memory (`recall` → runner); plus `already_well_covered` (internal learning-skip gate). **Three orphans** — writer runs every investigation, reader has **no caller** (consumers lost in the graph/orchestrator migration): (1) **decomposition patterns** (`record_decomposition_outcome` runner:945 ↔ `get_similar_decompositions`); (2) **data-source effectiveness** (`record_data_source_effectiveness` post_finding:136 ↔ `get_effective_data_sources`); (3) **investigation profiles** (`record_investigation_profile` runner:1000 ↔ `get_similar_profiles`). **Key facts:** the dead writes are pure SQLite (no LLM calls), so removing them saves ~nothing; the recorded data is usable offline (cf. Step 4's analysis-script pattern). **Wireability under Decision 1 (token-neutral):** decomposition patterns + investigation profiles are *inherently prompt-context* (few-shot / decomposition hints) → wiring them is token-POSITIVE → **cannot** be wired token-neutrally; only **data-source effectiveness** has a plausible token-neutral consumer (a Step-1-style deterministic ranking nudge keyed on per-tactic data-source effectiveness), and even that needs a real hook with marginal expected payoff. **Done this step (token-neutral):** corrected the three stale `design_decisions.md:34-36` claims that described these as consumed (they aren't) → now flagged as orphaned with the rationale. **Decision (owner): wire all three, accepting the token cost** — explicit opt-out of Decision 1 for this hook, for the behavioural upside. **Implemented:** one new `learned_context` input field on `DecomposeQuestion` (soft prior; current-case signals win on conflict; sub-questions still schema-gated); `_format_learned_context(memory_agent, tactic_ids)` (in `agents/investigator_agent.py`) recalls + **bounds** all three signals (≤2 decompositions ×≤3 sub-qs, ≤2 profiles @≤200 chars, effective sources for ≤3 tactics ×≤3 each) — all pure SQLite, each reader independently guarded so a failure degrades to an empty section; `decompose()` gains a `memory_agent` param; `graph/nodes.py` passes `ctx.memory_agent`. The three writers were already live, so the loops are now closed end-to-end. Docs updated (`design_decisions.md` — the three bullets collapsed into one "cross-case learned decomposition context" entry describing the wiring). 16 new tests (`TestFormatLearnedContext`, `TestDecomposeWiresLearnedContext`, plus the audit-confirming greps). Full suite **1548 pass, 14 skipped, 1 pre-existing unrelated fail**. **Token impact: positive (intentional)** — the `learned_context` block is added to the decompose prompt only when similar past cases exist, bounded as above; recall itself is SQLite (no LLM).

Each step is detailed below. **Steps 1–5 are not pre-approved** — this document is the proposal; execution waits on per-step "go".

---

## Step 1 — Learned success-rate re-ranking of the fixed top-N

**Token impact: zero.** Same ≤5 templates reach the prompt; only their selection/order changes.

**Why first.** You already pay to *record* per-template outcomes — `MemoryAgent.record_query_outcome` writes to the `query_outcomes` table, and `get_template_success_rates(schema_data_types) -> dict[str, float]` reads them back (`agents/memory_agent.py:349-376`, surfaced as a design decision in `design_decisions.md:28`). But recall today ranks purely on lexical keyword overlap (`forensic_knowledge.py:881-885`) and the signal is never consumed for ranking. This is the cheapest possible knowledge upgrade: it reorders the *already-capped* candidate set so proven-on-this-schema templates float into the top-5, and it compounds across cases.

**The critical subtlety.** The top-5 slice happens *inside* `recall_with_scores` (`forensic_knowledge.py:886`, `scored[:_MAX_RECALL_RESULTS]`). If success-rate weighting is applied after the call, it only reorders the already-cut 5 — the better 6th candidate is already gone. **The boost must be applied to the composite score before the slice.** So `recall_with_scores` must learn to accept the success-rate signal.

**What.**

1. Extend `QueryTemplateLibrary.recall_with_scores` (`forensic_knowledge.py:827`) with two optional params, both defaulting to `None` so all existing callers are unaffected:
   - `success_rates: dict[str, float] | None` — per-template name → success rate for the current schema.
   - (keep the existing `schema_data_types` param.)
   Compute a composite sort key per candidate instead of raw `overlap`:
   ```
   composite = overlap
             + forensic_weight_bonus(tmpl.forensic_weight)   # static prior
             + success_bonus(success_rates.get(tmpl.name))   # learned signal
   ```
   Bounds chosen so the learned signal **breaks ties and nudges adjacent ranks** but cannot wholly override a strong lexical match (a template with zero keyword overlap is still excluded by the `overlap > 0` gate at `:882` — success rate does not resurrect non-matching templates). Exact bonus curve to be fixed in the Step 1 sub-spec; candidate: `success_bonus = round(2 * (rate - 0.5))` clamped to `[-1, +1]` over templates with ≥3 observations (reuse the existing `>=3` threshold from `get_template_success_rates`), `0` otherwise. Sort by composite desc, then slice `[:_MAX_RECALL_RESULTS]` exactly as today.

2. Thread the signal in at the single hot-path callsite (`sub_question_runner.py:397-406`). The runner already holds `self._memory_agent`; fetch `success_rates = self._memory_agent.get_template_success_rates(schema_data_types)` once per sub-question (pure SQLite read, no LLM) and pass it through. Guard for `self._memory_agent is None` (memory is optional per `architecture.md:60`).

3. `recall(...)` (the thin wrapper at `forensic_knowledge.py:796`) gains the same optional pass-through so non-runner callers can opt in later, but defaults preserve current behaviour.

**Token impact recheck.** No new LLM call (SQLite read only). `format_for_prompt` unchanged. Result length unchanged. **Zero.**

**Verification.**
- Unit: a template with high overlap but 0/5 success rate ranks *below* a near-overlap template with 5/5 success rate, given enough observations; a template with `<3` observations is ranked exactly as today (pure overlap). Assert `len(recall_with_scores(...)) <= _MAX_RECALL_RESULTS` holds (Decision 2).
- Unit: `success_rates=None` reproduces byte-identical ordering to the pre-change function (golden test against current behaviour).
- Unit: zero-overlap template never appears regardless of a 5/5 success rate (the `overlap > 0` gate still governs membership).
- Suite: full pytest green, no regressions.

**Risk.** Feedback loop / rich-get-richer: a template that succeeded early keeps winning and starves exploration. Mitigation: the `≥3 observations` floor and the clamped `[-1,+1]` bonus keep lexical overlap dominant; a template must *already* be a lexical match to be in contention. Note as a watch-item for a future ε-exploration follow-up, not solved here.

---

## Step 2 — ForensicArtifacts importer

**Token impact: zero.** Artifact recall is capped at 8 (`memory/artifact_store.py:45`) and schema-filtered; a 10× larger artifact corpus changes which 8 surface, not how many.

**Why.** [ForensicArtifacts/artifacts](https://github.com/ForensicArtifacts/artifacts) (Apache-2.0, the machine-readable knowledge base behind GRR/Velociraptor/Plaso) is a community-maintained YAML catalogue of forensic artifact *definitions* — names mapped to registry keys, file paths, log sources, WMI/command sources, keyed by supported OS. That is structurally the same shape as your `data/macos_artifacts.yaml` / `linux_artifacts.yaml` / `builtin_artifacts/` and the `MemoryAgent` artifact store (~60 builtins, `architecture.md:60`). Ingesting it is the single biggest coverage jump available, and the format alignment means it's an importer, not a redesign.

**What.**

1. New `scripts/import_forensic_artifacts.py`, modeled on `scripts/import_sigma_rules.py` (same licence header, `argparse`, `--source-dir` pointing at a local clone, idempotent single-file output). Maps each upstream artifact definition →
   - the artifact-store row shape (name, OS/platform, description, locations/paths, associated data types where derivable), and/or
   - `data_type_map` enrichment where an artifact cleanly implies a Plaso data type.
   Output to `data/artifacts.d/forensic_artifacts.yaml` (mirroring the auto-loaded `templates.d/` pattern; confirm/extend the artifact-store loader to glob `artifacts.d/*.yaml` the way `QueryTemplateLibrary._load` globs `templates.d/`, `forensic_knowledge.py:707` / `:735`).
2. Each row carries `source: forensic_artifacts` + the upstream artifact `name` as the stable id (Decision 4).
3. Filter to the OSes the tool models (Windows/macOS/Linux) and skip artifact types with no Timesketch-queryable mapping (record skip counts in the importer's summary output).
4. Record the upstream commit SHA imported, in the output file header, for reproducibility.

**Token impact recheck.** Pure data into a capped, schema-filtered recall path. **Zero.**

**Verification.**
- Importer is idempotent: two runs on the same clone produce identical output.
- Artifact-store loader picks up `artifacts.d/*.yaml`; a known imported artifact (e.g. a Windows registry Run-key persistence artifact) is recalled for a matching sub-question on a Windows schema, and is *not* recalled on a Linux-only schema (schema filter intact).
- Assert recall result length still ≤8 with the enlarged corpus (Decision 2).
- Suite green.

**Licence.** Apache-2.0 (Decision 5 satisfied). Store derived rows + attribution; do not vendor the upstream YAML verbatim into the package.

---

## Step 3 — LOLBAS / GTFOBins / LOLDrivers importers

**Token impact: zero.** Template recall capped at 5 and schema/technique-filtered.

**Why.** Three structured, community-maintained "living-off-the-land" datasets map cleanly onto query templates + MITRE techniques, feeding both `recall` (keyword/schema) and `recall_by_technique` (`forensic_knowledge.py:888`):
- **LOLBAS** (Windows built-in binary abuse) — each entry has command examples + ATT&CK technique IDs → high-value `message:`-field query templates with populated `mitre_techniques`.
- **GTFOBins** (Unix binary abuse) → Linux-schema templates.
- **LOLDrivers** (malicious/vulnerable drivers) → driver-load / hash-based templates.

These densify the `_technique_index` so the existing `recall_by_technique` path (already wired but coverage-limited) returns real hints for more techniques — improving the ATT&CK-aware decomposition's downstream query crafting at zero prompt cost.

**What.**

1. One importer per source (or one parameterised importer with a `--source {lolbas,gtfobins,loldrivers}` switch), output to `data/templates.d/<source>_templates.yaml`. Reuse the Sigma importer's field-mapping helpers where the target field is `message` (`scripts/import_sigma_rules.py:_SIGMA_FIELD_MAP` pattern).
2. Populate `mitre_techniques` from upstream where present (LOLBAS has them directly) so `_technique_index` grows.
3. `source: lolbas` / `gtfobins` / `loldrivers` + upstream id per entry (Decision 4).
4. Set a conservative `forensic_weight` per source (these are *capability* indicators, not confirmed-malicious — weight below confirmed-detection Sigma rules so Step 1's static prior ranks them appropriately).

**Token impact recheck.** Data only, capped recall. **Zero.**

**Verification.**
- `recall_by_technique('T1218.011')` (a LOLBAS-covered technique, e.g. rundll32) returns the imported template.
- Schema filter: GTFOBins templates do not surface on a Windows-only schema.
- Recall length caps hold.
- Suite green.

**Licence (CORRECTED — this was wrong in the original draft).** **LOLBAS and GTFOBins are GPL-3.0, NOT MIT** → incompatible with vendoring into this Apache-2.0 repo; **both dropped** (no importer, no derived data — see the hard rule in CLAUDE.md and `feedback_no_gpl_code`). **LOLDrivers is Apache-2.0** → the only source implemented; derived templates vendored with attribution + upstream SHA (Decision 5). Always verify the upstream LICENSE before ingesting.

---

## Step 4 — Deterministic mid-confidence hypothesis resolution

**Token impact: negative.** Each band converted to a lookup removes one `EvaluateHypothesis` LLM call per affected finding.

**Why.** Most hypothesis resolution is already deterministic via `finding_status_to_outcome` (`sigs/helpers.py`, documented `design_decisions.md:18`); only the mid-confidence ANSWERED/PARTIAL band falls through to an `EvaluateHypothesis` LLM call (`investigation_loop.md:25`). Every band we can resolve from structured signals (status × confidence × data-coverage × verifier-recoverable verdict) *both* encodes more forensic decision knowledge *and* deletes a call. This is the "convert inference into lookups" lever — same philosophy that produced the existing deterministic map.

**What (investigation-gated — needs a measurement pass first).**

1. Instrument: over a corpus of saved investigations, log how often the mid-confidence band fires and what the LLM's `EvaluateHypothesis` verdict was vs. the structured signals available at that point. (Read-only; uses existing audit `hypothesis_resolved` events, `investigation_loop.md:25`.)
2. Identify sub-bands where the LLM verdict is ~deterministically predictable from structured fields (e.g. PARTIAL + confidence in a tight range + no data gap → PROVED in >Nu% of observed cases). Encode those as extensions to `finding_status_to_outcome`, narrowing the LLM fall-through window.
3. Keep the LLM call for the genuinely ambiguous residue. The goal is to *shrink* the fall-through band, not eliminate the call entirely (over-eager determinism risks wrong resolutions — the existing design deliberately routes ambiguity to the LLM).

**Token impact recheck.** Fewer LLM calls. **Negative.**

**Verification.**
- Replay the measured corpus: each newly-deterministic sub-band reproduces the historical LLM verdict at the agreed precision threshold.
- Count of `EvaluateHypothesis` invocations drops measurably on the corpus with no change in final aggregate outcomes for the affected investigations.
- Suite green; existing hypothesis-resolution tests unaffected.

**Note.** This step is explicitly investigation-first: no code change until the measurement pass justifies a specific sub-band. If the data shows the band is genuinely ambiguous, this step is dropped rather than forced.

---

## Step 5 — Learning-loop audit

**Token impact: zero to negative.** Wiring already-recorded signals into recall adds no LLM calls.

**Why.** The expensive half — *recording* learned signals — is already built and paid for across `MemoryAgent`: query outcomes, query rewrites, data-source effectiveness, false-positive patterns, decomposition patterns, investigation profiles (`design_decisions.md:28,32-36`). The cheap, high-value half is *consuming* them at recall/ranking time. Step 1 closes the `query_outcomes → template ranking` loop specifically; this step audits the rest for orphaned signals (recorded but never read on the hot path) and wires any it finds.

**What.**

1. Inventory each recorded signal → confirm it has a live consumer that influences a recall, a rank, or a deterministic decision (not just a stored row). Produce a small table: signal → writer → reader → effect.
2. For any orphan (writer exists, no effective reader), spec a token-neutral consumer (deterministic ranking nudge or filter, in the spirit of Step 1) — or, if a signal turns out to be genuinely unused and unjustified, propose removing the write to cut overhead.
3. Land consumers one signal at a time, each its own gated sub-step.

**Verification.** Per wired signal: a unit test showing the signal changes a ranking/decision; recall caps and prompt size unchanged; suite green.

---

## Out of scope (v1)

- Semantic/embedding recall to replace lexical keyword overlap. Higher ceiling but adds an embedding dependency and (if done naively) latency/cost — separate proposal once the cheap lexical+learned ranking is exhausted.
- Widening any recall cap or `format_for_prompt` budget. Explicitly forbidden by Decision 1.
- Net-new LLM agents/calls for knowledge enrichment.

## Open questions for the approver

1. **Step 1 bonus curve.** ✅ RESOLVED — accepted clamped `[-1,+1]` + `≥3` observation floor (implemented as a continuous `2·(rate−0.5)` clamp). `forensic_weight` deferred out of Step 1 (see Step 1 scoping note above); revisit as a tiny follow-up tie-breaker if desired.
2. **Step 2/3 vendoring.** ✅ RESOLVED — **Option B (vendor the *derived* output file only)**. Implemented for Step 2: the generated `data/artifacts.d/forensic_artifacts.yaml` is committed (derived rows + `source`/`upstream_name` + pinned upstream SHA header), ships working offline, Apache-2.0 permits redistributing derivatives with attribution. Same convention applies to Step 3's importers.
3. **Step 4 sequencing.** ✅ RESOLVED — measurement/testing first before any code change (matches the step's investigation-first spec).
4. **Step ordering.** ✅ RESOLVED — Step 1 → 2 → 3 → 4 → 5 confirmed.
