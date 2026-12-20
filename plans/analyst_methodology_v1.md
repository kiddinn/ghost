# Analyst Methodology — v1

Status: **DRAFT — awaiting plan approval, step-by-step**
Scope: Close the gap between how this tool investigates and how a human forensic analyst methodically works a case. The tool is already a rigorous *evidence scientist* (falsifiable hypotheses, two-phase query→validate→save, negative-evidence + anti-forensics reasoning, a judicial verifier). It is a weaker *detective*: it audits the ATT&CK kill chain top-to-bottom instead of anchoring on a lead, reconstructing a timeline, surfacing the rare/anomalous, and ruling out benign explanations. This plan adds the detective half.

Source: the analyst-lens review in conversation (2026-06-01). Six gaps identified; this plan sequences five steps (Gaps 1 and 6 merge — the evidence ledger is the enabler for competing hypotheses).

## The through-line

Every step pushes one shift: **from "cover the matrix" to "chase the evidence."** Concretely that means: consider the benign explanation, read the timeline, surface the outlier, start from the lead, and judge anomaly against a baseline.

## Decisions baked in

These were settled in the review conversation and are not re-litigated below.

1. **Behaviour changes here — and that is the point.** Unlike `forensic_knowledge_expansion_v1.md` (token-neutral), this plan deliberately changes investigative behaviour and accepts bounded token cost where it buys investigative correctness. Each step states its token impact; new LLM calls are **gated to high-value triggers** (e.g. high-confidence findings, pivot entities), never run per-event or per-finding unconditionally.
2. **The raw-events-never-leave invariant is preserved everywhere.** Every new primitive that touches events (timeline scrub, rarity, baselining) summarises locally via `PandasTools`; only distributions, counts, ordered samples, and derived facts reach an LLM. No step weakens this.
3. **Build on existing abstractions.** New reasoning = new DSPy `Signature` + `ModuleFactory` slot; new event access = `timesketch_tools` method; new summarisation = `pandas_tools` method; new flow = a graph node or a gated runner action. No new frameworks, no new agents unless a step proves one is warranted.
4. **Thoroughness↔efficiency is a deliberate dial. RESOLVED: balanced by default, `--thorough` to opt into aggressive.** The default is *balanced* — pursuit behaviours on but tightly budgeted (ACH only on findings ≥0.7, ≤2 timeline scrubs/iteration, baseline requires min-obs). A `--thorough` CLI flag (and `config.investigation.thorough: bool`) raises the budgets and lowers the ACH trigger to ≥0.6, pursuing anomalies by default. The existing efficiency-biased knobs (`DetectContradiction` skew preference, hypothesis-coverage early-exit, proved-threshold) are reviewed in Step 1 so the two modes are internally consistent. Every new pursuit behaviour stays config-gated so the budgets are a single coherent profile, not scattered constants.
5. **Step-gated.** One PR/commit per step; the checklist below is updated in place as steps close; the next step does not start without an explicit "go". Each step ships with tests and preserves the full suite.
6. **No regression of the scientist half.** The verifier, two-phase execution, hypothesis falsifiability, and honesty fields stay intact; the detective additions layer on top, they do not replace the evidentiary rigor.

## Per-step approval gates

- [x] **Step 1** — Analysis of Competing Hypotheses (Gaps 1 & 6). *Highest correctness win.* **DONE (1a + 1b).** **1a** (foundation, no behaviour change yet, suite green): `AlternativeStatus` enum + `AlternativeHypothesis` model + `alternative_hypotheses` field on `SubQuestionFinding` (`sigs/validation.py`); ACH config profile (`ach_enabled`/`ach_trigger_confidence`/`ach_max_per_iteration`/`thorough`) with balanced 0.7 default; two signatures `ProposeAlternativeAndDiscriminator` + `JudgeDiscrimination` (`sigs/ach.py`) + factory slots; core `ach.run_ach()` (`ach.py`) — eligibility gate, balanced/thorough profile, 2-call + 1-query flow, **fail-safe** (any LLM/query failure → `plausible` + confidence capped, never silently confirms), confidence caps (plausible 0.5 / supported 0.2 / ruled_out none). 19 unit tests (`test_ach.py`). **1b DONE** (wired end-to-end, suite green): `_maybe_run_ach` slotted between `add_finding` and `resolve_hypothesis` in `sub_question_runner` (so the confidence cap flows into resolution with no re-resolve) — gated on eligibility + a per-iteration budget counter (`_ach_runs_by_iteration`), emits an `ach_evaluated` audit event; `_make_ach_query_runner` builds the two-phase discriminating-query callable through the existing hygiene→`execute_query_raw`→`summarize_results` path (raw events never leave `PandasTools`); the two modules wired from `ModuleFactory` in `pipeline.py`; reporter (`_render_finding_block`) surfaces "Ruled out / Benign explanation plausible/SUPPORTED (confidence capped)" with a defensive `getattr` for legacy/fake findings; `--thorough` flag threaded CLI → `_run_single`/`_run_interactive` → `run_request` → `run_investigation` (OR-in: `config.investigation.thorough = True`). 8 new tests (`TestAchWiring` ×4 incl. budget enforcement, reporter ×2, `--thorough` presence ×2). Full suite **1575 pass, 14 skipped, 1 pre-existing unrelated fail**. **Step 1 complete.**
- [x] **Step 2** — Timeline-scrub primitive: ±window event reconstruction around anchors (Gap 2). *Biggest "find what you didn't ask for" win.* **DONE.** **2a primitives:** `window_bounds()` + module-level `fetch_time_window(executor, center, ±minutes)` (reuses `execute_query_raw`'s `time_window` injection; `TimesketchTools.fetch_time_window` delegates) in `tools/timesketch_tools.py`; `PandasTools.summarise_chronological(df, max_rows)` — time-ordered digest with head/tail + elided middle so the window's shape survives the cap (raw events never leave PandasTools). **2b wiring:** config knobs (`timeline_scrub_enabled`/`timeline_scrub_window_minutes` 5/`max_timeline_scrubs` 2; `--thorough` widens budget); `_extract_anchor_timestamp` parses the `Time range:` onset from a finding; module-level `run_timeline_scrub()` fetches the ±window, summarises chronologically, and appends a length-capped `Timeline scrub (±Nm around <anchor>)` block to `evidence_summary` (so the adjacency reaches the assessor, follow-up generator, and report); `_maybe_run_timeline_scrub` gates on enabled + high-confidence ANSWERED + parseable anchor + per-iteration budget, slotted in `run()` right after ACH, emits a `timeline_scrubbed` audit event. 26 new tests (`test_timeline_scrub.py` ×14, `TestTimelineScrubWiring` ×4, anchor/scrub units ×8). Full suite **1593 pass, 14 skipped, 1 pre-existing unrelated fail**. Token impact: **neutral** (only the bounded chronological digest reaches an LLM).
- [x] **Step 3** — Rarity / stacking primitive: surface the long tail, not the head (Gap 4). *Cheapest high-value add.* **DONE.** `PandasTools.get_rare_values(df, field, max_count, top_n)` — the least-frequency/stacking primitive (values occurring ≤ max_count, rarest-first). `_format_rare_values` surfaces singleton outliers per categorical column and is wired into `summarize_results` (search branch) so a lone `evil.exe` among many `explorer.exe` reaches the assessor/follow-up/report where the top-N head view hid it — with contrast guards that skip id-like fields (singletons dominate the rows), all-same fields, and no-singleton fields. 9 new tests (`test_rarity.py`). Full suite **1602 pass, 14 skipped, 1 pre-existing unrelated fail**. Token impact: **neutral-to-slightly-positive** (one bounded section, ≤`_MAX_DISTRIBUTION_COLUMNS` cols × 5 values; trades wasted attention on common values for outlier signal). **Deferred sub-item:** the explicit "find what is *rare* in X" query-crafting intent (plan item 4) — the automatic per-finding surfacing already makes rarity visible to reasoning, so the explicit query intent is a smaller optional follow-up rather than core.
- [x] **Step 4** — Case intake & anchors (Gap 3). **DONE (4a + 4b).** **4a:** `CaseContext`/`IOC`/`TimeAnchor` model (`case_context.py`) — 3 keys (`incident_summary`/`time_anchors`/`iocs`), `iocs[].type` 8-value enum with alias normalisation + YAML-scalar coercion (unquoted timestamps/numeric values), `to_entity_refs()`/`primary_time_window()`/`anchors_prompt()`; `--case-context <yaml>` flag threaded CLI → `_run_single`/`_run_interactive` → `run_request` → `run_investigation` → `_dispatch_investigation` → `_build_initial_graph_state` (seeds `entities_discovered` from IOCs so pivots fire iteration 1); new `case_anchors` input field on `DecomposeQuestion` wired through `decompose()` + the graph node from `state.case_context`; new `GraphState.case_context` field (excluded from checkpoints); shipped `data/case_context.example.yaml` (commented template) + `.claude/docs/case_intake.md`. **4b:** `interactive_intake(raw, human_query_fn)` — the tasking interview: asks for top-level fields absent from the file (present-but-empty = "answered: none", not re-asked), every question skippable, parsers (`_parse_time_anchors`/`_parse_iocs`) emit only valid structures and skip junk; **never prompts/blocks** when `human_query_fn is None` (service/skill/json/single-question); wired in `cli/main` after `human_query_fn` is built. 31 new tests (`test_case_context.py` ×26 incl. seeding/intake, decompose `case_anchors` ×2, CLI flag ×1, + model). Full suite **1631 pass, 14 skipped, 1 pre-existing unrelated fail**. Token impact: **positive, bounded** (the `case_anchors` block only when tasking exists). Deferred: hard time-window injection, anchor-first ordering, top-level `scope` key (all noted in `case_intake.md`).
- [x] **Step 5** — Behavioural baselining: "normal for *this* entity" before judging anomaly (Gap 5). **DONE.** `baselining.establish_baseline(entity, executor, before_time, config)` — one bounded `message:"<value>"` query for the entity's events *before* the anchor, classified `new` (first appearance — anomalous) / `insufficient` (< `min_baseline_observations`) / `established` (count + day-span); fail-safe to `error`+empty note. `_maybe_run_baseline` (runner) gates on enabled + high-confidence ANSWERED + parseable anchor + per-iteration budget, baselines each actor/asset entity (`BASELINE_ENTITY_TYPES` = account/user/host/ip/process) once (sketch-level `_baseline_cache`), and appends the note to `evidence_summary`. **Runs BEFORE ACH** (the key integration): ACH's propose/judge read `evidence_summary`, so "established" argues *for* the benign explanation and "first appearance" *against* it — baseline deviation folds into confidence *through* ACH rather than a separate, error-prone mutation (pairs with Steps 1 & 3 as planned). Emits a `baseline_established` audit event. Config: `baseline_enabled`/`min_baseline_observations` 5/`max_baselines_per_iteration` 3. 16 new tests (`test_baselining.py` ×6, `TestBaselineWiring` ×5, + units). Full suite **1641 pass, 14 skipped, 1 pre-existing unrelated fail**. Token impact: **neutral-to-bounded** (one note per baselined entity). Deferred: per-action baselining ("has this entity done THIS specific thing"), the 90-day cross-session TTL cache (in-run cache only for v1).

---

**Plan complete — all five steps delivered.** The tool now reasons like a detective on top of its scientist skeleton: it considers the benign explanation (Step 1), reads the timeline around anchors (Step 2), surfaces the rare outlier (Step 3), starts from the lead (Step 4), and judges anomaly against each entity's own baseline (Step 5).

**Steps 1–5 are not pre-approved.** This document is the proposal; execution waits on per-step "go".

---

## Step 1 — Analysis of Competing Hypotheses (ACH)

**Token impact: positive, gated.** New LLM calls fire only for findings that clear a confidence gate (default: ANSWERED/PARTIAL ≥ a configurable `ach_trigger_confidence`), not for every finding.

**Why (human vs tool).** A human never tests one hypothesis in isolation: for any observation they hold the malicious explanation *and* the benign one ("successful DC logon = lateral movement" vs "= the admin's normal jump-host workflow" vs "= a service account doing its job") and hunt for the **discriminating** evidence that separates them. A finding is not "confirmed" until the innocent explanation is *ruled out*. Today the tool carries exactly one assertion per sub-question, framed to prove (`sigs/decomposition.py` hypothesis rules), resolves it independently (`hypothesis_tracker.resolve_hypothesis`), and its contradiction logic is tuned *against* curiosity (`sigs/assessment.py:559`). The verifier checks that a claim cites evidence but never asks "what else explains this evidence?" → structural confirmation bias.

**What.**

1. **New signature `GenerateAlternativeHypotheses`** (`sigs/ach.py` or extend `sigs/assessment.py`): given a finding's hypothesis + compacted evidence (structured fields only, per Decision 2), emit 1–2 leading **benign/alternative** explanations of the *same* evidence, each as a falsifiable statement.
2. **New signature `CraftDiscriminatingQuery`** (or extend `CraftQuery` with a `discriminate_between` input): given the malicious hypothesis and the top alternative, craft one query whose result would *separate* them (e.g. "does svc-backup log on to the DC on a regular schedule outside the incident window?" tests the benign workflow explanation).
3. **Wire into resolution** (`hypothesis_tracker` + `sub_question_runner` post-finding): when a finding clears `ach_trigger_confidence`, generate the alternative, run the discriminating query via the existing two-phase path, and record the outcome on the finding.
4. **Shared evidence ledger (Gap 6).** Add an `alternative_hypotheses: list[AlternativeHypothesis]` field to `SubQuestionFinding` (or a parallel `state.evidence_ledger`), each entry `{statement, status: ruled_out|plausible|supported, discriminating_evidence_ref}`. A confirmed finding must carry either "ruled out: <benign X>" or an explicit "benign explanation remains plausible" caveat that **caps confidence**. The reporter surfaces this inline.
5. **Confidence coupling.** A PROVED hypothesis with a still-plausible benign alternative cannot reach top-tier confidence; "ruled out the leading benign explanation" becomes part of what earns high confidence.

**Token impact recheck.** Two gated LLM calls + one query per *high-confidence* finding (a minority). Compacted inputs only. **Positive but bounded;** budget via `config.investigation.ach_max_per_iteration`.

**Verification.**
- A synthetic high-confidence "lateral movement" finding produces a benign alternative ("scheduled admin task") and a discriminating query; when the discriminating evidence supports the benign side, the finding's confidence is capped and the caveat is recorded.
- Findings below the gate are untouched (no extra calls) — assert call counts.
- Reporter renders "Ruled out: …" / "Benign explanation plausible: …".
- Full suite green; verifier/two-phase paths unchanged.

**Risk.** Over-generating alternatives inflates iterations. Mitigation: gate on confidence, cap per iteration, and only pursue an alternative whose discriminating query is actually answerable against the schema (reuse `_check_data_coverage`).

---

## Step 2 — Timeline-scrub primitive

**Token impact: neutral-to-slightly-positive.** Raw events summarised locally (Decision 2); only a bounded chronological digest reaches an LLM.

**Why.** Host forensics *is* timeline reconstruction. A human scrubs the ±N minutes around every pivot event because the evidence they didn't think to query for is sitting next to the evidence they did. Today the tool answers sub-questions and has an LLM *write a narrative* (`CorrelateFindings`) from findings plus coarse "Time range: X to Y" strings parsed from summaries (`correlation.build_temporal_context:61`). It never lays raw events on a timeline and scans adjacency → it systematically misses temporally-adjacent, un-queried evidence.

**What.**

1. **New tool method `timesketch_tools.fetch_time_window(center, before, after, filters=None)`** — pulls all events in `[center−before, center+after]` across data types (reuse the existing `time_window` injection + backoff in `execute_query_raw`).
2. **New `pandas_tools.summarise_chronological(df, max_rows)`** — orders events by time and emits a compact, multi-data-type, time-ordered digest (distinct from the field-distribution summariser), capped per Decision 2.
3. **New gated action `scrub_timeline_around(anchor)`** in the runner/correlation layer: after a high-confidence finding with a concrete timestamp, scrub a ±window, summarise chronologically, and feed the adjacency into (a) follow-up generation as a pivot source and (b) the correlation narrative as real event context rather than parsed range strings.
4. **Anchor selection.** Anchors = timestamps of high-confidence ANSWERED findings and confirmed IOC hits; budget the number of scrubs per iteration (`config.investigation.max_timeline_scrubs`).

**Token impact recheck.** Event fetch is local; the LLM sees only the bounded chronological digest. **Neutral-to-slightly-positive.**

**Verification.**
- Given an anchor event, `fetch_time_window` returns the surrounding events; `summarise_chronological` renders them time-ordered and capped.
- A planted "adjacent but un-queried" event (e.g. a registry persistence write 30s after a malicious process start) appears in the scrub digest and seeds a follow-up.
- Raw events never appear in any LLM input (assert via the existing summariser boundary).
- Suite green.

**Risk.** Window too wide → noise. Mitigation: small default window, rarity-filter the scrub digest once Step 3 lands.

---

## Step 3 — Rarity / stacking primitive

**Token impact: neutral.** Local computation; changes *what* is summarised, not prompt size.

**Why.** Least-frequency-of-occurrence (**stacking**) is core hunting — the one host with the weird parent process, the service seen once, the lone anomalous logon. Anomaly = rare relative to the population. Today `pandas_tools` surfaces **top-N most-common** values (`value_counts().head(5)`, `pandas_tools.py:150`) and uses baselines for *noise exclusion* — it looks at the head; the malicious event lives in the long tail, which the common-value view actively hides.

**What.**

1. **New `pandas_tools.get_rare_values(df, field, max_count|quantile)`** — surfaces the long tail (values occurring ≤ threshold / in the bottom quantile), the stacking primitive.
2. **Surface in summaries.** Extend `summarize_results` to include a bounded "rare values" section alongside the existing top-N distributions, so every finding's local summary shows both head and tail.
3. **Server-side where possible.** Where the Timesketch aggregation API supports ascending order / `min_doc_count`, push rarity server-side; otherwise compute locally on the fetched frame.
4. **Expose as an intent.** Let a sub-question/query target rarity explicitly ("what process-creation events are *rare* on this host?") via a query-crafting hint or aggregation mode.

**Token impact recheck.** Pure local summarisation. **Neutral.**

**Verification.**
- `get_rare_values` returns the long-tail values for a synthetic skewed frame; the common values are excluded.
- A planted single-occurrence outlier surfaces in the finding summary's rare section where the top-N view omits it.
- Suite green.

**Risk.** Rare ≠ malicious (rare-but-benign noise). Mitigation: rarity is a *surfacing* signal that feeds reasoning/follow-up, never an auto-verdict; it pairs with Step 5 baselining.

---

## Step 4 — Case intake & anchors

**Token impact: positive, bounded.** Adds a compact, capped anchors block to the decompose prompt only when intake is provided.

**Why.** A human starts from a concrete anchor — the alert that fired, an IOC they were handed, patient-zero, a suspicious account, a known-bad window — and expands outward following evidence. Today the tool takes one natural-language question, classifies tactics, and decomposes to *cover the kill chain* (`investigator_agent.decompose` → `build_tactic_checklist`); there is no structured intake for known IOCs, time anchors, scope, or the triggering alert (confirmed by grep — nothing seeds from leads). So it investigates the kill chain in the abstract and can't use IOCs the analyst already holds.

**What.** A real case starts with a **tasking interview**: someone hands you the alert and you ask the questions you need to start. This step mirrors that — a documented YAML you can prepare ahead, **and** an interactive intake that asks the investigator for whatever the YAML didn't supply, before anything else runs.

**Design principle: a field exists only if a tool action already consumes it.** Three essential keys (a fourth, `scope`, deferred), each mapped to a concrete consumer.

1. **`CaseContext` Pydantic model — the intake schema (3 keys):**
   - `incident_summary` (str) — the alert/tip + working theory.
   - `time_anchors` (list of `{start, end?, label?}`) — known-relevant windows.
   - `iocs` (list of `{type, value, note?}`) — typed indicators. **`type` enum aligned to what the pivot machinery already acts on** (`_IOC_ENTITY_TYPES`, sub_question_runner.py:107) plus the two prime anchors extraction surfaces: `process | tool | ip_address | domain | hash | filename | account | host`. Input aliases normalised (`ip→ip_address`, `user→account`) so a seeded IOC's `(entity_type, canonical)` matches `EntityRef` keying and drives `run_ioc_pivots` from iteration 1.
2. **Each field → one concrete consumer (nothing speculative):**
   - `iocs` → seed `state.entities_discovered` as typed `EntityRef`s → IOC pivots + entity follow-ups fire on turn one (reuses `run_ioc_pivots`, no new pivot code).
   - `time_anchors[0]` → biases the default `time_window` injected by `execute_query_raw`.
   - `incident_summary` → the bounded `case_anchors` input field on `DecomposeQuestion`, and feeds the existing `playbook_library.match()`.
3. **YAML file + documented template/guidelines (no discrete flags — RESOLVED).** A single `--case-context <file.yaml>` input (and `pipeline.run_investigation(..., case_context=...)` for programmatic callers; the `investigate` skill / `--json-output` consumers pass a dict). Ship a **heavily-commented `case_context.example.yaml`** whose inline comments *are* the field guidelines (what each field is for, what good input looks like, that anything omitted will be asked interactively), plus a short `.claude/docs/case_intake.md`. No `--ioc`/`--incident` flags — the file (or the interactive intake) is the only surface.
4. **Interactive intake — ask for what's missing, at the very start (4b).** Before schema exploration, when the case context is absent **or partial** *and a human is reachable* (interactive CLI with a `human_query_fn`), run a short fixed intake questionnaire for the **absent fields only** (a key present-but-empty, e.g. `iocs: []`, counts as "answered: none" and is not re-asked). Questions map 1:1 to the schema:
   - "What triggered this investigation — the alert, tip, or report?" → `incident_summary`
   - "What's your working theory or suspected incident type? (or 'unknown')" → folded into `incident_summary`
   - "What time window is relevant? (or 'unknown')" → `time_anchors`
   - "Any known indicators — accounts, hosts, IPs, hashes, filenames, domains, processes? (or 'none')" → `iocs`
   Every question is **skippable** (`unknown`/`none`/Enter) — investigators rarely have everything, and the investigation proceeds with whatever was gathered. Reuses the existing HITL plumbing (`analyst_feedback.py` / `human_query_fn`); it is a new **`case_intake`** gate that fires first.
5. **Non-interactive safety.** Service mode, the Claude Code skill, and `--json-output` leave `human_query_fn=None` → the intake **never blocks**; the tool proceeds with whatever the file supplied (or empty) and records a `data_gap`-style note that no case context was provided. Intake is interactive-CLI-only, exactly like the other HITL gates.
6. **Anchor-first ordering.** Sub-questions touching an anchor entity get priority in the adaptive queue.

**Total new surface:** 3 YAML keys (+1 deferred `scope`), `iocs[].type` 8-value enum, **1 CLI flag** (`--case-context`), 1 `GraphState` field, 1 `DecomposeQuestion` input field, 1 `CaseContext` model, 1 example template + 1 docs page, 1 `case_intake` HITL gate. Deliberately tight.

**Landable in two halves:** **4a** = model + YAML parse + template/docs + seeding/biasing; **4b** = the interactive intake gate. Each its own PR under the step gate.

**Token impact recheck.** One bounded prompt field, populated only when intake exists. **Positive, bounded.**

**Verification.**
- **4a:** a `case_context.yaml` with an IOC + time anchor parses into `CaseContext`, seeds `entities_discovered` as typed `EntityRef`s, and biases the first-iteration `time_window`. No context provided + no human → behaviour identical to today (empty field; assert byte-identical decompose inputs). `iocs[].type` aliases normalise (`ip→ip_address`).
- **4b:** with a stubbed `human_query_fn` and *no* file → the intake asks all four questions and assembles a `CaseContext` from the answers; with a *partial* file (e.g. `iocs` present, no `incident_summary`) → only the missing question is asked; `iocs: []` is treated as "answered: none" and not re-asked; `human_query_fn=None` → intake is skipped and never blocks (assert no prompt, investigation proceeds).
- The shipped `case_context.example.yaml` round-trips through the parser (the template is itself a valid, if illustrative, file).
- Suite green.

**Risk.** (1) Over-anchoring tunnel-visions the investigation — mitigation: anchors *bias* priority and seed pivots but do not suppress kill-chain coverage; the tactic checklist still runs. (2) Intake friction — mitigation: ≤4 questions, every one skippable, asked once at the start, and entirely absent in non-interactive modes.

---

## Step 5 — Behavioural baselining

**Token impact: neutral-to-bounded.** Baseline computed via aggregation queries, summarised locally; a short deviation note reaches the LLM.

**Why.** A human judges anomaly against what's normal *here* — does svc-backup *normally* RDP to the DC? has this host *ever* run PowerShell before? Today baselines are global known-good noise-exclusion patterns (`data/baselines.yaml`), not per-entity behavioural baselines, so the tool can't separate "anomalous for this environment" from "normal here."

**What.**

1. **`establish_baseline(entity, dimension)`** helper — when an entity becomes a pivot, run bounded aggregation queries to characterise its normal (logon frequency/timing, typical peers/hosts, first-seen, whether it has *ever* done the observed action) and summarise locally.
2. **Deviation into confidence.** Fold "deviation from baseline" into the finding's confidence and a `baseline_deviation` note ("svc-backup has 142 prior DC logons across 90 days on a 2h cadence — this one fits the pattern" vs "first-ever PowerShell on this host").
3. **Pairs with Steps 3 & 1.** Rarity (Step 3) finds candidate outliers; baselining decides whether the outlier is anomalous *for this entity*; ACH (Step 1) consumes "fits/breaks baseline" as discriminating evidence for the benign hypothesis.
4. **Cache.** Baselines per entity are cached for the sketch (reuse the `sketch_context` 90-day TTL pattern) to avoid recomputation.

**Token impact recheck.** Aggregations summarised locally; a one-line deviation note per pivot. **Neutral-to-bounded.**

**Verification.**
- For a synthetic entity with regular activity, `establish_baseline` reports the cadence and a conforming event is flagged "fits baseline" (confidence not inflated); a first-ever action is flagged "breaks baseline".
- Baseline cache hit avoids re-querying within a sketch.
- Suite green.

**Risk.** Sparse data → weak baseline. Mitigation: require a minimum observation count before a baseline influences confidence; otherwise record "insufficient history to baseline".

---

## Cross-cutting: the thoroughness↔efficiency dial

Steps 1, 2, and 5 add *pursuit* behaviours. Each is iteration-budgeted (`ach_max_per_iteration`, `max_timeline_scrubs`, baseline-min-obs) and config-gated so a fast mode stays available. Decision 4 sets the default toward thoroughness; Open Question 1 fixes exactly where. The existing efficiency-biased knobs (`DetectContradiction` skew preference, hypothesis-coverage early-exit, proved-threshold) are reviewed in Step 1 so the anomaly-pursuit default is internally consistent.

## Out of scope (v1)

- Actor/campaign attribution and threat-intel enrichment (separate concern).
- A full probabilistic/Bayesian belief network across all hypotheses — Step 1's evidence ledger is a structured, bounded approximation, not a full Bayes net.
- Replacing the per-sub-question hypothesis model — ACH layers on top of it.
- Multi-host correlation graph as a first-class artifact (candidate v2 once entity ledger from Step 1 exists).

## Open questions for the approver

1. **Thoroughness↔efficiency default.** ✅ RESOLVED — **balanced by default, `--thorough` to opt into aggressive** (see Decision 4). Balanced: ACH ≥0.7, ≤2 scrubs/iteration, baseline min-obs; `--thorough` lowers ACH to ≥0.6 and raises budgets.
2. **Step ordering.** ✅ RESOLVED — **1 → 2 → 3 → 4 → 5** (by impact); Step 1 (ACH) leads.
3. **Case-intake surface (Step 4).** ✅ RESOLVED — **YAML file only (no discrete flags)** via `--case-context <file.yaml>`, with a heavily-commented `case_context.example.yaml` template + `case_intake.md` docs supplying the field guidelines, **plus an interactive intake** that asks the investigator for any missing fields at the very start (interactive CLI only; never blocks in non-interactive modes). Schema: **3 essential keys** (`incident_summary`, `time_anchors`, `iocs`), `iocs[].type` an 8-value enum aligned to existing pivot types; `scope` deferred. ⏳ **Lone micro-decision:** ship the deferred top-level `scope` key in v1, or fold it into `iocs` (a scope host = a `host`-typed IOC)? Recommendation: **defer `scope`**.
4. **Evidence ledger location (Step 1).** ✅ RESOLVED — **field on `SubQuestionFinding`** (`alternative_hypotheses`), finding-scoped for now; a top-level `state.evidence_ledger` (full cross-hypothesis Gap-6 fix) is a candidate v2 once the finding-scoped version proves out.
