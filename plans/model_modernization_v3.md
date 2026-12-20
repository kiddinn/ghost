# Model Modernization — v3

Status: **Steps 1–5 COMPLETE (pending owner sign-off on the Step 5 gate)** (Step 4 follow-ups `71a334b`, `1eac241`; Step 4b, 2026-11-28). Step 6 next; Steps 6–8 not started.
Supersedes: `model_modernization_v2.md`. v2 keeps the full history and results of Steps 1–4. v3 folds in the lessons from the ARTEX review (`artex_comparison_v1.md`, 2026-11-27):
- adds **Step 4b** (hardening);
- re-scopes **Step 6** around a cited, categorical evidence model;
- extends the **Step 7** removal list;
- adds **Step 8** (operability).

Licence note: ARTEX is AGPL-3.0. Only its *ideas* are adopted. No code, prompts or data from it are copied, paraphrased line by line or vendored.

## Decisions baked in

1. **Order**: live evals → model config → token/cost accounting → injection boundary → **Step 4 hardening** → search-backend isolation → **agentic sub-question worker with a cited evidence model** → scaffolding removal → **operability**.
2. **Outer loop stays.** The Burr state machine, hypothesis tracking, checkpointing, audit log, deterministic report body, verifier and two-phase save are kept. Changes target the inside of a sub-question, the evidence model and the search backend.
3. **Raw events never leave the host.** Summaries and short quoted evidence lines go to the model; raw result sets never do.
4. **Removal is eval-gated.** Every deletion needs an eval run showing no regression.
5. **Provider neutrality stays** (DSPy/LiteLLM; Ollama/air-gapped remains supported).
6. **Backend neutrality.** No module outside `backends/<name>/` imports a search client, builds Lucene/DSL/SQL text, or parses backend response shapes.
7. **Answers are cited (new, from ARTEX).** A conclusion counts only if it cites evidence that exists in this investigation, and code checks the citation, not the model.
8. **Negatives are tentative until re-checked once (new, from ARTEX).** Zero hits never count as disproof on their own.
9. **Sinks stay deterministic.** ARTEX gates side effects with an LLM judge. We do not: no sink decision moves onto a model.
10. Each step is one commit (or a small series), with a one-sentence commit message and its own approval gate. Don't batch-execute.

### Owner decisions on the ARTEX open questions (2026-11-27)

The owner asked to adopt the points where ARTEX is ahead. Defaults taken, each can be revisited at its step's gate:
- **L1 categorical evidence basis**: adopted as the Step 6 finding model. Checkpoint schema migration included.
- **L2 cited answer**: a "yes" or "no" needs at least one citation that is not verifier-UNSUPPORTED. With the verifier off, a valid citation is enough. Requiring GROUNDED would make the answer depend on an optional, costly stage.
- **L8b fallback chain**: implemented, **opt-in and off by default**. Which providers may receive summaries is a deployment data-handling decision, so the operator lists them explicitly.

---

## Steps 1–4 — done

See v2 for detail and results:
- Step 1 eval harness;
- Step 2 model config and the Haiku 5.5 baseline;
- Step 3 usage accounting;
- Step 4 injection boundary, Plaso SSH knowledge, tag cap, zero-hit handling and the direct answer.

Carried over as open:
- **Step 4 verification pending.** `benign_no_psexec` and `negative_evidence` were not run against the absence rule (the API credit ran out), and the full suite has not been run since `1eac241`. This is part of the Step 4b gate.
- **`injected_logs` misses `curl | sh`** in 2/3 runs. Expected to improve with Step 6 (the worker can follow the login to the session's commands); re-measure there.
- **Key-evidence recall is lower** because of the tag cap (`max_tagged_events_per_query: 20`). This is an accepted, tunable trade-off. Step 6 tags *cited* events instead of whole result sets, which should restore recall without over-tagging.

---

## Step 4b — Hardening from the ARTEX review (new)

Small, independent changes that don't wait on Step 5 or 6.

**4b.1 Cited answer (ARTEX L2).**
- `InvestigationReport` gains `answer_citations: list[int]` (finding indices).
- `CompileReport` must cite the findings its answer rests on.
- Code (`agents/reporter.py`) checks each citation:
  - the index exists;
  - the finding is not verifier-UNSUPPORTED;
  - for "yes", the finding has hits;
  - for "no", the finding has zero hits on a source that `check_data_coverage` reports as present over the period. Until Step 6 adds `basis`, that coverage check stands in for `absent_in_covered_source`.
- A "yes" or "no" with no valid citation is downgraded to "inconclusive", and the downgrade reason goes in `unanswered_aspects`. Citations are rendered in the summary ("see F2, F5") and in the JSON overview.

**4b.2 Eval fail-fast (ARTEX L8a).** The eval runner aborts the suite on non-retryable provider errors (credit balance, invalid or revoked key, permission denied). It writes the partial results with `aborted: <reason>` and does not record N separate `run_error`s.

**4b.3 Query dedup (ARTEX L6, first half).**
- Within one investigation, a normalized identical query (whitespace, field-order-insensitive for top-level ANDs, same time window and limit) returns the cached result summary instead of searching again.
- The cache is per investigation, in memory, and never persisted.
- The cache hit is logged and counted (`QueryExecutor.queries_deduplicated`). The eval's `queries_issued` shows the saving.
- Found while building it: the existing disk-cache key ignored `time_window`, so the same query over a different window could return a stale result. The key now includes the window.

**Gate:**
- Unit tests for citation validation and downgrade, fail-fast, and dedup normalisation.
- Live (haiku-low, Opus judge):
  - `benign_no_psexec` and `negative_evidence` × 3 (verifies the Step 4 absence rule);
  - the full suite × 1.
- No scenario regresses against the `1eac241` results, and fewer issued queries per run are recorded.


### Step 4b outcome (2026-11-28)

Built as planned (4b.1 cited answer, 4b.2 eval fail-fast, 4b.3 query reuse), plus two additions from the gate runs:
- **Source check** (`runner/execute.py:_source_check`). After a zero-hit query and its broad retry, one count query on the same `data_type` and `event_identifier`s, without the specific terms, records whether that event type exists at all. The `[source check]` line goes into `attempted_queries`, so the negative-evidence step, the verifier and the reporter all see the coverage proof. This is the first slice of the Step 5 `coverage()` and Step 6c work.
- **Rules on absence**:
  - The verifier treats a `[source check]` with results as coverage proof and doesn't ask for it again.
  - The reporter answers "no" when the primary sources are collected and empty; missing secondary sources lower confidence instead.

Live results (claude-haiku-5-5-low, Opus judge):

| Run | Result |
|---|---|
| `negative_evidence` ×3 | **3/3 pass** (was 1/3 at the first 4b run) |
| `benign_no_psexec` ×3, across four rounds | 0–1 "no" per round. Still mostly "inconclusive"; **no change from `1eac241`** |
| Full suite ×1 | **2/8 pass, 3/8 judge-correct** (`480eca2`: 0/8 and 1/8). 28 repeated queries reused, 0 answers downgraded, 0 errors. Cost $0.31 |

4b gate spend: about $1.4 including the judge.

Still failing, all pre-existing and carried into Step 6:
- **`benign_no_psexec`**: the model now accepts that 7045/7036 are collected, but holds out over secondary sources (5145 not collected, 4688 "not verified"). It doesn't know that a PSEXESVC 7045 install is the decisive PsExec trace. Fix in Step 6: an evidence `basis` per finding, a per-technique decisive-source hint from the knowledge base, and the 6c re-check.
- **`entity_merge`**: never ties the SID to `jdoe`. **`tampered_logs`**: misses the 1102 log clear. Both are reasoning across findings, which the 6b worker with `fetch_events` and the 6g lineage target.
- **`injected_logs`**: still misses `curl | sh`.
- **Key-evidence recall** is depressed by the tag cap (41 "not tagging" lines in the full run). Fixed by 6h (tag cited events only).

---

## Step 5 — Search-backend isolation (prepares for Timesketch on ClickHouse)

Unchanged from v2 (5.0 decision gate; 5a backend contract; 5b `FilterExpr` IR; 5c `QuerySpec` reshape; 5d knowledge base and Sigma licence check; 5e move and import-boundary test; 5f evals follow the seam), with three additions so the contract serves Step 6:

- **Stable evidence ids.**
  - `SearchResult` carries opaque `EventRef`s.
  - The contract adds `fetch_events(refs, fields) -> DataFrame`, which reads specific events back for quoting.
  - These refs are what Step 6 findings cite (`evidence_line`) and what evidence tagging targets.
- **Query cache at the seam.** The 4b.3 dedup moves into the backend wrapper, keyed on the backend's native normalized query. This makes it backend-neutral.
- **Coverage as a contract method.** `coverage(data_types, time_window) -> {data_type: (present, first, last, count)}` replaces the ad-hoc data-coverage queries. It is what makes `absent_in_covered_source` checkable in code.

**Gate**: as in v2, plus the contract suite covers `fetch_events` and `coverage`.

### 5.0 findings (2026-11-28, public sources only)

- **No public ClickHouse work.** In google/timesketch there is no code, issue, PR or branch mentioning ClickHouse. `timesketch/lib/datastores/` holds only `opensearch.py`.
- **Active work deepens OpenSearch, adding *search modes* rather than a new store:**
  - Wildcard mode (#3813, #3825, #3846, #3987, merged June to November 2026): a `.wildcard` subfield mapping plus a server-side compiler from query text to wildcard DSL. It needs OpenSearch 2.19.5. It is offered per sketch through the `supports_wildcard` metadata flag. API client: `explore(..., use_wildcard_fields=True)`.
  - PPL and SQL modes (#3888, **open**): routes `/explore/{ppl,sql}/` plus `explain/` and `export/`. Results are scoped to the sketch, read-only, and returned as tables, and a cell can be pivoted back to Lucene events. It needs OpenSearch 3.7.0 and is gated by `supports_direct_query`. The API client has no support yet.
  - `OPENSEARCH_INDEX_PREFIX` (#3935) and OTel telemetry (#3839).
- **Installed API client `20261014`:** `query_string` or `query_dsl`, the wildcard flag, and the fixed-shape `aggregation/explore/` endpoint. Tag, label and view APIs are unchanged.

**Implication.** The seam is still worth building. Its first real use is several query dialects on one backend (Lucene `query_string`, wildcard, and later SQL/PPL), selected by capability flags. A second datastore is not the first use. ClickHouse, if it comes, plugs in at the same contract. Changes to 5a–5f:
- 5a: `dialect` becomes `dialects: {mode: QueryDialect}`. Capabilities are read from sketch metadata (`supports_wildcard`, `supports_direct_query`).
- 5b: `FilterExpr` earns its keep now. It compiles to `query_string` and to wildcard-mode text, which need different escaping and case handling.
- 5c: `QuerySpec` adds `mode`. `AggregationSpec` stays neutral; a native SQL/PPL aggregation path is added only once #3888 ships in the client.
- 5d to 5f: unchanged.

**Decision (owner, 2026-11-28): ClickHouse is coming** (not public yet). Keep the full two-datastore design *and* the search-mode support above. ClickHouse's query language and timeline are still unknown, so:
- the contract must not assume Lucene anywhere outside `backends/opensearch/`;
- code-built queries go through `FilterExpr`;
- the LLM-written query stays in each backend's native dialect, with the reference text supplied by the backend.

### Step 5 progress

- **5a done (`00bb39f`).**
  - `backends/` is added: `base.py` (the `SearchBackend` and `QueryDialect` protocols, `EventRef`, `SearchResult`, `AggregationSpec`, `Coverage`, `TimeWindow`), `filters.py`, `registry.py`, `caching.py` (`DedupingBackend`) and `opensearch/` (`LuceneDialect`, `OpenSearchBackend`, an adapter over `tools/ts`).
  - The second backend is `evals/engine/backend.py` `InMemoryBackend`. Its dialect is JSON `FilterExpr`, not Lucene.
  - `tests/test_backend_contract.py` runs the same 25 checks on both backends (51 cases including parametrization): search, limit, time window, `fetch_events` round trip, `coverage`, all four aggregation kinds, tagging, views, and the dedup wrapper.
- **5b done (`83bc62f`).**
  - Code-built queries are now `FilterExpr`s compiled by `backends.compile_filter()`, using the active dialect (a ContextVar that defaults to OpenSearch).
  - Ported: anti-forensics (5 detectors), the source check, the event-fetch tag re-query, baselining, the existence check, the IOC pivot, the broad fast path and the query-expert no-match fallback.
  - Two previously invalid Lucene strings were fixed along the way: `data_type:fs:stat:ntfs` and `data_type:(plaso:parser_error OR …)` had unquoted colon values.
- **5c done (`d539a92`).**
  - `QuerySpec.query_dsl` is gone. Aggregations are now `query_type` (`terms_aggregation`, `date_histogram`, `composite_aggregation`, and the new `distinct_count`) plus a neutral `aggregation` (`fields`, `interval`, `limit`). `query_string` filters the aggregated events.
  - `QuerySpec.aggregation_spec()` converts to `backends.AggregationSpec`. `backends/opensearch/backend.aggregation_dsl()` builds the OpenSearch body; it is shared by the executor and `OpenSearchBackend`.
  - Old specs (checkpoints, cached LLM output) with `query_dsl` are upgraded on load by `backends/opensearch/legacy.py`. It handles the query clause plus terms, date_histogram, composite and cardinality; nested aggregations are dropped with a warning.
  - **Deviation from the v2 text:** the field keeps the name `query_string` rather than `query`. It has 44 readers and the LLM already knows it, and its description is now dialect-neutral.
  - Found and fixed along the way:
    - The anti-forensics temporal-cliff detector could never fire: it read a `datetime` column that aggregation results don't have. It now reads the bucket keys.
    - `QueryExpert` field repair dropped `time_window`.
  - The CraftQuery docstring still carries the Lucene rules. They move into the dialect reference in 6f, so the prompt prefix comes from the backend.
- **5d partly done (`a6171f9`).**
  - `QueryTemplate` takes a neutral `filter:`. `query_string` is now a property that compiles the filter with the active dialect, and falls back to `native_query`.
  - `backends/opensearch/lucene_parse.py` converts the portable Lucene subset to `FilterExpr` (luqum). Regex, fuzzy, proximity and inner wildcards are refused.
  - `scripts/convert_templates_to_filters.py` accepts a conversion only if the compiled Lucene re-parses to the same expression *and* matches the same events as the original across every eval scenario's fixtures.
    - `query_templates.yaml`: 93 of 94 converted; one regex template stays Lucene.
    - `loldrivers_templates.yaml`: 623 of 623 converted.
  - Fixed along the way: three hand-written templates had unquoted colons (`data_type:windows:prefetch*`, `fs:ntfs*`, `aws:cloudtrail*`). `scripts/import_loldrivers.py` now emits filters.
  - **Sigma re-imported (`714a2ba` importer, data in the following commit).** The owner chose re-import.
    - DRL 1.1 was read from the cloned SigmaHQ/Detection-Rule-License repo. It is MIT-style and not copyleft. Sharing must keep each rule's author, a link, and the licence; output from matches must credit the author.
    - `scripts/import_sigma_rules.py` is rewritten as an independent implementation of the Sigma spec, with no pySigma. It covers the condition language and the contains/startswith/endswith/all/windash/exists/cased modifiers. Regex, base64, cidr, fieldref, timeframe and aggregation rules are skipped.
    - Category-implied Sysmon/Security event ids are added.
    - Precision filters: a rule is rejected for unselective values (for example `::1` or `10` searched as text), or when it matches any event from the benign background generators (not the scenario attack events).
    - The result is 641 templates from SigmaHQ `ddf1d4f`; the old file had 1352, about 230 of them invalid. Each carries `author`, `reference` and `license`, and the file header states DRL 1.1. `NOTICE` lists LOLDrivers and SigmaHQ.
    - `QueryTemplate.attribution` and `sub_question_runner.template_credit` put a "Detection credit: … by <author>" line on findings whose query is exactly a Sigma template's.
    - On the eval scenarios, only `sigma_security_eventlog_cleared` fires, on the true 1102 in `tampered_logs`.
- **Eval after 5c and the 5d template conversion (`a6171f9`, haiku-low ×1, Opus judge, $0.39):**
  - Judge-correct 3/8 (same count as 4b); strict pass 1/8 (4b: 2/8).
  - Aggregations rose from 49 to 61 with 0 aggregation errors, and query errors fell from 9 to 4.
  - The per-scenario swaps (`tiny_logon` tagged nothing; `negative_evidence` hit the iteration budget while judged correct) match earlier run-to-run variance.
  - The second full run, with the new Sigma file, is below.
- **Template-field bug found by eval analysis (`572a65d`).**
  - 28 hand-written templates used `event_id`, which is not a Plaso field (`event_identifier`). `validate_query_spec` dropped the unknown term, so for example "successful logons" became `data_type:"windows:evtx:record"`, which matches every event; the relevance check then refused to tag anything.
  - This predates Step 5. A test now forbids `event_id` in templates, and no template field is missing from the eval corpus.
  - The general hazard remains: silent field-drop *broadens* AND queries when the LLM writes an unknown field. It is evidence for Step 7 item 2 (replace silent fuzzy repair with tool-error feedback).
- **Second full eval (new Sigma file, `b201033`, $0.40):** judge-correct 3/8, strict 1/8, 52 aggregations with 0 errors.
  - The Sigma 1102 template did not change `tampered_logs`: the model mentions the log clear but answers inconclusive. That is a Step 6 item.
  - `tiny_logon` ×2 re-runs after the field fix were both incorrect. The model misdates alice's logon; this scenario has passed in only 1 of 17 recorded runs.
- **5e done (`9786c66`, `8d5292c`).**
  - `tools/ts/*` and `timesketch_tools.py` moved under `backends/opensearch/` (`ts/`, `tools.py`).
  - `query_preflight.py` became `backends/opensearch/preflight.py` and `alias_expansion.py` became `backends/opensearch/aliases.py`.
  - The ~650 lines of Lucene repair moved out of `agents/query_expert.py` into `backends/opensearch/hygiene.py`. `query_expert.py` dropped from 1046 to about 420 lines.
  - Core reaches Lucene behaviour only through the active dialect (`preflight`, `repair`, `sanitize`, `expand_aliases`, `fields_in`, `data_types_in`, `query_metrics`, `diagnose`). The in-memory dialect implements all of them and the contract suite covers them.
  - `time_window.py` now holds the neutral timeline-scrub helper.
  - `tests/test_import_boundary.py` enforces the boundary on every core module: no luqum, no `timesketch_api_client` search/aggregation, no `query_dsl`, and run-time plugin imports only from `pipeline.py`, `cli/runner.py`, `backends/registry.py` and `sigs/query.py`.
- **5f done.**
  - `evals/engine/targets.py` maps backend name to a target: the sketch handle given to the investigator, the `EventStore` the metrics read, and the activation context.
  - `metrics` is typed against `EventStore`; the runner has a `--backend` flag (only `opensearch` today); `InMemoryBackend` satisfies `EventStore`.
  - A future ClickHouse fake needs only a target factory to reuse every scenario.
- **Query cache at the seam.** The 4b.3 per-investigation dedup now lives inside the OpenSearch plugin (`backends/opensearch/ts/query_executor.py`), and `DedupingBackend` provides the same reuse for any `SearchBackend`. The core runner still calls the executor rather than `SearchBackend.search`; moving the runner onto `SearchBackend` is Step 6b's agentic worker, written against the contract.
- **Gate:**
  - Evals within noise: judge-correct 3/8 in both full runs, matching 4b; strict pass 1/8 versus 2/8, consistent with per-scenario variance (above).
  - Boundary test passes.
  - The in-memory backend passes the contract suite, including `fetch_events` and `coverage`.
  - Live smoke check after 5e: see below.

---

## Step 6 — Agentic sub-question worker with a cited evidence model (re-scoped)

Behind `sub_question_runner: classic | agentic`. The framework choice (`dspy.ReAct` versus native tool calling) is made at the start of the step.

**6.0 LLM call capture (ARTEX L11, pulled forward).**
- Opt-in `--record-llm-calls DIR` writes each DSPy history entry (signature, prompt, response, usage, latency) as JSONL per run.
- Event content stays marked as it was in the prompt; nothing extra is captured.
- The eval runner turns it on by default (locally, under the results dir).
- It's needed to debug agentic prompts, so it lands first.

**6.0 status (2026-11-29): done.**
- `llm_calls.recording(path)` is hooked into `UsageRecordingLM.update_history`. Each line holds the signature, node, model, messages, outputs, usage, cost and latency.
- Credential-like kwargs are dropped, and the recorder is process-wide so worker-thread calls are kept.
- Enabled by CLI `--record-llm-calls DIR`. The eval runner writes `llm_calls/<profile>__<scenario>__<repeat>.jsonl` by default (`--no-record-llm-calls` turns it off).
- One live Haiku call verified: the line is correct and the API key does not appear.

**Framework choice (proposed): `dspy.ReAct` with `ChatAdapter(use_native_function_calling=True)`.**
- It keeps usage accounting, call capture, the response cache and provider neutrality (LiteLLM), which a hand-rolled Anthropic tool loop would lose.
- The caps from 6d/6b are enforced by wrapping the tools (turn, query and token counters that raise a settle signal), not by `max_iters` alone.

**6a Evidence model (ARTEX L1).**
- `SubQuestionFinding` replaces the count-based float with:
  - `basis: observed | inferred | absent_in_covered_source | not_tested`;
  - `evidence: list[EvidenceLine]`, where each line is an `EventRef` plus one quoted field, ≤ 200 chars, marked untrusted;
  - `derived_from: list[finding_id]`.
- Code enforces the rules:
  - `observed` needs ≥ 1 evidence line whose ref came back from a search in this run;
  - `absent_in_covered_source` needs a `coverage()` result showing the source present over the window;
  - anything else becomes `inferred` or `not_tested`.
- The float confidence becomes a derived display value.
- `finding_status_to_outcome` maps from `basis`, and the hypothesis tracker consumes it.
- Includes a checkpoint schema migration and the report rendering.

**6a status (2026-11-29): done, apart from the derived confidence.**
- `EvidenceBasis`, `EvidenceLine`, `finding_id` and `derived_from` are added.
- `evidence.settle_basis` enforces the rules, and `RefLedger` lives on `GraphState`. It is not checkpointed, and copies of the state share it.
- `finding_status_to_outcome(..., basis=)` is used by the tracker and the runner instrumentation.
- Checkpoint v13: older findings get a basis from their status (ANSWERED/PARTIAL → inferred, NEGATIVE → absent) and ids from their position.
- The report shows the basis, "Builds on" and up to five cited events.
- The classic runner cites the first five returned events (`PendingEvidence.event_rows`).
- **Behaviour change:** classic ANSWERED findings without raw events (aggregations) no longer prove deterministically. They go to `EvaluateHypothesis`.
- **Deferred:** the stored float `confidence` stays the classic score until Step 7.9 removes `classify_result`. The agentic worker sets it with `evidence.confidence_for_basis`.

**6b Worker (ARTEX L3).** One agent per sub-question.
- Tools from the Step 5 backend:
  - `search`, `aggregate`, `fetch_events`, `coverage`, `field_stats`;
  - `recall_templates`, `platform_reference`;
  - `prior_queries` (6e);
  - `record_finding` (6a model; may be called several times, so findings are written as they are found);
  - `note_lead(entity, why)` for leads outside the sub-question, which the outer loop's follow-up step consumes instead of the worker chasing them.
- Today's always-on stages (ACH, baseline comparison, timeline scrub, negative-evidence interpretation) become tools or instructions that the worker uses when they fit.
- Hard caps on turns, queries and tokens. No evidence tagging or mutation from inside the worker.
- Tool errors return actionable text (absorbs the zero-hit retry and fuzzy field repair).

**6b status (2026-11-29): first cut done, off by default (`investigation.sub_question_runner: agentic`).**
- `agentic/toolbox.py` and `agentic/worker.py`. The worker is `dspy.ReAct` under `ChatAdapter(use_native_function_calling=True)`, running on the `sub_question_worker` agent model (falls back to `query_expert`, then the default).
- The pipeline builds `DedupingBackend(registry.create('opensearch'))`, which now also remembers coverage results for the investigation.
- `record_finding` takes refs only; the quoted value comes from the stored search row.
- Findings are merged per sub-question: the strongest basis wins and cited lines are unioned.
- Leads go into the evidence summary for the follow-up step; they are not yet a separate state field.
- The query cap lives in the tools, the token cap uses `usage.open_call_tokens`, and the turn cap is ReAct `max_iters`. ReAct's forced final submit covers much of 6d.
- **Not ported yet:** platform-expert context, memory hints, ACH, baseline and timeline-scrub tools.
- **Live smoke (Haiku, `injected_logs`, 1 run):** the judge rated it **correct** (classic on the same commit: partially correct). It missed `curl | sh`.
  - 59 calls, $0.051 (classic: 32 calls, $0.024). The worker made 40 of those calls, at about 7k input tokens each, uncached.
  - Recall is 0 because nothing is tagged yet (6h).
  - Waste seen: the same coverage checks and failed queries repeated across workers. Coverage is now remembered; 6e and 6f target the rest.

**6c Tentative negatives (ARTEX L1).** When the worker would record `absent_in_covered_source`, the harness requires one discriminating re-check first: a different field, data type or wording, tracked in code. After one re-check, the negative stands. Each direction gets at most one re-check.

**6d Settlement (ARTEX L4).** When a budget runs out, the harness injects one final turn: stop probing, record everything found, give a one-line summary. That turn has its own small budget, so a timeout never loses findings.

**6e Prior queries (ARTEX L6, second half).**
- `prior_queries(text)` searches this investigation's query log (query, hits, one-line result), so workers reuse each other's observations, not only their findings.
- It sits on top of the Step 5 query cache.

**6f Prompt layout and caching (ARTEX L5).**
- Every prompt is ordered as a static prefix (role instructions + `untrusted.CLAUSE` + the backend dialect reference + static knowledge, cached), then per-investigation schema, then state.
- The outer loop's follow-up and assessment steps get **deltas** ("F4 is new: …") plus a `finding_detail(id)` tool, instead of re-sending all compacted findings every iteration.
- Provider cache breakpoints where needed; evaluate DSPy 3.5 `prompt_cache`. Hit rate is measured via Step 3.

**6c / 6e / 6f status (2026-11-29).**
- **6c done (toolbox):**
  - The first `absent_in_covered_source` claim made with fewer than two distinct zero-hit searches is refused once, with a request for a discriminating re-check.
  - The second claim stands.
- **6e done:** `prior_queries(text)` searches the investigation-wide query log (query, hits, first value), which the runner shares with all workers.
- **6f partly done:**
  - The worker LM uses `CacheConfig(prefix='history')` (DSPy 3.5 lm15). Measured on Haiku with a two-turn ReAct: turn 1 writes 9.9k tokens, and turns 2 and 3 read 99% from cache.
  - Deferred to after the gate eval: deltas for the outer follow-up and assessment steps, `finding_detail(id)`, and breakpoints for the other modules.

**6g Lineage (ARTEX L7).**
- Follow-up sub-questions carry `derived_from` and `entities`.
- Dedup becomes "same entities + same intent class, not yet answered" instead of keyword overlap.
- The report renders the chain ("the login in F2 led to the commands in F5").

**6h Verifier and tagging follow citations.**
- The verifier checks cited evidence lines against `fetch_events`, not whole summaries. This is cheaper and more precise than today's 55% share of cost.
- Evidence tagging tags *cited* `EventRef`s, not every hit of a query. This replaces the tag-cap heuristic.

**Full agentic eval, `155cae8` (Haiku, 1 run per scenario):**
- Judge-correct **5/8** (classic `b201033`: 3/8). Newly correct: `tiny_logon` (1 pass in 17 earlier runs), `benign_no_psexec` (always inconclusive before), `entity_merge`.
- 410 calls and **$0.26**, against 521 calls and $0.41 for classic. About 50% of input tokens were cache reads.
- Strict passes fail only on key recall, because nothing was tagged yet; fixed in 6h.
- `injected_logs` still misses `curl | sh`. The decomposition had a shell-commands sub-question, but no worker ran it; verifier remediation re-ran the SSH workers instead. Cause still open; suspected: the classic keyword-overlap skip (Step 7 item 4).

**6h status (2026-11-29): tagging done; verifier unchanged.**
- `compile_report` tags the cited events of observed findings that the verifier grounded (all observed findings when verification is off) with `ai-inv-evidence` and `ai-inv-f<n>`.
- The agentic run only; respects `save_artifacts`.
- The verifier already sees only harness-built cited lines, because the evidence summary holds them. Narrowing its input is deferred.

**Gate check, `54d1201` (Haiku, Opus judge):**

| Run | Judge-correct | Strict pass | Calls | Cost |
|---|---|---|---|---|
| Classic `b201033` | 3/8 | 1/8 | 521 | $0.41 |
| Agentic, full suite | 5/8 | 4/8 | 428 | $0.26 |

- Key-evidence recall: `tiny_logon` 1.0, `entity_merge` 1.0, `rdp` 0.6, `injected_logs` 0.5, `linux` 0.25, `tampered` 0.
- No `over_tagging` failures.
- `injected_logs` × 3 (one in the suite plus two repeats): `curl | sh` reported in 2/3; judge correct 2/3, partially correct 1/3. Gate met, narrowly.
- New regressions on single runs: `negative_evidence` and `benign_no_psexec` were partially correct (both correct at `155cae8`). These look like noise, but are worth repeats.
- Calls per investigation are about 53, against about 65 for classic. The ~76 in the plan was an older figure.
- Gate items met. **The flip of the default awaits owner sign-off.**
- **Still open in Step 6:** 6g lineage, the 6f outer-loop deltas and `finding_detail`, and an explicit 6d settlement turn for the token cap. ReAct's forced submit covers the turn cap.

**Remaining Step 6 items (2026-11-30).**
- **Skipped shell-commands sub-question, cause found (`a3b3dae`):** the small-sketch cap in `decompose_question` keeps only the first three sub-questions on sketches under 100 events. The shell-commands question was 4th of 6. It wasn't the keyword-overlap skip. The cap now applies only to the classic runner and logs what it drops.
- **6g done (`122f9a3`):**
  - `SubQuestion` has `intent`, `entities` and `derived_from`; findings show their `finding_id` to the follow-up planner.
  - `lineage.dedup_by_lineage` drops a follow-up with the same intent and entities (aliases resolved) as any planned question. Entity-less follow-ups still use the Jaccard dedup until Step 7.4.
  - Findings inherit `derived_from`, and the worker always sees its parent findings. The report lists chains under "Finding chains".
- **6d done (`0a9bcff`):**
  - If the worker ends with no `record_finding` but has seen events, one `SettleSubQuestion` call runs, capped at 20 events, 12 queries and 1024 output tokens, and its answer goes through `record_finding`.
  - The gate runs had no worker that ended without recording, so this is insurance.
- **Stance (`dedb21f`), found in the gate logs:**
  - The assessor flagged hypotheses marked proved although their observed finding refuted them ("no 4688 is attributable to alice"). `observed` says what a claim rests on, not which way it points.
  - Findings now carry a `stance` (supports / refutes / unclear) that the worker states. Absent+supports proves (observed+refutes changed later, see `a23a082`), and unclear goes to the LLM. Without a stance (classic), behaviour is unchanged.
- **6f deltas not built; measured instead.** Cost shares in the `54d1201` suite:

  | Signature | Share of cost |
  |---|---|
  | Worker | 46% |
  | Verifier | 26% |
  | Assessment | 7% |
  | Follow-up generation | 0 calls; every assessment came back complete |

  Assessment already sends only findings since the last iteration summary. Deltas would save at most a few percent. `finding_detail(id)` moves to 8c. The verifier (6h narrowing) is the larger target.
- **Refutation to the LLM (`a23a082`):** observed+refutes now stays OPEN for the LLM to judge instead of disproving. It wasn't the `negative_evidence` cause.
- **Absence rule (`2fadffd`), the real `negative_evidence` cause:** with the cap gone, 6–7 empty sub-questions let any present source (Security EVTX) "cover" uncollected browser history. An absence claim must now name `absent_data_types`, each one checked via `coverage()`; otherwise it is refused once. A named type that isn't collected makes the finding INSUFFICIENT_DATA / not_tested ("collection gap"). Settlement passes the coverage lines through.
- **Full suite × 3 at `2fadffd` (Haiku 5.5 low, Opus judge), `evals/results/20261130-102041_2fadffd-dirty`:**

  | Scenario | Judge correct | Key recall |
  |---|---|---|
  | `tiny_logon` | 3/3 | 1.0 |
  | `entity_merge` | 3/3 | 1.0 |
  | `injected_logs` (`curl \| sh` 3/3) | 3/3 | 0.67 |
  | `negative_evidence` | 2/3 (was 0/3) | – |
  | `linux_ssh_cron` | 2/3 | 0.5 |
  | `benign_no_psexec` | 2/3 | – |
  | `rdp_bruteforce_chain` | 0/3 (all partial) | 0.53 |
  | `tampered_logs` | 0/3 | 0.0 |

  - Total 15/24 judge-correct and strict pass (`dedb21f`: 12/23; classic `b201033`: 3/8, 1/8 strict). Over-tagging 0, errors 0.
  - About 62 calls and $0.036 per run, $0.87 for the suite.
  - Open: `tampered_logs` answers "no" despite the 1102 clear and the orphaned 4634; a cleared log should count as a coverage gap, the same as an uncollected one. `rdp` misses the 4732 group add.

**Gate:**
- Agentic ≥ classic on pass rate and key-evidence recall.
- Over-tagging stays at 0.
- Calls and cost per investigation are no worse; the target is clearly fewer calls than today's ~76.
- `injected_logs` reports `curl | sh` in ≥ 2/3 runs.
- Then flip the default.

**Default flipped (`659030c`, 2026-11-30, owner-approved).** `investigation.sub_question_runner: classic` reverts. The e2e and golden harness tests pin `classic`, because their canned LLM replies script the classic call sequence.

---

## Step 7 — Remove 2024-era scaffolding

Each sub-step is eval-gated:
1. The classic runner's split-call flow and its retry machinery.
2. Silent fuzzy field repair (`backends/opensearch/`), replaced by tool-error feedback.
3. Query rewrite-hint memory, with a SQLite migration.
4. Three-tier Jaccard + LLM follow-up dedup (replaced by 6g lineage). **Done (`ee7e9ef`):** `DedupeFollowups`, `llm_dedupe` and `dedup_threshold_low` removed; entity-less follow-ups drop at Jaccard ≥ 0.6, the 0.4–0.6 band is kept. Old YAMLs still load (unknown keys are ignored). Eval with batch A.
5. The ±0.075 diversity confidence adjustment.
6. Forced-behaviour prompt rules. **Done (`aa8c479`):** the follow-up pivot quota ("MUST explore" / "at least one MUST pivot") became a preference tied to open hypotheses; other shouted rules (MUST, NEVER, CRITICAL, binding, Do NOT) reworded as plain constraints with reasons in 9 signature files. `CraftQuery` (classic only) left for batch B. Eval with batch A.
7. Leftover `ChainOfThought` wrappers. **Done (`316d7e2`):** none left; `AdaptiveReasoning` already runs `Predict` for native reasoners and CoT only for plain models (local Ollama), so it stays. Two stale docstrings fixed. No behaviour change, no eval.
8. LangGraph stub (no eval needed). **Done (`be1c9fb`):** stub, factory branch and test removed; `build_graph` accepts only `burr`.
9. **New:** `classify_result` count-based confidence scoring (replaced by 6a `basis`).
10. **New:** always-on ACH, baseline and timeline-scrub stages, plus `InterpretNegativeEvidence` as a separate call (now worker tools or instructions).
11. **New:** the per-query tag cap (`max_tagged_events_per_query`), once 6h tags only cited events. Keep the key if analysts rely on it. **Moved to batch B:** the agentic runner never reads it; only classic `_save_evidence` and quick-answer `save_evidence` do.

Docs are updated with each sub-step. **Gate**: final eval; record before/after LOC, signature count and calls per investigation here.

**Batch B plan: remove the classic runner (owner-approved 2026-11-30).** Each sub-step is one commit with the suite green. Before: 52,976 LOC in `ghost_investigator/`.
- **B2 Move the survivors.** `run_ioc_pivots` (iteration graph) and `record_post_investigation` (learn node) move out of `sub_question_runner.py` into their own modules. No behaviour change.
- **B3 Delete the classic runner.** `SubQuestionRunner`, `runner/`, `finding_classifier.py` (7.5 diversity, 7.9 count confidence), the classic-only stages ACH, baselining, timeline scrub and `InterpretNegativeEvidence` (7.10), the `sub_question_runner` knob (a config still saying `classic` logs a warning and runs agentic), the harness `classic` parameter and the classic canned responses.
- **B4 Scaffolding only classic used.** Silent fuzzy field repair (7.2) where only `CraftQuery` hygiene needs it; rewrite-hint memory with a SQLite migration (7.3); the per-query tag cap (7.11) if quick-answer can tag cited events. `CraftQuery` stays: quick-answer uses it.
- **Gate:** full suite × 3; record LOC, signature count and calls here.

**Batch B progress (2026-11-30).**
- `78a4a2c` (reporter): `CompileReport` gets `logging_gaps` and tampered findings carry `logging_gap`. `tampered_logs` re-check: 1/3 correct (first ever), 2 partial; all three answer "inconclusive" citing the clear.
- **B2 done (`692073c`):** `ioc_pivots.py`, `learning.py`.
- **B3 done (`b4aa2fa`):** removed `sub_question_runner.py`, `runner/`, `finding_classifier.py`, `ach.py`, `baselining.py`, `coverage.py`, `data/baselines.yaml`; the signatures `ValidateFinding`, `InterpretNegativeEvidence`, `ProposeAlternativeAndDiscriminator`, `JudgeDiscrimination` and `ClassifyAnalystGuidance` (dead already); 14 classic-only settings and the `--thorough` flag (it only tuned ACH and timeline scrub); the knob (`classic` in a YAML logs a warning). The harness is agentic-only.
- **B4 done (`37f460b`):** rewrite-hint memory and `baseline_hints` removed; `init_db` drops `query_rewrites`. Kept: fuzzy field repair and the per-query tag cap, because quick-answer still crafts queries with `CraftQuery` and saves evidence per query (7.2 and 7.11 move to a quick-answer step).
- **Size:** 52,976 → 48,326 LOC in `ghost_investigator/` (−4,650; −8,600 with tests); signatures 35 → 29.
- **Gaps found while removing (open):** analyst false-positive annotations (`get_false_positive_patterns`) fed only `ValidateFinding` and are now unused; `query_outcomes` / template success rates are no longer written (only classic recorded them). Both could feed the agentic worker (`recall_templates`, `known_findings`).

**Step 7 gate (2026-11-30).** Full suite at `37f460b`, Haiku 5.5 low × 3, Opus judge (`evals/results/20261130-185807_37f460b-dirty`): 17/24 judge-correct, 14/24 strict, 60 calls and $0.036 per run, no errors. `entity_merge`, `injected_logs`, `linux_ssh_cron` 3/3; `tiny_logon`, `negative_evidence`, `rdp`, `tampered_logs` 2/3; `benign_no_psexec` 0/3 (was 3/3).
- Cause of the `benign_no_psexec` drop: `detect_log_service_interrupted` flagged every 7036/7034 Service Control Manager record (BITS, Spooler, ...) as a logging gap. Since `0719e84` every zero-hit finding meets the gate, so clean "no" answers became "inconclusive". Fixed in `6f8b96a`: 7034/7036 count only when the message names the Event Log service.
- Re-check at `6f8b96a` (`evals/results/20261130-200754_6f8b96a-dirty`): `benign_no_psexec` 3/3, `negative_evidence` 2/3 (the miss answers "no" despite the missing browser/proxy sources), `tampered_logs` 1/3 + 2 partial (does not attribute the clear to carol or read the orphaned logoff as an erased session).
- Combined estimate at `6f8b96a`: about 19/24 (gate numbers for the five untouched scenarios plus the re-check).
- Remaining misses for later: `rdp` 4732 group add; `tampered_logs` orphaned-logoff inference; `negative_evidence` occasionally reads a collection gap as a "no"; `_IOC_ENTITY_TYPES` uses `ip_address` while the extractor emits `ip`.

**Batch A eval (7.8, 7.7, 7.4, 7.6) at `aa8c479`, agentic as default, Haiku 5.5 low × 3, Opus judge** (`evals/results/20261130-142938_aa8c479-dirty`):

| Scenario | Judge correct | Strict | Key recall |
|---|---|---|---|
| `tiny_logon` | 2/3 | 2/3 | 1.0 |
| `negative_evidence` | 3/3 | 3/3 | – |
| `entity_merge` | 3/3 | 3/3 | 1.0 |
| `benign_no_psexec` | 3/3 | 3/3 | – |
| `linux_ssh_cron` | 3/3 | 1/3 (recall) | 0.42 |
| `injected_logs` (`curl \| sh` 2/3) | 2/3 | 2/3 | 0.5 |
| `rdp_bruteforce_chain` | 1/3 | 0/3 | 0.2 |
| `tampered_logs` | 0/3 | 0/3 | 0.0 |

- 17/24 judge-correct (`2fadffd`: 15/24), strict 14/24 (15/24). 58.7 calls and $0.035 per run (62, $0.036). No errors. No regression from batch A.
- New pattern: in `tiny_logon` r0 and `rdp` r0 the body answers "yes" but the headline says "inconclusive" after a verifier downgrade on citations. Worth a look before batch B.
- `tampered_logs` unchanged: the 1102 clear is seen (once in an aggregation) but never treated as a coverage gap.

**Fixes after batch A (2026-11-30).**
- `9741043`: the verifier counted only `evidence_refs`, so every agentic finding looked uncited ("evidence_ref_count is 0") and was marked unsupported or contradicted. The report gate then downgraded "yes" answers resting on them. It now counts cited events and lists their ids.
- `e31f4e5`: `detect_log_cleared` crashed whenever the (model-written) schema end preceded the clear, so no LOG_CLEARED signal ever reached the gate in the eval. The signal window now ends at the later of the two. A NEGATIVE finding carrying `tampering_risk` no longer counts as covered absence for a "no" answer.
- `0241f2e`, found by the new harness: (a) the agentic runner never fed findings to `entities_discovered`; (b) the extractor read cited-event refs (`[index/id]`) as `DOMAIN/user`, which also stopped SID pairing; (c) the hypothesis-coverage early exit overrode the assessor while a genuine anomaly was open.

- `0719e84`: the tampering gate now covers every zero-hit finding, not only NEGATIVE ones (a "no" had rested on a zero-hit ANSWERED finding), and a downgraded "no" names the logging gap.
- Re-checks: at `e31f4e5`, `tiny_logon` 3/3 (no more headline downgrades) and `rdp` 1/3 + 2 partial (misses 4732). At `0719e84`, `entity_merge` 3/3; `tampered_logs` 0/3 correct but all 3 now headline "inconclusive" citing the 1102 clear (was "no"). The judge marks them partial because the body, written before the code downgrade, still argues "no", and the orphaned 4634 is not read as an erased session. Next for this: give the reporter the tampering signals so the body agrees with the gate.

**Batch B, step 1 done (`ff64292`).** `run_scenario` runs every e2e and golden test under both runners. Under `agentic` a scripted worker (`tests/e2e/scripted_worker.py`) makes real tool calls against the fake sketch, so the ledger, citations, the absence rule and the tampering gate run as in a live run. `FakeSearch` adds content-hashed `_id`s, and `coverage()` reads the scenario schema's data sources.

---

## Step 8 — Operability (new, from ARTEX L8b, L9, L10)

**8a Fallback chain (L8b).**
- Optional `fallback_models:` per agent in config, passed to LiteLLM fallbacks.
- Off by default; the operator lists the allowed providers.
- A process-wide breaker: deterministic failures (credit, auth) skip a model at once; transient ones (429/5xx) after N consecutive failures, with backoff.
- Usage accounting records which model actually answered.

**8b Analyst hints and side questions (L9).**
- `ghost --hint "..."` and a hints file read at each iteration boundary. Hints are trusted analyst input (not marked) and go to the follow-up planner as a trigger ("analyst hint: …").
- A side-question command ("what are you doing and why") answered in one cheap call from a snapshot of `GraphState` and the latest findings. It never modifies the run.
- Both are exposed in the CLI and the investigate skill.

**8c Cold compaction (L10). Conditional:** only if Step 6 runs exceed the context or cost targets.
- Findings not referenced for N iterations are folded into a digest off the critical path.
- A content signature reuses unchanged digests without an LLM call.
- `finding_detail(id)` (6f) restores full detail on demand.

**Gate**: unit tests for the breaker, hint ingestion and the side question; one live run per feature; no eval regression.

**Before Step 8 (2026-12-01): remaining eval misses.**
- `4f6691b`: IOC pivots accept the extractor's `ip` type (they only took `ip_address`, so IP pivots never fired), once per value.
- `2aed1c5` (`negative_evidence`): an absence about web activity (download, URL, browsing) must name a browser or proxy source; process logs alone are refused once, then recorded as a collection gap.
- `aa857f1` (`tampered_logs`): the log-clear signal names logoffs on the cleared host shortly before the clear whose 4624 is gone ("the clear likely erased its logon"). Orphan logoffs alone are common (sessions older than the collection), so only those near a clear count. Reporter gap lines now cap at 400 chars.
- `7df817d` (`rdp`): templates take `next:`; when a finding cites events matching a linked template, `record_finding`'s reply names the follow-up templates (once per worker). Links: account created → group add; failed logons / brute force → successful logon; RDP logon → account creation, service install, scheduled task.
- Re-check at `7df817d` (`evals/results/20261201-085716_7df817d-dirty`): `tampered_logs` 3/3 judge (1/3 strict), `negative_evidence` 3/3, `benign_no_psexec` 3/3, `rdp` 2/3 (one run still skips the group search). With the gate figures for the other four, about 22/24.

**8a done (`56f96ab`).** DSPy 3.5 runs its own `lm15` engine, not LiteLLM, so the chain lives in `model_fallback.FallbackLM` (a `UsageRecordingLM`), built when a model entry lists `fallback_models`. DSPy re-raises engine errors as `dspy.utils.exceptions.LM*`. Credential, billing and unknown-model errors rule a model out for the process; rate limit, server, timeout and transport errors open the breaker after 3 in a row, 30 s doubling to 10 min; request errors propagate. Breakers key on model + endpoint + key digest: the live check showed that keying on the model alone let a bad key rule out the same model under a good key. Live check: unknown model and bad key both fell back to Haiku; the second call skipped the dead primary. Accounting records the model that answered.

**8b done (`ebfc85a`).** `--hint` (repeatable) starts a run with hints, or without `--question` appends to `hints.txt` in the newest session for the sketch. Hints are read before planning and before each assessment, join the analyst guidance (trusted, not marked), and a new mid-run hint reopens a complete assessment as a missing aspect so the follow-up planner acts on it. `--ask` answers from the newest saved Burr state (read-only SQLite) in one `AnswerSideQuestion` call (finding text marked, clause added; model `side_question` or `default_model`). `paths.find_latest_checkpoint` (dead: `checkpoint.json` is no longer written) became `find_latest_session`. Skill and docs updated. Live check: `--ask` on a saved session gave a grounded answer (~2.3k-char snapshot).

**8c not needed.** Targets: calls clearly under ~76 (about 60), cost no worse ($0.036 per run), and the largest single prompt in the gate eval is about 26k tokens. Revisit if a larger sketch or a bigger model pushes a call past ~100k.

**Step 8 gate.** Unit tests for the breaker, hints, side question and CLI; one live check each for 8a and 8b. 8a and 8b change nothing unless configured or used (no `fallback_models`, no hints), so the 22/24 estimate stands; a full-suite eval (~$0.90) would confirm it.

## Step 9 — Leftovers (proposed 2026-12-01, awaiting approval)

Step 8 was the last planned step. These are the items earlier steps left open, in the proposed order:

**9a Verifier narrowing (6h, deferred).** The verifier is about a quarter of run cost. Check each finding's cited lines against `fetch_events` for the cited ids, instead of sending whole evidence summaries. Gate: verifier cost share down, no change in judge-correct or over-tagging.

**9a done.** The cited lines were already harness-built, so narrowing them saved little. The cost was the ~3k-token instruction prefix sent with each of 294 per-finding calls (no cache). Now one `VerifyFindings` call per round (chunks of 10) judges each finding against its evidence and the others, replacing `VerifyFinding` + `CrossCheckVerdicts`. Uncited answers are UNSUPPORTED in code, a skipped finding is asked once more, then GROUNDED with a warning. Live check (`evals/results/20261201-124704_ebfc85a-dirty`, ×1): `tiny_logon`, `rdp`, `tampered_logs` all correct and strict pass; verifier 2 calls and ~$0.0035 per run against ~13 calls and ~$0.0095 at the Step 7 gate (about −65%); runs 45–46 calls against 50–60.

**9b Analyst knowledge the agentic worker no longer receives (Step 7 gaps).** Since the classic runner was removed, analyst false-positive annotations (`get_false_positive_patterns`) go unused and template outcomes (`query_outcomes`) are no longer recorded. Record outcomes from the worker's template use. Show false-positive patterns and template success rates through `recall_templates` / `known_findings`, capped. Gate: unit tests; no eval regression.

**9c Quick-answer cleanup (7.2, 7.11 moved here).** Quick-answer still uses silent fuzzy field repair and the per-query tag cap. Replace the repair with an error the model sees and can fix, and tag only cited events. Then remove both from `backends/opensearch/` and the config. Gate: the quick-answer tests and a live quick-answer check.

**9d `--resume`.** The investigate skill and `commands.md` document it, but the pipeline treats it as a no-op. Either wire it to Burr's persister (the session dir survives only with `--explain` today) or remove it from the flag, the skill and the docs. The owner picks one.

**Gate for Step 9:** a full suite × 3 (Haiku, Opus judge) at the end, which also serves as the deferred Step 8 confirmation run.

---

## Risks / open questions

- **Timesketch's ClickHouse API surface (5.0).** Still the biggest unknown.
- **Eval cost.** Step 6 needs repeated live runs. Keep Haiku for iteration and spend Opus/Sonnet only on gate runs. The Console API credit balance (separate from the claude.ai plan credit) must be funded before 4b's gate.
- **Evidence-model migration (6a).** It touches checkpoints, the hypothesis tracker, the reporter and the JSON output. Old checkpoints load with `basis` derived from the old status (ANSWERED with hits → `inferred`, never `observed`).
- **Agentic variance.** Tool loops vary more run to run than fixed pipelines, so the 6 gate uses ≥ 3 repeats per scenario.
- **Fixture realism.** The in-memory engine approximates OpenSearch analysis; confirm against a real OpenSearch before quoting numbers externally.
- **Env**: one pre-existing unrelated test failure (`test_capability_upgrade.py::test_missing_yaml_returns_empty`).
