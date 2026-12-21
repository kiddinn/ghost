# Investigation Loop

> **Scope:** the loop below describes `RequestType.INVESTIGATION` only.
> `RequestType.QUICK_ANSWER` runs a separate single-shot flow
> (`agents/quick_answer.py`) that bypasses this loop entirely —
> cache recall → one crafted query → one synthesis call, with a
> hard budget of 2 LLM calls and 1 query. The classifier picks
> between the two; `--quick`/`--full` flags override.

1. **SchemaExplorerAgent** (`nodes.discover_schema`) — one batched aggregation call; `SchemaSummary` includes `data_coverage_summary` (forensic-artifact mapping via `_DATA_TYPE_MAP` in `forensic_knowledge.py`). Result cached for the session.
2. **Anti-Forensics Scanner** (`nodes.scan_anti_forensics`) — one-shot deterministic scan for log clears, logging interruptions, temporal cliffs, parser errors, and timestamp anomalies before any worker runs.
3. **Lead Investigator Planner Loop** (`agentic/planner.py:run_planner_investigation`) — a native multi-tool-calling loop (`llm_runtime.run_tool_loop`) with prompt-caching breakpoints and five tools (`PlannerToolbox`):
   - `dispatch_workers(sub_questions)` — accepts 1–4 independent sub-questions per batch (each with a falsifiable `hypothesis` and optional `derived_from` finding IDs). Runs up to `worker_max_parallel` (default 4) `AgenticSubQuestionRunner.execute()` workers concurrently in a `ThreadPoolExecutor`, then folds their outcomes into `GraphState` in deterministic order via `commit()`.
   - `check_coverage(data_types)` — checks which log sources exist in the sketch before dispatching absence sub-questions.
   - `read_findings(finding_ids)` — reads full evidence details and attempted queries for earlier findings (`F1`, `F2`, ...).
   - `ask_analyst(question, options)` — optional interactive HITL tool (when `human_query_fn` is wired via `--hitl`).
   - `finish(conclusion, confidence, missing_aspects)` — marks the investigation complete once at least one worker batch has run (or when the sketch is empty).
4. **Parallel Sub-Question Workers** (`agentic/worker.py:AgenticSubQuestionRunner`) — each worker runs a native multi-tool-calling loop (`llm_runtime.run_tool_loop`, supporting multiple parallel tool calls per turn) over `agentic/toolbox.py:WorkerToolbox`:
   - Tools: `search`, `aggregate`, `field_stats`, `fetch_events`, `coverage`, `recall_templates`, `prior_queries`, `note_lead`, `record_finding`. Raw events stay inside the backend; the worker sees capped, `untrusted.mark()`ed rows with `[collection/event_id]` refs.
   - Caps per sub-question: turns (`worker_max_turns`), queries (`worker_max_queries`), and tokens (`worker_max_tokens`).
   - `record_finding` enforces evidence rules in code: `observed` requires cited events verified in `RefLedger`; an absence claim must name `absent_data_types` verified via `coverage()`, and any uncollected source becomes `INSUFFICIENT_DATA`.
   - If a worker stops without recording a finding after seeing events, one bounded `SettleSubQuestion` structured call states what was established and runs through `record_finding`.
   - `commit()` applies the tampering gate (`anti_forensics.apply_tampering_gate`), updates `identity_map` / `entities_discovered`, records queries, and immediately runs **per-sub-question hypothesis resolution** (`hypothesis_tracker.resolve_hypothesis()`): deterministic mapping (`finding_status_to_outcome`) handles unambiguous cases (`INSUFFICIENT_DATA`/`UNANSWERED` → `INCONCLUSIVE`, `NEGATIVE` → `DISPROVED`, high-confidence `ANSWERED`/`PARTIAL` → `PROVED`), with mid-confidence cases falling through to one `EvaluateHypothesis` structured call.
5. **Mandatory Exit Gate 1 — VerifierAgent** (`nodes.verify_findings`, `nodes.remediate_flagged`, `nodes.apply_verification_demotions`) — judges every finding in batched `VerifyFindings` calls (chunks of 10) against its cited evidence and other findings. Each verdict is `GROUNDED` / `UNSUPPORTED` / `CONTRADICTED`. Non-grounded verdicts trigger up to `config.verifier.max_remediation_rounds` reruns (default 1, hard cap 2) with the verifier's `remediation_directive`; anything still unresolved is demoted to `FindingStatus.UNANSWERED` with confidence capped at 0.3 (`UNSUPPORTED`) or 0.1 (`CONTRADICTED`).
6. **Mandatory Exit Gate 2 — ReporterAgent** (`nodes.compile_report`) — renders a fixed three-section Markdown body deterministically (`render_three_section_markdown` in `agents/reporter.py`):
   - **`## Overview`** — original question, executive summary, overall confidence, and the findings the answer rests on.
   - **`## Investigation`** — one block per hypothesis with sub-question, hypothesis statement, outcome badge (`PROVED`/`DISPROVED`/`INCONCLUSIVE`/`OPEN`), confidence, rationale, and inline verifier verdict (`[GROUNDED]`/`[UNSUPPORTED]`/`[CONTRADICTED]`).
   - **`## Details`** — per-hypothesis finding status, evidence summary, attempted queries, data gaps, tampering caveat, and evidence links; trailed by `### Actors & Assets` / `### Conflicting Evidence` / `### Evidence Reliability` when present.
   - `CompileReport` writes `executive_summary`, `recommendations`, `unanswered_aspects`, `answer` (`yes`/`no`/`inconclusive`), `answer_confidence`, and `answer_citations`. `enforce_answer_citations` checks citations in code and downgrades uncited or verifier-rejected answers to `inconclusive` (confidence capped at 0.5). Only cited events of grounded, observed findings are tagged in Timesketch (`tag_cited_evidence`).
7. **Mandatory Exit Gate 3 — Post-Investigation Learning & Packaging** (`nodes.record_post_investigation`, `nodes.package_result`) — records grounded cross-case learnings into `MemoryAgent` (when `--learn` is enabled) and packages the `InvestigationResult`.
