# Configuration, Persistent Data, and Programmatic API

## Configuration

The YAML config (`investigator_config.yaml`) controls:
- LLM provider and model (`openai`, `anthropic`, `google`, `ollama`, `openai_compatible`)
- Per-agent model overrides under `agent_models:`
- Optional `fallback_models:` on any model entry (see below)
- Timesketch server (`timesketch:` section, below)
- Investigation tuning via `InvestigationConfig` fields:

| Field | Default | Description |
|---|---|---|
| `max_iterations` | 8 | Maximum investigation iterations |
| `max_total_queries` | 80 | Hard cap on queries across the investigation |
| `max_total_tokens` | 0 (off) | Stop the loop and report once LLM input+output tokens reach this |
| `max_cost_usd` | 0 (off) | Stop the loop and report once estimated LLM cost reaches this |
| `max_tagged_events_per_query` | 20 | Above this many hits a query's events are not tagged as evidence; the view link is still recorded (0 = no cap) |
| `sample_size` | 10 | Sample rows for LLM summarisation |
| `max_sub_questions` | 6 | Sub-questions per decomposition |
| `max_followup_questions` | 3 | Follow-ups per iteration |
| `completeness_confidence_threshold` | 0.7 | Confidence for early exit |
| `min_evidence_length_for_context` | 80 | Min chars for evidence context |
| `schema_top_values` | 10 | Top values per schema field |
| `schema_max_fields` | 50 | Max fields in schema summary |
| `hitl_timeout_seconds` | 120 | HITL prompt timeout |
| `skip_keyword_overlap` | 0.5 | Jaccard threshold to skip duplicate sub-questions |
| `dedup_threshold_high` | 0.6 | Keyword Jaccard at or above which an entity-less follow-up is dropped |
| `fast_path_threshold` | 100 | Event count below which fast-path processing is used |
| `max_findings_for_llm` | 24 | Max findings passed to LLM for report/correlation |
| `max_entities_for_followup` | 25 | Entity cap for follow-up generation |
| `event_batch_size` | 500 | Batch size for Timesketch API event retrieval |
| `results_limit` | 10,000 | Hard cap on total results per query |
| `search_depth` | 4 | Max search depth for Timesketch queries |
| `api_retry_backoff_base` | 1.0 | Base seconds for exponential backoff on API retries |
| `api_max_retries` | 3 | Max retry attempts for Timesketch API calls |
| `worker_max_parallel` | 4 | Concurrent sub-question workers per batch (1 = sequential) |
| `worker_max_turns` | 12 | Max tool-calling turns per worker |
| `worker_max_queries` | 10 | Max searches/aggregations per worker |
| `worker_max_tokens` | 150,000 | Max LLM tokens per worker |
| `worker_rows_per_search` | 15 | Sample rows returned per worker search |

## Timesketch server (`timesketch:`)

Ghost targets the rewritten Timesketch server (FastAPI + ClickHouse, queried in TSQ) through its REST API (`/api/v1`).

```yaml
timesketch:
  server_url: https://timesketch.example.com
  ui_url: https://timesketch.example.com   # only if the web UI is elsewhere
  verify_tls: true                         # false, or a path to a CA bundle
```

| Setting | Precedence | Notes |
|---|---|---|
| Server URL | `--server` > `TIMESKETCH_SERVER_URL` > `timesketch.server_url` | Required. |
| API key | `TIMESKETCH_API_KEY` only | Create it in the Timesketch UI. A `timesketch.api_key` in the YAML is refused so keys stay out of shared config files. |
| UI URL | `timesketch.ui_url` | Base for evidence links (`/sketch/<id>/events?q=...`); defaults to the server URL. |

The client sends the key as `Authorization: Bearer <token>` (for `tak_` API keys and API JWTs). For backwards compatibility with older Timesketch and Timeclick servers, non-`tak_` keys also send `x-timesketch-refresh-token` and `x-timeclick-refresh-token` and fall back to `/auth/refresh` and `/api/v1/auth/refresh` on a 401 (setting `x-timesketch-access-token` and `x-timeclick-access-token`).

### Model fallback (`fallback_models:`)

Off unless listed. Any model entry (`default_model` or an agent
override) can name `fallback_models:`, a list of model entries tried in
order when its provider fails. Only providers the operator lists are
ever used. `model_fallback.FallbackLM` wraps the primary, and a
process-wide circuit breaker is keyed by model, endpoint and credential
(a bad key does not rule out the same model under another key):

- Credential, billing and unknown-model errors take a model out for
  the rest of the process.
- Rate limits, server errors, timeouts and transport errors open the
  breaker after 3 consecutive failures, for 30 s doubling to 10 min.
  A success closes it. When every breaker is open, the first model
  not ruled out gets one probe call.
- Request errors (bad input, context too long) propagate: another
  model would not fix them.

Each call is recorded under the model that answered, so usage and cost
accounting show fallback use.

## Persistent Data

Platform-aware base dir (macOS: `~/Library/Application Support/ghost-investigator/`):
- `forensic_memory.db` — cross-case forensic patterns + query outcome tracking (`query_outcomes`), decomposition patterns (`decomposition_outcomes`), query rewrites (`query_rewrites`), analyst annotations (`finding_annotations`), data source effectiveness (`data_source_effectiveness`), investigation profiles (`investigation_profiles`)
- `sketch_context/sketch_<id>.db` — per-sketch case knowledge (90-day TTL); `<id>` is the sketch's public id
- `last_jobs/<sketch_id>.json` — summary of the sketch's last investigation (question, completeness, confidence, iterations, findings)
- `windows_events.db` — Windows Security + Sysmon Event IDs with MITRE technique mapping (built via `scripts/build_windows_event_db.py`)
- `macos_artifacts.db` — macOS forensic artefact reference (built via `scripts/build_platform_artifact_dbs.py`)
- `linux_artifacts.db` — Linux forensic artefact reference (built via `scripts/build_platform_artifact_dbs.py`)
- `cache/session_TIMESTAMP_SKETCHID/` — query results (session-scoped, auto-deleted)

Checkpoint files are versioned (`schema_version` field). Old v1 checkpoints are auto-migrated to v2 on load via `InvestigationState._migrate()`.

A `forensic_memory.db` from before the TSQ port (column `opensearch_query`) is migrated on first open: the column becomes `query` and learned Lucene queries are translated to TSQ once (untranslatable ones are emptied). Drop-in artifact YAML with `opensearch_query:` is translated as it loads.

### Overriding persistence paths

Three paths above can be redirected via the YAML `persistence:` block, useful for per-case isolation, service-mode tenants, or test runs that need their own scratch directory:

```yaml
persistence:
  memory_db_path: /var/lib/ghost/case42/memory.db
  sketch_context_db_path: /var/lib/ghost/case42/sketches/
  session_cache_path: /var/lib/ghost/case42/cache/
```

Resolution precedence is **config > env > default**, applied per path:

| Path | Env var | Default |
|---|---|---|
| `memory_db_path` | `FORENSIC_MEMORY_DB` | `<data_dir>/forensic_memory.db` |
| `sketch_context_db_path` | `SKETCH_CONTEXT_DB_DIR` | `<data_dir>/sketch_context/` |
| `session_cache_path` | — | `<data_dir>/cache/` |

A YAML value always wins over the corresponding env var. Omitting a key (or supplying an empty string) leaves the env-var fallback in place; omitting both falls back to the platform default.

## Verifier

`VerifierConfig` controls the post-investigation verification pass:

```yaml
verifier:
  enabled: true              # Skip verification entirely when false
  max_remediation_rounds: 1  # 0 disables remediation, hard cap is 2
  hitl_on_failure: true      # Consult analyst on budget exhaustion (no-op without --hitl)
```

| Field | Default | Description |
|---|---|---|
| `enabled` | `true` | Master toggle. When `false`, the orchestrator skips verify+remediate+demote and goes straight to the reporter. |
| `max_remediation_rounds` | `1` | Number of remediation rounds after the unconditional round 0. `0` disables remediation but still verifies. Validated at YAML load; values outside `[0, 2]` raise. |
| `hitl_on_failure` | `true` | Gates the `post_verification` HITL hook independently of the global `--hitl` flag — useful for service mode that has a callback wired but should not block on this decision. |

Confidence caps applied during demotion (`0.3` for UNSUPPORTED, `0.1` for CONTRADICTED) are intentionally not exposed; they're coupled to the 0.4 threshold in `finding_tier()` and changing them without changing the tier function would silently break the inconclusive-tier routing.

## OpenRelik (`openrelik:`)

OpenRelik integration (Steps 10b/10c/11) is opt-in. See
[openrelik.md](openrelik.md) for prerequisites, HITL gates, and the
`cli_spec` future-proofing pattern.

| Field | Default | Description |
|---|---|---|
| `enabled` | `false` | Master toggle. CLI flag `--enable-openrelik` overrides to `true`. |
| `cli_path` | `null` | Override binary location. Defaults to `/opt/homebrew/bin/openrelik`; pass an absolute path on Linux installs. |
| `server_url` | `null` | Pin to a specific OpenRelik server. When set, auth check requires the active CLI server to match (catches "CLI got pointed at a different server" silently). |
| `api_token_env_var` | `null` | Forward this env var to the CLI subprocess. The CLI reads its own auth file by default; this is for headless CI scenarios. |
| `max_polls` | `3` | 10b poll-budget ceiling per job before forcing TIMED_OUT. |
| `poll_interval_s` | `60` | Seconds between polls in the 10b loop. |
| `max_gather_minutes` | `15` | Absolute timeout per synchronous worker call (10b collection submissions). |
| `inline_timeout_s` | `60` | 10c cheap/medium inline-dispatch timeout. |
| `gate_inline` | `false` | Set true to HITL every cheap/medium inline call (default skips HITL for inline). |
| `deferred_final_pass_timeout_s` | `300` | 10c HITL #5a default-cancel timeout when iteration cap hits with deferred analyses outstanding. |

## Programmatic API

```python
from ghost_investigator.service import InvestigationService

service = InvestigationService(config_path='my_config.yaml')
# sketch = backends.timesketch.connect('AB12CD34EF')  # server/key from env
result  = service.run_once(sketch, "Were there lateral movement events?")
result2 = service.run_followup(sketch, "Which accounts?", previous_result=result)
```

For continuous job processing, subclass `BaseJobSource` (from `service.py`) and call `service.run_service(my_source)`.

`service.run_request()` returns `InvestigationResult | ActionResult | QuickAnswerResult`; downstream code branches on `result.kind` (`'investigation'`, `'action'`, or `'quick_answer'`) — the same discriminator the Claude Code skill uses.

## Path Routing Flags

| Flag | Effect |
| --- | --- |
| `--quick` / `--no-quick` | Force the quick-answer path (≤2 LLM calls, ≤1 query). Mutually exclusive with `--full`. |
| `--full` / `--no-full` | Force the full investigation, bypassing the classifier. |
| `--save` / `--no-save` | Override persistence. Default: full path saves, quick path is ephemeral. |

In interactive mode, prefix a single prompt with `?` as a per-question shorthand for `--quick`.

## LLM usage accounting

Every LLM call is counted (input, cached, reasoning and output
tokens, estimated cost when reported, latency) and tagged with the
node/phase and signature (`usage.py`). The totals live on
`GraphState.usage` and appear in checkpoints, in audit records, in the
JSON report (`usage`, with `by_node`, `by_signature` and `by_model`),
and in the final `LLM usage:` log line. `unpriced_calls` counts calls
whose provider response did not include a cost estimate.
