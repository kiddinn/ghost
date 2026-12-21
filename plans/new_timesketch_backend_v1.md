# Port Ghost to the rewritten Timesketch (ClickHouse + TSQ) — v1

Status (2026-12-20): stages 1-6 done on `clickhouse-backend`, tested
against a fake of the REST API only. Next: a live run against a real
server, and an LLM eval run on the TSQ eval engine.

Branch: `clickhouse-backend`. Upstream pinned at
`github.com/timesketch/timesketch@f85e7f7` (2026-12-20). Upstream is changing
daily; re-check the API before each stage.

## Decisions (user, 2026-12-20)

- **New Timesketch only.** Drop the OpenSearch backend and the
  `timesketch_api_client` dependency; no dual support.
- **Write-backs target the event-annotations API** being added upstream
  (`dev/artifacts/features/event-annotations/`, issue timesketch/timesketch#35).
- **Test against a fake of the new REST API.** No Docker on the dev machine;
  live checks come later.

## Upstream facts that drive the design

API (`/api/v1`, auth header `x-timesketch-refresh-token: <api key>`; on 401
the session GETs `/auth/refresh` and sends `x-timesketch-access-token`):

| Need | Endpoint |
| --- | --- |
| list / get sketch | `GET /sketches/`, `GET /sketches/{sketch_id}/` |
| timelines | `GET /sketches/{sketch_id}/timelines/` |
| search | `GET /sketches/{id}/events/?q=&language=&columns=&order=&limit=&cursor=&with_total=` |
| exact count | `GET /sketches/{id}/events/count?q=` (no pipes) |
| field names | `GET /sketches/{id}/events/fields` |
| one event, all attributes | `GET /sketches/{id}/events/{timeline_id}/{event_id}` |
| query languages + help | `GET /query/languages` |

- IDs: `sketch_id` is a 10-char Crockford Base32 `public_id` (a **string**,
  not an int). Timeline/user/tag ids are 22-char Base57 ShortIDs. `event_id`
  is a UUID. Event identity = `(timeline_id, event_id)` → `EventRef(collection=timeline_id, event_id=event_id)`.
- Search page: `limit` ≤ 500 (default 100), keyset `cursor`/`next_cursor`.
  `total` only with `with_total=true`, capped at 10,000 (`total_capped`).
- Each event returns `event_id, timeline_id, timestamp, message,
  timestamp_raw, fields{}`; `fields` holds only requested `columns`
  (max 8 extra). For more fields use a `| fields a, b, ...` pipe.
- Pipes (`| ...`) disable cursors and cap at 1,000 rows. Response carries
  `pipeline{kind: events|table, columns[{name,type}], rows[[...]], truncated}`.
- No time-window parameter: put `after:<iso>` (inclusive) / `before:<iso>`
  (exclusive) in the query.
- 400 errors: `detail{message, span}` — span is the character range of a
  syntax error; feed it back to the query writer.

TSQ vs Lucene — **silent-breakage differences**:

- `field:value` is an exact **full-field** match (case-insensitive by default).
  Lucene `message:mimikatz` → TSQ `message:*mimikatz*`. Bare words are
  substring matches.
- `field:="X"` exact whole-token / case-sensitive; `/re2/i` regex;
  `field:*` exists; `[a TO b]` / `{a TO b}` ranges; `!=`, `>=` comparisons;
  `NOT`/`-`/`!` negation.
- Aggregation is native: `| count by f`, `| top N f`, `| stats count(),
  distinct(f), min(), max(), values(f) by g`, `| count by bucket(timestamp, 1h)`,
  plus `near`, `sequence`, `gaps`, `dedup`, `let`, parsers (`parse_url`,
  `parse_cmdline`, ...).

Annotations (per spec, not yet merged at f85e7f7):

- `POST/DELETE .../events/{timeline_id}/{event_id}/tags[/{tag:path}]`, body
  `{tag, by_agent: true}`; idempotent; one call per event (no bulk yet).
- `GET/POST .../events/{tl}/{ev}/comments`, body `{body, by_agent: true}`.
- **Stars reject agents (403)** → Ghost's "crucial" marking becomes a tag.
- Search/detail responses gain `starred`, `tags[]`, `comment_count`.
- TSQ gains `tag:x`, `has:tag`, `has:comment`, `is:starred`, `by:agent`.
- Out of scope upstream: saved searches, stories, sketch attributes, bulk.
  Ghost replaces saved views with a UI deep link (`?q=` on the events page)
  and keeps stories/attributes in its own report.

Verified against upstream's own parser/compiler (stage 2):

- An **unquoted** field name the sketch lacks silently becomes free text
  for the literal `name:value` (`event_identifier:4624` →
  `LIKE '%event\_identifier:4624%'`). **Quoted** names (`"f":v`) are always
  fields. Ghost's compiler quotes every field name.
- `message:*a b*` parses but means `message:*a AND b*`. Substrings with
  spaces/quotes/wildcards compile to `"f":/re2/i` (only `/` needs `\/`).
- Equality on text values is case-insensitive whether or not the name is
  quoted; `"f":="X"` is the case-sensitive form.
- Output columns: `| top N f` → `[f, count]`; `count by bucket(timestamp,
  1h) as bucket` → `[bucket, count]`; `stats agg as name` → `[name]`.
  `| near` keeps `kind: events`; other stages return tables.
- `columns=data_type` works on the paged search (it is a real column).
- Upstream server needs Python >= 3.14 (deferred annotations).
  `tests/test_tsq_upstream.py` re-runs every compiled/backend/reference
  query through upstream's parser when `GHOST_TSQ_SERVER` (path to
  `timesketch/server`) and `GHOST_TSQ_PYTHON` (a 3.14 venv with pydantic,
  clickhouse-connect, sqlalchemy, fastapi) are set. Run it after every
  upstream bump.

Stage 3 notes:

- `backends/timesketch/from_lucene.py` translates Lucene with the old
  semantics: on text fields a term meant "contains" (token match), so
  `username:SYSTEM` becomes `"username":*SYSTEM*`; keyword fields
  (`data_type`, `event_identifier`, `tag`, ...) stay exact.
- The knowledge base (`data/`) is TSQ now; key `opensearch_query` is
  renamed `query` (YAML, `ForensicMemoryEntry`, SQLite). Existing
  `forensic_memory.db` files are migrated on open: column renamed,
  learned rows translated once (untranslatable ones emptied).
- The old ForensicArtifacts importer wrote `key_path:*Two Words*`, which
  Lucene read as `*Two AND Words*` (23 entries). The importer now builds
  `FilterExpr`s, and the committed YAML equals a re-run at the pinned
  upstream commit.
- LLM output goes through `hygiene.sanitize` (Lucene habits: bare terms
  on free-text fields, `*two words*`, `||`, `_exists_`, fuzzy/boost,
  unquoted field names) and `hygiene.repair_spec` (structure, balance,
  unknown fields fuzzy-fixed or dropped).

Stage 4 notes:

- Connect with `backends.timesketch.connect(sketch_id, server, key)`,
  which returns a `Sketch` (public id, name, client); `make_tools`
  builds a `TimesketchBackend` from it and activates the TSQ dialect.
  Legacy `timesketch_api_client` sketches still route to OpenSearch
  until stage 5. `registry.DEFAULT_BACKEND` is `timesketch`.
- CLI: `--sketch-id` is the 10-character public id (integers are
  rejected with a hint); `--server` (alias `--host`), else
  `TIMESKETCH_SERVER_URL`, else `timesketch.server_url`. The API key
  comes only from `TIMESKETCH_API_KEY`; `timesketch.api_key` in the
  YAML is refused so keys stay out of shared config files.
  `--username/--password` and `~/.timesketchrc` are gone.
- `sketch_id` is text everywhere (`SketchId` coerces old int state);
  `openrelik.folders` keys are sketch ids as text.
- The run summary (`investigator_last_job`) is written to
  `<data dir>/last_jobs/<sketch_id>.json`.
- `--report story` (the default) prints the markdown report when the
  server has no stories.
- `compile_tsq` renders `tag`/`label` filters with the `tag:` keyword
  (`"tag":` would be an attribute); `__ts_star` becomes `is:starred`.
- Anti-forensics' private-browsing detector used an exact match on
  `message`; it is a substring match now (an exact match never hits
  on TSQ).
- CraftQuery's prompt no longer teaches Lucene; the syntax comes from
  the active dialect's `reference()`.
- Tests: an autouse fixture resets the active dialect per test; the
  `lucene_dialect` fixture pins OpenSearch-era tests until stage 5.

Stage 5 notes:

- Deleted: `backends/opensearch/` (incl. the legacy QuerySpec DSL
  upgrade; old `query_dsl` keys are now ignored), the Lucene reference
  prompt, `timesketch-api-client` from `setup.py`/`requirements.txt`,
  `scripts/convert_templates_to_filters.py`, and the eval engine's
  Lucene/DSL evaluators. `luqum` stays for `from_lucene` (one-time
  migration of pre-TSQ memory databases and drop-ins).
- `make_tools(config, sketch)` calls `sketch.backend()`; anything with
  that method works (tests, evals).
- The fake server moved to `evals/engine/server.py` (tests re-export it
  from `tests/timesketch_fake.py`). `evaluate=True` runs queries through
  `evals/engine/tsq.py`, an in-memory TSQ engine (search semantics plus
  the pipe stages Ghost emits), and logs every query. It is the only
  eval target (`--backend timesketch`).
- The backend contract suite runs the real `TimesketchBackend` over the
  evaluating fake, alongside the JSON-filter in-memory backend.
- e2e/golden tests use `FakeSketch.backend()` -> a router-backed TSQ
  backend; the router ignores quotes so `field:value` keys still match.
- The upstream TSQ check also covers every shipped `filter:` template.

## Ghost coupling found (pre-port)

- `backends/base.py` already defines `SearchBackend`/`QueryDialect`
  (designed for this move), but only the agentic runner uses it
  (`pipeline.py:1109` hardcodes `'opensearch'`).
- The main graph uses the OpenSearch facade `TimesketchTools` directly:
  ~17 call sites in 10 files (`agents/action_agent.py`, `agents/quick_answer.py`,
  `agents/schema_explorer.py`, `cli/formatters/{base,event_fetch,story}.py`,
  `graph/{nodes,data_sufficiency,iteration}.py`, `ioc_pivots.py`,
  `pipeline.py`, `time_window.py`), several via private `_executor`/`_mutator`.
- `execute_search_raw` callers consume raw OpenSearch hits (`_id/_index/_source`).
- ~500 raw Lucene strings in `data/` (`opensearch_query:` etc.); structured
  `{field, value}` templates compile via `FilterExpr` and are fine.
- Tests: most of the 41 coupled files only stub the `timesketch_api_client`
  module (`tests/conftest.py` bootstrap); the real coupling is the
  `TimesketchTools` fixture and `evals/engine/sketch.py`.

## Stages

1. **Generic `SketchTools` over `SearchBackend`** — move the backend-neutral
   logic out of `backends/opensearch/ts/` (QuerySpec dispatch, in-run dedup,
   disk cache + manifest, time-window parsing, `PendingEvidence`/`EvidenceRef`,
   per-query tag cap, crucial tagging) into one class used by every call site.
   Events become `(EventRef, fields)` pairs. Extend the protocol with
   `untag_events`, `comment_events`, `link_for(query)`, `save_story`,
   `save_attribute`, and an `annotations` capability. Validate with the existing
   OpenSearch adapter: full suite must stay at 2017 passed / 1 known failure.
2. **`timesketch` backend (new server)** — REST client (requests + API key),
   cursor paging, `| fields` projection, pipe-based aggregations/coverage,
   `after:`/`before:` windows, schema discovery in ~4 requests, annotations
   with 404/405 → "not deployed" fallback.
3. **TSQ dialect** — `reference()` prompt text, `validate`, `classify_error`/
   `describe_error` from 400 `detail.span`, `compile(FilterExpr)`,
   `normalize`, preflight/repair; Lucene→TSQ translator (luqum) for the
   one-time conversion of `data/` strings and as a guard on LLM output.
4. **Switch over** — CLI/config (`--sketch-id` string, server URL + API key),
   default backend, prompts that say Lucene/OpenSearch, sketch-id-keyed
   cache paths.
5. **Delete OpenSearch** — `backends/opensearch/`, `timesketch_api_client`
   from `setup.py`/`requirements.txt`, test stubs; port fixtures and
   `evals/engine/sketch.py` to the fake REST API.
6. **Docs** — `.claude/docs/*`, README, INSTALLATION.
