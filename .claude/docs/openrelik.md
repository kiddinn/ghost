# OpenRelik integration

The investigator can call the [OpenRelik](https://openrelik.org/) Go CLI to
gather missing data, retrieve file content, and run analysis tools (yara,
strings, capa, plaso, etc.) mid-investigation. The integration is **opt-in**,
**read-only by default** (no jobs submitted without HITL gate #5 / #5a),
and **future-proofed** so CLI changes land in one place.

## Prerequisites

1. **Binary**: install the `openrelik` Go CLI. On macOS:
   ```sh
   brew install openrelik   # path: /opt/homebrew/bin/openrelik
   ```
   On Linux pass the path explicitly via `openrelik.cli_path` in YAML.

2. **Auth**: log in once per server.
   ```sh
   openrelik auth login
   openrelik auth status   # confirms active server
   ```
   The investigator runs `openrelik auth status` on construction and refuses
   to enable OpenRelik if no active server is configured.

3. **Enable**: either pass `--enable-openrelik` on the CLI, or set
   `openrelik.enabled: true` in your investigator YAML config. The CLI flag
   wins; either is sufficient.

## How it lights up the investigation

The capability manifest is **discovered once at run start** and pinned for
the run (Step 10a). Every subsequent decision sees the same toolset, so the
audit trail is consistent.

Three flows feed into the iteration loop:

1. **Collection** (Step 10b, HITL gate #5): the assessor enumerates data
   the investigation needs but the sketch lacks; the analyst confirms which
   missing pieces to gather; OpenRelik runs the corresponding workers; new
   events are ingested back into the sketch.

2. **Inline retrieval / analysis** (Step 10c, no gate by default): when a
   finding cites a file path, the runner dispatches cheap/medium workers
   (e.g. `strings`, `grep`) inline. Output spills to disk as an
   `OpenRelikArtifact` and a one-paragraph LLM summary attaches to the
   finding.

3. **Deferred analysis** (Step 10c, HITL gate #5a): when a finding would
   benefit from an *expensive* worker (e.g. `image_export`, `log2timeline`,
   future `capa_decompile`), the runner queues a request rather than
   blocking. At the iteration boundary the analyst reviews the queued
   batch and chooses `proceed` / `skip` / `defer-to-end` / `cancel-all`.

The verifier skips findings while their `pending_analysis` list is
non-empty; once `attach_openrelik_artifacts` clears the dependencies,
the verifier re-fires once across the whole run (capped via
`verify_re_fire_count`).

## Future-proofing: the `cli_spec` module

Every command string, JSON key, and worker → capability mapping lives in
`ghost_investigator/tools/openrelik_cli_spec.py`. When the CLI ships a
new version:

1. Bump `CLI_VERSION_TESTED` to the new version string.
2. Run the live verifier:
   ```sh
   OPENRELIK_LIVE=1 ~/tsenv/bin/pytest \
       tests/tools/test_real_openrelik_live.py -v
   ```
3. Address any drift the report flags (renamed subcommand, new JSON key,
   new worker that fell back to defaults).
4. Re-run the mocked test suite (`tests/tools/test_real_openrelik.py`) to
   confirm parsers still work against the new fixtures.

Workers that aren't in the curated `WORKER_TAXONOMY` registry land on
`UNKNOWN_WORKER_DEFAULTS` (category=`analysis`, output_kind=`structured`,
cost_class=`medium`) and get logged. The live test fails when any worker
falls back, so adding a new worker server-side surfaces immediately.

## HITL gates

| Gate | When it fires | Options |
|---|---|---|
| #5 (`consult_data_gathering`) | Before submitting collection jobs | `proceed`, `proceed:<id>[,...]`, `skip`, `modify` |
| #5a (`consult_deferred_analysis`) | Before running expensive analyses | `proceed`, `proceed:<id>[,...]`, `skip:<id>[,...]`, `defer-to-end`, `cancel-all` |

Both gates honor the standard `--hitl` CLI flag and the existing host loop
in `graph/hitl.py`. Without `--hitl` the gates auto-skip (no analyst, no
prompt) and the queues persist for review at the next interactive run.

## Failure modes

All OpenRelik failures degrade gracefully — the investigation never
crashes because OpenRelik is misbehaving:

| Failure | Behaviour |
|---|---|
| Binary missing | Discover returns empty manifest; pipeline logs WARNING; investigation runs without OpenRelik |
| Not authenticated | Same as above; analyst can `openrelik auth login` and re-run |
| `server_url` mismatch (config vs active CLI) | Same; mismatch logged so analyst sees the divergence |
| Worker manifest malformed | Empty manifest; investigation continues |
| Per-worker submission failure | That gap/request dropped; report annotates "partial gather" |
| Per-job timeout | TIMED_OUT status; routing tags the job `dropped` |
| `attach` summariser failure | Artifact spills to disk anyway; placeholder summary noted |

## Async lifecycle is degenerate by design

OpenRelik 0.3.0's stock CLI requires a workflow template for the async
`workflow create / run / status / info` path, and stock servers ship with
no templates. The integration uses `openrelik run <worker> ... <input>`,
which is **synchronous** (submits + polls + downloads in one CLI
invocation). The Protocol's `submit_job` blocks until completion and
caches; `poll_job` returns SUCCEEDED for cached job IDs; `fetch_results`
returns the cached payload. The 10b/10c polling-budget loop still works
— it just exits on the first pass.

When OpenRelik servers grow templates or a non-CLI submit API, the
real async path can replace the synchronous `run` calls in
`RealOpenRelikTools._run_worker_sync` without touching the Protocol.

## Files

- `ghost_investigator/tools/openrelik_cli_spec.py` — pinned CLI
  surface; the only file that needs editing on a CLI upgrade.
- `ghost_investigator/tools/openrelik_tools.py` — `RealOpenRelikTools`
  + `MockOpenRelikTools` + the Protocol + supporting dataclasses.
- `ghost_investigator/graph/openrelik_capabilities.py` — discover
  node + `format_capabilities_for_prompt`.
- `ghost_investigator/graph/data_sufficiency.py` — collection flow
  (10b) + shared `submit/poll/route/ingest` pipeline.
- `ghost_investigator/graph/openrelik_dispatch.py` — runner-side
  capability matching + inline/deferred dispatch.
- `ghost_investigator/graph/openrelik_analysis.py` — deferred-analysis
  HITL #5a + real `attach_openrelik_artifacts` + cancellation policies.
- `tests/tools/test_real_openrelik.py` — subprocess-mocked tests
  (CI-safe).
- `tests/tools/test_real_openrelik_live.py` — live binary tests, gated
  by `OPENRELIK_LIVE=1`.
