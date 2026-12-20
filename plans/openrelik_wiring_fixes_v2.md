# OpenRelik Wiring Fixes — v2

Status: **DRAFT — awaiting plan approval, phase-by-phase**
Predecessor: [`openrelik_wiring_fixes_v1.md`](openrelik_wiring_fixes_v1.md) (closed; fixed path dedup, gate dedup, host-path threading, polling UX).
Trigger: v1's live verification revealed the wrapper itself was built on the wrong CLI primitive. Live `openrelik` CLI shows workflows are first-class: files are pre-uploaded to folders, workflows wire file → worker, workflows are run. Our `openrelik run <worker> --path=<host-path>` shorthand doesn't match how the real server expects to be driven.

## What we know about the real CLI

From `openrelik --help` and `openrelik workflow --help` (user-confirmed):

```
openrelik
├── auth
├── file
├── folder      list / [create / share?]
├── run         (one-shot worker run — what we currently use)
├── template    workflow templates
├── worker      list workers
└── workflow
    ├── create  Create a new workflow
    ├── info    Get workflow metadata
    ├── run     Run a workflow
    └── status  Get workflow status
```

Live folder + file listing:

```
$ openrelik folder list
ID  DISPLAY NAME     UPDATED
1   2020JimmyWilson  about 16 days ago

$ openrelik file list 1
ID  DISPLAY NAME         SIZE     TYPE          UPDATED
1   2020JimmyWilson.E01  295.5MB  file:generic  about 16 days ago
```

So **file ID, not host path**, is the OpenRelik primitive. Our wrapper's `params['path']` should be a `file_id` (integer) routed through `workflow create` / `workflow run`, not a host filesystem path piped through `openrelik run`.

## Decisions baked in

1. **Three-tier folder resolution** per the user's call. In order of precedence:
   1. `--openrelik-folder-id <N>` CLI flag (one-shot override).
   2. `openrelik.folders: {sketch_id: folder_id}` YAML mapping (per-sketch durable).
   3. HITL prompt asking the analyst at investigation start when neither (1) nor (2) is set.
2. **No file uploads in v2.** The investigation works against files **already in OpenRelik**. Uploading a new file via the CLI is a separate follow-up plan; for now, if the requested file is not in the folder, the submission surfaces a clear "file not found in OpenRelik folder N; upload it first" error.
3. **`workflow run` is the submission verb.** Replace `RUN_CMD` (`openrelik run`) with the create+run sequence.
4. **Existing Protocol shape stays.** `submit_job(capability, params)` still returns a `JobId`, `poll_job(job_id)` still returns a `JobStatus`. Internally `JobId` maps to the OpenRelik `workflow run_id`. The 10b/10c graph nodes don't need to change.
5. **Output ingestion is non-optional.** v1 left jobs hitting terminal but their output was never read; the reporter then recommended OpenRelik as a next step despite the file having been processed. v2 must close that loop: on terminal-success, parse the output and attach as `OpenRelikArtifact` so the finding carries it into the reporter prompt.

## Phase 0 — CLI surface inventory

**Why first.** I don't have the exact flags for `workflow create`, `workflow run`, `workflow status`, `workflow info`, or `file list` (JSON output). The spec rewrite in Phase 2 needs these.

**What.** User pastes the output of:

```
openrelik workflow create --help
openrelik workflow run --help
openrelik workflow status --help
openrelik workflow info --help
openrelik file list --help
openrelik folder list --help
openrelik worker list --help
openrelik file list 1 --format json
openrelik worker list --format json
```

The last two confirm the JSON output shapes we'll parse.

**Approval gate.** Read the CLI surface; freeze it in `openrelik_cli_spec.py` constants before any wrapper rewrite.

---

## Phase 1 — Folder resolution (config + CLI flag + HITL fallback)  ✅ DONE

Three-tier resolution landed:

- `OpenRelikConfig.folders: dict[int, int]` (sketch_id → folder_id) — durable per-sketch YAML mapping.
- `--openrelik-folder-id <int>` CLI flag — one-shot override that beats config.
- HITL prompt at investigation start when neither is set and `human_query_fn` is available: *"OpenRelik is enabled but no folder id is mapped to sketch N. Reply with the integer id…"*. Non-integer or empty replies downgrade to None, which surfaces a clear stderr warning and runs the investigation without OpenRelik.

`_resolve_openrelik_folder_id` (in `pipeline.py`) encapsulates the resolution. `_maybe_build_openrelik_tools` now takes `sketch_id`, `folder_override`, `human_query_fn` and passes the resolved id to `RealOpenRelikTools(folder_id=...)`. The success stderr message now includes the folder id.

Plumbing: `run_request` → `run_investigation` → `_maybe_build_openrelik_tools` carry `openrelik_folder_id`; `cli/main.py`, `cli/runner.py`, `cli/interactive.py` carry the param.

8 new tests in `tests/test_openrelik_folder_resolution.py`. Full suite **1182 pass, 14 skipped** (was 1174; +8 new tests, no regressions).

**Original spec below for reference.**

**Why.** This is the most independent piece and can land before the CLI rewrite. Once resolution works, Phase 2-5 can assume a known folder_id at submission time.

**What.**
1. `OpenRelikConfig` (in `config.py`) gains an optional `folders: dict[int, int]` field (sketch_id → folder_id).
2. CLI: new `--openrelik-folder-id <int>` flag in `cli/main.py`; plumbed via `enable_openrelik`-adjacent params through `pipeline.run_request` → `_maybe_build_openrelik_tools`.
3. `RealOpenRelikTools` carries a `folder_id` attribute (or a `resolve_folder(sketch_id)` callable). Resolution order at startup:
   - CLI flag wins.
   - YAML mapping for this sketch_id.
   - HITL prompt: a new `consult_openrelik_folder` gate fired during the discover step. Prompt lists `openrelik folder list` output; analyst replies with the folder id integer. The response is cached in `state.openrelik_folder_id` for the run.
4. When OpenRelik is enabled but no folder resolves (analyst rejected the HITL prompt or no human channel), surface a clear stderr warning and set `ctx.openrelik_tools = None` so the graph short-circuits cleanly.

**Files.**
- `config.py` — new `folders` field.
- `cli/main.py` — new flag + plumbing.
- `pipeline.py` — plumb `openrelik_folder_id` through `_maybe_build_openrelik_tools` and the discover node.
- `graph/hitl.py` — new gate builder + parser for `consult_openrelik_folder`.
- `tools/openrelik_tools.py` — `RealOpenRelikTools` carries the resolved folder_id.
- Tests for each resolution path.

**Approval gate.** Confirm the gate text + the resolution-order behaviour before code lands.

---

## Phase 2 — CLI spec rewrite  ✅ DONE

`openrelik_cli_spec.py` gained:

- New command constants: `WORKFLOW_CREATE_CMD`, `WORKFLOW_RUN_CMD`, `FILE_LIST_CMD`, `FOLDER_LIST_CMD`, plus `WORKFLOW_CREATE_FLAG_*` for the `--file`/`--folder`/`--template`/`--params`/`--run` flags.
- New args builders: `build_workflow_create_args`, `build_workflow_run_args`, `build_workflow_status_args`, `build_workflow_info_args`, `build_file_list_args`.
- New parsers: `parse_file_list_output`, `parse_workflow_create_output`, plus `find_file_id_by_basename(files, basename)` for the path → file_id lookup. Basename split handles both POSIX and Windows separators so Plaso-style evidence text works on any host OS.

`OpenRelikConfig` gained `templates: dict[str, int]` mapping worker queue name → server-side template id. `workflow create` requires `--template <int>`, and templates are pre-existing server entities — the operator creates them in the OpenRelik UI and maps each worker here.

The old `RUN_CMD` / `build_run_args` stay in place (Phase 3 replaces their use; deletion comes after the refactor is verified). 21 new tests in `tests/tools/test_openrelik_cli_spec_v2.py` covering args composition + JSON parsing with a fixture taken from the live `openrelik file list 1 --format json` output. Full suite **1203 pass, 14 skipped** (was 1182; +21 new tests, no regressions).

**Original spec below for reference.**

**Why.** Replace `openrelik run` with the workflow lifecycle.

**What.**
1. `openrelik_cli_spec.py`:
   - Delete `RUN_CMD`, `RUN_FLAG_DOWNLOAD`, `RUN_FLAG_OUTPUT_DIR` (or deprecate behind a feature flag for one release).
   - Add `WORKFLOW_CREATE_CMD = ['workflow', 'create']`, `WORKFLOW_RUN_CMD`, `WORKFLOW_STATUS_CMD`, `WORKFLOW_INFO_CMD`.
   - Add `FOLDER_LIST_CMD = ['folder', 'list']`, `FILE_LIST_CMD = ['file', 'list']`.
   - Add `build_workflow_create_args(folder_id, file_ids, worker_short_name, params, output_dir=None)` — composes the actual CLI invocation. Exact flags come from Phase 0's help output.
   - Add `parse_workflow_status_output`, `parse_file_list_output`, `parse_workflow_info_output` for the JSON shapes.
2. Tests against fixtures captured from real `--format json` runs (user pastes one example).

**Approval gate.** Confirm the new constants + the args builder shape before they land.

---

## Phase 3-5 pivot — templates abandoned, ``openrelik run`` used directly

**Discovery:** OpenRelik server 0.3.0 exposes `template list` but neither the UI (verified by screenshots) nor the CLI provides a way to *create* templates. `workflow create --template <id>` is therefore unreachable for new operator setups, and Option C (auto-create) is impossible.

**Pivot:** the wrapper goes back to `openrelik run <worker> <file_id>` -- synchronous, no template, takes the integer file_id positional (or local path with auto-upload). All the file_id resolution work from Phase 3-4 stays; only the workflow-create / status / info path is removed.

`build_run_args` in `openrelik_cli_spec.py` was updated to accept `params['file_id']` (preferred, no upload) or `params['path']` (fallback, auto-upload). The wrapper's `submit_job` calls `_translate_params_to_file_id(params)` when a folder is configured, which does the basename lookup + sole-file fallback (Phase 3-4 logic) and emits `file_id` for the run args builder.

Phase 5's output-ingestion concerns are largely **already satisfied by the v1 sync path**: `_run_worker_sync` downloads outputs into a tempdir under `cache_dir`, then `_harvest_output` parses by output_kind and packs into a `JobResult.payload`. `attach_openrelik_artifacts` spills that payload via `make_artifact`, and the reporter sees the artifact summary in its prompt. The reason v1 looked like it lost outputs was that submissions never succeeded (`build_run_args requires params["path"]`); with file_id now wired, the full pipeline works end-to-end.

Removed in the pivot: `_submit_workflow`, `_poll_workflow`, `_fetch_workflow_results`, `_download_file`, `_workflow_jobs`, `OpenRelikTemplateMissing`. The `WORKFLOW_*` constants + `build_workflow_create_args` etc. stay in `openrelik_cli_spec.py` for future use (when OpenRelik exposes template creation) but the runtime path doesn't touch them.

Tests: deleted `tests/tools/test_real_openrelik_workflow.py`; added `tests/tools/test_real_openrelik_file_id.py` (9 tests covering the file_id translation + `build_run_args` accepting file_id). Full suite **1212 pass, 14 skipped**.

Config (`~/my_claude_config.yaml`): `openrelik.templates` is now empty + commented as unused.

**Original phase docs below stayed for archaeology; the workflow-lifecycle path described is not used at runtime.**

---

## Phase 3 — RealOpenRelikTools refactor  ✅ DONE (option A — operator templates)

The wrapper now branches on `self._folder_id`:

- **v2 mode** (folder_id set): `submit_job` calls `_submit_workflow` which resolves template_id from `self._templates` (configured via `config.openrelik.templates`), resolves file_id from `params['file_id']` or basename lookup of `params['path']` against the cached `file list <folder_id>` output, then runs `openrelik workflow create --file <id> --template <id> --folder <id> --run --format json`. The workflow_id from the JSON output becomes the JobId.
- `poll_job` routes v2 ids to `openrelik workflow status <id>`; legacy v1 ids still read the cached `JobResult`.
- `fetch_results` for v2 runs `openrelik workflow info <id>` and returns a `JobResult` carrying the output_files metadata. Actual file downloading + parsing lives in Phase 5.

Two new error types: `OpenRelikTemplateMissing` (no template mapped for the requested worker) and `OpenRelikFileNotFound` (file not in the folder). Both raise from `submit_job` with operator-actionable messages.

11 new tests in `tests/tools/test_real_openrelik_workflow.py` covering happy path (create + return id), file resolution (by file_id, by path basename, with worker-params filtered), error paths (no template, missing file, neither file_id nor path), polling state mapping, fetch payload shape, and the v1-mode fallback (no folder → legacy sync `openrelik run`). Full suite **1214 pass, 14 skipped** (was 1203; +11 new tests, no regressions).

Option C (auto-create templates on demand) is deferred until I have `openrelik template create --help` output — the auto-create branch lands as a follow-on phase that calls into the same resolver.

**Original spec below for reference.**

**Why.** This is the heart of the rewrite. The Protocol stays; the implementation switches from one-shot `run` to the workflow lifecycle.

**What.**
1. `submit_job(capability_name, params)` becomes:
   - Resolve `file_id` from `params` (`params['file_id']` preferred; fall back to filename match against `openrelik file list <folder_id>` if only a basename is supplied).
   - On no match: raise `OpenRelikFileNotFound` (new). The graph node catches and emits `openrelik_submission_failed` with a clear "file not in folder" reason.
   - `openrelik workflow create --folder=<folder_id> --file=<file_id> --worker=<worker_short_name> [worker-specific flags]` → parse output to get `workflow_id`.
   - `openrelik workflow run <workflow_id>` → parse output to get `run_id`.
   - Return `JobId(str(run_id))`.
2. `poll_job(job_id)`:
   - `openrelik workflow status <run_id>` → parse → `JobStatus`.
3. `fetch_results(job_id)`:
   - `openrelik workflow info <run_id>` → list of output files.
   - Download each output to `cache_dir`, parse if structured.
4. The old synchronous behaviour (block-on-submit, cache-on-completion) goes away; the existing 10b/10c polling-budget loop now does real polling against the async OpenRelik server.

**Files.** `tools/openrelik_tools.py`.
**Tests.** Mock the subprocess layer; assert the correct CLI invocations in the correct order.

**Approval gate.** The new method bodies before they land.

---

## Phase 4 — Path / file-id mapping in the dispatch flow  ✅ DONE (folded into Phase 3 wrapper)

The graph nodes still emit `params['path']` (no changes there). The wrapper's `_resolve_file_id_from_params` does the translation:

1. Honour `params['file_id']` when explicitly set.
2. Take the basename of `params['path']`, match (case-insensitive, separator-agnostic) against the folder's `file list` output.
3. **Sole-file fallback**: when basename mismatch but the folder has exactly one file, use it with a WARN log. Right answer for the common case where the folder holds one disk image (`2020JimmyWilson.E01`) and the dispatch's discovered path references a file *inside* the image (`\\Inbox\\447018D5-00000006.eml`) — the right input for any worker is still the disk image.
4. Empty folder or multi-file with no match → `OpenRelikFileNotFound` with operator-actionable message.

The folder file listing is cached on the wrapper so multiple submissions in one run pay one CLI roundtrip. 2 new tests (`test_empty_folder_raises`, `test_sole_file_fallback_when_basename_mismatch`) plus updates to the existing error-case tests. Suite **1216 pass**.

**Original spec below for reference.**

**Why.** Today the graph populates `params['path'] = '/host/...'`. With v2, that needs to be a `file_id` lookup against the resolved folder.

**What.**
1. `data_sufficiency.py:_build_submit_params`: replace `params['path'] = source_artefact_paths[0]` with a two-step:
   - Look at the requirement's `source_artefact_paths` — keep as a hint for the LLM in the rationale.
   - Set `params['file_id']` or `params['file_name']` so `RealOpenRelikTools.submit_job` can resolve against the folder.
2. The Phase 1 question/finding path harvester continues to populate `source_artefact_paths`; the wrapper then matches the *basename* against the folder's file listing.

**Files.** `graph/data_sufficiency.py`, `graph/openrelik_dispatch.py` (similar path → file_id translation for the deferred-analysis flow), tests.

**Approval gate.** Confirm the file_id resolution + the params shape before they land.

---

## Phase 5 — Output ingestion + report integration

**Why.** v1's runs hit "6/6 jobs terminal" but the final report still said "use OpenRelik to parse the email" — the output never reached the reporter. v2 closes the loop.

**What.**
1. On terminal-success, `attach_openrelik_artifacts` (the existing graph node) downloads the workflow's output files via `RealOpenRelikTools.fetch_results`.
2. For each output, classify by type:
   - Structured JSON (plaso events) → ingest into the timeline (already wired? verify).
   - Parsed email (Date header, etc.) → attach to the source finding's `pending_analysis` resolution as an `OpenRelikArtifact` with structured fields.
   - Raw binary → metadata-only attachment.
3. The reporter's input now includes the artifact summary so it can answer "what's in the email" instead of recommending the analyst do it manually.

**Files.** `graph/openrelik_analysis.py`, `graph/iteration.py` (the `_enrich_finding_with_openrelik` path), `agents/reporter.py` (verify the artifact summary reaches the prompt), tests.

**Approval gate.** Show the artifact → finding flow + the reporter prompt change before they land.

---

## Phase 6 — Live verification

Rerun the email-offset case end-to-end. Expected:

- Operator confirms folder resolution (config / flag / HITL).
- Investigation runs; dispatch creates workflows against `2020JimmyWilson.E01`.
- Polling shows real status transitions.
- Output: parsed email with Date header → finding → reporter.
- Final answer: a concrete timezone offset (e.g. `+0200`) or a clear "the .eml has no Date header" report — not "go run OpenRelik yourself".

---

## Out of scope for v2

- **Uploading files into OpenRelik from the host.** v2 requires the analyst to pre-upload. Auto-upload is a follow-up.
- **Workflow templates.** Each submission creates a fresh single-worker workflow. Template reuse is a follow-up.
- **Concurrent workflow runs.** v2 serializes per the existing poll-budget loop.
- **Folder auto-creation.** If the folder doesn't exist, v2 surfaces an error; the analyst creates one manually.

## Risks

- **CLI surface drift.** OpenRelik is in active development; the exact flag names in Phase 0's output may change. Mitigation: all CLI strings live in `openrelik_cli_spec.py` as constants so re-pinning is one file.
- **Workflow create complexity.** Some workers require multiple input files or worker-specific parameters. v2 starts with single-file single-worker workflows; multi-file cases surface a clear "not yet supported in v2" warning.
- **HITL fatigue.** A new gate at investigation start adds one more prompt. Mitigation: cache the resolution per sketch in the YAML on first answer (write-back), so the analyst is prompted at most once per sketch.
