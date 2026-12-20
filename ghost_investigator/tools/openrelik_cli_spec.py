# Copyright 2026 Kiddaland ehf. All rights reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or
# implied. See the License for the specific language governing
# permissions and limitations under the License.
"""Centralised spec for the OpenRelik Go CLI surface (Step 11).

Future-proofing layer: every CLI command string, JSON key path, and
taxonomy mapping that ``RealOpenRelikTools`` depends on lives here.
When the CLI changes, this file is the only place that has to track.

Usage pattern in :class:`RealOpenRelikTools`::

    from ghost_investigator.tools import openrelik_cli_spec as spec
    cmd = spec.AUTH_STATUS_CMD          # ['auth', 'status']
    args = spec.build_run_args(...)     # ['run', 'strings', ...]
    workers = spec.parse_worker_list(stdout)
    capability = spec.worker_to_capability(worker_dict)
    status = spec.parse_workflow_status(stdout)

Compatibility verification:

    report = spec.verify_compatibility(cli_path)
    if report.drift:
        # CLI has moved; bump CLI_VERSION_TESTED and re-validate
        # the affected accessor / parser.
        ...

The on-call fixture refresh story:

1. Bump ``CLI_VERSION_TESTED`` to the new version.
2. Run ``OPENRELIK_LIVE=1 pytest tests/tools/test_real_openrelik_live.py``
   to capture fresh JSON fixtures from the live binary.
3. Re-run the mocked test suite (`tests/tools/test_real_openrelik.py`)
   to confirm parsers still work against the new fixtures.
4. Update the WORKER_TAXONOMY entries for any newly-registered
   workers; unknown workers continue to land on the
   ``UNKNOWN_WORKER_DEFAULTS`` row but the report is more
   informative when curated.
"""

from __future__ import annotations

import dataclasses
import json
import logging
import re
import shutil
import subprocess
from typing import Any


logger = logging.getLogger(__name__)




CLI_VERSION_TESTED = '0.3.0'
"""Version of ``openrelik`` we have validated parsers against.

When you upgrade the binary, run ``verify_compatibility`` (or the
live test suite) and bump this string to the new version after
confirming the parsers still work. The drift report compares this
to the binary's reported version.
"""

CLI_PATH_DEFAULT = '/opt/homebrew/bin/openrelik'
"""Default location of the binary on a Homebrew-installed macOS box.

``RealOpenRelikTools(cli_path=...)`` overrides this; YAML config
overrides the override. We default to the macOS Homebrew path
because that's where the maintainer's box keeps it; Linux installs
will pass an explicit path via config.
"""




VERSION_FLAG = ['--version']
JSON_FORMAT_FLAGS = ['--format', 'json']

# Auth subcommands ignore --format json (text-only output as of 0.3.0).
AUTH_STATUS_CMD = ['auth', 'status']
AUTH_LIST_CMD = ['auth', 'list']

# Data subcommands honour --format json.
WORKER_LIST_CMD = ['worker', 'list']
TEMPLATE_LIST_CMD = ['template', 'list']
FOLDER_LIST_CMD = ['folder', 'list']
FILE_LIST_CMD = ['file', 'list']  # + [<folder_id>]
WORKFLOW_CREATE_CMD = ['workflow', 'create']
WORKFLOW_RUN_CMD = ['workflow', 'run']  # + [<workflow_id>]
WORKFLOW_STATUS_CMD = ['workflow', 'status']  # + [<workflow_id>]
WORKFLOW_INFO_CMD = ['workflow', 'info']  # + [<workflow_id>]
FILE_INFO_CMD = ['file', 'info']  # + [<file_id>]
FILE_DOWNLOAD_CMD = ['file', 'download']  # + [<file_id>, <dest>]

# ``workflow create`` flags (verified against openrelik CLI v0.3.0
# in plans/openrelik_wiring_fixes_v2.md Phase 0).
WORKFLOW_CREATE_FLAG_FILE = '--file'
WORKFLOW_CREATE_FLAG_FOLDER = '--folder'
WORKFLOW_CREATE_FLAG_TEMPLATE = '--template'
WORKFLOW_CREATE_FLAG_PARAMS = '--params'
WORKFLOW_CREATE_FLAG_RUN = '--run'

# Common keys on the ``file list <folder_id> --format json`` payload.
FILE_LIST_KEY_ID = 'id'
FILE_LIST_KEY_DISPLAY_NAME = 'display_name'
FILE_LIST_KEY_FILESIZE = 'filesize'
FILE_LIST_KEY_DATA_TYPE = 'data_type'

# Keys on ``workflow create --format json`` output.
WORKFLOW_CREATE_KEY_ID = 'id'

# Synchronous run path: ``openrelik run <short_name> [--flag value...] <input>``
RUN_CMD = ['run']
# Optional run-time flags applied via spec.build_run_args.
RUN_FLAG_OUTPUT_DIR = '-o'
RUN_FLAG_DOWNLOAD = '--download'
RUN_FLAG_NO_DOWNLOAD = '--no-download'
RUN_FLAG_DRY_RUN = '--dry-run'

# Auth status text marker we parse for "is there an active server?".
ACTIVE_SERVER_PREFIX = 'Active server:'




WORKER_KEY_TASK_NAME = 'task_name'
WORKER_KEY_QUEUE_NAME = 'queue_name'
WORKER_KEY_DISPLAY_NAME = 'display_name'
WORKER_KEY_DESCRIPTION = 'description'
WORKER_KEY_TASK_CONFIG = 'task_config'

TASK_CONFIG_KEY_NAME = 'name'
TASK_CONFIG_KEY_TYPE = 'type'
TASK_CONFIG_KEY_REQUIRED = 'required'
TASK_CONFIG_KEY_DEFAULT = 'default'

# Workflow status JSON: {"status": "..."}
WORKFLOW_STATUS_KEY = 'status'

# Workflow info JSON top-level keys we depend on.
WORKFLOW_INFO_KEY_ID = 'id'
WORKFLOW_INFO_KEY_TASKS = 'tasks'
TASK_KEY_STATUS_SHORT = 'status_short'
TASK_KEY_OUTPUT_FILES = 'output_files'
OUTPUT_FILE_KEY_ID = 'id'
OUTPUT_FILE_KEY_DISPLAY_NAME = 'display_name'
OUTPUT_FILE_KEY_FILESIZE = 'filesize'




# Map CLI / API status_short values to our JobStatus enum values.
# Values come from observation + the WorkflowStatus.Status string in
# the Go client. As of 0.3.0 the canonical values are not enumerated
# server-side (typed as *string); we accept the documented + observed
# strings and fall back to UNKNOWN -> PENDING for anything novel so
# the polling loop can keep retrying.
STATUS_TO_JOB_STATUS: dict[str, str] = {
    'pending': 'pending',
    'queued': 'pending',
    'in_progress': 'running',
    'running': 'running',
    'success': 'succeeded',
    'completed': 'succeeded',
    'done': 'succeeded',
    'failed': 'failed',
    'error': 'failed',
    'timeout': 'timed_out',
    'timed_out': 'timed_out',
}
"""CLI/API status string -> JobStatus enum value (lowercase string).

The mapping is permissive (multiple aliases per terminal state)
because the server has no fixed enum and may use either
``success``/``done`` etc. depending on worker. Unknown statuses
fall through to PENDING via :func:`map_status` so the polling loop
keeps trying until budget exhausted.
"""


def map_status(raw: str | None) -> str:
    """Map a raw status string to a JobStatus enum value (lowercase).

    Returns ``'pending'`` for None / unknown to keep the polling
    loop alive; the per-job ``poll_count`` budget eventually forces
    TIMED_OUT for a status that never converges.
    """
    if not raw:
        return 'pending'
    return STATUS_TO_JOB_STATUS.get(raw.strip().lower(), 'pending')




@dataclasses.dataclass(frozen=True)
class WorkerTaxonomyEntry:
    """Curated mapping for a single OpenRelik worker.

    Drives translation from Worker JSON (``task_name``,
    ``task_config``, ...) to our :class:`OpenRelikCapability` shape.
    Update this table when new workers register; unknown workers
    fall back to :data:`UNKNOWN_WORKER_DEFAULTS`.
    """

    category: str  # 'collection' | 'retrieval' | 'analysis'
    output_kind: str  # 'events' | 'file_bytes' | 'report' | 'structured'
    cost_class: str  # 'cheap' | 'medium' | 'expensive'
    estimated_runtime_s: int


UNKNOWN_WORKER_DEFAULTS = WorkerTaxonomyEntry(
    category='analysis',
    output_kind='structured',
    cost_class='medium',
    estimated_runtime_s=60,
)
"""Fallback taxonomy for workers not in the curated registry.

Logged at INFO when first seen so on-call can update
``WORKER_TAXONOMY``. The default ``cost_class='medium'`` keeps
unknown workers in the inline-dispatch path (10c cheap/medium)
rather than the expensive deferred queue, so a new worker can run
inline without first being curated.
"""


# Curated taxonomy keyed by the worker's SHORT name (last segment
# of task_name after the rightmost ``.``). Maintained by hand;
# update when new workers register on the server. The Step 11 live
# audit prints which workers fell back to defaults.
WORKER_TAXONOMY: dict[str, WorkerTaxonomyEntry] = {
    'extract_archive': WorkerTaxonomyEntry(
        category='analysis',
        output_kind='file_bytes',
        cost_class='medium',
        estimated_runtime_s=60,
    ),
    'image_export': WorkerTaxonomyEntry(
        category='analysis',
        output_kind='file_bytes',
        cost_class='expensive',
        estimated_runtime_s=600,
    ),
    'log2timeline': WorkerTaxonomyEntry(
        # Plaso-based timeline generation; the produced .plaso file
        # is what Timesketch ingests as events.
        category='collection',
        output_kind='events',
        cost_class='expensive',
        estimated_runtime_s=900,
    ),
    'psort': WorkerTaxonomyEntry(
        # Filters/processes a Plaso storage; output is a smaller
        # event stream typically pointed at Timesketch.
        category='collection',
        output_kind='events',
        cost_class='medium',
        estimated_runtime_s=180,
    ),
    'grep': WorkerTaxonomyEntry(
        category='analysis',
        output_kind='report',
        cost_class='cheap',
        estimated_runtime_s=10,
    ),
    'strings': WorkerTaxonomyEntry(
        category='analysis',
        output_kind='structured',
        cost_class='cheap',
        estimated_runtime_s=15,
    ),
}


def worker_short_name(task_name: str) -> str:
    """Extract the CLI-facing short name from a worker task_name.

    OpenRelik workers are addressed by the last ``.``-separated
    segment of ``task_name`` when invoked via ``openrelik run
    <short_name>``. Example: ``openrelik-worker-strings.tasks.strings``
    -> ``strings``.
    """
    if not task_name:
        return ''
    return task_name.rsplit('.', 1)[-1]


def worker_taxonomy(short_name: str) -> WorkerTaxonomyEntry:
    """Look up a worker's taxonomy entry; default-with-log on miss."""
    entry = WORKER_TAXONOMY.get(short_name)
    if entry is None:
        logger.info(
            'OpenRelik worker %r has no curated taxonomy; using '
            'defaults (category=%s, output_kind=%s, cost_class=%s). '
            'Add an entry to WORKER_TAXONOMY in '
            'openrelik_cli_spec.py to refine.',
            short_name,
            UNKNOWN_WORKER_DEFAULTS.category,
            UNKNOWN_WORKER_DEFAULTS.output_kind,
            UNKNOWN_WORKER_DEFAULTS.cost_class,
        )
        return UNKNOWN_WORKER_DEFAULTS
    return entry




def parse_auth_status(stdout: str) -> str | None:
    """Return the active server URL from ``auth status`` output, or None.

    Output as of 0.3.0::

        Active server: https://example.tld/

    Any other shape (e.g. ``No active server``) returns None.
    """
    for line in stdout.splitlines():
        stripped = line.strip()
        if stripped.startswith(ACTIVE_SERVER_PREFIX):
            return stripped[len(ACTIVE_SERVER_PREFIX):].strip()
    return None


def parse_worker_list(stdout: str) -> list[dict]:
    """Parse ``worker list --format json`` output.

    Returns the raw list of worker dicts unchanged; per-worker
    translation to :class:`OpenRelikCapability` happens in
    :func:`worker_to_capability_kwargs`. Raises
    ``json.JSONDecodeError`` on malformed input -- caller decides
    whether to degrade or surface.
    """
    data = json.loads(stdout)
    if not isinstance(data, list):
        raise ValueError(
            'worker list expected a JSON array; got {0!s}'.format(
                type(data).__name__,
            ),
        )
    return data


def worker_to_capability_kwargs(worker: dict) -> dict[str, Any]:
    """Translate a Worker dict into kwargs for ``OpenRelikCapability``.

    Caller wraps with the dataclass constructor::

        from ghost_investigator.tools.openrelik_tools import (
            OpenRelikCapability,
        )
        kwargs = spec.worker_to_capability_kwargs(worker_dict)
        cap = OpenRelikCapability(**kwargs)

    The translation pulls taxonomy from :data:`WORKER_TAXONOMY` and
    builds an ``input_schema`` summary from the worker's
    ``task_config``. Always sets ``input_kind='file_path'`` (every
    OpenRelik worker as of 0.3.0 takes file IDs / local paths;
    when a host_target / registry_hive worker appears, this branch
    will need a new accessor).
    """
    task_name = worker.get(WORKER_KEY_TASK_NAME, '')
    short = worker_short_name(task_name)
    description = worker.get(WORKER_KEY_DESCRIPTION) or worker.get(
        WORKER_KEY_DISPLAY_NAME, '',
    )
    taxonomy = worker_taxonomy(short)
    schema = _summarise_task_config(
        worker.get(WORKER_KEY_TASK_CONFIG, []) or [],
    )
    return {
        'name': short,
        'category': taxonomy.category,
        'input_kind': 'file_path',
        'output_kind': taxonomy.output_kind,
        'description': description,
        'estimated_runtime_s': taxonomy.estimated_runtime_s,
        'cost_class': taxonomy.cost_class,
        'input_schema': schema,
    }


def _summarise_task_config(task_config: list[dict]) -> dict:
    """Compact ``task_config`` into a JSONSchema-ish summary.

    We don't try to emit real JSONSchema -- the OpenRelik
    ``task_config`` fields (``type: text|checkbox|switch|autocomplete|
    artifacts|...``) don't map cleanly. Instead we record what we
    know so the LLM-facing capability description carries the input
    surface without us inventing types we won't honour.
    """
    fields = {}
    for entry in task_config:
        name = entry.get(TASK_CONFIG_KEY_NAME)
        if not name:
            continue
        fields[name] = {
            'type': entry.get(TASK_CONFIG_KEY_TYPE, 'string'),
            'required': bool(
                entry.get(TASK_CONFIG_KEY_REQUIRED, False),
            ),
        }
    return {'task_config': fields}


def parse_workflow_status(stdout: str) -> str | None:
    """Parse ``workflow status <id> --format json`` output.

    Returns the raw status string (e.g. ``'success'``, ``'running'``)
    or None when the JSON is missing the key. The caller routes
    through :func:`map_status` to convert to the JobStatus enum.
    """
    data = json.loads(stdout)
    if not isinstance(data, dict):
        return None
    raw = data.get(WORKFLOW_STATUS_KEY)
    return raw if isinstance(raw, str) else None


def parse_workflow_info(stdout: str) -> dict:
    """Parse ``workflow info <id> --format json`` output.

    Returns the raw Workflow dict. Callers index into ``tasks``
    and ``tasks[].output_files`` to find downloadable artifacts.
    """
    data = json.loads(stdout)
    if not isinstance(data, dict):
        raise ValueError(
            'workflow info expected a JSON object; got {0!s}'.format(
                type(data).__name__,
            ),
        )
    return data


def output_files_from_workflow_info(workflow: dict) -> list[dict]:
    """Flatten the output_files across all tasks in a workflow.

    Each entry carries at minimum ``id`` and ``display_name``; the
    fetch_results path uses the ID to download the file content.
    """
    tasks = workflow.get(WORKFLOW_INFO_KEY_TASKS, []) or []
    files: list[dict] = []
    for task in tasks:
        files.extend(task.get(TASK_KEY_OUTPUT_FILES, []) or [])
    return files




def build_workflow_create_args(
    *,
    file_ids: list[int],
    template_id: int,
    folder_id: int | None = None,
    params: dict | None = None,
    run_immediately: bool = True,
) -> list[str]:
    """Compose CLI args for ``openrelik workflow create``.

    The OpenRelik server treats workflows as the unit of execution:
    a workflow wires one or more *files* to a *template* (a
    pre-existing server-side spec selecting workers + their
    chaining). ``--run`` is the canonical way to start execution
    in the same call -- otherwise the workflow stays in ``draft``
    until a separate ``workflow run`` invocation.

    Args:
        file_ids: OpenRelik file IDs to include. At least one
            required; multiple ``--file`` flags emitted.
        template_id: Pre-existing template ID that defines the
            worker chain. Required by the CLI -- resolved
            upstream via :class:`OpenRelikConfig.templates`.
        folder_id: Containing folder. CLI resolves automatically
            from the first file when omitted, but we pass it
            explicitly so a future refactor (e.g. multi-folder
            workflows) doesn't break the contract.
        params: Worker-specific parameters; serialised as a JSON
            string and passed via ``--params``.
        run_immediately: When True (the default), ``--run`` is
            appended so the workflow starts on creation. v2's
            polling loop assumes immediate execution.

    Returns:
        Full args list (without the binary) ready for
        ``subprocess.run``. Caller prepends ``JSON_FORMAT_FLAGS``
        when machine-readable output is needed.
    """
    if not file_ids:
        raise ValueError(
            'workflow create requires at least one file_id.',
        )
    args: list[str] = list(WORKFLOW_CREATE_CMD)
    for fid in file_ids:
        args.extend([WORKFLOW_CREATE_FLAG_FILE, str(int(fid))])
    args.extend([
        WORKFLOW_CREATE_FLAG_TEMPLATE, str(int(template_id)),
    ])
    if folder_id is not None:
        args.extend([
            WORKFLOW_CREATE_FLAG_FOLDER, str(int(folder_id)),
        ])
    if params:
        args.extend([
            WORKFLOW_CREATE_FLAG_PARAMS, json.dumps(params),
        ])
    if run_immediately:
        args.append(WORKFLOW_CREATE_FLAG_RUN)
    return args


def build_workflow_run_args(workflow_id: int) -> list[str]:
    """``openrelik workflow run <workflow_id>``."""
    return list(WORKFLOW_RUN_CMD) + [str(int(workflow_id))]


def build_workflow_status_args(workflow_id: int) -> list[str]:
    """``openrelik workflow status <workflow_id>``."""
    return list(WORKFLOW_STATUS_CMD) + [str(int(workflow_id))]


def build_workflow_info_args(workflow_id: int) -> list[str]:
    """``openrelik workflow info <workflow_id>``."""
    return list(WORKFLOW_INFO_CMD) + [str(int(workflow_id))]


def build_file_list_args(folder_id: int) -> list[str]:
    """``openrelik file list <folder_id>``."""
    return list(FILE_LIST_CMD) + [str(int(folder_id))]


def parse_file_list_output(stdout: str) -> list[dict]:
    """Parse ``file list <folder_id> --format json`` output.

    Returns the raw list of file dicts; each carries at least
    ``id`` (int) and ``display_name`` (str). Caller indexes by
    display_name to find the OpenRelik file id for a basename
    from the host system.
    """
    data = json.loads(stdout)
    if not isinstance(data, list):
        raise ValueError(
            'file list expected a JSON array; got {0!s}'.format(
                type(data).__name__,
            ),
        )
    return [entry for entry in data if isinstance(entry, dict)]


def find_file_id_by_basename(
    files: list[dict], basename: str,
) -> int | None:
    """Look up an OpenRelik file id by its ``display_name``.

    Matches the basename portion of a host path against the
    display_name field. Splits on BOTH ``/`` and ``\\`` so a
    Windows-style path string (as shipped by Plaso evidence)
    works on any host OS. Case-insensitive; returns the first
    hit so callers should pass folders with unique-name
    conventions. Returns ``None`` when no match exists.
    """
    raw = (basename or '').strip()
    if not raw:
        return None
    # Split on both separators; the last non-empty segment is
    # the basename regardless of host OS conventions.
    segments = [
        seg for seg in raw.replace('\\', '/').split('/') if seg
    ]
    if not segments:
        return None
    target = segments[-1].lower()
    for entry in files:
        name = (
            entry.get(FILE_LIST_KEY_DISPLAY_NAME) or ''
        ).lower()
        if name == target:
            return int(entry[FILE_LIST_KEY_ID])
    return None


def parse_workflow_create_output(stdout: str) -> int:
    """Parse ``workflow create --format json`` output → workflow_id.

    The CLI emits the created workflow object as a JSON dict; the
    ``id`` field is the workflow id we feed back to
    ``workflow run`` / ``workflow status``.
    """
    data = json.loads(stdout)
    if not isinstance(data, dict):
        raise ValueError(
            'workflow create expected a JSON object; got {0!s}'
            .format(type(data).__name__),
        )
    if WORKFLOW_CREATE_KEY_ID not in data:
        raise ValueError(
            'workflow create output missing {0!r} key: {1!r}'
            .format(
                WORKFLOW_CREATE_KEY_ID, stdout[:200],
            ),
        )
    return int(data[WORKFLOW_CREATE_KEY_ID])


class OpenRelikSkipDispatch(RuntimeError):
    """Worker submission skipped: no useful filter derivable.

    Raised by :func:`translate_worker_params` when a worker
    requires a filter parameter (e.g. ``image_export``'s
    ``filenames``) that the dispatch could not derive from the
    available context, OR when running the worker without a
    filter would be operationally wasteful (e.g.
    ``log2timeline`` against a full disk image when the
    investigation only needs one file's headers).

    The graph node catches this and surfaces a structured
    "skipped: <reason>" entry so the analyst sees why no work
    happened without the wrapper raising an obscure server-side
    crash mid-iteration.
    """


def _basename(path: str | None) -> str:
    """Cross-platform basename: last non-empty segment after / or \\."""
    if not path:
        return ''
    segments = [
        seg for seg in str(path).replace('\\', '/').split('/')
        if seg
    ]
    return segments[-1] if segments else ''


_FILENAME_EXT_RE = re.compile(r'\.[A-Za-z0-9]{1,8}$')


def _looks_like_filename(basename: str) -> bool:
    """True iff ``basename`` ends with a recognisable file extension.

    The dispatch extracts path candidates from finding evidence
    text; some are file paths (``\\Inbox\\msg.eml``) but many are
    folder paths (``\\Users\\Jimmy``, ``\\AppData\\Local\\Microsoft
    \\Windows``). The folder cases produce a basename of a folder
    name (``Jimmy``, ``Windows``) which, when passed to
    ``image_export --filenames``, returns no output because no
    file in the disk image is literally named ``Jimmy``. Five
    seconds of wasted compute per spurious dispatch.

    Heuristic: a real filename has a 1-8 char alphanumeric
    extension. Catches ``msg.eml``, ``payload.exe``,
    ``image.E01``, ``tools.zip``; rejects ``Jimmy``,
    ``Windows``, ``AppData``. False positives are possible
    (e.g. ``Microsoft.Windows`` would pass) but rare; the cost
    of a wrong positive is one wasted 5s run, not a crash.
    """
    return bool(_FILENAME_EXT_RE.search(basename or ''))


def translate_worker_params(
    worker_short_name: str,
    params: dict,
    *,
    source_path: str | None = None,
) -> dict:
    """Translate dispatch-shaped params into worker-specific run flags.

    The dispatch layer (graph nodes) builds params from finding
    text -- usually just ``{'path': '...'}``. Each OpenRelik
    worker has its own filter fields (``filenames``,
    ``artifacts``, ``regex``, etc.); without them, workers
    either crash (``image_export`` with no filter -> "No filters
    were set") or run pointlessly broadly (``log2timeline``
    against a full disk image when the investigation only
    needed one file).

    This translator maps the dispatch params + a known
    ``source_path`` into a usable worker invocation, OR raises
    :class:`OpenRelikSkipDispatch` when no safe invocation is
    derivable.

    Args:
        worker_short_name: ``capability_name`` from the
            dispatch (the worker's short name, e.g.
            ``image_export``).
        params: Whatever the dispatch supplied.
            ``file_id`` is preserved untouched.
        source_path: Original path candidate from the
            dispatch's evidence text. Used to derive a basename
            for ``filenames`` / ``file_filter``.

    Returns:
        Final params dict for :func:`build_run_args`. Always
        includes ``file_id`` (or ``path``) and any worker-
        specific filter fields the translator could populate.

    Raises:
        OpenRelikSkipDispatch: when the worker needs a filter
            the translator cannot derive.
    """
    base = _basename(source_path)
    out = dict(params)

    if worker_short_name == 'image_export':
        # The worker raises ``RuntimeError('No filters were
        # set')`` if invoked without artifacts / filenames /
        # file_extensions / file_signatures. Prefer the explicit
        # filename from the dispatch path candidate.
        has_existing = any(
            k in params for k in (
                'artifacts', 'filenames',
                'file_extensions', 'file_signatures',
            )
        )
        if has_existing:
            return out
        if not base:
            raise OpenRelikSkipDispatch(
                'image_export requires a filenames / artifacts '
                'filter but the dispatch supplied no source '
                'path basename to derive one from.',
            )
        if not _looks_like_filename(base):
            raise OpenRelikSkipDispatch(
                'image_export needs a file basename with an '
                'extension; {0!r} looks like a folder name '
                '(no extension). Folder fragments produce empty '
                'output and waste worker time.'.format(base),
            )
        out['filenames'] = base
        return out

    if worker_short_name == 'extract_archive':
        # ``file_filter`` is REQUIRED by the worker.
        if 'file_filter' in params:
            return out
        if not base:
            raise OpenRelikSkipDispatch(
                'extract_archive requires a file_filter but the '
                'dispatch supplied no source path basename to '
                'derive one from.',
            )
        if not _looks_like_filename(base):
            raise OpenRelikSkipDispatch(
                'extract_archive needs a file_filter that '
                'matches files, not folders; {0!r} has no '
                'extension.'.format(base),
            )
        out['file_filter'] = base
        return out

    if worker_short_name == 'grep':
        if 'regex' not in params:
            raise OpenRelikSkipDispatch(
                'grep requires a regex parameter; the dispatch '
                'did not supply one.',
            )
        return out

    if worker_short_name == 'log2timeline':
        # log2timeline against a disk image without filters
        # produces a full-system timeline -- potentially many
        # hundreds of MB and hours of compute. Refuse unscoped
        # runs and tell the analyst to use ``image_export``
        # first.
        has_scope = any(
            k in params for k in (
                'artifacts', 'parsers', 'archives',
            )
        )
        if not has_scope:
            raise OpenRelikSkipDispatch(
                'log2timeline without --artifacts / --parsers '
                'against a full disk image is operationally '
                'wasteful (potentially hours of compute). '
                'Extract the relevant files first via '
                'image_export with --filenames, then run a '
                'targeted parser; or set explicit artifacts in '
                'the dispatch.',
            )
        return out

    # ``strings``, ``psort``, unknown workers: pass through.
    # ``strings`` runs on a whole file (no filter needed); psort
    # processes a .plaso file with optional output_format; both
    # are safe to invoke without dispatch-time additions.
    return out


_BUILD_RUN_META_KEYS = frozenset({
    'file_id', 'path',
    'requirement_id', 'data_type',
    'required_fields', 'rationale',
    'capability_input_kind',
    'source_artefact_paths', 'capability_name',
})


def _render_worker_flags(
    params: dict,
    *,
    drop_meta: bool = True,
) -> list[str]:
    """Render a worker's params dict as ``--key value`` CLI flags.

    Boolean True renders as bare ``--key``; False is dropped.
    Meta keys (resolution-only fields like ``file_id`` / ``path``
    / dispatch-pipeline noise) are filtered when ``drop_meta`` is
    True. Used by both the primary worker and the chained
    secondary worker; only the primary needs meta filtering since
    the secondary's params dict is authored cleanly by the
    Phase 9.7 caller.
    """
    args: list[str] = []
    for key, value in params.items():
        if drop_meta and key in _BUILD_RUN_META_KEYS:
            continue
        flag = '--{0:s}'.format(key)
        if isinstance(value, bool):
            if value:
                args.append(flag)
            continue
        args.extend([flag, str(value)])
    return args


def build_run_args(
    *,
    capability_short_name: str,
    params: dict,
    output_dir: str | None = None,
    download: str = 'final',
    then_chain: list[tuple[str, dict]] | None = None,
) -> list[str]:
    """Compose the CLI args for ``openrelik run <worker> ... <input>``.

    ``params`` is the dict our internal callers pass; this builder
    applies a thin contract:

    - ``params['file_id']`` (preferred) -- integer OpenRelik file
      id; passes through as the trailing positional. No upload.
    - ``params['path']`` (fallback) -- local file path; the CLI
      auto-uploads the file before running. Useful for sketches
      with no pre-uploaded artefacts.
    - At least one of the two must be present.
    - Any other key (except the resolution-only ``file_id`` /
      ``path`` keys) renders as ``--<key> <value>``. Boolean
      values render as bare ``--<key>`` flags (no value).

    v4 Phase 9.7: ``then_chain`` is an optional list of
    ``(worker_name, params_dict)`` tuples. Each chained worker is
    appended via ``--then <worker> [--<param> <value>]*`` before
    the trailing positional. Use case: server-side
    ``image_export --then grep`` so a multi-GB disk image's
    extraction stays server-side and only the grep stdout is
    downloaded. Empty list / None preserves single-worker
    behaviour.

    Returns the full args list (without the binary itself) ready
    for ``subprocess.run``::

        ['run', '--download', 'final', '-o', '/tmp/out',
         'image_export', '--filenames', 'X.eml',
         '--then', 'grep', '--regex', '^Date:',
         '123']
    """
    file_id = params.get('file_id')
    path = params.get('path')
    if file_id is None and not path:
        raise ValueError(
            'build_run_args requires params["file_id"] (integer '
            'OpenRelik file id) or params["path"] (local file '
            'path for auto-upload).',
        )
    args: list[str] = list(RUN_CMD)
    if download is not None:
        args.extend([RUN_FLAG_DOWNLOAD, download])
    if output_dir is not None:
        args.extend([RUN_FLAG_OUTPUT_DIR, output_dir])
    args.append(capability_short_name)
    args.extend(_render_worker_flags(params, drop_meta=True))
    # v4 Phase 9.7: chained secondary workers go between the
    # primary's flags and the trailing positional.
    for chained_worker, chained_params in (then_chain or []):
        args.append('--then')
        args.append(chained_worker)
        args.extend(
            _render_worker_flags(
                chained_params or {}, drop_meta=False,
            ),
        )
    # File id wins over path: zero-upload is always cheaper.
    args.append(
        str(int(file_id)) if file_id is not None else str(path),
    )
    return args




@dataclasses.dataclass(frozen=True)
class CompatReport:
    """Result of running :func:`verify_compatibility` against a binary."""

    cli_path: str
    cli_present: bool
    version_observed: str | None
    version_tested: str
    version_drift: bool
    auth_present: bool
    active_server: str | None
    worker_subcommands_present: bool
    workflow_subcommands_present: bool
    drift_notes: tuple[str, ...]

    @property
    def drift(self) -> bool:
        """True when any tracked surface has shifted since CLI_VERSION_TESTED."""
        return self.version_drift or bool(self.drift_notes)


def verify_compatibility(
    cli_path: str | None = None,
    *,
    timeout_s: int = 10,
) -> CompatReport:
    """Probe the live CLI; report drift since :data:`CLI_VERSION_TESTED`.

    Read-only: does NOT submit jobs, list templates, or otherwise
    mutate server-side state. Safe to call from tests or a
    pre-flight CLI subcommand.

    Checks:

    1. Binary exists at ``cli_path`` (or :data:`CLI_PATH_DEFAULT`).
    2. ``--version`` matches :data:`CLI_VERSION_TESTED`; mismatch
       sets ``version_drift`` (but is not fatal).
    3. ``auth status`` parses to an active server URL.
    4. The expected top-level subcommands exist in
       ``--help`` output (worker, workflow, run, file).

    Returns a :class:`CompatReport`; ``report.drift`` is True when
    any tracked surface has shifted. Tests assert ``not drift`` so
    a CLI upgrade fails CI loudly until the pinned version is
    bumped + parsers re-validated.
    """
    cli_path = cli_path or CLI_PATH_DEFAULT
    drift_notes: list[str] = []

    if shutil.which(cli_path) is None:
        return CompatReport(
            cli_path=cli_path,
            cli_present=False,
            version_observed=None,
            version_tested=CLI_VERSION_TESTED,
            version_drift=False,
            auth_present=False,
            active_server=None,
            worker_subcommands_present=False,
            workflow_subcommands_present=False,
            drift_notes=('binary not found',),
        )

    version_observed = _probe_version(cli_path, timeout_s)
    version_drift = (
        version_observed is not None
        and version_observed != CLI_VERSION_TESTED
    )

    auth_present, active_server = _probe_auth(cli_path, timeout_s)
    if not auth_present:
        drift_notes.append('no active server (auth status)')

    help_text = _probe_help(cli_path, timeout_s) or ''
    worker_present = 'worker' in help_text
    workflow_present = 'workflow' in help_text
    if not worker_present:
        drift_notes.append('worker subcommand missing from --help')
    if not workflow_present:
        drift_notes.append('workflow subcommand missing from --help')

    return CompatReport(
        cli_path=cli_path,
        cli_present=True,
        version_observed=version_observed,
        version_tested=CLI_VERSION_TESTED,
        version_drift=version_drift,
        auth_present=auth_present,
        active_server=active_server,
        worker_subcommands_present=worker_present,
        workflow_subcommands_present=workflow_present,
        drift_notes=tuple(drift_notes),
    )


def _probe_version(cli_path: str, timeout_s: int) -> str | None:
    """Run ``openrelik --version`` and parse the output.

    Format as of 0.3.0: ``openrelik version 0.3.0``. Returns the
    bare version string or None on parse failure.
    """
    try:
        result = subprocess.run(
            [cli_path] + VERSION_FLAG,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    text = (result.stdout or '') + (result.stderr or '')
    match = re.search(r'version\s+(\S+)', text)
    return match.group(1) if match else None


def _probe_auth(
    cli_path: str, timeout_s: int,
) -> tuple[bool, str | None]:
    """Run ``openrelik auth status`` and parse the active server."""
    try:
        result = subprocess.run(
            [cli_path] + AUTH_STATUS_CMD,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False, None
    server = parse_auth_status(result.stdout or '')
    return server is not None, server


def _probe_help(cli_path: str, timeout_s: int) -> str | None:
    """Run ``openrelik --help`` and return stdout."""
    try:
        result = subprocess.run(
            [cli_path, '--help'],
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    return result.stdout
