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
"""OpenRelik integration interface.

The Protocol shape and supporting value types
(``OpenRelikCapability`` / ``OpenRelikArtifact`` /
``DeferredAnalysisRequest`` / ``JobId`` / ``JobStatus`` /
``JobResult``) are the contract between the graph nodes that call
OpenRelik (Step 10) and the implementations:

- :class:`MockOpenRelikTools` (Step 10a) -- canned manifest +
  deterministic stubs; backs every test that exercises the
  collection / retrieval / analysis flows without depending on a
  running server.
- :class:`RealOpenRelikTools` (Step 11) -- shells out to the
  ``openrelik`` Go CLI (no Python OpenRelik SDK, per the project's
  "skill-over-MCP" preference). All command strings, JSON keys,
  and worker -> capability taxonomy live in
  :mod:`ghost_investigator.tools.openrelik_cli_spec` so the
  surface can be re-validated against future CLI versions in one
  place.

``RunContext`` carries an optional ``openrelik_tools`` field that
defaults to ``None`` so the field set is forward-compatible; only
the build factory wires a concrete implementation when the operator
has opted in via ``--enable-openrelik`` + a healthy CLI/auth state.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import logging
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import TYPE_CHECKING, Any, NewType, Protocol

if TYPE_CHECKING:
    pass


logger = logging.getLogger(__name__)


JobId = NewType('JobId', str)


class JobStatus(str, enum.Enum):
    """Lifecycle states of an OpenRelik workflow job."""

    PENDING = 'pending'
    RUNNING = 'running'
    SUCCEEDED = 'succeeded'
    FAILED = 'failed'
    TIMED_OUT = 'timed_out'


@dataclasses.dataclass(frozen=True)
class OpenRelikCapability:
    """One tool/workflow exposed by the OpenRelik server.

    Pinned at run start by ``discover_openrelik_capabilities`` (10a)
    into ``GraphState.openrelik_capabilities``; read by planner prompts
    (``DecomposeQuestion``, ``AssessDataRequirements``) and by the
    sub-question runner's artifact-dispatch logic. ``output_kind``
    drives how downstream nodes route results:

    - ``events`` -- ingested back into the sketch via the existing
      Timesketch ingest API; ``explore_schema`` re-runs to refresh
      the schema for subsequent nodes (10b ``ingest_openrelik_events``).
    - ``file_bytes`` / ``report`` / ``structured`` -- attached to a
      finding as evidence; bytes/reports spill to disk and only
      metadata (``OpenRelikArtifact``) travels through the graph
      (10b/10c ``attach_openrelik_artifacts``).

    ``cost_class`` distinguishes inline-dispatch capabilities
    (``cheap``/``medium``) from those that go through the deferred
    queue + HITL gate #5a (``expensive``).
    """

    name: str
    category: str  # 'collection' | 'retrieval' | 'analysis'
    input_kind: str
    output_kind: str  # 'events' | 'file_bytes' | 'report' | 'structured'
    description: str
    estimated_runtime_s: int
    cost_class: str  # 'cheap' | 'medium' | 'expensive'
    input_schema: dict


@dataclasses.dataclass(frozen=True)
class OpenRelikArtifact:
    """Metadata-only handle to a spilled-to-disk OpenRelik output.

    Bytes/reports never live in ``GraphState`` (token-budget concern):
    they spill to ``ctx.cache_dir/openrelik_artifacts/{sha256}.{ext}``
    and only this metadata travels through the graph. ``llm_summary``
    is produced by the ``SummariseArtifact`` DSPy sig so downstream
    LLM calls have a one-paragraph synopsis without the raw bytes
    being prompted. Raw bytes are loaded only on explicit request.

    ``source_finding_id`` is ``None`` for collection-flow artifacts
    (those go straight to ingest, not to a specific finding) and set
    for retrieval/analysis-flow artifacts requested by the runner.
    """

    artifact_id: str
    capability_name: str
    source_finding_id: str | None
    output_kind: str  # 'file_bytes' | 'report' | 'structured'
    on_disk_path: str
    size_bytes: int
    sha256: str
    llm_summary: str


@dataclasses.dataclass(frozen=True)
class DeferredAnalysisRequest:
    """An expensive analysis the runner asked for but did NOT invoke inline.

    Queued onto ``GraphState.deferred_openrelik_requests`` during
    ``iteration_step``; drained at the iteration boundary by
    ``process_deferred_openrelik_requests`` (10c) behind HITL gate
    #5a. ``rationale`` is captured at request time so the analyst
    has the runner's reasoning when reviewing the batch and so the
    later ``attach_openrelik_artifacts`` step can re-establish
    context that the runner had at the moment of request.
    """

    request_id: str
    capability_name: str
    params: dict
    source_finding_id: str
    rationale: str


@dataclasses.dataclass
class JobResult:
    """Result returned for a finished OpenRelik job.

    ``payload`` shape depends on ``output_kind``: ``bytes`` for
    ``file_bytes``, ``dict`` for ``report``/``structured``,
    ``list[dict]`` for ``events``. Routing nodes know the
    ``output_kind`` from the originating capability and downcast
    accordingly.
    """

    job_id: str
    status: JobStatus
    output_kind: str
    payload: Any
    error: str | None = None


class OpenRelikTools(Protocol):
    """Pluggable OpenRelik client.

    Implementations:

    - Step 10a ``MockOpenRelikTools`` -- canned manifest plus
      deterministic stub responses keyed by ``(capability_name,
      params)``. Used by tests that exercise the collection /
      retrieval / analysis flows end-to-end without depending on a
      running OpenRelik server.
    - Step 11 ``RealOpenRelikTools`` -- shells out to
      ``openrelik-go-client`` with ``--json-output`` and parses the
      JSON. Per the project's "skill-over-MCP" preference, no
      Python OpenRelik SDK is introduced.

    Step 1 ships the Protocol only. ``RunContext.openrelik_tools``
    defaults to ``None``; nothing calls these methods until Step 10.
    """

    def discover_capabilities(self) -> tuple[OpenRelikCapability, ...]:
        """Query the server's manifest of installed workflows/tools.

        Pinned at run start by ``discover_openrelik_capabilities``
        (10a); resume reads the pinned manifest from checkpoint
        rather than re-discovering, so the audit trail reflects the
        toolset that was on offer when each decision was made.
        """
        ...

    def submit_job(
        self,
        capability_name: str,
        params: dict,
    ) -> JobId:
        """Submit a workflow job; return its OpenRelik job id.

        ``capability_name`` MUST be one of the capability names
        returned by :meth:`discover_capabilities`. ``params`` MUST
        validate against that capability's ``input_schema``.
        """
        ...

    def poll_job(self, job_id: JobId) -> JobStatus:
        """Return the current status of ``job_id``."""
        ...

    def fetch_results(self, job_id: JobId) -> JobResult:
        """Fetch the terminal result for a finished job.

        Caller should only invoke once :meth:`poll_job` has returned
        a terminal status (``SUCCEEDED`` / ``FAILED`` / ``TIMED_OUT``).
        """
        ...

    def invoke_blocking(
        self,
        capability_name: str,
        params: dict,
        timeout_s: int,
    ) -> JobResult:
        """Submit + poll synchronously with a hard timeout.

        Used by the runner's inline dispatch path (10c cheap/medium).
        Raises ``TimeoutError`` rather than blocking past
        ``timeout_s`` for capabilities that lack a quick-poll mode.
        """
        ...

    def invoke_blocking_chained(
        self,
        primary_capability: str,
        primary_params: dict,
        chained_workers: list[tuple[str, dict]],
        timeout_s: int,
    ) -> JobResult:
        """Run a primary worker plus one or more chained workers.

        v4 Phase 9.7: shells out to
        ``openrelik run <primary> [<primary flags>] --then <worker> ...``
        in a single CLI invocation. The chained worker(s) run
        server-side; only the FINAL worker's output is downloaded.

        Use case: ``image_export --then grep --regex 'Date:'`` so a
        multi-GB disk image's extraction stays server-side and only
        the ~80-byte grep stdout traverses the wire.

        Default implementations (Mock + Real) MAY raise
        ``NotImplementedError`` if the underlying CLI / server does
        not yet support ``--then``; callers SHOULD fall back to
        local-execution extraction.
        """
        ...


_MOCK_MANIFEST: tuple[OpenRelikCapability, ...] = (
    OpenRelikCapability(
        name='collect_proxy_logs',
        category='collection',
        input_kind='host_target',
        output_kind='events',
        description=(
            'Collect web proxy logs from the target host and ingest '
            'as Timesketch events.'
        ),
        estimated_runtime_s=180,
        cost_class='medium',
        input_schema={
            'host': 'string',
            'time_range': 'string',
        },
    ),
    OpenRelikCapability(
        name='collect_evtx',
        category='collection',
        input_kind='host_target',
        output_kind='events',
        description=(
            'Collect Windows EVTX channels from the target host and '
            'ingest as Timesketch events.'
        ),
        estimated_runtime_s=240,
        cost_class='medium',
        input_schema={
            'host': 'string',
            'channels': 'list[string]',
        },
    ),
    OpenRelikCapability(
        name='extract_file',
        category='retrieval',
        input_kind='file_path',
        output_kind='file_bytes',
        description='Pull file bytes for a referenced path.',
        estimated_runtime_s=5,
        cost_class='cheap',
        input_schema={'path': 'string'},
    ),
    OpenRelikCapability(
        name='yara_scan',
        category='analysis',
        input_kind='file_path',
        output_kind='report',
        description='Run yara rules against a file; returns matches.',
        estimated_runtime_s=10,
        cost_class='cheap',
        input_schema={
            'path': 'string',
            'ruleset': 'string',
        },
    ),
    OpenRelikCapability(
        name='strings_extract',
        category='analysis',
        input_kind='file_path',
        output_kind='structured',
        description=(
            'Extract printable strings from a binary; returns a '
            'structured report.'
        ),
        estimated_runtime_s=15,
        cost_class='cheap',
        input_schema={
            'path': 'string',
            'min_length': 'integer',
        },
    ),
    OpenRelikCapability(
        name='capa_decompile',
        category='analysis',
        input_kind='file_path',
        output_kind='structured',
        description=(
            'Run capa decompiler against a binary; returns capability '
            'and ATT&CK mappings.'
        ),
        estimated_runtime_s=900,
        cost_class='expensive',
        input_schema={'path': 'string'},
    ),
)
"""Canned manifest used by ``MockOpenRelikTools``.

Covers all four ``output_kind`` values (``events``, ``file_bytes``,
``report``, ``structured``) and both ends of ``cost_class``
(``cheap`` / ``medium`` / ``expensive``) so tests can exercise:

- the collection ingest path (10b)
- inline retrieval + cheap analysis (10c cheap/medium)
- the deferred queue + HITL #5a (10c expensive)
"""


class MockOpenRelikTools:
    """Deterministic in-process implementation of ``OpenRelikTools``.

    Used by tests that exercise the OpenRelik graph nodes without
    depending on a running OpenRelik server. Submitted jobs progress
    deterministically: every poll after submission returns
    ``SUCCEEDED`` (no flaky pending/running states), and
    :meth:`fetch_results` returns a ``JobResult`` whose ``payload``
    shape matches the capability's ``output_kind``.

    Stub payloads are keyed by ``(capability_name, repr(params))``
    so tests can assert against deterministic byte-equal output.
    Tests that need a specific payload register it via
    :meth:`register_payload`; capabilities with no registered payload
    fall back to a documented default per ``output_kind``.

    Behavioural overrides for failure-path tests:

    - :meth:`fail_next_submission` -- next ``submit_job`` raises
      ``RuntimeError`` (simulates server unreachable).
    - :meth:`force_status_for` -- pin a job's ``poll_job`` result to
      a non-success terminal status (simulates job failure / timeout).
    - :meth:`fail_discovery` -- ``discover_capabilities`` raises
      (simulates manifest endpoint failure).
    """

    def __init__(
        self,
        *,
        manifest: tuple[OpenRelikCapability, ...] | None = None,
    ) -> None:
        self._manifest: tuple[OpenRelikCapability, ...] = (
            manifest if manifest is not None else _MOCK_MANIFEST
        )
        self._capabilities_by_name: dict[str, OpenRelikCapability] = {
            cap.name: cap for cap in self._manifest
        }
        self._next_job_id: int = 0
        self._jobs: dict[JobId, tuple[str, dict]] = {}
        self._payloads: dict[tuple[str, str], Any] = {}
        self._forced_statuses: dict[JobId, JobStatus] = {}
        self._fail_next_submission: bool = False
        self._fail_discovery: bool = False
        # v4 Phase 9.7 observation log for chained invocations.
        # Tests assert on this to confirm ``--then`` routing.
        self.chained_calls: list[
            tuple[str, dict, list[tuple[str, dict]]]
        ] = []

    def register_payload(
        self,
        capability_name: str,
        params: dict,
        payload: Any,
    ) -> None:
        """Pin the ``payload`` returned by ``fetch_results``.

        Keyed by ``(capability_name, repr(params))`` so tests get
        deterministic byte-equal output for a specific input.
        """
        self._payloads[
            (capability_name, repr(sorted(params.items())))
        ] = payload

    def fail_next_submission(self) -> None:
        """Make the next ``submit_job`` call raise ``RuntimeError``."""
        self._fail_next_submission = True

    def force_status_for(
        self, job_id: JobId, status: JobStatus,
    ) -> None:
        """Pin a non-success terminal status for a submitted job."""
        self._forced_statuses[job_id] = status

    def fail_discovery(self) -> None:
        """Make the next ``discover_capabilities`` raise."""
        self._fail_discovery = True

    def discover_capabilities(self) -> tuple[OpenRelikCapability, ...]:
        if self._fail_discovery:
            self._fail_discovery = False
            raise RuntimeError('mock: discovery failed')
        return self._manifest

    def submit_job(
        self,
        capability_name: str,
        params: dict,
    ) -> JobId:
        if self._fail_next_submission:
            self._fail_next_submission = False
            raise RuntimeError('mock: submission failed')
        if capability_name not in self._capabilities_by_name:
            raise ValueError(
                'unknown capability: {0!r}'.format(capability_name),
            )
        self._next_job_id += 1
        job_id = JobId('mock-job-{0:d}'.format(self._next_job_id))
        self._jobs[job_id] = (capability_name, dict(params))
        return job_id

    def poll_job(self, job_id: JobId) -> JobStatus:
        if job_id not in self._jobs:
            raise KeyError(
                'unknown job_id: {0!r}'.format(job_id),
            )
        return self._forced_statuses.get(job_id, JobStatus.SUCCEEDED)

    def fetch_results(self, job_id: JobId) -> JobResult:
        if job_id not in self._jobs:
            raise KeyError(
                'unknown job_id: {0!r}'.format(job_id),
            )
        capability_name, params = self._jobs[job_id]
        capability = self._capabilities_by_name[capability_name]
        status = self._forced_statuses.get(job_id, JobStatus.SUCCEEDED)
        payload_key = (
            capability_name,
            repr(sorted(params.items())),
        )
        payload = self._payloads.get(
            payload_key,
            _default_payload(capability.output_kind),
        )
        if status is not JobStatus.SUCCEEDED:
            return JobResult(
                job_id=job_id,
                status=status,
                output_kind=capability.output_kind,
                payload=payload,
                error='mock: forced status {0!s}'.format(status.value),
            )
        return JobResult(
            job_id=job_id,
            status=status,
            output_kind=capability.output_kind,
            payload=payload,
        )

    def invoke_blocking(
        self,
        capability_name: str,
        params: dict,
        timeout_s: int,
    ) -> JobResult:
        del timeout_s  # mock executes synchronously, never times out
        job_id = self.submit_job(capability_name, params)
        return self.fetch_results(job_id)

    def invoke_blocking_chained(
        self,
        primary_capability: str,
        primary_params: dict,
        chained_workers: list[tuple[str, dict]],
        timeout_s: int,
    ) -> JobResult:
        """Mock implementation: records the chain on ``self.chained_calls``.

        Returns the payload registered for the FINAL worker in the
        chain (under that worker's name + the chained params).
        Tests register payloads via :meth:`register_payload` keyed
        on the final worker.
        """
        del timeout_s
        chained_workers = list(chained_workers)
        self.chained_calls.append(
            (primary_capability, dict(primary_params), chained_workers),
        )
        if not chained_workers:
            return self.invoke_blocking(
                primary_capability, primary_params, 0,
            )
        # The output_kind of the chain is the FINAL worker's
        # output_kind in the manifest; default to the primary's
        # when the chained worker isn't registered.
        final_worker, final_params = chained_workers[-1]
        final_cap = self._capabilities_by_name.get(
            final_worker,
        ) or self._capabilities_by_name.get(primary_capability)
        if final_cap is None:
            return JobResult(
                job_id='mock-chain',
                status=JobStatus.FAILED,
                output_kind='structured',
                payload=_default_payload('structured'),
                error='unknown chained worker',
            )
        payload_key = (
            final_worker,
            repr(sorted((final_params or {}).items())),
        )
        payload = self._payloads.get(
            payload_key,
            _default_payload(final_cap.output_kind),
        )
        return JobResult(
            job_id='mock-chain',
            status=JobStatus.SUCCEEDED,
            output_kind=final_cap.output_kind,
            payload=payload,
        )


def _default_payload(output_kind: str) -> Any:
    """Default ``JobResult.payload`` per ``output_kind``.

    Used when a test has not registered an explicit payload via
    :meth:`MockOpenRelikTools.register_payload`. Documented shapes:

    - ``events`` -- empty event list
    - ``file_bytes`` -- empty bytes
    - ``report`` / ``structured`` -- empty dict
    """
    if output_kind == 'events':
        return []
    if output_kind == 'file_bytes':
        return b''
    return {}


_EXTRACTION_OUTPUT_DEFAULT_CAP = 600


def extract_from_artifact(
    *,
    local_path: str,
    worker: str,
    params: dict,
    max_output_chars: int = _EXTRACTION_OUTPUT_DEFAULT_CAP,
    cache: Any | None = None,
) -> str:
    """Dispatch to a registered :class:`ExtractionWorker` plugin.

    Phase 8 helper: ``ExtractFromArtefact`` (the DSPy sig) proposes
    a ``(worker_name, pattern)`` pair; this helper looks up the
    worker in
    :mod:`ghost_investigator.tools.extractors.registry` and
    runs its ``.extract(...)`` method against ``local_path``.

    v4 Phase 9.9: when ``cache`` is provided (an
    :class:`extraction_cache.ExtractionCache` instance), the result
    is memoised keyed by ``(sha256(local_path), worker, pattern,
    sorted_params_json)``. Repeat invocations skip the plugin and
    return the cached stdout. Pass ``cache=None`` to bypass the
    cache (tests, or one-shot invocations where memoisation
    would skew measurements).

    Args:
        local_path: Path to the artefact bytes on local disk.
        worker: Plugin name. Must be registered.
        params: Worker-tuning params. Must include ``pattern``.
        max_output_chars: Upper bound on the returned text length.
        cache: Optional :class:`ExtractionCache` instance for
            memoisation.

    Returns:
        Up to ``max_output_chars`` of matching content. Empty
        string on unknown worker, unreadable file, bad pattern,
        or no matches.
    """
    from ghost_investigator.tools.extractors import lookup

    if not local_path:
        return ''
    impl = lookup(worker)
    if impl is None:
        logger.warning(
            'extract_from_artifact: unknown worker %r '
            '(see tools/extractors/ for registered plugins).',
            worker,
        )
        return ''
    p = dict(params or {})
    pattern = str(p.pop('pattern', '') or '')
    # Cache check before invoking the plugin.
    if cache is not None:
        try:
            cached = cache.get(
                local_path=local_path,
                worker=worker,
                pattern=pattern,
                params=p,
            )
        except Exception as exc:  # noqa: BLE001 -- best-effort
            logger.warning(
                'extract_from_artifact: cache.get raised: %r',
                exc,
            )
            cached = None
        if cached is not None:
            logger.debug(
                'extract_from_artifact: cache hit '
                '(worker=%s pattern=%r)', worker, pattern,
            )
            return cached[:max_output_chars]
    try:
        out = impl.extract(
            local_path=local_path,
            pattern=pattern,
            params=p,
            max_output_chars=max_output_chars,
        )
    except Exception as exc:  # noqa: BLE001 -- best-effort
        logger.warning(
            'extract_from_artifact: %s.extract raised: %r',
            worker, exc,
        )
        return ''
    if cache is not None and out:
        try:
            cache.put(
                local_path=local_path,
                worker=worker,
                pattern=pattern,
                params=p,
                stdout=out,
            )
        except Exception as exc:  # noqa: BLE001 -- best-effort
            logger.warning(
                'extract_from_artifact: cache.put raised: %r',
                exc,
            )
    return out


class OpenRelikAuthError(RuntimeError):
    """Raised when the CLI has no active authenticated server.

    Surfaces in graph contexts as a non-fatal degradation: the
    discover node logs WARNING and pins an empty manifest, so the
    investigation proceeds as if no OpenRelik client were
    configured. The build factory can also choose to refuse
    construction up-front (Step 11.4) when ``--enable-openrelik``
    is set but auth is missing, so the operator gets a loud error
    rather than silent skips.
    """


class OpenRelikFileNotFound(RuntimeError):
    """The requested file is not present in the configured folder.

    The wrapper looks up ``params['file_id']`` (when set) or the
    basename of ``params['path']`` against ``file list <folder_id>``.
    If neither match, this raises so the caller can surface a
    clear "upload the file first" message to the operator.
    """


class RealOpenRelikTools:
    """``OpenRelikTools`` implementation backed by the ``openrelik`` Go CLI.

    Shells out via ``subprocess.run``; never imports a Python
    OpenRelik SDK. All command strings, JSON keys, and the
    worker -> capability taxonomy live in
    :mod:`openrelik_cli_spec` so the surface can be re-validated
    against future CLI versions in one place.

    Async lifecycle is **degenerate by necessity**: stock OpenRelik
    servers ship with no workflow templates, so the
    ``workflow create --template`` path can't be used. Instead we
    use ``openrelik run <worker> ... <input>``, which is
    synchronous (submits + polls + downloads in one CLI invocation).
    The Protocol's ``submit_job`` blocks until completion and caches
    the result; ``poll_job`` returns ``SUCCEEDED`` for any cached
    job; ``fetch_results`` returns the cached payload. The 10b/10c
    polling-budget loop still works -- it just always exits on the
    first pass.

    When OpenRelik servers grow templates or a non-CLI submit API,
    the real async path can replace the synchronous ``run`` calls
    here without touching the Protocol.

    Usage::

        tools = RealOpenRelikTools(
            cli_path='/opt/homebrew/bin/openrelik',
            cache_dir=Path('/tmp/inv-1/openrelik_run'),
        )
        # Verify on construction; raises OpenRelikAuthError if no
        # active server.
        tools.verify_auth()
        capabilities = tools.discover_capabilities()
    """

    def __init__(
        self,
        *,
        cli_path: str | None = None,
        server_url: str | None = None,
        cache_dir: Path | str | None = None,
        api_token_env_var: str | None = None,
        folder_id: int | None = None,
        templates: dict[str, int] | None = None,
    ) -> None:
        from ghost_investigator.tools import (
            openrelik_cli_spec as spec,
        )
        self._spec = spec
        self._cli_path = cli_path or spec.CLI_PATH_DEFAULT
        self._server_url = server_url
        self._cache_dir = (
            Path(cache_dir) if cache_dir is not None else None
        )
        self._api_token_env_var = api_token_env_var
        # Resolved by ``_resolve_openrelik_folder_id`` upstream
        # (CLI flag, YAML mapping, or HITL prompt). When set,
        # ``submit_job`` uses the workflow lifecycle (v2). When
        # ``None``, falls back to the legacy ``openrelik run``
        # synchronous path (v1).
        self._folder_id = folder_id
        # Worker short-name → server-side template_id mapping.
        # ``workflow create`` requires a template; this mapping
        # is the operator's contract for which OpenRelik
        # template wires each capability. Populated from
        # ``config.openrelik.templates``.
        self._templates = dict(templates or {})
        # Populated on first ``discover_capabilities``.
        self._capabilities: tuple[OpenRelikCapability, ...] | None = None
        # Keys minted by ``submit_job``. ``openrelik run`` is
        # synchronous so the cache holds the completed result.
        self._completed_jobs: dict[JobId, JobResult] = {}
        self._next_job_seq: int = 0
        # Cached ``file list <folder_id>`` response for basename
        # → file_id lookup. Refreshed lazily.
        self._files_in_folder: list[dict] | None = None

    @property
    def folder_id(self) -> int | None:
        """The OpenRelik folder id this wrapper submits against."""
        return self._folder_id

    @property
    def templates(self) -> dict[str, int]:
        """Worker short-name → template_id mapping (defensive copy)."""
        return dict(self._templates)

    def verify_auth(self) -> str:
        """Confirm an active server is configured; return its URL.

        Raises :class:`OpenRelikAuthError` when:

        - The binary is missing.
        - ``auth status`` returns no active server.
        - ``server_url`` was specified at construction and doesn't
          match the active server (operator opted into a specific
          server but the CLI is pointed elsewhere).

        Cheap: one subprocess call, ~50ms. Caller can invoke
        repeatedly; we don't cache because auth state can change
        out of band (analyst runs ``openrelik auth login`` while
        the investigation is paused at HITL).
        """
        if shutil.which(self._cli_path) is None:
            raise OpenRelikAuthError(
                'openrelik binary not found at {0!r}'.format(
                    self._cli_path,
                ),
            )
        result = self._run_cli(
            self._spec.AUTH_STATUS_CMD,
            json_output=False,
            timeout_s=10,
        )
        active = self._spec.parse_auth_status(result.stdout or '')
        if not active:
            raise OpenRelikAuthError(
                'no active OpenRelik server (run `openrelik auth '
                'login`).',
            )
        if (
            self._server_url is not None
            and active.rstrip('/') != self._server_url.rstrip('/')
        ):
            raise OpenRelikAuthError(
                'active OpenRelik server {0!r} does not match '
                'configured server_url {1!r}'.format(
                    active, self._server_url,
                ),
            )
        return active

    def discover_capabilities(self) -> tuple[OpenRelikCapability, ...]:
        """Pin the worker manifest from the live server.

        Cached after the first successful call (capabilities are
        pinned for the run per the 10a design). On any failure
        (auth, subprocess, parse) returns an empty tuple and logs
        WARNING -- matches the 10a discover node's "non-fatal
        degradation" contract.
        """
        if self._capabilities is not None:
            return self._capabilities
        try:
            self.verify_auth()
        except OpenRelikAuthError as exc:
            logger.warning(
                'discover_capabilities: auth check failed: %r',
                exc,
            )
            self._capabilities = ()
            return self._capabilities

        try:
            result = self._run_cli(
                self._spec.WORKER_LIST_CMD,
                json_output=True,
                timeout_s=15,
            )
            workers = self._spec.parse_worker_list(result.stdout)
        except (
            subprocess.SubprocessError, OSError,
            json.JSONDecodeError, ValueError,
        ) as exc:
            logger.warning(
                'discover_capabilities: worker list failed: %r',
                exc,
            )
            self._capabilities = ()
            return self._capabilities

        capabilities: list[OpenRelikCapability] = []
        for worker in workers:
            try:
                kwargs = self._spec.worker_to_capability_kwargs(
                    worker,
                )
                capabilities.append(OpenRelikCapability(**kwargs))
            except Exception as exc:  # noqa: BLE001 -- per-worker
                logger.warning(
                    'discover_capabilities: failed to translate '
                    'worker %r: %r',
                    worker.get(
                        self._spec.WORKER_KEY_TASK_NAME, '?',
                    ),
                    exc,
                )
        self._capabilities = tuple(capabilities)
        logger.info(
            'RealOpenRelikTools: pinned %d capabilities from %s',
            len(self._capabilities), self._cli_path,
        )
        return self._capabilities

    def submit_job(
        self,
        capability_name: str,
        params: dict,
    ) -> JobId:
        """Run the worker synchronously; cache the result.

        When a folder is configured (v2 mode), translates
        ``params['path']`` to ``params['file_id']`` via a basename
        lookup against the folder's ``file list``. Then shells out
        to ``openrelik run <worker> [flags] <file_id>``. The CLI
        downloads outputs synchronously; we cache the
        :class:`JobResult` so the Protocol's poll/fetch path works.

        When no folder is configured (v1 mode), the legacy
        host-path positional is used unchanged -- the CLI
        auto-uploads the local file before running.

        OpenRelik server versions through 0.3.0 don't expose
        ``template create`` in the UI or CLI, so the workflow
        lifecycle (``workflow create --template``) is unusable
        for new operator setups. ``openrelik run`` is the
        canonical synchronous primitive that works without
        server-side template setup.
        """
        if self._folder_id is not None:
            # Capture the source path BEFORE translation strips it.
            source_path = params.get('path')
            params = self._translate_params_to_file_id(params)
            # Inject worker-specific filter fields (e.g.
            # ``image_export --filenames``) or refuse unscoped
            # runs (e.g. ``log2timeline`` on a full disk image).
            params = self._spec.translate_worker_params(
                capability_name,
                params,
                source_path=source_path,
            )
        result = self._run_worker_sync(
            capability_name=capability_name,
            params=params,
            timeout_s=self._default_blocking_timeout(),
        )
        job_id = self._mint_job_id()
        self._completed_jobs[job_id] = result
        return job_id

    def _translate_params_to_file_id(
        self, params: dict,
    ) -> dict:
        """Resolve ``params['path']`` to ``params['file_id']`` in-folder.

        Honour an explicit ``file_id`` when set. Otherwise look
        up the basename of ``params['path']`` against
        ``file list <folder_id>`` (case-insensitive,
        separator-agnostic). Falls back to the folder's sole
        file when one exists -- right answer when the dispatch's
        discovered path references something *inside* a disk
        image and the folder holds that image. Empty or
        ambiguous folders raise :class:`OpenRelikFileNotFound`.

        Returns a NEW dict with ``file_id`` set and ``path``
        removed so the CLI args builder doesn't write the host
        path as the positional.
        """
        file_id = self._resolve_file_id_from_params(params)
        translated = {
            k: v for k, v in params.items()
            if k not in ('file_id', 'path')
        }
        translated['file_id'] = file_id
        return translated

    def _resolve_file_id_from_params(
        self, params: dict,
    ) -> int:
        """Map ``params`` to an OpenRelik file id within the folder.

        Resolution order:
          1. ``params['file_id']`` if present and integer-like.
          2. Basename of ``params['path']`` matched against the
             folder's ``file list`` output (case-insensitive).
          3. **Sole-file fallback**: when basename matching fails
             but the folder contains exactly one file, that file
             is used and a warning is logged. Common case: the
             folder holds one disk image and the dispatch path
             (extracted from finding text) references something
             *inside* the image (e.g. an .eml inside an .E01) --
             the right input for any worker is the disk image
             itself.

        Raises :class:`OpenRelikFileNotFound` when the folder is
        empty or holds multiple files with no matching basename.
        The folder file listing is cached on the instance so
        repeated submissions in the same run only pay one CLI
        roundtrip.
        """
        fid = params.get('file_id')
        if fid is not None:
            try:
                return int(fid)
            except (TypeError, ValueError):
                pass
        path = params.get('path')
        files = self._list_folder_files()
        if path:
            matched = self._spec.find_file_id_by_basename(
                files, str(path),
            )
            if matched is not None:
                return matched
        if len(files) == 1:
            sole = files[0]
            logger.warning(
                'openrelik: no basename match for %r in folder '
                '%d; falling back to the sole file %r (id=%d).',
                path, self._folder_id,
                sole.get('display_name'), sole['id'],
            )
            return int(sole['id'])
        if not files:
            raise OpenRelikFileNotFound(
                'OpenRelik folder {0:d} is empty. Upload a file '
                'to that folder before submitting jobs.'.format(
                    self._folder_id,
                ),
            )
        raise OpenRelikFileNotFound(
            'OpenRelik folder {0:d} has {1:d} files but none '
            'match the basename of {2!r}. Upload the right '
            'file, or pass an explicit file_id in params.'
            .format(self._folder_id, len(files), path),
        )

    def _list_folder_files(self) -> list[dict]:
        """Return the cached ``file list <folder_id>`` payload."""
        if self._files_in_folder is not None:
            return self._files_in_folder
        args = self._spec.build_file_list_args(self._folder_id)
        completed = self._run_cli(
            args, json_output=True, timeout_s=60,
        )
        self._files_in_folder = (
            self._spec.parse_file_list_output(
                completed.stdout or '',
            )
        )
        return self._files_in_folder

    def poll_job(self, job_id: JobId) -> JobStatus:
        """Return ``SUCCEEDED`` for known job ids; ``FAILED`` otherwise.

        Submit always either populates the cache or raises, so a
        job_id we've issued is always cached. An unknown job_id
        means the caller fabricated it or persisted across a
        process restart we don't survive (cache is in-memory only).
        """
        if job_id not in self._completed_jobs:
            return JobStatus.FAILED
        return self._completed_jobs[job_id].status

    def fetch_results(self, job_id: JobId) -> JobResult:
        """Return the cached :class:`JobResult` for a job_id.

        Raises ``KeyError`` for unknown job_ids -- callers should
        only fetch after a successful ``submit_job`` returned the
        id.
        """
        if job_id not in self._completed_jobs:
            raise KeyError(
                'unknown job_id: {0!r}'.format(job_id),
            )
        return self._completed_jobs[job_id]


    def invoke_blocking(
        self,
        capability_name: str,
        params: dict,
        timeout_s: int,
    ) -> JobResult:
        """Run the worker synchronously with a hard timeout.

        Used by the 10c runner-side dispatch for cheap/medium
        retrieval+analysis. Returns the :class:`JobResult` directly;
        does NOT cache. The runner spills the payload itself via
        ``graph.openrelik_dispatch.make_artifact``.
        """
        return self._run_worker_sync(
            capability_name=capability_name,
            params=params,
            timeout_s=timeout_s,
        )

    def invoke_blocking_chained(
        self,
        primary_capability: str,
        primary_params: dict,
        chained_workers: list[tuple[str, dict]],
        timeout_s: int,
    ) -> JobResult:
        """Run a chained ``--then`` invocation server-side.

        v4 Phase 9.7: composes
        ``openrelik run <primary> [<primary flags>] [--then <w> [...]]+ <input>``
        via :func:`openrelik_cli_spec.build_run_args` and shells out
        through the same plumbing as :meth:`invoke_blocking`. The
        output_kind of the returned :class:`JobResult` is the
        FINAL worker's output_kind from the manifest (falling back
        to the primary's when the chained worker isn't pinned).
        """
        return self._run_worker_sync(
            capability_name=primary_capability,
            params=primary_params,
            timeout_s=timeout_s,
            then_chain=list(chained_workers or []),
        )

    def _run_worker_sync(
        self,
        *,
        capability_name: str,
        params: dict,
        timeout_s: int,
        then_chain: list[tuple[str, dict]] | None = None,
    ) -> JobResult:
        """Execute ``openrelik run <worker> ... <input>`` and harvest output.

        The CLI downloads any produced files into a per-call
        tempdir; we read the first output file and return it as
        the ``payload``. ``output_kind`` comes from the cached
        capability manifest (defaults to ``'structured'`` when
        unknown). On any subprocess failure we return a non-success
        :class:`JobResult` with ``error`` populated, so the caller
        can route to ``dropped`` rather than crashing.

        ``then_chain`` (v4 Phase 9.7) appends ``--then <worker>``
        invocations after the primary worker's params. When set,
        the output_kind tracks the FINAL worker in the chain
        rather than the primary's.
        """
        capability = self._lookup_capability(capability_name)
        output_kind = (
            capability.output_kind if capability else 'structured'
        )
        # When chained, the result's output_kind belongs to the
        # FINAL worker (it produced what we download).
        if then_chain:
            final_worker_name = then_chain[-1][0]
            final_cap = self._lookup_capability(final_worker_name)
            if final_cap is not None:
                output_kind = final_cap.output_kind
        # Per-call tempdir under cache_dir for multi-run isolation.
        parent = (
            str(self._cache_dir)
            if self._cache_dir is not None
            else None
        )
        if parent is not None:
            Path(parent).mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(
            prefix='openrelik_run_', dir=parent,
        ) as tmpdir:
            args = self._spec.build_run_args(
                capability_short_name=capability_name,
                params=params,
                output_dir=tmpdir,
                download='final',
                then_chain=then_chain,
            )
            try:
                result = self._run_cli(
                    args, json_output=False, timeout_s=timeout_s,
                )
            except subprocess.TimeoutExpired as exc:
                return JobResult(
                    job_id='',
                    status=JobStatus.TIMED_OUT,
                    output_kind=output_kind,
                    payload=_default_payload(output_kind),
                    error='timeout after {0:d}s'.format(timeout_s),
                )
            except (subprocess.SubprocessError, OSError) as exc:
                return JobResult(
                    job_id='',
                    status=JobStatus.FAILED,
                    output_kind=output_kind,
                    payload=_default_payload(output_kind),
                    error=repr(exc),
                )
            payload = self._harvest_output(tmpdir, output_kind)
        return JobResult(
            job_id='',  # synthesised in submit_job; bare for invoke
            status=JobStatus.SUCCEEDED,
            output_kind=output_kind,
            payload=payload,
        )

    def _harvest_output(
        self, tmpdir: str, output_kind: str,
    ) -> Any:
        """Read the first downloaded file and return per-output_kind payload.

        - ``file_bytes``: return raw bytes.
        - ``report``: return ``{'text': <stringified>, 'source':
          <basename>}``.
        - ``structured``: parse as JSON; fall back to the report
          shape on parse error.
        - ``events``: return the file path under
          ``{'plaso_path': <path>}`` since events ingest into
          Timesketch via a separate path -- we don't decode them.

        Returns the per-output_kind default (empty bytes / dict /
        list) when no files were downloaded.
        """
        files = sorted(Path(tmpdir).rglob('*'))
        files = [p for p in files if p.is_file()]
        if not files:
            return _default_payload(output_kind)
        # Largest file is almost always the real artifact; workers
        # produce auxiliary logs alongside the output. Document in
        # WORKER_TAXONOMY when a worker breaks the assumption.
        first = max(files, key=lambda p: p.stat().st_size)
        if output_kind == 'file_bytes':
            return first.read_bytes()
        if output_kind == 'events':
            return {'plaso_path': str(first)}
        text = first.read_text(errors='replace')
        if output_kind == 'structured':
            try:
                return json.loads(text)
            except json.JSONDecodeError:
                pass
        return {
            'text': text,
            'source': first.name,
        }

    def _lookup_capability(
        self, capability_name: str,
    ) -> OpenRelikCapability | None:
        if self._capabilities is None:
            return None
        for cap in self._capabilities:
            if cap.name == capability_name:
                return cap
        return None

    def _mint_job_id(self) -> JobId:
        self._next_job_seq += 1
        return JobId(
            'real-{0:d}'.format(self._next_job_seq),
        )

    def _default_blocking_timeout(self) -> int:
        """Default timeout for synchronous worker invocations.

        High enough that expensive workers (capa, image_export)
        complete; bounded to prevent a hung worker from pinning
        the iteration. Operators can pass a tighter timeout via
        ``invoke_blocking`` for the 10c inline path.
        """
        return 30 * 60  # 30 minutes

    def _run_cli(
        self,
        args: list[str],
        *,
        json_output: bool,
        timeout_s: int,
    ) -> subprocess.CompletedProcess:
        """Subprocess wrapper that adds ``--format json`` when asked.

        ``check=True`` so non-zero exit codes raise
        :class:`subprocess.CalledProcessError`; the public methods
        catch and route through their own error contracts.

        Inherits the CLI's auth state from the user's environment
        (``~/.config/openrelik/config``). If
        ``api_token_env_var`` is configured, copies that env var
        into the child process so the CLI can pick it up via its
        own env-token mechanism.
        """
        cmd = [self._cli_path] + list(args)
        if json_output:
            cmd.extend(self._spec.JSON_FORMAT_FLAGS)
        env = None
        if self._api_token_env_var:
            env = dict(os.environ)
            # Pass through whatever value is set; we do not source.
            env.setdefault(
                self._api_token_env_var,
                os.environ.get(self._api_token_env_var, ''),
            )
        return subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout_s,
            check=True,
            env=env,
        )

