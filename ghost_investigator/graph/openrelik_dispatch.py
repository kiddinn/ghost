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
"""Runner-side OpenRelik dispatch (Step 10c).

Loop_driver.py is large; v1 deliberately did not graph-ify the
runner. This module hosts the dispatch logic that runs *after* each
finding is recorded, so the runner itself only carries a single
hook call and the matching/dispatch concerns stay independently
testable here.

Two dispatch paths, by ``cost_class``:

- **Cheap / medium**: :func:`dispatch_inline` invokes
  ``ctx.openrelik_tools.invoke_blocking`` synchronously, spills
  bytes/report to disk via :func:`spill_artifact_to_disk`, runs
  the ``SummariseArtifact`` DSPy sig over the result, and returns
  an :class:`OpenRelikArtifact`. Hard-timeouted by
  ``ctx.config.openrelik.inline_timeout_s``.
- **Expensive**: :func:`enqueue_deferred` builds a
  :class:`DeferredAnalysisRequest`, mutates the source finding's
  ``pending_analysis`` list to record the request id, and returns
  the request. The caller side-buffers it; the iteration_step
  wrapper drains the buffer back into ``GraphState``.

Capability discovery uses heuristic regex over each finding's
``evidence_summary`` and ``evidence_refs[].url`` to find candidate
file paths. Schema-level evidence (structured ``evidence_paths``
field on findings) is reserved for a later refactor; the heuristic
covers the common case (a finding summary that names a binary,
script, or config file).
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import uuid
from pathlib import Path
from collections.abc import Callable
from typing import TYPE_CHECKING, Any

from ghost_investigator import untrusted
from ghost_investigator.tools.openrelik_tools import (
    DeferredAnalysisRequest,
    JobResult,
    JobStatus,
    OpenRelikArtifact,
    OpenRelikCapability,
)

if TYPE_CHECKING:
    from ghost_investigator.graph.state import RunContext
    from ghost_investigator.sigs.common_models import (
        EvidenceRef,
    )
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )


logger = logging.getLogger(__name__)


# Bound LLM-summariser input even when a single artifact is
# multi-megabyte.
_SUMMARY_EXCERPT_CAP = 4000


# Heuristic for path-like strings in finding text: POSIX
# absolutes, Windows absolutes (C:\..., C:/...), and UNC shares.
# Intentionally liberal -- the capability matcher decides whether
# anything cares about each candidate.
_POSIX_PATH_RE = re.compile(
    r'(?<![A-Za-z0-9_/])(/[A-Za-z0-9_./@\-]+)',
)
_WINDOWS_PATH_RE = re.compile(
    r'(?<![A-Za-z0-9])([A-Za-z]:[\\/][\w\-./\\]+)',
)
_UNC_PATH_RE = re.compile(
    r'(\\\\[\w\-./\\]+)',
)


def _normalize_path_for_dedup(path: str) -> str:
    """Canonical lowercase / forward-slash form for substring dedup."""
    return (
        path.lower()
        .replace('\\', '/')
        .replace('//', '/')
        .rstrip('/')
    )


def _is_trivial_fragment(path: str) -> bool:
    """True for path fragments that carry no useful information.

    A "trivial fragment" has at most one non-empty path segment AND
    no recognisable file extension. Concrete examples from the wild:
    ``\\Gmail``, ``/tmp``, ``C:\\``. These are usually slivers of a
    longer path that the regex grabbed because the original path
    contained spaces or parens the regex cannot cross.
    """
    segments = [
        seg for seg in re.split(r'[\\/]+', path) if seg
    ]
    # Drop the drive-letter token for the segment count -- it is
    # not a "segment" in the path-component sense.
    meaningful = [
        s for s in segments
        if not (len(s) == 2 and s[1] == ':')
    ]
    if len(meaningful) >= 2:
        return False
    if len(meaningful) == 1 and '.' in meaningful[0]:
        return False
    return True


def _dedup_candidate_paths(paths: list[str]) -> list[str]:
    """Reduce a regex-extracted candidate list to canonical paths.

    Three filters applied:

    1. **Trivial-fragment filter.** Drop candidates with at most
       one non-empty segment and no extension (``\\Gmail``,
       ``C:\\``). These are sliver matches the regex made because
       the original path contained spaces or parens.
    2. **Subpath dedup.** If candidate B's normalized form is a
       substring of A's normalized form, drop B. Catches both
       prefix-truncation (``\\Inbox\\447018D`` inside
       ``\\Inbox\\447018D5-00000006.eml``) and partial-path
       mentions (``\\USERS\\Jimmy`` inside ``S:\\USERS\\Jimmy``).
    3. **Order preservation.** Survivors are returned in
       original insertion order so the prompt remains
       deterministic and the analyst sees the most-recent
       finding's path first.
    """
    if not paths:
        return paths
    survivors = [p for p in paths if not _is_trivial_fragment(p)]
    normalized = [
        (p, _normalize_path_for_dedup(p)) for p in survivors
    ]
    out: list[str] = []
    for i, (path_i, norm_i) in enumerate(normalized):
        is_subpath = False
        for j, (_, norm_j) in enumerate(normalized):
            if i == j:
                continue
            if len(norm_j) > len(norm_i) and norm_i in norm_j:
                is_subpath = True
                break
        if not is_subpath:
            out.append(path_i)
    return out


def find_candidate_paths(
    finding: 'SubQuestionFinding',
) -> list[str]:
    """Extract path-like strings from a finding's evidence text.

    Scans ``finding.evidence_summary``,
    ``finding.confidence_explanation``, and each
    ``evidence_refs`` entry's ``query_description`` (the
    free-text fields most likely to mention a file path).
    Returns a deduplicated list in the order seen (so prompt
    determinism is preserved when the matcher feeds these to the
    LLM).

    Post-processing via :func:`_dedup_candidate_paths` removes
    trivial fragments and subpath duplicates. The regexes
    themselves stay permissive -- false positives downstream
    (no matching capability) are cheap; the deduper is the
    quality gate.
    """
    seen: set[str] = set()
    ordered: list[str] = []
    text_sources: list[str] = [
        finding.evidence_summary or '',
        finding.confidence_explanation or '',
    ]
    for ref in finding.evidence_refs or []:
        description = getattr(ref, 'query_description', None)
        if description:
            text_sources.append(description)

    for text in text_sources:
        for pattern in (
            _POSIX_PATH_RE, _WINDOWS_PATH_RE, _UNC_PATH_RE,
        ):
            for match in pattern.findall(text):
                # Strip sentence punctuation the regex grabs.
                cleaned = match.rstrip('.,;:)]}\'"')
                if cleaned and cleaned not in seen:
                    seen.add(cleaned)
                    ordered.append(cleaned)
    return _dedup_candidate_paths(ordered)


def match_capabilities(
    paths: list[str],
    capabilities: tuple[OpenRelikCapability, ...],
) -> list[tuple[str, OpenRelikCapability]]:
    """Pair each candidate path with applicable retrieval/analysis caps.

    Returns ``(path, capability)`` tuples in deterministic order
    (path-first, then capability declaration order). Only
    capabilities with ``category in {'retrieval', 'analysis'}``
    AND ``input_kind == 'file_path'`` are considered: collection
    capabilities go through the 10b flow, and capabilities that
    take other input kinds (host_target, registry_hive) are not
    candidates for path-driven dispatch.

    No deduplication across paths: if ``yara_scan`` matches three
    different file paths the matcher returns three pairs, and the
    caller decides whether to dispatch all three or pick one.
    """
    eligible = [
        cap for cap in capabilities
        if cap.category in ('retrieval', 'analysis')
        and cap.input_kind == 'file_path'
    ]
    if not eligible or not paths:
        return []
    return [
        (path, cap)
        for path in paths
        for cap in eligible
    ]


def spill_artifact_to_disk(
    payload: Any,
    output_kind: str,
    cache_dir: Path | str,
) -> tuple[Path, str, int]:
    """Write ``payload`` to a sharded path under ``cache_dir``.

    Layout: ``cache_dir/openrelik_artifacts/{sha256[:2]}/{sha256}.{ext}``.
    The two-character shard prevents single-directory bloat when
    an investigation produces many artifacts.

    Returns ``(path, sha256, size_bytes)``. Idempotent when the
    same payload is spilled twice -- the sha256 makes the path
    deterministic and the existing file is left in place.
    """
    if output_kind == 'file_bytes':
        if not isinstance(payload, (bytes, bytearray)):
            raise TypeError(
                'file_bytes payload must be bytes-like; got {0!s}'.format(
                    type(payload).__name__,
                ),
            )
        data = bytes(payload)
        ext = 'bin'
    else:
        # Canonical JSON keeps sha256 stable across dict orderings.
        try:
            data = json.dumps(
                payload, sort_keys=True, separators=(',', ':'),
            ).encode('utf-8')
        except (TypeError, ValueError) as exc:
            raise TypeError(
                'output_kind={0!r} payload not JSON-serialisable: '
                '{1!s}'.format(output_kind, exc),
            ) from exc
        ext = 'json'

    sha256 = hashlib.sha256(data).hexdigest()
    base = Path(cache_dir) / 'openrelik_artifacts' / sha256[:2]
    base.mkdir(parents=True, exist_ok=True)
    path = base / '{0:s}.{1:s}'.format(sha256, ext)
    if not path.exists():
        path.write_bytes(data)
    return path, sha256, len(data)


def _excerpt_for_summariser(
    payload: Any, output_kind: str,
) -> str:
    """Render a token-bounded excerpt of ``payload`` for SummariseArtifact.

    Artefact content is attacker-influenced, so it is marked untrusted.
    """
    if output_kind == 'file_bytes':
        if not isinstance(payload, (bytes, bytearray)):
            return ''
        # UTF-8 decode for text files; the replace fallback on
        # binaries is noisy but still useful context for the
        # summariser ("looks like a PE binary, mostly non-printable").
        try:
            text = bytes(payload).decode('utf-8', errors='replace')
        except Exception:  # noqa: BLE001 -- defensive
            text = repr(bytes(payload)[:_SUMMARY_EXCERPT_CAP])
        return untrusted.mark(text[:_SUMMARY_EXCERPT_CAP])
    try:
        rendered = json.dumps(payload, indent=2, default=str)
    except (TypeError, ValueError):
        rendered = repr(payload)
    return untrusted.mark(rendered[:_SUMMARY_EXCERPT_CAP])


_EXTRACTION_RETRY_BUDGET = 1


# v4 Phase 9.7: when the spilled primary artefact exceeds this
# size, local-plugin extraction (which reads the entire file
# into the worker plugin) becomes the slow path. The dispatch
# instead asks OpenRelik to run the secondary worker server-
# side via ``invoke_blocking_chained`` and downloads only the
# secondary's stdout. 4 MiB matches the per-plugin read cap in
# ``tools/extractors/base.py:EXTRACTION_READ_BYTE_CAP``; above
# that, the plugin would truncate anyway, so a server-side run
# also gets us full-artefact coverage we couldn't have locally.
_LOCAL_EXTRACTION_BUDGET_BYTES = 4 * 1024 * 1024


class _ExtractionBudget:
    """Per-node call-counter for the Phase 8 extraction step.

    v4 Phase 9.8: hard cap on LLM calls within a single dispatch
    node invocation. ``attach_openrelik_artifacts`` and
    ``dispatch_inline`` build one of these from the openrelik
    config at the top of the node, pass it through ``make_artifact``,
    and the counter advances on every ``extract_module`` call.
    When ``max_calls`` is None, the budget is unenforced -- the
    default for callers that don't yet thread config through.

    Per-node rather than per-investigation because:
      1. Graph-state mutations across iterations require an
         explicit update dict from the node, which would force a
         signature change on every node that creates artefacts.
      2. Real runaway behaviour would show up within a single
         iteration's batch of artefact attaches; the per-node cap
         is the right grain to catch it cheaply.
    """

    __slots__ = ('max_calls', 'calls_used')

    def __init__(self, max_calls: int | None):
        self.max_calls = max_calls
        self.calls_used = 0

    def is_exhausted(self) -> bool:
        return (
            self.max_calls is not None
            and self.calls_used >= self.max_calls
        )

    def consume(self) -> None:
        self.calls_used += 1


def _format_extraction_block(
    *, worker: str, params: dict, stdout: str,
) -> str:
    """Render the ``[Extracted via ...]`` evidence block."""
    rendered_params = ', '.join(
        '{0}={1!r}'.format(k, v)
        for k, v in sorted((params or {}).items())
    )
    head = '[Extracted via {0}({1})]'.format(
        worker, rendered_params,
    )
    return '{0}\n{1}'.format(head, stdout.strip())


def _call_extract_module(
    *,
    extract_module: Any,
    sub_question: str,
    artifact_summary: str,
    artifact_excerpt: str,
    workers_str: str,
    hints: str,
    previous_attempt: str,
    lm: Any | None,
):
    """Single ``ExtractFromArtefact`` invocation with optional lm context."""
    from ghost_investigator import llm_runtime
    kwargs = {
        'sub_question': sub_question,
        'artifact_summary': artifact_summary,
        'artifact_excerpt': artifact_excerpt,
        'available_workers': workers_str,
        'domain_hints': hints,
        'previous_attempt': previous_attempt,
    }
    if lm is not None:
        with llm_runtime.use_lm(lm):
            return extract_module(**kwargs)
    return extract_module(**kwargs)


def _safe_local_size(local_path: str) -> int:
    """Return the spilled file's size, or 0 on any OS error.

    Used by Phase 9.7 routing to decide between local plugin
    extraction and server-side chained execution. A missing or
    unreadable path reports 0 (forces local path; the local
    extractor will surface its own error).
    """
    try:
        return Path(local_path).stat().st_size
    except OSError:
        return 0


def _invoke_chained(
    chained_invoker: Callable[[str, dict], Any],
    worker: str,
    params: dict,
    local_path: str,
    local_size: int,
) -> str:
    """Run the secondary worker via ``invoke_blocking_chained``.

    The callable hides the primary capability + primary params
    from this scope -- see ``dispatch_inline`` for the closure
    construction.

    Returns the secondary worker's stdout (string) or ``''``
    on any failure / non-success status. **No local-extraction
    fallback**: large artefacts (above
    :data:`_LOCAL_EXTRACTION_BUDGET_BYTES`) commit to the
    server-side path, so a chained failure surfaces an empty
    block to the retry loop, which re-runs the LLM with the
    failed (worker, pattern) recorded in ``previous_attempt``
    and tries again on the same chained path. The local
    extractor is intentionally skipped for large files because
    it would truncate the artefact at its own 4 MiB read cap
    and likely produce nothing useful.
    """
    try:
        result = chained_invoker(worker, params)
    except Exception as exc:  # noqa: BLE001 -- non-fatal
        logger.warning(
            'Phase 9.7 chained extraction failed for worker %r '
            'against %r (size %d): %r; falling back to local '
            'extraction.',
            worker, local_path, local_size, exc,
        )
        return ''
    status = getattr(result, 'status', None)
    if status is not JobStatus.SUCCEEDED:
        logger.warning(
            'Phase 9.7 chained extraction returned %s for '
            'worker %r against %r (size %d); falling back to '
            'local extraction.',
            status, worker, local_path, local_size,
        )
        return ''
    payload = getattr(result, 'payload', '') or ''
    # Workers like grep/strings produce text payloads. For
    # bytes payloads (rare in a chained tail), decode best-
    # effort so the formatted extraction block can render.
    if isinstance(payload, (bytes, bytearray)):
        return bytes(payload).decode('utf-8', errors='replace')
    return str(payload)


def _run_artefact_extraction(
    *,
    sub_question: str,
    artifact_summary: str,
    artifact_excerpt: str,
    available_workers: tuple[str, ...] | None,
    extract_module: Any,
    local_path: str,
    lm: Any | None,
    budget: '_ExtractionBudget | None' = None,
    chained_invoker: 'Callable[[str, dict], Any] | None' = None,
    cache: Any | None = None,
    memory_agent: Any | None = None,
) -> str:
    """Run the LLM-authored extraction step; return the formatted block.

    Worker discovery flows through
    :mod:`ghost_investigator.tools.extractors`: the registry's
    ``applicable_workers`` returns the plugins whose probe matches
    ``local_path`` (text-shaped vs binary-shaped); ``available_workers``,
    when provided, narrows that list further (used by tests).
    The LLM sees one line per available worker with its description
    and pattern syntax, so adding a new plugin file makes it visible
    here without any edits.

    Returns ``''`` when no extraction was warranted, when the LLM
    proposed a worker outside the resolved list, or when the worker
    returned nothing.
    """
    from ghost_investigator.tools.extractors import (
        applicable_workers,
        format_for_llm,
    )
    from ghost_investigator.tools.openrelik_tools import (
        extract_from_artifact,
    )

    candidates = applicable_workers(local_path)
    if available_workers:
        allow = set(available_workers)
        candidates = [w for w in candidates if w.name in allow]
    if not candidates:
        logger.info(
            'ExtractFromArtefact: no workers apply to %r; '
            'skipping extraction.',
            local_path,
        )
        return ''
    workers_str = format_for_llm(candidates)
    allowed_names = {w.name for w in candidates}

    # Lookup per-artefact-type domain hints from
    # forensic_knowledge. v4 Phase 9.10: when ``memory_agent`` is
    # available, the function ALSO appends any previously-
    # successful ``(worker, pattern)`` pairs the memory has
    # learned for this artefact profile + sub-question keywords,
    # annotated ``Previously successful: ...`` so the LLM can
    # distinguish curated YAML from learned guidance.
    # Empty string when no profile matches.
    question_keywords_str = ''
    try:
        from ghost_investigator.text_utils import (
            extract_keywords,
        )
        question_keywords_str = ' '.join(
            extract_keywords(sub_question, max_keywords=5),
        )
    except Exception:  # noqa: BLE001 -- best-effort
        question_keywords_str = ''
    try:
        from ghost_investigator.forensic_knowledge import (
            artefact_field_hints,
        )
        hints = artefact_field_hints(
            local_path,
            memory_agent=memory_agent,
            question_keywords=question_keywords_str,
        ) or ''
    except Exception as exc:  # noqa: BLE001 -- best-effort
        logger.debug(
            'artefact_field_hints failed for %r: %r',
            local_path, exc,
        )
        hints = ''

    logger.info(
        'ExtractFromArtefact firing: sub_question=%r '
        'local_path=%r workers=%s hints_len=%d',
        sub_question[:120], local_path,
        ', '.join(sorted(allowed_names)), len(hints),
    )

    # Retry loop: up to ``_EXTRACTION_RETRY_BUDGET`` additional
    # attempts after the first, with ``previous_attempt`` populated
    # so the LLM can avoid repeating a failed pattern. Loop exits
    # early when an attempt returns non-empty stdout, or when the
    # LLM gives up (``should_extract=False``), or when budget
    # exhausted.
    previous_attempt = ''
    for attempt_index in range(_EXTRACTION_RETRY_BUDGET + 1):
        # v4 Phase 9.8: bail before consuming another LLM call when
        # the node-level budget is spent. Logged WARNING so an
        # operator inspecting an underwhelming run can see why.
        if budget is not None and budget.is_exhausted():
            logger.warning(
                'ExtractFromArtefact: extraction budget exhausted '
                '(%d/%s calls used); skipping further attempts.',
                budget.calls_used, budget.max_calls,
            )
            return ''
        if budget is not None:
            budget.consume()
        try:
            prediction = _call_extract_module(
                extract_module=extract_module,
                sub_question=sub_question,
                artifact_summary=artifact_summary,
                artifact_excerpt=artifact_excerpt,
                workers_str=workers_str,
                hints=hints,
                previous_attempt=previous_attempt,
                lm=lm,
            )
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.warning(
                'ExtractFromArtefact call failed (attempt %d): %r',
                attempt_index + 1, exc,
            )
            return ''
        logger.info(
            'ExtractFromArtefact returned (attempt %d): '
            'should_extract=%r worker_name=%r pattern=%r '
            'rationale=%r',
            attempt_index + 1,
            getattr(prediction, 'should_extract', None),
            getattr(prediction, 'worker_name', None),
            getattr(prediction, 'pattern', None),
            getattr(prediction, 'rationale', '')[:160],
        )

        if not getattr(prediction, 'should_extract', False):
            logger.info(
                'ExtractFromArtefact: should_extract=False '
                '(attempt %d) -- skipping. rationale=%r',
                attempt_index + 1,
                getattr(prediction, 'rationale', '')[:200],
            )
            return ''
        worker_name = (
            getattr(prediction, 'worker_name', '') or ''
        ).strip()
        if worker_name not in allowed_names:
            logger.warning(
                'ExtractFromArtefact proposed worker %r not in '
                'applicable set %s (attempt %d); skipping.',
                worker_name, sorted(allowed_names),
                attempt_index + 1,
            )
            return ''
        pattern = (
            getattr(prediction, 'pattern', '') or ''
        ).strip()
        case_insensitive = bool(
            getattr(prediction, 'case_insensitive', False),
        )
        params = {
            'pattern': pattern,
            'case_insensitive': case_insensitive,
        }
        # v4 Phase 9.7: when the spilled artefact exceeds the
        # local extraction budget, route the extraction
        # server-side via ``invoke_blocking_chained``. The
        # secondary worker has access to the FULL primary
        # output server-side, where our local copy is capped at
        # the plugin's read budget. Falls back to local
        # extraction when no chained invoker is wired (deferred
        # path, tests that pre-date Phase 9.7) or when the file
        # is small enough that local processing is cheap.
        local_size = _safe_local_size(local_path)
        if (
            chained_invoker is not None
            and local_size > _LOCAL_EXTRACTION_BUDGET_BYTES
        ):
            stdout = _invoke_chained(
                chained_invoker, worker_name, params,
                local_path, local_size,
            )
            logger.info(
                'ExtractFromArtefact (chained server-side): '
                '%s(%r) -> %d chars (attempt %d, local size '
                '%d > budget %d)',
                worker_name, params, len(stdout),
                attempt_index + 1, local_size,
                _LOCAL_EXTRACTION_BUDGET_BYTES,
            )
        else:
            stdout = extract_from_artifact(
                local_path=local_path,
                worker=worker_name,
                params=params,
                cache=cache,
            )
            logger.info(
                'ExtractFromArtefact: %s(%r) -> %d chars '
                '(attempt %d)',
                worker_name, params, len(stdout),
                attempt_index + 1,
            )
        if stdout:
            # v4 Phase 9.10: record the winning (worker, pattern)
            # so future investigations of the same artefact
            # profile + sub-question keywords see it as a
            # learned hint. Best-effort: failures here never
            # block the extraction.
            if memory_agent is not None:
                try:
                    from ghost_investigator.forensic_knowledge import (  # noqa: E501
                        artefact_profile_name,
                    )
                    profile_key = (
                        artefact_profile_name(local_path) or ''
                    )
                    if profile_key:
                        memory_agent.record_extraction_success(
                            artefact_profile=profile_key,
                            question_keywords=(
                                question_keywords_str
                            ),
                            worker=worker_name,
                            pattern=pattern,
                        )
                except Exception as exc:  # noqa: BLE001
                    logger.debug(
                        'record_extraction_success failed: %r',
                        exc,
                    )
            return _format_extraction_block(
                worker=worker_name,
                params=params,
                stdout=stdout,
            )
        # Empty stdout: prepare the retry context for the next loop
        # iteration. ``previous_attempt`` carries the failed worker
        # + pattern so the LLM doesn't repeat it.
        previous_attempt = (
            'worker={0} pattern={1!r} result=empty'.format(
                worker_name, pattern,
            )
        )
        if attempt_index >= _EXTRACTION_RETRY_BUDGET:
            logger.info(
                'ExtractFromArtefact: retry budget (%d) exhausted '
                'for %r; giving up.',
                _EXTRACTION_RETRY_BUDGET, sub_question[:80],
            )
    return ''


def make_artifact(
    *,
    capability_name: str,
    source_finding_id: str | None,
    output_kind: str,
    payload: Any,
    cache_dir: Path | str,
    summariser: Any | None,
    lm: Any | None = None,
    extraction_question: str | None = None,
    extract_module: Any | None = None,
    available_extraction_workers: tuple[str, ...] | None = None,
    extraction_budget: _ExtractionBudget | None = None,
    chained_invoker: Callable[[str, dict], Any] | None = None,
    extraction_cache: Any | None = None,
    memory_agent: Any | None = None,
) -> OpenRelikArtifact:
    """Build an :class:`OpenRelikArtifact` from a job result payload.

    Spills the payload to disk, runs ``summariser`` (the DSPy
    ``SummariseArtifact`` module from ``ModuleFactory``) over a
    capped excerpt, and returns the metadata-only artifact.
    ``summariser=None`` is allowed for tests / failure recovery;
    the artifact then gets a default summary noting that
    summarisation was skipped.

    ``lm`` is the DSPy LM to bind for the summariser call. When
    None, the summariser runs in whatever DSPy context is
    currently active (typically nothing in graph nodes, which
    triggers ``No LM is loaded``). Pass the investigator's LM
    from the caller to keep summarisation alive.

    Phase 8 follow-up: when ``extraction_question``,
    ``extract_module``, and ``available_extraction_workers`` are
    all set AND the artefact is ``file_bytes``, an
    ``ExtractFromArtefact`` LLM call proposes a follow-up
    ``grep`` / ``strings`` invocation. The helper runs that
    locally against the just-spilled bytes and folds the
    matching lines into the artefact's ``llm_summary`` as a
    delimited ``[Extracted via ...]`` section. The block lives in
    ``llm_summary`` (not a new dataclass field) so the existing
    ``_maybe_append_ambient_artifacts`` consumer surfaces it
    unchanged. Any failure leaves ``llm_summary`` unmodified.
    """
    from ghost_investigator import llm_runtime
    path, sha256, size = spill_artifact_to_disk(
        payload, output_kind, cache_dir,
    )
    excerpt = _excerpt_for_summariser(payload, output_kind)

    if summariser is None or not excerpt:
        summary = (
            'Summarisation skipped (no summariser configured) -- '
            '{0:d}-byte {1:s} artifact spilled to {2!s}.'
        ).format(size, output_kind, path.name)
    else:
        try:
            if lm is not None:
                with llm_runtime.use_lm(lm):
                    prediction = summariser(
                        capability_name=capability_name,
                        output_kind=output_kind,
                        raw_output_excerpt=excerpt,
                    )
            else:
                prediction = summariser(
                    capability_name=capability_name,
                    output_kind=output_kind,
                    raw_output_excerpt=excerpt,
                )
            summary = getattr(prediction, 'llm_summary', '') or (
                'Summariser returned empty.'
            )
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.warning(
                'SummariseArtifact failed for %s: %r',
                capability_name, exc,
            )
            summary = (
                'Summarisation failed ({0!s}); raw artifact at '
                '{1!s}.'
            ).format(exc, path.name)

    extraction_ready = (
        output_kind == 'file_bytes'
        and extraction_question
        and extract_module is not None
    )
    logger.info(
        'make_artifact extraction gate: ready=%s '
        '(output_kind=%r, has_question=%s, has_module=%s)',
        bool(extraction_ready),
        output_kind,
        bool(extraction_question),
        extract_module is not None,
    )
    if extraction_ready:
        try:
            block = _run_artefact_extraction(
                sub_question=extraction_question,
                artifact_summary=summary,
                artifact_excerpt=excerpt,
                available_workers=(
                    tuple(available_extraction_workers)
                    if available_extraction_workers else None
                ),
                extract_module=extract_module,
                local_path=str(path),
                lm=lm,
                budget=extraction_budget,
                chained_invoker=chained_invoker,
                cache=extraction_cache,
                memory_agent=memory_agent,
            )
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.warning(
                'ExtractFromArtefact wiring failed for %s: %r',
                capability_name, exc,
            )
            block = ''
        if block:
            # PREPEND the extraction block, not append it. Every
            # downstream consumer that truncates ``llm_summary``
            # for token budget (``compact_finding_for_llm`` caps
            # at 600 chars for the reporter prompt;
            # ``_maybe_append_ambient_artifacts`` writes it head-
            # first into the finding's evidence_summary) will then
            # preserve the answer-bearing block. The summariser's
            # paragraph is general context; the extraction block
            # is the answer.
            summary = '{0}\n\n{1}'.format(block, summary.lstrip())

    return OpenRelikArtifact(
        artifact_id=str(uuid.uuid4()),
        capability_name=capability_name,
        source_finding_id=source_finding_id,
        output_kind=output_kind,
        on_disk_path=str(path),
        size_bytes=size,
        sha256=sha256,
        llm_summary=summary,
    )


def dispatch_inline(
    *,
    ctx: 'RunContext',
    capability: OpenRelikCapability,
    path: str,
    source_finding_id: str | None,
    timeout_s: int,
    extraction_question: str | None = None,
) -> OpenRelikArtifact | None:
    """Synchronous (cheap/medium) dispatch.

    Calls ``ctx.openrelik_tools.invoke_blocking``, spills the
    result to disk, runs the summariser, and returns the artifact.
    Returns ``None`` (logged WARNING) on:

    - ``ctx.openrelik_tools is None``
    - ``ctx.cache_dir is None`` (need somewhere to spill)
    - timeout / job failure
    - any unexpected exception from the tool or spillover

    The caller's contract: if this returns an artifact, append it
    to the deps-side buffer for the iteration_step wrapper to
    drain into ``GraphState.openrelik_artifacts``. If it returns
    ``None``, the finding stands without enrichment.

    Phase 8: when ``extraction_question`` is provided AND the
    ``module_factory`` exposes ``extract_from_artefact``, the
    returned artefact's ``llm_summary`` carries an additional
    ``[Extracted via grep(...)]`` block surfacing the matching
    lines from the local artefact bytes. Best-effort; missing
    inputs silently fall back to the unextracted summary.
    """
    if ctx.openrelik_tools is None or ctx.cache_dir is None:
        return None
    try:
        result: JobResult = ctx.openrelik_tools.invoke_blocking(
            capability.name,
            {'path': path},
            timeout_s,
        )
    except TimeoutError:
        logger.warning(
            'dispatch_inline: %s timed out after %ds for %s',
            capability.name, timeout_s, path,
        )
        return None
    except Exception as exc:  # noqa: BLE001 -- non-fatal
        logger.warning(
            'dispatch_inline: %s failed for %s: %r',
            capability.name, path, exc,
        )
        return None

    if result.status is not JobStatus.SUCCEEDED:
        logger.info(
            'dispatch_inline: %s returned %s for %s; skipping.',
            capability.name, result.status, path,
        )
        return None

    summariser = None
    extract_module = None
    factory = getattr(ctx, 'module_factory', None)
    if factory is not None:
        summariser = getattr(factory, 'summarise_artifact', None)
        if extraction_question:
            extract_module = getattr(
                factory, 'extract_from_artefact', None,
            )

    summariser_lm = None
    if (
        (summariser is not None or extract_module is not None)
        and getattr(ctx, 'config', None) is not None
    ):
        try:
            from ghost_investigator.config import (
                get_agent_lm,
            )
            summariser_lm = get_agent_lm(
                ctx.config, 'investigator',
            )
        except Exception:  # noqa: BLE001 -- non-fatal
            summariser_lm = None

    # v4 Phase 9.8: per-node extraction budget, capped from config.
    extraction_budget: _ExtractionBudget | None = None
    if extract_module is not None and getattr(
        ctx, 'config', None,
    ) is not None:
        max_calls = getattr(
            getattr(ctx.config, 'openrelik', None),
            'max_extraction_calls_per_investigation', None,
        )
        if max_calls is not None:
            extraction_budget = _ExtractionBudget(int(max_calls))

    # v4 Phase 9.7: when the spilled primary artefact is larger
    # than the local-extraction budget, the extraction step can
    # re-run the chain server-side via the closure below
    # (``primary_capability + primary_params`` are captured here;
    # the extraction LLM contributes the secondary worker + its
    # params at call time).
    chained_invoker: Callable[[str, dict], Any] | None = None
    primary_params = {'path': path}
    primary_capability_name = capability.name
    primary_timeout_s = timeout_s

    def _chained_invoker(
        secondary_worker: str, secondary_params: dict,
    ):
        return ctx.openrelik_tools.invoke_blocking_chained(
            primary_capability_name,
            primary_params,
            [(secondary_worker, dict(secondary_params))],
            primary_timeout_s,
        )

    if hasattr(
        ctx.openrelik_tools, 'invoke_blocking_chained',
    ):
        chained_invoker = _chained_invoker

    # v4 Phase 9.9: wire the persistent extraction cache so the
    # local plugin step memoises repeat ``(artefact, worker,
    # pattern)`` invocations across investigations. Lazy
    # singleton; safe in dispatch but absent in tests that bypass
    # ``dispatch_inline`` and call ``make_artifact`` directly.
    production_cache = None
    if extract_module is not None:
        try:
            from ghost_investigator.tools.extraction_cache import (
                get_production_cache,
            )
            production_cache = get_production_cache()
        except Exception as exc:  # noqa: BLE001 -- non-fatal
            logger.debug(
                'extraction cache init failed: %r; '
                'memoisation disabled for this dispatch.',
                exc,
            )

    # v4 Phase 9.10: hand the memory agent to the extraction
    # step so successful (worker, pattern) wins get recorded
    # against the matched artefact profile, and so prior wins
    # surface in the next investigation's hints.
    memory_agent = getattr(ctx, 'memory_agent', None)

    try:
        return make_artifact(
            capability_name=capability.name,
            source_finding_id=source_finding_id,
            output_kind=result.output_kind,
            payload=result.payload,
            cache_dir=ctx.cache_dir,
            summariser=summariser,
            lm=summariser_lm,
            extraction_question=extraction_question,
            extract_module=extract_module,
            extraction_budget=extraction_budget,
            chained_invoker=chained_invoker,
            extraction_cache=production_cache,
            memory_agent=memory_agent,
            # available_extraction_workers=None lets the plugin
            # registry decide which workers apply (via each
            # plugin's applies_to probe).
        )
    except Exception as exc:  # noqa: BLE001 -- non-fatal
        logger.warning(
            'dispatch_inline: spillover/summarise failed for '
            '%s on %s: %r', capability.name, path, exc,
        )
        return None


def enqueue_deferred(
    *,
    capability: OpenRelikCapability,
    path: str,
    source_finding_id: str,
    rationale: str,
    finding: 'SubQuestionFinding',
) -> DeferredAnalysisRequest:
    """Build a :class:`DeferredAnalysisRequest` and stamp the finding.

    Mutates ``finding.pending_analysis`` in place to record the
    new ``request_id`` so the verifier's skip predicate can see
    the dependency. Returns the request for the caller to
    side-buffer.
    """
    request = DeferredAnalysisRequest(
        request_id=str(uuid.uuid4()),
        capability_name=capability.name,
        params={'path': path},
        source_finding_id=source_finding_id,
        rationale=rationale,
    )
    finding.pending_analysis = list(finding.pending_analysis) + [
        request.request_id,
    ]
    return request


def dispatch_for_finding(
    *,
    ctx: 'RunContext',
    capabilities: tuple[OpenRelikCapability, ...],
    finding: 'SubQuestionFinding',
    source_finding_id: str,
) -> tuple[list[OpenRelikArtifact], list[DeferredAnalysisRequest]]:
    """Run the full dispatch decision tree for one finding.

    Composition entry point used by the deps adapter's runner hook:

    1. Detect candidate paths in the finding's evidence text.
    2. Match each path against retrieval/analysis capabilities.
    3. For each ``(path, capability)`` pair, branch on
       ``capability.cost_class``:
       - cheap / medium -> :func:`dispatch_inline`
       - expensive      -> :func:`enqueue_deferred`
    4. Return ``(artifacts, deferred_requests)`` -- the deps
       adapter side-buffers both for iteration_step to drain.

    Skipped (returns empty pair) when:

    - ``ctx.openrelik_tools is None``
    - ``capabilities`` is empty

    Capabilities are passed in (not read from ctx) because
    ``RunContext`` is built once at run start, BEFORE the
    discover node (10a) populates the manifest onto
    ``GraphState.openrelik_capabilities``. The deps adapter
    snapshots the manifest from state at iteration_step entry
    and passes it through here.

    The ``source_finding_id`` is whatever stable id the caller
    has for the finding (in 10c we use ``finding.sub_question``;
    a future refactor that adds finding ids will pipe them
    through unchanged).
    """
    if ctx.openrelik_tools is None:
        return [], []
    if not capabilities:
        return [], []

    paths = find_candidate_paths(finding)
    if not paths:
        return [], []
    pairs = match_capabilities(paths, capabilities)
    if not pairs:
        return [], []

    cfg = getattr(ctx.config, 'openrelik', None)
    inline_timeout_s = (
        getattr(cfg, 'inline_timeout_s', 60) if cfg else 60
    )

    artifacts: list[OpenRelikArtifact] = []
    deferred: list[DeferredAnalysisRequest] = []
    for path, capability in pairs:
        # Run the same per-worker compatibility check the
        # wrapper applies at submit time, but BEFORE queueing.
        # Folder-shaped paths (\\USERS\\Jimmy, \\AppData\\...)
        # against image_export / extract_archive get rejected
        # here so they never reach the deferred-analysis HITL
        # prompt -- otherwise the analyst sees a list of
        # nonsense requests that would be skipped at submit.
        from ghost_investigator.tools.openrelik_cli_spec import (  # noqa: E501
            OpenRelikSkipDispatch,
            translate_worker_params,
        )
        try:
            translate_worker_params(
                capability.name,
                {'path': path},
                source_path=path,
            )
        except OpenRelikSkipDispatch as exc:
            logger.info(
                'dispatch_for_finding: skipping (%s, %r) -- %s',
                capability.name, path, exc,
            )
            continue
        if capability.cost_class == 'expensive':
            request = enqueue_deferred(
                capability=capability,
                path=path,
                source_finding_id=source_finding_id,
                rationale=(
                    'Finding cited {0!r}; '
                    '{1:s} would enrich.'
                ).format(path, capability.name),
                finding=finding,
            )
            deferred.append(request)
            continue
        artifact = dispatch_inline(
            ctx=ctx,
            capability=capability,
            path=path,
            source_finding_id=source_finding_id,
            timeout_s=inline_timeout_s,
            extraction_question=getattr(
                finding, 'sub_question', None,
            ),
        )
        if artifact is not None:
            artifacts.append(artifact)
    return artifacts, deferred
