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
"""Opt-in capture of every LLM call as JSONL, for prompt debugging.

``recording(path)`` makes each call through ``usage.UsageRecordingLM``
append one line to ``path``: signature, graph node, model, the
messages as sent, the outputs, usage, cost and latency. Event text
appears exactly as it was in the prompt (already marked untrusted);
nothing beyond the request and response is captured. Client
credentials are never written.

The recorder is process-wide so calls from worker threads are kept;
one recording is active at a time.
"""

from __future__ import annotations

import contextlib
import json
import logging
import pathlib
import threading
from collections.abc import Iterator
from typing import Any

logger = logging.getLogger(__name__)

_LOCK = threading.Lock()
_ACTIVE: '_Recorder | None' = None

# History-entry keys written verbatim.
_ENTRY_KEYS = (
    'timestamp', 'uuid', 'model', 'response_model', 'model_type',
    'messages', 'prompt', 'outputs', 'usage', 'cost',
)


def _is_secret(key: str) -> bool:
    lowered = key.lower()
    return lowered.startswith('api_') or 'key' in lowered or (
        'secret' in lowered
    ) or 'auth' in lowered


def _jsonable(value: Any) -> Any:
    """Best-effort JSON fallback for SDK objects."""
    for method in ('model_dump', 'dict', 'to_dict'):
        dump = getattr(value, method, None)
        if callable(dump):
            try:
                return dump()
            except (TypeError, ValueError):
                pass
    if hasattr(value, '__dict__'):
        return {
            k: v for k, v in vars(value).items() if not k.startswith('_')
        }
    return str(value)


class _Recorder:
    """Appends call records to one JSONL file."""

    def __init__(self, path: pathlib.Path):
        path.parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self.count = 0
        self._handle = path.open('a', encoding='utf-8')

    def write(self, record: dict) -> None:
        line = json.dumps(record, default=_jsonable, ensure_ascii=False)
        with _LOCK:
            self._handle.write(line + '\n')
            self._handle.flush()
            self.count += 1

    def close(self) -> None:
        self._handle.close()


def record(
    entry: dict, *, signature: str, node: str, latency: float | None,
) -> None:
    """Write one DSPy history entry if a recording is active.

    Never raises: a capture failure must not fail the investigation.
    """
    recorder = _ACTIVE
    if recorder is None:
        return
    try:
        row = {'signature': signature or 'unscoped', 'node': node or ''}
        row.update({k: entry[k] for k in _ENTRY_KEYS if k in entry})
        row['kwargs'] = {
            k: v for k, v in (entry.get('kwargs') or {}).items()
            if not _is_secret(k)
        }
        if latency is not None:
            row['latency_seconds'] = round(latency, 3)
        recorder.write(row)
    except (OSError, TypeError, ValueError) as exception:
        logger.warning('LLM call capture failed: %s', exception)


def active() -> bool:
    """Whether a recording is open."""
    return _ACTIVE is not None


@contextlib.contextmanager
def recording(path: str | pathlib.Path | None) -> Iterator[None]:
    """Record LLM calls made inside the block to ``path``.

    Args:
        path: JSONL file, or a directory (``llm_calls.jsonl`` is
            written inside it). ``None`` records nothing.

    Raises:
        RuntimeError: When another recording is already open.
    """
    global _ACTIVE  # pylint: disable=global-statement
    if path is None:
        yield
        return
    path = pathlib.Path(path)
    if path.suffix != '.jsonl':
        path = path / 'llm_calls.jsonl'
    recorder = _Recorder(path)
    with _LOCK:
        if _ACTIVE is not None:
            recorder.close()
            raise RuntimeError('an LLM call recording is already open')
        _ACTIVE = recorder
    try:
        yield
    finally:
        with _LOCK:
            _ACTIVE = None
            recorder.close()
        logger.info('Recorded %d LLM calls to %s', recorder.count, path)
