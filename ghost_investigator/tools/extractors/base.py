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
"""Protocol and shared constants for the extraction plugin layer.

Phase 8 ships a plugin layer so the set of "extract one answer line
from a spilled artefact" workers is extensible without touching the
DSPy signature or the dispatcher. Each plugin module lives in
``ghost_investigator/tools/extractors/`` and registers an
:class:`ExtractionWorker` via :func:`registry.register`. Plugins
self-describe via ``name`` / ``description`` / ``pattern_help`` --
those strings feed straight into the LLM prompt, so adding a new
worker is genuinely zero-edits-elsewhere.
"""

from typing import Protocol, runtime_checkable

# Cap how much of an artefact a plugin reads. 4 MiB covers any
# single-file extraction artefact produced upstream (image_export
# outputs are typically tens of KB; reports / JSON / XML rarely
# exceed a few hundred KB). Plugins MUST honour this cap so a
# pathologically large artefact does not stall an investigation.
EXTRACTION_READ_BYTE_CAP = 4 * 1024 * 1024


@runtime_checkable
class ExtractionWorker(Protocol):
    """Plugin contract for one extraction worker.

    Implementations are stateless singletons: the registry
    instantiates each class once at registration time and reuses the
    instance. Plugins MUST NOT hold per-call state on ``self``.
    """

    # Unique short identifier. Becomes ``worker_name`` in
    # ``ExtractFromArtefact``'s output. Lower-case, no spaces.
    name: str

    # One-line description shown to the LLM via ``format_for_llm``.
    # Keep under 90 chars and start with a verb ("Match ...",
    # "Extract ...").
    description: str

    # One-line guidance on what kind of value the LLM should put in
    # the ``pattern`` field for this worker. Examples are
    # encouraged: ``regex like "^Date:"``, ``dotted path
    # "user.name"``, ``XPath "//user/@id"``.
    pattern_help: str

    def applies_to(self, local_path: str) -> bool:
        """Cheap probe: does this worker plausibly apply to the file?

        Used to filter the worker list shown to the LLM so
        text-oriented workers don't get suggested for binary files
        (and vice versa). The probe MUST be cheap: read at most a
        few hundred bytes from the file head. Plugins that always
        apply return ``True``.
        """
        ...

    def extract(
        self,
        *,
        local_path: str,
        pattern: str,
        params: dict,
        max_output_chars: int,
    ) -> str:
        """Run the extraction; return the answer text.

        Args:
            local_path: Path to the spilled artefact bytes.
            pattern: The worker-specific pattern the LLM authored.
                Interpretation depends on the worker (regex for grep,
                dotted path for json, XPath for xml, ...).
            params: Optional worker-tuning params; commonly carries
                ``case_insensitive`` (bool) and worker-specific
                knobs like ``min_len`` for strings. Plugins MUST
                ignore unknown keys.
            max_output_chars: Upper bound on the returned text
                length. Plugins MUST honour this cap so the
                evidence_summary stays bounded.

        Returns:
            Up to ``max_output_chars`` of matching content. Empty
            string on missing file, no matches, bad pattern, or any
            internal failure -- plugins MUST NOT raise.
        """
        ...
