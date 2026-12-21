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
"""Data-sufficiency signatures for the OpenRelik collection flow (Step 10b).

Owns the contract used by the two new graph nodes that gate
investigation against data availability before the iteration loop:

- ``assess_data_requirements`` runs ``AssessDataRequirements`` to
  enumerate what data the question needs, biased toward
  collection-capability matches available on the OpenRelik server.
- ``check_data_availability`` runs ``ClassifyDataGap`` per
  requirement and writes a four-bucket classification onto
  ``state.data_gaps``.

Distinct from :class:`ghost_investigator.sigs.common_models.DataGapReason`,
which describes why a *sub-question* was blocked by coverage. This
module's :class:`DataGapKind` describes whether a *requirement*
should drive a collection submission, get logged for the report,
or both.

Use ``dspy.Predict`` (not ``ChainOfThought``) for both signatures --
the assessment is a structured enumeration and the classification is
a labelling task; reasoning chains add tokens without adding
faithfulness here.
"""

from __future__ import annotations

import enum

from ghost_investigator.llm_runtime import (
    InputField,
    OutputField,
    PromptSpec,
)
import pydantic


class DataGapKind(str, enum.Enum):
    """Four-bucket classification of an enumerated data requirement.

    Distinguishing ``absent_capability_missing`` from
    ``absent_ungatherable`` is load-bearing for the report: the
    analyst can fix the former by registering more OpenRelik tools,
    but the latter is a fundamental coverage limit and should
    inform scope rather than tooling decisions.

    - ``PRESENT`` -- the data is already in the sketch's schema or
      among the discovered entities. No action required.
    - ``ABSENT_BUT_GATHERABLE`` -- not in the sketch, but a
      registered ``collection`` capability could fetch it. This is
      the only kind that gates collection submission (HITL #5).
    - ``ABSENT_CAPABILITY_MISSING`` -- not in the sketch, and no
      registered capability matches; the OpenRelik server *could*
      install one. Surfaced in the report so the analyst sees what
      tooling would unblock the investigation.
    - ``ABSENT_UNGATHERABLE`` -- not in the sketch and no tool can
      retrieve it (no telemetry exists, the source is destroyed,
      legal/policy bars collection). Surfaced in the report so the
      analyst sees the fundamental coverage limit.
    """

    PRESENT = 'present'
    ABSENT_BUT_GATHERABLE = 'absent_but_gatherable'
    ABSENT_CAPABILITY_MISSING = 'absent_capability_missing'
    ABSENT_UNGATHERABLE = 'absent_ungatherable'


class DataRequirement(pydantic.BaseModel):
    """A single data requirement enumerated by ``AssessDataRequirements``.

    The collection-flow nodes carry a list of these on
    ``state.data_requirements`` until ``check_data_availability``
    pairs each with a :class:`DataGap`.

    ``suggested_capability_name`` is a best-effort hint from the
    LLM about which registered ``collection`` capability could
    satisfy this requirement. ``check_data_availability`` and the
    HITL gate use it but do not bind to it -- the classifier may
    overrule the suggestion or pick a different capability.
    """

    requirement_id: str = pydantic.Field(
        description=(
            'Stable identifier for this requirement so the gap, '
            'submission, and report can cross-reference it. The '
            'node generates these as "req-1", "req-2", ... when '
            'the LLM does not supply one.'
        ),
    )
    data_type: str = pydantic.Field(
        description=(
            'Short label naming the data category needed '
            '(e.g. "web proxy logs", "process creation events", '
            '"EVTX Security channel"). Matched against the '
            'sketch schema by the classifier.'
        ),
    )
    required_fields: list[str] = pydantic.Field(
        description=(
            'Field names that must be present on the events for '
            'this requirement to be satisfied (e.g. '
            '["src_ip", "dst_ip", "url"]). Empty list means '
            'any event of this data_type satisfies.'
        ),
        default_factory=list,
    )
    rationale: str = pydantic.Field(
        description=(
            'One-sentence reason this requirement is needed for '
            'the question. Surfaces in the HITL prompt and in '
            'the final report so the analyst can audit the '
            'assessment.'
        ),
    )
    priority: int = pydantic.Field(
        description=(
            'Execution priority: 1 = highest (must have to '
            'answer the question), 5 = lowest (nice to have).'
        ),
        ge=1,
        le=5,
    )
    suggested_capability_name: str | None = pydantic.Field(
        description=(
            'Name of the registered OpenRelik collection '
            'capability the LLM thinks would satisfy this '
            'requirement, or None when no clear match. The '
            'classifier may overrule.'
        ),
        default=None,
    )
    source_artefact_paths: list[str] = pydantic.Field(
        description=(
            'Disk-image paths or filesystem locations the '
            'investigation has already discovered that should '
            'be fed to the OpenRelik worker as input. '
            'Populated post-LLM by scanning recent findings '
            'for path-shaped tokens; consumed by '
            '``_build_submit_params`` to construct '
            '``params["path"]``. Empty when no relevant path '
            'was discoverable at requirement time -- '
            'submission then skips with a structured warning.'
        ),
        default_factory=list,
    )


class DataGap(pydantic.BaseModel):
    """Classification of a single :class:`DataRequirement` against the sketch.

    Carried on ``state.data_gaps`` after ``check_data_availability``
    runs. Only :attr:`gap_kind` ``ABSENT_BUT_GATHERABLE`` items gate
    the HITL #5 collection prompt; the other three buckets are
    recorded so the final report can show what we couldn't get and
    why.
    """

    requirement: DataRequirement
    gap_kind: DataGapKind
    justification: str = pydantic.Field(
        description=(
            'One-sentence reason for the classification. For '
            'ABSENT_CAPABILITY_MISSING, names the kind of tool '
            'that would unblock; for ABSENT_UNGATHERABLE, names '
            'the fundamental limit (no telemetry, destroyed '
            'source, legal/policy bar).'
        ),
    )
    selected_capability_name: str | None = pydantic.Field(
        description=(
            'Capability the classifier picked to satisfy this '
            'gap, when ``gap_kind`` is ABSENT_BUT_GATHERABLE. '
            'May differ from ``requirement.suggested_capability_name`` '
            'if the LLM-side suggestion was off. None for the '
            'three non-gatherable kinds.'
        ),
        default=None,
    )
    gathered: bool = pydantic.Field(
        description=(
            'Set True by the routing node after a collection job '
            'for this gap reaches a terminal SUCCEEDED state and '
            'its events have been ingested. Stays False for non-'
            'gatherable kinds, for analyst-skipped gaps, and for '
            'gaps whose jobs failed or timed out.'
        ),
        default=False,
    )


class AssessDataRequirements(PromptSpec):
    """Enumerate the data requirements for an investigation question.

    Honesty rules:
      - Enumerate ONLY requirements that are necessary or strongly
        supportive for answering ``question`` given ``plan`` and
        ``pending``. Do not pad the list with tangential data
        types.
      - When a requirement could plausibly be satisfied by one of
        the listed ``available_collection_capabilities``, set
        ``suggested_capability_name`` to that capability's name.
        When no clear match exists, leave it as None -- the
        classifier downstream handles the
        ABSENT_CAPABILITY_MISSING bucket.
      - ``priority`` reflects necessity: 1 means the question
        cannot be answered without this data; 5 means it would
        only enrich an answer.
      - Generate a stable ``requirement_id`` per item ("req-1",
        "req-2", ...) if you do not have a more meaningful
        identifier; the node may renumber if needed.

    OpenRelik worker selection (STRICT):

    OpenRelik workers form a chain. Picking the wrong worker for
    the source artefact is a common mistake -- workers fail
    silently, return empty output, or process the wrong input.
    Use this mapping when ``available_collection_capabilities``
    lists OpenRelik workers and the requirement needs file
    content from a disk image (.E01, .dd, .raw, .img, etc.):

      * ``image_export`` -- THE worker to extract individual
        files from a disk image. Use this when the question
        asks about the content of a specific named file
        (email body, registry hive, log file, document, etc.).
        Always pair it with a ``filenames`` or ``artifacts``
        hint inferred from the question -- the worker fails
        without a filter. Example: question mentions
        "447018D5-00000006.eml" -> request image_export with
        the rationale referencing that filename.

      * ``log2timeline`` -- Plaso super-timeliner; consumes a
        disk image and produces a ``.plaso`` storage file. Only
        useful when the question needs a broad cross-artefact
        timeline. Do not pick log2timeline when the question is
        about a single file's content (email headers, command
        line, etc.) -- extract the file with image_export
        instead and parse it. Always pair log2timeline with
        ``artifacts`` or ``parsers`` hints; an unscoped run
        against a 300MB image is hours of compute.

      * ``psort`` -- Post-processes a ``.plaso`` file produced by
        log2timeline. It cannot run directly against a disk
        image -- it needs a .plaso input. If you find yourself
        wanting psort, request log2timeline first (only when a
        broad timeline is truly needed) OR drop psort entirely
        and use image_export to extract the source artefact.

      * ``extract_archive`` -- Extracts files from a ``.zip`` /
        ``.tar`` / ``.7z`` archive. Pair with a ``file_filter``
        glob.

      * ``strings`` -- Dumps ASCII / UTF-16LE strings from any
        file. Use for binary blobs where the analyst doesn't
        know what format to expect.

      * ``grep`` -- Regex search on a file. Pair with a
        ``regex`` parameter. Useful as a downstream step on the
        output of image_export / extract_archive.

    Decision shortcut: "the question asks for the contents of
    file X" -> request image_export (priority 1) with rationale
    naming X. Skip psort / log2timeline entirely.
    """

    question: str = InputField(
        desc='The original investigation question.',
    )
    plan: str = InputField(
        desc=(
            'Decomposition reasoning + sub-question summaries '
            'from ``InvestigationPlan``. Helps frame what data '
            'each branch will lean on.'
        ),
    )
    pending_summary: str = InputField(
        desc=(
            'One-line summaries of the sub-questions still '
            'pending (post-decomposition, pre-iteration). The '
            'requirements should support answering these.'
        ),
    )
    schema_description: str = InputField(
        desc=(
            'Compact schema summary of the existing sketch '
            '(data_sources + key_fields + description). The '
            'classifier downstream compares each requirement '
            'against this; the assessor uses it to avoid '
            're-listing things already in the sketch.'
        ),
    )
    available_collection_capabilities: str = InputField(
        desc=(
            'Output of ``format_capabilities_for_prompt(caps, '
            'category="collection")``. May be the literal string '
            '"(no OpenRelik capabilities available)" -- when so, '
            'still enumerate requirements but leave '
            'suggested_capability_name=None on every item.'
        ),
    )

    requirements: list[DataRequirement] = OutputField(
        desc=(
            'List of data requirements ordered by priority '
            '(highest first). Empty list when the existing '
            'sketch schema already covers the question.'
        ),
    )


class ClassifyDataGap(PromptSpec):
    """Classify a single data requirement against the sketch and capabilities.

    Honesty rules:
      - Pick exactly one of the four ``DataGapKind`` values.
      - PRESENT only when the requirement's ``data_type`` and ALL
        ``required_fields`` are observable in
        ``schema_description`` or among ``entities_discovered``.
        Partial coverage is NOT PRESENT.
      - ABSENT_BUT_GATHERABLE only when at least one of the
        listed ``available_collection_capabilities`` plausibly
        produces this data type. Set ``selected_capability_name``
        to the chosen capability's name.
      - ABSENT_CAPABILITY_MISSING when no listed capability fits
        but the data is the kind of thing OpenRelik *could*
        gather with the right tool installed (e.g. "we'd need a
        DNS-server-log collector and none is registered").
        ``selected_capability_name`` is None.
      - ABSENT_UNGATHERABLE when no tool can retrieve this data
        in principle: the telemetry doesn't exist, the source is
        destroyed, or legal/policy bars collection. Be conservative
        with this bucket -- prefer ABSENT_CAPABILITY_MISSING when
        unsure. ``selected_capability_name`` is None.
      - ``justification`` is one sentence; the report shows it.
    """

    requirement_summary: str = InputField(
        desc=(
            'Compact rendering of the requirement: '
            '"<data_type> | priority=<n> | rationale=<...> | '
            'required_fields=[...]". Exactly the fields the '
            'classifier needs.'
        ),
    )
    schema_description: str = InputField(
        desc=(
            'Compact schema summary of the existing sketch '
            '(data_sources + key_fields + description). Used to '
            'detect PRESENT.'
        ),
    )
    entities_discovered_summary: str = InputField(
        desc=(
            'Compact list of the entities the investigation has '
            'observed so far (canonical strings only, no '
            'metadata). Used as a secondary signal for PRESENT '
            'when an entity name implies the data is already '
            'available.'
        ),
    )
    available_collection_capabilities: str = InputField(
        desc=(
            'Output of ``format_capabilities_for_prompt(caps, '
            'category="collection")``. May be the literal string '
            '"(no OpenRelik capabilities available)" -- when so, '
            'every absent requirement classifies as either '
            'ABSENT_CAPABILITY_MISSING or ABSENT_UNGATHERABLE, '
            'never ABSENT_BUT_GATHERABLE.'
        ),
    )

    gap_kind: DataGapKind = OutputField(
        desc=(
            'One of present | absent_but_gatherable | '
            'absent_capability_missing | absent_ungatherable.'
        ),
    )
    selected_capability_name: str | None = OutputField(
        desc=(
            'Capability name when gap_kind == '
            'ABSENT_BUT_GATHERABLE; None for the other three.'
        ),
    )
    justification: str = OutputField(
        desc=(
            'One sentence explaining the classification. '
            'Surfaces in the report.'
        ),
    )
