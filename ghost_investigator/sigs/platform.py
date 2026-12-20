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
"""Platform domain — OS-specific expert signatures and case-fact extraction.

Owns ``PlatformContext`` (the data the platform experts hand to the
Query Expert), the three ``Ask*Expert`` signatures (Windows, macOS,
Linux), and the ``ExtractSketchFacts`` path that pulls case-specific
values out of findings into ``SketchFact`` records.
"""

import dspy
import pydantic


class PlatformContext(pydantic.BaseModel):
    """OS-specific forensic guidance from a platform expert."""

    platform: str = pydantic.Field(
        description=(
            'Detected platform, e.g. "windows", '
            '"macos", "linux", "unknown"'
        )
    )
    data_types: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Relevant plaso/Timesketch data_type '
            'values for this question'
        ),
    )
    key_fields: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Field names most useful for answering '
            'the question'
        ),
    )
    relevant_event_ids: list[int] = pydantic.Field(
        default_factory=list,
        description=(
            'Windows event IDs relevant to the '
            'question (empty on non-Windows)'
        ),
    )
    artifact_paths: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'File system paths or registry keys '
            'of interest'
        ),
    )
    investigation_notes: str = pydantic.Field(
        default='',
        description=(
            'Free-form forensic guidance and caveats'
        ),
    )

    def to_prompt_string(self) -> str:
        """Return a compact text block for an LLM prompt."""
        parts: list[str] = [
            'Platform: {0:s}'.format(self.platform)
        ]
        if self.data_types:
            parts.append(
                'Data types: {0:s}'.format(
                    ', '.join(self.data_types)
                )
            )
        if self.key_fields:
            parts.append(
                'Key fields: {0:s}'.format(
                    ', '.join(self.key_fields)
                )
            )
        if self.relevant_event_ids:
            ids = ', '.join(
                str(i) for i in self.relevant_event_ids
            )
            parts.append(
                'Event IDs: {0:s}'.format(ids)
            )
        if self.artifact_paths:
            parts.append(
                'Artifact paths: {0:s}'.format(
                    '; '.join(self.artifact_paths)
                )
            )
        if self.investigation_notes:
            parts.append(
                'Notes: {0:s}'.format(
                    self.investigation_notes
                )
            )
        return '\n'.join(parts)


class SketchFact(pydantic.BaseModel):
    """A concrete case-specific fact from a sketch."""

    fact_type: str = pydantic.Field(
        description=(
            'Category: "username", "hostname", "path", '
            '"process", "tool", '
            '"ip_address", "registry_key", '
            '"data_type", or "note"'
        )
    )
    value: str = pydantic.Field(
        description=(
            'The concrete value found '
            '(e.g. "Administrator", '
            '"C:\\\\TrueCrypt\\\\")'
        )
    )
    context: str = pydantic.Field(
        default='',
        description=(
            'Brief description of where or how this '
            'value was found'
        ),
    )


class ExtractSketchFacts(dspy.Signature):
    """Extract case-specific values from a finding.

    Extract concrete values from an investigation finding
    to store in sketch memory for the current
    investigation.

    Only extract facts that are directly observed in
    the evidence_summary: concrete values like specific
    usernames, hostnames, file paths, process names, or
    software tools actually found on this system.

    Set has_new_facts=False and return an empty list when:
    - The finding is empty or the evidence_summary is
      very short
    - All values are already present in existing_values
    - No concrete identifiable values were discovered
    Do not extract generic terms -- only specific
    identifiable values.
    """

    sub_question: str = dspy.InputField(
        desc=(
            'The forensic sub-question that was '
            'investigated'
        )
    )
    evidence_summary: str = dspy.InputField(
        desc=(
            'Summary of what was found '
            '(pandas summary, 600 char max)'
        )
    )
    existing_values: str = dspy.InputField(
        desc=(
            'Comma-separated list of values already '
            'stored; skip duplicates'
        )
    )
    has_new_facts: bool = dspy.OutputField(
        desc=(
            'True only if new concrete facts were '
            'extracted'
        )
    )
    facts: list[SketchFact] = dspy.OutputField(
        desc=(
            'List of concrete case-specific facts '
            'extracted from this finding'
        )
    )


class AskWindowsExpert(dspy.Signature):
    """Answer a sub-question using Windows forensic knowledge.

    Uses Windows OS internals knowledge, Windows Security
    Event Log expertise, Active Directory, registry,
    process creation, and common persistence/lateral-
    movement techniques. Use the supplied event database
    context to identify the most relevant event IDs.
    """

    sub_question: str = dspy.InputField(
        desc=(
            'The forensic sub-question requiring '
            'Windows-specific context'
        )
    )
    event_db_context: str = dspy.InputField(
        desc=(
            'Matching Windows event ID records from '
            'the local database, '
            'formatted as "Event <id>: <summary> — '
            '<description>". '
            'Empty if the database is not available.'
        )
    )
    schema_description: str = dspy.InputField(
        desc=(
            'Plain-text description of available data '
            'in the sketch'
        )
    )
    platform_context: PlatformContext = (
        dspy.OutputField()
    )


class AskMacOSExpert(dspy.Signature):
    """Answer a sub-question using macOS forensic knowledge.

    Uses macOS and OS X internals knowledge: FSEvents,
    Unified Logging System, Apple System Log,
    LaunchAgents/Daemons, Gatekeeper, SIP, TCC, Keychain,
    XProtect, browser history, Spotlight, quarantine
    database, and all mac:* plaso data types.

    Use the supplied artifact context (from the local
    reference database) to identify the most relevant
    artefacts, paths, and MITRE techniques. When the
    context is empty, rely on general macOS knowledge.
    """

    sub_question: str = dspy.InputField(
        desc=(
            'The forensic sub-question requiring '
            'macOS-specific context'
        )
    )
    artifact_context: str = dspy.InputField(
        desc=(
            'Matching macOS artefact records from the '
            'local reference database, formatted as '
            '"<name>: <description> [path: <path>]". '
            'Empty if the database is not available.'
        )
    )
    schema_description: str = dspy.InputField(
        desc=(
            'Plain-text description of available data '
            'in the sketch'
        )
    )
    platform_context: PlatformContext = (
        dspy.OutputField()
    )


class AskLinuxExpert(dspy.Signature):
    """Answer a sub-question using Linux forensic knowledge.

    Uses Linux internals knowledge: auditd and audit.log,
    syslog / rsyslog / journald, auth.log / secure,
    wtmp / btmp / lastlog, cron jobs, systemd services
    and timers, bash/zsh history, /proc and /sys
    artifacts, PAM authentication, iptables / nftables
    logs, and all linux:* and syslog:* plaso data types.

    Use the supplied artifact context (from the local
    reference database) to identify the most relevant
    artefacts, paths, and MITRE techniques. When the
    context is empty, rely on general Linux knowledge.
    """

    sub_question: str = dspy.InputField(
        desc=(
            'The forensic sub-question requiring '
            'Linux-specific context'
        )
    )
    artifact_context: str = dspy.InputField(
        desc=(
            'Matching Linux artefact records from the '
            'local reference database, formatted as '
            '"<name>: <description> [path: <path>]". '
            'Empty if the database is not available.'
        )
    )
    schema_description: str = dspy.InputField(
        desc=(
            'Plain-text description of available data '
            'in the sketch'
        )
    )
    platform_context: PlatformContext = (
        dspy.OutputField()
    )
