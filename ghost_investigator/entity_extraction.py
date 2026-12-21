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
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""Extract entity candidates from finding evidence.

Complements :mod:`identity` (pure canonicalisation rules) with
heuristics that surface likely entity mentions — users, SIDs,
IPs, hostnames — from a ``SubQuestionFinding``'s
``evidence_summary``. The extracted ``EntityRef`` list is then
merged into the running :class:`InvestigationState.identity_map`
by :func:`merge_entity_into_state`.

The regexes here are conservative by design: false positives
pollute the identity map far more than false negatives, because
every bogus entity feeds follow-up prompts and alias-expansion
queries. When in doubt, skip a candidate.

SID↔username pairing
--------------------

Windows 4624/4672 events typically emit both ``TargetUserName``
and ``TargetUserSid`` in the same finding text. When both appear
and the username is not itself a SID, we merge the SID as an
alias on the user's ``EntityRef`` instead of emitting it as a
separate ``user`` entity. That avoids tracking one real actor
as two distinct rows.
"""

from __future__ import annotations

import logging
import re
from typing import TYPE_CHECKING

from ghost_investigator.identity import (
    canonicalize,
    canonicalize_host,
    is_sid,
)
from ghost_investigator.sigs.common_models import (
    EntityRef,
)
from ghost_investigator.sigs.helpers import (
    is_substantive_finding,
)

if TYPE_CHECKING:
    from ghost_investigator.config import InvestigatorConfig
    from ghost_investigator.sigs.validation import (
        SubQuestionFinding,
    )
    from ghost_investigator.graph.state import InvestigationState


logger = logging.getLogger(
    'ghost_investigator.entity_extraction',
)


_IPV4_RE = re.compile(
    r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\.){3}'
    r'(?:25[0-5]|2[0-4]\d|[01]?\d?\d)\b',
)
_SID_RE = re.compile(
    r'\bS-\d-(?:\d+-)*\d+\b',
    re.IGNORECASE,
)
_DOMAIN_USER_RE = re.compile(
    r'\b([A-Za-z][\w.-]{0,30})[\\/]'
    r'([A-Za-z][\w.$-]{1,30})\b',
)
# Cited-event heads (``[collection/event_id]``, see
# ``evidence.format_lines``): the slash would read as DOMAIN/user.
_CITED_REF_RE = re.compile(r'\[[^\]\s/]+/[^\]\s]+\]')
_EMAIL_RE = re.compile(
    r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b',
)

_PRIVATE_IPV4_PREFIXES = (
    '10.', '172.16.', '172.17.', '172.18.', '172.19.',
    '172.20.', '172.21.', '172.22.', '172.23.',
    '172.24.', '172.25.', '172.26.', '172.27.',
    '172.28.', '172.29.', '172.30.', '172.31.',
    '192.168.',
)
_LOOPBACK_PREFIXES = ('127.', '0.')

_RESERVED_USERNAMES = frozenset({
    'system', 'network service', 'local service',
    'anonymous logon', '-',
})


def _extract_ips(text: str) -> list[str]:
    """Return IPv4 candidates, dropping link-local/loopback noise."""
    found: list[str] = []
    seen: set[str] = set()
    for match in _IPV4_RE.finditer(text):
        value = match.group(0)
        if value in seen:
            continue
        seen.add(value)
        if value.startswith(_LOOPBACK_PREFIXES):
            continue
        found.append(value)
    return found


def _extract_emails(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for match in _EMAIL_RE.finditer(text):
        value = match.group(0).lower()
        if value not in seen:
            seen.add(value)
            found.append(match.group(0))
    return found


def _extract_domain_users(
    text: str,
) -> list[tuple[str, str]]:
    """Return ``(raw, username)`` pairs from DOMAIN\\user forms."""
    pairs: list[tuple[str, str]] = []
    seen: set[str] = set()
    for match in _DOMAIN_USER_RE.finditer(text):
        raw = match.group(0)
        user = match.group(2)
        if not user or user.lower() in _RESERVED_USERNAMES:
            continue
        key = user.lower()
        if key in seen:
            continue
        seen.add(key)
        pairs.append((raw, user))
    return pairs


def _extract_sids(text: str) -> list[str]:
    sids: list[str] = []
    seen: set[str] = set()
    for match in _SID_RE.finditer(text):
        value = match.group(0).upper()
        if value in seen:
            continue
        seen.add(value)
        sids.append(match.group(0))
    return sids


def extract_entities_from_finding(
    finding: 'SubQuestionFinding',
    finding_index: int,
) -> list[EntityRef]:
    """Extract ``EntityRef`` candidates from a finding.

    Scans the sub-question text and evidence summary for
    usernames, SIDs, IPs, and email addresses. SIDs co-occurring
    with exactly one username in the same finding are attached
    as an alias on the user's ``EntityRef`` rather than surfaced
    as a standalone entity — so 4624 events produce one actor,
    not two.

    Args:
        finding: The finding to scan.
        finding_index: Zero-based index of ``finding`` in
            ``state.findings``. Stored on new ``EntityRef``s via
            ``first_finding_index`` for provenance.

    Returns:
        Newly-minted ``EntityRef`` list in order of first
        appearance. Duplicates within this single finding are
        collapsed; cross-finding merging happens in
        :func:`merge_entity_into_state`.
    """
    if not is_substantive_finding(finding):
        return []

    text = _CITED_REF_RE.sub(' ', '{0}\n{1}'.format(
        finding.sub_question or '',
        finding.evidence_summary or '',
    ))
    view_name = ''
    if finding.evidence_refs:
        view_name = finding.evidence_refs[0].view_name or ''

    refs: list[EntityRef] = []

    user_pairs = _extract_domain_users(text)
    users_seen: dict[str, EntityRef] = {}
    for raw, user in user_pairs:
        canonical = canonicalize('user', user)
        if not canonical or is_sid(canonical):
            continue
        if canonical in users_seen:
            existing = users_seen[canonical]
            if raw and raw not in existing.aliases:
                existing.aliases.append(raw)
            continue
        ref = EntityRef(
            entity_type='user',
            canonical=canonical,
            raw=raw,
            aliases=[],
            first_finding_index=finding_index,
            source_view_name=view_name,
        )
        users_seen[canonical] = ref
        refs.append(ref)

    sids = _extract_sids(text)
    non_user_refs: list[EntityRef] = []
    if sids:
        if len(users_seen) == 1 and len(sids) == 1:
            only_user = next(iter(users_seen.values()))
            sid = sids[0]
            if sid not in only_user.aliases:
                only_user.aliases.append(sid)
        else:
            for sid in sids:
                canonical = canonicalize('user', sid)
                non_user_refs.append(
                    EntityRef(
                        entity_type='user',
                        canonical=canonical,
                        raw=sid,
                        aliases=[],
                        first_finding_index=(
                            finding_index
                        ),
                        source_view_name=view_name,
                    )
                )

    for ref in non_user_refs:
        refs.append(ref)

    for ip in _extract_ips(text):
        canonical = canonicalize('ip', ip)
        if not canonical:
            continue
        refs.append(
            EntityRef(
                entity_type='ip',
                canonical=canonical,
                raw=ip,
                aliases=[],
                first_finding_index=finding_index,
                source_view_name=view_name,
            )
        )

    for email in _extract_emails(text):
        canonical = canonicalize('email', email)
        if not canonical:
            continue
        refs.append(
            EntityRef(
                entity_type='email',
                canonical=canonical,
                raw=email,
                aliases=[],
                first_finding_index=finding_index,
                source_view_name=view_name,
            )
        )

    return refs


def merge_entity_refs(
    existing: list[EntityRef],
    incoming: list[EntityRef],
) -> list[EntityRef]:
    """Merge ``incoming`` refs into ``existing`` in-place-equivalent.

    Rules:

    - Entries identical by ``(entity_type, canonical)`` fold
      into the first-seen ``EntityRef``; the newcomer's raw
      form and aliases are appended (deduplicated, preserving
      order of first appearance).
    - Genuinely new entries are appended to the end so the
      list's ordering reflects discovery order.
    - ``first_finding_index`` on the existing entry is kept
      (it records *first* appearance, not most recent).

    Returns a new list; the inputs are not mutated.
    """
    by_key: dict[tuple[str, str], EntityRef] = {}
    ordered: list[EntityRef] = []
    for ref in existing:
        key = (ref.entity_type, ref.canonical)
        if key in by_key:
            continue
        by_key[key] = ref.model_copy(deep=True)
        ordered.append(by_key[key])

    for ref in incoming:
        key = (ref.entity_type, ref.canonical)
        if key in by_key:
            target = by_key[key]
            if ref.raw and ref.raw not in (
                [target.raw, target.canonical]
                + list(target.aliases)
            ):
                target.aliases.append(ref.raw)
            for alias in ref.aliases:
                if alias in (
                    [target.raw, target.canonical]
                    + list(target.aliases)
                ):
                    continue
                target.aliases.append(alias)
            continue
        clone = ref.model_copy(deep=True)
        by_key[key] = clone
        ordered.append(clone)

    return ordered


def populate_identity_from_finding(
    state: object,
    finding_index: int,
) -> int:
    """Extract + merge entities for ``state.findings[finding_index]``.

    Pulls the finding from ``state.findings``, extracts
    candidate ``EntityRef``s via
    :func:`extract_entities_from_finding`, and merges them
    into ``state.entities_discovered`` via
    :func:`merge_entity_refs`. Returns the number of
    newly-added canonical entities (existing canonicals that
    just picked up aliases do not count).

    Accepts ``state`` as ``object`` to sidestep the circular
    import with :mod:`state`; callers should pass an
    :class:`InvestigationState`.
    """
    findings = getattr(state, 'findings', None) or []
    if not (0 <= finding_index < len(findings)):
        return 0
    finding = findings[finding_index]
    incoming = extract_entities_from_finding(
        finding, finding_index,
    )
    if not incoming:
        return 0
    before = {
        (ref.entity_type, ref.canonical)
        for ref in state.entities_discovered
    }
    merged = merge_entity_refs(
        state.entities_discovered, incoming,
    )
    state.entities_discovered = merged
    after = {
        (ref.entity_type, ref.canonical)
        for ref in state.entities_discovered
    }
    return len(after - before)


def refresh_discovered_entities(
    state: 'InvestigationState',
    sketch_context_agent: object | None,
    config: 'InvestigatorConfig',
) -> None:
    """Refresh ``state.entities_discovered`` from sketch context.

    Merges SketchContextAgent facts (and the persisted
    ``identity_map`` on resume) into the already-built in-memory
    identity list. Does not clobber finding-derived aliases.
    No-ops when sketch context is unavailable. Persists the
    merged result back to SQLite so a crash mid-session does not
    lose entities.

    Args:
        state: Investigation state to update in place.
        sketch_context_agent: Optional sketch-context agent
            exposing ``load_identity_map``, ``list_entities``,
            and ``persist_identity_map``. ``None`` no-ops.
        config: Investigator config (reads
            ``config.investigation.max_entities_for_followup``
            as the cap on entities kept).
    """
    if sketch_context_agent is None:
        return
    from ghost_investigator.graph.state import InvestigationState

    incoming: list = []
    try:
        incoming = list(
            sketch_context_agent.load_identity_map(
                state.sketch_id,
            )
        )
    except (
        ValueError,
        AttributeError,
        RuntimeError,
        TypeError,
    ) as exception:
        logger.debug(
            'identity_map load failed: %s', exception,
        )
    try:
        sc_entities = sketch_context_agent.list_entities(
            state.sketch_id,
        )
    except (
        ValueError,
        AttributeError,
        RuntimeError,
    ) as exception:
        logger.debug(
            'Entity refresh failed: %s', exception,
        )
        sc_entities = []

    if sc_entities:
        pre_merge = InvestigationState(
            question='', sketch_id='',
        )
        pre_merge.set_entities(sc_entities)
        incoming.extend(pre_merge.entities_discovered)

    merged = merge_entity_refs(
        state.entities_discovered, incoming,
    )
    cap = config.investigation.max_entities_for_followup
    state.entities_discovered = merged[:cap]

    try:
        sketch_context_agent.persist_identity_map(
            state.sketch_id,
            state.entities_discovered,
        )
    except (
        ValueError, AttributeError, RuntimeError,
    ) as exception:
        logger.debug(
            'identity_map persist failed: %s', exception,
        )
