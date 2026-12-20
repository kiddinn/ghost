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
"""Follow-up lineage (Step 6g).

A follow-up sub-question names the findings it came from
(``derived_from``), the entities it pivots on and its intent class.
Two questions with the same intent and the same entities ask the same
thing, so the follow-up is dropped without a keyword or LLM check.
Questions without entities fall back to the keyword dedup.
"""

import logging
from typing import Iterable

from ghost_investigator.sigs.common_models import EntityRef
from ghost_investigator.sigs.decomposition import SubQuestion

logger = logging.getLogger(__name__)

LineageKey = tuple[str, frozenset[str]]


def _alias_map(known: Iterable[EntityRef]) -> dict[str, str]:
    """Map every lower-cased alias and canonical form to the canonical."""
    mapping: dict[str, str] = {}
    for ref in known or ():
        canonical = '{0}={1}'.format(
            ref.entity_type.lower(), ref.canonical.lower(),
        )
        for value in [ref.canonical, *ref.aliases]:
            mapping['{0}={1}'.format(
                ref.entity_type.lower(), str(value).lower(),
            )] = canonical
    return mapping


def normalise_entities(
    entities: Iterable[str],
    known: Iterable[EntityRef] = (),
) -> frozenset[str]:
    """Return ``type=value`` entity keys, lower-cased and canonicalised."""
    aliases = _alias_map(known)
    keys = set()
    for entity in entities or ():
        text = str(entity).strip().lower()
        if not text:
            continue
        if '=' in text:
            kind, _, value = text.partition('=')
            text = '{0}={1}'.format(kind.strip(), value.strip())
        keys.add(aliases.get(text, text))
    return frozenset(keys)


def lineage_key(
    sub_q: SubQuestion,
    known: Iterable[EntityRef] = (),
) -> LineageKey | None:
    """Return ``(intent, entities)``, or None when no entities are set."""
    entities = normalise_entities(
        getattr(sub_q, 'entities', ()), known,
    )
    if not entities:
        return None
    intent = getattr(sub_q, 'intent', 'other')
    return (str(getattr(intent, 'value', intent)), entities)


def dedup_by_lineage(
    followups: list[SubQuestion],
    prior: Iterable[SubQuestion],
    known: Iterable[EntityRef] = (),
) -> tuple[list[SubQuestion], list[SubQuestion]]:
    """Drop follow-ups whose lineage key matches an earlier question.

    Args:
        followups: Candidate follow-ups, in planner order.
        prior: Every sub-question already planned (asked or pending).
        known: Discovered entities, used to resolve aliases.

    Returns:
        ``(kept, unkeyed)``: new keyed follow-ups, and follow-ups
        without entities, which still need the keyword dedup.
    """
    known = list(known or ())
    seen = {
        key for key in (lineage_key(q, known) for q in prior or ())
        if key is not None
    }
    kept: list[SubQuestion] = []
    unkeyed: list[SubQuestion] = []
    for followup in followups:
        key = lineage_key(followup, known)
        if key is None:
            unkeyed.append(followup)
            continue
        if key in seen:
            logger.info(
                'Lineage dedup: dropping %r (%s on %s already asked).',
                followup.question[:60], key[0], sorted(key[1]),
            )
            continue
        seen.add(key)
        kept.append(followup)
    return kept, unkeyed


def chains(findings: Iterable) -> list[list[str]]:
    """Return lineage chains of finding ids, root first.

    Each chain ends at a finding nothing else builds on and follows
    the first parent at every step, so every derived finding shows
    up in exactly one chain with its full ancestry.
    """
    by_id = {
        f.finding_id: f for f in findings or ()
        if getattr(f, 'finding_id', '')
    }
    parents = {
        fid: [
            p for p in getattr(f, 'derived_from', None) or ()
            if p in by_id and p != fid
        ]
        for fid, f in by_id.items()
    }
    has_child = {p for ps in parents.values() for p in ps}
    result = []
    for fid in by_id:
        if fid in has_child or not parents[fid]:
            continue
        chain = [fid]
        while parents[chain[-1]] and parents[chain[-1]][0] not in chain:
            chain.append(parents[chain[-1]][0])
        result.append(list(reversed(chain)))
    return result
