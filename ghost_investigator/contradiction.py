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
"""Cross-iteration contradiction detection.

Provides three deterministic detectors plus a scanner that walks
recent (new × prior) finding pairs. A detector flags candidate
``Contradiction`` tuples; downstream the orchestrator runs each
candidate through the ``DetectContradiction`` DSPy arbiter to
decide whether the pair is a genuine anomaly, a stale/skew
artefact, or a false alarm.

The detectors are intentionally narrow: false positives cost an
LLM call apiece, and worse, an over-eager detector that re-fires
on every iteration can keep the loop spinning forever under the
``max_resolution_iterations`` budget. Each detector therefore
only fires on *substantive* findings (``ANSWERED`` / ``PARTIAL``
/ ``NEGATIVE`` — never on ``INSUFFICIENT_DATA`` / ``UNANSWERED``,
which carry no claim to contradict).
"""

from __future__ import annotations

import logging
import pathlib
import re
from typing import TYPE_CHECKING, Iterable, Iterator

import yaml

from ghost_investigator.entity_extraction import (
    extract_entities_from_finding,
)
from ghost_investigator.sigs.assessment import (
    Contradiction,
    ContradictionCategory,
)
from ghost_investigator.sigs.helpers import (
    compact_finding_for_llm,
    is_substantive_finding,
)
from ghost_investigator.sigs.validation import (
    SubQuestionFinding,
)

if TYPE_CHECKING:
    from ghost_investigator.config import (
        ContradictionConfig,
        InvestigatorConfig,
    )
    from ghost_investigator.graph.state import InvestigationState

logger = logging.getLogger(
    'ghost_investigator.contradiction',
)


_MUTEX_FILE = (
    pathlib.Path(__file__).parent
    / 'data' / 'tactic_mutex.yaml'
)

_STATE_ANTONYMS: list[tuple[frozenset[str], frozenset[str]]] = [
    (
        frozenset({
            'disabled', 'deactivated', 'disabled account',
            'account disabled', 'locked',
        }),
        frozenset({
            'successful logon', 'logged on', 'authenticated',
            'logged in', 'interactive logon',
            'active logon', 'active session',
        }),
    ),
    (
        frozenset({'deleted', 'removed', 'purged'}),
        frozenset({
            'present', 'still present', 'created',
            'observed', 'exists',
        }),
    ),
    (
        frozenset({'offline', 'powered off', 'shut down'}),
        frozenset({
            'online', 'running', 'active',
            'event produced',
        }),
    ),
]


_TERM_BOUNDARY_RE = re.compile(r'[\s,.;:!?()\[\]{}"\'`]+')


def _load_mutex_pairs() -> list[frozenset[str]]:
    """Load the ``tactic_mutex.yaml`` pairs."""
    try:
        raw = yaml.safe_load(
            _MUTEX_FILE.read_text(encoding='utf-8'),
        ) or {}
    except (OSError, yaml.YAMLError) as exc:
        logger.warning(
            'Tactic mutex file unreadable (%s); '
            'detector disabled.', exc,
        )
        return []
    pairs: list[frozenset[str]] = []
    for entry in raw.get('mutex_pairs', []) or []:
        if not entry or len(entry) != 2:
            continue
        a, b = entry[0], entry[1]
        if a and b and a != b:
            pairs.append(frozenset({a, b}))
    return pairs


_MUTEX_PAIRS: list[frozenset[str]] = _load_mutex_pairs()


def _lowered_tokens(text: str) -> set[str]:
    """Tokenise ``text`` into a lowercase term set."""
    if not text:
        return set()
    return {
        tok for tok in _TERM_BOUNDARY_RE.split(text.lower())
        if tok
    }


def _finding_text(finding: SubQuestionFinding) -> str:
    """Concatenate user-visible text from a finding."""
    return '{0}\n{1}'.format(
        finding.sub_question or '',
        finding.evidence_summary or '',
    )


def _finding_matches_phrases(
    finding: SubQuestionFinding,
    phrases: Iterable[str],
) -> bool:
    """True if ``finding``'s text contains any multi-word phrase."""
    haystack = _finding_text(finding).lower()
    return any(phrase in haystack for phrase in phrases)


def _shared_entity_keys(
    finding_a: SubQuestionFinding,
    index_a: int,
    finding_b: SubQuestionFinding,
    index_b: int,
) -> list[tuple[str, str]]:
    """Return entity keys both findings reference."""
    entities_a = {
        (ref.entity_type, ref.canonical)
        for ref in extract_entities_from_finding(
            finding_a, index_a,
        )
    }
    entities_b = {
        (ref.entity_type, ref.canonical)
        for ref in extract_entities_from_finding(
            finding_b, index_b,
        )
    }
    return sorted(entities_a & entities_b)


def detect_entity_state_disjoint(
    finding_a: SubQuestionFinding,
    index_a: int,
    finding_b: SubQuestionFinding,
    index_b: int,
    iteration: int,
) -> Contradiction | None:
    """Flag two findings that assert antonymic states on one entity.

    Returns a ``Contradiction`` with
    ``category=NOT_A_CONTRADICTION`` as a placeholder — the
    arbiter re-classifies downstream. Returns ``None`` when the
    detector does not fire, so the scanner can short-circuit.
    """
    if not (
        is_substantive_finding(finding_a)
        and is_substantive_finding(finding_b)
    ):
        return None
    shared = _shared_entity_keys(
        finding_a, index_a, finding_b, index_b,
    )
    if not shared:
        return None
    for side_a, side_b in _STATE_ANTONYMS:
        a_on_left = _finding_matches_phrases(
            finding_a, side_a,
        )
        b_on_right = _finding_matches_phrases(
            finding_b, side_b,
        )
        a_on_right = _finding_matches_phrases(
            finding_a, side_b,
        )
        b_on_left = _finding_matches_phrases(
            finding_b, side_a,
        )
        if (a_on_left and b_on_right) or (
            a_on_right and b_on_left
        ):
            return Contradiction(
                finding_a_index=min(index_a, index_b),
                finding_b_index=max(index_a, index_b),
                category=(
                    ContradictionCategory.NOT_A_CONTRADICTION
                ),
                detector='entity_state_disjoint',
                entity_key=shared[0],
                explanation=(
                    'Findings assert disjoint states for '
                    '{0}={1}.'.format(
                        shared[0][0], shared[0][1],
                    )
                ),
                detected_at_iteration=iteration,
            )
    return None


def detect_event_count_conflict(
    finding_a: SubQuestionFinding,
    index_a: int,
    finding_b: SubQuestionFinding,
    index_b: int,
    iteration: int,
) -> Contradiction | None:
    """Flag two findings whose same-view event counts disagree.

    Looks for ``EvidenceRef`` entries sharing a ``view_name``
    across the two findings but with different ``event_count``
    values. The canonical "iteration 2 counted 14 logons,
    iteration 5 counted 0 for the same query" failure mode.
    """
    if not (
        is_substantive_finding(finding_a)
        and is_substantive_finding(finding_b)
    ):
        return None
    counts_a: dict[str, int] = {}
    for ref in finding_a.evidence_refs:
        if ref.view_name:
            counts_a[ref.view_name] = ref.event_count
    if not counts_a:
        return None
    for ref in finding_b.evidence_refs:
        if not ref.view_name:
            continue
        if ref.view_name not in counts_a:
            continue
        other = counts_a[ref.view_name]
        if other != ref.event_count:
            return Contradiction(
                finding_a_index=min(index_a, index_b),
                finding_b_index=max(index_a, index_b),
                category=(
                    ContradictionCategory.NOT_A_CONTRADICTION
                ),
                detector='event_count_conflict',
                entity_key=None,
                explanation=(
                    'View {0!r} saw {1} events in one '
                    'finding and {2} in the other.'.format(
                        ref.view_name,
                        other, ref.event_count,
                    )
                ),
                detected_at_iteration=iteration,
            )
    return None


def _tactics_mentioned(
    finding: SubQuestionFinding,
) -> set[str]:
    """Extract MITRE tactic IDs mentioned in a finding's text."""
    haystack = _finding_text(finding).upper()
    return {
        match
        for match in re.findall(r'\bTA\d{4}\b', haystack)
    }


def detect_tactic_mutex(
    finding_a: SubQuestionFinding,
    index_a: int,
    finding_b: SubQuestionFinding,
    index_b: int,
    iteration: int,
) -> Contradiction | None:
    """Flag findings whose tactics form a mutex pair."""
    if not _MUTEX_PAIRS:
        return None
    if not (
        is_substantive_finding(finding_a)
        and is_substantive_finding(finding_b)
    ):
        return None
    tactics_a = _tactics_mentioned(finding_a)
    tactics_b = _tactics_mentioned(finding_b)
    if not tactics_a or not tactics_b:
        return None
    for ta in tactics_a:
        for tb in tactics_b:
            if ta == tb:
                continue
            if frozenset({ta, tb}) in _MUTEX_PAIRS:
                return Contradiction(
                    finding_a_index=min(
                        index_a, index_b,
                    ),
                    finding_b_index=max(
                        index_a, index_b,
                    ),
                    category=(
                        ContradictionCategory
                        .NOT_A_CONTRADICTION
                    ),
                    detector='tactic_mutex',
                    entity_key=None,
                    explanation=(
                        'Tactics {0} and {1} are '
                        'mutually exclusive under the '
                        'seed mutex table.'.format(
                            ta, tb,
                        )
                    ),
                    detected_at_iteration=iteration,
                )
    return None


_DETECTORS = (
    ('enable_entity_state_disjoint',
     detect_entity_state_disjoint),
    ('enable_event_count_conflict',
     detect_event_count_conflict),
    ('enable_tactic_mutex', detect_tactic_mutex),
)


def find_candidate_contradictions(
    findings: list[SubQuestionFinding],
    new_start_index: int,
    iteration: int,
    config: 'ContradictionConfig | None' = None,
) -> list[Contradiction]:
    """Scan recent findings against history for candidate pairs.

    Walks ``findings[new_start_index:]`` against
    ``findings[:new_start_index]`` and against each other. Every
    enabled detector runs per pair; the first detector to fire
    wins. Returns candidate ``Contradiction``s with
    ``category=NOT_A_CONTRADICTION`` as a placeholder for the
    arbiter to overwrite.
    """
    if new_start_index < 0:
        new_start_index = 0
    if new_start_index >= len(findings):
        return []

    enabled: list = []
    for flag, detector in _DETECTORS:
        if config is None or getattr(config, flag, True):
            enabled.append(detector)
    if not enabled:
        return []

    candidates: list[Contradiction] = []
    seen: set[tuple[int, int, str]] = set()
    pairs = _iter_pairs(findings, new_start_index)
    for idx_a, idx_b in pairs:
        finding_a = findings[idx_a]
        finding_b = findings[idx_b]
        for detector in enabled:
            hit = detector(
                finding_a, idx_a,
                finding_b, idx_b,
                iteration,
            )
            if hit is None:
                continue
            key = (
                hit.finding_a_index,
                hit.finding_b_index,
                hit.detector,
            )
            if key in seen:
                break
            seen.add(key)
            candidates.append(hit)
            break
    return candidates


def _iter_pairs(
    findings: list[SubQuestionFinding],
    new_start_index: int,
) -> Iterator[tuple[int, int]]:
    """Yield (prior, new) and (new, new) index pairs."""
    total = len(findings)
    for new_idx in range(new_start_index, total):
        for prior_idx in range(new_start_index):
            yield (prior_idx, new_idx)
    for first in range(new_start_index, total):
        for second in range(first + 1, total):
            yield (first, second)


def arbitrate(
    candidate: Contradiction,
    finding_a: SubQuestionFinding,
    finding_b: SubQuestionFinding,
    module: object,
) -> Contradiction:
    """Classify ``candidate`` using the ``DetectContradiction`` module.

    The module is expected to produce a prediction with
    ``category`` (string matching a ``ContradictionCategory``
    value) and ``explanation``. Any failure demotes the verdict
    to ``LIKELY_STALE_OR_SKEW`` so an LLM outage can never upgrade
    a flag to a blocking anomaly.
    """
    entity_key = ''
    if candidate.entity_key:
        entity_key = '{0}={1}'.format(
            candidate.entity_key[0],
            candidate.entity_key[1],
        )
    try:
        result = module(
            finding_a_compact=str(
                compact_finding_for_llm(finding_a),
            ),
            finding_b_compact=str(
                compact_finding_for_llm(finding_b),
            ),
            detector=candidate.detector,
            entity_key=entity_key,
        )
        raw_category = getattr(result, 'category', '') or ''
        explanation = (
            getattr(result, 'explanation', '') or ''
        ).strip()
        category = _coerce_category(raw_category)
    except (
        ValueError, AttributeError, RuntimeError,
    ) as exception:
        logger.debug(
            'Contradiction arbiter failed '
            '(pair a=%d b=%d detector=%s): %s',
            candidate.finding_a_index,
            candidate.finding_b_index,
            candidate.detector, exception,
        )
        return candidate.model_copy(update={
            'category': (
                ContradictionCategory.LIKELY_STALE_OR_SKEW
            ),
            'explanation': (
                'Arbiter failed; treating as likely '
                'stale or skew.'
            ),
        })
    if not explanation:
        explanation = candidate.explanation
    return candidate.model_copy(update={
        'category': category,
        'explanation': explanation[:400],
    })


def _coerce_category(
    value: str,
) -> ContradictionCategory:
    """Map a raw string into a ``ContradictionCategory``.

    Tolerates minor prompt drift: the arbiter sometimes returns
    ``"anomaly"`` or ``"skew"`` without the full enum value.
    Unknown strings default to ``LIKELY_STALE_OR_SKEW`` to stay
    conservative.
    """
    candidate = (value or '').strip().lower().replace(
        ' ', '_',
    )
    if not candidate:
        return ContradictionCategory.LIKELY_STALE_OR_SKEW
    for member in ContradictionCategory:
        if candidate == member.value:
            return member
    if 'anomaly' in candidate:
        return ContradictionCategory.GENUINE_ANOMALY
    if 'not' in candidate or 'false' in candidate:
        return ContradictionCategory.NOT_A_CONTRADICTION
    if 'stale' in candidate or 'skew' in candidate:
        return ContradictionCategory.LIKELY_STALE_OR_SKEW
    return ContradictionCategory.LIKELY_STALE_OR_SKEW


def summarise_contradictions(
    contradictions: list[Contradiction],
) -> dict[str, int]:
    """Histogram of contradictions by category + detector.

    Used by the orchestrator's audit event so operators can spot
    detectors that fire too often (likely false-positive prone)
    or arbiter verdicts that trend one way.
    """
    out: dict[str, int] = {}
    for c in contradictions:
        cat_key = 'category:{0}'.format(c.category.value)
        det_key = 'detector:{0}'.format(c.detector)
        out[cat_key] = out.get(cat_key, 0) + 1
        out[det_key] = out.get(det_key, 0) + 1
    return out


def detect_contradictions(
    state: 'InvestigationState',
    iteration_start_idx: int,
    arbiter_module: object,
    config: 'InvestigatorConfig',
    audit_logger: object | None = None,
) -> None:
    """Scan new findings for contradictions and arbitrate.

    Runs the deterministic scanner, then arbitrates each
    candidate via the DSPy module up to a per-iteration cap.
    Surviving pairs (GENUINE_ANOMALY or LIKELY_STALE_OR_SKEW)
    land on ``state.contradictions``; an audit record with
    category + detector histograms is emitted when an audit
    logger is provided.

    Args:
        state: Current investigation state. Mutated via
            ``state.add_contradictions``.
        iteration_start_idx: Index into ``state.findings``
            marking the start of the current iteration's
            additions; only findings at/after this index are
            scanned against the full history.
        arbiter_module: DSPy module used to adjudicate
            candidate contradictions.
        config: Investigator config; the contradiction
            sub-config (``config.contradictions``) is read.
        audit_logger: Optional callable
            ``(step, agent, inputs, outputs) -> None``.
    """
    from ghost_investigator.sigs.assessment import (
        ContradictionCategory,
    )
    contr_config = config.contradictions
    candidates = find_candidate_contradictions(
        state.findings,
        new_start_index=iteration_start_idx,
        iteration=state.iteration + 1,
        config=contr_config,
    )
    if not candidates:
        return
    cap = max(
        0, contr_config.max_arbiter_calls_per_iteration,
    )
    considered = candidates[:cap]
    dropped_over_cap = len(candidates) - len(considered)
    arbitrated: list = []
    for candidate in considered:
        result = arbitrate(
            candidate,
            state.findings[candidate.finding_a_index],
            state.findings[candidate.finding_b_index],
            arbiter_module,
        )
        if result.category == (
            ContradictionCategory.NOT_A_CONTRADICTION
        ):
            continue
        arbitrated.append(result)
    state.add_contradictions(arbitrated)
    if audit_logger is not None:
        histogram = summarise_contradictions(arbitrated)
        audit_logger(
            'detect_contradictions',
            'orchestrator',
            {
                'iteration': state.iteration + 1,
                'candidates_seen': len(candidates),
                'arbitrated': len(considered),
                'dropped_over_cap': dropped_over_cap,
            },
            {
                'kept': len(arbitrated),
                'open_anomalies': len(
                    state.open_anomalies(),
                ),
                'histogram': histogram,
            },
        )


def blocking_anomalies(
    state: 'InvestigationState',
    config: 'InvestigatorConfig',
) -> list:
    """Return unresolved anomalies the assessor should block on.

    When ``state.contradiction_resolution_spent`` has already
    reached the configured ``max_resolution_iterations`` budget,
    the budget is exhausted and we stop blocking — the
    investigation converges with the anomaly surfaced in the
    report but not extending the loop.
    """
    budget = config.contradictions.max_resolution_iterations
    if state.contradiction_resolution_spent >= budget:
        return []
    return state.open_anomalies()
