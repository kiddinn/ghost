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
"""Cross-domain enums and reference Pydantic models.

These types are reused across query, decomposition, validation,
assessment, correlation, and report domains, so they live at the
package root rather than in any single domain module.

Enums kept here are exactly those referenced from more than one
domain.  Domain-local enums (``TamperingKind``,
``ContradictionCategory``, ``RequestType``) live with the model that
references them.
"""

import enum
import json
from typing import Annotated, Any

import json_repair
import pydantic


_NULL_STRINGS = frozenset({'', 'null', 'none'})


def _parse_json_object(value: Any) -> dict | None:
    """Accept a dict, a JSON-encoded object, or a null spelling."""
    if value is None or isinstance(value, dict):
        return value
    if isinstance(value, str):
        text = value.strip()
        if text.lower() in _NULL_STRINGS:
            return None
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exception:
            # Models occasionally unbalance braces in long encoded
            # DSL; repair, but only accept a non-empty object.
            parsed = json_repair.loads(text)
            if not isinstance(parsed, dict) or not parsed:
                raise ValueError(
                    'expected a JSON object: {0!s}'.format(exception),
                ) from exception
        if parsed is None or isinstance(parsed, dict):
            return parsed
    raise ValueError('expected a JSON object or null')


# A Timesketch sketch id: a 10-character public id on the current
# server. Integer ids (older saved state) are kept as their text.
SketchId = Annotated[str, pydantic.BeforeValidator(
    lambda value: value if isinstance(value, str) else str(value))]


# A free-form JSON object as an LLM output field. Structured-output
# APIs (Anthropic, OpenAI strict mode) reject open-ended object
# schemas, so the schema asks for a JSON-encoded string; validation
# still yields a dict (or None) and also accepts a native object.
JsonObject = Annotated[
    dict | None,
    pydantic.BeforeValidator(_parse_json_object),
    pydantic.WithJsonSchema({
        'anyOf': [
            {'type': 'string', 'description': 'JSON-encoded object'},
            {'type': 'null'},
        ],
    }),
]


class QueryType(str, enum.Enum):
    """Supported query types the Query Expert can produce."""

    SEARCH = 'search'
    TERMS_AGGREGATION = 'terms_aggregation'
    DATE_HISTOGRAM = 'date_histogram'
    COMPOSITE_AGGREGATION = 'composite_aggregation'
    DISTINCT_COUNT = 'distinct_count'


class FindingStatus(str, enum.Enum):
    """Completeness status for a single sub-question finding.

    ``ANSWERED`` / ``PARTIAL`` / ``UNANSWERED`` describe answers
    to the sub-question. ``NEGATIVE`` and ``INSUFFICIENT_DATA``
    split the cases that older callers lumped into "absence of
    evidence": a NEGATIVE finding is itself an answer (data is
    present, the asserted event did not occur); an
    INSUFFICIENT_DATA finding is a collection gap (the sketch
    lacks the data type, field, or time window needed to answer).
    The distinction is load-bearing for analyst integrity --
    "we looked and it's not there" is not the same claim as
    "we cannot evaluate this from this sketch".
    """

    ANSWERED = 'answered'
    PARTIAL = 'partial'
    UNANSWERED = 'unanswered'
    NEGATIVE = 'negative'
    INSUFFICIENT_DATA = 'insufficient_data'


class HypothesisStance(str, enum.Enum):
    """Which way a finding's evidence points on its hypothesis.

    The basis says what a claim rests on; the stance says whether
    that evidence confirms or refutes the hypothesis. Cited events
    can refute ("no 4688 is attributable to alice"), and absence
    can confirm a hypothesis phrased as a negative.
    """

    SUPPORTS = 'supports'
    REFUTES = 'refutes'
    UNCLEAR = 'unclear'


class EvidenceBasis(str, enum.Enum):
    """What a finding's claim rests on.

    Set by the harness, not taken from the model: ``observed``
    needs at least one cited event that a search in this run
    returned; ``absent_in_covered_source`` needs a coverage check
    showing the relevant source is present over the window. A
    claim that meets neither rule is ``inferred`` (reasoning from
    other findings or aggregates) or ``not_tested`` (nothing could
    be checked).
    """

    OBSERVED = 'observed'
    INFERRED = 'inferred'
    ABSENT_IN_COVERED_SOURCE = 'absent_in_covered_source'
    NOT_TESTED = 'not_tested'


MAX_EVIDENCE_VALUE_LENGTH = 200


class EvidenceLine(pydantic.BaseModel):
    """One cited event: its identity plus one quoted field.

    ``value`` is copied from the event and is untrusted: mark it
    (``untrusted.mark``) before it goes into a prompt.
    """

    collection: str
    event_id: str
    field: str
    value: str
    datetime: str = ''

    @pydantic.field_validator('value', mode='before')
    @classmethod
    def _clip(cls, value: object) -> str:
        text = ' '.join(str(value if value is not None else '').split())
        return text[:MAX_EVIDENCE_VALUE_LENGTH]

    @property
    def ref_key(self) -> tuple[str, str]:
        """``(collection, event_id)`` for ledger lookups."""
        return (self.collection, self.event_id)


class DataGapReason(str, enum.Enum):
    """Structured reason a sub-question was blocked by coverage."""

    MISSING_DATA_TYPE = 'missing_data_type'
    MISSING_FIELD = 'missing_field'
    NO_TEMPORAL_OVERLAP = 'no_temporal_overlap'
    SKETCH_EMPTY = 'sketch_empty'
    UNSPECIFIED = ''


class CompletionReason(str, enum.Enum):
    """Why the assessor marked the investigation complete.

    The reason is load-bearing for the report: an analyst sees
    the difference between "we answered the question" and "we
    stopped because we ran out of budget." Each terminal reason
    corresponds to a distinct stop condition in the loop:

    - ``QUESTION_ANSWERED``: the LLM assessor concluded the
      original question is answered.
    - ``BOUNDED_BY_DATA``: every remaining gap is a known data
      collection blocker; further iterations cannot help.
    - ``CANNOT_ANSWER``: every finding is a NEGATIVE answer
      ("the asserted event did not occur") with no open
      threads. Distinct from BOUNDED_BY_DATA -- here we have
      data and the data says no.
    - ``STAGNATION``: two consecutive iterations produced zero
      new substantive findings; further follow-ups would just
      re-traverse the same evidence space.
    - ``QUERY_BUDGET_EXHAUSTED``: the absolute query cap fired
      before any soft stop. Last-resort circuit breaker.
    - ``USAGE_BUDGET_EXHAUSTED``: the configured token or cost
      cap (``max_total_tokens`` / ``max_cost_usd``) was reached.
    - ``ITERATION_CAP``: the configured ``max_iterations``
      ceiling was reached.
    - ``UNSPECIFIED``: legacy/unset; should not appear on new
      assessments.
    """

    QUESTION_ANSWERED = 'question_answered'
    BOUNDED_BY_DATA = 'bounded_by_data'
    CANNOT_ANSWER = 'cannot_answer'
    STAGNATION = 'stagnation'
    QUERY_BUDGET_EXHAUSTED = 'query_budget_exhausted'
    USAGE_BUDGET_EXHAUSTED = 'usage_budget_exhausted'
    ITERATION_CAP = 'iteration_cap'
    UNSPECIFIED = ''


class EvidenceRef(pydantic.BaseModel):
    """Pointer to original evidence in Timesketch.

    Every finding carries at least one EvidenceRef so an
    analyst can independently reproduce and verify the
    AI's conclusions.
    """

    view_name: str = pydantic.Field(
        description=(
            'Name of the saved search/view created '
            'in Timesketch'
        )
    )
    tag: str = pydantic.Field(
        description=(
            'Tag applied to matching events in '
            'the timeline, searchable via tag:<name>'
        )
    )
    event_count: int = pydantic.Field(
        default=0,
        description=(
            'Number of events matched by the query'
        ),
    )
    query_description: str = pydantic.Field(
        default='',
        description=(
            'Human-readable rationale for the query'
        ),
    )


class EntityRef(pydantic.BaseModel):
    """Canonicalised reference to an actor, host, or artefact.

    A single real-world entity often appears under several
    identifier forms across a sketch: ``jdoe`` vs.
    ``CORP\\jdoe`` vs. ``S-1-5-21-…-1104`` for the same user,
    or ``WEB-01`` vs. ``WEB-01.corp.tld`` vs. ``10.0.1.42``
    for the same host. ``EntityRef`` carries a single
    canonical form plus every alias observed; equality is on
    the ``(entity_type, canonical)`` tuple so downstream
    consumers can merge findings that refer to the same
    underlying entity.

    ``first_finding_index`` records the zero-based finding
    index where the entity was first surfaced. That lets the
    reporter attribute "first seen via Q<n>" without
    re-walking the finding list, and lets the harness
    verify merge-ordering.
    """

    entity_type: str = pydantic.Field(
        description=(
            'Entity class: user, host, ip, process, '
            'email, or domain.'
        ),
    )
    canonical: str = pydantic.Field(
        description=(
            'Canonical form of the entity. For users '
            'this is the short username (no domain '
            'prefix). For hosts prefer the FQDN when '
            'available; otherwise the short name. For '
            'IPs the IPv4 dotted-quad, collapsing '
            'IPv6-mapped forms to their IPv4.'
        ),
    )
    raw: str = pydantic.Field(
        default='',
        description=(
            'The first identifier form observed for '
            'this entity, preserved verbatim for '
            'provenance.'
        ),
    )
    aliases: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Every other identifier form that has '
            'been observed for this entity, in order '
            'of first appearance. Does not include '
            'the canonical form.'
        ),
    )
    first_finding_index: int = pydantic.Field(
        default=-1,
        description=(
            'Zero-based index of the finding that '
            'first surfaced this entity. -1 means the '
            'entity pre-dates the current session or '
            'was supplied externally.'
        ),
    )
    source_view_name: str = pydantic.Field(
        default='',
        description=(
            'Timesketch saved-view name of the query '
            'that first surfaced this entity. Populated '
            'from ``finding.evidence_refs[0].view_name`` '
            'when the entity is extracted, and persisted '
            'to the per-sketch identity map so resumed '
            'investigations preserve provenance.'
        ),
    )

    def __hash__(self) -> int:
        return hash((self.entity_type, self.canonical))

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, EntityRef):
            return NotImplemented
        return (
            self.entity_type == other.entity_type
            and self.canonical == other.canonical
        )

    def all_forms(self) -> list[str]:
        """Return canonical plus aliases in first-seen order."""
        forms: list[str] = [self.canonical]
        for alias in self.aliases:
            if alias and alias not in forms:
                forms.append(alias)
        return forms
