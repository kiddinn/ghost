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
"""Decomposition domain — sub-question planning, follow-up generation, HITL.

Owns the data classes and DSPy signatures the investigator agent uses
to break a forensic question into actionable sub-questions and to
decide when to pause for analyst input.
"""

import enum

import dspy
import pydantic


class QuestionIntent(str, enum.Enum):
    """What kind of activity a sub-question looks for (6g lineage)."""

    AUTHENTICATION = 'authentication'
    EXECUTION = 'execution'
    PERSISTENCE = 'persistence'
    PRIVILEGE_ESCALATION = 'privilege_escalation'
    LATERAL_MOVEMENT = 'lateral_movement'
    DEFENSE_EVASION = 'defense_evasion'
    FILE_ACTIVITY = 'file_activity'
    NETWORK = 'network'
    EXFILTRATION = 'exfiltration'
    DISCOVERY = 'discovery'
    OTHER = 'other'


class SubQuestion(pydantic.BaseModel):
    """A single decomposed sub-question."""

    question: str = pydantic.Field(
        description='Specific, answerable forensic sub-question'
    )
    hypothesis: str = pydantic.Field(
        description=(
            'Single declarative, falsifiable statement this '
            'sub-question is designed to test. Example: '
            '"User svc-backup authenticated to HOST-A via RDP '
            'within the incident window." The investigation '
            'drives toward proving or disproving the hypothesis. '
            'Must be non-empty.'
        ),
    )
    data_requirements: str = pydantic.Field(
        description=(
            'What data or fields would be needed to '
            'answer this question'
        )
    )
    priority: int = pydantic.Field(
        description=(
            'Execution priority: 1 = highest, 5 = lowest'
        ),
        ge=1,
        le=5,
    )
    suggested_query_type: str = pydantic.Field(
        default='search',
        description=(
            'Hint to the Query Expert about the best '
            'query approach. '
            'Use "search" when the answer requires '
            'retrieving specific events '
            '(who did X, what happened at time T, show '
            'me events where ...). '
            'Use "terms_aggregation" when the answer is '
            'a count, distribution, '
            'or top-N (how many events match X, most '
            'common process names, '
            'top source IPs, which users logged in). '
            'Use "date_histogram" when the answer is '
            'activity over time '
            '(hourly login counts, daily event volume, '
            'timeline of alerts). '
            'Use "composite_aggregation" for multi-field '
            'breakdowns '
            '(events per user per host, logins by source '
            'IP and account). '
            'Use "distinct_count" when the answer is how '
            'many different values a field has (how many '
            'distinct users, hosts or source IPs). '
            'Questions that ask how many, a count or a '
            'total need an aggregation type: a "search" '
            'returns a capped sample, so its row count is '
            'not a total.'
        ),
    )

    intent: QuestionIntent = pydantic.Field(
        default=QuestionIntent.OTHER,
        description=(
            'Activity class the question looks for: '
            'authentication, execution, persistence, '
            'privilege_escalation, lateral_movement, '
            'defense_evasion, file_activity, network, '
            'exfiltration, discovery or other.'
        ),
    )
    entities: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'Entities the question pivots on, as "<type>=<value>" '
            'copied from entities_discovered (e.g. "user=deploy"). '
            'Empty when it targets no specific entity.'
        ),
    )
    derived_from: list[str] = pydantic.Field(
        default_factory=list,
        description=(
            'finding_id values (F1, F2, ...) of the findings '
            'that led to this question. Empty for the first plan.'
        ),
    )

    @pydantic.field_validator('intent', mode='before')
    @classmethod
    def _known_intent(cls, value: object) -> object:
        """Map an unknown intent label to OTHER instead of failing."""
        text = str(getattr(value, 'value', value) or '').strip().lower()
        known = {intent.value for intent in QuestionIntent}
        return text if text in known else QuestionIntent.OTHER

    @pydantic.field_validator('hypothesis')
    @classmethod
    def _hypothesis_non_empty(cls, value: str) -> str:
        if not value or not value.strip():
            raise ValueError(
                'SubQuestion.hypothesis must be a non-empty '
                'declarative statement that the sub-question '
                'is designed to test.',
            )
        return value


class InvestigationPlan(pydantic.BaseModel):
    """Decomposed investigation plan."""

    sub_questions: list[SubQuestion]
    reasoning: str = pydantic.Field(
        description=(
            'Why this decomposition covers the original '
            'question'
        )
    )


class DecomposeQuestion(dspy.Signature):
    """Break down a forensic question into sub-questions.

    Decompose into specific, independently answerable
    sub-questions that can each be addressed by a
    targeted query on the sketch. Base the decomposition on
    the available data. When previous_findings_summary is
    non-empty, avoid re-asking questions that were already
    answered and focus on what remains unknown.

    When tactic_checklist is non-empty, use it to ensure
    sub-questions cover each relevant MITRE ATT&CK tactic
    in kill-chain order. Each checklist item names
    artefacts and event IDs — generate a sub-question for
    each item where the schema has supporting data.

    Only generate sub-questions that the data described in
    schema_description can answer: a question about data
    types or fields that are not present costs a full
    investigation turn and returns nothing. If the
    available data is insufficient to answer the main
    question, generate fewer sub-questions and note the
    limitation in the reasoning field.

    For each sub-question set suggested_query_type
    carefully:
    - Questions about specific events, actors, or
      actions -> "search"
    - Questions about distributions, counts, or
      top-N -> "terms_aggregation"
    - Questions about activity patterns over
      time -> "date_histogram"
    - Questions comparing multiple dimensions at
      once -> "composite_aggregation"
    - Questions about how many different values
      exist -> "distinct_count"
    Prefer aggregations when the answer is a summary;
    prefer search when individual event details are
    needed.

    HYPOTHESIS REQUIREMENT (per-sub-question hypothesis
    refactor): for EVERY sub-question, populate the
    ``hypothesis`` field with a single declarative,
    falsifiable statement that the sub-question is
    designed to test. The investigation will drive toward
    proving or disproving that hypothesis. Rules:

    - Exactly ONE claim per hypothesis. No "and", no
      "or", no compound statements.
    - State it as a positive assertion of fact, not a
      question and not hedged. The query the sub-question
      runs should produce evidence that either confirms
      or contradicts the assertion.
    - Reference concrete entities, time windows, or
      artefacts when known (e.g. user names, host names,
      data type prefixes from the schema). Generic
      placeholders are acceptable only when no concrete
      entity is yet known.
    - Never leave ``hypothesis`` empty.

    Good: "User svc-backup authenticated to HOST-A via
    RDP within the incident window."
    Good: "Sysmon process_creation events show
    powershell.exe spawning rundll32.exe in the 24h
    before alerting."
    Bad: "Did the attacker use RDP?" (a question, not a
    statement).
    Bad: "RDP and SMB were both used for lateral
    movement." (compound).
    Bad: "Something suspicious happened with auth."
    (vague, not falsifiable).
    """

    question: str = dspy.InputField(
        desc=(
            'The main forensic investigation question'
        )
    )
    schema_description: str = dspy.InputField(
        desc=(
            'Plain-text description of available data, '
            'fields, and time range'
        )
    )
    max_sub_questions: int = dspy.InputField(
        desc=(
            'Upper bound on the number of sub-questions '
            'to generate'
        )
    )
    previous_findings_summary: str = dspy.InputField(
        desc=(
            'Summary of findings from a prior '
            'investigation session for context. '
            'Empty string when starting a fresh '
            'investigation.'
        )
    )
    analyst_guidance: str = dspy.InputField(
        desc=(
            'Plain-text summary of any directives the '
            'analyst gave during prior HITL prompts in '
            'this investigation. When non-empty, treat '
            'these as hard constraints that override '
            'default decomposition: narrow scope, drop '
            'sub-questions outside the analyst-stated '
            'focus, and reorder sub-questions to match '
            'the analyst-stated priorities. Empty '
            'string when no analyst input has been '
            'received.'
        )
    )
    tactic_checklist: str = dspy.InputField(
        desc=(
            'MITRE ATT&CK tactic evidence checklist. '
            'For each tactic, lists artefacts and event '
            'IDs to investigate. Generate sub-questions '
            'that cover each item where the schema '
            'supports it, in kill-chain order. '
            'Empty string when no classification was '
            'performed.'
        )
    )
    investigation_playbook: str = dspy.InputField(
        desc=(
            'Structured investigation playbook matched '
            'to this question type (ransomware, BEC, '
            'malware, etc). Lists prioritised checklist '
            'steps from domain experts. Generate '
            'sub-questions that cover these steps where '
            'the schema supports it. Empty string when '
            'no playbook matches.'
        )
    )
    multi_platform_hint: str = dspy.InputField(
        desc=(
            'Comma-separated list of platforms detected '
            'in the sketch data (e.g. "windows, linux"). '
            'When multiple platforms are present, ensure '
            'sub-questions cover relevant artefacts for '
            'each platform and consider cross-platform '
            'attack paths (e.g. Linux web server '
            'compromise leading to Windows DC access). '
            'Empty string when only one platform is '
            'detected.'
        )
    )
    scope_hint: str = dspy.InputField(
        desc=(
            'Optional caller-supplied guidance for how '
            'broadly to decompose. When non-empty, treat '
            'as a soft constraint on top of '
            'max_sub_questions -- e.g. "this is a narrow '
            'factual lookup against one named artefact; '
            'produce at most 2 sub-questions, prioritise '
            'the one that retrieves the artefact (the '
            'investigation pipeline supports OpenRelik '
            'mid-iteration)". Empty string when no '
            'narrowing applies; the full kill-chain '
            'decomposition is appropriate.'
        )
    )
    learned_context: str = dspy.InputField(
        desc=(
            'Cross-case learning recalled from past '
            'investigations with overlapping MITRE tactics: '
            'sub-question patterns that previously resolved '
            'well, key findings from similar incidents, and '
            'data sources that proved effective per tactic. '
            'Treat as soft prior guidance only -- a useful '
            'starting point biased by history, not a '
            'constraint. Still gate every sub-question on '
            'what schema_description actually supports, and '
            'prefer current-case signals (analyst_guidance, '
            'tactic_checklist) when they conflict. Empty '
            'string when no similar past cases were found.'
        )
    )
    case_anchors: str = dspy.InputField(
        desc=(
            'Analyst tasking for THIS case: the triggering '
            'incident/alert, known-relevant time window(s), and '
            'known indicators (accounts, hosts, IPs, hashes, '
            'filenames, domains, processes). When non-empty, '
            'anchor the decomposition on these -- generate '
            'sub-questions that expand outward from the named '
            'indicators and focus on the stated time window -- '
            'in ADDITION to covering the kill chain. These are '
            'the leads the investigation starts from. Empty '
            'string when no case context was provided.'
        )
    )
    investigation_plan: InvestigationPlan = (
        dspy.OutputField()
    )


class GenerateFollowup(dspy.Signature):
    """Generate strategic follow-up sub-questions.

    Generate targeted follow-up sub-questions to fill
    specific gaps in an ongoing forensic investigation.
    Only address the listed missing aspects.

    Discovered entities are usually the best leads. When a
    pivot on one would test an open hypothesis, prefer one
    of these:

    - **Temporal pivot** — "what did <entity> do in the
      30 minutes after the finding?"
    - **Causal pivot** — "what did <entity> enable next?"
      (e.g. dumped credentials -> subsequent
      authentications)
    - **Blast-radius pivot** — "what other systems /
      users did <entity> touch?"

    When ``active_hypotheses`` is non-empty, each
    generated follow-up should either gather evidence
    for an ``open`` hypothesis or fill in data missing
    for an ``inconclusive`` one. Do not generate follow-
    ups for hypotheses already ``proved`` or ``disproved``
    unless no open or inconclusive hypotheses remain.

    Entity pivots are how an investigation expands from
    a hit to its blast radius -- treat them as
    first-class follow-ups, not afterthoughts.

    For each follow-up, set derived_from to the finding_id
    values of the findings that prompted it, entities to the
    entities it pivots on, and intent to the activity class
    it looks for. A follow-up with the same intent and the
    same entities as a question already asked is dropped.
    """

    original_question: str = dspy.InputField(
        desc=(
            'The original forensic investigation '
            'question'
        )
    )
    missing_aspects: str = dspy.InputField(
        desc=(
            'JSON list of investigation aspects not '
            'yet answered'
        )
    )
    schema_description: str = dspy.InputField(
        desc='Plain-text description of available data'
    )
    prior_questions: str = dspy.InputField(
        desc=(
            'JSON list of sub-question texts already '
            'investigated. Avoid generating semantically '
            'equivalent questions.'
        )
    )
    entities_discovered: str = dspy.InputField(
        desc=(
            'Plain-text list of concrete entities '
            'observed so far in this investigation, '
            'one per line, formatted as '
            '"<type>=<value>" (e.g. "user=ADMIN", '
            '"host=WIN-PC01", "ip=10.0.0.5", '
            '"process=mimikatz.exe"). Pivot on these '
            'when it would test an open hypothesis.'
        )
    )
    current_findings: str = dspy.InputField(
        desc=(
            'JSON list of findings from the current '
            'iteration with sub_question, status, '
            'confidence, and evidence_summary. Use '
            'concrete details from these findings '
            '(timestamps, tool names, user accounts) '
            'to generate specific follow-ups rather '
            'than generic ones. Empty when no findings '
            'exist yet.'
        )
    )
    active_hypotheses: str = dspy.InputField(
        desc=(
            'JSON list of current per-sub-question '
            'hypotheses with their outcome '
            '(open/proved/disproved/inconclusive) and '
            'confidence. Each follow-up should gather '
            'evidence for an open hypothesis or fill the '
            'data gap behind an inconclusive one. Empty '
            'string when no hypotheses are tracked.'
        )
    )
    analyst_guidance: str = dspy.InputField(
        desc=(
            'Plain-text summary of any directives the '
            'analyst gave during prior HITL prompts. '
            'When non-empty, follow the analyst-stated '
            'priorities and leave out areas the analyst '
            'said to skip; the analyst owns the case. '
            'Empty string when no analyst input has '
            'been received.'
        )
    )
    max_questions: int = dspy.InputField(
        desc=(
            'Maximum number of follow-up sub-questions '
            'to generate'
        )
    )
    followup_questions: list[SubQuestion] = (
        dspy.OutputField()
    )


class ShouldAskHuman(dspy.Signature):
    """Decide whether the investigation should pause for analyst input.

    Used at three decision points: after question
    decomposition (clarification), after a high-confidence
    finding that introduces unexpected entities (pivot
    decision), and before generating follow-ups when the
    iteration budget is tight (priority decision).

    Only request analyst input when it would meaningfully
    change the investigation path.  When the situation is
    unambiguous and the next step is obvious, set
    ``should_ask`` to False -- pestering the analyst with
    unnecessary prompts is worse than proceeding
    autonomously.
    """

    decision_point: str = dspy.InputField(
        desc=(
            'One of "post_decomposition", '
            '"post_finding", or "pre_followup". '
            'Identifies the kind of decision being made.'
        )
    )
    situation: str = dspy.InputField(
        desc=(
            'Plain-text description of the current '
            'state, including any relevant findings, '
            'discovered entities, candidate next '
            'actions, and remaining iteration budget.'
        )
    )
    should_ask: bool = dspy.OutputField(
        desc=(
            'True only when analyst input would '
            'meaningfully change the investigation '
            'path. False when the next step is obvious.'
        )
    )
    question_for_analyst: str = dspy.OutputField(
        desc=(
            'Concise question to put to the analyst '
            '(empty when should_ask is False).'
        )
    )
    options: list[str] = dspy.OutputField(
        desc=(
            'Optional list of explicit choices for the '
            'analyst, or empty for free-text. Prefer '
            'options when the decision is between '
            'concrete alternatives.'
        )
    )


class ClassifyToAttack(dspy.Signature):
    """Map a forensic question to MITRE ATT&CK tactics.

    Given a forensic investigation question, identify which
    MITRE ATT&CK tactics (TA0001–TA0011) are most relevant.
    Return tactic IDs in kill-chain order. Include a tactic
    only when the question directly or implicitly concerns
    activity in that phase.

    Examples:
      "Was there lateral movement?" → [TA0008]
      "Investigate the breach" → [TA0001, TA0002, TA0003,
        TA0004, TA0005, TA0006, TA0007, TA0008, TA0009,
        TA0011, TA0010]
      "Were credentials dumped?" → [TA0006]
      "What persistence mechanisms exist?" → [TA0003]
    """

    question: str = dspy.InputField(
        desc=(
            'The forensic investigation question to '
            'classify'
        )
    )
    tactic_ids: list[str] = dspy.OutputField(
        desc=(
            'MITRE ATT&CK tactic IDs in kill-chain '
            'order (e.g. ["TA0001", "TA0008"]). '
            'Only include tactics the question '
            'explicitly or implicitly concerns.'
        )
    )
