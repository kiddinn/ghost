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
"""OpenRelik follow-up extraction signature (Phase 8).

Used by ``make_artifact`` immediately after ``SummariseArtifact``:
when a sub-question is a narrow lookup ("what is the Date header of
X.eml?", "which Authenticode signer signed Y.exe?") and the
``SummariseArtifact`` paragraph does not literally quote the value
the question asks about, this signature asks the LLM to author a
single follow-up extraction worker invocation that pulls out the
answer line.

The set of available workers comes from the plugin registry at
:mod:`ghost_investigator.tools.extractors`. Each plugin self-
describes via ``description`` and ``pattern_help``; the
``available_workers`` input string concatenates these per-plugin
descriptions. Adding a new worker (e.g. ``jq``, ``evtxdump``) is one
new module file -- this signature does not need editing.

The extracted stdout is folded back into
``OpenRelikArtifact.llm_summary`` so the existing
``_maybe_append_ambient_artifacts`` hook in the sub-question runner
surfaces it as evidence without raising the 1500-char
``MAX_EVIDENCE_SUMMARY_LENGTH`` cap.

Use ``dspy.Predict`` (not ``ChainOfThought``): the choice is
constrained to a tiny allow-list and the sig docstring carries the
honesty rules. Reasoning here would burn tokens without changing
the answer.
"""

from ghost_investigator.llm_runtime import (
    InputField,
    OutputField,
    PromptSpec,
)


class ExtractFromArtefact(PromptSpec):
    """Decide whether and how to extract one answer line from an artefact.

    Two pieces of evidence flow downstream from this artefact:

      1. ``artifact_summary`` -- the one-paragraph synopsis produced
         by ``SummariseArtifact``. This is what the verifier, the
         reporter, and every subsequent LLM call actually see in
         the evidence_summary field. Treat it as the *only*
         downstream-visible text.
      2. ``artifact_excerpt`` -- raw bytes from the head of the
         file. It is shown to you here to help author a sound
         pattern. It is not shown to downstream consumers: the
         raw bytes stay on disk and never enter another LLM's
         context.

    Your job: decide whether ``artifact_summary`` -- on its own --
    is enough to answer ``sub_question``. If yes, skip. If not,
    pick one of the ``available_workers`` and author a ``pattern``
    whose output will be folded into the artefact summary so
    downstream consumers can read the answer.

    The excerpt containing the answer is no reason to skip: the
    excerpt is discarded, so downstream consumers would never see
    it. Skip only when the summary paragraph itself quotes the
    specific value the question asks for.

    Worked example:
      sub_question = "What is the Date header timezone offset of X.eml?"
      summary       = "An RFC 822 email from alerts@bank to jimmy;
                       brief text and HTML parts; routing headers
                       intact."
      excerpt       = "Date: Sun, 16 Feb 2014 12:55:09 -0500\\n..."
      DECISION: should_extract=True. The summary mentions "headers"
                generally but does not quote the -0500 offset. The
                downstream report has nothing to cite without
                extraction.

    Rules:
      - Only set ``should_extract=True`` when the sub-question asks
        for a specific named field, timestamp, address, identifier,
        or short literal value and that value is not already
        verbatim in ``artifact_summary``.
      - When in doubt, extract. A redundant call wastes ~50 tokens;
        a skipped extraction means the downstream report cannot
        cite the answer.
      - ``worker_name`` is one of the workers listed in
        ``available_workers``; any other name cannot run. Each
        worker line carries a ``pattern:`` hint describing what
        kind of value goes in ``pattern`` for that worker (regex,
        dotted path, XPath, substring, ...). Follow that hint.
      - When ``should_extract=False``: ``worker_name``, ``pattern``,
        and ``case_insensitive`` are empty/false.
        ``rationale`` must name the literal phrase or value from
        ``artifact_summary`` that answers the question.
      - ``rationale`` is one sentence, plain English, no Markdown.
        No multi-paragraph reasoning, no kill-chain narrative.
      - On retry calls (``previous_attempt`` non-empty): study what
        the previous worker / pattern was and why it returned no
        matches. Do not repeat the same ``worker`` + ``pattern``
        combination. Try a different anchor, a different worker,
        or a broader regex. If you cannot author a meaningfully
        different attempt, set ``should_extract=False`` and
        explain in ``rationale``.
    """

    sub_question: str = InputField(
        desc=(
            'The narrow forensic sub-question this artefact was '
            'gathered to answer. The extraction must target the '
            'SPECIFIC field the question asks about, not the value.'
        ),
    )
    artifact_summary: str = InputField(
        desc=(
            'THE downstream-visible text -- the one-paragraph '
            '``SummariseArtifact`` synopsis attached to this '
            'artefact. This IS the evidence the verifier and '
            'reporter will see. Decide ``should_extract`` solely '
            'on whether this summary paragraph itself quotes the '
            'specific value the sub_question asks for. If the '
            'summary describes the artefact but does not contain '
            'the literal answer, set ``should_extract=True``.'
        ),
    )
    artifact_excerpt: str = InputField(
        desc=(
            'Raw head-of-file bytes shown to you only, to help '
            'author a sound pattern. It is not visible '
            'downstream -- it stays on disk. Do not base '
            '``should_extract=False`` on the fact that the excerpt '
            'contains the answer; the excerpt is discarded after '
            'this call. Use it to confirm your pattern would '
            'actually match.'
        ),
    )
    available_workers: str = InputField(
        desc=(
            'Newline-separated list of registered extraction '
            'workers, one per line in the format '
            '``name: description | pattern: <syntax hint>``. The '
            '``worker_name`` you choose is one of these '
            'names, and ``pattern`` must match the syntax the hint '
            'describes.'
        ),
    )
    domain_hints: str = InputField(
        desc=(
            'Optional artefact-type-specific hints. Empty when no '
            'profile matched. When non-empty, these lines carry '
            'curated knowledge about where answers live inside '
            'this kind of artefact (e.g. "for email files, '
            'timezones are on Date:/Received: headers"). Use to '
            'pick the right pattern.'
        ),
    )
    previous_attempt: str = InputField(
        desc=(
            'Empty string on the first extraction call. On retry, '
            'a one-line summary of the previous attempt that '
            'returned no matches: '
            '"worker=<name> pattern=<pat> result=empty". Choose '
            'a meaningfully different worker / pattern on the '
            'retry, since repeating it returns nothing again.'
        ),
    )

    should_extract: bool = OutputField(
        desc=(
            'True when a targeted follow-up extraction will '
            'surface an answer line that the summary alone does '
            'not. False when the summary itself already quotes '
            'the literal answer, or when the sub-question is not '
            'a literal field lookup.'
        ),
    )
    worker_name: str = OutputField(
        desc=(
            'The extraction worker to run: one of the '
            'names listed in ``available_workers``. Empty string '
            'when ``should_extract`` is False.'
        ),
    )
    pattern: str = OutputField(
        desc=(
            'Worker-specific pattern. The expected syntax is '
            'shown in the chosen worker''s ``pattern:`` line in '
            '``available_workers`` (regex for grep, dotted path '
            'for json, XPath for xml, substring for strings). '
            'Empty string when ``should_extract`` is False.'
        ),
    )
    case_insensitive: bool = OutputField(
        desc=(
            'Honoured by workers that support case-insensitive '
            'matching (grep, strings). Other workers (json, xml) '
            'ignore this flag. Defaults to False.'
        ),
    )
    rationale: str = OutputField(
        desc=(
            'One sentence explaining the decision -- either why '
            'the chosen pattern will surface the answer, or why '
            'no extraction is needed. For an analyst skim, not '
            'the final report.'
        ),
    )
