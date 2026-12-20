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
"""SketchMutator: free-form sketch state mutations.

Owns sketch operations the investigator drives but that are
*not* the per-evidence tag/view persistence flow:

  - ``label_events`` — analyst-driven free-form labels (used by
    ``ActionAgent``).
  - ``save_story`` / ``_populate_story_blocks`` — final report
    rendered as a Timesketch Story with inline saved-search
    blocks.
  - ``save_attribute`` — sketch attribute writes.

Composes ``TimesketchClient`` for the sketch handle and
``EvidencePersister`` so the story builder can attach
saved-search blocks under each finding via
``EvidencePersister.get_saved_view``.
"""

import logging

from ghost_investigator import untrusted
from ghost_investigator.sigs.assessment import (
    HypothesisOutcome,
)
from ghost_investigator.backends.opensearch.ts.client import TimesketchClient
from ghost_investigator.backends.opensearch.ts.evidence import (
    EvidencePersister,
)

logger = logging.getLogger(
    'ghost_investigator.backends.opensearch.ts.mutator'
)


class SketchMutator:
    """Free-form sketch state mutations: labels, stories, attributes."""

    def __init__(
        self,
        client: TimesketchClient,
        evidence_persister: EvidencePersister,
    ):
        """Initialise with shared client + persister.

        Args:
            client (TimesketchClient): Sketch handle.
            evidence_persister (EvidencePersister): Source of
                saved-search instances for the story builder.
        """
        self._client = client
        self._evidence = evidence_persister

    def label_events(
        self, events: list[dict], label: str,
    ) -> None:
        """Apply a label to events via the annotation API.

        For investigation-generated evidence the persister
        applies the searchable ``tag`` field instead via
        ``EvidencePersister``; this label-only path is used by
        ``ActionAgent`` for analyst-driven annotations.
        """
        sketch = self._client.sketch
        self._evidence._batch_annotate(
            events,
            lambda batch: sketch.label_events(
                events=batch, label_name=label
            ),
            'label {0!r}'.format(label),
        )

    def remove_label_from_events(
        self, events: list[dict], label: str,
    ) -> None:
        """Remove a label from events via the annotation API.

        Used by ``ActionAgent`` for analyst-driven label
        removal.
        """
        sketch = self._client.sketch
        self._evidence._batch_annotate(
            events,
            lambda batch: sketch.label_events(
                events=batch,
                label_name=label,
                remove=True,
            ),
            'unlabel {0!r}'.format(label),
        )

    def save_view(
        self,
        name: str,
        query_spec,
        search=None,
    ) -> str:
        """Save a search as a named view.

        Delegates to ``EvidencePersister.save_view`` since the
        underlying view-save logic is shared with the evidence
        flow's tag-scoped view persistence.
        """
        return self._evidence.save_view(
            name, query_spec, search,
        )

    def save_story(
        self, title: str, result: object
    ) -> None:
        """Create a Timesketch Story with the investigation report.

        Builds a structured story with separate text blocks and
        inline saved searches so the report is navigable inside
        the Timesketch UI. Each finding gets its own text block
        followed by any saved-search views associated with that
        finding.

        Falls back to a single text block if the story API does
        not support saved-search blocks on the running Timesketch
        version.

        Args:
            title (str): Story title.
            result (object): Completed InvestigationResult with
                findings and report.
        """
        if not self._client._save_artifacts:
            return
        try:
            story = self._client.sketch.create_story(title)
            self._populate_story_blocks(story, result)
            logger.info(
                'Investigation story saved: %r', title
            )
        except (
            ValueError,
            RuntimeError,
            AttributeError,
        ) as exception:
            logger.error(
                'Failed to save investigation story:'
                ' %s',
                exception,
            )

    def save_attribute(
        self, name: str, value: str
    ) -> None:
        """Save a string attribute to the sketch.

        Args:
            name (str): Attribute name.
            value (str): String value to store.
        """
        try:
            self._client.sketch.add_attribute(
                name=name, value=value
            )
        except (
            ValueError,
            RuntimeError,
            AttributeError,
        ) as exception:
            logger.warning(
                'Failed to save sketch attribute'
                ' %r: %s',
                name,
                exception,
            )

    def _populate_story_blocks(
        self, story: object, result: object
    ) -> None:
        """Write the three-section report into a Timesketch Story.

        Mirrors the deterministic Markdown body produced by
        :func:`reporter.render_three_section_markdown`:

            ## Overview
            ## Investigation
            ## Details (with inline saved-search blocks)

        Optional trailing sections (Recommendations, Unanswered
        Aspects, Analyst Guidance, Investigation Summary) carry
        information that doesn't fit naturally inside the three
        canonical sections; they're appended after Details when
        the underlying data is present.

        Args:
            story (object): Timesketch Story object returned
                by ``sketch.create_story()``.
            result (object): Completed ``InvestigationResult``.
        """
        hypotheses = list(
            getattr(result, 'hypotheses', None) or [],
        )
        overall_confidence = result.report.confidence

        # ── Overview ─────────────────────────────────
        overview_lines = ['## Overview', '']
        overview_lines.append(
            '**Question:** {0}'.format(
                getattr(result, 'question', '').strip()
                or '(no question recorded)',
            ),
        )
        overview_lines.append('')
        if result.report.executive_summary.strip():
            overview_lines.append(
                result.report.executive_summary.strip(),
            )
            overview_lines.append('')
        overview_lines.append(
            '**Overall confidence:** {0:.0%}'.format(
                overall_confidence,
            ),
        )
        story.add_text('\n'.join(overview_lines))

        # ── Investigation ────────────────────────────
        story.add_text('## Investigation')
        if not hypotheses:
            story.add_text(
                '_No hypotheses were tracked for this '
                'investigation._',
            )
        for idx, hyp in enumerate(hypotheses, start=1):
            sub_q = self._sub_question_for(hyp, result.findings)
            outcome_label = hyp.outcome.value.upper()
            block_lines = [
                '### Q{0}: {1}'.format(
                    idx,
                    sub_q
                    or '(sub-question text missing)',
                ),
                '',
                '- **Hypothesis:** {0}'.format(
                    hyp.statement.strip(),
                ),
                '- **Outcome:** {0} (confidence {1:.0%})'.format(
                    outcome_label, hyp.confidence,
                ),
            ]
            if hyp.rationale.strip():
                block_lines.append(
                    '- **Rationale:** {0}'.format(
                        hyp.rationale.strip(),
                    ),
                )
            story.add_text('\n'.join(block_lines))

        # ── Details ──────────────────────────────────
        story.add_text('## Details')
        rendered_idxs: set[int] = set()
        for idx, hyp in enumerate(hypotheses, start=1):
            finding_idx = hyp.evidence_finding_idx
            if (
                finding_idx is None
                or not (
                    0 <= finding_idx < len(result.findings)
                )
            ):
                story.add_text(
                    '### Q{0}: (no finding recorded)'.format(
                        idx,
                    ),
                )
                continue
            rendered_idxs.add(finding_idx)
            self._add_finding_block(
                story, idx, result.findings[finding_idx],
            )

        # Findings that no hypothesis pointed at — render so no
        # evidence is silently dropped.
        leftover = [
            (i, f)
            for i, f in enumerate(result.findings)
            if i not in rendered_idxs
        ]
        if leftover:
            offset_start = len(hypotheses) + 1
            for offset, (_, finding) in enumerate(
                leftover, start=offset_start,
            ):
                self._add_finding_block(
                    story, offset, finding,
                )

        # ── Trailing optional sections ───────────────
        if result.report.recommendations:
            rec_lines = ['## Recommendations', '']
            for rec in result.report.recommendations:
                rec_lines.append('- {0:s}'.format(rec))
            story.add_text('\n'.join(rec_lines))

        if result.report.unanswered_aspects:
            gap_lines = ['## Unanswered Aspects', '']
            for aspect in (
                result.report.unanswered_aspects
            ):
                gap_lines.append('- {0:s}'.format(aspect))
            story.add_text('\n'.join(gap_lines))

        guidance = getattr(
            result, 'analyst_guidance', None,
        )
        if guidance:
            guidance_lines = [
                '## Analyst Guidance (applied)', '',
            ]
            for entry in guidance:
                guidance_lines.append(
                    '**{0:s}:** {1:s}'.format(
                        entry.get(
                            'decision_point', 'prompt',
                        ),
                        entry.get('question', ''),
                    ),
                )
                response = (
                    entry.get('response')
                    or '(no response)'
                )
                guidance_lines.append(
                    '> {0:s}'.format(response),
                )
                guidance_lines.append('')
            story.add_text('\n'.join(guidance_lines))

        if result.assessment:
            summary_lines = [
                '## Investigation Summary', '',
                '- **Complete**: {0:s}'.format(
                    str(result.assessment.is_complete),
                ),
                '- **Confidence**: {0:.0%}'.format(
                    overall_confidence,
                ),
                '- **Iterations**: {0:d}'.format(
                    result.iterations_used,
                ),
                '- **Sub-questions**: {0:d}'.format(
                    len(result.findings),
                ),
                '',
                '*{0:s}*'.format(
                    result.assessment.conclusion,
                ),
            ]
            story.add_text('\n'.join(summary_lines))

    def _sub_question_for(
        self, hyp: object, findings: list,
    ) -> str:
        idx = hyp.evidence_finding_idx
        if idx is None:
            return ''
        if 0 <= idx < len(findings):
            return findings[idx].sub_question
        return ''

    def _add_finding_block(
        self, story: object, qnum: int, finding: object,
    ) -> None:
        block_lines = [
            '### Q{0}: {1}'.format(
                qnum, finding.sub_question.strip(),
            ),
            '',
            '- **Status:** {0} (confidence {1:.0%})'.format(
                finding.status.value, finding.confidence,
            ),
        ]
        summary = untrusted.unmark(
            finding.evidence_summary,
        ).strip()[:800]
        if summary:
            block_lines.append('')
            block_lines.append(summary)
        if finding.confidence_explanation:
            block_lines.append(
                '- _{0}_'.format(
                    finding.confidence_explanation.strip(),
                ),
            )
        if finding.data_gap_notes:
            block_lines.append(
                '- **Data gaps:** {0}'.format(
                    finding.data_gap_notes.strip(),
                ),
            )
        if finding.tampering_risk is not None:
            risk = finding.tampering_risk
            block_lines.append(
                '- **Tampering caveat:** {0} — {1}'.format(
                    risk.kind.value,
                    risk.evidence_summary,
                ),
            )
        story.add_text('\n'.join(block_lines))

        for ref in finding.evidence_refs:
            if ref.event_count <= 0:
                continue
            saved_search = self._evidence.get_saved_view(
                ref.view_name,
            )
            if saved_search is None:
                continue
            try:
                story.add_saved_search(saved_search)
            except (
                AttributeError, TypeError, ValueError,
            ) as exception:
                logger.debug(
                    'add_saved_search not supported, '
                    'skipping: %s', exception,
                )
