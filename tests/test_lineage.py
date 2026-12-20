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
"""Tests for follow-up lineage (Step 6g)."""

from types import SimpleNamespace

from ghost_investigator import lineage
from ghost_investigator.agents import reporter
from ghost_investigator.sigs.common_models import EntityRef
from ghost_investigator.sigs.decomposition import (
    QuestionIntent,
    SubQuestion,
)


def _sq(question, intent='execution', entities=(), derived_from=()):
    return SubQuestion(
        question=question, hypothesis='h.', data_requirements='d',
        priority=2, intent=intent, entities=list(entities),
        derived_from=list(derived_from),
    )


def _finding(fid, derived_from=(), question='q'):
    return SimpleNamespace(
        finding_id=fid, derived_from=list(derived_from),
        sub_question=question,
    )


class TestSubQuestion:

    def test_defaults_and_unknown_intent(self):
        sq = SubQuestion(
            question='q', hypothesis='h.', data_requirements='d',
            priority=1,
        )
        assert sq.intent == QuestionIntent.OTHER
        assert not sq.entities and not sq.derived_from
        assert _sq('q', intent='Lateral_Movement').intent == (
            QuestionIntent.LATERAL_MOVEMENT)
        assert _sq('q', intent='made up').intent == QuestionIntent.OTHER


class TestDedup:

    def test_same_intent_and_entities_dropped(self):
        prior = [_sq('What did deploy run?', entities=['user=deploy'])]
        kept, unkeyed = lineage.dedup_by_lineage(
            [
                _sq('Commands by Deploy after login?',
                    entities=['User=Deploy']),
                _sq('Did deploy log in?', intent='authentication',
                    entities=['user=deploy']),
                _sq('Any cron jobs?'),
            ],
            prior,
        )
        assert [q.question for q in kept] == ['Did deploy log in?']
        assert [q.question for q in unkeyed] == ['Any cron jobs?']

    def test_aliases_resolve_to_canonical(self):
        known = [EntityRef(
            entity_type='user', canonical='jdoe',
            aliases=['CORP\\jdoe', 'S-1-5-21-1104'],
        )]
        prior = [_sq('a', entities=['user=jdoe'])]
        kept, _ = lineage.dedup_by_lineage(
            [_sq('b', entities=['user=S-1-5-21-1104'])], prior, known,
        )
        assert kept == []

    def test_duplicates_within_batch(self):
        kept, _ = lineage.dedup_by_lineage(
            [_sq('a', entities=['ip=1.2.3.4']),
             _sq('b', entities=['ip=1.2.3.4'])],
            [],
        )
        assert [q.question for q in kept] == ['a']


class TestChains:

    def test_chain_root_first(self):
        findings = [
            _finding('F1'), _finding('F2', ['F1']), _finding('F3', ['F2']),
            _finding('F4'), _finding('F5', ['F1', 'F9']),
        ]
        assert lineage.chains(findings) == [
            ['F1', 'F2', 'F3'], ['F1', 'F5'],
        ]

    def test_cycle_terminates(self):
        findings = [_finding('F1', ['F2']), _finding('F2', ['F1'])]
        assert lineage.chains(findings) == []

    def test_report_renders_chain(self):
        lines = reporter._render_chains([
            _finding('F2', question='Did deploy log in?'),
            _finding('F5', ['F2'], question='What did deploy run?'),
        ])
        assert lines[0] == '### Finding chains'
        assert '**F2** Did deploy log in? → **F5** What did deploy run?' in (
            lines[2])
