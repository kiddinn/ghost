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
"""Parity tests for YAML-loaded forensic knowledge.

When ``DATA_TYPE_MAP`` and ``TACTIC_TO_ARTEFACTS`` moved from
Python literals into ``data/*.yaml``, these tests pin the
loaded shape so a malformed YAML (or accidental key drop)
fails before reaching the LLM prompts.
"""


from collections import Counter

from ghost_investigator import forensic_knowledge
from ghost_investigator.memory import artifact_store
from ghost_investigator.text_utils import (
    extract_keywords,
)


def _make_library(question, overlap_specs):
    """Build a ``QueryTemplateLibrary`` with controlled overlaps.

    Bypasses YAML loading by pre-populating ``_templates`` and
    ``_keyword_cache`` (``recall`` short-circuits ``_load`` once
    ``_templates`` is non-None). Each ``(name, overlap)`` spec
    yields a template whose cached keyword set is a size-``overlap``
    subset of the question's expanded keywords, so the keyword
    overlap computed by ``recall_with_scores`` equals ``overlap``
    exactly. ``overlap=0`` gives a disjoint keyword set.
    """
    expanded = sorted(
        forensic_knowledge._expand_with_synonyms(
            set(extract_keywords(question))
        )
    )
    assert len(expanded) >= 4, (
        'test question must yield >= 4 keywords'
    )
    lib = forensic_knowledge.QueryTemplateLibrary()
    lib._templates = []
    lib._keyword_cache = {}
    lib._technique_index = {}
    for name, overlap in overlap_specs:
        lib._templates.append(
            forensic_knowledge.QueryTemplate(
                name=name,
                description='',
                native_query='q',
                data_types=(),
                mitre_techniques=(),
                category='',
            )
        )
        lib._keyword_cache[name] = (
            set(expanded[:overlap])
            if overlap
            else {'zzz_disjoint_token'}
        )
    return lib


class TestTemplateSuccessReranking:
    """Step 1: learned success-rate re-ranking of the top-N.

    Verifies the composite ranking nudges proven templates up
    without widening the cap, changing the returned raw overlap,
    or resurrecting non-matching templates. See
    ``plans/forensic_knowledge_expansion_v1.md`` Step 1.
    """

    QUESTION = (
        'windows logon failure brute force authentication '
        'account lockout privilege escalation lateral '
        'movement'
    )

    def test_success_rates_none_orders_by_overlap(self):
        lib = _make_library(
            self.QUESTION,
            [('low', 1), ('high', 3), ('mid', 2)],
        )
        out = lib.recall_with_scores(self.QUESTION)
        assert [t.name for _, t in out] == [
            'high', 'mid', 'low',
        ]

    def test_none_preserves_insertion_order_on_ties(self):
        # Stable sort: equal-overlap templates keep YAML order.
        lib = _make_library(
            self.QUESTION, [('a', 2), ('b', 2)],
        )
        out = lib.recall_with_scores(self.QUESTION)
        assert [t.name for _, t in out] == ['a', 'b']

    def test_returns_raw_int_overlap_not_composite(self):
        lib = _make_library(self.QUESTION, [('a', 2)])
        out = lib.recall_with_scores(
            self.QUESTION, success_rates={'a': 1.0},
        )
        overlap, _tmpl = out[0]
        assert overlap == 2
        assert isinstance(overlap, int)

    def test_success_breaks_tie(self):
        lib = _make_library(
            self.QUESTION, [('a', 2), ('b', 2)],
        )
        out = lib.recall_with_scores(
            self.QUESTION, success_rates={'b': 1.0},
        )
        assert [t.name for _, t in out] == ['b', 'a']

    def test_one_overlap_step_gap_can_flip(self):
        # strong=3 @0% -> 2 ; proven=2 @100% -> 3 ; proven wins.
        lib = _make_library(
            self.QUESTION,
            [('strong_lex', 3), ('proven', 2)],
        )
        out = lib.recall_with_scores(
            self.QUESTION,
            success_rates={
                'strong_lex': 0.0, 'proven': 1.0,
            },
        )
        assert [t.name for _, t in out] == [
            'proven', 'strong_lex',
        ]

    def test_two_overlap_step_gap_cannot_be_overtaken(self):
        # strong=4 @0% -> 3 ; proven=2 @100% -> 3 ; tie ->
        # stable order keeps the stronger lexical match first.
        lib = _make_library(
            self.QUESTION,
            [('strong_lex', 4), ('proven', 2)],
        )
        out = lib.recall_with_scores(
            self.QUESTION,
            success_rates={
                'strong_lex': 0.0, 'proven': 1.0,
            },
        )
        assert out[0][1].name == 'strong_lex'

    def test_zero_overlap_excluded_despite_perfect_rate(self):
        lib = _make_library(
            self.QUESTION, [('match', 2), ('miss', 0)],
        )
        out = lib.recall_with_scores(
            self.QUESTION, success_rates={'miss': 1.0},
        )
        names = [t.name for _, t in out]
        assert 'miss' not in names
        assert 'match' in names

    def test_unknown_template_gets_no_bonus(self):
        # 'b' boosted (1+1=2) ties 'a' (2+0=2); a stays first.
        lib = _make_library(
            self.QUESTION, [('a', 2), ('b', 1)],
        )
        out = lib.recall_with_scores(
            self.QUESTION, success_rates={'b': 1.0},
        )
        assert [t.name for _, t in out] == ['a', 'b']

    def test_cap_holds_with_success_rates(self):
        specs = [('t{0}'.format(i), 2) for i in range(8)]
        lib = _make_library(self.QUESTION, specs)
        rates = {name: 1.0 for name, _ in specs}
        out = lib.recall_with_scores(
            self.QUESTION, success_rates=rates,
        )
        assert (
            len(out)
            == forensic_knowledge._MAX_RECALL_RESULTS
        )


class TestSuccessBonus:
    """Bounds and shape of the learned-success ranking bonus."""

    def test_neutral_rate_is_zero(self):
        assert forensic_knowledge._success_bonus(0.5) == 0.0

    def test_perfect_rate_clamped_to_one(self):
        assert forensic_knowledge._success_bonus(1.0) == 1.0

    def test_zero_rate_clamped_to_minus_one(self):
        assert (
            forensic_knowledge._success_bonus(0.0) == -1.0
        )

    def test_monotonic_within_bounds(self):
        assert (
            forensic_knowledge._success_bonus(0.75)
            > forensic_knowledge._success_bonus(0.6)
            > 0.0
        )


class TestDataTypeMap:
    """Pin shape and key spot-checks of DATA_TYPE_MAP."""

    def test_loaded_as_tuple_of_triples(self):
        m = forensic_knowledge.DATA_TYPE_MAP
        assert isinstance(m, tuple)
        assert all(
            isinstance(entry, tuple) and len(entry) == 3
            for entry in m
        )

    def test_count_threshold(self):
        # ~79 entries today; deliberately loose to allow new
        # plaso parsers to be added without test churn.
        assert len(forensic_knowledge.DATA_TYPE_MAP) >= 60

    def test_known_prefixes_present(self):
        prefixes = {
            entry[0]
            for entry in forensic_knowledge.DATA_TYPE_MAP
        }
        for required in (
            'windows:evtx',
            'windows:sysmon',
            'windows:powershell',
            'linux:audit',
            'syslog',
            'macos:plist',
            'chrome:history',
            'dns:query',
            'fs:stat',
            'android:logcat',
        ):
            assert required in prefixes, (
                'expected prefix not loaded: {0!r}'.format(
                    required,
                )
            )

    def test_categories_in_known_set(self):
        valid = set(forensic_knowledge.FORENSIC_CATEGORIES)
        bad = [
            entry
            for entry in forensic_knowledge.DATA_TYPE_MAP
            if entry[2] not in valid
        ]
        assert not bad, (
            'entries with categories outside '
            'FORENSIC_CATEGORIES: {0!r}'.format(bad)
        )

    def test_descriptions_non_empty(self):
        empty = [
            entry[0]
            for entry in forensic_knowledge.DATA_TYPE_MAP
            if not entry[1].strip()
        ]
        assert not empty, (
            'entries with empty descriptions: '
            '{0!r}'.format(empty)
        )


class TestTacticToArtefacts:
    """Pin shape and key spot-checks of TACTIC_TO_ARTEFACTS."""

    def test_loaded_as_dict_keyed_by_tactic_id(self):
        m = forensic_knowledge.TACTIC_TO_ARTEFACTS
        assert isinstance(m, dict)
        assert all(
            tid.startswith('TA') for tid in m
        )

    def test_canonical_tactics_present(self):
        m = forensic_knowledge.TACTIC_TO_ARTEFACTS
        for required in (
            'TA0001',  # Initial Access
            'TA0002',  # Execution
            'TA0003',  # Persistence
            'TA0006',  # Credential Access
            'TA0008',  # Lateral Movement
            'TA0011',  # Command and Control
            'TA0040',  # Impact
        ):
            assert required in m, (
                'expected tactic id missing: {0!r}'.format(
                    required,
                )
            )

    def test_each_entry_has_required_fields(self):
        required = {
            'name', 'categories', 'artefacts',
            'data_types', 'event_ids',
        }
        for tid, tactic in (
            forensic_knowledge.TACTIC_TO_ARTEFACTS.items()
        ):
            missing = required - set(tactic)
            assert not missing, (
                'tactic {0!r} missing fields: '
                '{1!r}'.format(tid, sorted(missing))
            )

    def test_tactic_artefact_keywords_derived_per_tactic(self):
        kw = forensic_knowledge.TACTIC_ARTEFACT_KEYWORDS
        m = forensic_knowledge.TACTIC_TO_ARTEFACTS
        assert set(kw) == set(m)
        # TA0008 lateral-movement artefacts mention 'rdp'.
        assert 'rdp' in kw['TA0008']

    def test_initial_access_canonical_shape(self):
        ta1 = (
            forensic_knowledge.TACTIC_TO_ARTEFACTS['TA0001']
        )
        assert ta1['name'] == 'Initial Access'
        assert ta1['categories'] == ['initial_access']
        assert any(
            'phishing' in a.lower()
            for a in ta1['artefacts']
        )


class TestBuiltinKnowledge:
    """Pin shape, platform balance, and required fields."""

    REQUIRED_FIELDS = {
        'platform', 'category', 'artifact_name',
        'artifact_type', 'description',
    }

    def test_loaded_as_list_of_dicts(self):
        m = artifact_store._BUILTIN_KNOWLEDGE
        assert isinstance(m, list)
        assert all(isinstance(entry, dict) for entry in m)

    def test_per_platform_count(self):
        # Counts are pinned because the literal that was
        # replaced had exactly these.  Future drop-in entries
        # don't affect this test (only built-ins are counted).
        platforms = Counter(
            e['platform']
            for e in artifact_store._BUILTIN_KNOWLEDGE
        )
        assert platforms['windows'] >= 29
        assert platforms['macos'] >= 19
        assert platforms['linux'] >= 11

    def test_each_entry_has_required_fields(self):
        for entry in artifact_store._BUILTIN_KNOWLEDGE:
            missing = self.REQUIRED_FIELDS - set(entry)
            assert not missing, (
                'entry {0!r} missing fields: '
                '{1!r}'.format(
                    entry.get('artifact_name', '?'),
                    sorted(missing),
                )
            )

    def test_canonical_artifacts_present(self):
        names = {
            e['artifact_name']
            for e in artifact_store._BUILTIN_KNOWLEDGE
        }
        for required in (
            'Windows Prefetch Files',
            'Shimcache AppCompatCache',
            'Process Creation Event 4688',
        ):
            assert required in names, (
                'expected built-in missing: '
                '{0!r}'.format(required)
            )

    def test_drop_in_dir_exists(self):
        # The empty drop-in dir is part of the contract:
        # analysts add YAML files there to layer custom
        # artefacts on top of built-ins.
        assert (
            artifact_store._ARTIFACTS_DROP_IN_DIR.is_dir()
        )
