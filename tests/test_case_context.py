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
"""Tests for the case-intake model + seeding (Step 4a)."""

import pydantic
import pytest

from ghost_investigator.case_context import (
    CaseContext,
    IOCType,
)
from ghost_investigator.forensic_knowledge import _DATA_DIR


class TestIOCNormalisation:
    @pytest.mark.parametrize('raw,expected', [
        ('ip', IOCType.IP_ADDRESS),
        ('IPAddress', IOCType.IP_ADDRESS),
        ('user', IOCType.ACCOUNT),
        ('username', IOCType.ACCOUNT),
        ('hostname', IOCType.HOST),
        ('sha256', IOCType.HASH),
        ('md5', IOCType.HASH),
        ('file', IOCType.FILENAME),
        ('account', IOCType.ACCOUNT),
    ])
    def test_alias_normalised(self, raw, expected):
        ctx = CaseContext.from_dict({
            'iocs': [{'type': raw, 'value': 'x'}],
        })
        assert ctx.iocs[0].type == expected

    def test_invalid_type_rejected(self):
        with pytest.raises(pydantic.ValidationError):
            CaseContext.from_dict({
                'iocs': [{'type': 'banana', 'value': 'x'}],
            })


class TestEntitySeeds:
    def test_maps_and_dedups(self):
        ctx = CaseContext.from_dict({'iocs': [
            {'type': 'account', 'value': 'svc-backup'},
            {'type': 'user', 'value': 'svc-backup'},  # dup
            {'type': 'host', 'value': 'DC01'},
            {'type': 'ip', 'value': ''},  # empty -> skipped
        ]})
        refs = ctx.to_entity_refs()
        pairs = {(r.entity_type, r.canonical) for r in refs}
        assert pairs == {
            ('account', 'svc-backup'), ('host', 'DC01'),
        }

    def test_empty_context_no_seeds(self):
        assert CaseContext().to_entity_refs() == []


class TestTimeWindow:
    def test_bounded_anchor(self):
        ctx = CaseContext.from_dict({'time_anchors': [
            {'start': '2026-05-30T14:00:00Z',
             'end': '2026-05-30T18:00:00Z'},
        ]})
        assert ctx.primary_time_window() == (
            '2026-05-30T14:00:00Z,2026-05-30T18:00:00Z'
        )

    def test_point_anchor_has_no_window(self):
        ctx = CaseContext.from_dict({'time_anchors': [
            {'start': '2026-05-30T14:00:00Z'},
        ]})
        assert ctx.primary_time_window() is None


class TestAnchorsPrompt:
    def test_empty_when_no_context(self):
        assert CaseContext().anchors_prompt() == ''
        assert CaseContext().is_empty() is True

    def test_includes_all_sections(self):
        ctx = CaseContext.from_dict({
            'incident_summary': 'EDR alert on svc-backup.',
            'time_anchors': [{
                'start': '2026-05-30T14:00:00Z',
                'end': '2026-05-30T18:00:00Z',
                'label': 'alert',
            }],
            'iocs': [{'type': 'account', 'value': 'svc-backup'}],
        })
        out = ctx.anchors_prompt()
        assert 'Incident: EDR alert on svc-backup.' in out
        assert 'Time window(s):' in out
        assert 'alert:' in out
        assert 'account=svc-backup' in out


class TestFromYaml:
    def test_non_mapping_raises_valueerror(self, tmp_path):
        p = tmp_path / 'bad.yaml'
        p.write_text('- just\n- a\n- list\n', encoding='utf-8')
        with pytest.raises(ValueError):
            CaseContext.from_yaml(p)

    def test_invalid_ioc_raises_valueerror(self, tmp_path):
        p = tmp_path / 'bad.yaml'
        p.write_text(
            'iocs:\n  - type: nope\n    value: x\n',
            encoding='utf-8',
        )
        with pytest.raises(ValueError):
            CaseContext.from_yaml(p)

    def test_shipped_example_parses(self):
        path = _DATA_DIR / 'case_context.example.yaml'
        ctx = CaseContext.from_yaml(path)
        assert not ctx.is_empty()
        assert any(
            i.type == IOCType.ACCOUNT for i in ctx.iocs
        )


class TestPipelineSeeding:
    def test_build_state_seeds_entities(self):
        from ghost_investigator.pipeline import (
            _build_initial_graph_state,
        )
        ctx = CaseContext.from_dict({'iocs': [
            {'type': 'account', 'value': 'svc-backup'},
            {'type': 'host', 'value': 'DC01'},
        ]})
        state = _build_initial_graph_state(
            'q', 1, None, None, case_context=ctx,
        )
        assert state.case_context is ctx
        pairs = {
            (e.entity_type, e.canonical)
            for e in state.entities_discovered
        }
        assert ('account', 'svc-backup') in pairs
        assert ('host', 'DC01') in pairs

    def test_no_context_leaves_state_empty(self):
        from ghost_investigator.pipeline import (
            _build_initial_graph_state,
        )
        state = _build_initial_graph_state('q', 1, None, None)
        assert state.case_context is None
        assert state.entities_discovered == []


class TestInteractiveIntake:
    def _fn(self, answers):
        """A scripted human_query_fn returning queued answers."""
        queue = list(answers)

        def _ask(question, options):
            return queue.pop(0) if queue else ''

        return _ask

    def test_no_human_never_prompts(self):
        from ghost_investigator.case_context import (
            interactive_intake,
        )
        ctx = interactive_intake(
            {'incident_summary': 'from file'}, None,
        )
        assert ctx.incident_summary == 'from file'

    def test_asks_for_all_missing(self):
        from ghost_investigator.case_context import (
            interactive_intake,
        )
        fn = self._fn([
            'EDR alert on svc-backup.',
            '2026-05-30T14:00:00Z..2026-05-30T18:00:00Z',
            'account:svc-backup, host:DC01',
        ])
        ctx = interactive_intake(None, fn)
        assert ctx.incident_summary == 'EDR alert on svc-backup.'
        assert ctx.primary_time_window() == (
            '2026-05-30T14:00:00Z,2026-05-30T18:00:00Z'
        )
        pairs = {
            (i.type.value, i.value) for i in ctx.iocs
        }
        assert ('account', 'svc-backup') in pairs
        assert ('host', 'DC01') in pairs

    def test_present_field_not_re_asked(self):
        from ghost_investigator.case_context import (
            interactive_intake,
        )
        # incident + iocs supplied (iocs explicitly empty = "none");
        # only the time question should be asked.
        asked = []

        def _ask(question, options):
            asked.append(question)
            return 'unknown'

        ctx = interactive_intake(
            {'incident_summary': 'x', 'iocs': []}, _ask,
        )
        assert len(asked) == 1  # only time_anchors
        assert ctx.incident_summary == 'x'

    def test_skip_answers_leave_fields_empty(self):
        from ghost_investigator.case_context import (
            interactive_intake,
        )
        fn = self._fn(['unknown', 'none', 'none'])
        ctx = interactive_intake(None, fn)
        assert ctx.is_empty()

    def test_junk_ioc_skipped(self):
        from ghost_investigator.case_context import (
            _parse_iocs,
        )
        out = _parse_iocs('account:svc, garbage, banana:x')
        assert out == [{'type': 'account', 'value': 'svc'}]
