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
"""Tests for the Step 4 hypothesis-band measurement script.

The script is the read-only measurement half of plan Step 4: it
turns logged ``hypothesis_resolved`` audit events into a
predictability report. These tests drive its pure functions on
synthetic events (no real corpus needed).
"""

import json

from scripts import analyze_hypothesis_band as ab


def _evt(method, status='ANSWERED', gap=False, conf=0.3,
         outcome='PROVED'):
    return {
        'resolution_method': method,
        'finding_status': status,
        'had_data_gap': gap,
        'finding_confidence': conf,
        'outcome': outcome,
    }


class TestLoadEvents:
    def test_filters_to_hypothesis_resolved(self, tmp_path):
        path = tmp_path / 'audit.jsonl'
        lines = [
            {'step': 'hypothesis_resolved',
             'outputs': _evt('llm')},
            {'step': 'query_crafting_start', 'outputs': {}},
            {'step': 'hypothesis_resolved',
             'outputs': _evt('deterministic')},
        ]
        path.write_text(
            '\n'.join(json.dumps(x) for x in lines) + '\n',
            encoding='utf-8',
        )
        events = ab.load_events([path])
        assert len(events) == 2
        assert {e['resolution_method'] for e in events} == {
            'llm', 'deterministic',
        }

    def test_skips_malformed_lines(self, tmp_path):
        path = tmp_path / 'audit.jsonl'
        path.write_text(
            'not json\n'
            + json.dumps({'step': 'hypothesis_resolved',
                          'outputs': _evt('llm')})
            + '\n',
            encoding='utf-8',
        )
        assert len(ab.load_events([path])) == 1


class TestAnalyze:
    def test_band_fraction_and_method_counts(self):
        events = (
            [_evt('llm') for _ in range(3)]
            + [_evt('deterministic') for _ in range(7)]
        )
        report = ab.analyze(events)
        assert report['total_resolutions'] == 10
        assert report['by_method'] == {
            'llm': 3, 'deterministic': 7,
        }
        assert report['llm_band_count'] == 3
        assert report['llm_band_fraction'] == 0.3

    def test_concentrated_cell_flagged_as_candidate(self):
        # 25 identical-signal band events, all PROVED -> a clean
        # deterministic candidate.
        events = [
            _evt('llm', status='PARTIAL', gap=True, conf=0.35,
                 outcome='INCONCLUSIVE')
            for _ in range(25)
        ]
        report = ab.analyze(events, min_share=0.9, min_obs=20)
        assert len(report['candidate_subbands']) == 1
        cand = report['candidate_subbands'][0]
        assert cand['finding_status'] == 'PARTIAL'
        assert cand['had_data_gap'] is True
        assert cand['dominant_outcome'] == 'INCONCLUSIVE'
        assert cand['dominant_share'] == 1.0

    def test_split_cell_not_flagged(self):
        # Evenly split outcomes -> genuinely ambiguous, no flag.
        events = (
            [_evt('llm', outcome='PROVED') for _ in range(15)]
            + [_evt('llm', outcome='DISPROVED')
               for _ in range(15)]
        )
        report = ab.analyze(events, min_share=0.9, min_obs=20)
        assert report['candidate_subbands'] == []

    def test_min_obs_gate(self):
        # Concentrated but too few observations -> not a candidate.
        events = [
            _evt('llm', outcome='PROVED') for _ in range(5)
        ]
        report = ab.analyze(events, min_share=0.9, min_obs=20)
        assert report['candidate_subbands'] == []

    def test_empty_input(self):
        report = ab.analyze([])
        assert report['total_resolutions'] == 0
        assert report['llm_band_fraction'] == 0.0
        assert report['cells'] == []


class TestFormatReport:
    def test_renders_no_candidates_message(self):
        report = ab.analyze(
            [_evt('llm', outcome='PROVED') for _ in range(3)],
        )
        text = ab.format_report(report)
        assert 'band is ambiguous' in text

    def test_renders_candidate(self):
        report = ab.analyze(
            [_evt('llm', outcome='PROVED') for _ in range(25)],
            min_obs=20,
        )
        text = ab.format_report(report)
        assert 'Candidate deterministic sub-bands' in text
        assert 'PROVED' in text
