#!/usr/bin/env python3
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
"""Measure the EvaluateHypothesis LLM fall-through band (plan Step 4).

Reads ``hypothesis_resolved`` audit events (emitted by the
sub-question runner, see ``audit.py`` JSONL format) and reports:

1. how often the deterministic mapping falls through to the
   ``EvaluateHypothesis`` LLM call (``resolution_method='llm'``);
2. within that band, how concentrated the final LLM ``outcome``
   is once you condition on the structured signals available
   *before* the call (``finding_status``, ``had_data_gap``,
   confidence bucket).

Cells whose dominant outcome share clears ``--min-share`` with at
least ``--min-obs`` observations are flagged as candidate
deterministic sub-bands: encoding them in
``finding_status_to_outcome`` would reproduce the LLM verdict and
remove the call. Cells that stay split are genuinely ambiguous and
should keep routing to the LLM (or the whole step is dropped).

This is the measurement half of Step 4: it is read-only and makes
NO code change. Run it once a corpus of real investigations has
accrued audit logs (``--json-logs`` / an audit path must be
configured for events to be written).

Usage:
    python scripts/analyze_hypothesis_band.py \\
        --audit-log /path/to/audit.jsonl [more.jsonl ...] \\
        --min-share 0.9 --min-obs 20
"""

import argparse
import collections
import glob
import json
import sys
from pathlib import Path


_EVENT_STEP = 'hypothesis_resolved'


def _confidence_bucket(value) -> str:
    """Coarse confidence band label for the < proved-threshold range."""
    try:
        conf = float(value)
    except (TypeError, ValueError):
        return 'unknown'
    if conf < 0.2:
        return '[0.0,0.2)'
    if conf < 0.3:
        return '[0.2,0.3)'
    if conf < 0.4:
        return '[0.3,0.4)'
    return '>=0.4'


def load_events(paths: list[Path]) -> list[dict]:
    """Load ``hypothesis_resolved`` audit records from JSONL files.

    Malformed lines are skipped. Returns the flattened ``outputs``
    dict of each matching record (the band fields live there).
    """
    events: list[dict] = []
    for path in paths:
        try:
            with open(path, encoding='utf-8') as fh:
                for line in fh:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        rec = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if rec.get('step') != _EVENT_STEP:
                        continue
                    out = rec.get('outputs') or {}
                    if isinstance(out, dict):
                        events.append(out)
        except OSError as exc:
            print(
                'WARN: cannot read {0}: {1}'.format(path, exc),
                file=sys.stderr,
            )
    return events


def analyze(
    events: list[dict],
    min_share: float = 0.9,
    min_obs: int = 20,
) -> dict:
    """Compute band-fire rate and per-signal outcome concentration.

    Returns a report dict with the overall counts, plus per-cell
    stats keyed by ``(finding_status, had_data_gap, conf_bucket)``
    over the LLM-band events, and the subset of cells that qualify
    as candidate deterministic sub-bands.
    """
    total = len(events)
    by_method = collections.Counter(
        e.get('resolution_method', 'unknown') for e in events
    )
    band = [
        e for e in events
        if e.get('resolution_method') == 'llm'
    ]

    cells: dict[tuple, collections.Counter] = (
        collections.defaultdict(collections.Counter)
    )
    for e in band:
        key = (
            e.get('finding_status', 'unknown'),
            bool(e.get('had_data_gap')),
            _confidence_bucket(e.get('finding_confidence')),
        )
        cells[key][e.get('outcome', 'unknown')] += 1

    cell_report: list[dict] = []
    candidates: list[dict] = []
    for key, dist in sorted(cells.items()):
        n = sum(dist.values())
        top_outcome, top_n = dist.most_common(1)[0]
        share = top_n / n if n else 0.0
        row = {
            'finding_status': key[0],
            'had_data_gap': key[1],
            'confidence_bucket': key[2],
            'n': n,
            'dominant_outcome': top_outcome,
            'dominant_share': round(share, 3),
            'distribution': dict(dist),
        }
        cell_report.append(row)
        if n >= min_obs and share >= min_share:
            candidates.append(row)

    return {
        'total_resolutions': total,
        'by_method': dict(by_method),
        'llm_band_count': len(band),
        'llm_band_fraction': (
            round(len(band) / total, 3) if total else 0.0
        ),
        'cells': cell_report,
        'candidate_subbands': candidates,
        'min_share': min_share,
        'min_obs': min_obs,
    }


def format_report(report: dict) -> str:
    """Render the analysis dict as a human-readable summary."""
    lines: list[str] = []
    lines.append('Hypothesis-resolution band analysis')
    lines.append('=' * 38)
    lines.append(
        'Total resolutions: {0}'.format(
            report['total_resolutions']
        )
    )
    lines.append(
        'By method: {0}'.format(report['by_method'])
    )
    lines.append(
        'LLM fall-through band: {0} ({1:.1%} of all)'.format(
            report['llm_band_count'],
            report['llm_band_fraction'],
        )
    )
    lines.append('')
    lines.append(
        'Per-signal cells over the LLM band '
        '(status / data_gap / conf -> outcome concentration):'
    )
    if not report['cells']:
        lines.append('  (no LLM-band events)')
    for row in report['cells']:
        lines.append(
            '  {status:<16} gap={gap!s:<5} '
            '{bucket:<10} n={n:<4} '
            '-> {out} {share:.0%}  {dist}'.format(
                status=row['finding_status'],
                gap=row['had_data_gap'],
                bucket=row['confidence_bucket'],
                n=row['n'],
                out=row['dominant_outcome'],
                share=row['dominant_share'],
                dist=row['distribution'],
            )
        )
    lines.append('')
    lines.append(
        'Candidate deterministic sub-bands '
        '(>= {0:.0%} dominant, n >= {1}):'.format(
            report['min_share'], report['min_obs'],
        )
    )
    if not report['candidate_subbands']:
        lines.append(
            '  none -- band is ambiguous at the current '
            'thresholds; keep routing to the LLM.'
        )
    for row in report['candidate_subbands']:
        lines.append(
            '  {status} / gap={gap} / {bucket} '
            '=> {out} (n={n}, {share:.0%})'.format(
                status=row['finding_status'],
                gap=row['had_data_gap'],
                bucket=row['confidence_bucket'],
                out=row['dominant_outcome'],
                n=row['n'],
                share=row['dominant_share'],
            )
        )
    return '\n'.join(lines)


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            'Measure the EvaluateHypothesis LLM fall-through '
            'band from audit logs (plan Step 4).'
        )
    )
    parser.add_argument(
        '--audit-log',
        nargs='+',
        required=True,
        help=(
            'One or more audit JSONL files or globs.'
        ),
    )
    parser.add_argument(
        '--min-share', type=float, default=0.9,
        help='Dominant-outcome share to flag a sub-band.',
    )
    parser.add_argument(
        '--min-obs', type=int, default=20,
        help='Minimum observations per flagged sub-band.',
    )
    parser.add_argument(
        '--json', action='store_true',
        help='Emit the raw report dict as JSON.',
    )
    args = parser.parse_args(argv)

    paths: list[Path] = []
    for pattern in args.audit_log:
        paths.extend(Path(p) for p in glob.glob(pattern))
    if not paths:
        print('ERROR: no audit files matched', file=sys.stderr)
        return 1

    events = load_events(paths)
    report = analyze(events, args.min_share, args.min_obs)
    if args.json:
        print(json.dumps(report, indent=2, default=str))
    else:
        print(format_report(report))
    return 0


if __name__ == '__main__':
    sys.exit(main())
