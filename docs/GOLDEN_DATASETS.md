# Golden-dataset regression harness

The golden-dataset harness pins investigation *outcomes* against
declarative ground-truth specs. Every step in `ARCHITECT_BETTER.md`
Phase B that claims to improve accuracy should cite a harness metric
as its before/after evidence.

This document covers Step 5a — the in-process synthetic harness. The
public OTRF / docker-compose upload path arrives in 5b.

## Layout

```
tests/golden/
├── spec.py          # GoldenSpec + load_spec()
├── metrics.py       # compare() → GoldenMetrics
├── conftest.py      # re-exports e2e run_scenario
├── test_harness.py  # self-tests for the harness itself
└── datasets/
    └── <name>/
        ├── scenario.py  # builds tests.conftest.E2EScenario
        └── spec.yaml    # ground truth
```

## Spec schema

A `spec.yaml` captures the ground truth for one investigation run:

```yaml
dataset: tiny_logon
question: "Did user alice log on to HOST-A on 2026-04-10?"
expected:
  techniques:           # MITRE technique IDs expected on any hypothesis
    - T1078
  entities:             # substrings that must appear in report or findings
    - alice
    - HOST-A
  finding_statuses:     # statuses that must appear on at least one finding
    - answered
  report_must_contain:  # case-insensitive substrings in the report
    - alice
    - logon
  report_must_not_contain:
    - "no evidence"
  min_findings: 1       # at least this many findings
  max_iterations: 2     # at most this many orchestrator iterations
```

The spec is deliberately tolerant of prose variation: it pins
tactics, entities, status coverage, and tier-key substrings rather
than freezing full narrative text. Later steps (7 grounded claims,
8 entity resolution, 9 contradiction detection) tighten each axis
into a structured check against cited evidence.

## Metrics

`compare(result, spec)` returns a `GoldenMetrics` with per-axis
counts: `technique_recall`, `entity_recall`, `status_coverage`,
`report_contains_hits`, `forbidden_hits`, `findings_count`,
`iterations_used`, plus the lists of every missing or forbidden
item so regressions in a single axis are visible in the JSON dump.

`passed` is true only when every required expectation is met *and*
no forbidden expectation hits. Per-axis metrics remain populated
even when `passed` is true, so release-to-release trend tracking
(e.g. "`entity_recall` slipped from 0.95 to 0.80") is possible.

## Adding a dataset (synthetic, in-process)

1. Create `tests/golden/datasets/<name>/__init__.py`, `scenario.py`,
   `spec.yaml`.
2. In `scenario.py`, build an `E2EScenario` exactly as the e2e
   fixtures do — canned DSPy responses plus a `query_results` dict
   keyed on substrings that appear in the executed query strings.
3. Keep `schema.total_events ≥ 100` or the orchestrator takes the
   fast-path and your per-sub-question queries are never issued.
4. Choose a `tactic_ids` entry whose data types intersect the
   schema's `data_sources` (see `forensic_knowledge.TACTIC_TO_ARTEFACTS`)
   — otherwise `init_hypotheses` returns empty and technique recall
   will be zero.
5. Add a test in `tests/golden/test_harness.py` (or a new file) that
   calls `run_scenario(build_scenario())`, feeds the result to
   `compare()`, and asserts `metrics.passed`.

## Harness self-tests

`tests/golden/test_harness.py` proves the harness is not a no-op:

- `test_tiny_logon_passes_committed_spec` — committed ground truth
  matches the run.
- `test_mis_asserted_spec_fails` — a deliberately wrong spec is
  flagged on every axis.
- `test_forbidden_claim_regression_detected` — banned substring in
  the report fails the spec.

Any future spec-schema change must keep these self-tests green or
add equivalent coverage for new axes.
