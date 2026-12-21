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
"""Run live evals: scenarios x model profiles x repetitions.

Every run uses the real ``run_investigation`` pipeline against an
fake Timesketch server that evaluates TSQ in memory. DSPy's response cache is disabled so repetitions
are independent, and investigator persistence (memory DB, sketch
context, session cache) points at a per-run temp directory so runs
cannot learn from each other.
"""

from __future__ import annotations

import argparse
import collections.abc
import dataclasses
import datetime
import json
import logging
import os
import pathlib
import re
import statistics
import subprocess
import sys
import tempfile
import time
import traceback
from typing import Any

import dspy
import yaml

from evals import metrics
from evals import scenarios
from evals.engine import targets
from evals.judge import JudgeResult
from evals.judge import judge
from evals.usage import UsageTotals
from evals.usage import UsageWindow
from ghost_investigator import config as inv_config
from ghost_investigator import llm_calls


logger = logging.getLogger('evals.runner')

_REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_MODELS_PATH = _REPO_ROOT / 'evals' / 'models.yaml'
DEFAULT_RESULTS_DIR = _REPO_ROOT / 'evals' / 'results'

Investigate = collections.abc.Callable[..., Any]

# The config module has no public "parse one model block" helper.
_parse_model = inv_config._parse_model_config  # pylint: disable=W0212

# Provider errors that every later run would hit too: no credit, a bad
# or revoked key, no access to the model. Retrying cannot help, so the
# suite stops instead of recording the same failure for every run.
_FATAL_ERROR_TYPES = frozenset({
    'AuthenticationError', 'PermissionDeniedError',
})
_FATAL_MESSAGE_RE = re.compile(
    r'credit balance is too low|invalid x-api-key|invalid api key|'
    r'authentication_error|permission_error|api key (?:is )?(?:invalid|'
    r'revoked|disabled)',
    re.IGNORECASE,
)


def fatal_provider_error(error: dict | None) -> str | None:
    """Return a reason when ``error`` would fail every later run too.

    Args:
        error: The ``error`` field of a run record.

    Returns:
        A one-line reason, or None when the error is run-specific.
    """
    if not error:
        return None
    message = error.get('message') or ''
    if (error.get('type') in _FATAL_ERROR_TYPES
            or _FATAL_MESSAGE_RE.search(message)):
        return '{0:s}: {1:s}'.format(
            error.get('type') or 'Error', message.splitlines()[0][:200]
            if message else '',
        )
    return None


def load_models(path: pathlib.Path) -> dict:
    """Load the profiles YAML."""
    with open(path, encoding='utf-8') as handle:
        return yaml.safe_load(handle) or {}


def build_config(
    profile: dict, workdir: pathlib.Path, base_config: str | None = None,
) -> inv_config.InvestigatorConfig:
    """Build an investigator config for one run.

    Args:
        profile: Profile dict from ``models.yaml``.
        workdir: Per-run temp directory for all persistence.
        base_config: Optional path to a base investigator YAML.

    Returns:
        The config with models, persistence and cache overridden.
    """
    config = inv_config.load_config(base_config)
    if not profile.get('use_base_models'):
        config.default_model = _parse_model(profile['default_model'])
        config.agent_models = {
            name: _parse_model(data)
            for name, data in (profile.get('agents') or {}).items()
        }
    config.persistence.memory_db_path = workdir / 'memory.db'
    config.persistence.sketch_context_db_path = workdir / 'sketch_ctx.db'
    config.persistence.session_cache_path = workdir / 'session'
    config.cache.mode = 'off'
    return config


def build_judge_lm(spec: dict | None) -> dspy.LM | None:
    """Construct the judge LM from the ``judge`` block, or None."""
    if not spec:
        return None
    kwargs: dict = {'cache': False}
    if spec.get('max_tokens'):
        kwargs['max_tokens'] = int(spec['max_tokens'])
    if spec.get('api_key_env'):
        api_key = os.environ.get(spec['api_key_env'])
        if not api_key:
            logger.warning(
                'Judge key %s is unset; judge disabled.', spec['api_key_env'],
            )
            return None
        kwargs['api_key'] = api_key
    return dspy.LM(spec['model'], **kwargs)


def _default_investigate(**kwargs: Any) -> Any:
    # Imported lazily so the engine/metrics can be used without the
    # full pipeline import graph.
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.pipeline import run_investigation
    return run_investigation(**kwargs)


def run_once(
    scenario_name: str,
    profile_name: str,
    profile: dict,
    judge_lm: dspy.LM | None,
    base_config: str | None = None,
    investigate: Investigate = _default_investigate,
    backend: str = 'timesketch',
    calls_path: pathlib.Path | None = None,
) -> dict:
    """Run one scenario under one profile and score it.

    Args:
        scenario_name: Key in ``scenarios.SCENARIOS``.
        profile_name: Profile label for the record.
        profile: Profile dict.
        judge_lm: Judge model or None.
        base_config: Optional base investigator config path.
        investigate: Injection point for tests; defaults to the real
            ``run_investigation``.
        backend: Search backend whose fake holds the events.
        calls_path: JSONL file for the run's LLM calls, or None.

    Returns:
        A flat, JSON-serialisable record.
    """
    scenario = scenarios.build(scenario_name)
    target = targets.build(backend, scenario.fixture.events)
    result = None
    error = None
    with tempfile.TemporaryDirectory(prefix='ghost-eval-') as tmp:
        config = build_config(profile, pathlib.Path(tmp), base_config)
        window = UsageWindow()
        window.start()
        started = time.monotonic()
        try:
            with target.activate(), llm_calls.recording(calls_path):
                result = investigate(
                    sketch=target.sketch,
                    question=scenario.spec.question,
                    config=config,
                    save_artifacts=True,
                    learn_enabled=False,
                    enable_openrelik=False,
                )
        except Exception as exception:  # pylint: disable=broad-except
            # Eval harness boundary: record the failure and keep going.
            error = {
                'type': type(exception).__name__,
                'message': str(exception)[:2000],
                'traceback': traceback.format_exc()[-4000:],
            }
        wall_seconds = time.monotonic() - started
        window_usage = window.totals()

    judge_result: JudgeResult | None = None
    if judge_lm is not None and result is not None:
        judge_result = judge(
            judge_lm, scenario.spec, metrics.report_text(result),
        )
    scored = metrics.compute(
        scenario.spec, scenario.fixture.truth, result, target.store,
        judge_result,
    )
    return {
        'scenario': scenario_name,
        'profile': profile_name,
        'expected_answer': scenario.spec.expected_answer,
        'wall_seconds': round(wall_seconds, 2),
        'llm_calls_path': str(calls_path) if calls_path else None,
        **_usage_fields(result, window_usage, window.truncated),
        'error': error,
        'executive_summary': (
            getattr(result.report, 'executive_summary', '')
            if result is not None and result.report is not None else ''
        ),
        **scored,
    }


def _usage_fields(
    result: Any, window_usage: UsageTotals, truncated: bool,
) -> dict:
    """Usage from the investigation, cross-checked against DSPy history.

    The investigation's own accounting is the source of truth; the
    history window (every LM call in the process) is kept to show
    calls the investigation did not attribute. A crashed run has no
    result, so it falls back to the window.
    """
    window = window_usage.to_dict()
    investigation = getattr(result, 'usage', None)
    if investigation is None:
        return {
            'usage': window, 'usage_source': 'dspy_history',
            'usage_window': window, 'usage_truncated': truncated,
        }
    total = investigation.total
    return {
        'usage': {
            'calls': total.calls,
            'input_tokens': total.input_tokens,
            'output_tokens': total.output_tokens,
            'cached_input_tokens': total.cached_input_tokens,
            'reasoning_tokens': total.reasoning_tokens,
            'cost_usd': total.cost_usd,
            'cost_known': total.unpriced_calls == 0,
            'latency_seconds': round(total.latency_seconds, 2),
        },
        'usage_source': 'investigation',
        'usage_detail': investigation.model_dump(),
        'usage_window': window,
        'usage_truncated': truncated,
        'usage_unattributed_calls': window['calls'] - total.calls,
    }


def _mean(values: list[float]) -> float | None:
    return round(statistics.fmean(values), 3) if values else None


def summarise(records: list[dict]) -> list[dict]:
    """Aggregate records per (profile, scenario)."""
    groups: dict[tuple[str, str], list[dict]] = {}
    for record in records:
        groups.setdefault(
            (record['profile'], record['scenario']), [],
        ).append(record)
    rows = []
    for (profile, scenario), runs in sorted(groups.items()):
        recalls = [
            r['key_evidence_recall'] for r in runs
            if r['key_evidence_recall'] is not None
        ]
        rows.append({
            'profile': profile,
            'scenario': scenario,
            'runs': len(runs),
            'pass_rate': _mean([float(r['passed']) for r in runs]),
            'errors': sum(1 for r in runs if r['error']),
            'judge_correct_rate': _mean([
                float(r['judge_verdict'] == 'correct') for r in runs
                if r['judge_verdict'] is not None
            ]),
            'key_evidence_recall': _mean(recalls),
            'evidence_precision': _mean([
                r['evidence_precision'] for r in runs
                if r.get('evidence_precision') is not None
            ]),
            'llm_calls': _mean([r['usage']['calls'] for r in runs]),
            'input_tokens': _mean([r['usage']['input_tokens'] for r in runs]),
            'output_tokens': _mean([
                r['usage']['output_tokens'] for r in runs
            ]),
            'cost_usd': _mean([r['usage']['cost_usd'] for r in runs]),
            # Gate for Step 3: LM calls the investigation did not
            # account for (should be 0).
            'unattributed_calls': sum(
                r.get('usage_unattributed_calls') or 0 for r in runs
            ),
            'wall_seconds': _mean([r['wall_seconds'] for r in runs]),
            'pass_stdev': (
                round(statistics.pstdev(
                    [float(r['passed']) for r in runs],
                ), 3) if len(runs) > 1 else None
            ),
        })
    return rows


def render_markdown(meta: dict, rows: list[dict]) -> str:
    """Render the summary table as markdown."""
    header = (
        '| profile | scenario | runs | pass | errors | judge ok | '
        'key recall | precision | calls | in tok | out tok | cost $ | '
        'secs | unattributed |\n'
        '|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n'
    )
    body = ''.join(
        '| {profile} | {scenario} | {runs} | {pass_rate} | {errors} | '
        '{judge_correct_rate} | {key_evidence_recall} | '
        '{evidence_precision} | {llm_calls} | '
        '{input_tokens} | {output_tokens} | {cost_usd} | '
        '{wall_seconds} | {unattributed_calls} |\n'.format(**row)
        for row in rows
    )
    aborted = ''
    if meta.get('aborted'):
        aborted = '- **aborted**: {0:s} ({1:d} runs skipped)\n'.format(
            meta['aborted'], meta.get('runs_skipped', 0),
        )
    return (
        '# Live eval results\n\n'
        '- git: `{git}`\n- started: {started}\n- judge: {judge}\n'
    ).format(**meta) + aborted + '\n' + header + body


def _git_sha() -> str:
    try:
        sha = subprocess.run(
            ['git', 'rev-parse', '--short', 'HEAD'], cwd=_REPO_ROOT,
            capture_output=True, text=True, check=True,
        ).stdout.strip()
        dirty = subprocess.run(
            ['git', 'status', '--porcelain'], cwd=_REPO_ROOT,
            capture_output=True, text=True, check=True,
        ).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return 'unknown'
    return sha + ('-dirty' if dirty else '')


@dataclasses.dataclass
class SuiteOptions:
    """What to run and where to write results."""

    profiles: list[str]
    scenario_names: list[str]
    repeats: int = 1
    models_path: pathlib.Path = DEFAULT_MODELS_PATH
    results_dir: pathlib.Path = DEFAULT_RESULTS_DIR
    base_config: str | None = None
    use_judge: bool = True
    backend: str = 'timesketch'
    record_llm_calls: bool = True


def run_suite(
    options: SuiteOptions, investigate: Investigate = _default_investigate,
) -> pathlib.Path:
    """Run the full matrix and write ``results.json`` + ``summary.md``.

    Returns:
        The directory the results were written to.
    """
    dspy.configure_cache(
        enable_disk_cache=False, enable_memory_cache=False,
    )
    models = load_models(options.models_path)
    profiles = models.get('profiles', {})
    unknown = [p for p in options.profiles if p not in profiles]
    if unknown:
        raise ValueError('Unknown profile(s): {0!s}'.format(unknown))
    judge_lm = (
        build_judge_lm(models.get('judge')) if options.use_judge else None
    )
    started = datetime.datetime.now(datetime.timezone.utc)
    meta = {
        'git': _git_sha(),
        'started': started.isoformat(timespec='seconds'),
        'judge': (models.get('judge') or {}).get('model') if judge_lm else None,
        'profiles': options.profiles,
        'scenarios': options.scenario_names,
        'repeats': options.repeats,
        'backend': options.backend,
    }
    out_dir = options.results_dir / '{0:s}_{1:s}'.format(
        started.strftime('%Y%m%d-%H%M%S'), meta['git'],
    )
    out_dir.mkdir(parents=True, exist_ok=True)
    records = []
    matrix = [
        (profile_name, scenario_name, repeat)
        for profile_name in options.profiles
        for scenario_name in options.scenario_names
        for repeat in range(options.repeats)
    ]
    for profile_name, scenario_name, repeat in matrix:
        logger.info(
            'Running %s / %s (%d/%d)', profile_name, scenario_name,
            repeat + 1, options.repeats,
        )
        record = run_once(
            scenario_name, profile_name, profiles[profile_name],
            judge_lm, options.base_config, investigate,
            backend=options.backend,
            calls_path=(
                out_dir / 'llm_calls' / '{0:s}__{1:s}__{2:d}.jsonl'.format(
                    profile_name, scenario_name, repeat,
                )
                if options.record_llm_calls else None
            ),
        )
        record['repeat'] = repeat
        records.append(record)
        reason = fatal_provider_error(record['error'])
        if reason:
            meta['aborted'] = reason
            meta['runs_skipped'] = len(matrix) - len(records)
            logger.error('Stopping the suite: %s', reason)
            break
    rows = summarise(records)
    (out_dir / 'results.json').write_text(json.dumps(
        {'meta': meta, 'summary': rows, 'runs': records},
        indent=2, default=str,
    ), encoding='utf-8')
    (out_dir / 'summary.md').write_text(
        render_markdown(meta, rows), encoding='utf-8',
    )
    return out_dir


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        '--profiles', required=True,
        help='Comma-separated profile names from models.yaml.',
    )
    parser.add_argument(
        '--scenarios', default=','.join(scenarios.SCENARIOS),
        help='Comma-separated scenario names (default: all).',
    )
    parser.add_argument('--repeats', type=int, default=1)
    parser.add_argument(
        '--models', type=pathlib.Path, default=DEFAULT_MODELS_PATH,
    )
    parser.add_argument(
        '--results-dir', type=pathlib.Path, default=DEFAULT_RESULTS_DIR,
    )
    parser.add_argument('--base-config', default=None)
    parser.add_argument('--no-judge', action='store_true')
    parser.add_argument(
        '--backend', default='timesketch', choices=sorted(targets.TARGETS),
        help='Search backend whose fake holds the scenario events.',
    )
    parser.add_argument(
        '--no-record-llm-calls', action='store_true',
        help='Do not write per-run LLM call JSONL under the results dir.',
    )
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format='%(message)s')
    out_dir = run_suite(SuiteOptions(
        profiles=[p for p in args.profiles.split(',') if p],
        scenario_names=[s for s in args.scenarios.split(',') if s],
        repeats=args.repeats,
        models_path=args.models,
        results_dir=args.results_dir,
        base_config=args.base_config,
        use_judge=not args.no_judge,
        backend=args.backend,
        record_llm_calls=not args.no_record_llm_calls,
    ))
    print((out_dir / 'summary.md').read_text(encoding='utf-8'))
    print('Results: {0!s}'.format(out_dir))
    payload = json.loads((out_dir / 'results.json').read_text())
    return 2 if payload['meta'].get('aborted') else 0


if __name__ == '__main__':
    sys.exit(main())
