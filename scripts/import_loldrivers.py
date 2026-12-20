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
"""Convert LOLDrivers definitions into query template entries.

Reads the per-driver YAML knowledge base from a local clone of
the LOLDrivers project
(https://github.com/magicsword-io/LOLDrivers, Apache-2.0) and
converts each known-vulnerable / malicious driver into a query
template that matches the driver by filename and/or sample
SHA-256 hashes. Populated ``mitre_techniques`` (mostly T1068)
densify the template library's technique index so
``recall_by_technique`` returns BYOVD hints.

Only LOLBAS and GTFOBins were *excluded* from this step on
licence grounds (both GPL-3.0; this project is Apache-2.0).
LOLDrivers is Apache-2.0, so its derived templates are vendored
(committed) under Option B.

Usage:
    git clone --depth 1 \\
        https://github.com/magicsword-io/LOLDrivers.git \\
        /tmp/loldrivers
    python scripts/import_loldrivers.py \\
        --source-dir /tmp/loldrivers/yaml

Output defaults to ``ghost_investigator/data/
templates.d/loldrivers_templates.yaml`` and is automatically
loaded by ``QueryTemplateLibrary`` at runtime alongside the
built-in templates. Re-run to refresh.
"""

import argparse
import re
import subprocess
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
# pylint: disable=wrong-import-position
from ghost_investigator.backends import filters  # noqa: E402
from ghost_investigator.backends.opensearch import (  # noqa: E402
    compile_lucene,
)


# BYOVD telemetry lives in Windows driver-load events (Sysmon
# EID 6 -> windows:evtx:record) and the service registration
# left in the registry (winreg). Both prefixes schema-gate the
# templates to Windows sketches.
_DATA_TYPES = ['windows:evtx:record', 'winreg']

# Capability indicator: a sample-hash hit is strong, but the
# filename half of the query is noisy and driver names are
# spoofable, so these sit below curated / Sigma detections.
_FORENSIC_WEIGHT = 0.5

# Primary MITRE technique -> our template category.
_TECHNIQUE_CATEGORY = {
    'T1068': 'privilege_escalation',
    'T1014': 'defense_evasion',
    'T1562': 'defense_evasion',
    'T1542': 'persistence',
    'T1134': 'privilege_escalation',
    'T1056': 'credential_access',
}

_TECHNIQUE_RE = re.compile(r'T\d{4}(?:\.\d{3})?')
_SHA256_RE = re.compile(r'^[0-9a-fA-F]{64}$')
_DRIVER_FILE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]*\.sys$')
# LOLDrivers' internal placeholder names (driver_<hex>.sys) are
# not real telemetry filenames; drop them from match queries.
_PLACEHOLDER_RE = re.compile(r'^driver_[0-9a-f]+\.sys$', re.I)

_MAX_FILENAMES = 5
_MAX_HASHES = 5
_MAX_QUERY_LEN = 500
_MAX_DESC = 200


def _collapse(text) -> str:
    """Collapse whitespace in a (possibly multi-line) string."""
    return re.sub(r'\s+', ' ', str(text or '')).strip()


def _parse_techniques(raw) -> list[str]:
    """Parse the MitreID field into distinct technique IDs.

    Handles a single ID, a comma-joined string
    (``'T1542, T1068'``), or a list. Order-preserving and
    de-duplicated.
    """
    out: list[str] = []
    for token in _TECHNIQUE_RE.findall(str(raw or '')):
        if token not in out:
            out.append(token)
    return out


def _category_for(techniques: list[str]) -> str:
    """Map the primary technique to a template category."""
    for tech in techniques:
        base = tech.split('.')[0]
        if base in _TECHNIQUE_CATEGORY:
            return _TECHNIQUE_CATEGORY[base]
    return 'defense_evasion'


def _collect_indicators(samples) -> tuple[list[str], list[str]]:
    """Return (filenames, sha256s) from KnownVulnerableSamples.

    Filenames are real driver names only (``*.sys``, excluding
    the upstream ``driver_<hex>.sys`` placeholders). Both lists
    are de-duplicated and capped.
    """
    filenames: list[str] = []
    hashes: list[str] = []
    for sample in (samples or []):
        if not isinstance(sample, dict):
            continue
        for key in ('OriginalFilename', 'Filename'):
            name = _collapse(sample.get(key)).strip()
            if (
                name
                and _DRIVER_FILE_RE.match(name)
                and not _PLACEHOLDER_RE.match(name)
                and name.lower() not in (
                    f.lower() for f in filenames
                )
            ):
                filenames.append(name)
        sha = _collapse(sample.get('SHA256')).lower()
        if _SHA256_RE.match(sha) and sha not in hashes:
            hashes.append(sha)
    return filenames[:_MAX_FILENAMES], hashes[:_MAX_HASHES]


def _build_query(
    filenames: list[str], hashes: list[str],
):
    """A bounded filename/hash match ``FilterExpr``, or None."""
    parts = []
    if filenames:
        parts.append(filters.either(
            *(filters.text(f, field='filename') for f in filenames)))
    if hashes:
        parts.append(filters.either(
            *(filters.text(h, field='message') for h in hashes)))
    if not parts:
        return None
    expr = filters.either(*parts)
    if len(compile_lucene(expr)) > _MAX_QUERY_LEN:
        # Drop the (longer, noisier) hash clause first.
        expr = parts[0]
    return expr if len(compile_lucene(expr)) <= _MAX_QUERY_LEN else None


def _command_description(commands) -> str:
    """Pull a human description out of the Commands block."""
    if isinstance(commands, dict):
        return _collapse(commands.get('Description'))
    if isinstance(commands, list):
        for cmd in commands:
            if isinstance(cmd, dict) and cmd.get('Description'):
                return _collapse(cmd['Description'])
    return ''


def _normalise_category(raw: str) -> str:
    """``'vulnerable driver'`` / ``'malicious'`` -> short label."""
    low = _collapse(raw).lower()
    if 'malicious' in low:
        return 'malicious'
    if 'vulnerable' in low:
        return 'vulnerable'
    return low or 'driver'


def _make_name(filenames: list[str], driver_id: str) -> str:
    """Stable, unique template name for one driver."""
    base = filenames[0] if filenames else ''
    slug = re.sub(r'[^a-z0-9]+', '_', base.lower()).strip('_')
    suffix = re.sub(r'[^a-z0-9]', '', driver_id.lower())[:8]
    if slug:
        return 'loldrivers_{0}_{1}'.format(slug, suffix)
    return 'loldrivers_{0}'.format(suffix or 'unknown')


def convert_driver(driver: dict) -> dict | None:
    """Convert one LOLDrivers definition into a template dict.

    Returns ``None`` when the driver carries no usable match
    indicator (neither a real filename nor a SHA-256).
    """
    if not isinstance(driver, dict):
        return None
    driver_id = str(driver.get('Id', ''))
    filenames, hashes = _collect_indicators(
        driver.get('KnownVulnerableSamples')
    )
    query = _build_query(filenames, hashes)
    if query is None:
        return None

    techniques = _parse_techniques(driver.get('MitreID'))
    category = _category_for(techniques)
    label = _normalise_category(driver.get('Category', ''))
    context = _command_description(driver.get('Commands'))
    description = _collapse(
        'Known {0} driver (BYOVD). {1}'.format(
            label, context,
        )
    )[:_MAX_DESC].strip()

    return {
        'name': _make_name(filenames, driver_id),
        'description': description,
        'filter': filters.to_dict(query),
        'data_types': list(_DATA_TYPES),
        'mitre_techniques': techniques,
        'category': category,
        'forensic_weight': _FORENSIC_WEIGHT,
        'source': 'loldrivers',
        'upstream_id': driver_id,
    }


def _upstream_sha(source_dir: Path) -> str:
    """Best-effort upstream commit SHA for the file header."""
    try:
        out = subprocess.run(
            ['git', '-C', str(source_dir), 'rev-parse', 'HEAD'],
            capture_output=True, text=True, check=True,
        )
        return out.stdout.strip()
    except (subprocess.SubprocessError, OSError):
        return 'unknown'


def build_templates(source_dir: Path) -> tuple[list[dict], dict]:
    """Convert every driver YAML under ``source_dir``."""
    seen: set[str] = set()
    templates: list[dict] = []
    stats = {'files': 0, 'emitted': 0, 'skipped': 0}
    for path in sorted(source_dir.glob('*.yaml')):
        stats['files'] += 1
        try:
            with open(path, encoding='utf-8') as fh:
                driver = yaml.safe_load(fh)
        except (OSError, yaml.YAMLError) as exc:
            print(
                'WARN: failed to read {0}: {1}'.format(
                    path, exc,
                ),
                file=sys.stderr,
            )
            continue
        template = convert_driver(driver)
        if template is None:
            stats['skipped'] += 1
            continue
        name = template['name']
        if name in seen:
            stats['skipped'] += 1
            continue
        seen.add(name)
        templates.append(template)
        stats['emitted'] += 1
    templates.sort(key=lambda t: t['name'])
    return templates, stats


def write_output(
    templates: list[dict], out_path: Path, sha: str,
) -> None:
    """Write the vendored YAML with an attribution header."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        '# Derived from the LOLDrivers project\n'
        '# (https://github.com/magicsword-io/LOLDrivers),\n'
        '# licensed Apache-2.0. Generated by\n'
        '# scripts/import_loldrivers.py -- do not edit by hand;\n'
        '# re-run the importer to refresh.\n'
        '#\n'
        '# Upstream commit: {0}\n'
        '# Templates: {1}\n'
        '#\n'
        '# The per-entry "source"/"upstream_id" keys record\n'
        '# provenance; "upstream_id" is ignored by the template\n'
        '# loader.\n\n'
    ).format(sha, len(templates))
    with open(out_path, 'w', encoding='utf-8') as fh:
        fh.write(header)
        yaml.safe_dump(
            {'templates': templates},
            fh,
            sort_keys=False,
            allow_unicode=True,
            default_flow_style=False,
            width=100,
        )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            'Convert LOLDrivers definitions into query '
            'template entries.'
        )
    )
    parser.add_argument(
        '--source-dir',
        required=True,
        type=Path,
        help=(
            'Path to the LOLDrivers yaml/ directory of a '
            'local clone.'
        ),
    )
    parser.add_argument(
        '--output',
        type=Path,
        default=(
            Path(__file__).parent.parent
            / 'ghost_investigator'
            / 'data'
            / 'templates.d'
            / 'loldrivers_templates.yaml'
        ),
        help='Output YAML path.',
    )
    args = parser.parse_args(argv)

    if not args.source_dir.is_dir():
        print(
            'ERROR: source-dir not found: {0}'.format(
                args.source_dir,
            ),
            file=sys.stderr,
        )
        return 1

    templates, stats = build_templates(args.source_dir)
    if not templates:
        print('ERROR: no templates produced', file=sys.stderr)
        return 1
    sha = _upstream_sha(args.source_dir)
    write_output(templates, args.output, sha)
    print(
        'Read {files} driver files; emitted {emitted} '
        'templates, skipped {skipped}.\n'
        'Wrote {out} (upstream {sha}).'.format(
            out=args.output, sha=sha[:12], **stats,
        )
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
