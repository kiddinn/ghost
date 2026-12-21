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
"""Convert ForensicArtifacts definitions into artefact entries.

Reads the machine-readable YAML knowledge base from a local
clone of the ForensicArtifacts project
(https://github.com/ForensicArtifacts/artifacts, Apache-2.0)
and converts each artefact definition into a row for the
``forensic_memories`` artefact store
(``ghost_investigator/memory/artifact_store.py``).

Only artefacts that (a) support an OS the tool models
(Windows / macOS / Linux) and (b) carry at least one
Timesketch-queryable source (registry, file, command, WMI)
are emitted. Imported rows are attributed
(``source: forensic_artifacts`` + the upstream ``name``) and
seeded at a lower confidence than the hand-curated built-ins,
so curated knowledge still ranks first in recall.

Usage:
    git clone --depth 1 \\
        https://github.com/ForensicArtifacts/artifacts.git \\
        /tmp/fa_artifacts
    python scripts/import_forensic_artifacts.py \\
        --source-dir /tmp/fa_artifacts/artifacts/data

Output defaults to ``ghost_investigator/data/
artifacts.d/forensic_artifacts.yaml`` and is automatically
loaded by the artefact store at runtime alongside the
built-ins. The output file is the vendored, committed
artefact of this importer (Option B): re-run to refresh.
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
from ghost_investigator.backends.timesketch.dialect import (  # noqa: E402
    compile_tsq,
)


# ForensicArtifacts ``supported_os`` value -> our platform key.
_OS_MAP = {
    'Windows': 'windows',
    'Darwin': 'macos',
    'Linux': 'linux',
}

# Source ``type`` -> (our artifact_type, attribute extractor key).
# Types absent here (ARTIFACT_GROUP, DIRECTORY-only, etc.) carry
# no directly-queryable location and are skipped.
_QUERYABLE_TYPES = {
    'REGISTRY_KEY', 'REGISTRY_VALUE',
    'FILE', 'PATH',
    'COMMAND', 'WMI',
}

# Imported rows sit below curated built-ins (0.85-0.95) so the
# recall ordering (confidence DESC) prefers curated knowledge;
# imported entries surface only when they are the better keyword
# match.
_IMPORT_CONFIDENCE = 0.7

# Coarse category inference: first keyword hit wins. Categories
# mirror the built-in taxonomy so the ``[category/platform]``
# recall display stays consistent.
_CATEGORY_KEYWORDS = [
    ('credential_access', (
        'credential', 'password', 'ntds.dit', 'ntds', 'sam',
        'lsa', 'secret', 'keychain', 'shadow', 'kerberos',
        'hash',
    )),
    ('persistence', (
        'run', 'runonce', 'startup', 'autostart', 'service',
        'scheduled task', 'cron', 'launchd', 'launchagent',
        'launchdaemon', 'autorun', 'boot', 'logon script',
    )),
    ('lateral_movement', (
        'rdp', 'remote desktop', 'ssh', 'smb', 'winrm',
        'psexec', 'wmi', 'session',
    )),
    ('execution', (
        'prefetch', 'shimcache', 'amcache', 'bam', 'execute',
        'execution', 'shell', 'command', 'history',
    )),
    ('discovery', (
        'browser', 'history', 'recent', 'mru', 'search',
        'enumerat',
    )),
    ('exfiltration', (
        'usb', 'mounted', 'cloud', 'upload', 'transfer',
    )),
]

_CAMEL_RE = re.compile(r'(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')
_KB_VAR_RE = re.compile(r'%%[^%]+%%')
_CLEAN_LEAF_RE = re.compile(r'^[A-Za-z0-9._-]+$')
_GUID_RE = re.compile(r'^\{?[0-9a-fA-F-]{8,}\}?$')

_MAX_DESC = 400
_MAX_LOCATIONS = 3
_MAX_LOCATION_LEN = 90
_MAX_TAGS = 12


def _collapse(text: str) -> str:
    """Collapse whitespace in a (possibly multi-line) string."""
    return re.sub(r'\s+', ' ', (text or '')).strip()


def _camel_tokens(name: str) -> list[str]:
    """Split a CamelCase artefact name into lowercase tokens."""
    return [
        t.lower()
        for t in _CAMEL_RE.split(name)
        if len(t) > 2
    ]


def _map_supported_os(os_list) -> list[str]:
    """Map upstream ``supported_os`` to our platform keys.

    Returns the de-duplicated, order-preserving list of the
    platforms the tool models. Empty when the artefact targets
    none of Windows / macOS / Linux.
    """
    out: list[str] = []
    for raw in (os_list or []):
        mapped = _OS_MAP.get(raw)
        if mapped and mapped not in out:
            out.append(mapped)
    return out


def _source_locations(source: dict) -> tuple[str, list[str]]:
    """Extract (artifact_type, locations) from one source dict.

    Returns ``('', [])`` for source types that carry no directly
    queryable location.
    """
    stype = source.get('type', '')
    attrs = source.get('attributes', {}) or {}
    if stype == 'REGISTRY_KEY':
        return 'registry_key', list(attrs.get('keys', []) or [])
    if stype == 'REGISTRY_VALUE':
        pairs = attrs.get('key_value_pairs', []) or []
        locs = []
        for kv in pairs:
            if isinstance(kv, dict) and kv.get('key'):
                locs.append(str(kv['key']))
        return 'registry_key', locs
    if stype in ('FILE', 'PATH'):
        return 'file_path', list(attrs.get('paths', []) or [])
    if stype == 'COMMAND':
        cmd = attrs.get('cmd', '')
        args = ' '.join(attrs.get('args', []) or [])
        joined = _collapse('{0} {1}'.format(cmd, args))
        return 'command', [joined] if joined else []
    if stype == 'WMI':
        query = attrs.get('query', '')
        return 'wmi', [query] if query else []
    return '', []


def _clean_leaf(path: str) -> str | None:
    """Best-effort stable filename leaf of a path, else None.

    Strips knowledge-base ``%%var%%`` placeholders and returns
    the final path component when it is a concrete filename
    (no wildcard, no placeholder, contains an extension dot).
    """
    stripped = _KB_VAR_RE.sub('', path)
    leaf = re.split(r'[\\/]', stripped)[-1].strip()
    if not leaf or '*' in leaf or '?' in leaf:
        return None
    if '.' not in leaf or not _CLEAN_LEAF_RE.match(leaf):
        return None
    return leaf


def _registry_leaf(key: str) -> str | None:
    """A specific, queryable trailing component of a registry key."""
    stripped = _KB_VAR_RE.sub('', key)
    parts = [p for p in re.split(r'[\\/]', stripped) if p]
    for part in reversed(parts):
        if '*' in part or '?' in part:
            continue
        # len>=3 keeps canonical short keys (Run, Bam, Lsa, SAM)
        # while still dropping single/double-char noise.
        if _GUID_RE.match(part) or len(part) < 3:
            continue
        if not re.match(r'^[A-Za-z0-9 ._-]+$', part):
            continue
        return part.strip()
    return None


def _synthesize_query(
    artifact_type: str, locations: list[str],
) -> str:
    """Conservative Timesketch (TSQ) query hint, or '' when unclear."""
    if artifact_type == 'file_path':
        for loc in locations:
            leaf = _clean_leaf(loc)
            if leaf:
                return compile_tsq(filters.text(leaf, 'filename'))
        return ''
    if artifact_type == 'registry_key':
        for loc in locations:
            leaf = _registry_leaf(loc)
            if leaf:
                return compile_tsq(filters.text(leaf, 'key_path'))
        return ''
    return ''


def _categorize(name: str, doc: str) -> str:
    """Infer a coarse category from name + doc keywords."""
    hay = '{0} {1}'.format(name, doc).lower()
    for category, keywords in _CATEGORY_KEYWORDS:
        if any(kw in hay for kw in keywords):
            return category
    return 'other'


def _build_tags(
    name: str, aliases, platform: str,
    artifact_type: str, doc: str,
) -> str:
    """Comma-joined tag string for keyword (LIKE) recall."""
    tags: list[str] = []
    for tok in _camel_tokens(name):
        if tok not in tags:
            tags.append(tok)
    for alias in (aliases or []):
        for tok in _camel_tokens(str(alias)):
            if tok not in tags:
                tags.append(tok)
    for extra in (platform, artifact_type.replace('_', '')):
        if extra not in tags:
            tags.append(extra)
    return ','.join(tags[:_MAX_TAGS])


def _build_description(doc: str, locations: list[str]) -> str:
    """Doc summary plus representative locations, length-capped."""
    summary = _collapse(doc)
    locs = [
        _collapse(loc)[:_MAX_LOCATION_LEN]
        for loc in locations[:_MAX_LOCATIONS]
        if _collapse(loc)
    ]
    if locs:
        desc = '{0} Locations: {1}'.format(
            summary, '; '.join(locs),
        )
    else:
        desc = summary
    return desc[:_MAX_DESC].strip()


def convert_artifact(art: dict) -> list[dict]:
    """Convert one upstream artefact into 0+ store entries.

    Single-OS artefacts yield one entry keyed on the upstream
    ``name``; multi-OS artefacts yield one entry per matched
    platform with a ``[platform]`` suffix so ``artifact_name``
    stays unique and recall stays platform-precise.
    """
    name = art.get('name', '')
    if not name:
        return []
    platforms = _map_supported_os(art.get('supported_os'))
    if not platforms:
        return []

    artifact_type = ''
    locations: list[str] = []
    for source in (art.get('sources') or []):
        stype = source.get('type', '')
        if stype not in _QUERYABLE_TYPES:
            continue
        atype, locs = _source_locations(source)
        if not locs:
            continue
        if not artifact_type:
            artifact_type = atype
        locations.extend(locs)
    if not artifact_type or not locations:
        return []

    doc = art.get('doc', '')
    category = _categorize(name, doc)
    description = _build_description(doc, locations)
    if not description:
        return []
    query = _synthesize_query(artifact_type, locations)
    aliases = art.get('aliases', [])

    entries: list[dict] = []
    multi = len(platforms) > 1
    for platform in platforms:
        artifact_name = (
            '{0} [{1}]'.format(name, platform)
            if multi
            else name
        )
        entries.append({
            'platform': platform,
            'category': category,
            'artifact_name': artifact_name,
            'artifact_type': artifact_type,
            'description': description,
            'query': query,
            'tags': _build_tags(
                name, aliases, platform, artifact_type, doc,
            ),
            'confidence': _IMPORT_CONFIDENCE,
            'source': 'forensic_artifacts',
            'upstream_name': name,
        })
    return entries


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


def build_entries(source_dir: Path) -> tuple[list[dict], dict]:
    """Convert every artefact YAML under ``source_dir``.

    Returns the de-duplicated entry list (sorted by platform
    then name for stable output) plus a stats dict.
    """
    seen: set[str] = set()
    entries: list[dict] = []
    stats = {'files': 0, 'artifacts': 0, 'emitted': 0,
             'skipped': 0}
    for path in sorted(source_dir.glob('*.yaml')):
        stats['files'] += 1
        try:
            with open(path, encoding='utf-8') as fh:
                docs = list(yaml.safe_load_all(fh))
        except (OSError, yaml.YAMLError) as exc:
            print(
                'WARN: failed to read {0}: {1}'.format(
                    path, exc,
                ),
                file=sys.stderr,
            )
            continue
        for art in docs:
            if not isinstance(art, dict) or 'name' not in art:
                continue
            stats['artifacts'] += 1
            converted = convert_artifact(art)
            if not converted:
                stats['skipped'] += 1
                continue
            for entry in converted:
                if entry['artifact_name'] in seen:
                    continue
                seen.add(entry['artifact_name'])
                entries.append(entry)
                stats['emitted'] += 1
    entries.sort(
        key=lambda e: (e['platform'], e['artifact_name'])
    )
    return entries, stats


def write_output(
    entries: list[dict], out_path: Path, sha: str,
) -> None:
    """Write the vendored YAML with an attribution header."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    header = (
        '# Derived from the ForensicArtifacts project\n'
        '# (https://github.com/ForensicArtifacts/artifacts),\n'
        '# licensed Apache-2.0. Generated by\n'
        '# scripts/import_forensic_artifacts.py -- do not edit\n'
        '# by hand; re-run the importer to refresh.\n'
        '#\n'
        '# Upstream commit: {0}\n'
        '# Entries: {1}\n'
        '#\n'
        '# Each row is seeded into the forensic_memories table\n'
        '# (source forced to "builtin" by the seeder); the\n'
        '# per-entry "source"/"upstream_name" keys below record\n'
        '# provenance and are ignored at seed time.\n\n'
    ).format(sha, len(entries))
    with open(out_path, 'w', encoding='utf-8') as fh:
        fh.write(header)
        yaml.safe_dump(
            {'artifacts': entries},
            fh,
            sort_keys=False,
            allow_unicode=True,
            default_flow_style=False,
            width=100,
        )


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        description=(
            'Convert ForensicArtifacts definitions into '
            'artefact-store entries.'
        )
    )
    parser.add_argument(
        '--source-dir',
        required=True,
        type=Path,
        help=(
            'Path to the ForensicArtifacts data directory '
            '(the artifacts/data dir of a local clone).'
        ),
    )
    parser.add_argument(
        '--output',
        type=Path,
        default=(
            Path(__file__).parent.parent
            / 'ghost_investigator'
            / 'data'
            / 'artifacts.d'
            / 'forensic_artifacts.yaml'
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

    entries, stats = build_entries(args.source_dir)
    if not entries:
        print('ERROR: no entries produced', file=sys.stderr)
        return 1
    sha = _upstream_sha(args.source_dir)
    write_output(entries, args.output, sha)
    print(
        'Read {files} files / {artifacts} artefacts; '
        'emitted {emitted} entries, skipped {skipped}.\n'
        'Wrote {out} (upstream {sha}).'.format(
            out=args.output, sha=sha[:12], **stats,
        )
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
