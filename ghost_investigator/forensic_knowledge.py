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
"""Forensic artefact knowledge base.

Central registry mapping plaso data_type prefixes to
human-readable descriptions and MITRE ATT&CK-aligned
forensic categories.  Moved out of ``signatures.py`` to
allow independent growth without bloating the DSPy
signature file.

Also provides ``QueryTemplate`` and
``QueryTemplateLibrary`` for recalling proven query
patterns by keyword and MITRE technique match.
"""

import dataclasses
import logging
from pathlib import Path

import yaml

# Prefer the libyaml-backed loader (~5-9x faster) for the
# query-template corpus, which grew large with the Sigma- and
# LOLDrivers-derived drop-ins; fall back to the pure-Python
# loader where libyaml is not compiled in.
try:
    from yaml import CSafeLoader as _YamlLoader
except ImportError:  # pragma: no cover - platform dependent
    from yaml import SafeLoader as _YamlLoader

from ghost_investigator.text_utils import extract_keywords

logger = logging.getLogger(
    'ghost_investigator.forensic_knowledge'
)

_DATA_DIR = Path(__file__).parent / 'data'
_TEMPLATE_YAML = _DATA_DIR / 'query_templates.yaml'
_TEMPLATES_DROP_IN_DIR = _DATA_DIR / 'templates.d'
_BASELINES_YAML = _DATA_DIR / 'baselines.yaml'
_PLAYBOOKS_YAML = _DATA_DIR / 'investigation_playbooks.yaml'
_MAX_RECALL_RESULTS = 5

# Knowledge data lives in ``data/data_type_map.yaml``; the loader
# memoises the parsed tuple so module-import is the only cost.
_DATA_TYPE_MAP_YAML = _DATA_DIR / 'data_type_map.yaml'


def _load_data_type_map() -> tuple[
    tuple[str, str, str], ...
]:
    """Load DATA_TYPE_MAP from its YAML data file.

    Returns:
        Tuple of (prefix, description, category) triples in
        declaration order.
    """
    try:
        with open(
            _DATA_TYPE_MAP_YAML, encoding='utf-8',
        ) as fh:
            data = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as exception:
        logger.warning(
            'Failed to load %r: %s. '
            'Returning empty map.',
            _DATA_TYPE_MAP_YAML,
            exception,
        )
        return ()
    entries = data.get('data_types', [])
    return tuple(
        (
            entry['prefix'],
            entry['description'],
            entry['category'],
        )
        for entry in entries
    )


DATA_TYPE_MAP: tuple[tuple[str, str, str], ...] = (
    _load_data_type_map()
)


# --------------------------------------------------------------------
# Artefact field hints (Phase 8.6) -- per-artefact-type guidance
# surfaced to ``ExtractFromArtefact`` so the LLM knows where specific
# answers live inside .eml / .exe / .json / .xml / ... files. Profiles
# live in YAML so growing the set is a data-file edit, not a code
# change. See data/artefact_field_hints.yaml for the schema.
# --------------------------------------------------------------------

_ARTEFACT_FIELD_HINTS_YAML = _DATA_DIR / 'artefact_field_hints.yaml'

# Cap how many bytes / first-line text we probe per artefact when
# matching a profile. Cheap probe; full extraction handles its own
# read.
_PROFILE_PROBE_BYTES = 256
_FIRST_LINE_PROBE_BYTES = 1024


def _load_artefact_field_hints() -> dict[str, dict]:
    """Load the artefact-field-hints profiles from YAML.

    Returns:
        Mapping of ``profile_name -> profile_dict``. Each profile
        dict carries ``match_extensions`` (list of lowercased
        suffixes), an optional ``match_first_bytes_hex``, an
        optional ``match_first_line_regex``, and ``hints`` (list
        of strings).
    """
    try:
        with open(
            _ARTEFACT_FIELD_HINTS_YAML, encoding='utf-8',
        ) as fh:
            data = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as exception:
        logger.warning(
            'Failed to load %r: %s. Returning empty profile map.',
            _ARTEFACT_FIELD_HINTS_YAML,
            exception,
        )
        return {}
    if not isinstance(data, dict):
        return {}
    out: dict[str, dict] = {}
    for name, profile in data.items():
        if not isinstance(profile, dict):
            continue
        hints = profile.get('hints') or []
        if not isinstance(hints, list):
            continue
        # ``match_first_bytes_hex_alt`` (optional) carries
        # additional byte-prefix magics so one profile can match
        # multiple on-disk representations (e.g. XML *and* binary
        # plists). The loader normalises everything to a single
        # ``_byte_magics`` list internally.
        primary = (
            str(profile.get('match_first_bytes_hex', '')).lower()
            or None
        )
        alt = profile.get('match_first_bytes_hex_alt') or []
        byte_magics: list[str] = []
        if primary:
            byte_magics.append(primary)
        for extra in alt:
            byte_magics.append(str(extra).lower())
        normalised: dict = {
            'description': str(profile.get('description', '')),
            'match_extensions': [
                str(ext).lower()
                for ext in (profile.get('match_extensions') or [])
            ],
            'match_first_bytes_hex': primary,
            '_byte_magics': byte_magics,
            'match_first_line_regex': (
                profile.get('match_first_line_regex') or None
            ),
            'hints': [str(h) for h in hints if h],
        }
        out[name] = normalised
    return out


ARTEFACT_FIELD_HINTS: dict[str, dict] = _load_artefact_field_hints()


def _profile_matches(
    profile: dict,
    *,
    suffix: str,
    head_bytes: bytes,
    first_line: str,
) -> bool:
    """Return True when any of the profile's match conditions fires.

    Conditions are OR'd: extension match, byte-prefix match, or
    first-line regex match each count as a hit. This keeps profiles
    easy to write -- specify whatever you have evidence for.
    """
    import re

    if suffix and suffix in profile.get('match_extensions', []):
        return True
    # Try every registered byte-prefix magic (primary + alt list).
    for hex_prefix in profile.get('_byte_magics', []):
        if not hex_prefix or not head_bytes:
            continue
        try:
            wanted = bytes.fromhex(hex_prefix)
        except ValueError:
            continue
        if wanted and head_bytes.startswith(wanted):
            return True
    regex = profile.get('match_first_line_regex')
    if regex and first_line:
        try:
            if re.search(regex, first_line):
                return True
        except re.error:
            return False
    return False


def _match_profile(local_path: str) -> tuple[str, dict] | None:
    """Internal: probe ``local_path`` and return (profile_key, profile).

    Returns ``None`` when no profile matches or any I/O error
    occurs. Shared by :func:`artefact_field_hints` and
    :func:`artefact_profile_name` so the matching logic lives in
    exactly one place.
    """
    import os

    if not local_path or not ARTEFACT_FIELD_HINTS:
        return None
    suffix = os.path.splitext(local_path)[1].lower()
    try:
        with open(local_path, 'rb') as fh:
            head_bytes = fh.read(_PROFILE_PROBE_BYTES)
    except OSError:
        head_bytes = b''
    head_stripped = head_bytes.lstrip() if head_bytes else b''
    first_line = ''
    if head_bytes:
        try:
            decoded = head_bytes.decode('utf-8', errors='replace')
            for line in decoded.splitlines():
                stripped = line.strip()
                if stripped:
                    first_line = stripped
                    break
        except (UnicodeDecodeError, ValueError):
            first_line = ''

    for key, profile in ARTEFACT_FIELD_HINTS.items():
        if _profile_matches(
            profile,
            suffix=suffix,
            head_bytes=head_stripped,
            first_line=first_line,
        ):
            return key, profile
    return None


def artefact_profile_name(local_path: str) -> str:
    """Return the matched profile key for ``local_path``, or ``''``.

    Used by :mod:`graph.openrelik_dispatch` to key Phase 9.10
    extraction-pattern memory writes / recalls. Empty string when
    no profile matches.
    """
    match = _match_profile(local_path)
    return match[0] if match else ''


def artefact_field_hints(
    local_path: str,
    *,
    memory_agent: object | None = None,
    question_keywords: str = '',
) -> str:
    """Return curated domain hints for the artefact at ``local_path``.

    Probes the file (extension, head bytes, first line) against
    every profile in :data:`ARTEFACT_FIELD_HINTS`; returns the
    hints of the first matching profile as a newline-separated,
    ``-`` -prefixed string suitable for direct injection into an
    LLM prompt. Empty string when no profile matches.

    v4 Phase 9.10: when ``memory_agent`` is supplied, also appends
    previously-successful ``(worker, pattern)`` pairs learned for
    this artefact profile + ``question_keywords`` as
    ``Previously successful: ...`` lines below the curated hints.
    The annotation lets the LLM distinguish curated guidance
    (always present) from observed wins (variable, may be stale).

    Best-effort: returns ``''`` on any I/O or parsing error. Never
    raises.
    """
    match = _match_profile(local_path)
    if match is None:
        return ''
    profile_key, profile = match
    description = profile.get('description', '')
    hint_lines = profile.get('hints', [])
    if not hint_lines:
        return ''
    head = (
        'Domain hints ({0}):\n'.format(description)
        if description else 'Domain hints:\n'
    )
    body = '\n'.join(
        '- {0}'.format(h) for h in hint_lines
    )
    out = head + body

    learned_block = _learned_pattern_lines(
        memory_agent, profile_key, question_keywords,
    )
    if learned_block:
        out = out + '\n' + learned_block
    return out


def _learned_pattern_lines(
    memory_agent: object | None,
    profile_key: str,
    question_keywords: str,
) -> str:
    """Format the v4 Phase 9.10 learned-pattern block, or ``''``."""
    if memory_agent is None or not profile_key:
        return ''
    try:
        patterns = memory_agent.recall_extraction_patterns(
            artefact_profile=profile_key,
            question_keywords=question_keywords,
            limit=5,
        )
    except Exception:  # noqa: BLE001 -- best-effort
        return ''
    if not patterns:
        return ''
    lines = []
    for entry in patterns:
        lines.append(
            'Previously successful: worker={0} pattern={1!r} '
            '(succeeded {2}x).'.format(
                entry.get('worker', ''),
                entry.get('pattern', ''),
                entry.get('success_count', 1),
            ),
        )
    return '\n'.join(lines)


# MITRE ATT&CK tactics first, then forensic-specific.
FORENSIC_CATEGORIES: tuple[str, ...] = (
    'initial_access',
    'execution',
    'persistence',
    'privilege_escalation',
    'defense_evasion',
    'credential_access',
    'discovery',
    'lateral_movement',
    'collection',
    'command_and_control',
    'exfiltration',
    'authentication',
    'file_system',
    'web',
    'network',
    'cloud_audit',
    'detection',
    'email',
)

# Knowledge data lives in ``data/tactics.yaml``; the loader
# memoises the parsed dict so module-import is the only cost.
_TACTICS_YAML = _DATA_DIR / 'tactics.yaml'


def _load_tactic_to_artefacts() -> dict[str, dict]:
    """Load TACTIC_TO_ARTEFACTS from its YAML data file.

    Returns:
        Dict keyed by ATT&CK tactic ID.  Values carry name,
        categories, artefacts, data_types, and event_ids in
        the shape consumed by the decomposer.
    """
    try:
        with open(
            _TACTICS_YAML, encoding='utf-8',
        ) as fh:
            data = yaml.safe_load(fh) or {}
    except (OSError, yaml.YAMLError) as exception:
        logger.warning(
            'Failed to load %r: %s. '
            'Returning empty tactic map.',
            _TACTICS_YAML,
            exception,
        )
        return {}
    return dict(data.get('tactics', {}))


TACTIC_TO_ARTEFACTS: dict[str, dict] = (
    _load_tactic_to_artefacts()
)

TACTIC_ARTEFACT_KEYWORDS: dict[str, frozenset[str]] = {
    tid: frozenset(
        extract_keywords(
            ' '.join(tactic.get('artefacts', []))
        )
    )
    for tid, tactic in TACTIC_TO_ARTEFACTS.items()
}


def build_tactic_checklist(
    tactic_ids: list[str],
    schema_data_types: list[str] | None = None,
) -> str:
    """Build a tactic evidence checklist for decomposition.

    For each tactic, lists the artefacts and event IDs
    that should be investigated. When ``schema_data_types``
    is provided, tactics whose required data types are
    entirely absent from the schema are excluded so the
    prompt stays focused on answerable questions.

    Args:
        tactic_ids (list[str]): MITRE tactic IDs
            (e.g. ``['TA0001', 'TA0008']``).
        schema_data_types (list[str] | None): Data types
            present in the sketch. When None, no filtering.

    Returns:
        Multi-line checklist string for the decomposer.
        Empty string when no tactics match available data.
    """
    schema_set: set[str] | None = None
    if schema_data_types is not None:
        schema_set = set(schema_data_types)

    lines: list[str] = []
    for tid in tactic_ids:
        tactic = TACTIC_TO_ARTEFACTS.get(tid)
        if tactic is None:
            continue

        if schema_set is not None:
            has_data = any(
                any(
                    sdt.startswith(tdt)
                    for sdt in schema_set
                )
                for tdt in tactic['data_types']
            )
            if not has_data:
                continue

        header = '{0} ({1})'.format(
            tactic['name'], tid,
        )
        items = []
        for art in tactic['artefacts']:
            items.append('  - {0}'.format(art))
        if tactic['event_ids']:
            items.append(
                '  Event IDs: {0}'.format(
                    ', '.join(
                        str(e)
                        for e in tactic['event_ids']
                    )
                )
            )
        lines.append(header)
        lines.extend(items)

    return '\n'.join(lines)


def describe_data_types(
    data_types: list[str],
) -> list[tuple[str, str]]:
    """Return human-readable descriptions for plaso data_types.

    Matches each raw data_type against ``DATA_TYPE_MAP`` by
    prefix and returns ``(data_type, description)`` pairs.
    Unknown data_types are returned with an empty description
    so the caller can still surface them.

    Args:
        data_types (list[str]): Raw plaso data_type strings.

    Returns:
        List of (data_type, description) tuples in the same
        order as the input.
    """
    described: list[tuple[str, str]] = []
    for data_type in data_types:
        if not data_type:
            continue
        match = ''
        for prefix, label, _category in DATA_TYPE_MAP:
            if data_type.startswith(prefix):
                match = label
                break
        described.append((data_type, match))
    return described


def summarise_data_coverage(
    data_types: list[str],
) -> str:
    """Return a categorical forensic coverage breakdown.

    Categorises the data_types present into MITRE-aligned
    forensic buckets and reports which artefacts support
    each category.  This is more actionable than a flat
    ``yes/no`` per category because the LLM can reason
    about which specific artefacts are available.

    Args:
        data_types (list[str]): Raw plaso data_type strings.

    Returns:
        Multi-category coverage line, e.g.
        ``'execution: yes (windows:prefetch, windows:sysmon);
        credential_access: no; lateral_movement: partial
        (windows:evtx)'``.
    """
    category_sources: dict[str, list[str]] = {
        cat: [] for cat in FORENSIC_CATEGORIES
    }
    for data_type in data_types:
        if not data_type:
            continue
        for prefix, _label, category in DATA_TYPE_MAP:
            if data_type.startswith(prefix):
                if category in category_sources:
                    category_sources[category].append(
                        data_type
                    )
                break

    parts: list[str] = []
    for cat in FORENSIC_CATEGORIES:
        sources = category_sources[cat]
        if not sources:
            parts.append('{0}: no'.format(cat))
        else:
            unique = sorted(set(sources))[:3]
            parts.append(
                '{0}: yes ({1})'.format(
                    cat, ', '.join(unique),
                )
            )
    return '; '.join(parts)


_CATEGORY_FORENSIC_WEIGHT: dict[str, float] = {
    'credential_access': 0.9,
    'impact': 0.85,
    'defense_evasion': 0.75,
    'lateral_movement': 0.8,
    'execution': 0.7,
    'persistence': 0.7,
    'privilege_escalation': 0.75,
    'exfiltration': 0.8,
    'command_and_control': 0.7,
    'initial_access': 0.65,
    'discovery': 0.4,
    'collection': 0.5,
    'cloud_audit': 0.6,
    'detection': 0.5,
}


FORENSIC_SYNONYMS: dict[str, set[str]] = {
    'rdp': {'remote', 'desktop', 'mstsc', 'terminal'},
    'remote': {'rdp'},
    'ssh': {'secure', 'shell', 'openssh'},
    'logon': {'login', 'authentication', 'signin'},
    'login': {'logon', 'authentication', 'signin'},
    'credential': {'cred', 'password', 'secret'},
    'cred': {'credential', 'password'},
    'lateral': {'movement', 'pivot', 'spread'},
    'persistence': {'backdoor', 'implant', 'foothold'},
    'exfiltration': {'exfil', 'staging', 'upload'},
    'powershell': {'pwsh', 'posh'},
    'scheduled': {'schtask', 'task', 'cron', 'timer'},
    'service': {'svc', 'daemon', 'systemd'},
    'registry': {'reg', 'hklm', 'hkcu'},
    'prefetch': {'pf', 'superfetch'},
    'firewall': {'netfilter', 'iptables', 'nftables'},
    'browser': {'chrome', 'firefox', 'edge', 'safari'},
    'malware': {'trojan', 'beacon', 'implant', 'rat'},
    'dump': {'dumping', 'extract', 'harvest'},
    'wmi': {'wmic', 'cimv2'},
    'psexec': {'paexec', 'remcom', 'smbexec'},
}


def _expand_with_synonyms(
    keywords: set[str],
) -> set[str]:
    """Expand a keyword set with forensic synonyms."""
    expanded = set(keywords)
    for kw in keywords:
        synonyms = FORENSIC_SYNONYMS.get(kw)
        if synonyms:
            expanded |= synonyms
    return expanded


def _success_bonus(rate: float) -> float:
    """Map a learned template success rate to a ranking bonus.

    ``rate`` is the fraction of past uses of a template (on a
    matching schema) that produced a relevant finding, as
    recorded in ``MemoryAgent``'s ``query_outcomes`` table.
    The bonus centres at the neutral 0.5 rate (returning 0.0)
    and scales linearly to ``+1.0`` at a perfect rate and
    ``-1.0`` at a consistently-irrelevant one.

    The ``+/-1.0`` clamp is deliberate: it keeps the learned
    signal a tie-breaker that can nudge a template past at most
    one keyword-overlap step, never an override that resurrects
    a weak lexical match. Templates with no recorded rate (or
    fewer than the observation floor enforced upstream by
    ``get_template_success_rates``) receive no bonus and rank
    exactly as before.

    Args:
        rate (float): Success rate in ``[0.0, 1.0]``.

    Returns:
        A bounded bonus in ``[-1.0, 1.0]``.
    """
    return max(-1.0, min(1.0, 2.0 * (rate - 0.5)))


@dataclasses.dataclass(frozen=True)
class QueryTemplate:
    """A proven forensic query pattern.

    ``filter`` is the backend-neutral form (``backends.filters``);
    ``native_query`` is TSQ text kept for patterns the neutral
    form cannot express. ``query_string`` renders whichever is set
    in the active backend's dialect.
    """

    name: str
    description: str
    native_query: str
    data_types: tuple[str, ...]
    mitre_techniques: tuple[str, ...]
    category: str
    forensic_weight: float = 0.5
    source: str = 'manual'
    sigma_id: str = ''
    filter: object = None
    title: str = ''
    author: str = ''
    reference: str = ''
    license: str = ''
    # Templates an analyst runs next when this one matches (``next:``).
    follow_with: tuple[str, ...] = ()

    @property
    def attribution(self) -> str:
        """Credit line for matches, required by the rule's licence.

        DRL 1.1 (Sigma) requires that output based on a rule's
        matches name the rule's author. Empty for our own templates.
        """
        if not self.author:
            return ''
        return (
            'Detection credit: {0:s} rule "{1:s}" by {2:s} '
            '({3:s}{4:s}).'
        ).format(
            self.source.capitalize() if self.source else 'Upstream',
            self.title or self.name, self.author,
            self.license or 'licence unstated',
            ', ' + self.reference if self.reference else '',
        )

    @property
    def query_string(self) -> str:
        """The query in the active backend's dialect."""
        if self.filter is not None:
            # pylint: disable-next=import-outside-toplevel
            from ghost_investigator import backends
            return backends.compile_filter(self.filter)
        return self.native_query


def _template_filter(entry: dict):
    """The ``filter:`` block of a template entry as a ``FilterExpr``."""
    raw = entry.get('filter')
    if not raw:
        return None
    # pylint: disable-next=import-outside-toplevel
    from ghost_investigator.backends import filters
    try:
        return filters.from_dict(raw)
    except ValueError as exception:
        logger.warning('Template %r has a bad filter: %s',
                       entry.get('name', '?'), exception)
        return None


class QueryTemplateLibrary:
    """Recalls proven query templates by keyword and MITRE match.

    Loads templates from a YAML file on first access and
    caches them for the lifetime of the process.
    """

    def __init__(
        self,
        yaml_path: Path | None = None,
        drop_in_dir: Path | None = None,
    ) -> None:
        """Initialise the library.

        Args:
            yaml_path (Path | None): Path to the main YAML
                file.  Defaults to the built-in library
                shipped with the package.
            drop_in_dir (Path | None): Directory containing
                additional ``*.yaml`` / ``*.yml`` template
                files (e.g. Sigma-derived).  Defaults to
                ``data/templates.d/``.
        """
        self._yaml_path = yaml_path or _TEMPLATE_YAML
        self._drop_in_dir = (
            drop_in_dir or _TEMPLATES_DROP_IN_DIR
        )
        self._templates: list[QueryTemplate] | None = None
        self._technique_index: (
            dict[str, list[QueryTemplate]] | None
        ) = None
        self._keyword_cache: dict[
            str, set[str]
        ] = {}
        self._seen_names: set[str] = set()

    def _load(self) -> None:
        """Load templates from YAML files (lazy, once).

        Reads the main template YAML and then all YAML
        files in the ``templates.d/`` drop-in directory.
        Templates with duplicate names are skipped.
        """
        if self._templates is not None:
            return
        self._templates = []
        self._technique_index = {}
        self._seen_names = set()

        self._load_yaml(self._yaml_path)

        if self._drop_in_dir.is_dir():
            extras = (
                list(self._drop_in_dir.glob('*.yaml'))
                + list(self._drop_in_dir.glob('*.yml'))
            )
            for path in sorted(extras):
                self._load_yaml(path)

        logger.debug(
            'Loaded %d query templates.',
            len(self._templates),
        )

    def _load_yaml(self, path: Path) -> None:
        """Load templates from a single YAML file."""
        try:
            with open(path, encoding='utf-8') as fh:
                data = yaml.load(fh, Loader=_YamlLoader)
        except (OSError, yaml.YAMLError) as exc:
            logger.warning(
                'Failed to load query templates '
                'from %s: %s',
                path, exc,
            )
            return
        if not isinstance(data, dict):
            return
        for entry in data.get('templates', []):
            name = entry.get('name', '')
            if not name or name in self._seen_names:
                continue
            self._seen_names.add(name)
            tmpl = QueryTemplate(
                name=name,
                description=entry.get(
                    'description', ''
                ),
                native_query=entry.get(
                    'query_string', ''
                ) or '',
                filter=_template_filter(entry),
                title=str(entry.get('sigma_title', '') or ''),
                author=str(entry.get('author', '') or ''),
                reference=str(entry.get('reference', '') or ''),
                license=str(entry.get('license', '') or ''),
                data_types=tuple(
                    entry.get('data_types', [])
                ),
                mitre_techniques=tuple(
                    entry.get('mitre_techniques', [])
                ),
                category=entry.get('category', ''),
                forensic_weight=float(
                    entry.get(
                        'forensic_weight',
                        _CATEGORY_FORENSIC_WEIGHT.get(
                            entry.get('category', ''),
                            0.5,
                        ),
                    )
                ),
                source=entry.get('source', 'manual'),
                sigma_id=entry.get('sigma_id', ''),
                follow_with=tuple(entry.get('next', []) or []),
            )
            self._templates.append(tmpl)
            self._keyword_cache[tmpl.name] = set(
                extract_keywords(
                    '{0} {1} {2}'.format(
                        tmpl.name,
                        tmpl.description,
                        tmpl.category,
                    )
                )
            )
            for tech in tmpl.mitre_techniques:
                self._technique_index.setdefault(
                    tech, [],
                ).append(tmpl)

    def recall(
        self,
        sub_question: str,
        schema_data_types: list[str] | None = None,
        success_rates: dict[str, float] | None = None,
    ) -> list[QueryTemplate]:
        """Recall templates matching a sub-question.

        Matches by keyword overlap between the question
        and each template's name + description. When
        ``schema_data_types`` is provided, templates whose
        required data_types are absent from the schema are
        excluded. When ``success_rates`` is provided, ranking
        is boosted by learned per-template success (see
        ``recall_with_scores``).

        Args:
            sub_question (str): The forensic sub-question.
            schema_data_types (list[str] | None): Data
                types present in the sketch. When None,
                no data-type filtering is applied.
            success_rates (dict[str, float] | None): Optional
                template name to success-rate map used to
                rank the capped result set.

        Returns:
            Up to ``_MAX_RECALL_RESULTS`` matching
            templates, sorted by composite relevance.
        """
        return [
            t
            for _, t in self.recall_with_scores(
                sub_question, schema_data_types, success_rates,
            )
        ]

    def recall_with_scores(
        self,
        sub_question: str,
        schema_data_types: list[str] | None = None,
        success_rates: dict[str, float] | None = None,
    ) -> list[tuple[int, QueryTemplate]]:
        """Recall templates with their keyword-overlap scores.

        Same matching as ``recall(...)``; callers also receive
        each template's overlap score so they can decide
        whether the match is strong enough to act on (e.g.,
        short-circuit the LLM craft path).

        When ``success_rates`` is supplied, candidates are
        ranked by a composite of keyword overlap plus a bounded
        learned-success bonus (``_success_bonus``) so templates
        that have historically produced relevant findings on a
        matching schema float toward the top of the capped
        result set. The composite governs ordering only; the
        returned first tuple element remains the raw integer
        overlap so downstream gates (e.g. the short-circuit
        overlap threshold) keep their original semantics. When
        ``success_rates`` is ``None`` or empty, ordering is
        byte-identical to the pre-learning behaviour.

        Args:
            sub_question (str): The forensic sub-question.
            schema_data_types (list[str] | None): Data
                types present in the sketch. When None,
                no data-type filtering is applied.
            success_rates (dict[str, float] | None): Optional
                map of template name to success rate in
                ``[0.0, 1.0]`` (typically from
                ``MemoryAgent.get_template_success_rates``).
                Templates absent from the map receive no
                bonus.

        Returns:
            Up to ``_MAX_RECALL_RESULTS`` ``(overlap,
            template)`` pairs, sorted by composite score
            descending.
        """
        self._load()
        if not self._templates:
            return []

        question_kw = set(
            extract_keywords(sub_question)
        )
        if not question_kw:
            return []
        expanded_kw = _expand_with_synonyms(question_kw)

        schema_set: set[str] | None = None
        if schema_data_types is not None:
            schema_set = set(schema_data_types)

        scored: list[tuple[float, int, QueryTemplate]] = []
        for tmpl in self._templates:
            if schema_set is not None and tmpl.data_types:
                has_match = any(
                    any(
                        schema_dt.startswith(tdt)
                        for schema_dt in schema_set
                    )
                    for tdt in tmpl.data_types
                )
                if not has_match:
                    continue

            tmpl_kw = self._keyword_cache.get(
                tmpl.name, set()
            )
            overlap = len(expanded_kw & tmpl_kw)
            if overlap == 0:
                continue
            composite = float(overlap)
            if success_rates:
                rate = success_rates.get(tmpl.name)
                if rate is not None:
                    composite += _success_bonus(rate)
            scored.append((composite, overlap, tmpl))

        scored.sort(key=lambda x: x[0], reverse=True)
        return [
            (overlap, tmpl)
            for _composite, overlap, tmpl in scored[
                :_MAX_RECALL_RESULTS
            ]
        ]

    def recall_by_technique(
        self, technique_id: str,
    ) -> list[QueryTemplate]:
        """Recall templates tagged with a MITRE technique.

        Args:
            technique_id (str): MITRE technique ID
                (e.g. ``T1059.001``).

        Returns:
            List of matching templates.
        """
        self._load()
        if self._technique_index is None:
            return []
        return list(
            self._technique_index.get(
                technique_id, []
            )
        )

    def follow_ups(self, rows: list[dict]) -> list[QueryTemplate]:
        """Templates to run next, given events a finding cites.

        A template with ``next:`` names follow-ups; it fires when one
        of ``rows`` matches its filter. Templates whose filter uses a
        field the row lacks are skipped rather than guessed.
        """
        from ghost_investigator.backends import filters
        self._load()
        by_name = {t.name: t for t in self._templates or []}
        out: list[QueryTemplate] = []
        for tmpl in self._templates or []:
            if not tmpl.follow_with or tmpl.filter is None:
                continue
            needed = filters.fields_of(tmpl.filter)
            if not any(needed <= row.keys()
                       and filters.evaluate(tmpl.filter, row)
                       for row in rows):
                continue
            for name in tmpl.follow_with:
                follow = by_name.get(name)
                if follow is not None and all(
                        o.name != name for o in out):
                    out.append(follow)
        return out

    def format_for_prompt(
        self, templates: list[QueryTemplate],
    ) -> str:
        """Format templates as a compact string for LLM input.

        Args:
            templates (list[QueryTemplate]): Templates to
                format.

        Returns:
            Multi-line string suitable for injection into a
            CraftQuery prompt. Empty string when no
            templates are provided.
        """
        if not templates:
            return ''
        lines: list[str] = []
        for tmpl in templates:
            line = '{0}: {1}'.format(
                tmpl.name, tmpl.description[:120],
            )
            line = '{0}\n  query: {1}'.format(
                line, tmpl.query_string[:200],
            )
            if tmpl.mitre_techniques:
                line = '{0}\n  ATT&CK: {1}'.format(
                    line,
                    ', '.join(tmpl.mitre_techniques),
                )
            lines.append(line)
        return '\n'.join(lines)


@dataclasses.dataclass(frozen=True)
class PlaybookStep:
    """A single step in an investigation playbook."""

    step: str
    description: str
    priority: int = 2


@dataclasses.dataclass(frozen=True)
class InvestigationPlaybook:
    """Structured investigation checklist for an incident type."""

    name: str
    description: str
    keywords: tuple[str, ...]
    tactics: tuple[str, ...]
    checklist: tuple[PlaybookStep, ...]


class PlaybookLibrary:
    """Load and match investigation playbooks.

    Playbooks guide DecomposeQuestion to produce
    sub-questions that follow a structured investigation
    methodology for common incident types.
    """

    def __init__(
        self,
        yaml_path: Path | None = None,
    ) -> None:
        self._playbooks: list[InvestigationPlaybook] = []
        self._load(yaml_path or _PLAYBOOKS_YAML)

    def _load(self, path: Path) -> None:
        """Load playbooks from YAML."""
        try:
            raw = yaml.safe_load(path.read_text('utf-8'))
        except OSError:
            logger.debug(
                'Playbooks file not found: %s', path,
            )
            return
        if not isinstance(raw, dict):
            return
        for entry in raw.get('playbooks', []):
            steps: list[PlaybookStep] = []
            for step_entry in entry.get('checklist', []):
                steps.append(
                    PlaybookStep(
                        step=step_entry.get('step', ''),
                        description=step_entry.get(
                            'description', '',
                        ),
                        priority=step_entry.get(
                            'priority', 2,
                        ),
                    )
                )
            self._playbooks.append(
                InvestigationPlaybook(
                    name=entry.get('name', ''),
                    description=entry.get(
                        'description', '',
                    ),
                    keywords=tuple(
                        entry.get('keywords', []),
                    ),
                    tactics=tuple(
                        entry.get('tactics', []),
                    ),
                    checklist=tuple(steps),
                )
            )

    def match(
        self,
        question: str,
        tactic_ids: list[str] | None = None,
    ) -> InvestigationPlaybook | None:
        """Find the best matching playbook.

        Uses keyword overlap first, then tactic overlap
        as a tiebreaker.

        Args:
            question: The investigation question.
            tactic_ids: MITRE tactic IDs from the
                classifier. Optional.

        Returns:
            Best matching playbook, or None.
        """
        question_lower = question.lower()
        tactic_set = set(tactic_ids) if tactic_ids else set()
        best: InvestigationPlaybook | None = None
        best_score = 0
        for pb in self._playbooks:
            kw_hits = sum(
                1 for kw in pb.keywords
                if kw in question_lower
            )
            tactic_hits = (
                len(tactic_set & set(pb.tactics))
                if tactic_set else 0
            )
            score = kw_hits * 3 + tactic_hits
            if score > best_score:
                best_score = score
                best = pb
        if best_score < 2:
            return None
        return best

    def format_for_prompt(
        self,
        playbook: InvestigationPlaybook,
    ) -> str:
        """Format a playbook as context for decomposition.

        Args:
            playbook: The matched playbook.

        Returns:
            Multi-line string describing the playbook
            steps in priority order.
        """
        lines: list[str] = [
            'Investigation playbook: {0}'.format(
                playbook.name,
            ),
            playbook.description,
            '',
        ]
        sorted_steps = sorted(
            playbook.checklist,
            key=lambda s: s.priority,
        )
        for idx, step in enumerate(sorted_steps, 1):
            lines.append(
                '{0}. [P{1}] {2}: {3}'.format(
                    idx,
                    step.priority,
                    step.step,
                    step.description[:150],
                )
            )
        return '\n'.join(lines)


# --------------------------------------------------------------------
# Evidence visibility matrix — deterministic classification of what
# DFIR artifact classes are present vs. absent in a sketch so both
# investigators and reports state explicit blind-spot caveats.
# --------------------------------------------------------------------

_VISIBILITY_RULES: tuple[tuple[str, str, tuple[str, ...], str], ...] = (
    (
        'host_event_logs',
        'Host event logs (EVTX / syslog / auditd)',
        (
            'windows:evtx', 'syslog', 'linux:audit', 'auditd',
            'macos:unified_logging', 'asl:', 'winevt',
        ),
        'No host event logs ingested — process creation, logon, and '
        'service-installation events cannot be observed directly.',
    ),
    (
        'filesystem_timeline',
        'Filesystem & USN journal timeline',
        (
            'fs:stat', 'fs:ntfs', 'ntfs:', 'filestat', 'mft', 'usn',
        ),
        'No filesystem or NTFS USN timeline ingested — file creation, '
        'moves/renames, deletions, and timestomping cannot be verified.',
    ),
    (
        'registry_and_persistence',
        'Registry & persistence snapshots (Registry / Autoruns / cron)',
        (
            'windows:registry', 'windows:autoruns', 'autoruns',
            'plist', 'launchd', 'cron', 'systemd', 'windows:task',
        ),
        'No registry or persistence snapshots ingested — Run keys, '
        'services, and scheduled tasks may not be fully visible.',
    ),
    (
        'execution_artifacts',
        'Execution artifacts (Prefetch / Amcache / Shimcache / BAM)',
        (
            'windows:prefetch', 'amcache', 'appcompatcache', 'shimcache',
            'userassist', 'bam:', 'srum', 'pca:',
        ),
        'No dedicated execution artifacts (Prefetch/Amcache/Shimcache) '
        'ingested — program execution absence cannot be proven from '
        'filesystem metadata alone.',
    ),
    (
        'browser_and_shell',
        'Browser history & interactive shell artifacts (LNK / JumpLists)',
        (
            'webhist', 'webcache', 'chrome:', 'firefox:', 'safari:',
            'msie:', 'edge:', 'windows:lnk', 'olecf:dest_list',
            'shellbags', 'recentdocs', 'windows:shell',
        ),
        'No browser or interactive shell artifacts (LNK/JumpLists/'
        'WebCache) ingested — user file browsing and downloads may not '
        'be directly observable.',
    ),
    (
        'network_metadata',
        'Network flow & protocol metadata (conn / HTTP / TLS / DNS / RDP)',
        (
            'network:', 'zeek:', 'bro:', 'suricata:', 'pcap:',
            'netflow:', 'firewall:', 'proxy:',
        ),
        'No network flow or protocol logs ingested — external scans, '
        'C2 beacons, and exfiltration channels cannot be verified from '
        'network telemetry.',
    ),
    (
        'packet_payloads_and_decryption',
        'Full packet payloads / decrypted TLS or C2 streams',
        (
            'network:payload', 'pcap:decrypted', 'tls:decrypted',
            'c2:decrypted',
        ),
        'No decrypted TLS/C2 streams or raw packet payloads ingested — '
        'encrypted or opaque network transfers can only be attributed '
        'by timing/size correlation (label as inferred, not observed).',
    ),
    (
        'memory_forensics',
        'Memory forensics (Volatility / process injection / live strings)',
        (
            'volatility:', 'memory:', 'memdump:', 'rekall:',
        ),
        'No memory forensics ingested — in-memory process injection, '
        'process migration (e.g. spoolsv.exe), and unencrypted memory '
        'strings cannot be observed directly.',
    ),
    (
        'file_contents',
        'Raw file contents & binary/script decompilation',
        (
            'file:content', 'artifact:extracted', 'openrelik:extract',
        ),
        'Timeline stores file metadata/hashes rather than raw file '
        'contents — exact script payloads, archive contents, and '
        'decompiled binary behavior require separate file extraction.',
    ),
)


def assess_visibility(
    data_sources: list[str] | tuple[str, ...],
) -> dict[str, list[str]]:
    """Classify sketch ``data_sources`` into present and missing DFIR tiers.

    Deterministic, zero-LLM assessment that highlights evidence
    boundaries (such as missing memory dumps, raw file contents, or
    decrypted C2 payloads) so analysts and reports include explicit
    caveats.

    Args:
        data_sources: ``data_type`` values present in the sketch.

    Returns:
        Dict with ``present`` (category keys), ``missing`` (category
        keys), ``present_labels`` (human labels), ``missing_labels``
        (human labels), and ``caveats`` (concise blind-spot strings).
    """
    lowered = [str(s).lower() for s in (data_sources or ()) if s]
    present: list[str] = []
    missing: list[str] = []
    present_labels: list[str] = []
    missing_labels: list[str] = []
    caveats: list[str] = []

    for key, label, prefixes, caveat in _VISIBILITY_RULES:
        matched = any(
            any(src.startswith(pref) or pref in src for pref in prefixes)
            for src in lowered
        )
        if matched:
            present.append(key)
            present_labels.append(label)
        else:
            missing.append(key)
            missing_labels.append(label)
            caveats.append(caveat)

    return {
        'present': present,
        'missing': missing,
        'present_labels': present_labels,
        'missing_labels': missing_labels,
        'caveats': caveats,
    }
