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
"""Deterministic canonicalization rules for entity identifiers.

A single real-world actor or asset appears under many identifier
forms across a sketch. Folding them to one canonical form is what
lets the orchestrator merge findings that refer to the same
underlying entity instead of tracking `jdoe`, `CORP\\jdoe`, and
`S-1-5-21-…-1104` as three separate actors.

Each rule here is a pure function: same input → same output, no
I/O, no global state. Step 8.4 stacks an in-memory identity map
on top of these rules; Step 8.5 persists the map to SQLite.

Canonical-form conventions (stable across the codebase):

- **user** — short username, lowercased, no domain prefix.
  ``CORP\\JDoe`` → ``jdoe``. SIDs are kept as-is because there
  is no lossless short form; resolution to username happens by
  pairing Security-4624 + 4672 evidence in Step 8.4.
- **host** — FQDN when available (``web-01.corp.tld``);
  otherwise the short hostname lowercased. An IPv4 address is
  never the canonical form of a host — hosts and IPs are
  distinct entity types.
- **ip** — IPv4 dotted-quad. IPv6-mapped forms like
  ``::ffff:10.0.1.42`` collapse to ``10.0.1.42``; other IPv6
  addresses canonicalise to their lowercase compressed form.
- **email** — full ``local@domain`` lowercased.
- **domain** — lowercased, trailing dot stripped.
"""

from __future__ import annotations

import ipaddress
import re


_SID_RE = re.compile(
    r'^S-\d-(?:\d+-)*\d+$', re.IGNORECASE,
)
_EMAIL_RE = re.compile(
    r'^[^@\s]+@[^@\s]+\.[^@\s]+$',
)
_DOMAIN_PREFIX_RE = re.compile(
    r'^[^\\/@]+[\\/]',
)


def canonicalize_user(value: str) -> str:
    """Normalise a username identifier.

    Strips Windows domain prefixes (``CORP\\jdoe`` and
    ``CORP/jdoe``) and lowercases the short form. SIDs are
    preserved as-is (upper-cased for stability).
    """
    stripped = (value or '').strip()
    if not stripped:
        return ''
    if _SID_RE.match(stripped):
        return stripped.upper()
    if '@' in stripped and _EMAIL_RE.match(stripped):
        # Email form of a username → use local part as the
        # short canonical form. Email-as-canonical is handled
        # by canonicalize_email for the email entity type.
        return stripped.split('@', 1)[0].lower()
    # Strip ``DOMAIN\\user`` or ``DOMAIN/user``.
    match = _DOMAIN_PREFIX_RE.match(stripped)
    if match:
        stripped = stripped[match.end():]
    return stripped.lower()


def is_sid(value: str) -> bool:
    """Return ``True`` when ``value`` looks like a Windows SID."""
    if not value:
        return False
    return bool(_SID_RE.match(value.strip()))


def canonicalize_host(value: str) -> str:
    """Normalise a host identifier.

    Lowercases and strips a trailing dot. Does not attempt to
    promote a short name to FQDN — callers merge the short form
    as an alias once an FQDN is observed (see
    :func:`merge_host_aliases`).
    """
    stripped = (value or '').strip().lower()
    if stripped.endswith('.'):
        stripped = stripped[:-1]
    return stripped


def merge_host_aliases(first: str, second: str) -> str:
    """Pick the canonical host form when two aliases are seen.

    Prefers the form with a dot (FQDN-shaped) over a short
    name. Ties go to the lexicographically smaller form so
    the decision is deterministic.
    """
    left = canonicalize_host(first)
    right = canonicalize_host(second)
    if not left:
        return right
    if not right:
        return left
    left_is_fqdn = '.' in left
    right_is_fqdn = '.' in right
    if left_is_fqdn and not right_is_fqdn:
        return left
    if right_is_fqdn and not left_is_fqdn:
        return right
    return min(left, right)


def canonicalize_ip(value: str) -> str:
    """Normalise an IP identifier.

    IPv6-mapped IPv4 addresses (``::ffff:10.0.1.42``) collapse
    to their IPv4 dotted-quad. Other IPv6 addresses render in
    lowercase compressed form. Invalid input returns the
    trimmed lowercase string unchanged.
    """
    stripped = (value or '').strip()
    if not stripped:
        return ''
    try:
        addr = ipaddress.ip_address(stripped)
    except ValueError:
        return stripped.lower()
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return addr.compressed.lower()
    return str(addr)


def canonicalize_email(value: str) -> str:
    """Normalise an email identifier.

    Lowercases and trims. Input that doesn't match a basic
    ``local@domain.tld`` shape returns the stripped lowercase
    string unchanged so callers can still use it as-is.
    """
    stripped = (value or '').strip().lower()
    return stripped


def canonicalize_domain(value: str) -> str:
    """Normalise a DNS domain identifier."""
    stripped = (value or '').strip().lower()
    if stripped.endswith('.'):
        stripped = stripped[:-1]
    return stripped


_CANONICALIZERS = {
    'user': canonicalize_user,
    'username': canonicalize_user,
    'host': canonicalize_host,
    'hostname': canonicalize_host,
    'ip': canonicalize_ip,
    'ip_address': canonicalize_ip,
    'email': canonicalize_email,
    'domain': canonicalize_domain,
}


def canonicalize(entity_type: str, value: str) -> str:
    """Dispatch to the rule for ``entity_type``.

    Falls back to a lowercase-trimmed value for unknown types,
    so novel entity classes degrade gracefully rather than
    raising.
    """
    fn = _CANONICALIZERS.get(
        (entity_type or '').lower(),
    )
    if fn is None:
        return (value or '').strip().lower()
    return fn(value)
