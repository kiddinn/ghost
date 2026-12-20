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
"""PE extractor: targeted accessors for Windows PE artefacts.

Unlike the generic ``strings`` worker -- which dumps every printable
run from a binary -- this plugin uses :mod:`pefile` to surface
specific PE features the LLM commonly asks about: Authenticode
signer, VersionInfo metadata, import table, sections, embedded PDB
path, and the compile timestamp.

Named-field accessor model (rather than free-form pattern): the
LLM authors one of a fixed set of well-known field paths
documented in :attr:`PeExtractor.pattern_help`. The plugin
dispatches deterministically -- no string-parsing of the
pattern beyond the leading verb.
"""

from __future__ import annotations

import datetime
import logging
import re

from .base import EXTRACTION_READ_BYTE_CAP
from .registry import register


logger = logging.getLogger(__name__)


_PE_PROBE_BYTES = 1024
_VERSION_INFO_PREFIX = 'version_info.'

# Authenticode signer parsing. Without a PKCS7 ASN.1 dep
# (cryptography / asn1crypto), we extract the X.509 subject as
# printable ASCII inside the SECURITY directory blob. Subjects
# typically appear as "CN=...","O=...","OU=...","C=..." comma-
# separated. The regex captures the first RDN-shaped run.
_SIGNER_SUBJECT_RE = re.compile(
    rb'(?:CN|O|OU|C)='
    rb'[\x20-\x7e]{2,}',
)
# Limit how many distinct ASCII runs we surface, in subject order.
_SIGNER_RDN_MAX = 6


@register
class PeExtractor:
    """Field-based accessor for Windows PE files.

    Stays narrowly scoped: only fields commonly relevant to
    investigation questions ("who signed it", "what version is it",
    "when was it built"). Broader analysis (capa, yara, full
    disassembly) belongs to OpenRelik server-side workers, not to
    this in-process plugin.
    """

    name = 'pe'
    description = (
        'Targeted accessors for Windows PE (.exe / .dll / .sys) '
        'artefacts.'
    )
    pattern_help = (
        'Named field. One of: '
        '"authenticode_signer" (X.509 subject of code-signing cert), '
        '"version_info.<Key>" (e.g. "version_info.FileDescription", '
        '"version_info.OriginalFilename", "version_info.CompanyName"), '
        '"imports" (DLL!Symbol pairs), '
        '"sections" (section table), '
        '"pdb_path" (embedded PDB filename), '
        '"timestamp" (compile timestamp, ISO 8601).'
    )

    # ---- applies_to -----------------------------------------------

    def applies_to(self, local_path: str) -> bool:
        # MZ magic + best-effort confirm the PE signature is reachable.
        # Reject anything that doesn't look like a parsable PE before
        # the LLM proposes it.
        try:
            with open(local_path, 'rb') as fh:
                head = fh.read(_PE_PROBE_BYTES)
        except OSError:
            return False
        if not head.startswith(b'MZ') or len(head) < 0x40:
            return False
        # e_lfanew at offset 0x3c is the PE header pointer. If it
        # points into ``head`` we can sanity-check the PE signature.
        e_lfanew = int.from_bytes(head[0x3c:0x40], 'little')
        if 0 < e_lfanew < len(head) - 4:
            return head[e_lfanew:e_lfanew + 4] == b'PE\x00\x00'
        # Header beyond the probe -- assume valid; ``extract`` will
        # reject if pefile can't actually parse.
        return True

    # ---- extract --------------------------------------------------

    def extract(
        self,
        *,
        local_path: str,
        pattern: str,
        params: dict,
        max_output_chars: int,
    ) -> str:
        del params  # PE plugin ignores case_insensitive / min_len.
        pattern = (pattern or '').strip()
        if not pattern:
            return ''
        try:
            import pefile  # noqa: F401 -- imported lazily
        except ImportError:
            logger.warning(
                'pe: pefile package not available; plugin disabled.',
            )
            return ''

        try:
            pe = pefile.PE(local_path, fast_load=True)
        except (pefile.PEFormatError, OSError) as exc:
            logger.warning(
                'pe: cannot parse %s: %r', local_path, exc,
            )
            return ''
        try:
            result = self._dispatch(
                pe=pe,
                local_path=local_path,
                pattern=pattern,
            )
        finally:
            try:
                pe.close()
            except Exception:  # noqa: BLE001 -- defensive
                pass
        if not result:
            return ''
        return result[:max_output_chars]

    # ---- dispatch -------------------------------------------------

    def _dispatch(self, *, pe, local_path: str, pattern: str) -> str:
        """Route ``pattern`` to the right field accessor."""
        if pattern == 'authenticode_signer':
            return self._authenticode_signer(pe, local_path)
        if pattern == 'imports':
            return self._imports(pe)
        if pattern == 'sections':
            return self._sections(pe)
        if pattern == 'pdb_path':
            return self._pdb_path(pe)
        if pattern == 'timestamp':
            return self._timestamp(pe)
        if pattern.startswith(_VERSION_INFO_PREFIX):
            key = pattern[len(_VERSION_INFO_PREFIX):]
            return self._version_info(pe, key)
        logger.info(
            'pe: unknown field %r (see pattern_help for the set).',
            pattern,
        )
        return ''

    # ---- field accessors ------------------------------------------

    def _authenticode_signer(self, pe, local_path: str) -> str:
        """Scan SECURITY directory bytes for X.509 subject RDNs.

        Pragmatic: no ASN.1 dep. The X.509 subject DN appears as
        printable ASCII inside the PKCS7 blob (``CN=``, ``O=``,
        etc.). We surface the first few RDN-shaped runs in subject
        order. Works for the common case (single signing cert, ASCII
        subject); fails gracefully (returns '') for exotic certs.
        """
        try:
            pe.parse_data_directories(
                directories=[
                    pe.DIRECTORY_ENTRY[
                        'IMAGE_DIRECTORY_ENTRY_SECURITY'
                    ],
                ],
            )
        except Exception as exc:  # noqa: BLE001 -- defensive
            logger.info(
                'pe: SECURITY parse failed for %s: %r',
                local_path, exc,
            )
            return ''
        # The security directory entry is an attribute set by
        # parse_data_directories. Its content is the raw
        # WIN_CERTIFICATE blob.
        sec_dir = getattr(
            pe.OPTIONAL_HEADER, 'DATA_DIRECTORY', None,
        )
        if not sec_dir:
            return ''
        # Find IMAGE_DIRECTORY_ENTRY_SECURITY entry (index 4).
        try:
            security_entry = sec_dir[4]
        except (IndexError, TypeError):
            return ''
        offset = getattr(security_entry, 'VirtualAddress', 0)
        size = getattr(security_entry, 'Size', 0)
        if not offset or not size:
            return ''
        try:
            with open(local_path, 'rb') as fh:
                fh.seek(offset)
                blob = fh.read(min(size, EXTRACTION_READ_BYTE_CAP))
        except OSError as exc:
            logger.info(
                'pe: cannot read SECURITY blob for %s: %r',
                local_path, exc,
            )
            return ''
        # Skip 8-byte WIN_CERTIFICATE header (dwLength + wRevision
        # + wCertificateType) before scanning for RDN strings.
        if len(blob) > 8:
            blob = blob[8:]
        matches = _SIGNER_SUBJECT_RE.findall(blob)
        if not matches:
            return ''
        # Dedup while preserving order; cap to avoid noise from cert
        # chains (issuer DN, intermediate cert DN, etc.).
        seen: set[bytes] = set()
        rdns: list[str] = []
        for m in matches:
            if m in seen:
                continue
            seen.add(m)
            try:
                rdns.append(m.decode('ascii'))
            except UnicodeDecodeError:
                continue
            if len(rdns) >= _SIGNER_RDN_MAX:
                break
        return ', '.join(rdns)

    def _version_info(self, pe, key: str) -> str:
        """Look up a VersionInfo string by key (e.g. FileDescription)."""
        try:
            pe.parse_data_directories(
                directories=[
                    pe.DIRECTORY_ENTRY[
                        'IMAGE_DIRECTORY_ENTRY_RESOURCE'
                    ],
                ],
            )
        except Exception as exc:  # noqa: BLE001 -- defensive
            logger.info(
                'pe: RESOURCE parse failed: %r', exc,
            )
            return ''
        file_info = getattr(pe, 'FileInfo', None) or []
        # FileInfo can be a list-of-lists in newer pefile versions.
        for group in file_info:
            entries = (
                group if isinstance(group, list) else [group]
            )
            for entry in entries:
                if not hasattr(entry, 'StringTable'):
                    continue
                for table in entry.StringTable or []:
                    for raw_key, raw_value in (
                        table.entries.items()
                    ):
                        decoded_key = (
                            raw_key.decode(
                                'utf-8', errors='replace',
                            )
                            if isinstance(raw_key, bytes)
                            else str(raw_key)
                        )
                        if decoded_key != key:
                            continue
                        decoded_value = (
                            raw_value.decode(
                                'utf-8', errors='replace',
                            )
                            if isinstance(raw_value, bytes)
                            else str(raw_value)
                        )
                        return decoded_value.strip()
        return ''

    def _imports(self, pe) -> str:
        """Render the import table as ``dll!symbol`` lines."""
        try:
            pe.parse_data_directories(
                directories=[
                    pe.DIRECTORY_ENTRY[
                        'IMAGE_DIRECTORY_ENTRY_IMPORT'
                    ],
                ],
            )
        except Exception as exc:  # noqa: BLE001
            logger.info('pe: IMPORT parse failed: %r', exc)
            return ''
        entries = getattr(pe, 'DIRECTORY_ENTRY_IMPORT', None) or []
        if not entries:
            return ''
        lines: list[str] = []
        for module in entries:
            dll = (
                module.dll.decode('utf-8', errors='replace')
                if isinstance(module.dll, bytes)
                else str(module.dll or '')
            )
            for imp in (module.imports or []):
                name = imp.name
                if name is None:
                    sym = 'ord_{0}'.format(imp.ordinal)
                elif isinstance(name, bytes):
                    sym = name.decode('utf-8', errors='replace')
                else:
                    sym = str(name)
                lines.append('{0}!{1}'.format(dll, sym))
        return '\n'.join(lines)

    def _sections(self, pe) -> str:
        """Render the section table: ``name vsize=N rsize=N entropy=F``."""
        sections = getattr(pe, 'sections', None) or []
        if not sections:
            return ''
        lines: list[str] = []
        for section in sections:
            name = (
                section.Name.rstrip(b'\x00 ')
                .decode('utf-8', errors='replace')
            )
            try:
                entropy = section.get_entropy()
            except Exception:  # noqa: BLE001 -- pefile sometimes raises
                entropy = 0.0
            lines.append(
                'name={0} vsize={1} rsize={2} entropy={3:.2f}'.format(
                    name,
                    section.Misc_VirtualSize,
                    section.SizeOfRawData,
                    entropy,
                ),
            )
        return '\n'.join(lines)

    def _pdb_path(self, pe) -> str:
        """Extract the embedded PDB filename string."""
        try:
            pe.parse_data_directories(
                directories=[
                    pe.DIRECTORY_ENTRY[
                        'IMAGE_DIRECTORY_ENTRY_DEBUG'
                    ],
                ],
            )
        except Exception as exc:  # noqa: BLE001
            logger.info('pe: DEBUG parse failed: %r', exc)
            return ''
        for entry in (
            getattr(pe, 'DIRECTORY_ENTRY_DEBUG', None) or []
        ):
            payload = getattr(entry, 'entry', None)
            if payload is None:
                continue
            pdb_bytes = getattr(payload, 'PdbFileName', None)
            if not pdb_bytes:
                continue
            try:
                return (
                    pdb_bytes.rstrip(b'\x00')
                    .decode('utf-8', errors='replace')
                )
            except (UnicodeDecodeError, AttributeError):
                continue
        return ''

    def _timestamp(self, pe) -> str:
        """Return the FILE_HEADER timestamp as ISO 8601 UTC."""
        raw = getattr(
            getattr(pe, 'FILE_HEADER', None),
            'TimeDateStamp',
            None,
        )
        if raw is None:
            return ''
        try:
            ts = datetime.datetime.fromtimestamp(
                int(raw), tz=datetime.timezone.utc,
            )
        except (ValueError, OverflowError, OSError):
            return ''
        return ts.isoformat()
