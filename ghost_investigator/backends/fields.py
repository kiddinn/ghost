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
"""Field-name helpers shared by every dialect."""

def fuzzy_match_field(
    name: str,
    known: set[str],
) -> str | None:
    """Find a likely match for an unknown field name.

    Tries exact match, case-insensitive match, underscore
    variations, and common Timesketch field prefixes
    (``event_data.``, ``xml_string.``).

    Args:
        name (str): Unknown field name from a query.
        known (set[str]): Schema field names.

    Returns:
        Matching known name, or None when no match found.
    """
    if name in known:
        return name

    lower_known = {k.lower(): k for k in known}
    if name.lower() in lower_known:
        return lower_known[name.lower()]

    candidate = name.lower().replace('-', '_')
    if candidate in lower_known:
        return lower_known[candidate]

    for prefix in ('event_data.', 'xml_string.'):
        prefixed = '{0:s}{1:s}'.format(prefix, name)
        if prefixed in known:
            return prefixed
        if prefixed.lower() in lower_known:
            return lower_known[prefixed.lower()]

    suffix = '.' + name.lower()
    for key, original in lower_known.items():
        if key.endswith(suffix):
            return original

    return None
