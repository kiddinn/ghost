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
"""Prompt text that teaches the query writer TSQ.

Static so it can sit in a cached prompt prefix.
"""

TSQ_REFERENCE = '''\
TSQ QUERY LANGUAGE (Timesketch). Not Lucene: read the traps first.

TRAPS (queries that run but silently return the wrong events)
- field:value matches the WHOLE field value (case-insensitive).
  message:mimikatz matches only a message that is exactly "mimikatz".
  For a substring use wildcards: message:*mimikatz*
- Substrings containing spaces, quotes, * or ?: use a regex,
  message:/net user .* \\/add/i  (RE2; escape / as \\/; i = ignore case).
  message:*net user* is WRONG (it means message:*net AND user*).
- Quote field names: "event_identifier":4624. An unquoted name the
  sketch lacks silently turns into a free-text search for the whole
  "name:value" string.
- data_type values need no escaping when quoted: "data_type":"windows:evtx:record"

TERMS
  svchost                 substring of the message or any field (case-insensitive)
  "Service Control"       substring phrase, message or any field
  "field":"Value"         whole-field match, case-insensitive
  "field":="Value"        whole-field match, case-sensitive
  "field":*part*          substring;  "field":pre*  prefix;  ? = one char
  "field":/re2/i          regular expression
  "field":*               field present and non-empty
  "field":("a" OR "b")    any of several values
  "size":[10 TO 100]      inclusive range ({} exclusive, * open);
  size>=1000  "field"!="x"  comparisons
  datetime:["2026-01-01T00:00:00" TO "2026-01-02T00:00:00"]   UTC time range
  after:2026-01-01 before:"2026-01-02 12:00"   (after inclusive, before exclusive)

BOOLEANS
  a b (implicit AND), AND, OR, NOT / - / !, parentheses for grouping.

PIPES (optional, after the search; each returns a table of at most 1,000 rows)
  | top 20 "field"                   most frequent non-empty values (columns: field, count)
  | count by "field" | sort -count   grouped counts, including empty values
  | stats count(), distinct(user) by host
  | count by bucket(timestamp, 1h) as bucket | sort bucket    histogram
  | dedup host | fields timestamp, host, message
  | near "event_identifier":4104 within 5m by host
  | sequence step1 then step2 within 5m by host
  | gaps 10 by host                  longest silent intervals
  | let u = parse_url(url) | top 10 u.host
  Functions: lower, upper, substr, split, extract(s,/re/), base64, hex,
  url_decode, entropy, hour, day, from_epoch, from_filetime, parse_url,
  parse_path, parse_cmdline, parse_ip, parse_kv, parse_json.

BUILT-IN FIELDS: datetime (alias timestamp), message, data_type,
timeline_id, event_id. Every other field is a per-event attribute.
'''
