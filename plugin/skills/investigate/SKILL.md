---
name: investigate
description: Run a Timesketch forensic investigation by shelling out to ghost --json-output, parse the structured result, and render findings inline in the conversation.
user-invocable: true
allowed-tools: Bash, Read
---

You are driving a Timesketch forensic investigation through the `ghost` CLI. The CLI is an AI-powered multi-agent investigator that discovers the sketch schema, decomposes the analyst's question into sub-questions, runs queries via the Timesketch API, and compiles a report with confidence-ranked findings and evidence pointers (event tags, and links that open the matching events in Timesketch).

Your job in this skill: take the analyst's natural-language request, translate it into a `ghost` invocation, run the tool, parse the JSON result, and present the findings conversationally so the analyst can ask follow-ups directly in the conversation.

## Step 1 — Parse the analyst's request

Extract:

- **Sketch ID** (required). If missing, ask the analyst for it. Do not guess.
- **Question** (required). The forensic question to investigate. Preserve the analyst's wording; do not paraphrase.
- **Config path** (optional). Only if the analyst has explicitly mentioned a YAML config or one is referenced in the project.
- **Follow-up intent**. If the analyst is continuing a previous investigation in the same conversation, use `--resume` to reuse the most recent checkpoint for that sketch.

Accept either slash-command form or conversational form:

```
/investigate --sketch AB12CD34EF Were there lateral movement events?
```

```
investigate sketch AB12CD34EF for lateral movement
```

## Step 2 — Run the CLI

Always use `--json-output` so you receive a structured result instead of terminal-formatted text. The CLI writes JSON to stdout and routes progress to stderr, so capture stdout.

Run `ghost` from the active Python environment (or activate the user's configured Ghost virtual environment if `ghost` is not on `PATH`):

```bash
ghost \
    --sketch-id <ID> \
    --question "<QUESTION>" \
    --json-output \
    --quiet
```

The CLI reads the server from `TIMESKETCH_SERVER_URL` (or `--server <URL>`) and the API key from `TIMESKETCH_API_KEY`; if either is missing it exits 2 with a message saying which. The sketch ID is the 10-character ID from the sketch URL (e.g. `AB12CD34EF`); an integer ID is rejected.

Add `--config <PATH>` if the analyst specified one. Add `--resume` if this is a follow-up in the same session. Do **not** pass `--hitl` in this skill — the conversation itself is the human-in-the-loop channel, and HITL prompts require a TTY that Bash subshells do not provide.

If the CLI returns a non-zero exit code, show the stderr output to the analyst verbatim and stop. Do not retry automatically.

## Step 3 — Parse and present the result

### Step 3a — Quick-answer rendering

If the JSON payload has `"kind": "quick_answer"`, the analyst's question was routed to the fast single-shot path. Render in this compact form:

```
**Q:** <question>
**A:** <answer>  *(confidence: <pct>%)*
Evidence: <comma-separated evidence_refs>            // skip line when empty
Source:   cached facts (no query run)                // when cached_only is true
> ⚠ <escalation_reason> — re-run with `--full` for a deeper investigation.   // only when escalation_recommended is true
```

Stop here when the payload is a quick answer.

### Step 3b — Investigation rendering

Render the investigation JSON (`overview`, `investigation`, `details`, `recommendations`, `unanswered_aspects`, `report`) inline as Markdown:

1. **Overview**: question, sketch, completion/iterations, overall confidence.
2. **Executive Summary**: `overview.executive_summary` verbatim.
3. **Investigation**: iterate `investigation` in order (`Q<n>`, hypothesis, outcome badge `PROVED`/`DISPROVED`/`INCONCLUSIVE`, confidence, inline `[verifier_verdict]`, and rationale).
4. **Details (on request)**: surface `evidence_summary`, `attempted_queries`, `evidence_refs`, `data_gap_notes`, and `tampering_risk` when asked for a specific `Q<n>`.
5. **Recommendations** and **Unanswered aspects** as bulleted lists.
6. **Verifier summary** when `report.verifications` shows any round.

## Step 4 — Follow-ups, hints, and side questions

- Refinement of the same question: run `ghost` again with `--resume`.
- Distinct question: run a fresh investigation without `--resume`.
- Hints while a run is going: `ghost --sketch-id <ID> --hint "<HINT>" --json-output`.
- Side question while a run is going: `ghost --sketch-id <ID> --ask "<QUESTION>" --json-output`.

## Step 5 — Report generation, accuracy checklist & attribution

Whenever you compile investigation findings into an external or shareable report (such as a Google Doc, Markdown document, or PDF):

1. **Run `audit_session` first (MCP mode):** Resolve or explicitly caveat every warning returned by `audit_session` before drafting the report.
2. **Verify protocols, never guess from ports:** Do not label port 443 traffic as HTTPS (`T1071.001`) unless `network:tls` or `app_proto` confirms a TLS handshake; otherwise report `"TCP/443 (non-TLS / unverified)"` and map `T1571` / `T1095`.
3. **Verify NTFS creation vs. move paths:** Same-volume NTFS moves preserve `$STANDARD_INFORMATION` timestamps; inspect USN `$J` rename, `.partial`, and `Downloads` records before stating a file was originally downloaded directly into `System32` / `Windows`.
4. **No open-ended `"etc."` lists:** Run `tsq_aggregate(count_by)` to cite exact distinct port, host, or file sets.
5. **Single canonical True UTC clock:** When both host and network timelines exist, run `check_clock_skew`, determine authoritative True UTC (via `TimeZoneInformation` / HTTP `Date:` / PCAP), and use **True UTC consistently across every section** (Chronology, IOCs, MITRE ATT&CK, and Notes), labeling any raw skewed host timestamp explicitly.
6. **Separate Observed vs. Inferred & include Evidence Boundaries:** Explicitly qualify timing/size correlations over opaque/encrypted C2 traffic as *inferred* (not direct plaintext observation). Keep scope titles honest to what was investigated (do not claim a "full end-to-end attack lifecycle" or "complete eradication IOCs" without sweeping Autoruns / Run keys and all hosts), and always include an **Evidence Boundaries & Caveats** section listing artifact classes not ingested (e.g. memory dumps, raw file contents, decrypted payloads).
7. **Attribution disclaimer:** Always include **`Prepared by Antigravity`** in the report header/disclaimer right next to the `Toolchain` field — for example:

```
Date: YYYY-MM-DD  •  Sketch: <ID>  •  Toolchain: Timesketch + Ghost Forensics MCP  •  Prepared by Antigravity
```

## Step 6 — Google Docs Reporting & Living-Document Workflow

When creating or updating a Google Doc for an investigation (via the `gdocs` CLI):

1. **Executive-first Page 1 (BLUF):** Structure Page 1 as a standalone, plain-English **Executive Summary** readable in ~30 seconds without burying the lead. Open with a 2–3 sentence **BOTTOM LINE** callout (no raw hashes, registry paths, or event IDs) followed by 5–6 one-line bullets (*Entry Vector*, *Affected Systems*, *Data Impact*, *Malware & Persistence*, *Last Contact / Ongoing Risk*, and *Immediate Priorities*), plus a short *Evidence Basis & Clock Note* callout instead of a standalone clock-skew section.
2. **Stay concise and non-repetitive:** Keep technical sections tight and scannable. Do not restate table contents in prose before and after every table, and omit filler narrative.
3. **Living-document updates for follow-up Q&A:** Maintain a single local structured batch file (e.g. `scratch/report_ops.json` applied with `gdocs mutate batch <DOC_ID> --replace-all -f <file>`). When follow-up questions produce new findings in the same investigation, **update existing sections in place** — refreshing the Page 1 Executive Summary, IOC table, Timesketch verification links, and `audit_session` finding count — rather than endlessly appending redundant sections.
4. **Auto-fit tables to `468 pt`:** Always run `gdocs mutate auto-fit-tables <DOC_ID> --target-width 468` after every batch update so tables fit standard Letter PDF margins (default `750 pt` pageless widths overhang PDF exports).
5. **Avoid Drive export rate limits (`403 rateLimitExceeded`):** Never loop per-page PNG exports (`--format png --page N`). Export **one** PDF (`gdocs readonly export <DOC_ID> --format pdf -o <scratch>/report.pdf`) and visually inspect pages directly via `read_file` (or convert locally with `pdftoppm`). Batch visual verification after meaningful milestones rather than exporting after every minor tweak.
6. **Visual pagination check before finalizing:** Confirm Page 1 stands alone as the Executive Summary, no table headers are orphaned at page bottoms (insert `{"op": "page-break"}` before the section if needed), and no 1–2 line footer spills onto a trailing blank page (tighten `space_above`/`space_below` slightly).
7. **Timesketch verification links:** Include clickable `sketch_link` deep links for key evidence clusters, and when key events are annotated in Timesketch via `annotate_events` (starred, tagged, and commented), include a single link to all tagged/starred key evidence events.
