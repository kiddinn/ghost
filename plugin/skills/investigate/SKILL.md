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

## Step 5 — Report generation & attribution

Whenever you compile investigation findings into an external or shareable report (such as a Google Doc, Markdown document, or PDF), always include **`Prepared by Antigravity`** in the report header/disclaimer right next to the `Toolchain` field — for example:

```
Date: YYYY-MM-DD  •  Sketch: <ID>  •  Toolchain: Timesketch + Ghost Forensics MCP  •  Prepared by Antigravity
```
