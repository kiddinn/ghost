---
name: investigate
description: Run a Timesketch forensic investigation by shelling out to ghost --json-output, parse the structured result, and render findings inline in the conversation.
user-invocable: true
allowed-tools: Bash, Read
---

You are driving a Timesketch forensic investigation through the `ghost` CLI. The CLI is an AI-powered multi-agent investigator that discovers the sketch schema, decomposes the analyst's question into sub-questions, runs queries via the Timesketch API, and compiles a report with confidence-ranked findings and evidence pointers (event tags, and links that open the matching events in Timesketch).

Your job in this skill: take the analyst's natural-language request, translate it into a `ghost` invocation, run the tool, parse the JSON result, and present the findings conversationally so the analyst can ask follow-ups without leaving Claude Code.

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

Activate the project virtualenv first — this project runs in `~/tsenv`:

```bash
source ~/tsenv/bin/activate && ghost \
    --sketch-id <ID> \
    --question "<QUESTION>" \
    --json-output \
    --quiet
```

The CLI reads the server from `TIMESKETCH_SERVER_URL` (or `--server <URL>`) and the API key from `TIMESKETCH_API_KEY`; if either is missing it exits 2 with a message saying which. The sketch id is the 10-character id from the sketch URL (e.g. `AB12CD34EF`); an integer id is rejected.

Add `--config <PATH>` if the analyst specified one. Add `--resume` if this is a follow-up in the same session. Do **not** pass `--hitl` in this skill — the conversation itself is the human-in-the-loop channel, and HITL prompts require a TTY that Bash subshells do not provide.

If the CLI returns a non-zero exit code, show the stderr output to the analyst verbatim and stop. Do not retry automatically.

## Step 3 — Parse and present the result

### Step 3a — Quick-answer rendering

If the JSON payload has `"kind": "quick_answer"`, the analyst's question was routed to the fast single-shot path. This is a different schema and a different rendering than the investigation result below.

Schema:

```jsonc
{
  "kind": "quick_answer",
  "sketch_id": str,
  "question": str,
  "answer": str,                            // one or two sentences, or "Insufficient evidence"
  "confidence": float,                      // 0.0–1.0
  "escalation_recommended": bool,
  "escalation_reason": str,                 // empty unless escalation_recommended
  "evidence_refs": [str, ...],              // saved-view names, may be empty
  "queries_executed": [
    {"query_string": str, "query_type": str, "row_count": int} | {"error": str, ...}
  ],                                        // 0 or 1 entries
  "llm_calls_used": int,                    // <= 2
  "cached_only": bool,                      // true when answered from cached facts alone
  "elapsed_seconds": float
}
```

Render in this compact form:

```
**Q:** <question>
**A:** <answer>  *(confidence: <pct>%)*
Evidence: <comma-separated evidence_refs>            // skip line when empty
Source:   cached facts (no query run)                // when cached_only is true
> ⚠ <escalation_reason> — re-run with `--full` for a deeper investigation.   // only when escalation_recommended is true
```

No tier grouping, no methodology, no recommendations section, no correlation timeline, no verifier section. Those are full-investigation concepts.

Stop here when the payload is a quick answer. Do **not** continue into the investigation rendering below.

### Step 3b — Investigation rendering

The investigation JSON has a fixed three-section schema:

```jsonc
{
  "sketch_id": str,
  "is_complete": bool,
  "iterations_used": int,
  "overview": {
    "question": str,
    "executive_summary": str,
    "overall_confidence": float,         // 0.0–1.0
    "overall_outcome": str               // "proved" | "disproved" | "inconclusive" | "open"
  },
  "investigation": [
    {
      "sub_question": str,
      "hypothesis": str,                 // single declarative statement tested
      "outcome": str,                    // "proved" | "disproved" | "inconclusive" | "open"
      "confidence": float,
      "rationale": str,                  // one-sentence why
      "verifier_verdict": str | null,    // "grounded" | "unsupported" | "contradicted" | null
      "evidence_finding_idx": int | null
    },
    // ...
  ],
  "details": [
    {
      "sub_question_idx": int,
      "sub_question": str,
      "status": str,                     // "answered" | "partial" | "negative" | "unanswered" | "insufficient_data"
      "confidence": float,
      "confidence_explanation": str,
      "evidence_summary": str,
      "attempted_queries": [str, ...],
      "data_gap_notes": str,
      "data_gap_reason": str,
      "evidence_refs": [
        {"view_name": str, "tag": str, "event_count": int, "query_description": str},
        // ...
      ],
      "tampering_risk": {"kind": str, "evidence_summary": str, "detector": str, "confidence": float} | null
    },
    // ...
  ],
  "recommendations": [str, ...],
  "unanswered_aspects": [str, ...],
  "report": { /* full InvestigationReport including detailed_findings_markdown */ },
  "correlation_narrative": str            // optional, only when present
}
```

Render the result inline as Markdown mirroring the schema:

1. **Overview**: read from `overview`. Header line shows question, sketch, complete/iterations, overall confidence (e.g. `85% (high)`).
2. **Executive Summary**: `overview.executive_summary` verbatim.
3. **Investigation**: iterate `investigation` in order. For each entry, show `Q<n>: <sub_question>`, the hypothesis, an outcome badge (`PROVED` / `DISPROVED` / `INCONCLUSIVE`), the per-hypothesis confidence, and the inline verifier verdict in brackets (e.g. `PROVED [GROUNDED]`) when `verifier_verdict` is set. Show the rationale as a one-line explanation.
4. **Details (on request)**: don't dump the full `details` array by default. The analyst can ask for evidence on a specific Q<n>; surface `evidence_summary`, `attempted_queries`, saved-search view names from `evidence_refs`, `data_gap_notes`, and the `tampering_risk` caveat if present.
5. **Recommendations**: bulleted list from `recommendations`.
6. **Unanswered aspects**: bulleted list from `unanswered_aspects` — these are the gaps the investigation could not close (typically maps to INCONCLUSIVE hypotheses).
7. **Verifier summary**: when `report.verifications` (in the nested `report` object) shows any round, surface a one-line status (e.g. `Verifier: passed in 2 rounds`); the per-Q verdict is already inline in the Investigation section.

Keep the rendering terse. Show **all** entries in the Investigation section (one per sub-question) but only the highlights of Details unless the analyst asks for a specific Q.

## Step 4 — Follow-ups

After presenting the result, the analyst may ask follow-up questions in the same conversation. Treat each follow-up as a new investigation:

- If the follow-up is a refinement of the same question (e.g., "dig deeper into the RDP finding"), run `ghost` again with `--resume` so the checkpoint and previously discovered entities carry over.
- If the follow-up is a distinct question, run a fresh investigation without `--resume`.
- If the analyst asks to open specific evidence, give them the link from the evidence ref (it opens the Timesketch events page with the query), or the tag name to search for (`tag:"<name>"`).
- If the analyst asks about the tool itself (how it decomposes, what agents are available, config format), read the relevant files in the project (`ghost_investigator/agents/*`, `AGENTS.md`) to answer accurately.

## Step 4b — Hints and side questions while a run is going

A full investigation takes minutes. To let the analyst steer it, start the Step 2 command as a background Bash task, then use these while it runs:

- **Hint** ("also look at HOST2", "the attacker used support_svc"): pass it through verbatim. The run reads it at its next iteration and plans follow-ups for it.

  ```bash
  source ~/tsenv/bin/activate && ghost --sketch-id <ID> --hint "<HINT>" --json-output
  ```

- **Side question** ("what is it doing?", "why that query?"): one cheap LLM call from the run's last saved state. It never changes the run.

  ```bash
  source ~/tsenv/bin/activate && ghost --sketch-id <ID> --ask "<QUESTION>" --json-output
  ```

  Show the `answer` field. Hints the analyst gives before starting go on the Step 2 command as `--hint "<HINT>"` (repeatable). Both commands act on the newest running investigation of the sketch and exit 1 with "No running investigation found" when there is none; tell the analyst that, and do not start a new run on your own.

## Step 5 — Edge cases

- **No sketch ID**: ask the analyst.
- **Authentication error**: surface the error verbatim; suggest checking `TIMESKETCH_API_KEY` and `TIMESKETCH_SERVER_URL` (or `--server`).
- **Empty `investigation` array**: the decomposer produced no sub-questions. The CLI still returns valid JSON; `overall_outcome` will be `"open"` and `executive_summary` should explain why. Render that — do not say "investigation failed".
- **All hypotheses INCONCLUSIVE**: the sketch lacked the data needed to test the hypotheses. Surface each `INCONCLUSIVE` outcome's rationale and the `data_gap_notes` from the matching Details entry; tell the analyst what to ingest to close the gap.
- **JSON parse error**: show stderr and the first 500 characters of stdout for debugging; do not hallucinate a fake result.
- **Long questions**: quote the question properly for the shell — escape embedded quotes, never use unquoted expansions.

## Example session

```
User: investigate sketch AB12CD34EF for lateral movement
Claude: [runs ghost --sketch-id AB12CD34EF --question "Were there lateral movement events?" --json-output --quiet]
        [parses JSON, shows the Overview line + three Investigation entries:
         Q1: PROVED — RDP session from 10.0.0.5 to DC-01 (confidence 90%)
         Q2: PROVED — Cached creds reused on three hosts (confidence 75%)
         Q3: INCONCLUSIVE — SMB enumeration not testable (Sysmon missing)
         Surfaces saved-search view names on request.]
User: dig deeper into the RDP session — who authenticated?
Claude: [runs ghost --sketch-id AB12CD34EF --question "Who authenticated the RDP session from 10.0.0.5 to DC-01?" --resume --json-output --quiet]
        [renders the follow-up result]
```
