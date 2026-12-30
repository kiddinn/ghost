# Using Ghost with Google Antigravity

The **Ghost Forensics** Antigravity plugin (`plugin/`) packages Ghost's guarded
forensic MCP server (`ghost-mcp`) and the `/investigate` skill into a single,
portable plugin with UI-configured settings — no hardcoded paths, server URLs,
or API keys are stored in the repository.

---

## What you get

| Capability | How it works | Best for |
|---|---|---|
| **MCP server (`ghost-forensics`)** | Exposes 13 guarded DFIR tools directly to Antigravity over JSON-RPC 2.0 stdio | Interactive, conversational investigations where Antigravity drives Timesketch queries directly, pivots across timelines, checks coverage/clock skew, runs pre-report audits, and combines findings with other tools (e.g., Google Docs reports) |
| **Batch skill (`/investigate`)** | Shells out to `ghost --json-output` to run Ghost's own Planner–Worker–Verifier pipeline | Autonomous multi-agent runs with Ghost's configured LLM models, checkpointing (`--resume`), and built-in judicial verification |

Both modes enforce Ghost's forensic guardrails (`untrusted.mark` prompt-injection
isolation, TSQ Lucene-habit query repair, `RefLedger` citation verification, and
`check_coverage` enforcement before negative/absence claims).

---

## 1. Prerequisites

1. **A running rewritten Timesketch server** (FastAPI + ClickHouse, TSQ query
   language) with at least one sketch containing timeline data.
2. **A Timesketch API key (`tak_...`)**:
   - **Web UI**: open your Timesketch profile page and create an API key.
   - **Local dev stack**: run `admin.py create-api-key` inside your Timesketch
     server environment.
   - Works identically for both local username/password users and Google OAuth
     users (`Authorization: Bearer tak_...`).
3. **Python 3.10+** and a local checkout of Ghost installed into a virtual
   environment:

```bash
git clone https://github.com/kiddinn/ghost.git
cd ghost
python3 -m venv .venv
.venv/bin/pip install -e .
```

Verify the environment works:

```bash
.venv/bin/python -m ghost_investigator.mcp_server --help
```

---

## 2. Install the plugin

Install the plugin directly from the `plugin/` directory in your Ghost checkout:

```bash
agy plugin install /path/to/ghost/plugin
```

To validate the plugin manifest before installing (or after local edits):

```bash
agy plugin validate --strict /path/to/ghost/plugin
```

> **Note:** Because `plugin/mcp_config.json` declares setup `variables`,
> Antigravity installs **Ghost Forensics** in a **disabled** state until you
> configure your local values.

---

## 3. Configure in Antigravity

1. Open **Plugins > Installed > Ghost Forensics** in the Antigravity UI (or run
   `/plugin` in the Antigravity CLI).
2. Enable **Ghost Forensics** — Antigravity prompts you for three values:

| Variable | Description | Example |
|---|---|---|
| **Ghost Python Executable** (`GHOST_PYTHON`) | Path to the Python binary inside your Ghost virtualenv (or `python3` if installed globally) | `/home/alice/dev/ghost/.venv/bin/python` |
| **Timesketch Server URL** (`TIMESKETCH_SERVER_URL`) | Base URL of your Timesketch **API** server (not the frontend port if split) | `http://localhost:5100` or `https://timesketch.example.com` |
| **Timesketch API Key** (`TIMESKETCH_API_KEY`) | Your `tak_...` API key from Timesketch (stored as a secret by Antigravity) | `tak_...` |

Antigravity stores these values locally in your user configuration — nothing is
written back into the `ghost` repository.

> **Split UI / API ports (local Docker dev):** In the local Timesketch Docker
> dev stack, the Web UI typically runs on `http://localhost:3100` while the
> FastAPI API runs on `http://localhost:5100`. Point `TIMESKETCH_SERVER_URL` at
> the **API** URL (`http://localhost:5100`).

---

## 4. Using the plugin

Once enabled, Antigravity automatically discovers the `ghost-forensics` MCP
tools and the `/investigate` skill.

### Mode A — Conversational investigation via MCP tools (default)

Simply ask forensic questions in chat and include the 10-character sketch ID
from your Timesketch URL (`/sketch/<sketch_id>`):

- *"In sketch `AB12CD34EF`, do we see any evidence that `wordpad.exe` was executed?"*
- *"Was there a breach in sketch `AB12CD34EF`? If so, what was the initial entry vector?"*
- *"Did the attacker exfiltrate any sensitive files? If so, what exact time and over what channel?"*
- *"Tag the key exfiltration events in Timesketch and write up the findings into a Google Doc."*

Under the hood, Antigravity calls the 13 guarded `ghost-forensics` MCP tools:

| Tool | Purpose |
|---|---|
| `list_sketches` | List accessible Timesketch sketches (10-character ID, name, description, event/timeline counts, metadata) with optional substring filtering |
| `describe_sketch` | Inspect per-timeline event counts and exact timestamp bounds, data types, evidence visibility caveats (missing artifact classes), DFIR-prioritized fields (`field_filter` searches all fields), and TSQ syntax traps |
| `tsq_search` | Execute TSQ queries (auto-repaired for Lucene habits) returning capped, untrusted-marked summaries |
| `tsq_aggregate` | Run counts, top-N breakdowns, distinct counts, and time histograms without pulling raw rows |
| `field_stats` | Inspect distinct counts and top values for a specific field |
| `fetch_events` | Retrieve full selected fields for specific event references (`collection/event_id`) |
| `check_coverage` | Verify whether named `data_type`s are ingested and their time span (required before absence claims) |
| `check_clock_skew` | Inspect Windows `TimeZoneInformation` and correlate host vs. network anchors (HTTP downloads, RDP logons, HTTP `Date:` headers) to detect clock skew and establish authoritative True UTC |
| `recall_templates` | Look up proven forensic query templates (built-in, Sigma, LOLDrivers) by keyword or MITRE ID |
| `record_finding` | Record a structured finding with `RefLedger` citation checks, coverage validation, separated `observed_facts` vs `inferred_claims`, and `caveats` |
| `audit_session` | Run a deterministic pre-report audit flagging port-vs-TLS mismatches, opaque C2 payload overclaims, unswept Autoruns/Run persistence, unverified NTFS move paths, `"etc."` enumerations, and unchecked clock skew, plus mandatory Evidence Boundaries caveats |
| `annotate_events` | Apply agent tags (`by_agent: true`), stars, or comments to cited events in Timesketch |
| `sketch_link` | Generate clickable Timesketch UI links pre-filtered to a TSQ query |

### Mode B — Autonomous CLI run via `/investigate`

Invoke the skill explicitly when you want Ghost's standalone multi-agent
Planner–Worker–Verifier loop to run end-to-end:

```
/investigate --sketch AB12CD34EF Were there lateral movement events?
```

Or conversationally:

```
investigate sketch AB12CD34EF for persistence mechanisms
```

For `/investigate` CLI runs, make sure `TIMESKETCH_SERVER_URL`,
`TIMESKETCH_API_KEY`, and your LLM provider API key (e.g. `ANTHROPIC_API_KEY`,
`OPENAI_API_KEY`, or `GEMINI_API_KEY`) are exported in your environment, and
that `ghost` is on `PATH` (or your Ghost virtualenv is active).

Follow-up options:
- **Refinement of the same question**: the skill automatically passes `--resume`
  to reuse checkpointed findings and entities.
- **Steer a running investigation**: pass a hint (`--hint`) or ask a read-only
  status question (`--ask`).

### External reports & attribution

When asking Antigravity to write investigation findings into an external or
shareable report (such as a Google Doc, Markdown report, or PDF), the
`investigate` skill instructs Antigravity to include **`Prepared by Antigravity`**
in the report header/disclaimer right next to `Toolchain`, e.g.:

```
Date: 2026-12-28  •  Sketch: AB12CD34EF  •  Toolchain: Timesketch + Ghost Forensics MCP  •  Prepared by Antigravity
```

---

## 5. Updating after `git pull`

- **Python code changes (`ghost_investigator/...`)**: Because you installed with
  `pip install -e .`, pulling new commits updates the code on disk immediately.
  However, a running `ghost-forensics` MCP server holds the old Python modules
  in memory — **toggle the Ghost Forensics plugin off and back on** in
  Antigravity (or start a fresh session) to restart the MCP process and pick up
  the new code.
- **New Python dependencies (`pyproject.toml`)**: Re-run
  `.venv/bin/pip install -e .` before toggling the plugin.
- **Plugin manifest, MCP config, logo, or skill changes (`plugin/...`)**:
  Re-install the plugin to copy updated plugin files into Antigravity:

```bash
agy plugin install /path/to/ghost/plugin
```

---

## 6. Troubleshooting

| Symptom | Cause & Fix |
|---|---|
| Plugin appears disabled after install | Expected on first install when variables are declared — open **Plugins > Installed > Ghost Forensics**, enable it, and fill in `GHOST_PYTHON`, `TIMESKETCH_SERVER_URL`, and `TIMESKETCH_API_KEY`. |
| MCP server fails to start / `ModuleNotFoundError: ghost_investigator` | `GHOST_PYTHON` points to the system Python instead of your virtualenv. Set it to `/path/to/ghost/.venv/bin/python`. |
| `HTTP 401` / `Timesketch API key rejected or expired` | Verify `TIMESKETCH_API_KEY` is a valid `tak_...` key and has not expired. Confirm `TIMESKETCH_SERVER_URL` points to the API port (e.g. `:5100`), not the web UI port (`:3100`). |
| `Sketch ID must be 10 characters` | Pass the 10-character public ID from `/sketch/<id>` (e.g. `r9vjb6fdsk`), not a legacy integer sketch ID. |
| Need to find a field beyond the top 50 sampled in `describe_sketch` | `describe_sketch` prioritizes 50 DFIR-relevant fields out of all sketch fields; pass `field_filter` (e.g. `field_filter="port"`) to list every matching field across the entire sketch. |
