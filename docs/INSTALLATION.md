# Installation and Setup

This guide covers everything needed to get **Ghost** running: prerequisites,
installation, Timesketch credentials, LLM provider setup, optional knowledge
databases, MCP server setup, and verification.

---

## Prerequisites

- **Python 3.10 or later**
- **A running rewritten Timesketch server** (FastAPI + ClickHouse, TSQ query
  language) with at least one sketch containing timeline data. The legacy
  OpenSearch-based Timesketch is not supported.
- **An LLM provider account** — OpenAI, Anthropic, Google Gemini, a local
  Ollama server, or any OpenAI-compatible gateway (see [MODELS.md](MODELS.md)).

---

## Install

```bash
cd /path/to/ghost
pip install -e .
```

The `-e` flag installs in editable mode so local changes take effect
immediately. Two entry points are registered automatically:

- `ghost` — the forensic investigator CLI
- `ghost-mcp` — the stdio MCP server for coding/AI agents (Antigravity, Claude Code, Cursor)

### Verify the install

```bash
ghost --help
```

---

## Connecting to Timesketch

Ghost talks to the rewritten Timesketch REST API (`/api/v1`) directly.

1. Create a `tak_...` API key in the Timesketch web UI (your profile page, or via `admin.py create-api-key` for local dev).
2. Export the server URL and API key:

```bash
export TIMESKETCH_SERVER_URL=https://timesketch.example.com
export TIMESKETCH_API_KEY=tak_...
```

The server URL can also be passed via `--server` or set under
`timesketch.server_url` in your YAML config. The API key is **only** read from
`TIMESKETCH_API_KEY` (never from YAML config files). Ghost sends `tak_...` keys
and API JWTs via `Authorization: Bearer <token>`, with automatic fallback to
legacy Timesketch/Timeclick refresh-token headers on older servers.

The `--sketch-id` is the sketch's 10-character public ID — the segment after
`/sketch/` in the sketch URL (e.g. `AB12CD34EF`).

---

## LLM provider setup

### Step 1 — Copy the config template

```bash
cp ghost_investigator/investigator_config.yaml ~/my_investigator_config.yaml
```

### Step 2 — Edit the config

Open `~/my_investigator_config.yaml` and set your provider and model:

```yaml
default_model:
  provider: anthropic       # openai | anthropic | google | ollama | openai_compatible
  model: claude-haiku-5-5
  api_key_env: ANTHROPIC_API_KEY
```

### Step 3 — Export your API key

```bash
# OpenAI
export OPENAI_API_KEY=sk-...

# Anthropic
export ANTHROPIC_API_KEY=sk-ant-...

# Google Gemini
export GEMINI_API_KEY=...   # or GOOGLE_API_KEY
```

`api_key_env` holds the **name** of the environment variable, never the secret
value.

### Step 4 — Point Ghost at your config

```bash
ghost --sketch-id AB12CD34EF --question "..." --config ~/my_investigator_config.yaml
```

Or export it once:

```bash
export INVESTIGATOR_CONFIG=~/my_investigator_config.yaml
```

---

## Recommended first config

```yaml
default_model:
  provider: anthropic
  model: claude-haiku-5-5
  api_key_env: ANTHROPIC_API_KEY

agents:
  investigator:
    provider: anthropic
    model: claude-sonnet-5-5
    api_key_env: ANTHROPIC_API_KEY
  sub_question_worker:
    provider: anthropic
    model: claude-sonnet-5-5
    api_key_env: ANTHROPIC_API_KEY
    reasoning_effort: medium
```

This uses a fast, inexpensive model for schema discovery, quick lookups, and
memory helpers, and puts a stronger reasoning model on the Lead Investigator
and parallel sub-question workers.

For fully local operation with no cloud dependency, see the
[Ollama section in MODELS.md](MODELS.md#ollama-fully-local-no-api-key).

---

## Optional: Platform knowledge databases

All persistent databases default to the platform user data directory:

| Platform | Default base directory |
|----------|------------------------|
| macOS | `~/Library/Application Support/ghost-investigator/` |
| Linux | `~/.local/share/ghost-investigator/` |
| Windows | `%APPDATA%\ghost-investigator\` |

### Windows event database (`windows_events.db`)

```bash
python scripts/build_windows_event_db.py
# Or without network fetches (built-in summary list only):
python scripts/build_windows_event_db.py --no-fetch
```

Override path with `WINDOWS_EVENTS_DB`.

### macOS and Linux artefact databases (`macos_artifacts.db`, `linux_artifacts.db`)

```bash
python scripts/build_platform_artifact_dbs.py
```

Override paths with `MACOS_ARTIFACTS_DB` and `LINUX_ARTIFACTS_DB`.

### Sigma rule query templates

Ghost ships with ~75 hand-curated forensic query templates and can import
[SigmaHQ](https://github.com/SigmaHQ/sigma) rules (DRL 1.1) as backend-neutral
filters compiled to TSQ at runtime:

```bash
git clone https://github.com/SigmaHQ/sigma.git /tmp/sigma
python scripts/import_sigma_rules.py --sigma-dir /tmp/sigma/rules
```

Output defaults to `ghost_investigator/data/templates.d/sigma_templates.yaml`
and is loaded automatically on startup.

### Cross-case forensic memory & sketch context

`MemoryAgent` (`forensic_memory.db`, override `FORENSIC_MEMORY_DB`) and
`SketchContextAgent` (`sketch_context/sketch_<id>.db`, override
`SKETCH_CONTEXT_DB_DIR`, TTL `SKETCH_CONTEXT_TTL_DAYS=90`) are created
automatically on first run.

---

## Optional: Antigravity plugin & MCP server (`ghost-mcp`)

### Antigravity plugin (recommended for Antigravity)

The repository includes a portable Antigravity plugin under [`plugin/`](../plugin/README.md)
with UI-configured variables (no hardcoded paths, URLs, or API keys):

```bash
agy plugin install /path/to/ghost/plugin
```

After installing, open **Plugins > Installed > Ghost Forensics** (or `/plugin`),
enable the plugin, and fill in the setup prompts (`GHOST_PYTHON`,
`TIMESKETCH_SERVER_URL`, and `TIMESKETCH_API_KEY`). See
[ANTIGRAVITY.md](ANTIGRAVITY.md) for full configuration, usage examples, and
troubleshooting.

### Manual MCP client config (`ghost-mcp`)

To give any MCP-compatible AI agent (Antigravity, Claude Code, Cursor) direct
access to Ghost's guarded forensic tools (`describe_sketch`, `tsq_search`,
`tsq_aggregate`, `field_stats`, `fetch_events`, `check_coverage`,
`check_clock_skew`, `recall_templates`, `record_finding`, `audit_session`,
`annotate_events`, `sketch_link`), add the following to your MCP client
configuration:

```json
{
  "mcpServers": {
    "ghost-forensics": {
      "command": "/path/to/ghost/.venv/bin/python",
      "args": ["-m", "ghost_investigator.mcp_server"],
      "env": {
        "TIMESKETCH_SERVER_URL": "https://timesketch.example.com",
        "TIMESKETCH_API_KEY": "your-api-key"
      }
    }
  }
}
```

---

## Environment variables reference

| Variable | Default | Description |
|----------|---------|-------------|
| `TIMESKETCH_SERVER_URL` | `timesketch.server_url` | Timesketch server base URL |
| `TIMESKETCH_API_KEY` | — (required) | Timesketch API key from UI profile |
| `INVESTIGATOR_CONFIG` | Built-in template | Path to your YAML config |
| `OPENAI_API_KEY` | — | OpenAI API key (or name set in `api_key_env`) |
| `ANTHROPIC_API_KEY` | — | Anthropic API key |
| `GEMINI_API_KEY` / `GOOGLE_API_KEY` | — | Google Gemini API key |
| `WINDOWS_EVENTS_DB` | platform data dir | Path to Windows event ID SQLite database |
| `MACOS_ARTIFACTS_DB` | platform data dir | Path to macOS artefact SQLite database |
| `LINUX_ARTIFACTS_DB` | platform data dir | Path to Linux artefact SQLite database |
| `FORENSIC_MEMORY_DB` | platform data dir | Path to cross-case forensic memory DB |
| `SKETCH_CONTEXT_DB_DIR` | platform data dir | Directory for per-sketch context DBs |
| `SKETCH_CONTEXT_TTL_DAYS` | `90` | Days before sketch context entries expire |

---

## Verifying everything works

Run a quick investigation against any sketch you have access to:

```bash
ghost --sketch-id <10-char-sketch-id> \
    --question "What data sources are present in this sketch?" \
    --config ~/my_investigator_config.yaml \
    --verbose
```

A successful run will:
1. Discover the sketch schema (event count, time bounds, data types, key fields).
2. Run the anti-forensics scan and dispatch Lead Investigator worker batch(es).
3. Verify findings with `VerifierAgent` and print the three-section report.

---

## Troubleshooting

- **`WARNING: Environment variable '...' is not set`**: Export the env var named in `api_key_env` before running `ghost`.
- **`Schema discovery failed` / HTTP 401**: Confirm `TIMESKETCH_SERVER_URL` and `TIMESKETCH_API_KEY` are set and valid, and that `--sketch-id` is the 10-character sketch ID from `/sketch/<id>`.
- **Zero hits on a TSQ query**: Ghost automatically repairs common Lucene habits (`backends/timesketch/hygiene.py`); run with `--verbose` to inspect the executed TSQ and server response.
- **`--hitl` does not prompt**: Requires an interactive TTY. Service mode and the Claude Code skill disable HITL automatically.
- **`--report json` / `--json-output` in interactive mode**: JSON output requires `--question` (or `--output`).
