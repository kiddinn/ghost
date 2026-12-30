# Ghost Forensics — Antigravity Plugin

Packages Ghost's guarded forensic MCP server (`ghost-mcp`) and the `/investigate` skill as a single portable Antigravity plugin with UI-configured settings.

For the complete walkthrough (including example prompts, MCP vs `/investigate` workflows, report attribution, updates after `git pull`, and troubleshooting), see [`docs/ANTIGRAVITY.md`](../docs/ANTIGRAVITY.md).

## 1. Prerequisites

Install `ghost-investigator` in a Python 3.10+ virtual environment:

```bash
python3 -m venv /path/to/ghost/.venv
/path/to/ghost/.venv/bin/pip install -e /path/to/ghost
```

## 2. Install

```bash
agy plugin install /path/to/ghost/plugin
```

## 3. Configure in Antigravity

Because this plugin declares MCP configuration `variables`, it installs in a disabled state until you configure it in Antigravity:

1. Open **Plugins > Installed > Ghost Forensics** (or run `/plugin` in Antigravity CLI).
2. Enable **Ghost Forensics** and fill in the setup prompts:
   - **Ghost Python Executable** (`GHOST_PYTHON`): path to your virtualenv Python (e.g. `/path/to/ghost/.venv/bin/python`) or `python3` if installed globally.
   - **Timesketch Server URL** (`TIMESKETCH_SERVER_URL`): your Timesketch API base URL (e.g. `http://localhost:5100` or `https://timesketch.example.com`).
   - **Timesketch API Key** (`TIMESKETCH_API_KEY`): a `tak_...` API key from your Timesketch profile or `admin.py create-api-key`.

No paths, URLs, or API keys are stored in the plugin files; Antigravity stores your configured values locally.

## 4. Use

- **Interactive MCP investigation**: Ask forensic questions directly in chat with your 10-character sketch ID (e.g. *"In sketch `AB12CD34EF`, was there a breach and what was the initial entry vector?"*). Antigravity uses the 13 guarded `ghost-forensics` MCP tools (`list_sketches`, `describe_sketch`, `tsq_search`, `tsq_aggregate`, `field_stats`, `fetch_events`, `check_coverage`, `check_clock_skew`, `recall_templates`, `record_finding`, `audit_session`, `annotate_events`, `sketch_link`).
- **Batch CLI skill (`/investigate`)**: Run `/investigate --sketch AB12CD34EF Were there lateral movement events?` to invoke Ghost's autonomous Planner–Worker–Verifier loop via `ghost --json-output` and render structured findings inline. External reports (e.g. Google Docs, Markdown, PDF) automatically include `Prepared by Antigravity` next to `Toolchain`.

## Updating after `git pull`

- **Python changes**: Toggle **Ghost Forensics** off/on in Antigravity (or start a new session) to restart the MCP process.
- **Plugin file changes (`plugin/`)**: Re-run `agy plugin install /path/to/ghost/plugin`.
