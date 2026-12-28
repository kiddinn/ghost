# Ghost Forensics — Antigravity Plugin

Packages Ghost's guarded forensic MCP server (`ghost-mcp`) and the `/investigate` batch investigation skill as a single portable Antigravity plugin.

## Prerequisites

Install `ghost-investigator` in a Python 3.10+ virtual environment:

```bash
python3 -m venv /path/to/ghost/.venv
/path/to/ghost/.venv/bin/pip install -e /path/to/ghost
```

## Install

```bash
agy plugin install /path/to/ghost/plugin
```

Because this plugin declares MCP configuration `variables`, it installs in a disabled state until you configure it in Antigravity:

1. Open **Plugins > Installed > Ghost Forensics** (or run `/plugin` in Antigravity CLI).
2. Enable **Ghost Forensics** and fill in the setup prompts:
   - **Ghost Python Executable** (`GHOST_PYTHON`): path to your virtualenv Python (e.g. `/path/to/ghost/.venv/bin/python`) or `python3` if installed globally.
   - **Timesketch Server URL** (`TIMESKETCH_SERVER_URL`): your Timesketch API base URL (e.g. `http://localhost:5100` or `https://timesketch.example.com`).
   - **Timesketch API Key** (`TIMESKETCH_API_KEY`): a `tak_...` API key from your Timesketch profile or `admin.py create-api-key`.

No paths, URLs, or API keys are stored in the plugin files; Antigravity stores your configured values locally.

## What's included

- **MCP server (`ghost-forensics`)**: Exposes `describe_sketch`, `tsq_search`, `tsq_aggregate`, `field_stats`, `fetch_events`, `check_coverage`, `recall_templates`, `record_finding`, `annotate_events`, and `sketch_link`.
- **Skill (`investigate`)**: Runs the autonomous multi-agent `ghost` CLI with `--json-output` and renders structured forensic findings inline in chat.
