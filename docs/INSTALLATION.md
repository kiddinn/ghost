# Installation and Setup

This guide covers everything needed to get the Timesketch Investigator running:
prerequisites, installation, Timesketch credentials, LLM provider setup,
optional components, and verification.

---

## Prerequisites

- **Python 3.10 or later**
- **A running Timesketch instance** with at least one sketch containing timeline data
- **An LLM provider account** — OpenAI, Anthropic, Google, or a local Ollama server
  (see [MODELS.md](MODELS.md) for all provider options including fully local setups)
- **`timesketch-api-client`** — installed automatically as a dependency

---

## Install

### From the Timesketch repository

```bash
cd /path/to/timesketch/investigator
pip install -e .
```

The `-e` flag installs in editable mode so local changes take effect immediately.
The `ghost` CLI entry point is registered automatically.

### Verify the install

```bash
ghost --help
```

---

## Timesketch credentials

The investigator connects to Timesketch via `timesketch_api_client`. Credentials
are read from `~/.timesketchrc` by default — the same file used by the
`timesketch` CLI client.

### Option 1 — `~/.timesketchrc` (recommended)

Create or edit `~/.timesketchrc`:

```ini
[timesketch]
host_uri = https://your-timesketch-instance.example.com
username = your_username
password = your_password
verify = true
```

`verify = false` disables TLS certificate verification (useful for self-signed
certs in lab environments; not recommended in production).

Once this file exists, run without any credential flags:

```bash
ghost --sketch-id 42 --question "Were there any lateral movement events?"
```

### Option 2 — CLI flags

Pass credentials directly at runtime (useful in scripts or CI):

```bash
ghost --sketch-id 42 \
    --host https://your-timesketch-instance.example.com \
    --username analyst \
    --password secret \
    --question "Identify all persistence mechanisms."
```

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
  provider: openai          # openai | anthropic | google | ollama | openai_compatible
  model: gpt-4o-mini
  api_key_env: OPENAI_API_KEY
  temperature: 0.1
  max_tokens: 4096
```

### Step 3 — Export your API key

```bash
# OpenAI
export OPENAI_API_KEY=sk-...

# Anthropic
export ANTHROPIC_API_KEY=sk-ant-...

# Google
export GOOGLE_API_KEY=...
```

The `api_key_env` value in the config is the **name** of the environment
variable, not the key itself. This means API keys never appear in config files.

### Step 4 — Point the tool at your config

Either use the flag:

```bash
ghost --sketch-id 42 --question "..." --config ~/my_investigator_config.yaml
```

Or set it permanently in your environment:

```bash
export INVESTIGATOR_CONFIG=~/my_investigator_config.yaml
```

---

## Recommended first config

For a quick start with good quality results:

```yaml
default_model:
  provider: anthropic
  model: claude-haiku-4-5-20251001
  api_key_env: ANTHROPIC_API_KEY
  temperature: 0.1
  max_tokens: 4096

agents:
  investigator:
    provider: anthropic
    model: claude-opus-4-6
    api_key_env: ANTHROPIC_API_KEY
    temperature: 0.1
    max_tokens: 8192

  query_expert:
    provider: anthropic
    model: claude-sonnet-4-6
    api_key_env: ANTHROPIC_API_KEY
    temperature: 0.0
    max_tokens: 4096
```

This uses Haiku for cheap tasks (schema discovery, platform experts, memory
learning, sketch context extraction) and puts the best model where it matters
most: question decomposition and OpenSearch DSL generation.

For fully local operation with no cloud dependency, see the [Ollama section in
MODELS.md](MODELS.md#ollama-fully-local-no-api-key).

---

## Optional: Windows event database

The `WindowsExpertAgent` uses a local SQLite database of Windows Security Event
IDs. Without it the agent still works using LLM knowledge alone, but the
database makes it significantly more accurate.

The database is stored in the platform-appropriate user data directory:

| Platform | Default path |
|----------|-------------|
| macOS | `~/Library/Application Support/ghost-investigator/windows_events.db` |
| Linux | `~/.local/share/ghost-investigator/windows_events.db` |
| Windows | `%APPDATA%\ghost-investigator\windows_events.db` |

Build it once:

```bash
cd /path/to/timesketch/investigator
python scripts/build_windows_event_db.py
```

This fetches event summaries and descriptions and writes them to
`ghost_investigator/data/windows_events.db`.

If the fetch is interrupted, resume it:

```bash
python scripts/build_windows_event_db.py --resume
```

To seed only from the built-in summary list without any network requests:

```bash
python scripts/build_windows_event_db.py --no-fetch
```

Override the database path:

```bash
export WINDOWS_EVENTS_DB=/custom/path/windows_events.db
```

---

## Optional: macOS and Linux artefact databases

The `MacOSExpertAgent` and `LinuxExpertAgent` use local SQLite databases of
curated forensic artefacts (paths, descriptions, MITRE technique mappings).
Without them the agents still work using LLM knowledge alone, but the databases
ground the responses in verified artefact references.

The databases are stored in the platform-appropriate user data directory:

| Platform | Default paths |
|----------|--------------|
| macOS | `~/Library/Application Support/ghost-investigator/macos_artifacts.db` and `linux_artifacts.db` |
| Linux | `~/.local/share/ghost-investigator/macos_artifacts.db` and `linux_artifacts.db` |
| Windows | `%APPDATA%\ghost-investigator\macos_artifacts.db` and `linux_artifacts.db` |

Build both databases in one command:

```bash
python scripts/build_platform_artifact_dbs.py
```

Override the output paths:

```bash
python scripts/build_platform_artifact_dbs.py \
    --macos-db /custom/path/macos_artifacts.db \
    --linux-db /custom/path/linux_artifacts.db
```

At runtime, override with environment variables:

```bash
export MACOS_ARTIFACTS_DB=/custom/path/macos_artifacts.db
export LINUX_ARTIFACTS_DB=/custom/path/linux_artifacts.db
```

The source data lives in `ghost_investigator/data/macos_artifacts.yaml` and
`linux_artifacts.yaml`. To add artefacts, edit these YAML files and re-run the
build script.

---

## Optional: Sigma rule query templates

The query template library ships with ~75 hand-curated forensic query patterns.
You can supplement these with templates derived from
[SigmaHQ](https://github.com/SigmaHQ/sigma) detection rules, which adds
hundreds of proven detection queries mapped to MITRE ATT&CK techniques.

Import Sigma rules:

```bash
# Clone the SigmaHQ repository
git clone https://github.com/SigmaHQ/sigma.git /tmp/sigma

# Import rules (defaults to high+ severity)
python scripts/import_sigma_rules.py --sigma-dir /tmp/sigma/rules
```

The output defaults to
`ghost_investigator/data/templates.d/sigma_templates.yaml`, which is
automatically loaded at runtime alongside the built-in templates. Any `.yaml` or
`.yml` file placed in `data/templates.d/` is picked up without configuration
changes.

Control which rules are imported:

```bash
# Include medium-severity rules and above
python scripts/import_sigma_rules.py \
    --sigma-dir /tmp/sigma/rules \
    --min-level medium

# Write to a custom location
python scripts/import_sigma_rules.py \
    --sigma-dir /tmp/sigma/rules \
    --output /custom/path/sigma_templates.yaml
```

Only rules with `status: stable` or `status: test` are included. The importer
maps Sigma field names to Timesketch field names and converts detection logic to
Lucene queries. Each template carries the original Sigma rule ID and MITRE
technique tags.

To update, pull the latest Sigma rules and re-run the import — the output file
is overwritten.

---

## Optional: Cross-case forensic memory database

`MemoryAgent` creates its database automatically on first run, pre-seeded with
~60 built-in forensic artifacts. No setup is required. Only cross-case knowledge
is stored — case-specific facts (usernames, hostnames, IPs) belong in the sketch
context.

The database is stored in the platform-appropriate user data directory:

| Platform | Default path |
|----------|-------------|
| macOS | `~/Library/Application Support/ghost-investigator/forensic_memory.db` |
| Linux | `~/.local/share/ghost-investigator/forensic_memory.db` |
| Windows | `%APPDATA%\ghost-investigator\forensic_memory.db` |

The database grows over time as the agent learns novel patterns from your
investigations. It persists across runs — the more investigations you run,
the better the hints become.

Override the database path:

```bash
export FORENSIC_MEMORY_DB=/custom/path/forensic_memory.db
```

This is useful when you want to share a memory database across team members
by pointing everyone at the same network path, or when you want to isolate
memory databases per project.

---

## Optional: Case knowledge (sketch context) database

`SketchContextAgent` automatically creates a per-sketch SQLite database the
first time you investigate a sketch. No setup is required.

Databases are stored under `sketch_context/` in the platform-appropriate user
data directory:

| Platform | Default path |
|----------|-------------|
| macOS | `~/Library/Application Support/ghost-investigator/sketch_context/sketch_<id>.db` |
| Linux | `~/.local/share/ghost-investigator/sketch_context/sketch_<id>.db` |
| Windows | `%APPDATA%\ghost-investigator\sketch_context\sketch_<id>.db` |

Each database holds case-specific facts discovered during investigation:
usernames, hostnames, file paths, process names, and tools. Before each
sub-question, the agent's `consult()` method uses an LLM call to select only
the facts relevant to that question and produce a targeted query hint. Facts
are learned from findings in every iteration (not just the first).

Entries expire automatically after 90 days (configurable). Override the TTL:

```bash
export SKETCH_CONTEXT_TTL_DAYS=30
```

Override the database directory (useful for sharing sketch context across a
team by pointing everyone at the same network path):

```bash
export SKETCH_CONTEXT_DB_DIR=/shared/team/sketch_context
```

---

## Environment variables reference

| Variable | Default | Description |
|----------|---------|-------------|
| `INVESTIGATOR_CONFIG` | Built-in template | Path to your investigator YAML config |
| `OPENAI_API_KEY` | — | OpenAI API key (or any name you set in `api_key_env`) |
| `ANTHROPIC_API_KEY` | — | Anthropic API key |
| `GOOGLE_API_KEY` | — | Google AI API key |
| `WINDOWS_EVENTS_DB` | platform data dir | Path to Windows event ID SQLite database |
| `MACOS_ARTIFACTS_DB` | platform data dir | Path to macOS artefact SQLite database |
| `LINUX_ARTIFACTS_DB` | platform data dir | Path to Linux artefact SQLite database |
| `FORENSIC_MEMORY_DB` | platform data dir | Path to forensic memory SQLite database |
| `SKETCH_CONTEXT_DB_DIR` | platform data dir | Directory for per-sketch context databases |
| `SKETCH_CONTEXT_TTL_DAYS` | `90` | Days before sketch context entries expire |

---

## Investigation tuning

The `investigation:` section of your config controls loop behaviour and result
limits:

```yaml
investigation:
  max_iterations: 8           # Question→assess cycles before stopping
  max_results_per_query: 500  # Events fetched per search query
  sample_size: 10             # Representative events in LLM context (diversity-sampled)
  max_sub_questions: 6        # Sub-questions per decomposition pass
  max_followup_questions: 3   # Follow-up questions per gap assessment
  completeness_confidence_threshold: 0.7  # Auto-complete when all findings exceed this
  min_evidence_length_for_context: 80     # Min chars before sketch context learning fires
  schema_max_fields: 50       # Fields included in schema discovery
  schema_top_values: 10       # Sample values fetched per field
  hitl_timeout_seconds: 120   # Wait time for analyst response when --hitl is active
```

For large sketches with many fields, raising `schema_max_fields` gives the
agents more context at the cost of a longer schema discovery phase.

For sketches with very high event counts where queries often hit the cap,
raising `max_results_per_query` reduces `PARTIAL` findings at the cost of
more memory and longer pandas summarisation.

---

## Run modes

`ghost` supports several modes beyond the default Markdown report:

```bash
# Resume the most recent checkpoint for sketch 42
ghost --sketch-id 42 --question "..." --resume

# Emit the full InvestigationResult as JSON to stdout (used by the Claude Code skill)
ghost --sketch-id 42 --question "..." --json-output --quiet

# Write the JSON result to a file (implies --json-output)
ghost --sketch-id 42 --question "..." --output result.json

# Enable analyst prompts at three decision points (requires a TTY)
ghost --sketch-id 42 --question "..." --hitl

# Write a JSONL audit log of every LLM decision into the session cache
ghost --sketch-id 42 --question "..." --explain
```

The Claude Code skill at `.claude/skills/investigate/SKILL.md` shells out to
`ghost --json-output --quiet`, parses the structured result, and
renders the findings grouped by confidence tier directly in the conversation.
HITL is intentionally disabled in skill mode because Bash subshells have no
TTY — the conversation itself acts as the human-in-the-loop channel.

---

## Verifying everything works

Run a minimal investigation against any sketch you have access to:

```bash
ghost --sketch-id <your-sketch-id> \
    --question "What data sources are present in this sketch?" \
    --config ~/my_investigator_config.yaml \
    --verbose
```

`--verbose` enables debug logging so you can see each agent step. A successful
run will:

1. Print `Schema discovered — N events.` after schema discovery
2. List the sub-questions the investigator decomposed
3. Print progress for each sub-question query
4. Print the full Markdown report to stdout
5. Print `Story saved to sketch <id> in Timesketch.` on stderr

---

## Troubleshooting

**`KeyError: No investigator agent registered`**
The agent modules were not imported before `create_default_agents()` was called.
This should not happen with the CLI — if you are using the library directly,
call `AgentManager.create_default_agents(config)` rather than creating agents
manually.

**`WARNING: Environment variable 'OPENAI_API_KEY' is not set`**
The variable named in `api_key_env` is not exported in your shell. Export it
before running the tool.

**`Schema discovery failed`**
The investigator could not reach the Timesketch API. Check your `~/.timesketchrc`
credentials, verify the server URL, and confirm the sketch ID exists and is
accessible to your user.

**`Query crafting failed ... Using fallback`**
The LLM call for a sub-question failed or returned an unparseable response. The
tool automatically falls back to a `match_all` search and continues. Check the
model name in your config and ensure the API key has sufficient quota.

**Aggregation queries return no data**
Aggregations are sent to the sketch aggregation explore endpoint
(`/sketches/<id>/aggregation/explore/`). Empty results usually mean the DSL
matched nothing or the request was rejected; enable `--verbose` to see the
`Aggregation DSL request failed` warning with the server error.

**Memory agent not learning**
Learning is skipped when the topic is already well covered (3+ high-confidence
entries) or when the evidence summary is under 100 characters. Check
`--verbose` output for `Memory learning skipped` messages.

**`--hitl` does not prompt me**
Three things must be true: (1) you must be on a real TTY (not a pipe, not a
Bash subshell from another tool), (2) the gating LLM (`ShouldAskHuman`) must
decide that analyst input would meaningfully change the result, and
(3) for the post-finding hook the finding's confidence must be ≥ 0.7. Service
mode and the Claude Code skill always disable HITL regardless of the flag.

**`--resume` says "no checkpoint found"**
Checkpoints are written under the platform user data directory keyed by
sketch ID. They only exist after the first iteration of a previous run. If
the previous run crashed before checkpoint flush, there is nothing to
resume from — just start a fresh investigation.

**`--json-output` and interactive mode**
JSON output requires `--question` (or `--output`). Pure interactive mode
(no `--question`) cannot emit JSON because the result stream would be
ambiguous; the CLI rejects this combination with exit code 2.
