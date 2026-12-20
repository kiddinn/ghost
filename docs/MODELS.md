# MODELS.md

This document explains how to configure language models for the Timesketch
Investigator — switching providers, mixing models across agents, and running
fully locally with no cloud dependency.

All configuration is done in a single YAML file. No code changes are needed.

---

## Quick start

Copy the bundled template and point the tool at it:

```bash
cp ghost_investigator/investigator_config.yaml ~/my_investigator_config.yaml
```

Pass it at runtime:

```bash
ghost --sketch-id 42 \
    --question "..." \
    --config ~/my_investigator_config.yaml
```

Or set it once in your environment so you never need the flag:

```bash
export INVESTIGATOR_CONFIG=~/my_investigator_config.yaml
```

Resolution order when `--config` is not supplied:

1. `--config` flag
2. `INVESTIGATOR_CONFIG` environment variable
3. Built-in template shipped with the package

---

## Supported providers

| Provider value | Talks to | Typical models |
|----------------|----------|----------------|
| `openai` | OpenAI API | `gpt-4o`, `gpt-4o-mini` |
| `anthropic` | Anthropic API | `claude-opus-4-6`, `claude-sonnet-4-6`, `claude-haiku-4-5-20251001` |
| `google` | Google AI | `gemini-2.0-flash`, `gemini-1.5-pro` |
| `ollama` | Local Ollama server | `llama3.2`, `mistral`, `qwen2.5-coder`, any pulled model |
| `openai_compatible` | Any OpenAI-compatible endpoint | LM Studio, vLLM, corporate proxies, self-hosted gateways |

---

## Provider examples

### OpenAI

```yaml
default_model:
  provider: openai
  model: gpt-4o-mini
  api_key_env: OPENAI_API_KEY
  temperature: 0.1
  max_tokens: 4096
```

```bash
export OPENAI_API_KEY=sk-...
```

### Anthropic

```yaml
default_model:
  provider: anthropic
  model: claude-opus-4-6
  api_key_env: ANTHROPIC_API_KEY
  temperature: 0.1
  max_tokens: 8192
```

```bash
export ANTHROPIC_API_KEY=sk-ant-...
```

### Google Gemini

```yaml
default_model:
  provider: google
  model: gemini-2.0-flash
  api_key_env: GOOGLE_API_KEY
  temperature: 0.1
  max_tokens: 4096
```

```bash
export GOOGLE_API_KEY=...
```

### Ollama (fully local, no API key)

Install Ollama and pull a model first:

```bash
ollama pull llama3.2
```

```yaml
default_model:
  provider: ollama
  model: llama3.2
  api_base: http://localhost:11434
  temperature: 0.1
  max_tokens: 4096
```

`api_key_env` can be omitted entirely. No data leaves your machine.

### OpenAI-compatible endpoint

Covers LM Studio, vLLM, corporate AI gateways, and any proxy that speaks the
OpenAI API:

```yaml
default_model:
  provider: openai_compatible
  model: your-model-name
  api_base: https://proxy.corp.example.com/v1
  api_key_env: CORP_PROXY_API_KEY
  temperature: 0.1
  max_tokens: 4096
```

---

## Per-agent model overrides

Each agent can use a different model. Any agent not listed under `agents:`
falls back to `default_model`.

```yaml
default_model:
  provider: openai
  model: gpt-4o-mini
  api_key_env: OPENAI_API_KEY

agents:
  schema_explorer:
    provider: openai
    model: gpt-4o-mini
    api_key_env: OPENAI_API_KEY

  investigator:
    provider: openai
    model: gpt-4o
    api_key_env: OPENAI_API_KEY

  query_expert:
    provider: openai
    model: gpt-4o
    api_key_env: OPENAI_API_KEY

  reporter:
    provider: openai
    model: gpt-4o
    api_key_env: OPENAI_API_KEY
```

### Choosing the right model per agent

Each agent has a distinct role and a different sensitivity to model quality:

| Agent | What it does | Model sensitivity |
|-------|-------------|-------------------|
| `schema_explorer` | Interprets field statistics into a structured summary | Low — receives well-structured JSON, produces structured output |
| `investigator` | Decomposes questions, assesses findings, generates follow-up questions | **High** — reasoning quality here directly determines investigation quality |
| `query_expert` | Writes OpenSearch DSL | **High** — a hallucinated field name wastes an API call and produces an empty finding |
| `reporter` | Writes the narrative report from compact findings | Medium — benefits from fluency, less from deep reasoning |

---

## Recommended configurations

### All Anthropic

Best reasoning quality across all agents.

```yaml
default_model:
  provider: anthropic
  model: claude-opus-4-6
  api_key_env: ANTHROPIC_API_KEY
  temperature: 0.1
  max_tokens: 8192

agents:
  schema_explorer:
    provider: anthropic
    model: claude-haiku-4-5-20251001
    api_key_env: ANTHROPIC_API_KEY
    temperature: 0.0
    max_tokens: 2048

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

  reporter:
    provider: anthropic
    model: claude-sonnet-4-6
    api_key_env: ANTHROPIC_API_KEY
    temperature: 0.2
    max_tokens: 8192
```

### Fully local with Ollama

No data leaves your machine. Suitable for sensitive investigations or
air-gapped environments. Requires a machine with enough RAM for the model
(llama3.2 needs ~4 GB, a 70B model needs ~40 GB).

```bash
ollama pull llama3.2
```

```yaml
default_model:
  provider: ollama
  model: llama3.2
  api_base: http://localhost:11434
  temperature: 0.1
  max_tokens: 4096
```

For better query generation with a code-capable model:

```bash
ollama pull qwen2.5-coder:7b
```

```yaml
default_model:
  provider: ollama
  model: llama3.2
  api_base: http://localhost:11434

agents:
  query_expert:
    provider: ollama
    model: qwen2.5-coder:7b
    api_base: http://localhost:11434
    temperature: 0.0
    max_tokens: 4096
```

### Mixed — local for lightweight agents, cloud for reasoning

Minimises cloud API costs and latency while keeping quality where it matters.

```yaml
default_model:
  provider: ollama
  model: llama3.2
  api_base: http://localhost:11434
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

In this setup `schema_explorer` and `reporter` run locally. The investigator
and query expert — where reasoning and DSL precision directly affect results —
use cloud models.

### Corporate proxy (OpenAI-compatible gateway)

For organisations that route all LLM traffic through an internal proxy:

```yaml
default_model:
  provider: openai_compatible
  model: gpt-4o
  api_base: https://ai-gateway.corp.example.com/v1
  api_key_env: CORP_AI_KEY
  temperature: 0.1
  max_tokens: 4096
```

The proxy can be LM Studio, vLLM, LiteLLM, or any gateway that implements
the OpenAI chat completions API.

---

## Configuration reference

### `default_model` fields

| Field | Required | Description |
|-------|----------|-------------|
| `provider` | Yes | One of `openai`, `anthropic`, `google`, `ollama`, `openai_compatible` |
| `model` | Yes | Model name as expected by the provider |
| `api_key_env` | No | Name of the environment variable holding the API key |
| `api_base` | No | Override the provider's default API base URL |
| `temperature` | No | Sampling temperature (default `0.1`) |
| `max_tokens` | No | Maximum tokens in the response (default `4096`) |

### `agents` overrides

Each key under `agents:` is an agent name. The value is the same set of fields
as `default_model`. Any field not specified inherits from `default_model`.

| Agent name | Role | Notes |
|------------|------|-------|
| `schema_explorer` | Interprets field stats into SchemaSummary | Low sensitivity — fast/cheap model is fine |
| `investigator` | Decomposes questions, assesses findings, generates follow-ups | High sensitivity — use best available model |
| `query_expert` | Writes OpenSearch DSL | High sensitivity — hallucinated fields waste API calls |
| `reporter` | Writes the narrative report | Medium sensitivity |
| `windows_expert` | Windows OS internals + event log guidance | Optional; medium sensitivity |
| `macos_expert` | macOS forensic artefacts guidance | Optional; medium sensitivity |
| `linux_expert` | Linux forensic artefacts (auditd, syslog, journald, systemd) | Optional; medium sensitivity |
| `action_agent` | Direct sketch mutations (label, unlabel, create view) | Routed to by `ClassifyRequest` for short imperative commands; medium sensitivity |
| `memory` | Extracts cross-case forensic patterns from findings | Optional; medium sensitivity — recall is keyword-only (no LLM), learning uses LLM |
| `sketch_context` | Extracts and consults case-specific facts (users, paths, tools) | Optional; medium sensitivity — `consult()` uses LLM to filter relevant facts per sub-question; learning uses LLM |

### `investigation` settings

These control loop behaviour and result limits, not the models.

| Field | Default | Description |
|-------|---------|-------------|
| `max_iterations` | `8` | Maximum question → assess cycles before stopping |
| `max_results_per_query` | `500` | Events fetched per search query |
| `sample_size` | `10` | Events included in the pandas summary sent to agents (diversity-sampled) |
| `max_sub_questions` | `6` | Sub-questions generated per decomposition pass |
| `max_followup_questions` | `3` | Follow-up questions per gap assessment |
| `completeness_confidence_threshold` | `0.7` | Minimum confidence for the assessment to declare the question answered |
| `min_evidence_length_for_context` | `80` | Evidence summaries shorter than this are dropped from cross-iteration context |
| `schema_max_fields` | `50` | Fields included in schema discovery |
| `schema_top_values` | `10` | Sample values fetched per field |
| `hitl_timeout_seconds` | `120` | How long the orchestrator waits for an analyst response when `--hitl` is active |

---

## Missing API key behaviour

If `api_key_env` is set in the YAML but the environment variable is not
exported, the tool logs a warning immediately at startup — before any schema
discovery begins:

```
WARNING ghost_investigator.config: Environment variable 'ANTHROPIC_API_KEY'
is not set. The 'anthropic'/'claude-opus-4-6' model may fail to authenticate.
```

The investigation will still start and schema discovery will complete (it makes
no LLM calls). The first LLM call — schema summarisation — will then fail with
the provider's own authentication error. The warning tells you exactly which
variable to export before you try again.

For Ollama, `api_key_env` should be omitted entirely. No warning is raised.

---

## Run modes

The CLI supports several output and interaction modes that work with any model
configuration:

| Mode | Flag | Description |
|------|------|-------------|
| Interactive Markdown | (default) | Pretty-prints the report to stdout, progress to stderr |
| JSON to stdout | `--json-output --quiet` | Emits the full `InvestigationResult` as JSON; intended for the Claude Code skill and CI consumers |
| JSON to file | `--output result.json` | Writes JSON to a file (implies structured output) |
| Resume | `--resume` | Re-loads the most recent checkpoint for the sketch and continues iterating |
| Audit log | `--explain` | Writes a JSONL log of every LLM decision into the session cache |
| Human in the loop | `--hitl` | Enables `ShouldAskHuman` gating at three decision points (post-decomposition, post-finding when confidence ≥ 0.7, pre-followup); requires a TTY |

Service mode and the Claude Code skill always leave `human_query_fn=None` and
therefore never consume `hitl_timeout_seconds`. They run autonomously regardless
of the `--hitl` flag.
