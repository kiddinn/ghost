# MODELS.md

This document explains how to configure language models for **Ghost** —
switching providers, mixing models across agents, configuring automatic
failover (`fallback_models`), and running fully locally with no cloud
dependency.

Ghost talks directly to OpenAI, Anthropic, Google Gemini, Ollama, and
OpenAI-compatible endpoints via its thin native runtime
(`ghost_investigator/llm_runtime.py`). All configuration lives in a single YAML
file.

---

## Quick start

```bash
cp ghost_investigator/investigator_config.yaml ~/my_investigator_config.yaml
ghost --sketch-id AB12CD34EF --question "..." --config ~/my_investigator_config.yaml
```

Or export once:

```bash
export INVESTIGATOR_CONFIG=~/my_investigator_config.yaml
```

Resolution order: `--config` flag → `INVESTIGATOR_CONFIG` env var → built-in
template shipped with the package.

---

## Supported providers

| Provider value | Talks to | Typical models |
|----------------|----------|----------------|
| `openai` | OpenAI Chat Completions API | `gpt-5`, `gpt-5-mini`, `o3` |
| `anthropic` | Anthropic Messages API (with prompt caching) | `claude-opus-5-5`, `claude-sonnet-5-5`, `claude-haiku-5-5` |
| `google` | Google Gemini `generateContent` API | `gemini-2.5-pro`, `gemini-2.5-flash` |
| `ollama` | Local Ollama OpenAI-compatible API | `qwen2.5-coder`, `llama3.2`, `mistral`, any pulled model |
| `openai_compatible` | Any OpenAI-compatible endpoint | LM Studio, vLLM, corporate gateways |

---

## Provider examples

### Anthropic (with native prompt caching)

```yaml
default_model:
  provider: anthropic
  model: claude-sonnet-5-5
  api_key_env: ANTHROPIC_API_KEY
```

```bash
export ANTHROPIC_API_KEY=sk-ant-...
```

### OpenAI

```yaml
default_model:
  provider: openai
  model: gpt-5-mini
  api_key_env: OPENAI_API_KEY
  reasoning_effort: medium   # optional: none | minimal | low | medium | high | max
```

```bash
export OPENAI_API_KEY=sk-...
```

### Google Gemini

```yaml
default_model:
  provider: google
  model: gemini-2.5-flash
  api_key_env: GEMINI_API_KEY
```

```bash
export GEMINI_API_KEY=...
```

### Ollama (fully local, no API key)

```bash
ollama pull qwen2.5-coder:7b
```

```yaml
default_model:
  provider: ollama
  model: qwen2.5-coder:7b
  api_base: http://localhost:11434/v1
  temperature: 0.1
```

`api_key_env` can be omitted entirely. No data leaves your machine.

### OpenAI-compatible endpoint

```yaml
default_model:
  provider: openai_compatible
  model: your-model-name
  api_base: https://proxy.corp.example.com/v1
  api_key_env: CORP_PROXY_API_KEY
```

---

## Per-agent model overrides

Any agent not listed under `agents:` inherits `default_model`:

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

  verifier:
    provider: anthropic
    model: claude-sonnet-5-5
    api_key_env: ANTHROPIC_API_KEY
```

### Agent roles & model sensitivity

| Agent name | Role | Model sensitivity |
|------------|------|-------------------|
| `investigator` | Lead Investigator planner: dispatches parallel worker batches, checks coverage, pivots on entities | **High** — drives overall investigation strategy |
| `sub_question_worker` | Parallel tool-calling worker: writes TSQ queries, inspects results, records cited findings (falls back to `query_expert` then `default_model`) | **High** — tool-calling & TSQ precision matter |
| `verifier` | Judicial audit of every finding (`GROUNDED` / `UNSUPPORTED` / `CONTRADICTED`) | **High** — catches unsupported claims before reporting |
| `reporter` | Writes executive summary, direct answer + citations, and recommendations (body is deterministic) | Medium |
| `schema_explorer` | Summarises sketch field stats into `SchemaSummary` | Low — fast/cheap model works well |
| `quick_answer` | Single-shot factual lookup (≤2 LLM calls, ≤1 query) | Low–Medium |
| `action_agent` | Direct sketch mutations (tag, untag, star, view link) | Medium |
| `windows_expert` / `macos_expert` / `linux_expert` | Optional OS artefact/event-ID guidance | Low–Medium |
| `memory` / `sketch_context` | Optional cross-case pattern and per-sketch fact extraction | Low–Medium |

---

## Automatic failover (`fallback_models:`)

Any model entry can declare an ordered `fallback_models:` list backed by a
process-wide circuit breaker (`model_fallback.py`):

```yaml
default_model:
  provider: anthropic
  model: claude-sonnet-5-5
  api_key_env: ANTHROPIC_API_KEY
  fallback_models:
    - provider: openai
      model: gpt-5-mini
      api_key_env: OPENAI_API_KEY
```

- **Deterministic errors** (auth, billing, unknown model) disable the failing
  model for the remainder of the process and immediately fail over.
- **Transient errors** (429 rate limit, 5xx, timeouts, transport errors) fail
  over per call and open the breaker after 3 consecutive failures (30 s
  cooldown doubling up to 10 min).
- **Invalid request errors** (bad input / context too long) propagate rather
  than retrying on another model.

---

## Model configuration fields

| Field | Required | Description |
|-------|----------|-------------|
| `provider` | Yes | `openai`, `anthropic`, `google`, `ollama`, `openai_compatible` |
| `model` | Yes | Provider model identifier |
| `api_key_env` | No | Name of env var holding the API key |
| `api_base` | No | Override the provider's default API base URL |
| `temperature` | No | Omit for reasoning models (automatically dropped with a warning if the model rejects sampling params) |
| `max_tokens` | No | Omit to use the provider's output ceiling; automatically raised to `min_max_tokens` for reasoning models if set too low |
| `reasoning_effort` | No | `none`, `minimal`, `low`, `medium`, `high`, or `max` |
| `fallback_models` | No | Ordered list of failover `ModelConfig` entries |

---

## Investigation tuning (`investigation:`)

| Field | Default | Description |
|-------|---------|-------------|
| `max_iterations` | `8` | Max Lead Investigator worker dispatch batches |
| `max_total_queries` | `80` | Hard cap on total queries across the run |
| `max_total_tokens` | `0` (off) | Optional LLM token cap; stops and reports when hit |
| `max_cost_usd` | `0.0` (off) | Optional LLM cost cap in USD |
| `worker_max_parallel` | `4` | Concurrent sub-question workers per batch (`1` = sequential) |
| `worker_max_turns` | `12` | Max native tool-calling turns per worker |
| `worker_max_queries` | `10` | Max searches/aggregations per worker |
| `worker_max_tokens` | `150000` | Max LLM tokens per worker |
| `worker_rows_per_search` | `15` | Sample rows returned per worker search |
| `schema_max_fields` | `50` | Max fields included in schema discovery |
| `schema_top_values` | `10` | Sample values fetched per field |
| `hitl_timeout_seconds` | `120` | Wait timeout for analyst input when `--hitl` is active |
