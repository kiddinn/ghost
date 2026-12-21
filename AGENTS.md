# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

**Ghost** (formerly Timesketch Investigator) is an AI-powered multi-agent forensic investigation tool for [Timesketch](https://github.com/timesketch/timesketch). It uses a thin native multi-provider LLM runtime (`ghost_investigator/llm_runtime.py`) for parallel tool calling and Pydantic structured outputs, exposes a stdio MCP server (`ghost-mcp`), and talks to the rewritten Timesketch server (FastAPI + ClickHouse) over its REST API, writing queries in TSQ. All datastore code lives in `ghost_investigator/backends/timesketch/`; the port is recorded in `plans/new_timesketch_backend_v1.md` (pinned upstream commit, API facts, TSQ traps).

## Licensing constraint (hard rule)

This project is **Apache-2.0**. **Never** add GPL/copyleft-licensed code, data, or anything *derived* from a GPL source into this codebase — not in `data/`, not vendored, not committed in any form. This includes content converted/extracted from GPL datasets (the conversion does not launder the licence). When ingesting external knowledge bases, **check the upstream licence first**; if it is GPL (or any copyleft incompatible with Apache-2.0), skip the source entirely — do not ship even an importer that targets it for committed output. Permissive licences (Apache-2.0, MIT, BSD, CC0) are fine to vendor with attribution. If a source's licence is unclear or mixed, stop and ask rather than assume. (E.g. LOLDrivers is Apache-2.0 → OK to vendor; SigmaHQ rules are DRL 1.1, MIT-style and not copyleft → OK, but each template must keep its rule `author` and link, and findings from a rule's matches must credit the author; LOLBAS and GTFOBins are GPL-3.0 → excluded.) List vendored third-party data in `NOTICE`.

## Documentation Index

Detailed reference docs live under `.claude/docs/`. Read the file for the topic you need:

- [.claude/docs/commands.md](.claude/docs/commands.md) — install, CLI flags, JSON output, resume, HITL, Sigma import, pytest, virtualenv
- [.claude/docs/architecture.md](.claude/docs/architecture.md) — directory tree and per-module responsibilities
- [.claude/docs/investigation_loop.md](.claude/docs/investigation_loop.md) — Planner–Worker investigation loop (schema → Lead Investigator + parallel workers → verify → report)
- [.claude/docs/design_decisions.md](.claude/docs/design_decisions.md) — invariants and rationale (raw-events-never-leave, two-phase queries, hypothesis tracking, ATT&CK-aware decomposition, memory tiers, HITL gating, etc.)
- [.claude/docs/configuration.md](.claude/docs/configuration.md) — YAML config knobs, persistent SQLite paths, programmatic API
- [.claude/docs/openrelik.md](.claude/docs/openrelik.md) — OpenRelik integration: prerequisites, HITL gates, cli_spec future-proofing pattern, failure modes
- [.claude/docs/code_style.md](.claude/docs/code_style.md) — Google Python style: naming, formatting, imports, docstrings, type annotations
- [.claude/docs/threat_model.md](.claude/docs/threat_model.md) — prompt injection: untrusted inputs, side-effecting sinks, the `untrusted.mark` boundary, memory hygiene
