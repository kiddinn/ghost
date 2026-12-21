# Case Intake

A real investigation starts from a **tasking**: the alert that fired, an IOC you were handed, a known-bad time window. `CaseContext` (`ghost_investigator/case_context.py`) carries that so the tool expands *from your leads* instead of enumerating the kill chain in the abstract (analyst_methodology_v1 Step 4).

## Two ways to provide it

1. **YAML file** — `ghost --sketch-id <ID> --case-context my_case.yaml`. Copy `ghost_investigator/data/case_context.example.yaml` (heavily commented) and edit it.
2. **Interactive intake** — in an interactive session (no `--question`, at a TTY), the tool asks for any tasking fields you didn't supply, at the very start. Every question is skippable. This **never** runs (and never blocks) in non-interactive contexts — single-question runs, service mode, the `investigate` skill, `--json-output`, or piped stdin.

A field present-but-empty in the YAML (e.g. `iocs: []`) counts as "answered: none" and is not re-asked.

## Schema (3 keys, all optional)

| Key | Type | What it does |
|---|---|---|
| `incident_summary` | str | The triggering alert/tip + your working theory. Feeds decomposition (`case_anchors` input) and playbook matching. |
| `time_anchors` | list of `{start, end?, label?}` | Known-relevant windows. The first fully-bounded one is available as a query time-window prior. |
| `iocs` | list of `{type, value, note?}` | Typed indicators — **seed `entities_discovered`** so IOC pivots + entity follow-ups fire on iteration 1. |

`iocs[].type` ∈ `process | tool | ip_address | domain | hash | filename | account | host`. Friendly spellings are normalised: `ip`/`ipaddress`→`ip_address`, `user`/`username`→`account`, `hostname`/`computer`→`host`, `sha256`/`sha1`/`md5`→`hash`, `file`/`filepath`→`filename`, `url`→`domain`. The alignment to the entity types `run_ioc_pivots` already acts on is deliberate — a seeded IOC's `(entity_type, canonical)` matches `EntityRef` keying, so it pivots immediately.

## How each field is consumed

- `iocs` → `CaseContext.to_entity_refs()` → deduped typed `EntityRef`s appended to `state.entities_discovered` in `pipeline._build_initial_graph_state`.
- `incident_summary` + `time_anchors` + `iocs` → `CaseContext.anchors_prompt()` → the `case_anchors` input field of `DecomposeQuestion` (soft prior; current-case signals still win, and every sub-question is schema-gated). Empty when no context → decomposition is byte-identical to the no-context path.

## Programmatic / skill use

`pipeline.run_investigation(..., case_context=<CaseContext>)` accepts the model directly; `--json-output` consumers and the `investigate` skill pass a dict via `CaseContext.from_dict(...)`. `case_context` is not persisted in checkpoints — it is intake-time input, re-supplied on resume.

## Deferred (v1)

- Hard time-window injection into every query (today the window is a soft decomposition prior + available via `primary_time_window()`).
- Anchor-first sub-question ordering in the adaptive queue (seeding already makes anchor pivots fire early).
- A top-level `scope` key (a scope host = a `host`-typed IOC for now).
