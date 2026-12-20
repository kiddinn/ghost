# Plugin report formatters — v2

Status: **DRAFT — awaiting plan approval**
Supersedes: Part B of `plans/plugin_platform_and_report_v1.md` (the v1 sketch + the partial implementation already on disk under `cli/formatters/`; v2 will rewrite those four files and the CLI flag entirely).

Scope: Make `--report` the unified knob for "where this investigation's output goes." Each formatter is a plugin that **owns its destination** — server-side Story, stdout, file, or self-contained HTML — and produces standalone artifacts that don't require Timesketch access to consume.

## The four formats

| Format | Destination | Standalone | Notes |
|--------|-------------|------------|-------|
| `story` (default) | Timesketch sketch (server-side) | No — references Timesketch saved searches | Side effect: writes a Story. CLI prints `Story saved to sketch N: <title>`. No body to stdout. |
| `markdown` | stdout (or `--output PATH`) | Yes | Three-section markdown body **with inline event tables** (re-queried at render time via `tag:<name>`). |
| `json` | stdout (or `--output PATH`) | Yes | Three-section JSON payload + inline events under each `evidence_refs[].events`. Replaces `--json-output`. |
| `html` | `--output PATH` (single self-contained file) | Yes | Plotly-inline charts (per-finding event counts, hypothesis outcome pie, optional timeline strip). Embedded base64 images for any non-Plotly content. |

Stackable: `--report story --report markdown` saves the Story **and** prints markdown to stdout. `--report json --output report.json` writes JSON to the file. `--report story --report html --output report.html` saves the Story and writes the HTML file.

## Decisions baked in

Not re-litigated below.

1. **Re-query at render time** (vs. persist events on `InvestigationResult`). Markdown/JSON/HTML formatters fetch events via `ts_tools.execute_query_raw('tag:{0:s}'.format(ref.tag), ...)` per `EvidenceRef`. Keeps the result lean; the raw-events-never-leave invariant is preserved because re-fetched events live inside the formatter's render closure and are written straight to the output artifact (not handed to any LLM).
2. **HTML uses plotly with `include_plotlyjs='inline'`.** Self-contained ~3 MB file, no JS deps to fetch. Switch to CDN if file size becomes a problem.
3. **Default event sample size: 20 rows per `EvidenceRef`.** Configurable via `--event-sample-size N` (0 = no inlining; just counts). Default 20 covers the common case without blowing up file size. Findings with > 20 matches keep the full `event_count` in metadata so consumers can see the sample is partial.
4. **`--save` keeps controlling per-finding view persistence** (the `evidence_persister.save_evidence()` calls during the investigation). Story write is no longer gated by `--save` — it's gated by `'story' in report_formats`. Today's combined behavior splits cleanly: per-finding views are an investigation-time concern; story write is a reporting-time concern.
5. **Story side-effect moves out of `pipeline._save_results`** and into `cli/formatters/story.py`. The CLI dispatcher calls the formatter; the pipeline no longer auto-writes a Story. `_save_results` keeps its other duty (the `investigator_last_job` attribute write) since that's an investigation-state concern, not a report format.
6. **`text` format dropped.** Today's terminal pretty-print (`_print_report` with ─── separators) goes away. `--report markdown` covers the "give me readable text in my terminal" use case. Any future `text` format would be a new plugin file (cost: ~80 lines).
7. **Stateless formatter singletons.** Same pattern as extractors and platform experts: one `@register`-decorated class per file; no per-call state on `self`.

## Open questions to settle during implementation

- **Where does the JSON formatter put inlined events?** Inside each `details[].evidence_refs[].events: list[dict]`. Confirm shape during B.5.
- **Chart catalogue for HTML.** Opening set: per-finding event-count bar, hypothesis outcome pie, finding-timeline strip when ≥3 findings have time windows. Lock in B.6.
- **Re-query failure handling.** If a re-query fails (sketch deleted, server down, view name no longer matches anything), the formatter logs a warning and emits the EvidenceRef with `events: []` + a `re_query_error: str` field. Confirm in B.4.

---

## Step B.1 — Rewrite the `ReportFormatter` Protocol

**File**: `ghost_investigator/cli/formatters/base.py` (rewrite — v1 protocol is too thin).

```python
@runtime_checkable
class ReportFormatter(Protocol):
    name: str            # 'story', 'markdown', 'json', 'html'
    description: str
    requires_sketch: bool        # True for 'story' (server-side write)
    requires_ts_tools: bool      # True for any formatter that re-queries
    supports_path: bool          # False for 'story', True for the rest
    requires_path: bool          # True for 'html' (self-contained file)

    def accepts(self, result: object) -> bool: ...

    def render(
        self,
        result: object,
        *,
        sketch: object | None = None,
        ts_tools: object | None = None,
        path: str | None = None,
        event_sample_size: int = 20,
    ) -> None: ...
```

The four bool flags let the CLI dispatcher validate up front:
- `requires_sketch=True` formatter with no sketch → skip + warning
- `requires_path=True` formatter with no `--output` → error
- `supports_path=False` formatter with `--output` → error (e.g. `--report story --output foo`)
- `--output` set with >1 path-supporting format selected → error (ambiguous)

**Approval gate.** Confirm the four bool flags vs. a single `capabilities` enum/set. Bools are simpler to read at the call site; enum would be slightly more extensible.

---

## Step B.2 — Event-fetching helper

**New file**: `ghost_investigator/cli/formatters/event_fetch.py`.

One module-level function shared by markdown / json / html:

```python
def fetch_events_for_ref(
    ts_tools, ref: EvidenceRef, sample_size: int,
) -> tuple[list[dict], str | None]:
    """Re-query Timesketch for events behind an EvidenceRef.

    Queries ``tag:<ref.tag>`` capped at ``sample_size`` rows.
    Returns ``(events, error)``; ``error`` is None on success
    or a one-line message on failure. Empty events + None error
    means the tag exists but has zero matches.
    """
```

`sample_size=0` short-circuits to `([], None)` (formatters can request "counts only" mode without code branching).

**Approval gate.** Confirm the `tag:<name>` re-query strategy (vs. looking up the saved view by `view_name` and replaying its query). The tag is set on every matched event during the investigation, so `tag:<name>` is direct and reliable. Saved-view replay has the indirection cost of view lookup + the possibility that the view was edited post-investigation.

---

## Step B.3 — Rewrite the `story` formatter

**File**: `ghost_investigator/cli/formatters/story.py` (full rewrite).

Moves what `pipeline._save_results` does today (the `ts_tools.save_story(title=..., result=...)` call + the title construction at pipeline.py:622–631) into `StoryFormatter.render`. Prints `Story saved to sketch <id>: <title>` to stderr.

```python
@register
class StoryFormatter:
    name = 'story'
    description = 'Save the report as a Timesketch Story (default).'
    requires_sketch = True
    requires_ts_tools = True   # for ts_tools.save_story
    supports_path = False
    requires_path = False

    def accepts(self, result): ...  # InvestigationResult only

    def render(self, result, *, sketch, ts_tools, path=None,
               event_sample_size=20):
        # Build title (lifted from pipeline._save_results)
        # Call ts_tools.save_story(...)
        # click.echo('Story saved to sketch {}: {}', err=True)
```

**Pipeline change**: `pipeline.run_investigation` stops calling `_save_results` automatically (delete the `if save_artifacts: _save_results(...)` branch at pipeline.py:357–358). The `investigator_last_job` attribute write moves to its own helper called unconditionally (its purpose is resume state, not reporting). `save_artifacts` is renamed `save_views` on the result for clarity; the legacy `result.artifacts_saved` field becomes `views_saved` — but this rename is deferred to a follow-up to keep B.3 scoped.

**Approval gate.** Confirm:
- Story title construction stays at pipeline-level (today's `_STORY_TITLE_TEMPLATE`) or moves into `story.py`? Recommend moving — it's report-format-specific.
- The `investigator_last_job` attribute write happens unconditionally (today: gated by `save_artifacts`). Recommend yes — it's needed for `--resume`.

---

## Step B.4 — Rewrite the `markdown` formatter

**File**: `cli/formatters/markdown.py` (full rewrite).

Calls `render_three_section_markdown` (unchanged) **and** appends inlined event tables under each finding's Details block. Pseudo-shape per finding:

```markdown
### Sub-question N: <text>
<existing three-section markdown>

#### Evidence: <view_name>
**Tag**: `<tag>` · **Total matches**: 142 (showing first 20)

| timestamp | message | data_type | ...key fields... |
|-----------|---------|-----------|------------------|
| ...       | ...     | ...       | ...              |
```

The table columns are chosen via a small heuristic (`event.keys() ∩ {'timestamp', 'message', 'data_type', 'computer_name', 'username', 'process_name', ...}`) so the table stays readable without dumping every event field. Fall back to `event['message']` if no key fields match.

`requires_ts_tools=True`, `supports_path=True`, `requires_path=False`. With `path`, write to file (`click.echo(..., file=fh)`); without, print to stdout.

**Approval gate.** Confirm:
- The "key fields" heuristic — explicit allowlist vs. picking the top-K most-frequent keys across the sample. Recommend allowlist (predictable).
- Per-table row cap = `event_sample_size`. Anything beyond is summarised in the "showing first N of M" line.
- Re-query failure: render the EvidenceRef as `> ⚠ Could not fetch events: <error>` and continue. No hard failure.

---

## Step B.5 — Rewrite the `json` formatter

**File**: `cli/formatters/json_format.py` (full rewrite).

Extends today's `_emit_json_result` output by adding `events: list[dict]` under each `details[].evidence_refs[]`. Schema delta:

```jsonc
"evidence_refs": [
  {
    "view_name": "...",
    "tag": "...",
    "event_count": 142,
    "query_description": "...",
    "events": [{...}, {...}, ...],         // NEW (capped at event_sample_size)
    "events_sampled": 20,                  // NEW (== len(events))
    "re_query_error": null                 // NEW (set on failure)
  }
]
```

Same `requires_ts_tools=True`, `supports_path=True` shape as markdown. The existing kind-tagged Quick/Action payloads keep their current shape (no events to inline).

**Approval gate.** Confirm schema delta. Also confirm we bump `--json-output`'s schema version marker (if there is one — check during implementation; if not, document the change in `.claude/skills/investigate/SKILL.md`).

---

## Step B.6 — New `html` formatter

**File**: `cli/formatters/html.py` (new).

Single self-contained HTML file via `plotly.io.to_html(fig, include_plotlyjs='inline')`. Opening chart set:

1. **Per-finding event count bar** — x-axis: sub-question N, y-axis: `EvidenceRef.event_count` summed across refs. Color by finding status.
2. **Hypothesis outcome pie** — slices: PROVED / DISPROVED / INCONCLUSIVE / OPEN counts.
3. **Finding timeline strip** — emits only when ≥3 findings carry time-window metadata (`finding.time_window_start/end` if present). x-axis: time, y-axis: sub-question N, bars span the window.

Each chart is one Plotly `Figure` rendered via `fig.to_html(full_html=False, include_plotlyjs=False)` and concatenated into a single page; `include_plotlyjs='inline'` runs once at the top so all charts share the embedded library.

Below the charts: the three-section markdown body rendered to HTML via `markdown` library (`pip install markdown`) — or, if we don't want a new dep, a hand-rolled converter for our specific subset (## / ### / **bold** / tables / blockquote). Recommend `markdown` package: one dep, exhaustive coverage, deterministic.

Each `EvidenceRef`'s event table renders as a `<table>` with the same sample-size cap as markdown.

`requires_ts_tools=True`, `supports_path=True`, `requires_path=True` (HTML to stdout would be unusable).

**Approval gate.** Confirm:
- Add `plotly` and `markdown` to `requirements.txt`. Both are stable and widely available.
- Chart catalog (the three listed above) for v1; defer entity-network / sankey to v3.
- HTML page structure: chart row at top, then per-finding sections with embedded event tables. Sketch the HTML shell during implementation.

---

## Step B.7 — `--report` CLI option

**File**: `cli/main.py`.

```python
@click.option(
    '--report', 'report_formats',
    multiple=True,
    type=click.Choice(formatters.names(), case_sensitive=False),
    default=None,   # resolved to ('story',) inside main()
    help='Output format(s); repeat to emit multiple. ...',
)
@click.option(
    '--event-sample-size', default=20, type=int,
    help='Events to inline per EvidenceRef in markdown/json/html (0 disables).',
)
```

Deprecation aliases:
- `--json-output` → rewrite to `report_formats = ('json',)` + stderr warning
- `--output PATH` without `--report` → rewrite to `report_formats = ('json',)` + stderr warning (today's behavior)
- `--output PATH` with `--report json` (or any single path-supporting format) → valid, routes PATH to that formatter
- `--output PATH` with `--report html` → required combination (HTML needs a path)
- `--output PATH` with `--report story` + nothing else → error
- `--output PATH` with multiple path-supporting formats → error (ambiguous)

**Approval gate.** Confirm the deprecation behavior. Should `--json-output` still work three releases from now, or hard-deprecate in the next release after this lands? Recommend: warn now, document removal in v2.x.

---

## Step B.8 — Dispatch refactor in runner + interactive

**Files**: `cli/runner.py:43–141`, `cli/interactive.py:191–230`.

Replace the `isinstance` chain + `if json_output:` branches with:

```python
for fmt_name in report_formats:
    fmt = formatters.lookup(fmt_name)
    if not fmt.accepts(result):
        continue
    if fmt.requires_sketch and sketch is None:
        click.echo(f'Formatter {fmt_name!r} needs a sketch; skipping.',
                   err=True)
        continue
    fmt.render(
        result,
        sketch=sketch,
        ts_tools=ts_tools,
        path=output_path if fmt.supports_path else None,
        event_sample_size=event_sample_size,
    )
```

`_run_interactive`'s post-result "save now?" prompt (cli/interactive.py:208–220) is reworked: fires only when `story` was not in the selected formats AND no other formatter wrote anything user-visible. Today's "story always saved" intent is preserved by the `('story',)` default.

**Approval gate.** Confirm: in interactive mode, the prompt now reads "No story was saved. Save one now?" rather than today's "Create a story and saved views?" (separates the story-save question from the view-save question, which `--save` already controls).

---

## Step B.9 — Tests + docs

- New `tests/test_report_formatter_plugin.py` mirroring `tests/test_platform_expert_plugin.py`:
  - register/lookup/clear roundtrip
  - `accepts()` opt-out skipping
  - `requires_sketch=True` with `sketch=None` → skip + warning
  - `requires_path=True` with no path → error (CLI-level)
  - Stacked formats fire in order
  - `--json-output` deprecation alias produces JSON
  - Mock `ts_tools` for event re-query; verify `tag:<name>` is the executed query
- New `tests/test_html_formatter.py` — render to a tmp_path HTML, assert plotly `<div>` present, three charts present, sample events rendered, charts skipped when data missing
- `.claude/docs/commands.md` — document `--report`, `--event-sample-size`, mark `--json-output` deprecated, one example per format
- `.claude/docs/architecture.md` — point to `cli/formatters/` instead of `cli/print.py` for output rendering
- `.claude/docs/design_decisions.md` — append a Report-formatter plugin entry mirroring the platform-expert one
- `requirements.txt` — add `plotly`, `markdown`

**Approval gate.** Land Part B. Verify each format end-to-end against a known sketch.

---

## Risks & open questions

1. **`pipeline._save_results` removal blast radius.** Need to grep for callers of `_save_results` outside the pipeline module. Pre-flight in B.3.
2. **`save_results_after` (cli/interactive.py imports it at line 31).** This is the "post-investigation save now?" helper. After B.3 it has to call `StoryFormatter.render` directly instead of `_save_results`. May need a thin shim or to be replaced with formatter dispatch.
3. **`result.artifacts_saved` semantics.** Today: True iff `--save` was on AND the pipeline-level `_save_results` ran. After: it would need to mean "a story was written this run" — set by `StoryFormatter` after success. Existing readers (cli/runner.py:128, cli/interactive.py:201) keep working with that new meaning.
4. **Event re-query at large `event_count`.** A finding with 100k matches re-queries (capped at 20 rows by default) — should be cheap, but verify the query path supports a `limit` argument. If not, the helper has to truncate post-fetch.
5. **Plotly file size.** `include_plotlyjs='inline'` adds ~3 MB to every HTML report. Documented as a trade-off; CDN mode is a one-character change if it bites.
6. **`markdown` python package dependency conflict.** Some environments ship a different `markdown` package. Pin in `requirements.txt`.

## Critical files (modify or create)

**Create**:
- `ghost_investigator/cli/formatters/event_fetch.py`
- `ghost_investigator/cli/formatters/html.py`
- `tests/test_report_formatter_plugin.py`
- `tests/test_html_formatter.py`

**Rewrite** (the v1 stubs already on disk):
- `ghost_investigator/cli/formatters/base.py`
- `ghost_investigator/cli/formatters/story.py`
- `ghost_investigator/cli/formatters/markdown.py`
- `ghost_investigator/cli/formatters/json_format.py`
- `ghost_investigator/cli/formatters/__init__.py` (add `html`)

**Modify**:
- `ghost_investigator/cli/main.py` (revert the half-finished `--report` change from the v1 attempt; redo per B.7)
- `ghost_investigator/cli/runner.py` (dispatch loop per B.8)
- `ghost_investigator/cli/interactive.py` (dispatch loop + reworked save-now prompt per B.8)
- `ghost_investigator/pipeline.py` (remove auto-`_save_results`; split attribute write per B.3)
- `requirements.txt` (add `plotly`, `markdown`)
- `.claude/docs/commands.md`, `.claude/docs/architecture.md`, `.claude/docs/design_decisions.md`
