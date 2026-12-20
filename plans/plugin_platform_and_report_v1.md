# Plugin architecture: platform experts + report formatters — v1

Status: **DRAFT — awaiting plan approval**
Scope: Extend the extractor plugin pattern (`tools/extractors/`) to two more layers:

- **Part A** — Platform experts: a self-registering `PlatformExpert` plugin layer that owns its detection signals and its expert agent class. Eliminates the hardcoded `WINDOWS_KEYWORDS / MACOS_KEYWORDS / LINUX_KEYWORDS` frozensets, the three sibling kwargs threaded through `pipeline.py` → `SubQuestionRunner` → `RunContext`, and the hand-maintained dict in `manager.create_default_agents`.
- **Part B** — Report formatters: a `ReportFormatter` plugin layer exposed via `--report <format>` (multi-valued, default `story`). Replaces the implicit format-switching in `cli/runner.py` / `cli/interactive.py` (`isinstance` chains + `--json-output` flag).

The two parts are independent; either can land alone. Step approvals are per-step within each part.

## Motivation

Both layers fit the extractor pattern's three preconditions: an `if/elif`-style dispatch (Part B) or a `for x in HARDCODED_LIST` style (Part A), a closed set of homogeneous variants we expect to grow (ChromeOS / Android / cloud platforms; SARIF / MISP / STIX formats), and — crucially — every new variant currently requires edits to **multiple** unrelated modules. After the refactor, adding `agents/experts/chromeos.py` or `cli/formatters/sarif.py` is a single-file change.

A secondary win for Part B: `--report` lets the analyst pick output channels per invocation (`--report story --report json` runs both), which is currently unrepresentable.

## Decisions baked in

Not re-litigated below.

1. **Mirror the extractor pattern verbatim.** A `base.py` with a `@runtime_checkable Protocol`, a `registry.py` with `register` decorator + `lookup` / `all` / `applicable_workers` helpers, plugin files import the decorator and register themselves on import. No abstract base class, no entry-point discovery — same plain-Python pattern as `tools/extractors/`.
2. **Self-describing for the LLM** (Part A only). Each `PlatformExpert` exposes a one-line `description` so detection prompts and operator-facing docs can enumerate the registered platforms without hardcoded lists. Part B formatters do not face the LLM.
3. **Backwards-compatible CLI**. `--json-output` and `--output` keep working (Part B Step 3 aliases them to `--report json`). The default of `--report story` reproduces today's behavior exactly: write a Timesketch Story + print the three-section text report. Removing the deprecated flags is a v2 concern.
4. **Optional experts stay optional.** A `PlatformExpert` plugin whose agent class fails to construct (missing event DB, etc.) is logged-and-skipped, identical to today's `manager.create_default_agents` behavior.
5. **No new config surface** in v1. Plugins are discovered by import; enabling/disabling specific platforms or formats stays out-of-scope (operators can do this with `--report` for formats; for platforms there is no current operator knob to preserve).

---

# Part A — Platform expert plugin layer

## A.1 — Define the `PlatformExpert` Protocol and registry

**New files**:
- `ghost_investigator/agents/experts/__init__.py` — empty; just makes the package importable.
- `ghost_investigator/agents/experts/base.py` — Protocol definition.
- `ghost_investigator/agents/experts/registry.py` — `register` / `lookup` / `all_experts` / `score_all`.

```python
# base.py
@runtime_checkable
class PlatformExpert(Protocol):
    """Plugin contract for a platform expert.

    Each plugin owns three things:
      1. Detection signals (keywords + data-source hints) so
         platform_detection.py can score the question.
      2. A short LLM-facing description.
      3. An agent class to instantiate when the platform is
         relevant.
    """

    name: str            # 'windows', 'macos', 'linux', ...
    description: str     # one-line, shown in docs / LLM prompts

    # Detection signals. Plugins keep these in their own file so a
    # new platform = one new file, zero edits elsewhere.
    keywords: frozenset[str]
    data_source_scores: dict[str, int]   # substring -> hit weight

    # Agent class; instantiated by manager.create_default_agents.
    # None means "no expert agent for this platform" (detection
    # only, no LLM context).
    agent_class: type['BaseInvestigatorAgent'] | None

    def applies_to(
        self,
        question_lower: str,
        schema: 'SchemaSummary | None',
    ) -> int:
        """Return a non-negative score; 0 means not applicable.

        Default impl in a small abstract helper sums keyword hits
        + weighted data_source matches, so most plugins inherit
        it. Override only if the platform needs custom scoring.
        """
```

`registry.py` mirrors `tools/extractors/registry.py` lines 39–96 verbatim — `_REGISTRY: dict[str, PlatformExpert]`, `register(cls)` decorator that instantiates once, `lookup(name)`, `all_experts()` (sorted by name). New: `score_all(question_lower, schema) -> dict[str, int]` so `platform_detection.detect_all_platforms` collapses to one call.

**Approval gate.** Confirm:
- Package path `agents/experts/` (vs. e.g. `platforms/`).
- Protocol field names (`keywords`, `data_source_scores`, `agent_class`, `applies_to` returning int score).
- Default-helper location: a tiny `PlatformExpertBase` mixin in `base.py` that the three concrete plugins inherit from to share the keyword+source scoring, OR a free function `default_score()` they call from their own `applies_to`. Pick one before writing.

---

## A.2 — Port the three existing experts into plugin files

**New files** (one per platform; agent class moves wholesale):
- `ghost_investigator/agents/experts/windows.py`
- `ghost_investigator/agents/experts/macos.py`
- `ghost_investigator/agents/experts/linux.py`

Each file:
1. Holds the platform's `keywords` frozenset (lifted verbatim from `platform_detection.py:51–85`).
2. Holds the platform's `data_source_scores` dict (lifted from `platform_detection.py:192–217` — the hardcoded `windows_hits += 3` / `evtx += 3` / `winreg += 2` / etc. become `{'windows': 3, 'evtx': 3, 'winreg': 2}`).
3. Holds the agent class (moved from `agents/windows_expert.py` etc., with imports updated; the existing class body is unchanged).
4. Defines a `WindowsPlatform` (etc.) class implementing the Protocol, decorated with `@register`.

**Old files removed**: `agents/windows_expert.py`, `agents/macos_expert.py`, `agents/linux_expert.py` — their contents moved. Add backwards-compat re-exports? No — per CLAUDE.md feedback rule, don't add backwards-compat shims; update all imports in this step.

**Edits**:
- `manager.py:177–203` — drop the three explicit `from … import` lines (the `agents/experts/__init__.py` imports them, triggering registration). The optional-construction loop (`manager.py:217–239`) iterates `registry.all_experts()` instead of the hardcoded `('windows_expert', 'macos_expert', 'linux_expert', …)` tuple. Memory and sketch_context stay as today (they aren't platform experts).
- `manager.py:226` — `cls.get_agent_class(name)` becomes `expert.agent_class` for platform plugins.

**Approval gate.** Confirm:
- Agent classes move (not re-exported from old paths).
- The agent keeps `NAME = 'windows_expert'` for now (so `agents['windows_expert']` keys stay stable downstream), but the **plugin** name is `'windows'`. Plugin name is the canonical identifier; agent NAME is legacy.

---

## A.3 — Refactor `platform_detection.py` to delegate to the registry

**File**: `ghost_investigator/platform_detection.py` (full rewrite, ~70% smaller).

- Delete `WINDOWS_KEYWORDS / MACOS_KEYWORDS / LINUX_KEYWORDS` and the path/word split helpers (lines 51–143).
- `detect_all_platforms(question, schema)` becomes:
  ```python
  scores = registry.score_all(question.lower(), schema)
  return sorted(
      (n for n, s in scores.items() if s > 0),
      key=lambda n: scores[n],
      reverse=True,
  )
  ```
- `detect_platform()` unchanged.
- `get_platform_context()` (lines 255–299) takes `experts: dict[str, BaseInvestigatorAgent | None]` exactly as today; only the call-site changes (see A.4).

**Tests**: existing platform_detection tests should pass unchanged. If a test imports `WINDOWS_KEYWORDS`, update it to assert against `registry.lookup('windows').keywords`.

**Approval gate.** Confirm: registry knows about regex compilation, or each plugin compiles its own. Recommendation: registry caches a compiled regex per plugin keyed by plugin id, lazily. Plugins stay declarative.

---

## A.4 — Collapse the three kwargs into one `platform_experts` dict

**Files** (every site that names the three experts):
- `sub_question_runner.py:281–284, 313–315, 330–334` — `__init__` takes `platform_experts: dict[str, object] | None = None` instead of the three named kwargs. The `_experts` attribute already is a dict; just stop building it from three sources.
- `pipeline.py:524–576` — replace the three `agents.get(...)` lines and the three kwargs at call sites with one line: `platform_experts = {name: agents.get(name + '_expert') for name in registry.names() if agents.get(name + '_expert')}`. Pass `platform_experts=platform_experts` to `SubQuestionRunner`.
- `graph/state.py:839–841` — replace the three `windows_expert / macos_expert / linux_expert: Any` fields with `platform_experts: dict[str, Any] = field(default_factory=dict)`. Update all readers (grep for `windows_expert`, `macos_expert`, `linux_expert` in the graph package).
- `pipeline.py:54, 53, 62` and `manager.py:180–202` — drop the now-unused per-expert imports.

This step is mechanical but spans ~30+ call sites. Land it as one commit so the type-check is atomic.

**Approval gate.** Confirm the rename `platform_experts` (vs. `experts`, `os_experts`). Also confirm the key style: `'windows'` (plugin name) vs. `'windows_expert'` (legacy agent name). Recommendation: `'windows'` — consistent with the plugin registry.

---

## A.5 — Docs + tests

- `.claude/docs/architecture.md` — replace the per-expert bullets with one bullet pointing to `agents/experts/` and a one-liner about the plugin contract.
- `.claude/docs/design_decisions.md` — append a short entry mirroring the extractor entry.
- New test `tests/test_platform_expert_plugin.py`:
  - `register_then_lookup_round_trip`
  - `score_all_returns_per_plugin_scores`
  - A no-op fake `TestPlatform(name='test_os', ...)` registers, gets picked up by `detect_all_platforms` on a question containing its keyword, and then `clear_registry()` (test-only helper, mirror `manager.clear_registry`) cleans up.
- Existing platform-detection tests run unchanged.

**Approval gate.** Land Part A. Verify `ghost` end-to-end against a known sketch.

---

# Part B — Report formatter plugin layer + `--report` CLI

## B.1 — Define the `ReportFormatter` Protocol and registry

**New files**:
- `ghost_investigator/cli/formatters/__init__.py` — empty.
- `ghost_investigator/cli/formatters/base.py`:
  ```python
  @runtime_checkable
  class ReportFormatter(Protocol):
      name: str            # 'story', 'text', 'markdown', 'json'
      description: str     # for --help output
      requires_sketch: bool = False
      requires_path: bool = False   # True for formats that must write to a file

      def accepts(self, result: object) -> bool:
          """Whether this formatter can render the given result kind.

          The three known kinds (InvestigationResult, QuickAnswerResult,
          ActionResult) live in different modules; the formatter decides
          which to handle. A formatter that returns False is silently
          skipped at dispatch time.
          """

          ...

          def render(
              self,
              result: object,
              *,
              sketch: object | None = None,
              stream=None,
              path: str | None = None,
          ) -> None:
              """Emit the report. Implementations write to stream/path/sketch.

              MUST NOT raise on missing optional collaborators; log and
              skip instead (mirrors today's behavior for unsaved stories).
              """
  ```
- `ghost_investigator/cli/formatters/registry.py` — `register` / `lookup` / `all_formatters` / `names` (mirror `tools/extractors/registry.py`).

**Approval gate.** Confirm:
- Package path `cli/formatters/` (vs. `reporters/`, `outputs/`).
- The `accepts(result)` probe (vs. a separate `result_kinds: frozenset[str]` field). Probe is more flexible if formatters need to look at result contents (e.g. a `sarif` formatter only for findings with CVE refs); a static set is simpler.

---

## B.2 — Wrap the four existing formats as plugins

**New files** (each a thin wrapper around the existing rendering code; no behavior change):

| File | Wraps | Notes |
|------|-------|-------|
| `cli/formatters/story.py` | `pipeline._save_results` + `_print_report` | The **default** format. Writes a Timesketch Story (requires_sketch=True) AND prints the three-section text report to stderr, matching today's exact behavior. Skips story-save if `result.artifacts_saved` is already True (resume case). |
| `cli/formatters/text.py` | `cli/print._print_report` (plus `_print_quick_answer` / `_print_action_result` via `accepts()`) | Three-section pretty print to stdout. No story save. The "text without sketch write" mode. |
| `cli/formatters/markdown.py` | `agents/reporter.render_three_section_markdown` | Three-section raw Markdown to stdout (or `path` if given). Useful for piping to a Markdown viewer or PR comment. |
| `cli/formatters/json.py` | `cli/json_payload._emit_json_result` | Replaces `--json-output`. Writes to stdout or `path`. |

Each file ends with `@register` on a class implementing the Protocol. Existing render functions are imported and called; no duplication.

`story.py` is the only formatter with `requires_sketch=True`. Dispatcher (B.4) skips it with a warning when no sketch is available (the JSON-only / markdown-only paths).

**Approval gate.** Confirm:
- Default format is `story`. Stacking is allowed (`--report story --report json` runs both).
- `text` (terminal pretty-print) and `markdown` (raw md) are two separate formats. Could collapse into one with a `--format markdown` modifier — but the rendering code is genuinely different (`_print_report` uses click.echo with separators; `render_three_section_markdown` doesn't), so two plugins is cleaner.

---

## B.3 — Add the `--report` CLI option

**File**: `cli/main.py` (around line 200, near `--json-output`).

```python
@click.option(
    '--report',
    'report_formats',
    multiple=True,
    default=('story',),
    type=click.Choice(
        # Evaluated at click-load time; plugins must be
        # imported by then (handled via cli/formatters/__init__.py
        # importing each plugin module).
        sorted(formatter_registry.names()),
        case_sensitive=False,
    ),
    help=(
        'Output format(s). Repeat to emit multiple formats. '
        'Default: story (write Timesketch Story + print '
        'three-section report). Other formats: text, '
        'markdown, json.'
    ),
)
```

Deprecation aliases (keep working, log a one-line warning at startup if used):
- `--json-output` → appends `'json'` to `report_formats`. If `--output` is also set, that becomes the JSON formatter's `path`.
- `--output FILE` (used alone, today implies `--json-output`) → same.

**Approval gate.** Confirm:
- Default tuple `('story',)`. Confirm this preserves "Story saved to sketch N in Timesketch." stderr message today.
- Deprecation strategy: warning + alias (this plan) vs. hard-deprecate (delete the flags). Plan recommends alias for v1, hard-deprecate in v2.
- Whether `--report` should also work in interactive mode (yes, per B.5) and whether interactive should let the user change format per-question (no, not in v1 — too much CLI noise).

---

## B.4 — Refactor `_run_single` to dispatch via the registry

**File**: `cli/runner.py:43–141`.

Replace the `isinstance` chain + `if json_output:` branches with:

```python
sketch = ...
for fmt_name in report_formats:
    fmt = formatter_registry.lookup(fmt_name)
    if not fmt.accepts(result):
        continue
    if fmt.requires_sketch and sketch is None:
        logger.warning(
            'Formatter %r needs a sketch; skipping.', fmt_name)
        continue
    fmt.render(
        result,
        sketch=sketch,
        stream=sys.stdout,
        path=(output_path if fmt_name == 'json' else None),
    )
```

The "Story saved to sketch N" / "No story or views were saved" stderr messages (cli/runner.py:128–140) move into `cli/formatters/story.py` so they live with the formatter that produces them.

**Approval gate.** Confirm: `path=` is only routed to JSON in v1 (matches today's `--output` semantics). A future `--output-per-format` is out of scope.

---

## B.5 — Same dispatch refactor for `_run_interactive`

**File**: `cli/interactive.py:191–230`.

Same loop as B.4. The interactive "Create a story and saved views in Timesketch?" prompt (cli/interactive.py:208–220) is a separate concern: it fires only when `story` wasn't in the selected formats AND `result.artifacts_saved` is False. That logic moves into a helper next to the dispatch loop.

**Approval gate.** Confirm: in interactive mode, the post-result "save now?" prompt remains, but it's suppressed when the user explicitly picked `--report story` (story was already saved).

---

## B.6 — Tests + docs

- New `tests/test_report_formatter_plugin.py`:
  - Register a `RecordingFormatter` (in-memory). Run a fake `_run_single`-ish dispatch. Assert it received the result.
  - `accepts()` returning False skips dispatch.
  - `requires_sketch=True` with `sketch=None` skips with a warning, doesn't raise.
  - Stacked formats: `--report story --report json` writes both.
  - `--json-output` deprecation alias still produces JSON.
- `.claude/docs/commands.md` — document `--report`, mark `--json-output` deprecated, give one example per format.
- `.claude/docs/architecture.md` — one bullet pointing to `cli/formatters/`.

**Approval gate.** Land Part B. Verify each format end-to-end against a known sketch.

---

## Risks & open questions

1. **Click choice list at import time.** `--report`'s `click.Choice([...])` is evaluated when `cli/main.py` is imported, so every formatter plugin module **must** be imported before `main()` is decorated. `cli/formatters/__init__.py` doing `from . import story, text, markdown, json  # noqa: F401` handles this. Same trick the extractor `__init__.py` uses today.
2. **Plugin name vs. agent NAME collision** (Part A). `WindowsExpertAgent.NAME = 'windows_expert'` is referenced by `module_factory.ask_windows_expert` and by `agents['windows_expert']` everywhere. Plugin name `'windows'` is shorter. Risk: confusion if the two diverge further. Mitigation: keep both for now; flag a follow-up to unify in v2.
3. **`_run_interactive`'s post-result save prompt.** Today it always fires when `not result.artifacts_saved`. After B.5, semantics change: it fires only when `'story'` was not in the chosen formats. If the user runs `--report text` interactively expecting the prompt, they may be surprised. Plan: keep the prompt firing whenever no formatter wrote to the sketch — which matches the current intent (prompt only when nothing got persisted).
4. **`scripts/build_windows_event_db.py` paths** (Part A.2). The script imports `from ghost_investigator.agents.windows_expert import _DB_ENV_VAR`. After the move it becomes `from ghost_investigator.agents.experts.windows import _DB_ENV_VAR`. Confirm the script is the only external importer; grep before deleting the old module.
5. **OpenRelik / service entry points** may import platform agents directly. Pre-flight grep before A.2.

## Critical files (modify or create)

**Part A — create**:
- `ghost_investigator/agents/experts/__init__.py`
- `ghost_investigator/agents/experts/base.py`
- `ghost_investigator/agents/experts/registry.py`
- `ghost_investigator/agents/experts/{windows,macos,linux}.py`
- `tests/test_platform_expert_plugin.py`

**Part A — modify / delete**:
- `ghost_investigator/platform_detection.py` (delete keyword frozensets; delegate to registry)
- `ghost_investigator/manager.py` (lines 177–239)
- `ghost_investigator/pipeline.py` (lines 53–62 imports, 524–576 wiring)
- `ghost_investigator/sub_question_runner.py` (lines 270–335)
- `ghost_investigator/graph/state.py` (lines 839–841 plus all readers)
- `ghost_investigator/agents/{windows,macos,linux}_expert.py` (delete after move)
- `scripts/build_windows_event_db.py` (import path)
- `.claude/docs/architecture.md`, `.claude/docs/design_decisions.md`

**Part B — create**:
- `ghost_investigator/cli/formatters/__init__.py`
- `ghost_investigator/cli/formatters/base.py`
- `ghost_investigator/cli/formatters/registry.py`
- `ghost_investigator/cli/formatters/{story,text,markdown,json}.py`
- `tests/test_report_formatter_plugin.py`

**Part B — modify**:
- `ghost_investigator/cli/main.py` (add `--report`, deprecate `--json-output`)
- `ghost_investigator/cli/runner.py` (lines 43–141: dispatch loop)
- `ghost_investigator/cli/interactive.py` (lines 191–230)
- `.claude/docs/commands.md`, `.claude/docs/architecture.md`
