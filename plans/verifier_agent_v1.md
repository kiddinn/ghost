# Verifier Agent — v1

Status: **COMPLETE** — `VerifierAgent` in `agents/verifier.py`, `VerifyFinding`/`CrossCheckVerdicts` signatures in `sigs/verification.py`, GROUNDED/UNSUPPORTED/CONTRADICTED verdicts surfaced inline in the three-section reporter's Investigation block, remediation rounds + optional `post_verification` HITL on budget exhaustion wired through the graph (`graph/nodes.py:verify_findings/remediate_flagged/apply_verification_demotions`).
Scope: Add a verification stage between investigation completion and report compilation.
Related ideas-file entry: item #1 in `ideas`.

## Decisions baked in

These were settled in conversation and are not re-litigated below.

1. **Scope**: per-finding only. Conclusion is *not* directly verified — if any finding is rejected and remediated, the conclusion is recomputed by the existing `assess()` path before re-entering verification.
2. **Kick-back**: only the flagged sub-question is re-run, not the whole pipeline.
3. **Remediation budget**: max **1** round (default and confirmed), configurable up to **2**. Hard cap at 2.
4. **Token discipline**: verifier sees structured findings only — no raw events. Each finding verified independently to keep input bounded; one final cross-finding consistency pass over verdicts only.
5. **Failure mode** (budget exhausted with unresolved discrepancies): **both** demote to `inconclusive` tier *and* annotate the report with verifier flags.
6. **HITL**: add a 4th hook `post_verification` that fires only when budget is exhausted with at least one `unsupported` / `contradicted` finding.

## Verdict model

Each finding gets one of three verdicts:

- `grounded` — claims in `evidence_summary` and `confidence_explanation` are supported by `evidence_refs` / `attempted_queries` / `data_gap_notes`.
- `unsupported` — claims exceed the evidence (overreach, hallucinated specifics, unjustified confidence). Overconfidence without an active contradiction lands here.
- `contradicted` — claims actively conflict with the cited evidence or with another finding's evidence.

A verdict carries: `verdict`, `rationale`, optional `remediation_directive` (a refined sub-question hint).

The verifier does **not** propose demotions or confidence caps — the orchestrator owns that decision (see Step 5: `INCONCLUSIVE` + `min(current, 0.4)` defaults applied uniformly when budget is exhausted). Keeping the verifier purely judicial avoids two LLMs both deciding finding status.

---

## Step 1 — Signature & Pydantic models

**File**: new `ghost_investigator/sigs/verification.py`, re-exported from `signatures.py`.

Add:
- `FindingVerdict` (enum: `GROUNDED`, `UNSUPPORTED`, `CONTRADICTED`).
- `FindingVerification` (Pydantic): `sub_question`, `verdict`, `rationale`, `remediation_directive: str | None`.
- `VerifyFinding` (DSPy Signature): inputs = sub-question, status, evidence_summary, confidence, confidence_explanation, evidence_ref_count, evidence_ref_sample (cap 10), attempted_queries, data_gap_notes; output = `FindingVerification`. Honesty rules mirror existing signatures — never accept claims that go beyond cited evidence; silence is not contradiction.
- `VerificationOutcome` (Pydantic): `verifications: list[FindingVerification]`, `passed: bool`, `round_number: int`, `unresolved: list[str]` (sub-question keys still failing after this round).

Token budget: input per call is bounded by sub-question + summary + a *count and small sample* of `evidence_refs` (no full ref dumps). Re-uses `_use_lm()` so the per-agent model override applies.

**Approval gate.** Confirm signature shape before writing code.

---

## Step 2 — Verifier agent skeleton

**File**: new `ghost_investigator/agents/verifier.py`.

- `VerifierAgent(BaseInvestigatorAgent)` registered in `manager.py` under name `verifier`.
- `verify_findings(findings: list[SubQuestionFinding]) -> VerificationOutcome`:
  1. Loop over findings; one `VerifyFinding` call per finding (independent, bounded input).
  2. Aggregate verdicts.
  3. `passed = all(v.verdict == GROUNDED for v in verifications)`.
- DSPy module sourced from shared `ModuleFactory` (per existing convention in `module_factory.py`).
- No raw event access — finding objects only.

**Approval gate.** Confirm interface before writing the orchestrator wiring.

---

## Step 3 — Orchestrator wiring (single-round, no remediation yet)

**File**: `ghost_investigator/agents/orchestrator.py` around line 1245.

Insert between `state.mark_complete(...)` (≈1236-1243) and `_notify('compile_report_start', ...)` (1245):

```
_notify('verify_start', {})
outcome = self._verifier.verify_findings(state.findings)
state.record_verification(outcome)   # new state mutator
_notify('verify_done', {'passed': outcome.passed})
```

`InvestigationState` gets a new field `verification_rounds: list[VerificationOutcome]` and a mutator `record_verification()` (consistent with the controlled-mutation pattern in `design_decisions.md`).

This step does **not** yet re-run anything — verdicts are recorded and the report compiles unchanged. Lets us land + test the verifier shape before touching the loop.

**Approval gate.** Confirm wiring location and state field.

---

## Step 4 — Remediation loop

Replace the single-call block from Step 3 with a bounded loop:

```
max_rounds = self._config.verifier.max_remediation_rounds  # default 1, cap 2
for round_n in range(max_rounds + 1):
    outcome = self._verifier.verify_findings(state.findings)
    state.record_verification(outcome)
    if outcome.passed or round_n == max_rounds:
        break
    # Re-run only flagged sub-questions
    flagged = [v for v in outcome.verifications
               if v.verdict != FindingVerdict.GROUNDED]
    self._loop_driver.rerun_flagged(state, flagged)
    # Recompute conclusion since findings changed
    state.mark_complete(self._investigator.assess(state))
```

**New responsibilities**:
- `LoopDriver.rerun_flagged()`: takes verifier directives, builds refined `SubQuestion`s, runs the existing per-sub-question cycle (`SubQuestionRunner`) — *not* a full new iteration. Replaces the prior `SubQuestionFinding` for that sub-question rather than appending (otherwise the verifier sees both old and new on the next round).
- Re-run path uses `remediation_directive` as a hint to `CraftQuery` (new optional input on the existing signature, defaulting to empty string — non-breaking).
- `assess()` re-run after re-investigation so `state.final_assessment` reflects the corrected findings before the next verification round.

**Approval gate.** This is the largest step — confirm the rerun-flagged contract and the finding-replacement (vs append) semantics before implementing.

---

## Step 5 — Failure-mode handling (demote + annotate)

When the loop exits with `outcome.passed == False`:

- For each unresolved finding: apply `suggested_status_demotion` (default to `INCONCLUSIVE` if not specified) and `suggested_confidence_cap` (default `min(current, 0.4)`). Use a new `state.demote_finding()` mutator.
- Pass the final `VerificationOutcome` to the reporter. `ReporterAgent.compile_report()` gets a new optional `verification_outcome=` kwarg; renders a "Verification Notes" section listing each unresolved finding with verdict + rationale.
- `finding_tier()` already routes inconclusive findings to the bottom of the tiered report — no change needed there.

**Approval gate.** Confirm the demotion defaults and the report section before touching `reporter.py`.

---

## Step 6 — HITL hook (`post_verification`)

In `analyst_feedback.py`:
- Add `post_verification` to the `ShouldAskHuman` decision points.
- Fires only when `outcome.passed == False` AND budget is exhausted AND `human_query_fn is not None`.
- Prompt summarises: "Verifier flagged N findings as unsupported/contradicted after M rounds. Accept demoted findings, request another investigation pass with manual guidance, or override?"
- Analyst override path can either accept demotion (default) or supply guidance text that drives one final remediation round (off-budget, gated by HITL only).

**Approval gate.** Confirm HITL prompt copy and the "off-budget when analyst overrides" rule.

---

## Step 7 — Config & registry

**File**: `ghost_investigator/config.py` + `investigator_config.yaml`.

```yaml
verifier:
  enabled: true
  max_remediation_rounds: 1   # 0 disables remediation; cap 2
  hitl_on_failure: false
agent_models:
  verifier: claude-haiku-4-5  # or whatever the user picks; honesty-rule prompts
```

Register `verifier` in `AgentManager` and add to the orchestrator's required agent list at `orchestrator.py:339`.

**Approval gate.** Confirm config keys and default model.

---

## Step 8 — Audit + JSON output

- Audit logger (`audit.py`): emit `verification_round` events with verdict counts and `verification_complete` with final pass/fail. Investigation context already correlates these.
- CLI `--json-output`: `InvestigationResult` gets `verifications: list[VerificationOutcome]`. Existing pretty-print mode shows a one-line summary ("Verifier: passed in 1 round" / "Verifier: 2 unresolved after 2 rounds — see report").
- `service.py`: no change needed; resilience loop already handles agent exceptions.

**Approval gate.** Confirm JSON-output shape (this is what the Claude Code skill consumes).

---

## Step 9 — Tests

- Unit: `VerifierAgent.verify_findings` against synthetic findings — grounded, hallucinated specific (e.g. claim cites IP not in evidence), and contradicted-by-other-finding cases.
- Integration: `pipeline.py` end-to-end with a mocked Timesketch client; verify rerun replaces (not appends) the flagged finding; verify demotion + annotation when budget is exhausted.
- Token-budget regression: assert per-call input under N tokens (pick N after a measurement pass).
- Existing test suite: `bash run_tests.sh` (uses `~/tsenv` per project convention).

**Approval gate.** Confirm test scope before writing.

---

## Step 10 — Docs

Update:
- `.claude/docs/architecture.md` — add `verifier.py` to the agents tree.
- `.claude/docs/investigation_loop.md` — insert step 12.5 (verification + remediation) between current 12 and 13.
- `.claude/docs/design_decisions.md` — new entry: "Verification before reporting".
- `.claude/docs/configuration.md` — `verifier:` block.
- `.claude/skills/investigate/SKILL.md` — explain how verifier failures surface in the JSON.
- Remove item #1 from `ideas` once landed.

**Approval gate.** Final review.

---

## Risks / open questions

- **Verifier-induced loops**: a noisy verifier could repeatedly flag findings the rerun can't fix. The hard cap of 2 + demotion path bounds this, but worth watching once we have telemetry.
- **Token cost**: one LLM call per finding per round. With ~10 findings and 2 rounds, that's up to 20 extra calls. Independent calls keep input bounded but this is non-trivial — flagged for the token-usage review at Step 9.
- **Honest verifier**: the prompt must explicitly forbid the verifier from inventing evidence-grounding rationale. Borrow the honesty rule pattern already in `signatures.py`.
- **Re-instantiation**: ensure the verifier's DSPy module comes from the shared `ModuleFactory` — do not instantiate per call.
