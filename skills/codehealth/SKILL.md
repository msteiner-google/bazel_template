---
name: codehealth
description: Set up, diagnose, audit, formally verify AI agent control flow (ADK, LangGraph, LangChain), override handoff readiness, and publish CodeHealth metrics using the standalone `codehealth` CLI.
---

# CodeHealth & Agentic Verification Skill

Use this skill for `/codehealth setup`, `/codehealth doctor`, `/codehealth audit`, `/codehealth verify`, `/codehealth override`, `/codehealth publish`, and `/codehealth backfill`.

## Trust-Boundary Rules (Mandatory)
1. **Human-gated publishing:** Never run `codehealth publish --yes` or `codehealth backfill --yes` without first showing the `--dry-run` payload and receiving explicit user confirmation.
2. **Out-of-band verification trust boundary:** Only scaffold or edit `--spec` (`invariants.yaml`) and `policy/` or `trusted/` directories during an explicit, human-approved `/codehealth setup` run. Never weaken or edit verification specs, guards, or mutants silently during `/codehealth audit` or normal coding.
3. **Zero code pollution in target repos:** Target repositories never need Bazel files, decorators, or comments inside agent source code. Local artifacts live in `.codehealth/` (excluded via `.git/info/exclude`).

## Commands

### `/codehealth setup`
Load `references/setup-wizard.md`. Run `codehealth doctor --repo . --json` first, walk through config/identity/sink/verification tier choices, scaffold `.codehealth/config.yaml` and out-of-band `invariants.yaml`, ask confirmation before creating any tracked `policy/` or `trusted/` files, and run an immediate `codehealth verify --repo .` smoke check.

### `/codehealth doctor`
Run `codehealth doctor --repo . --json` and report:
- Git, `.codehealth/config.yaml`, `.git/info/exclude`, and sink readiness (`sink.check_ready()`).
- Embedded static Z3 readiness (`agent_verification.solver_ready`, `solver_version`).
- Detected agent frameworks (`adk_python`, `adk_go`, `adk_ts`, `adk_java`, `langgraph_py`, `langgraph_ts`, `langchain_py`, `langchain_ts`) and missing verification scaffolding.

### `/codehealth audit`
1. Run `codehealth analyze --repo .` (pass `--no-sast` for sub-second offline iteration when no SAST binary is needed).
2. Read `.codehealth/local-audit.json` (including `metrics`, `handoff_gate`, and `agent_verification`) and `.codehealth/CODEHEALTH_LOCAL.md`.
3. Synthesize a concise, prescriptive `short_summary` (<= 280 chars) and `findings_summary` (<= 8,192 chars, citing concrete file paths, functions, and any `agent_verification` violations or taint flags) and stamp it onto `HEAD`:
   ```bash
   codehealth set-summary --repo . --short "..." --findings "..."
   ```
4. Surface the 6-check Handoff Readiness Gate and any local `agent_proof_blocker`.

### `/codehealth verify`
Run standalone Z3 control-flow verification and unscoped 9-language TCB boundary auditing:
```bash
codehealth verify --repo . [--spec /path/to/policy.yaml] [--strict] [--emit-receipt .codehealth/agent-verification-receipt.json]
```
Inspect `proven`, `violated` (with concrete Z3 counterexample traces), `boundary_violations`, `assumed`, `unverified`, `taint_flags`, `guard_mutation_score_pct`, and `trace_conformance_passed`.

### `/codehealth override`
Record a rationale-backed Handoff Readiness Gate override (<= 1,024 chars):
```bash
codehealth set-handoff-override --repo . --rationale "<why handoff is acceptable>"
```

### `/codehealth publish` & `/codehealth backfill`
Load `references/publish.md`. Always preview with `--dry-run`, verify zero PII/secrets, confirm with the user, then publish with `--yes`.

## References
- `references/setup-wizard.md` — Interactive onboarding for `.codehealth/config.yaml`, out-of-band `--spec`, `policy/`/`trusted/` scaffolding, and trace conformance.
- `references/publish.md` — Sink configuration (`file`, `http`, `pubsub`, `bigquery`, `multi`), `--dry-run`, and backfill workflow.
- `references/metrics-guide.md` — M1-M14 metrics, ECHS / AI-Friendliness / SQALE formulas, 6-check Handoff Gate, and Tier A / Tier B verification claims.
