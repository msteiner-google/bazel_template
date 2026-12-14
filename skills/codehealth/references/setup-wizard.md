# CodeHealth Setup Wizard (Config + Agentic Verification)

Follow these four steps in order during `/codehealth setup`.

## Step 1: Run `codehealth doctor --json` & Choose Scope + Verification Tier
Run:
```bash
codehealth doctor --repo . --json
```
Review `agent_verification` in the JSON output:
- Confirm `solver_ready: true` (`z3-5.3.1-static` embedded inside the `codehealth` binary, zero host Z3 required).
- Inspect `detected_frameworks`, `discovered_graphs`, `discovered_tools`, `spec_exists`, `tcb_dir_exists`, `mutants_exist`, and `traces_exist`.
- Ask the user for:
  1. `project_id`, `repo_slot`, `org_domains` (e.g. `acme.io`), and `identity.mode` (`local_part` | `hashed` | `disabled`).
  2. Telemetry sink (`file`, `http`, `pubsub`, `bigquery`, or local-only).
  3. Verification tier (if an agent framework was detected):
     - **Tier A:** Unscoped 9-language TCB boundary audit + out-of-band `--spec` + Proto3 receipt + fail-closed mutants.
     - **Tier A + Tier B:** Adds embedded Z3 Petri-net control-flow proofs (loops, at-most-once side effects, precedence, routing fallback, parallel state races) + runtime trace conformance.

Initialize `.codehealth/config.yaml` and `.git/info/exclude`:
```bash
codehealth init-config --repo . \
  --project-id <project_id> \
  --repo-slot <repo_slot> \
  --org-domains <domain> \
  --identity-mode <local_part|hashed|disabled>
```

## Step 2: Scaffold Out-of-Band Invariant Spec (`invariants.yaml`)
Ask whether to store the policy at:
- `.codehealth/invariants.yaml` (local gitignored sidecar via `.git/info/exclude`, zero repo footprint), OR
- An external policy path (e.g. `~/policies/<project>.yaml`) referenced via `agent_stack.spec_path` in `.codehealth/config.yaml`.

Pre-fill the YAML with:
- `boundaries:` protecting `policy/**` and `trusted/**` with `check_transitive: true`, `fail_on_unresolved_internal: true`, framework-specific forbidden imports (`agents/**`, `prompts/**`, `google.adk*`, `google.genai*`, `google.golang.org/adk*`, `@google/adk*`, `com.google.adk*`, `langgraph*`, `langchain*`, `@langchain/*`), dynamic-loader/I/O denylist (`importlib*`, `subprocess`, `urllib*`, `http.client`, `socket`, `aiohttp*`, `httpx*`, `requests*`, `child_process`, `os/exec`, `net/http`), and `forbid_calls_matching` (`__import__`, `os.system`, `os.popen`, `require`, `import()`).
- `control_flow:` defaults (`single_turn_in_flight`, `require_unknown_route_fallback`, `forbid_shared_state_races`, `forbid_silent_approximation`, `deadlock_free`) plus detected loops and irreversible `side_effects` (`max_executions_per_turn: 1`, `preceded_by`).
- `mutants:` pointing to `policy/mutants/**` or `trusted/mutants/**` with `require_all_rejected: true`.
- `trace_conformance:` pointing to `.codehealth/traces/*.jsonl`.
- `axioms:` (optional out-of-band `at_most_once_guard` / `opaque_node_contract` entries) and non-empty `assumptions:`.

## Step 3: Scaffold `policy/` or `trusted/` Directory (Requires Explicit Confirmation)
If `tcb_dir_exists` is `false`, ask explicit human confirmation before creating tracked files in the repository:
- `policy/guards/` — deterministic, zero-LLM policy guard module.
- `policy/mutants/` — fail-closed negative fixtures (e.g. a mutant importing the LLM SDK inside `policy/` and a mutant bypassing a prerequisite before an irreversible tool) that `codehealth verify` proves are REJECTED.
- Optional `CODEOWNERS` snippet locking `policy/` or `trusted/` to security/platform reviewers.

## Step 4: Trace Conformance Helper & Immediate Verification Smoke Check
For non-Petri runtimes (vanilla LangGraph, ADK Go/TS/Java, vanilla ADK Python), offer a test-suite trace logger emitting `.codehealth/traces/<run>.jsonl`:
```json
{"trace_id": "test_happy_path", "events": ["__start__", "verify_policy", "issue_refund"]}
```
Then run an immediate smoke check and display the full receipt (`proven`, `violated`, `assumed`, `taint_flags`, `guard_mutation_score_pct`):
```bash
codehealth verify --repo . --emit-receipt .codehealth/agent-verification-receipt.json
```
