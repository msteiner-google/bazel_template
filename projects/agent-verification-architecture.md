# Verifiable AI Agents (ADK & LangGraph/LangChain): Prescriptive Architecture & Implementation Guide

**Origin:** Generalized from `/Projects/code-health/docs/adk-verification-architecture.md` for standalone CLI distribution from this Bazel 9 monorepo (`proto/`, `rust/`, `docs/`) and `projects/code-health-design-doc.md`  
**Scope:**
- **Tier A (Universal TCB, Out-of-Band Specs, Receipts & Fail-Closed Mutants):** All Google ADK flavors (Python, Java, Go, TypeScript), LangGraph (Python, TypeScript), and LangChain (Python, TypeScript).
- **Tier B (Shared Petri-Net IR + Statically-Linked Z3 Proofs + Runtime Trace Conformance):** Python ADK v2, LangGraph (Python & TypeScript), and ADK Go / TypeScript / Java.
**Key Constraint:** **Zero Bazel and zero code annotations required in target repositories.** Bazel builds our standalone `codehealth` executable (with Z3 statically linked inside) in this monorepo; users run `codehealth verify --repo . --spec <policy.yaml>` directly on any plain Git repo (`uv`, `pip`, `npm`, `go`, Maven, Gradle).  
**Status:** Prescriptive Implementation Spec  
**Last revision:** 2026-12-13

---

## 1. Core Thesis & Split Responsibility Model

Do not attempt to formally verify LLM output semantics ("is the summary helpful?"). Instead, harden the **deterministic shell** around probabilistic LLM calls by combining two complementary ideas:

1. **Petri-Net Control-Flow Verification with Z3 (what to prove):** Compile agent orchestration (ADK workflows/blueprints or LangGraph `StateGraph`s) into one **shared Petri-net Intermediate Representation (IR)** and run an embedded, statically-linked **Z3** SMT solver to mechanically prove structural control-flow guarantees (single turn in flight, bounded loops, at-most-one irreversible commit, clean abort recovery, exhaustive routing, disjoint parallel state writes) without forking upstream SDKs.
2. **`google/anneal` assurance model (how to trust the verification):** Keep invariants **completely outside agent source code** (`--spec`), isolate a tiny fail-closed Trusted Computing Base (`trusted/` or `policy/`) enforced natively by the standalone binary across all 9 languages, emit taint-aware Proto3 verification receipts (`proven` vs. `assumed` vs. `unverified` vs. `tainted`), and ground models against stock runtimes via **runtime trace conformance**, SDK foil tests, and fail-closed mutant suites.

```text
+-------------------------------------------------------------------+
| UNTRUSTED / PROBABILISTIC LAYER (LLM + prompts + tool selection)  |
| - Generates text, picks routes, proposes tool calls / arguments   |
| - Treated by Z3 as an adversarial free-choice oracle              |
+---------------------------------+---------------------------------+
                                  | typed tokens / structured proposals
                                  v
+-------------------------------------------------------------------+
| DETERMINISTIC ORCHESTRATION LAYER (ADK / LangGraph -> Petri IR)   |
| - Turns, joins, races, permits, loop budgets, aborts, state keys  |
| - Proved structurally with embedded Z3 + pinned by trace replay   |
+---------------------------------+---------------------------------+
                                  | gated side-effect requests
                                  v
+-------------------------------------------------------------------+
| TINY TCB POLICY & OUT-OF-BAND SPEC LAYER (zero Bazel, zero hooks) |
| - Standalone `codehealth` binary + external `--spec policy.yaml`  |
| - 9-language import boundary audit, fail-closed mutants, receipt  |
+-------------------------------------------------------------------+
```

### Non-Negotiable Invariants

1. **Zero Bazel and zero code pollution in target repos:** Target repos need NO Bazel files, NO verification decorators, and NO comments inside agent code. Invariants live out-of-band in an external `--spec <policy.yaml>` file (or gitignored `.codehealth/invariants.yaml` via `.git/info/exclude`).
2. **One statically-linked standalone binary:** Z3 is statically linked into `codehealth` inside this Bazel monorepo via BCR `bazel_dep(name = "z3", version = "5.3.1")`. End users need zero `z3` installation on `PATH`.
3. **One-way TCB dependency boundary (9 languages, unscoped transitive + I/O denylist):** Files inside `protected_paths` (e.g., `trusted/**`, `policy/**`) MUST NOT directly or **transitively** import untrusted agent/prompt code or LLM/framework SDKs (preventing indirect leaks like `policy/guard.py -> utils/helper.py -> google.genai`). Because Stage 2 `dsm.rs` records only internal file-to-file edges over scoped `include_globs`, `agent_verify.rs` MUST run an **unscoped** repo pass over `protected_paths` and all transitively reachable files (ignoring `scope.include_globs` and generated-file filters), audit per-file `FileAnalysis.imports` (internal + external packages), and **fail closed** on unresolved internal imports inside `protected_paths`. *AST & static-analysis mitigations:* Extend `.scm`/AST captures beyond `import_statement` to catch `require()`, JS/TS dynamic `import()`, Python `__import__()`, and `os.system`/`os.popen`, and forbid dynamic loaders and raw network/subprocess modules (`importlib*`, `subprocess`, `urllib*`, `http.client`, `socket`, `aiohttp*`, `httpx*`, `requests*`, `child_process`, `os/exec`, `net/http`) inside `protected_paths`.
4. **Default-deny & fail-closed mutants:** Reject unmodeled/dynamic nodes (e.g., unannotated LangGraph `Command(goto=...)`, dynamic `Send(...)`, ADK `mode='task'`) unless explicitly allowlisted (which sets `tainted: true` and adds a taint flag in the receipt). Every invariant MUST have a negative mutant that `codehealth verify` proves is REJECTED.
5. **Trace conformance for non-Petri runtimes (Tier B):** Whenever the live runtime is stock LangGraph or ADK Go/TS/Java (rather than `adk-libpetri`'s executable Python Petri runtime), static extraction alone MUST set `tainted: true` and `taint_flags: ["unexecuted_model"]` unless trace-conformance tests replay recorded runtime traces against the proven Petri IR and confirm every trace is a legal firing sequence.

---

## 2. Out-of-Band Invariant Specification Format (`--spec`)

Users specify invariants in a standalone YAML file kept completely outside agent source code:
- **Local gitignored sidecar:** `.codehealth/invariants.yaml` (excluded via `.git/info/exclude`, zero customer-repo footprint)
- **Central org policy repo:** `~/policies/refund-agent.yaml` or `--spec /org-policies/agent-baseline.yaml` (one policy audited across many repos; coding agents editing the target repo cannot see or weaken it)
- **Optional `CODEOWNERS`-locked dir:** `.verification/invariants.yaml` (outside `src/` / `agents/`)

### Complete `--spec` Schema & Example

```yaml
schema_version: "1.0"
policy_name: "refund-agent-safety"

# Optional override; auto-detected from repo manifests when omitted
framework: "auto"                            # auto | adk_python | adk_java | adk_go | adk_ts | langgraph_py | langgraph_ts | langchain_py | langchain_ts

# 1. Architecture / TCB isolation (Tier A: unscoped transitive check via FileAnalysis.imports + internal graph across all 9 languages)
boundaries:
  - name: "policy_tcb_isolated_from_llm"
    protected_paths: ["policy/**", "trusted/**"]
    check_transitive: true                   # walks unscoped internal edges + FileAnalysis.imports on every reachable file
    fail_on_unresolved_internal: true        # fail closed if an internal import inside protected_paths cannot be resolved
    forbid_imports_matching:
      # Untrusted agent & prompt code
      - "agents/**"
      - "prompts/**"
      # LLM & agent frameworks
      - "google.adk*"
      - "google.genai*"
      - "google.golang.org/adk*"
      - "@google/adk*"
      - "com.google.adk*"
      - "langgraph*"
      - "langchain*"
      - "@langchain/*"
      # Close static-analysis blind spots (dynamic loaders & raw network/subprocess I/O)
      - "importlib*"
      - "subprocess"
      - "urllib*"
      - "http.client"
      - "socket"
      - "aiohttp*"
      - "httpx*"
      - "requests*"
      - "child_process"
      - "os/exec"
      - "net/http"
    forbid_calls_matching:                   # AST call-expression checks beyond import statements
      - "__import__"
      - "os.system"
      - "os.popen"
      - "require"
      - "import()"                           # JS/TS dynamic import expressions

# 2. Control-flow, state & side-effect invariants (Tier B: proved by embedded Z3 over shared Petri IR)
control_flow:
  defaults:
    single_turn_in_flight: true              # G1: no overlapping turns per session
    require_unknown_route_fallback: true     # G3: every LLM router / conditional edge handles unknown routes
    forbid_shared_state_races: true          # parallel branches must write disjoint state keys or commutative reducers
    forbid_silent_approximation: true        # fail closed on unannotated Command(goto=...) / dynamic Send / task agents
    deadlock_free: true                      # every non-terminal reachable marking can progress to terminal state

  loops:
    - name: "bounded_clarification_loop"
      target: "clarify_user_intent"          # node/workflow/subgraph name
      max_iterations: 3                      # G2: Z3 proves structural termination <= 3

  side_effects:
    - name: "at_most_one_refund_per_turn"
      tool: "issue_refund"                   # irreversible tool / transition name
      max_executions_per_turn: 1             # G4: Z3 proves place_bound <= 1 (requires permit token, not status check)
      preceded_by:
        - "verify_refund_policy"
        - "human_approval"

  # Optional explicit allowlist for dynamic nodes (adds taint flag unless justified in `assumptions`)
  allow_approximated_nodes: []

# 3. Fail-closed negative fixtures (mutants) checked by `codehealth verify`
mutants:
  paths: ["policy/mutants/**", "trusted/mutants/**", ".verification/mutants/**"]
  require_all_rejected: true                 # exit non-zero if ANY mutant passes Z3 or guard checks

# 4. Runtime trace conformance (required for Tier B on LangGraph & ADK Go/TS/Java to clear "unexecuted_model" taint)
trace_conformance:
  trace_globs: [".codehealth/traces/*.jsonl"]
  require_conformance: false                 # set true in CI once differential/trace tests emit execution traces

# 5. Out-of-band axioms for custom workflow nodes, locks & external guards (zero decorators in agents/)
#    Injected into the Petri IR as assumed permits/effects and copied verbatim into receipt.assumed.
axioms:
  - target: "agents/tools/billing.py:issue_refund"
    kind: "at_most_once_guard"               # at_most_once_guard | opaque_node_contract
    mechanism: "policy/guards/commit_policy.py:refund_lock (shared asyncio.Lock + per-turn committed flag)"
    verified_by_test: "tests/test_concurrent_refund_lock.py::test_parallel_branches_single_commit"
  # Optional example for an opaque custom workflow node:
  # - target: "agents/custom_router.py:dispatch_node"
  #   kind: "opaque_node_contract"
  #   mechanism: "Bounded dispatch reviewed in PR #42"
  #   writes: ["dispatch_status"]
  #   routes: ["approve", "reject"]
  #   verified_by_test: "tests/test_dispatch_node.py::test_routes_exhaustive"

# 6. Explicit assumptions (copied verbatim into .codehealth/agent-verification-receipt.json; empty list triggers warning)
assumptions:
  - "issue_refund API is idempotent on idempotency_key"
  - "External IAM caps refund service account at <= $500 per call"
```

### Invocation (Zero Bazel in Target Repo)

```bash
# Verify any plain Python, TS, Go, or Java agent repo with an external policy file
codehealth verify --repo ./my-agent --spec ~/policies/refund-agent.yaml

# Or auto-discover .codehealth/invariants.yaml and emit receipt + Markdown summary
codehealth verify --repo ./my-agent --emit-receipt .codehealth/agent-verification-receipt.json
```

---

## 3. Multi-Framework Coverage Matrix (Tier A + Tier B)

| Capability | ADK Python v2 | LangGraph (Py & TS) | ADK Go / TS / Java | LangChain (LCEL / `AgentExecutor`) |
| :--- | :--- | :--- | :--- | :--- |
| **Tier A: Unscoped transitive TCB boundary audit (`FileAnalysis.imports` + internal graph)** | Native | Native | Native | Native |
| **Tier A: Out-of-band `--spec` + Proto3 receipt + mutants** | Native | Native | Native | Native |
| **Tier B: Graph extraction -> Shared Petri IR** | `adk-libpetri` YAML / `tree-sitter` | `tree-sitter` `StateGraph` (or optional test-exported `get_graph()` JSON) | `tree-sitter` (`Sequential` / `Parallel` / `Loop` / transfers) | Out of scope (linear chains / opaque single loop; Tier A only) |
| **Tier B: Shared-state concurrency race check** | `Session.state` write-only egress check | Disjoint `State` key / commutative reducer check across parallel branches | `Session.state` write-only egress check | N/A |
| **Tier B: Embedded Z3 proofs** | Native (embedded Z3) | Native (embedded Z3) | Native (embedded Z3) | `max_iterations` static check only |
| **Tier B: Model-to-runtime grounding** | Executable `PetriWorkflow`/`PetriNet` + diff/foil tests | Runtime trace conformance replay (`traces/*.jsonl` vs Petri IR) | Runtime trace conformance replay (`traces/*.jsonl` vs Petri IR) | Native unit / guard-mutant tests |

### Vanilla ADK / LangGraph vs. Optional `adk-libpetri` Executor

Users do **NOT** need `adk-libpetri`'s executor runtime. Vanilla ADK (Python, Go, TypeScript, Java) and vanilla LangGraph (Python, TypeScript) are first-class targets: `codehealth verify` extracts the workflow graph directly into the shared Petri IR and runs embedded Z3 on it with zero runtime swap.

- **What vanilla ADK / LangGraph + Z3 proves directly:** Reachability and ordering (`preceded_by`), loop termination (`max_iterations` / `recursion_limit`), exhaustive routing (`_unknown` branch), DAG at-most-once side effects (when the commit sits after a fan-in join), and parallel `State` key write-race freedom.
- **Handling concurrent races without `adk-libpetri`'s executor:** Either (1) move the irreversible tool call *after* a fan-in join node (structurally provable by Z3 in vanilla ADK/LangGraph), or (2) wrap the tool in a deterministic single-use permit / mutex guard inside `policy/` or `trusted/guards/`, document it in `assumptions:`, and verify it with a negative mutant.
- **When `adk-libpetri`'s executor is optional:** Only needed if a Python ADK v2 team explicitly wants a Petri-net runtime to execute exotic concurrency primitives (race-to-first-commit, K-of-N quorum, timed `DropLate` abort ladders) natively.

### Framework-Specific Tier B Rules

1. **LangGraph (Python & TypeScript):**
   - `codehealth verify` runs 100% statically via `tree-sitter` (`add_node`, `add_edge`, `add_conditional_edges`, `interrupt()`, `END`) and **never imports or executes target repository code**. Optionally, the user's own test suite may export `app.get_graph().to_json()` to `.codehealth/graphs/*.json` (alongside `.codehealth/traces/*.jsonl`) for `codehealth verify` to ingest statically without executing untrusted code.
   - **Default-deny on dynamic routing:** Reject unannotated `Command(goto=...)` or dynamic `Send(...)` fan-outs unless target nodes are statically declared (`Command[Literal["node_a", "node_b"]]` / `ends={...}`), or set `tainted: true` and `taint_flags: ["dynamic_routing"]` in the receipt.
   - **State write-race check:** Verify that nodes reachable concurrently in a parallel fan-out either write disjoint `State` keys or target keys annotated with an associative/commutative reducer (e.g. `Annotated[list, operator.add]`).
2. **ADK Go / TypeScript / Java:**
   - Extract `SequentialAgent`, `ParallelAgent`, `LoopAgent`, and sub-agent transfer edges via `tree-sitter` (`go.scm`, `typescript.scm`, `java.scm`) into the same Petri IR -> embedded Z3.
   - Set `tainted: true` and `taint_flags: ["unexecuted_model"]` in the receipt until runtime trace logs (`.codehealth/traces/*.jsonl`) are replayed against the verified Petri IR via `platform_verify::trace_conformance` and pass 100%.
3. **Classic LangChain (`LCEL` / `AgentExecutor`):**
   - Keep at **Tier A** (TCB import boundary + `trusted/` pre-commit tool guards + guard mutants + static `max_iterations` check). Do not force linear `prompt | llm | parser` chains into Petri nets.

### Lowering Custom Functions & AST-Guided Axiom Refinement

Real ADK `Workflow` / `BaseAgent` apps and LangGraph `StateGraph` apps rely heavily on **custom functions** (routing functions, custom node callables, and hand-written `asyncio.Lock` / `Semaphore` / `sync.Mutex` guards), not only declarative agent trees. Ignoring function bodies misses real bugs, while treating every lock as opaque causes false positives. `platform_verify` lowers custom functions in three explicit tiers during static `tree-sitter` compilation to `PetriNetIr`:

1. **Custom routing / edge functions (`add_conditional_edges`, ADK `Workflow` edge callables):**
   - Extract possible outcomes from `Literal[...]` / `Enum` / union return annotations or AST `return "..."` string literals.
   - Lower the router to an unconstrained Petri **`xor` free choice** over those outcomes (plus an explicit `_unknown` branch whenever the return type is open `str`). Because Z3 checks every possible outcome, it does not need to understand business logic inside the router: this is a sound over-approximation.
   - If the target is computed dynamically (e.g., `return state["next_node"]`), fail closed into `unverified` with `tainted: true` and `taint_flags: ["dynamic_route_target"]`.
2. **Custom workflow nodes (`def` / `async def` nodes, `BaseAgent._run_async_impl`, TS/Go/Java equivalents):**
   - Before lowering a custom node to an atomic Petri transition, scan its AST body for four hidden control-flow or side-effect escapes:
     - **Hidden side effects & state writes:** Calls to tracked irreversible tools or mutations of `Session.state[...]` / returned `State` dict keys tag the transition as a commit or state-writer so Z3 enforces G4 and parallel state-race rules on custom nodes, not just `LlmAgent` tools.
     - **Hidden internal concurrency:** Static `asyncio.gather(a(), b())` / `Promise.all([...])` lowers into parallel Petri branches; dynamic concurrency (`asyncio.create_task` in a loop, `TaskGroup`, `ThreadPoolExecutor`, unbounded goroutines) marks the node `unverified` with `tainted: true` and `taint_flags: ["opaque_internal_concurrency"]`.
     - **Hidden internal retry loops:** `while` / `for` loops wrapping LLM or tool calls lower to a bounded cycle when a static bound (`range(N)`, `max_retries`) is present, or fail verification on `while True:` without a static break counter (`unbounded_internal_loop`).
     - **Hand-written locks vs. at-most-once guards (`asyncio.Lock`, `asyncio.Semaphore(1)`, `sync.Mutex`, or `policy/` guard):** A reusable mutex (`async with lock:` / `mu.Lock()`) enforces **mutual exclusion** (serialization), NOT **at-most-once execution** (`max_executions_per_turn: 1`): without a per-turn committed/idempotency check inside the critical section, two branches still run sequentially and double-commit. Therefore, `custom_fn.rs` distinguishes the two:
       - Inject a **single-use `assumed_permit`** for G4 **only** when (a) all competing call sites reference the **same** non-local lock identity (module-level, class/struct attribute, or `policy/`/`trusted/guards/`) **and** (b) the lock critical section encloses a check-then-set per-turn committed/idempotency guard (or an explicit `--spec` `axioms:` entry with `kind: "at_most_once_guard"` covers it).
       - Model a plain non-local lock *without* an enclosed per-turn guard only as a **reusable mutex** (acquired on entry, returned on release), so Z3 still catches sequential double-commits.
       - Explicitly **reject function-local locks** (`lock = asyncio.Lock()` created inside the function body, giving every call a fresh lock) as a real bug rather than suppressing anything.
       - Log every auto-injected `assumed_permit` under `assumed` (never `proven`) in the receipt and set `tainted: true`, `taint_flags: ["untested_assumed_guard"]` unless backed by a concurrency/mutant test.
3. **Opaque custom functions (out-of-band `axioms:` in `--spec`):**
   - When a custom node uses dynamic dispatch or external libraries that `tree-sitter` cannot inspect reliably, default-deny marks it `unverified` with `tainted: true` and `taint_flags: ["opaque_custom_node"]` rather than silently guessing.
   - Teams declare reviewable guard or node contracts in the out-of-band `--spec` `axioms:` block (`target`, `kind: at_most_once_guard | opaque_node_contract`, `mechanism`, `verified_by_test`, plus optional `writes` and `routes` when `kind: "opaque_node_contract"`) with zero decorators or annotations in `agents/`. The lowerer injects the declared permit/effects into `PetriNetIr` and copies the exact axiom + backing test verbatim into `receipt.assumed`.
   - Adopting `adk-libpetri`'s executor natively upgrades a permit from `assumed` (hand-written lock or axiom) to `proven` (enforced structurally by the runtime net).

---

## 4. Architecture Layout Inside This Monorepo

Bazel is strictly our internal build/test/release harness for the standalone binary and Proto3 schemas:

```text
proto/
  verification/
    v1/
      BUILD.bazel                            # exports_files(["receipt.proto"]), proto_library, rust_prost_library, py_proto_library, js_library
      receipt.proto                          # Canonical Proto3 VerificationReceipt (framework-agnostic)
      receipt_proto_test.rs
      receipt_proto_test.py
rust/
  libs/
    platform/
      verify/                                # Reusable domain-agnostic verification crate (crate: platform_verify, ZERO codehealth deps)
        BUILD.bazel                          # Depends on //proto/verification/v1:receipt_rust_proto + statically-linked @z3
        Cargo.toml
        src/
          lib.rs                             # Public VerificationEngine & ReceiptBuilder
          spec.rs                            # Parses & validates out-of-band `--spec` YAML (Section 2)
          petri_ir.rs                        # Framework-agnostic Coloured Petri Net IR (places, transitions, permits, inhibitors, state-key effects)
          z3_solver.rs                       # Embedded statically-linked Z3 SMT verifier (P-invariants + k-bounded model checking + counterexample traces)
          trace_conformance.rs               # Replays runtime event traces (*.jsonl) against Petri IR to prove zero model-vs-runtime drift
          boundary.rs                        # Generic one-way import boundary auditor over module dependency edges
          mutants.rs                         # Fail-closed negative-fixture runner (exits non-zero if any mutant passes)
          receipt.rs                         # Reads/validates/writes VerificationReceipt JSON & Markdown
          extractors/
            mod.rs                           # GraphExtractor trait: repo AST/artifacts -> PetriNetIr
            custom_fn.rs                     # Custom router/node AST lowerer (hidden writes, gather, loops, non-local vs. local locks, --spec axioms)
            adk_yaml.rs                      # adk-libpetri YAML/JSON blueprint parser
            adk_ast.rs                       # tree-sitter extractor for ADK Python, Go, TS, Java workflows
            langgraph.rs                     # LangGraph Py/TS extractor (tree-sitter + test-exported get_graph() JSON + State key race checker)
    codehealth/
      analyzer/
        src/
          agent_verify.rs                    # Stage 4a adapter: unscoped FileAnalysis.imports boundary pass + composite cache + platform_verify
          config.rs                          # Extends AgentStackConfig (spec_path, blueprint_globs, trace_globs, require_agent_proofs)
          doctor.rs                          # Detects ADK (Py/Go/TS/Java), LangGraph (Py/TS), LangChain (Py/TS) & spec readiness
          pipeline.rs                        # Writes .codehealth/agent-verification-receipt.json + local-audit.json["agent_verification"]
          report.rs                          # Renders Agent Control-Flow Verification & TCB Audit section + Handoff Gate blockers
  tools/
    codehealth/
      src/
        main.rs                              # `codehealth verify --repo <dir> [--spec <path>] [--strict] [--emit-receipt <path>]`
```

---

## 5. Compiled Proto3 Verification Receipt (`proto/verification/v1/receipt.proto`)

```protobuf
syntax = "proto3";

package verification.v1;

enum VerificationStatus {
  VERIFICATION_STATUS_UNSPECIFIED = 0;
  PROVEN = 1;
  PROVEN_WITH_ASSUMPTIONS = 2;
  VIOLATED = 3;
  TAINTED = 4;
  SKIPPED = 5;
}

message ProvenClaim {
  string claim = 1;           // e.g. "at_most_one_refund_per_turn"
  string solver = 2;          // e.g. "z3-5.3.1-static"
  string method = 3;          // "p_invariant" (unbounded) | "bmc(k=16)" (bounded) | "static_dsm"
  string scope = 4;           // e.g. "free-choice xor, 2 concurrent arrivals"
}

message ViolatedClaim {
  string claim = 1;
  string reason = 2;
  // Local-only Z3 counterexample firing trace (never exported to telemetry sinks).
  repeated string counterexample_trace = 3;
}

message BoundaryViolation {
  string source_file = 1;
  string imported_target = 2;
  int32 line = 3;
}

message VerificationReceipt {
  string schema_version = 1;               // "1.0"
  string policy_name = 2;                  // From --spec policy_name
  string commit_sha = 3;                   // Local git HEAD (never exported to telemetry sinks)
  string framework = 4;                    // adk_python | adk_java | adk_go | adk_ts | langgraph_py | langgraph_ts | langchain_py | langchain_ts
  string framework_version = 5;
  string verifier_version = 6;
  VerificationStatus status = 7;
  bool tainted = 8;
  repeated ProvenClaim proven = 9;
  repeated ViolatedClaim violated = 10;
  repeated string assumed = 11;
  repeated string unverified = 12;
  repeated string taint_flags = 13;        // e.g. "unexecuted_model", "dynamic_routing", "dynamic_route_target", "opaque_internal_concurrency", "opaque_custom_node", "untested_assumed_guard", "approximated_nodes"
  repeated BoundaryViolation boundary_violations = 14;
  optional double guard_mutation_score_pct = 15; // % of mutants rejected (0..100)
  optional bool trace_conformance_passed = 16;   // true when runtime traces conform to verified Petri IR
}
```

---

## 6. Integrating with `codehealth`, `doctor`, and `/codehealth setup` (`projects/code-health-design-doc.md`)

### 6.1 `codehealth doctor` & `/codehealth setup` Skill Workflow

Make verification ready in under 2 minutes during onboarding via `codehealth doctor --json` and `skills/codehealth/references/setup-wizard.md`:

1. **What `codehealth doctor --json` reports under `agent_verification`:**
   - **Embedded Z3 solver check:** Confirms statically-linked Z3 (`z3-5.3.1-static`) initializes cleanly inside the binary (zero host `z3` install required) and reports `solver_ready: true`.
   - **Framework & graph discovery:** Scans repo manifests and ASTs for `adk_python`, `adk_go`, `adk_ts`, `adk_java`, `langgraph_py`, `langgraph_ts`, `langchain_py`, `langchain_ts`, plus optional `adk-libpetri` (only flagged as informational/optional for Python ADK v2).
   - **Scaffolding & readiness checks (pass/warn with concrete remediation):** Explicitly checks whether the repo has (a) an out-of-band `--spec` / `.codehealth/invariants.yaml`, (b) a protected `policy/` or `trusted/` directory (with `guards/` and `mutants/`), (c) discovered `StateGraph`/`Workflow` entrypoints and irreversible tool names covered by the spec, and (d) runtime trace logs (`.codehealth/traces/*.jsonl`). Any missing piece surfaces as a structured `doctor` finding pointing directly to `/codehealth setup` to scaffold it.
2. **What `/codehealth setup` (`skills/codehealth/references/setup-wizard.md`) walks the user through:**
   - **Step 1 (Scope & Tier choice):** Shows detected framework(s) and missing verification scaffolding from `doctor --json`, and asks whether to enable Tier A (TCB boundaries + receipts) or Tier A + Tier B (embedded Z3 control-flow proofs on the vanilla ADK/LangGraph graph).
   - **Step 2 (Scaffold `--spec` automatically):** Creates or repairs an out-of-band `invariants.yaml` at `.codehealth/invariants.yaml` (automatically excluded via `.git/info/exclude`, zero repo pollution) OR a user-chosen external path (`~/policies/<project>.yaml`) referenced in `.codehealth/config.yaml` (`agent_stack.spec_path`), pre-filled with the detected framework's forbidden imports (including dynamic-loader/I/O denylist), detected loops/irreversible tools, and starter `axioms` / `assumptions`.
   - **Step 3 (Scaffold `policy/` or `trusted/` directory on confirmation):** If no protected TCB directory exists yet, offers to create `policy/` (or `trusted/`) containing a starter `guards/` module, starter fail-closed `mutants/` fixtures, and an optional `CODEOWNERS` entry snippet. Always asks explicit human confirmation before creating tracked files in a target repository so local-only repos stay untouched unless opted in.
   - **Step 4 (Trace helper & immediate verification):** Offers a copy-pasteable (or auto-wired, on confirmation) trace-callback snippet for the repo's native test suite (`pytest` / `vitest` / `go test`) to emit `.codehealth/traces/*.jsonl` so Tier B clears `"unexecuted_model"` taint, then runs `codehealth verify --repo .` immediately and displays the generated `VerificationReceipt` (`proven`, `violated`, `assumed`, `taint_flags`).
   - **Trust-boundary rule for scaffolding:** The skill ONLY scaffolds or edits `--spec` and `policy/`/`trusted/` during explicit human-approved `/codehealth setup` runs, NEVER silently during normal coding or `/codehealth audit` runs.

### 6.2 Phase A (Zero Wire-Schema Changes) & Phase B (Optional Promotion)

- **Phase A (Zero Wire-Schema Changes):**
  - `codehealth verify` runs standalone; `codehealth analyze` invokes Stage 4a (`agent_verify.rs`) using per-file blob-SHA caching strictly for AST/Petri-IR extraction and a **composite SHA-256 cache key** over `--spec`, all participating source/dependency files, mutants, and `.codehealth/traces/*.jsonl` for whole-graph verification. Writes `.codehealth/agent-verification-receipt.json` (gitignored via `.git/info/exclude`), embeds `agent_verification` in `.codehealth/local-audit.json`, and renders an untruncated **Agent Control-Flow Verification & TCB Audit** section in `.codehealth/CODEHEALTH_LOCAL.md`.
  - When `require_agent_proofs == true`, Phase A enforces **local CLI/CI gating only** (non-zero exit from `codehealth verify` + local blocker callout in `CODEHEALTH_LOCAL.md`, overridable via `codehealth set-handoff-override --rationale "..."`); Zone C BigQuery `v_project_latest.handoff_ready` only reflects the existing 6 wire fields until Phase B promotes the fields to the wire/views.
  - `skills/codehealth/SKILL.md` reads `local-audit.json["agent_verification"]` into `short_summary` / `findings_summary` so violations appear on the dashboard immediately.
- **Phase B (Optional Wire Promotion):**
  - Keep M10 `mutation_score_pct` (field 28 in `proto/codehealth/v1/report.proto`) strictly reserved for sampled Red-hotspot test-suite mutation testing so policy mutant rejection rates never collide with or misreport M10 test mutation coverage.
  - Promote 4 dedicated flat `optional` numeric fields ONCE to `proto/codehealth/v1/report.proto` (never traces, raw YAML, or tool args):
    - `optional int64 agent_claims_proven_count = 48;`
    - `optional int64 agent_claims_violated_count = 49;`
    - `optional int64 agent_tcb_violation_count = 50;`
    - `optional double agent_guard_mutation_score_pct = 51;`
  - Update in lockstep: `rust/libs/codehealth/schema/src/lib.rs`, `infra/terraform/codehealth/sql/repo_snapshots.sql`, `infra/terraform/codehealth/bigquery.tf`, the Authorized Views (`v_project_daily.sql`, `v_project_latest.sql`, `v_my_repos.sql`, which use explicit column projections + `handoff_ready` SQL), `rust/libs/codehealth/sources/`, and `ts/apps/codehealth/dashboard/` (enforced mechanically by `//rust/libs/codehealth/schema:cross_layer_contract_test`).

---

## 7. Ordered Implementation & Verification Plan (For Implementing Agent)

Execute phases strictly in order. Do NOT advance until each phase's gate passes.

### Phase 0: Canonical Receipt Proto3 Contract (`proto/verification/v1/`)
1. Create `proto/verification/v1/{receipt.proto,BUILD.bazel,receipt_proto_test.rs,receipt_proto_test.py}`.
2. **Gate:** `bazel test //proto/verification/v1/...` passes (Rust prost + Python protobuf + JS `js_library`).

### Phase 1: Reusable Platform Verification Crate (`rust/libs/platform/verify`) with Statically-Linked Z3
1. Add `bazel_dep(name = "z3", version = "5.3.1")` to `MODULE.bazel` and wire static `@z3` linkage into `rust/libs/platform/verify/BUILD.bazel`.
2. Implement `spec.rs`, `petri_ir.rs`, `z3_solver.rs` (both unbounded P-invariant proofs and k-bounded model checking with counterexample traces), `trace_conformance.rs`, `boundary.rs`, `mutants.rs`, and `receipt.rs`.
3. **Gate:**
   - `bazel test //rust/libs/platform/verify/...` passes 100% (proves permit-guarded commit is `UNSAT`, inhibitor-only double-commit returns concrete counterexample trace, bounded loop proves termination, trace conformance catches an undocumented transition, mutants fail closed).
   - `bazel query 'deps(//rust/libs/platform/verify/...)' | grep codehealth` returns **0 matches**.

### Phase 2: Multi-Framework Extractors & Custom Function Lowerer (`extractors/{custom_fn,adk_yaml,adk_ast,langgraph}.rs`)
1. Implement `custom_fn.rs` (custom router `Literal`/`Enum` `xor` lowering + `dynamic_route_target` taint, hidden side-effect/state-write detection, static `asyncio.gather`/`Promise.all` lowering + `opaque_internal_concurrency` taint, bounded vs. `while True:` `unbounded_internal_loop`, reusable-mutex vs. same-lock+per-turn-guard `assumed_permit` lowering with explicit rejection of function-local locks, and `--spec` `axioms:` refinement for `at_most_once_guard` and `opaque_node_contract`).
2. Implement `adk_yaml.rs` (Petri YAML blueprints), `langgraph.rs` (LangGraph Py/TS `StateGraph` AST + test-exported `.codehealth/graphs/*.json` + parallel `State` key write-race checker + default-deny on unannotated `Command(goto=...)`/`Send`), and `adk_ast.rs` (ADK Py/Go/TS/Java `tree-sitter` extractor).
3. **Gate:** `bazel test //rust/libs/platform/verify/...` passes golden fixture tests across all 6 Tier B flavors, LangChain Tier A TCB boundary tests, and custom-function regression tests (proving function-local `asyncio.Lock()` is rejected, plain shared lock without per-turn guard still fails G4 on sequential double-commit, same shared lock + per-turn guard logs under `assumed` with `untested_assumed_guard` unless test-backed, `while True:` fails, and `--spec` `axioms:` inject cleanly).

### Phase 3: Standalone CLI Integration (`codehealth verify` + Stage 4a `agent_verify.rs`)
*(Prerequisite: `rust/libs/codehealth/analyzer` and `rust/tools/codehealth` from `projects/code-health-design-doc.md` Phase 3 exist.)*
1. Wire `//rust/libs/platform/verify` and `//proto/verification/v1:receipt_rust_proto` into `codehealth_analyzer` and `codehealth` CLI (`codehealth verify --repo . --spec <path>`).
2. **Gate:**
   - `bazel test //rust/libs/codehealth/analyzer/... //rust/tools/codehealth/...` passes 100%.
   - `ldd bazel-bin/rust/tools/codehealth/codehealth` confirms **no `libz3.so` dynamic dependency**.
   - **Zero-Bazel standalone binary E2E test:** Copy `bazel-bin/rust/tools/codehealth/codehealth` to `/tmp` and run it against two plain non-Bazel fixture repos (one Python ADK, one LangGraph) with an external `--spec /tmp/policy.yaml` file (zero verification annotations inside either repo); confirm exit code `0` on clean fixtures and non-zero with concrete counterexample traces / boundary violations when mutated.

### Phase 4: Optional Phase B Wire-Schema Promotion
1. When ready to track agent verification trends in the dashboard, add `agent_claims_proven_count`, `agent_claims_violated_count`, `agent_tcb_violation_count`, and `agent_guard_mutation_score_pct` (keeping M10 `mutation_score_pct` separate) to `proto/codehealth/v1/report.proto`, update `codehealth_schema`, `infra/terraform/codehealth/` (including Authorized Views `v_project_{daily,latest}.sql` and `v_my_repos.sql`), `codehealth_sources`, and `ts/apps/codehealth/dashboard`, and verify `bazel test //...` passes 100%.

---

## 8. Anti-Patterns & Why Z3 (Not Lean 4) for Workflow Verification

- **Why Z3 instead of Lean 4 for agent workflows:** Z3 is push-button SMT (returns `PROVEN` or a concrete counterexample firing trace in 10 to 500 ms with zero human proof authoring, statically linkable into one CLI binary). Lean 4 is an interactive theorem prover suited to proving static Rust TCB libraries once (`google/anneal` style), not per-commit verification of rapidly changing user agent graphs.
- **Do not formally model LLM semantics.** Keep semantic accuracy in agent evals (M12); keep Z3 strictly on control flow, budgets, permits, state races, and isolation boundaries.
- **Do not wrap trivial linear chains in Petri nets.** Keep classic LangChain chains at Tier A (TCB boundaries + tool guards).
- **Do not treat a green proof with an empty `assumed` list as safe.** Every real agent has external runtime/IAM/idempotency assumptions.
