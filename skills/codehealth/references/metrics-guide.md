# CodeHealth Metrics & Agent Verification Reference

## Executive Rollups
- **ECHS (1.0 - 10.0):** Engineering Code Health Score combining complexity (M1/M2), clones (M3), hotspots (M6), architecture coupling (M7), security (M11), AI-debt stubs (M12), and hygiene (M13).
  - Healthy: `>= 7.5` | Watch: `5.5 - 7.49` | At Risk: `< 5.5`
- **AI-Friendliness (1.0 - 10.0):** Measures modularity, small units, low cognitive complexity, low coupling, test coverage/assertions, and clean error/type discipline so coding agents edit safely.
- **SQALE TDR % (0 - 100%):** Remediation minutes divided by estimated development cost (`30 min / SLOC` baseline).

## M1-M14 Flat Metrics
- **M1 Cognitive Complexity:** `ccog_high_risk_pct`, `ccog_very_high_pct` (innermost nested-function attribution; HCL excluded).
- **M2 Unit Size & McCabe:** `unit_size_high_risk_pct`, `mccabe_high_risk_pct` (HCL excluded).
- **M3 Clones:** `clone_density_pct` (statement-block clone density).
- **M4 Refactoring & Dead Code:** `move_to_add_ratio`, `dead_symbol_pct` (DI-aware).
- **M5 Short-Term Churn:** `short_term_churn_14d_pct`.
- **M6 Hotspots:** `red_hotspot_count`, `red_hotspot_sloc_pct`.
- **M7 Architecture DSM:** `propagation_cost_pct` (Warshall transitive closure), `cyclic_component_count` (Tarjan SCCs >= 2).
- **M8 Temporal Coupling:** `temporal_coupling_pct`.
- **M9 Supply Chain:** `hallucinated_pkg_count`, `osv_vuln_count`, `restricted_license_count`.
- **M10 Testing:** `branch_coverage_pct`, `assertion_density_100loc`, `mutation_score_pct` (reserved for v1.1).
- **M11 Security:** `sast_high_per_kloc`, `secrets_count`.
- **M12 AI Debt:** `satd_per_kloc`, `agent_stub_count`, `agent_eval_coverage_pct`.
- **M13 Runtime Hygiene:** `type_suppression_per_kloc` (Py/TS only), `silent_failure_count` (HCL excluded).
- **M14 Change Practices:** `p50_change_size_loc`, `large_change_pct` (> 800 prod LOC), `test_cochange_pct`, `top1_author_share_90d_pct`.

## 6-Check Handoff Readiness Gate
A repo is handoff-ready when ALL 6 checks pass (or `handoff_override: true` with a recorded rationale):
1. `echs_score >= 6.5`
2. `sqale_tdr_pct <= 10.0`
3. `secrets_count == 0`
4. `hallucinated_pkg_count == 0`
5. `osv_vuln_count == 0`
6. `agent_stub_count == 0`

## Agent Control-Flow Verification (Tier A & Tier B)
- **Tier A (Universal across ADK Py/Go/TS/Java, LangGraph Py/TS, LangChain Py/TS):**
  - Unscoped transitive 9-language TCB boundary audit (`FileAnalysis.imports` + dynamic-loader & raw I/O denylist + AST call checks).
  - Out-of-band `--spec` YAML, Proto3 `VerificationReceipt`, fail-closed mutant suite (`guard_mutation_score_pct`).
- **Tier B (Embedded Static Z3 over Shared Petri-Net IR):**
  - `single_turn_in_flight` (G1), bounded loops (G2), unknown route fallback (G3), at-most-once side effects & `preceded_by` ordering (G4), parallel non-commutative state write-race freedom, deadlock freedom.
  - Common taint flags: `unexecuted_model` (cleared once `.codehealth/traces/*.jsonl` replays cleanly), `dynamic_routing`, `dynamic_route_target`, `opaque_internal_concurrency`, `opaque_custom_node`, `untested_assumed_guard`, `approximated_nodes`.
- **Phase B Wire Telemetry Fields (48-51, optional):**
  - `agent_claims_proven_count`, `agent_claims_violated_count`, `agent_tcb_violation_count`, `agent_guard_mutation_score_pct` (kept strictly separate from M10 `mutation_score_pct`). When present, non-zero `agent_claims_violated_count` or `agent_tcb_violation_count` blocks `handoff_ready` unless overridden via `handoff_override`.
