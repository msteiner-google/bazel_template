use receipt_proto::codehealth::v1::{
    BoundaryViolation, ProvenClaim, VerificationReceipt, VerificationStatus, ViolatedClaim,
};

#[test]
fn constructs_verification_receipt_proto() {
    let receipt = VerificationReceipt {
        schema_version: "1.0".to_string(),
        policy_name: "refund-agent-safety".to_string(),
        commit_sha: "abc123def".to_string(),
        framework: "langgraph_py".to_string(),
        framework_version: "0.4.0".to_string(),
        verifier_version: "0.1.0".to_string(),
        status: VerificationStatus::ProvenWithAssumptions as i32,
        tainted: false,
        proven: vec![ProvenClaim {
            claim: "at_most_one_refund_per_turn".to_string(),
            solver: "z3-5.3.1-static".to_string(),
            method: "p_invariant".to_string(),
            scope: "unbounded".to_string(),
        }],
        violated: vec![ViolatedClaim {
            claim: "demo_violation".to_string(),
            reason: "double commit".to_string(),
            counterexample_trace: vec!["t_start".to_string(), "t_commit".to_string()],
        }],
        assumed: vec!["issue_refund API is idempotent".to_string()],
        unverified: vec![],
        taint_flags: vec![],
        boundary_violations: vec![BoundaryViolation {
            source_file: "policy/guard.py".to_string(),
            imported_target: "google.genai".to_string(),
            line: 4,
        }],
        guard_mutation_score_pct: Some(100.0),
        trace_conformance_passed: Some(true),
    };
    assert_eq!(receipt.schema_version, "1.0");
    assert_eq!(receipt.proven.len(), 1);
    assert_eq!(receipt.violated[0].counterexample_trace.len(), 2);
    assert_eq!(receipt.boundary_violations[0].line, 4);
    assert_eq!(receipt.guard_mutation_score_pct, Some(100.0));
}
