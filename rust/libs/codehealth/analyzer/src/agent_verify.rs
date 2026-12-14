use crate::cache;
use crate::config::CodeHealthConfig;
use anyhow::{Context, Result, bail};
use codehealth_schema::receipt_pb;
use platform_verify::VerificationEngine;
use platform_verify::boundary::scan_repo_module_edges;
use platform_verify::receipt::{
    BoundaryViolation, ProvenClaim, VerificationReceipt, VerificationStatus, ViolatedClaim,
};
use platform_verify::spec::InvariantSpec;
use prost::Message;
use std::path::{Path, PathBuf};

/// Resolves the invariant spec path in precedence order:
/// 1. Explicit CLI `--spec` override (`spec_override`)
/// 2. `config.agent_stack.spec_path`
/// 3. Default `<repo_root>/.codehealth/invariants.yaml` if it exists.
pub fn resolve_spec_path(
    repo_root: &Path,
    spec_override: Option<&Path>,
    cfg: &CodeHealthConfig,
) -> Option<PathBuf> {
    if let Some(p) = spec_override {
        return Some(resolve_relative(repo_root, p));
    }
    if let Some(cfg_path) = &cfg.agent_stack.spec_path {
        if !cfg_path.trim().is_empty() {
            return Some(resolve_relative(repo_root, Path::new(cfg_path)));
        }
    }
    let default_path = repo_root.join(".codehealth").join("invariants.yaml");
    if default_path.is_file() {
        Some(default_path)
    } else {
        None
    }
}

fn resolve_relative(repo_root: &Path, p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        repo_root.join(p)
    }
}

const STATUS_PAIRS: &[(VerificationStatus, receipt_pb::VerificationStatus)] = &[
    (
        VerificationStatus::VerificationStatusUnspecified,
        receipt_pb::VerificationStatus::Unspecified,
    ),
    (
        VerificationStatus::Proven,
        receipt_pb::VerificationStatus::Proven,
    ),
    (
        VerificationStatus::ProvenWithAssumptions,
        receipt_pb::VerificationStatus::ProvenWithAssumptions,
    ),
    (
        VerificationStatus::Violated,
        receipt_pb::VerificationStatus::Violated,
    ),
    (
        VerificationStatus::Tainted,
        receipt_pb::VerificationStatus::Tainted,
    ),
    (
        VerificationStatus::Skipped,
        receipt_pb::VerificationStatus::Skipped,
    ),
];

fn status_to_proto(status: VerificationStatus) -> i32 {
    STATUS_PAIRS
        .iter()
        .find(|&&(domain, _)| domain == status)
        .map_or(receipt_pb::VerificationStatus::Unspecified, |&(_, pb)| pb) as i32
}

fn status_from_proto(raw: i32) -> VerificationStatus {
    let pb = receipt_pb::VerificationStatus::try_from(raw)
        .unwrap_or(receipt_pb::VerificationStatus::Unspecified);
    STATUS_PAIRS
        .iter()
        .find(|&&(_, candidate)| candidate == pb)
        .map_or(
            VerificationStatus::VerificationStatusUnspecified,
            |&(domain, _)| domain,
        )
}

fn proven_to_proto(src: &ProvenClaim) -> receipt_pb::ProvenClaim {
    receipt_pb::ProvenClaim {
        claim: src.claim.clone(),
        solver: src.solver.clone(),
        method: src.method.clone(),
        scope: src.scope.clone(),
    }
}

fn proven_from_proto(pb: &receipt_pb::ProvenClaim) -> ProvenClaim {
    ProvenClaim {
        claim: pb.claim.clone(),
        solver: pb.solver.clone(),
        method: pb.method.clone(),
        scope: pb.scope.clone(),
    }
}

fn violated_to_proto(src: &ViolatedClaim) -> receipt_pb::ViolatedClaim {
    receipt_pb::ViolatedClaim {
        claim: src.claim.clone(),
        reason: src.reason.clone(),
        counterexample_trace: src.counterexample_trace.clone(),
    }
}

fn violated_from_proto(pb: &receipt_pb::ViolatedClaim) -> ViolatedClaim {
    ViolatedClaim {
        claim: pb.claim.clone(),
        reason: pb.reason.clone(),
        counterexample_trace: pb.counterexample_trace.clone(),
    }
}

fn boundary_to_proto(src: &BoundaryViolation) -> receipt_pb::BoundaryViolation {
    receipt_pb::BoundaryViolation {
        source_file: src.source_file.clone(),
        imported_target: src.imported_target.clone(),
        line: src.line,
    }
}

fn boundary_from_proto(pb: &receipt_pb::BoundaryViolation) -> BoundaryViolation {
    BoundaryViolation {
        source_file: pb.source_file.clone(),
        imported_target: pb.imported_target.clone(),
        line: pb.line,
    }
}

/// Converts a `platform_verify::receipt::VerificationReceipt` to the canonical Proto3 `receipt_pb::VerificationReceipt`.
pub fn to_proto_receipt(r: &VerificationReceipt) -> receipt_pb::VerificationReceipt {
    receipt_pb::VerificationReceipt {
        schema_version: r.schema_version.clone(),
        policy_name: r.policy_name.clone(),
        commit_sha: r.commit_sha.clone(),
        framework: r.framework.clone(),
        framework_version: r.framework_version.clone(),
        verifier_version: r.verifier_version.clone(),
        status: status_to_proto(r.status),
        tainted: r.tainted,
        proven: r.proven.iter().map(proven_to_proto).collect(),
        violated: r.violated.iter().map(violated_to_proto).collect(),
        assumed: r.assumed.clone(),
        unverified: r.unverified.clone(),
        taint_flags: r.taint_flags.clone(),
        boundary_violations: r
            .boundary_violations
            .iter()
            .map(boundary_to_proto)
            .collect(),
        guard_mutation_score_pct: r.guard_mutation_score_pct,
        trace_conformance_passed: r.trace_conformance_passed,
    }
}

/// Converts a Proto3 `receipt_pb::VerificationReceipt` back into `platform_verify::receipt::VerificationReceipt`.
pub fn from_proto_receipt(p: &receipt_pb::VerificationReceipt) -> VerificationReceipt {
    VerificationReceipt {
        schema_version: p.schema_version.clone(),
        policy_name: p.policy_name.clone(),
        commit_sha: p.commit_sha.clone(),
        framework: p.framework.clone(),
        framework_version: p.framework_version.clone(),
        verifier_version: p.verifier_version.clone(),
        status: status_from_proto(p.status),
        tainted: p.tainted,
        proven: p.proven.iter().map(proven_from_proto).collect(),
        violated: p.violated.iter().map(violated_from_proto).collect(),
        assumed: p.assumed.clone(),
        unverified: p.unverified.clone(),
        taint_flags: p.taint_flags.clone(),
        boundary_violations: p
            .boundary_violations
            .iter()
            .map(boundary_from_proto)
            .collect(),
        guard_mutation_score_pct: p.guard_mutation_score_pct,
        trace_conformance_passed: p.trace_conformance_passed,
    }
}

/// Encodes `r` to Proto3 wire bytes and decodes back to verify 100% lossless Proto3 roundtrip.
pub fn verify_proto_roundtrip(r: &VerificationReceipt) -> Result<Vec<u8>> {
    let pb = to_proto_receipt(r);
    let bytes = pb.encode_to_vec();
    let decoded_pb = receipt_pb::VerificationReceipt::decode(bytes.as_slice())
        .context("failed to decode VerificationReceipt Proto3 bytes")?;
    let roundtripped = from_proto_receipt(&decoded_pb);
    if &roundtripped != r {
        bail!("VerificationReceipt Proto3 roundtrip mismatch");
    }
    Ok(bytes)
}

fn load_invariant_spec(spec_path: &Path) -> Result<(Vec<u8>, InvariantSpec)> {
    let spec_bytes = std::fs::read(spec_path)
        .with_context(|| format!("failed to read invariant spec {}", spec_path.display()))?;
    let spec_str = String::from_utf8(spec_bytes.clone())
        .with_context(|| format!("invariant spec {} is not valid UTF-8", spec_path.display()))?;
    let spec = InvariantSpec::from_yaml_str(&spec_str)
        .with_context(|| format!("failed to parse invariant spec {}", spec_path.display()))?;
    Ok((spec_bytes, spec))
}

fn write_receipt_files(
    repo_root: &Path,
    receipt: &VerificationReceipt,
    emit_receipt_path: Option<&Path>,
) -> Result<()> {
    let default_receipt_path = repo_root
        .join(".codehealth")
        .join("agent-verification-receipt.json");
    receipt
        .write_json(&default_receipt_path)
        .with_context(|| format!("failed to write {}", default_receipt_path.display()))?;

    if let Some(extra_path) = emit_receipt_path {
        if extra_path != default_receipt_path {
            receipt
                .write_json(extra_path)
                .with_context(|| format!("failed to write {}", extra_path.display()))?;
        }
    }
    Ok(())
}

/// Stage 4a: Executes unscoped TCB boundary scan + Z3 Petri verification with composite SHA-256 caching,
/// validates Proto3 roundtrip, and writes `.codehealth/agent-verification-receipt.json`.
pub fn run_agent_verification(
    repo_root: &Path,
    spec_path: &Path,
    emit_receipt_path: Option<&Path>,
) -> Result<VerificationReceipt> {
    let (spec_bytes, spec) = load_invariant_spec(spec_path)?;
    let cache_key = VerificationEngine::compute_composite_cache_key(repo_root, &spec_bytes);
    let receipt = if let Some(cached) = cache::load_receipt_cache(repo_root, &cache_key) {
        cached
    } else {
        // Explicitly unscoped scan across the full repo (never narrowed by scope.include_globs)
        let unscoped_edges = scan_repo_module_edges(repo_root);
        let computed = VerificationEngine::verify_repo(
            repo_root,
            &spec,
            Some(&unscoped_edges),
            None,
        );
        cache::save_receipt_cache(repo_root, &cache_key, &computed);
        computed
    };

    verify_proto_roundtrip(&receipt)?;
    write_receipt_files(repo_root, &receipt, emit_receipt_path)?;
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proto_roundtrips_verification_receipt() {
        let receipt = VerificationReceipt {
            schema_version: "1.0".into(),
            policy_name: "demo".into(),
            commit_sha: "abc123".into(),
            framework: "langgraph_py".into(),
            framework_version: "0.4.0".into(),
            verifier_version: "0.1.0".into(),
            status: VerificationStatus::ProvenWithAssumptions,
            tainted: false,
            proven: vec![ProvenClaim {
                claim: "tcb_boundary_isolation".into(),
                solver: "z3-static".into(),
                method: "static_dsm".into(),
                scope: "1 rule".into(),
            }],
            violated: vec![],
            assumed: vec!["idempotent".into()],
            unverified: vec![],
            taint_flags: vec![],
            boundary_violations: vec![],
            guard_mutation_score_pct: Some(100.0),
            trace_conformance_passed: Some(true),
        };
        let bytes = verify_proto_roundtrip(&receipt).expect("proto roundtrip");
        assert!(!bytes.is_empty());
    }
}
