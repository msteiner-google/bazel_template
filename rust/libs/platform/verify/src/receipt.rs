use serde::{Deserialize, Serialize};
use std::fmt::Write;
use std::path::Path;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationStatus {
    VerificationStatusUnspecified,
    Proven,
    ProvenWithAssumptions,
    Violated,
    Tainted,
    Skipped,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProvenClaim {
    pub claim: String,
    pub solver: String,
    pub method: String,
    pub scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ViolatedClaim {
    pub claim: String,
    pub reason: String,
    pub counterexample_trace: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct BoundaryViolation {
    pub source_file: String,
    pub imported_target: String,
    pub line: i32,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct VerificationReceipt {
    pub schema_version: String,
    pub policy_name: String,
    pub commit_sha: String,
    pub framework: String,
    pub framework_version: String,
    pub verifier_version: String,
    pub status: VerificationStatus,
    pub tainted: bool,
    pub proven: Vec<ProvenClaim>,
    pub violated: Vec<ViolatedClaim>,
    pub assumed: Vec<String>,
    pub unverified: Vec<String>,
    pub taint_flags: Vec<String>,
    pub boundary_violations: Vec<BoundaryViolation>,
    pub guard_mutation_score_pct: Option<f64>,
    pub trace_conformance_passed: Option<bool>,
}

impl VerificationReceipt {
    pub fn write_json(&self, path: &Path) -> std::io::Result<()> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let body = serde_json::to_string_pretty(self)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
        std::fs::write(path, body)
    }

    pub fn read_json(path: &Path) -> std::io::Result<Self> {
        let body = std::fs::read_to_string(path)?;
        serde_json::from_str(&body)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    }

    pub fn is_passing(&self, strict: bool) -> bool {
        if !self.violated.is_empty() || !self.boundary_violations.is_empty() {
            return false;
        }
        if strict && (self.tainted || !self.unverified.is_empty()) {
            return false;
        }
        matches!(
            self.status,
            VerificationStatus::Proven
                | VerificationStatus::ProvenWithAssumptions
                | VerificationStatus::Skipped
                | VerificationStatus::Tainted
        ) && (!strict || self.status != VerificationStatus::Tainted)
    }

    pub fn render_markdown(&self) -> String {
        let mut out = String::new();
        self.write_md_header(&mut out);
        self.write_md_proven(&mut out);
        self.write_md_violated(&mut out);
        self.write_md_boundaries(&mut out);
        write_md_string_section(&mut out, "Explicit Assumptions", &self.assumed);
        write_md_string_section(&mut out, "Unverified Items", &self.unverified);
        out
    }

    fn write_md_header(&self, out: &mut String) {
        let _ = writeln!(out, "## Agent Control-Flow Verification & TCB Audit\n");
        let _ = writeln!(out, "- **Policy:** `{}`", self.policy_name);
        let _ = writeln!(
            out,
            "- **Framework:** `{}` (`{}`)",
            self.framework, self.framework_version
        );
        let _ = writeln!(out, "- **Status:** `{:?}` (tainted: `{}`)", self.status, self.tainted);
        if let Some(score) = self.guard_mutation_score_pct {
            let _ = writeln!(out, "- **Guard Mutation Rejection Rate:** `{score:.1}%`");
        }
        if let Some(tc) = self.trace_conformance_passed {
            let _ = writeln!(out, "- **Runtime Trace Conformance:** `{tc}`");
        }
        if !self.taint_flags.is_empty() {
            let _ = writeln!(out, "- **Taint Flags:** `{}`", self.taint_flags.join("`, `"));
        }
    }

    fn write_md_proven(&self, out: &mut String) {
        if self.proven.is_empty() {
            return;
        }
        let _ = writeln!(out, "\n### Proven Claims ({})", self.proven.len());
        for p in &self.proven {
            let _ = writeln!(
                out,
                "- `{}` — `{}` via `{}` ({})",
                p.claim, p.method, p.solver, p.scope
            );
        }
    }

    fn write_md_violated(&self, out: &mut String) {
        if self.violated.is_empty() {
            return;
        }
        let _ = writeln!(out, "\n### Violated Claims ({})", self.violated.len());
        for v in &self.violated {
            let _ = writeln!(out, "- **`{}`**: {}", v.claim, v.reason);
            if !v.counterexample_trace.is_empty() {
                let _ = writeln!(
                    out,
                    "  - Counterexample trace: `{}`",
                    v.counterexample_trace.join(" -> ")
                );
            }
        }
    }

    fn write_md_boundaries(&self, out: &mut String) {
        if self.boundary_violations.is_empty() {
            return;
        }
        let _ = writeln!(
            out,
            "\n### TCB Boundary Violations ({})",
            self.boundary_violations.len()
        );
        for b in &self.boundary_violations {
            let _ = writeln!(
                out,
                "- `{}:{}` imports/calls forbidden target `{}`",
                b.source_file, b.line, b.imported_target
            );
        }
    }
}

fn write_md_string_section(out: &mut String, heading: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n### {heading} ({})", items.len());
    for item in items {
        let _ = writeln!(out, "- {item}");
    }
}
