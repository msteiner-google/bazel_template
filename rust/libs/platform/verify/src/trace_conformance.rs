use crate::petri_ir::PetriNetIr;
use globset::{Glob, GlobSetBuilder};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use walkdir::WalkDir;

#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum TraceLine {
    FullTrace {
        trace_id: String,
        events: Vec<String>,
    },
    SingleEvent {
        trace_id: String,
        transition: String,
    },
}

#[derive(Debug, Clone, Default)]
pub struct TraceConformanceResult {
    pub files_checked: usize,
    pub traces_checked: usize,
    pub passed: bool,
    pub failures: Vec<String>,
}

/// Discovers runtime trace JSONL files matching `trace_globs` under `repo_root` and replays
/// every recorded firing sequence against `ir`.
pub fn check_trace_conformance(
    repo_root: &Path,
    trace_globs: &[String],
    ir: &PetriNetIr,
) -> TraceConformanceResult {
    let files = discover_files(repo_root, trace_globs);
    if files.is_empty() {
        return TraceConformanceResult::default();
    }

    let mut result = TraceConformanceResult {
        files_checked: files.len(),
        traces_checked: 0,
        passed: true,
        failures: Vec::new(),
    };

    for path in files {
        let Ok(content) = std::fs::read_to_string(&path) else {
            result.passed = false;
            result
                .failures
                .push(format!("failed to read trace file {}", path.display()));
            continue;
        };

        let mut grouped: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for (idx, line) in content.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match serde_json::from_str::<TraceLine>(trimmed) {
                Ok(TraceLine::FullTrace { trace_id, events }) => {
                    grouped.entry(trace_id).or_default().extend(events);
                }
                Ok(TraceLine::SingleEvent {
                    trace_id,
                    transition,
                }) => {
                    grouped.entry(trace_id).or_default().push(transition);
                }
                Err(e) => {
                    result.passed = false;
                    result.failures.push(format!(
                        "{}:{}: invalid trace JSON: {e}",
                        path.display(),
                        idx + 1
                    ));
                }
            }
        }

        for (trace_id, events) in grouped {
            result.traces_checked += 1;
            if let Err(reason) = replay_firing_sequence(ir, &events) {
                result.passed = false;
                result.failures.push(format!("trace '{trace_id}': {reason}"));
            }
        }
    }

    result
}

/// Replays a single runtime firing sequence against `ir` starting from its initial marking.
pub fn replay_firing_sequence(ir: &PetriNetIr, events: &[String]) -> Result<(), String> {
    let mut marking: BTreeMap<String, u32> = ir
        .places
        .iter()
        .map(|p| (p.id.clone(), p.initial_tokens))
        .collect();

    for (step, ev) in events.iter().enumerate() {
        let Some(t) = ir.transitions.iter().find(|t| {
            t.id == *ev || t.label == *ev || t.tool.as_deref() == Some(ev.as_str())
        }) else {
            return Err(format!(
                "step {step}: undocumented transition '{ev}' not present in verified Petri IR"
            ));
        };

        for (p, w) in &t.inputs {
            let have = *marking.get(p).unwrap_or(&0);
            if have < *w {
                return Err(format!(
                    "step {step}: transition '{}' not enabled (place '{p}' has {have} < {w})",
                    t.id
                ));
            }
        }
        for p in &t.inhibitors {
            let have = *marking.get(p).unwrap_or(&0);
            if have > 0 {
                return Err(format!(
                    "step {step}: transition '{}' inhibited by place '{p}' ({have} tokens)",
                    t.id
                ));
            }
        }

        for (p, w) in &t.inputs {
            *marking.entry(p.clone()).or_default() -= *w;
        }
        for (p, w) in &t.outputs {
            *marking.entry(p.clone()).or_default() += *w;
        }
    }
    Ok(())
}

pub fn discover_files(repo_root: &Path, globs: &[String]) -> Vec<PathBuf> {
    if globs.is_empty() {
        return Vec::new();
    }
    let mut builder = GlobSetBuilder::new();
    for g in globs {
        if let Ok(pat) = Glob::new(g) {
            builder.add(pat);
        }
    }
    let Ok(set) = builder.build() else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(name.as_ref(), ".git" | "node_modules" | "target" | ".venv")
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(repo_root) {
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if set.is_match(&rel_posix) {
                found.push(entry.path().to_path_buf());
            }
        }
    }
    found.sort();
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::petri_ir::Transition;

    #[test]
    fn replays_valid_trace_and_catches_undocumented_transition() {
        let mut ir = PetriNetIr::new("trace_demo", "langgraph_py");
        ir.add_place("start", 1);
        ir.add_terminal_place("done");
        ir.add_transition(Transition {
            id: "verify_policy".into(),
            label: "verify_policy".into(),
            inputs: vec![("start".into(), 1)],
            outputs: vec![("approved".into(), 1)],
            inhibitors: vec![],
            tool: None,
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
        ir.add_transition(Transition {
            id: "issue_refund".into(),
            label: "issue_refund".into(),
            inputs: vec![("approved".into(), 1)],
            outputs: vec![("done".into(), 1)],
            inhibitors: vec![],
            tool: Some("issue_refund".into()),
            loop_target: None,
            state_writes: vec![],
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });

        assert!(replay_firing_sequence(&ir, &["verify_policy".into(), "issue_refund".into()]).is_ok());

        let err = replay_firing_sequence(&ir, &["verify_policy".into(), "secret_backdoor".into()])
            .unwrap_err();
        assert!(err.contains("undocumented transition"));

        let err2 = replay_firing_sequence(&ir, &["issue_refund".into()]).unwrap_err();
        assert!(err2.contains("not enabled"));
    }
}
