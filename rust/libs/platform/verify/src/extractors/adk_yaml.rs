use crate::petri_ir::{PetriNetIr, Place, StateWrite, Transition};
use serde::Deserialize;
use std::path::Path;
use walkdir::WalkDir;

#[derive(Debug, Deserialize)]
struct BlueprintYaml {
    #[serde(default)]
    name: String,
    #[serde(default = "default_fw")]
    framework: String,
    #[serde(default)]
    places: Vec<BlueprintPlace>,
    #[serde(default)]
    transitions: Vec<BlueprintTransition>,
}

fn default_fw() -> String {
    "adk_python".to_string()
}

#[derive(Debug, Deserialize)]
struct BlueprintPlace {
    id: String,
    #[serde(default)]
    initial_tokens: u32,
    #[serde(default)]
    is_terminal: bool,
    #[serde(default)]
    is_permit: bool,
}

#[derive(Debug, Deserialize)]
struct BlueprintTransition {
    id: String,
    #[serde(default)]
    label: String,
    #[serde(default)]
    inputs: Vec<ArcDef>,
    #[serde(default)]
    outputs: Vec<ArcDef>,
    #[serde(default)]
    inhibitors: Vec<String>,
    #[serde(default)]
    tool: Option<String>,
    #[serde(default)]
    loop_target: Option<String>,
    #[serde(default)]
    state_writes: Vec<StateWrite>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum ArcDef {
    PlaceOnly(String),
    Weighted { place: String, weight: u32 },
}

impl ArcDef {
    fn into_pair(self) -> (String, u32) {
        match self {
            ArcDef::PlaceOnly(p) => (p, 1),
            ArcDef::Weighted { place, weight } => (place, weight),
        }
    }
}

/// Scans `repo_root` for `adk-libpetri` YAML/JSON blueprints (`places:` + `transitions:`).
pub fn extract_adk_yaml_repo(repo_root: &Path) -> Option<PetriNetIr> {
    let mut candidates = Vec::new();
    for entry in WalkDir::new(repo_root)
        .into_iter()
        .filter_entry(|e| {
            let name = e.file_name().to_string_lossy();
            !matches!(name.as_ref(), ".git" | "node_modules" | "target" | ".venv" | ".codehealth")
        })
        .flatten()
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(repo_root) else {
            continue;
        };
        let rel_posix = rel.to_string_lossy().replace('\\', "/");
        if rel_posix.contains("mutants/") {
            continue;
        }
        if matches!(
            entry.path().extension().and_then(|e| e.to_str()),
            Some("yaml" | "yml" | "json")
        ) {
            candidates.push((rel_posix, entry.path().to_path_buf()));
        }
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));

    for (rel, path) in candidates {
        if let Ok(content) = std::fs::read_to_string(&path) {
            if let Some(ir) = parse_blueprint_str(&rel, &content) {
                return Some(ir);
            }
        }
    }
    None
}

pub fn parse_blueprint_str(source_name: &str, content: &str) -> Option<PetriNetIr> {
    if !content.contains("places") || !content.contains("transitions") {
        return None;
    }
    let bp: BlueprintYaml = serde_yaml::from_str(content).ok()?;
    if bp.places.is_empty() || bp.transitions.is_empty() {
        return None;
    }
    let mut ir = PetriNetIr::new(
        if bp.name.is_empty() {
            source_name.to_string()
        } else {
            bp.name
        },
        bp.framework,
    );
    ir.executable_runtime = true;
    ir.framework_version = "adk-libpetri".to_string();
    for p in bp.places {
        ir.places.push(Place {
            id: p.id,
            initial_tokens: p.initial_tokens,
            is_terminal: p.is_terminal,
            is_permit: p.is_permit,
        });
    }
    for t in bp.transitions {
        ir.add_transition(Transition {
            label: if t.label.is_empty() { t.id.clone() } else { t.label },
            id: t.id,
            inputs: t.inputs.into_iter().map(ArcDef::into_pair).collect(),
            outputs: t.outputs.into_iter().map(ArcDef::into_pair).collect(),
            inhibitors: t.inhibitors,
            tool: t.tool,
            loop_target: t.loop_target,
            state_writes: t.state_writes,
            is_unknown_route: false,
            is_assumed_guard: false,
            assumed_note: None,
        });
    }
    Some(ir)
}
