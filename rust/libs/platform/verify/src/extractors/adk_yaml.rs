use super::{collect_repo_files, simple_transition};
use crate::petri_ir::{PetriNetIr, Place, StateWrite, Transition};
use serde::Deserialize;
use std::path::Path;

const YAML_SKIP_DIRS: &[&str] = &[".git", "node_modules", "target", ".venv", ".codehealth"];
const YAML_EXTENSIONS: &[&str] = &["yaml", "yml", "json"];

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
    let candidates = collect_repo_files(repo_root, YAML_SKIP_DIRS, YAML_EXTENSIONS, false);
    candidates
        .into_iter()
        .find_map(|(rel, path)| parse_blueprint_file(&rel, &path))
}

fn parse_blueprint_file(rel: &str, path: &Path) -> Option<PetriNetIr> {
    let content = std::fs::read_to_string(path).ok()?;
    parse_blueprint_str(rel, &content)
}

pub fn parse_blueprint_str(source_name: &str, content: &str) -> Option<PetriNetIr> {
    if !content.contains("places") || !content.contains("transitions") {
        return None;
    }
    let bp: BlueprintYaml = serde_yaml::from_str(content).ok()?;
    if bp.places.is_empty() || bp.transitions.is_empty() {
        return None;
    }
    let name = if bp.name.is_empty() {
        source_name.to_string()
    } else {
        bp.name
    };
    let mut ir = PetriNetIr::new(name, bp.framework);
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
        ir.add_transition(blueprint_transition_to_ir(t));
    }
    Some(ir)
}

fn blueprint_transition_to_ir(t: BlueprintTransition) -> Transition {
    let label = if t.label.is_empty() {
        t.id.clone()
    } else {
        t.label
    };
    let inputs = t.inputs.into_iter().map(ArcDef::into_pair).collect();
    let outputs = t.outputs.into_iter().map(ArcDef::into_pair).collect();
    let mut tr = simple_transition(t.id, label, inputs, outputs);
    tr.inhibitors = t.inhibitors;
    tr.tool = t.tool;
    tr.loop_target = t.loop_target;
    tr.state_writes = t.state_writes;
    tr
}
