use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Place {
    pub id: String,
    pub initial_tokens: u32,
    #[serde(default)]
    pub is_terminal: bool,
    #[serde(default)]
    pub is_permit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct StateWrite {
    pub key: String,
    #[serde(default)]
    pub commutative_reducer: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Transition {
    pub id: String,
    #[serde(default)]
    pub label: String,
    /// `(place_id, weight)` consumed on firing.
    #[serde(default)]
    pub inputs: Vec<(String, u32)>,
    /// `(place_id, weight)` produced on firing.
    #[serde(default)]
    pub outputs: Vec<(String, u32)>,
    /// Inhibitor arcs: transition is enabled only when each inhibitor place has 0 tokens.
    #[serde(default)]
    pub inhibitors: Vec<String>,
    /// Optional irreversible tool executed by this transition.
    #[serde(default)]
    pub tool: Option<String>,
    /// Optional loop target name attributed to this transition.
    #[serde(default)]
    pub loop_target: Option<String>,
    /// Shared state keys written when this transition executes.
    #[serde(default)]
    pub state_writes: Vec<StateWrite>,
    /// True if this transition represents an explicit `_unknown` router fallback branch.
    #[serde(default)]
    pub is_unknown_route: bool,
    /// True if this transition's guard comes from an assumed axiom/lock rather than native net structure.
    #[serde(default)]
    pub is_assumed_guard: bool,
    #[serde(default)]
    pub assumed_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RouterNode {
    pub name: String,
    pub routes: Vec<String>,
    pub has_unknown_fallback: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PetriNetIr {
    pub name: String,
    pub framework: String,
    #[serde(default)]
    pub framework_version: String,
    /// True only when executed directly by a Petri-net runtime (e.g., `adk-libpetri`).
    #[serde(default)]
    pub executable_runtime: bool,
    pub places: Vec<Place>,
    pub transitions: Vec<Transition>,
    #[serde(default)]
    pub routers: Vec<RouterNode>,
    #[serde(default)]
    pub unverified_notes: Vec<String>,
    #[serde(default)]
    pub taint_flags: Vec<String>,
    #[serde(default)]
    pub assumed_notes: Vec<String>,
    #[serde(default)]
    pub static_violations: Vec<(String, String)>,
}

impl PetriNetIr {
    pub fn new(name: impl Into<String>, framework: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            framework: framework.into(),
            framework_version: "unknown".to_string(),
            executable_runtime: false,
            places: Vec::new(),
            transitions: Vec::new(),
            routers: Vec::new(),
            unverified_notes: Vec::new(),
            taint_flags: Vec::new(),
            assumed_notes: Vec::new(),
            static_violations: Vec::new(),
        }
    }

    pub fn add_place(&mut self, id: impl Into<String>, initial_tokens: u32) {
        let id = id.into();
        if !self.places.iter().any(|p| p.id == id) {
            self.places.push(Place {
                id,
                initial_tokens,
                is_terminal: false,
                is_permit: false,
            });
        }
    }

    pub fn add_terminal_place(&mut self, id: impl Into<String>) {
        let id = id.into();
        if let Some(p) = self.places.iter_mut().find(|p| p.id == id) {
            p.is_terminal = true;
            return;
        }
        self.places.push(Place {
            id,
            initial_tokens: 0,
            is_terminal: true,
            is_permit: false,
        });
    }

    pub fn add_permit_place(&mut self, id: impl Into<String>, initial_tokens: u32) {
        let id = id.into();
        if let Some(p) = self.places.iter_mut().find(|p| p.id == id) {
            p.is_permit = true;
            p.initial_tokens = initial_tokens;
            return;
        }
        self.places.push(Place {
            id,
            initial_tokens,
            is_terminal: false,
            is_permit: true,
        });
    }

    pub fn add_transition(&mut self, t: Transition) {
        for (p, _) in &t.inputs {
            self.add_place(p.clone(), 0);
        }
        for (p, _) in &t.outputs {
            self.add_place(p.clone(), 0);
        }
        for p in &t.inhibitors {
            self.add_place(p.clone(), 0);
        }
        self.transitions.push(t);
    }

    pub fn push_taint(&mut self, flag: impl Into<String>) {
        let flag = flag.into();
        if !self.taint_flags.contains(&flag) {
            self.taint_flags.push(flag);
        }
    }

    pub fn push_unverified(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.unverified_notes.contains(&note) {
            self.unverified_notes.push(note);
        }
    }

    pub fn push_assumed(&mut self, note: impl Into<String>) {
        let note = note.into();
        if !self.assumed_notes.contains(&note) {
            self.assumed_notes.push(note);
        }
    }

    /// Ensures every place referenced by transitions exists and returns a map of place IDs to indices.
    pub fn place_index(&self) -> BTreeMap<String, usize> {
        self.places
            .iter()
            .enumerate()
            .map(|(i, p)| (p.id.clone(), i))
            .collect()
    }

    /// Injects an assumed single-use permit token on every transition that executes `tool`.
    pub fn inject_assumed_permit(&mut self, tool: &str, note: String) {
        let permit_place = format!("assumed_permit_{}", sanitize_ident(tool));
        self.add_permit_place(permit_place.clone(), 1);
        let mut matched = false;
        for t in &mut self.transitions {
            if t.tool.as_deref() == Some(tool) || t.id == tool || t.label == tool {
                if !t.inputs.iter().any(|(p, _)| p == &permit_place) {
                    t.inputs.push((permit_place.clone(), 1));
                }
                t.is_assumed_guard = true;
                t.assumed_note = Some(note.clone());
                matched = true;
            }
        }
        if matched {
            self.push_assumed(note);
        }
    }

    pub fn dedup_metadata(&mut self) {
        let uniq = |v: &mut Vec<String>| {
            let mut seen = BTreeSet::new();
            v.retain(|item| seen.insert(item.clone()));
        };
        uniq(&mut self.taint_flags);
        uniq(&mut self.unverified_notes);
        uniq(&mut self.assumed_notes);
    }
}

pub fn sanitize_ident(raw: &str) -> String {
    let mut s = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            s.push(ch);
        } else {
            s.push('_');
        }
    }
    if s.is_empty() || s.chars().next().is_some_and(|c| c.is_ascii_digit()) {
        s.insert(0, 'n');
    }
    s
}
