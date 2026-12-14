use crate::ast_engine::FileAnalysis;
use crate::discovery::Language;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct DsmResult {
    pub propagation_cost_pct: f64,
    pub cyclic_component_count: usize,
    pub internal_edges: usize,
    pub cycles: Vec<Vec<String>>,
}

/// M7: Builds an internal file-to-file Dependency Structure Matrix (DSM), computes
/// bitset Warshall transitive closure (`propagation_cost_pct`), and counts Tarjan SCCs
/// of size >= 2 (`cyclic_component_count`).
pub fn compute_dsm(analyses: &[FileAnalysis]) -> DsmResult {
    let non_test: Vec<&FileAnalysis> = analyses
        .iter()
        .filter(|a| !a.is_test && a.language.is_imperative())
        .collect();
    let n = non_test.len();
    if n <= 1 {
        return DsmResult::default();
    }

    let path_to_idx: BTreeMap<&str, usize> = non_test
        .iter()
        .enumerate()
        .map(|(i, a)| (a.path.as_str(), i))
        .collect();
    let all_files: BTreeSet<&str> = path_to_idx.keys().copied().collect();

    let mut adj: Vec<Vec<usize>> = vec![Vec::new(); n];
    let words = n.div_ceil(64);
    let mut reach: Vec<Vec<u64>> = vec![vec![0u64; words]; n];

    // Diagonal self-reachability per MacCormack et al. Propagation Cost definition
    for (i, row) in reach.iter_mut().enumerate() {
        row[i / 64] |= 1u64 << (i % 64);
    }

    let mut internal_edges = 0usize;
    for (src_idx, file) in non_test.iter().enumerate() {
        let mut targets = BTreeSet::new();
        for imp in &file.imports {
            if let Some(target_path) = resolve_internal_import(&file.path, file.language, imp, &all_files) {
                if let Some(&dst_idx) = path_to_idx.get(target_path.as_str()) {
                    if dst_idx != src_idx && targets.insert(dst_idx) {
                        adj[src_idx].push(dst_idx);
                        reach[src_idx][dst_idx / 64] |= 1u64 << (dst_idx % 64);
                        internal_edges += 1;
                    }
                }
            }
        }
    }

    // Bitset Warshall transitive closure: O(n^3 / 64)
    for k in 0..n {
        let k_word = k / 64;
        let k_mask = 1u64 << (k % 64);
        let row_k = reach[k].clone();
        for row_i in &mut reach {
            if (row_i[k_word] & k_mask) != 0 {
                for (w, &rk) in row_i.iter_mut().zip(row_k.iter()) {
                    *w |= rk;
                }
            }
        }
    }

    let reachable_pairs: usize = reach
        .iter()
        .map(|row| row.iter().map(|w| w.count_ones() as usize).sum::<usize>())
        .sum();
    let propagation_cost_pct =
        ((reachable_pairs as f64 / (n * n) as f64) * 100.0).clamp(0.0, 100.0);

    let scc_groups = find_cyclic_sccs(&adj);
    let mut cycles: Vec<Vec<String>> = scc_groups
        .into_iter()
        .map(|group| {
            let mut names: Vec<String> = group
                .into_iter()
                .map(|idx| non_test[idx].path.clone())
                .collect();
            names.sort();
            names
        })
        .collect();
    cycles.sort();
    let cyclic_component_count = cycles.len();

    DsmResult {
        propagation_cost_pct,
        cyclic_component_count,
        internal_edges,
        cycles,
    }
}

fn resolve_internal_import(
    src_path: &str,
    lang: Language,
    raw_import: &str,
    all_files: &BTreeSet<&str>,
) -> Option<String> {
    let imp = raw_import.trim();
    if imp.is_empty() {
        return None;
    }

    match lang {
        Language::Python => {
            if imp.starts_with('.') {
                let dots = imp.chars().take_while(|&c| c == '.').count();
                let rest = &imp[dots..];
                let mut base = Path::new(src_path)
                    .parent()
                    .unwrap_or_else(|| Path::new(""))
                    .to_path_buf();
                for _ in 1..dots {
                    base.pop();
                }
                let rel_sub = rest.replace('.', "/");
                let c1 = if rel_sub.is_empty() {
                    base.join("__init__.py")
                } else {
                    base.join(format!("{rel_sub}.py"))
                };
                let c2 = base.join(&rel_sub).join("__init__.py");
                for cand in [c1, c2] {
                    let s = normalize_posix(&cand.to_string_lossy());
                    if all_files.contains(s.as_str()) {
                        return Some(s);
                    }
                }
            } else {
                let as_path = imp.replace('.', "/");
                for cand in [format!("{as_path}.py"), format!("{as_path}/__init__.py")] {
                    if all_files.contains(cand.as_str()) {
                        return Some(cand);
                    }
                }
            }
        }
        Language::TypeScript | Language::JavaScript => {
            if imp.starts_with('.') {
                let base = Path::new(src_path)
                    .parent()
                    .unwrap_or_else(|| Path::new(""));
                let joined = normalize_posix(&base.join(imp).to_string_lossy());
                for cand in [
                    joined.clone(),
                    format!("{joined}.ts"),
                    format!("{joined}.tsx"),
                    format!("{joined}.js"),
                    format!("{joined}.jsx"),
                    format!("{joined}/index.ts"),
                    format!("{joined}/index.js"),
                ] {
                    if all_files.contains(cand.as_str()) {
                        return Some(cand);
                    }
                }
            }
        }
        Language::Rust => {
            // Handle `crate::foo::bar` or `super::foo`
            let stripped = imp
                .strip_prefix("crate::")
                .or_else(|| imp.strip_prefix("self::"))
                .or_else(|| imp.strip_prefix("super::"));
            if let Some(rest) = stripped {
                let seg = rest.split("::").next().unwrap_or("");
                if !seg.is_empty() {
                    let base = Path::new(src_path)
                        .parent()
                        .unwrap_or_else(|| Path::new(""));
                    for cand in [
                        normalize_posix(&base.join(format!("{seg}.rs")).to_string_lossy()),
                        normalize_posix(&base.join(format!("{seg}/mod.rs")).to_string_lossy()),
                    ] {
                        if all_files.contains(cand.as_str()) {
                            return Some(cand);
                        }
                    }
                }
            }
        }
        Language::Cpp => {
            let base = Path::new(src_path)
                .parent()
                .unwrap_or_else(|| Path::new(""));
            let cand1 = normalize_posix(&base.join(imp).to_string_lossy());
            if all_files.contains(cand1.as_str()) {
                return Some(cand1);
            }
            let cand2 = normalize_posix(imp);
            if all_files.contains(cand2.as_str()) {
                return Some(cand2);
            }
        }
        Language::Go | Language::Java | Language::Kotlin => {
            let suffix = imp.rsplit(['/', '.']).next().unwrap_or("");
            if !suffix.is_empty() {
                for &f in all_files {
                    if f != src_path {
                        let stem = Path::new(f)
                            .file_stem()
                            .and_then(|s| s.to_str())
                            .unwrap_or("");
                        if stem.eq_ignore_ascii_case(suffix) {
                            return Some(f.to_string());
                        }
                    }
                }
            }
        }
        Language::Hcl | Language::Other => {}
    }

    None
}

fn normalize_posix(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let owned = raw.replace('\\', "/");
    for seg in owned.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            s => parts.push(s),
        }
    }
    parts.join("/")
}

/// Tarjan strongly connected components algorithm returning all cyclic SCCs (size >= 2).
fn find_cyclic_sccs(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    struct State<'a> {
        adj: &'a [Vec<usize>],
        index: usize,
        indices: Vec<Option<usize>>,
        lowlink: Vec<usize>,
        on_stack: Vec<bool>,
        stack: Vec<usize>,
        cyclic_sccs: Vec<Vec<usize>>,
    }

    fn strongconnect(v: usize, st: &mut State<'_>) {
        st.indices[v] = Some(st.index);
        st.lowlink[v] = st.index;
        st.index += 1;
        st.stack.push(v);
        st.on_stack[v] = true;

        for &w in &st.adj[v] {
            if st.indices[w].is_none() {
                strongconnect(w, st);
                st.lowlink[v] = st.lowlink[v].min(st.lowlink[w]);
            } else if st.on_stack[w] {
                st.lowlink[v] = st.lowlink[v].min(st.indices[w].unwrap());
            }
        }

        if st.lowlink[v] == st.indices[v].unwrap() {
            let mut comp = Vec::new();
            while let Some(w) = st.stack.pop() {
                st.on_stack[w] = false;
                comp.push(w);
                if w == v {
                    break;
                }
            }
            if comp.len() >= 2 {
                st.cyclic_sccs.push(comp);
            }
        }
    }

    let n = adj.len();
    let mut st = State {
        adj,
        index: 0,
        indices: vec![None; n],
        lowlink: vec![0; n],
        on_stack: vec![false; n],
        stack: Vec::new(),
        cyclic_sccs: Vec::new(),
    };

    for v in 0..n {
        if st.indices[v].is_none() {
            strongconnect(v, &mut st);
        }
    }

    st.cyclic_sccs
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_warshall_propagation_cost_and_tarjan_cycles() {
        let a = FileAnalysis {
            path: "pkg/a.py".into(),
            language: Language::Python,
            imports: vec!["pkg.b".into()],
            ..Default::default()
        };
        let b = FileAnalysis {
            path: "pkg/b.py".into(),
            language: Language::Python,
            imports: vec!["pkg.a".into()],
            ..Default::default()
        };
        let c = FileAnalysis {
            path: "pkg/c.py".into(),
            language: Language::Python,
            imports: vec!["pkg.a".into()],
            ..Default::default()
        };
        let res = compute_dsm(&[a, b, c]);
        assert_eq!(res.cyclic_component_count, 1);
        assert_eq!(res.internal_edges, 3);
        // Reachable pairs: a->{a,b}, b->{a,b}, c->{a,b,c} = 7 / 9 = 77.78%
        assert!((res.propagation_cost_pct - 77.78).abs() < 0.1);
    }
}
