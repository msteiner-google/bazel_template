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

type ImportResolver = fn(&str, &str, &BTreeSet<&str>) -> Option<String>;

const IMPORT_RESOLVERS: &[(Language, ImportResolver)] = &[
    (Language::Python, resolve_python_import),
    (Language::TypeScript, resolve_js_ts_import),
    (Language::JavaScript, resolve_js_ts_import),
    (Language::Rust, resolve_rust_import),
    (Language::Cpp, resolve_cpp_import),
    (Language::Go, resolve_suffix_import),
    (Language::Java, resolve_suffix_import),
    (Language::Kotlin, resolve_suffix_import),
];

const JS_TS_SUFFIXES: &[&str] = &["", ".ts", ".tsx", ".js", ".jsx", "/index.ts", "/index.js"];
const RUST_INTERNAL_PREFIXES: &[&str] = &["crate::", "self::", "super::"];

struct DsmGraph {
    adj: Vec<Vec<usize>>,
    reach: Vec<Vec<u64>>,
    internal_edges: usize,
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

    let mut graph = build_dsm_graph(&non_test);
    warshall_closure(&mut graph.reach);
    let propagation_cost_pct = compute_propagation_cost_pct(&graph.reach, n);
    let scc_groups = find_cyclic_sccs(&graph.adj);
    let cycles = format_cycles(scc_groups, &non_test);
    let cyclic_component_count = cycles.len();

    DsmResult {
        propagation_cost_pct,
        cyclic_component_count,
        internal_edges: graph.internal_edges,
        cycles,
    }
}

fn build_dsm_graph(non_test: &[&FileAnalysis]) -> DsmGraph {
    let n = non_test.len();
    let path_to_idx: BTreeMap<&str, usize> = non_test
        .iter()
        .enumerate()
        .map(|(i, a)| (a.path.as_str(), i))
        .collect();
    let all_files: BTreeSet<&str> = path_to_idx.keys().copied().collect();

    let mut graph = DsmGraph {
        adj: vec![Vec::new(); n],
        reach: init_reach_matrix(n),
        internal_edges: 0,
    };

    for (src_idx, file) in non_test.iter().enumerate() {
        add_file_edges(src_idx, file, &all_files, &path_to_idx, &mut graph);
    }

    graph
}

fn init_reach_matrix(n: usize) -> Vec<Vec<u64>> {
    let words = n.div_ceil(64);
    let mut reach = vec![vec![0u64; words]; n];
    // Diagonal self-reachability per MacCormack et al. Propagation Cost definition
    for (i, row) in reach.iter_mut().enumerate() {
        row[i / 64] |= 1u64 << (i % 64);
    }
    reach
}

fn add_file_edges(
    src_idx: usize,
    file: &FileAnalysis,
    all_files: &BTreeSet<&str>,
    path_to_idx: &BTreeMap<&str, usize>,
    graph: &mut DsmGraph,
) {
    let mut targets = BTreeSet::new();
    for imp in &file.imports {
        let Some(dst_idx) = resolve_target_idx(file, imp, all_files, path_to_idx, src_idx) else {
            continue;
        };
        if targets.insert(dst_idx) {
            graph.adj[src_idx].push(dst_idx);
            graph.reach[src_idx][dst_idx / 64] |= 1u64 << (dst_idx % 64);
            graph.internal_edges += 1;
        }
    }
}

fn resolve_target_idx(
    file: &FileAnalysis,
    imp: &str,
    all_files: &BTreeSet<&str>,
    path_to_idx: &BTreeMap<&str, usize>,
    src_idx: usize,
) -> Option<usize> {
    let target_path = resolve_internal_import(&file.path, file.language, imp, all_files)?;
    let &dst_idx = path_to_idx.get(target_path.as_str())?;
    (dst_idx != src_idx).then_some(dst_idx)
}

// Bitset Warshall transitive closure: O(n^3 / 64)
fn warshall_closure(reach: &mut [Vec<u64>]) {
    let n = reach.len();
    for k in 0..n {
        let row_k = reach[k].clone();
        propagate_warshall_pivot(reach, k, &row_k);
    }
}

fn propagate_warshall_pivot(reach: &mut [Vec<u64>], k: usize, row_k: &[u64]) {
    let k_word = k / 64;
    let k_mask = 1u64 << (k % 64);
    for row_i in reach.iter_mut() {
        if (row_i[k_word] & k_mask) != 0 {
            or_bitsets(row_i, row_k);
        }
    }
}

fn or_bitsets(dst: &mut [u64], src: &[u64]) {
    for (w, &rk) in dst.iter_mut().zip(src.iter()) {
        *w |= rk;
    }
}

fn compute_propagation_cost_pct(reach: &[Vec<u64>], n: usize) -> f64 {
    let reachable_pairs: usize = reach.iter().map(|row| count_row_ones(row)).sum();
    ((reachable_pairs as f64 / (n * n) as f64) * 100.0).clamp(0.0, 100.0)
}

fn count_row_ones(row: &[u64]) -> usize {
    row.iter().map(|w| w.count_ones() as usize).sum()
}

fn format_cycles(scc_groups: Vec<Vec<usize>>, non_test: &[&FileAnalysis]) -> Vec<Vec<String>> {
    let mut cycles: Vec<Vec<String>> = scc_groups
        .into_iter()
        .map(|group| sorted_cycle_paths(group, non_test))
        .collect();
    cycles.sort();
    cycles
}

fn sorted_cycle_paths(group: Vec<usize>, non_test: &[&FileAnalysis]) -> Vec<String> {
    let mut names: Vec<String> = group
        .into_iter()
        .map(|idx| non_test[idx].path.clone())
        .collect();
    names.sort();
    names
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
    let resolver = IMPORT_RESOLVERS
        .iter()
        .find(|(l, _)| *l == lang)
        .map(|(_, f)| *f)?;
    resolver(src_path, imp, all_files)
}

fn parent_dir(src_path: &str) -> &Path {
    Path::new(src_path).parent().unwrap_or_else(|| Path::new(""))
}

fn join_posix(base: &Path, rel: &str) -> String {
    normalize_posix(&base.join(rel).to_string_lossy())
}

fn first_existing_file<I>(candidates: I, all_files: &BTreeSet<&str>) -> Option<String>
where
    I: IntoIterator<Item = String>,
{
    candidates
        .into_iter()
        .find(|cand| all_files.contains(cand.as_str()))
}

fn resolve_python_import(
    src_path: &str,
    imp: &str,
    all_files: &BTreeSet<&str>,
) -> Option<String> {
    if imp.starts_with('.') {
        return resolve_python_relative(src_path, imp, all_files);
    }
    let as_path = imp.replace('.', "/");
    first_existing_file(
        [format!("{as_path}.py"), format!("{as_path}/__init__.py")],
        all_files,
    )
}

fn resolve_python_relative(
    src_path: &str,
    imp: &str,
    all_files: &BTreeSet<&str>,
) -> Option<String> {
    let dots = imp.chars().take_while(|&c| c == '.').count();
    let rest = &imp[dots..];
    let mut base = parent_dir(src_path).to_path_buf();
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
    let candidates = [c1, c2].map(|c| normalize_posix(&c.to_string_lossy()));
    first_existing_file(candidates, all_files)
}

fn resolve_js_ts_import(
    src_path: &str,
    imp: &str,
    all_files: &BTreeSet<&str>,
) -> Option<String> {
    if !imp.starts_with('.') {
        return None;
    }
    let joined = join_posix(parent_dir(src_path), imp);
    let candidates = JS_TS_SUFFIXES.iter().map(|s| format!("{joined}{s}"));
    first_existing_file(candidates, all_files)
}

fn resolve_rust_import(src_path: &str, imp: &str, all_files: &BTreeSet<&str>) -> Option<String> {
    // Handle `crate::foo::bar`, `self::foo`, or `super::foo`
    let rest = RUST_INTERNAL_PREFIXES
        .iter()
        .find_map(|&prefix| imp.strip_prefix(prefix))?;
    let seg = rest.split("::").next().unwrap_or("");
    if seg.is_empty() {
        return None;
    }
    let base = parent_dir(src_path);
    let candidates = [
        join_posix(base, &format!("{seg}.rs")),
        join_posix(base, &format!("{seg}/mod.rs")),
    ];
    first_existing_file(candidates, all_files)
}

fn resolve_cpp_import(src_path: &str, imp: &str, all_files: &BTreeSet<&str>) -> Option<String> {
    let candidates = [join_posix(parent_dir(src_path), imp), normalize_posix(imp)];
    first_existing_file(candidates, all_files)
}

fn resolve_suffix_import(
    src_path: &str,
    imp: &str,
    all_files: &BTreeSet<&str>,
) -> Option<String> {
    let suffix = imp.rsplit(['/', '.']).next().unwrap_or("");
    if suffix.is_empty() {
        return None;
    }
    all_files
        .iter()
        .copied()
        .find(|&f| matches_file_stem(f, src_path, suffix))
        .map(str::to_string)
}

fn matches_file_stem(candidate: &str, src_path: &str, suffix: &str) -> bool {
    if candidate == src_path {
        return false;
    }
    let stem = Path::new(candidate)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    stem.eq_ignore_ascii_case(suffix)
}

fn normalize_posix(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    let owned = raw.replace('\\', "/");
    for seg in owned.split('/') {
        apply_posix_segment(&mut parts, seg);
    }
    parts.join("/")
}

fn apply_posix_segment<'a>(parts: &mut Vec<&'a str>, seg: &'a str) {
    if seg.is_empty() || seg == "." {
        return;
    }
    if seg == ".." {
        parts.pop();
        return;
    }
    parts.push(seg);
}

struct TarjanState<'a> {
    adj: &'a [Vec<usize>],
    index: usize,
    indices: Vec<Option<usize>>,
    lowlink: Vec<usize>,
    on_stack: Vec<bool>,
    stack: Vec<usize>,
    cyclic_sccs: Vec<Vec<usize>>,
}

impl<'a> TarjanState<'a> {
    fn new(adj: &'a [Vec<usize>]) -> Self {
        let n = adj.len();
        Self {
            adj,
            index: 0,
            indices: vec![None; n],
            lowlink: vec![0; n],
            on_stack: vec![false; n],
            stack: Vec::new(),
            cyclic_sccs: Vec::new(),
        }
    }

    fn strongconnect(&mut self, v: usize) {
        let v_idx = self.visit(v);
        let adj = self.adj;
        for &w in &adj[v] {
            self.visit_neighbor(v, w);
        }
        if self.lowlink[v] == v_idx {
            self.pop_scc(v);
        }
    }

    fn visit(&mut self, v: usize) -> usize {
        let idx = self.index;
        self.indices[v] = Some(idx);
        self.lowlink[v] = idx;
        self.index += 1;
        self.stack.push(v);
        self.on_stack[v] = true;
        idx
    }

    fn visit_neighbor(&mut self, v: usize, w: usize) {
        if let Some(w_idx) = self.indices[w] {
            if self.on_stack[w] {
                self.lowlink[v] = self.lowlink[v].min(w_idx);
            }
            return;
        }
        self.strongconnect(w);
        self.lowlink[v] = self.lowlink[v].min(self.lowlink[w]);
    }

    fn pop_scc(&mut self, root: usize) {
        let mut comp = Vec::new();
        while let Some(w) = self.stack.pop() {
            self.on_stack[w] = false;
            comp.push(w);
            if w == root {
                break;
            }
        }
        if comp.len() >= 2 {
            self.cyclic_sccs.push(comp);
        }
    }
}

/// Tarjan strongly connected components algorithm returning all cyclic SCCs (size >= 2).
fn find_cyclic_sccs(adj: &[Vec<usize>]) -> Vec<Vec<usize>> {
    let mut state = TarjanState::new(adj);
    for v in 0..adj.len() {
        if state.indices[v].is_none() {
            state.strongconnect(v);
        }
    }
    state.cyclic_sccs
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
