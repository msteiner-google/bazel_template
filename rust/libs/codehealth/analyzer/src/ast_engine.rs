use crate::cache;
use crate::clones::{StatementBlock, extract_statement_blocks};
use crate::discovery::{DiscoveredFile, Language};
use crate::sast::scan_secrets_in_text;
use anyhow::{Context, Result, anyhow};
use rayon::prelude::*;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::OnceLock;
use streaming_iterator::StreamingIterator;
use tree_sitter::{Parser, Query, QueryCursor};

const QUERY_PYTHON: &str = include_str!("../queries/python.scm");
const QUERY_TYPESCRIPT: &str = include_str!("../queries/typescript.scm");
const QUERY_JAVASCRIPT: &str = include_str!("../queries/javascript.scm");
const QUERY_JAVA: &str = include_str!("../queries/java.scm");
const QUERY_KOTLIN: &str = include_str!("../queries/kotlin.scm");
const QUERY_GO: &str = include_str!("../queries/go.scm");
const QUERY_RUST: &str = include_str!("../queries/rust.scm");
const QUERY_CPP: &str = include_str!("../queries/cpp.scm");
const QUERY_HCL: &str = include_str!("../queries/hcl.scm");

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct FunctionMetric {
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    pub sloc: usize,
    pub mccabe: usize,
    pub ccog: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileAnalysis {
    pub path: String,
    pub language: Language,
    pub is_test: bool,
    pub sloc: usize,
    #[serde(default)]
    pub inline_test_sloc: usize,
    pub functions: Vec<FunctionMetric>,
    pub imports: Vec<String>,
    pub defined_symbols: Vec<String>,
    pub referenced_identifiers: Vec<String>,
    pub statement_blocks: Vec<StatementBlock>,
    pub assertions: usize,
    pub satd_count: usize,
    pub agent_stub_count: usize,
    pub agent_defs: usize,
    pub agent_evals: usize,
    pub type_suppressions: usize,
    pub silent_failures: usize,
    pub secrets_count: usize,
}

impl Default for FileAnalysis {
    fn default() -> Self {
        Self {
            path: String::new(),
            language: Language::Other,
            is_test: false,
            sloc: 0,
            inline_test_sloc: 0,
            functions: Vec::new(),
            imports: Vec::new(),
            defined_symbols: Vec::new(),
            referenced_identifiers: Vec::new(),
            statement_blocks: Vec::new(),
            assertions: 0,
            satd_count: 0,
            agent_stub_count: 0,
            agent_defs: 0,
            agent_evals: 0,
            type_suppressions: 0,
            silent_failures: 0,
            secrets_count: 0,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct AstAggregateMetrics {
    pub total_sloc: usize,
    pub ccog_high_risk_pct: f64,
    pub ccog_very_high_pct: f64,
    pub unit_size_high_risk_pct: f64,
    pub mccabe_high_risk_pct: f64,
    pub dead_symbol_pct: f64,
    pub assertion_density_100loc: f64,
    pub satd_per_kloc: f64,
    pub agent_stub_count: i64,
    pub agent_eval_coverage_pct: Option<f64>,
    pub type_suppression_per_kloc: Option<f64>,
    pub silent_failure_count: i64,
    pub high_ccog_fn_count: usize,
    pub high_size_fn_count: usize,
    pub total_satd: usize,
}

/// Returns the `tree_sitter::Language` grammar for `lang` (distinguishing `.tsx` vs `.ts`).
pub fn language_for(lang: Language, rel_path: &str) -> Option<tree_sitter::Language> {
    match lang {
        Language::Python => Some(tree_sitter_python::LANGUAGE.into()),
        Language::TypeScript => {
            if rel_path.to_ascii_lowercase().ends_with(".tsx") {
                Some(tree_sitter_typescript::LANGUAGE_TSX.into())
            } else {
                Some(tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into())
            }
        }
        Language::JavaScript => Some(tree_sitter_javascript::LANGUAGE.into()),
        Language::Java => Some(tree_sitter_java::LANGUAGE.into()),
        Language::Kotlin => Some(tree_sitter_kotlin_ng::LANGUAGE.into()),
        Language::Go => Some(tree_sitter_go::LANGUAGE.into()),
        Language::Rust => Some(tree_sitter_rust::LANGUAGE.into()),
        Language::Cpp => Some(tree_sitter_cpp::LANGUAGE.into()),
        Language::Hcl => Some(tree_sitter_hcl::LANGUAGE.into()),
        Language::Other => None,
    }
}

/// Returns the embedded `.scm` query text for `lang`.
pub fn query_source_for(lang: Language) -> Option<&'static str> {
    match lang {
        Language::Python => Some(QUERY_PYTHON),
        Language::TypeScript => Some(QUERY_TYPESCRIPT),
        Language::JavaScript => Some(QUERY_JAVASCRIPT),
        Language::Java => Some(QUERY_JAVA),
        Language::Kotlin => Some(QUERY_KOTLIN),
        Language::Go => Some(QUERY_GO),
        Language::Rust => Some(QUERY_RUST),
        Language::Cpp => Some(QUERY_CPP),
        Language::Hcl => Some(QUERY_HCL),
        Language::Other => None,
    }
}

/// Compiles the `.scm` query for `lang` against its pinned grammar.
pub fn compile_query(lang: Language, rel_path: &str) -> Result<Query> {
    let ts_lang = language_for(lang, rel_path)
        .ok_or_else(|| anyhow!("no tree-sitter grammar for {lang:?}"))?;
    let src = query_source_for(lang)
        .ok_or_else(|| anyhow!("no query pack for {lang:?}"))?;
    Query::new(&ts_lang, src)
        .with_context(|| format!("failed to compile tree-sitter query for {lang:?}"))
}

/// Stage 2: Runs parallel tree-sitter AST analysis over `files` with blob-SHA caching.
pub fn analyze_files(repo_root: &Path, files: &[DiscoveredFile]) -> Vec<FileAnalysis> {
    let mut results: Vec<FileAnalysis> = files
        .par_iter()
        .filter(|f| f.language.is_supported_ast())
        .filter_map(|f| {
            let bytes = std::fs::read(&f.abs_path).ok()?;
            let sha = cache::blob_sha256(&f.rel_path, &bytes);
            if let Some(cached) = cache::load_file_cache(repo_root, &sha) {
                return Some(cached);
            }
            let text = String::from_utf8_lossy(&bytes);
            let analysis = analyze_source(&f.rel_path, f.language, f.is_test, &text);
            cache::save_file_cache(repo_root, &sha, &analysis);
            Some(analysis)
        })
        .collect();
    results.sort_by(|a, b| a.path.cmp(&b.path));
    results
}

/// Analyzes a single in-memory source file using tree-sitter and returns `FileAnalysis`.
/// Excludes inline test contexts across all 9 languages (e.g., Rust `#[cfg(test)]`/`#[test]`,
/// Python `def test_*`/`class Test*`, TS/JS `describe`/`it`/`test`/`import.meta.vitest`,
/// Java/Kotlin `@Test`, Go `Test*`/`Benchmark*`, C++ `TEST(...)`) from production M1/M2/M3/M12/M13
/// metrics while still counting their assertions toward M10 `assertion_density_100loc`.
pub fn analyze_source(
    rel_path: &str,
    language: Language,
    is_test: bool,
    source: &str,
) -> FileAnalysis {
    let total_file_sloc = count_sloc(source, language);
    let secrets_count = scan_secrets_in_text(rel_path, source).len();
    let (mut agent_defs, agent_evals) = count_agents_and_evals(source, is_test);

    let mut analysis = FileAnalysis {
        path: rel_path.to_string(),
        language,
        is_test,
        sloc: total_file_sloc,
        agent_defs,
        agent_evals,
        secrets_count,
        ..Default::default()
    };

    let Some(ts_lang) = language_for(language, rel_path) else {
        if !is_test {
            analysis.statement_blocks = extract_statement_blocks(source);
            analysis.satd_count = count_satd(source);
        }
        return analysis;
    };
    let Ok(query) = compile_query(language, rel_path) else {
        if !is_test {
            analysis.statement_blocks = extract_statement_blocks(source);
            analysis.satd_count = count_satd(source);
        }
        return analysis;
    };
    let mut parser = Parser::new();
    if parser.set_language(&ts_lang).is_err() {
        return analysis;
    }
    let Some(tree) = parser.parse(source, None) else {
        return analysis;
    };

    let bytes = source.as_bytes();
    let root = tree.root_node();

    // Collect top-level / nested inline test byte spans for non-test files across all languages.
    let inline_test_spans = if is_test {
        Vec::new()
    } else {
        collect_inline_test_spans(root, language, bytes)
    };
    let inline_test_sloc: usize = inline_test_spans
        .iter()
        .map(|&(s, e)| {
            let slice = source.get(s..e).unwrap_or("");
            count_sloc(slice, language)
        })
        .sum();
    let prod_sloc = if is_test {
        total_file_sloc
    } else {
        total_file_sloc.saturating_sub(inline_test_sloc)
    };

    let in_inline_test = |start_byte: usize, end_byte: usize| -> bool {
        inline_test_spans
            .iter()
            .any(|&(ts, te)| ts <= start_byte && end_byte <= te)
    };

    // Strip inline test spans from source when extracting M3 statement blocks for production files
    if !is_test {
        let prod_source = mask_byte_spans_with_newlines(source, &inline_test_spans);
        analysis.statement_blocks = extract_statement_blocks(&prod_source);
    }

    let capture_names = query.capture_names();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(&query, root, bytes);

    struct RawFn {
        name: String,
        start_byte: usize,
        end_byte: usize,
        start_line: usize,
        end_line: usize,
        sloc: usize,
    }
    struct RawSpan {
        start_byte: usize,
        end_byte: usize,
    }

    let mut raw_fns: Vec<RawFn> = Vec::new();
    let mut raw_branches: Vec<RawSpan> = Vec::new();
    let mut raw_nestings: Vec<RawSpan> = Vec::new();
    let mut raw_bool_ops: Vec<RawSpan> = Vec::new();
    let mut imports: BTreeSet<String> = BTreeSet::new();
    let mut exports: BTreeSet<String> = BTreeSet::new();
    let mut assertions = 0usize;
    let mut satd_count = 0usize;
    let mut agent_stub_count = 0usize;
    let mut type_suppressions = 0usize;
    let mut silent_failures = 0usize;

    let mut seen_fn_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_branch_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_nesting_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_bool_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_assertion_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_stub_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_silent_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_type_supp_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_comment_spans: HashSet<(usize, usize)> = HashSet::new();
    let mut seen_agent_tool_spans: HashSet<(usize, usize)> = HashSet::new();

    while let Some(m) = matches.next() {
        for cap in m.captures {
            let cap_name = capture_names[cap.index as usize];
            let node = cap.node;
            let span = (node.start_byte(), node.end_byte());
            let node_text = node.utf8_text(bytes).unwrap_or("");
            let node_in_test = is_test
                || in_inline_test(span.0, span.1)
                || is_inline_test_context(node, language, bytes);

            match cap_name {
                "function" if language.is_imperative() && !node_in_test => {
                    if seen_fn_spans.insert(span) {
                        let name = extract_function_name(node, bytes);
                        let start_line = node.start_position().row + 1;
                        let end_line = node.end_position().row + 1;
                        let fn_sloc = count_sloc(node_text, language);
                        raw_fns.push(RawFn {
                            name,
                            start_byte: span.0,
                            end_byte: span.1,
                            start_line,
                            end_line,
                            sloc: fn_sloc,
                        });
                    }
                }
                "branch" if language.is_imperative() && !node_in_test => {
                    if seen_branch_spans.insert(span) {
                        raw_branches.push(RawSpan {
                            start_byte: span.0,
                            end_byte: span.1,
                        });
                    }
                }
                "nesting" if language.is_imperative() && !node_in_test => {
                    if seen_nesting_spans.insert(span) {
                        raw_nestings.push(RawSpan {
                            start_byte: span.0,
                            end_byte: span.1,
                        });
                    }
                }
                "boolean_op" if language.is_imperative() && !node_in_test => {
                    if seen_bool_spans.insert(span) {
                        raw_bool_ops.push(RawSpan {
                            start_byte: span.0,
                            end_byte: span.1,
                        });
                    }
                }
                "import" if !node_in_test => {
                    for imp in parse_import_text(language, node_text) {
                        imports.insert(imp);
                    }
                }
                "export" if !node_in_test => {
                    let sym = node_text.trim();
                    if !sym.is_empty() {
                        exports.insert(sym.to_string());
                    }
                }
                "assertion" if node_in_test && language.is_imperative() => {
                    if seen_assertion_spans.insert(span) {
                        assertions += 1;
                    }
                }
                "stub" if !node_in_test && language.is_imperative() => {
                    if seen_stub_spans.insert(span) {
                        agent_stub_count += 1;
                    }
                }
                "stub_candidate" if !node_in_test && language.is_imperative() => {
                    if seen_stub_spans.insert(span) && !is_exempt_stub_candidate(node, language, bytes)
                    {
                        agent_stub_count += 1;
                    }
                }
                "silent_failure_candidate" | "catch" if !node_in_test && language.is_imperative() => {
                    if seen_silent_spans.insert(span)
                        && is_silent_failure_node(node, node_text, language)
                    {
                        silent_failures += 1;
                    }
                }
                "type_suppression"
                    if !node_in_test
                        && matches!(language, Language::Python | Language::TypeScript) =>
                {
                    if seen_type_supp_spans.insert(span) {
                        type_suppressions += 1;
                    }
                }
                "comment" if !node_in_test => {
                    if seen_comment_spans.insert(span) {
                        if comment_has_satd(node_text) {
                            satd_count += 1;
                        }
                        if matches!(language, Language::Python | Language::TypeScript)
                            && comment_has_type_suppression(node_text, language)
                        {
                            type_suppressions += 1;
                        }
                    }
                }
                "agent_tool_call" | "agent_tool_impl" if !node_in_test => {
                    if seen_agent_tool_spans.insert(span) {
                        agent_defs += 1;
                    }
                }
                _ => {}
            }
        }
    }

    // Also count Python `cast(Any, ...)` outside comments/tests
    if !is_test && language == Language::Python {
        let prod_source = mask_byte_spans_with_newlines(source, &inline_test_spans);
        type_suppressions += count_python_cast_any(&prod_source);
    }

    // Innermost nested-function attribution for branches, nestings, and boolean operators
    let find_innermost_fn = |start_byte: usize, end_byte: usize| -> Option<usize> {
        let mut best_idx: Option<usize> = None;
        let mut best_span = usize::MAX;
        for (i, f) in raw_fns.iter().enumerate() {
            if f.start_byte <= start_byte && end_byte <= f.end_byte {
                let len = f.end_byte - f.start_byte;
                if len < best_span {
                    best_span = len;
                    best_idx = Some(i);
                }
            }
        }
        best_idx
    };

    let mut branches_by_fn: Vec<Vec<&RawSpan>> = vec![Vec::new(); raw_fns.len()];
    let mut nestings_by_fn: Vec<Vec<&RawSpan>> = vec![Vec::new(); raw_fns.len()];
    let mut bool_ops_by_fn: Vec<usize> = vec![0; raw_fns.len()];

    for br in &raw_branches {
        if let Some(idx) = find_innermost_fn(br.start_byte, br.end_byte) {
            branches_by_fn[idx].push(br);
        }
    }
    for ns in &raw_nestings {
        if let Some(idx) = find_innermost_fn(ns.start_byte, ns.end_byte) {
            nestings_by_fn[idx].push(ns);
        }
    }
    for bo in &raw_bool_ops {
        if let Some(idx) = find_innermost_fn(bo.start_byte, bo.end_byte) {
            bool_ops_by_fn[idx] += 1;
        }
    }

    let mut functions = Vec::with_capacity(raw_fns.len());
    for (i, f) in raw_fns.iter().enumerate() {
        let fn_branches = &branches_by_fn[i];
        let fn_nestings = &nestings_by_fn[i];
        let fn_bool_ops = bool_ops_by_fn[i];
        let mccabe = 1 + fn_branches.len() + fn_bool_ops;

        // Campbell (2018): each branch adds 1 + count of strictly enclosing @nesting nodes in the same function;
        // boolean operator sequences add +1 with zero nesting penalty.
        let mut ccog = fn_bool_ops;
        for b in fn_branches {
            let depth = fn_nestings
                .iter()
                .filter(|n| n.start_byte < b.start_byte && b.end_byte <= n.end_byte)
                .count();
            ccog += 1 + depth;
        }

        functions.push(FunctionMetric {
            name: f.name.clone(),
            start_line: f.start_line,
            end_line: f.end_line,
            sloc: f.sloc,
            mccabe,
            ccog,
        });
    }

    // Collect DI-aware defined symbols (respecting AST @export) and referenced identifiers for M4
    let (defined_symbols, referenced_identifiers) = if language.is_imperative() {
        extract_symbols_and_refs(source, language, &functions, &exports)
    } else {
        (Vec::new(), Vec::new())
    };

    analysis.sloc = prod_sloc;
    analysis.inline_test_sloc = inline_test_sloc;
    analysis.functions = functions;
    analysis.imports = imports.into_iter().collect();
    analysis.defined_symbols = defined_symbols;
    analysis.referenced_identifiers = referenced_identifiers;
    analysis.assertions = assertions;
    analysis.satd_count = satd_count;
    analysis.agent_stub_count = agent_stub_count;
    analysis.agent_defs = agent_defs;
    analysis.type_suppressions = type_suppressions;
    analysis.silent_failures = silent_failures;
    analysis
}

/// Computes aggregate M1, M2, M4, M10, M12, M13 metrics from all `FileAnalysis` entries.
/// Declarative `Language::Hcl` files are excluded from M1/M2 function denominators and M13 runtime hygiene!
pub fn aggregate_ast_metrics(analyses: &[FileAnalysis]) -> AstAggregateMetrics {
    let total_sloc: usize = analyses.iter().map(|a| a.sloc).sum();

    // M1 & M2: Imperative non-test functions only (HCL excluded)
    let mut imp_fn_sloc = 0usize;
    let mut ccog_high_sloc = 0usize;
    let mut ccog_very_high_sloc = 0usize;
    let mut unit_size_high_sloc = 0usize;
    let mut mccabe_high_sloc = 0usize;
    let mut high_ccog_fn_count = 0usize;
    let mut high_size_fn_count = 0usize;

    // M10: Test files
    let mut test_sloc = 0usize;
    let mut test_assertions = 0usize;

    // M12: SATD, stubs, agent eval coverage
    let mut total_satd = 0usize;
    let mut agent_stub_count = 0usize;
    let mut total_agent_defs = 0usize;
    let mut total_agent_evals = 0usize;

    // M13: Type suppressions (Python & TypeScript only) and silent failures (imperative non-test only)
    let mut has_py_or_ts = false;
    let mut py_ts_sloc = 0usize;
    let mut total_type_suppressions = 0usize;
    let mut total_silent_failures = 0usize;

    // M4: Dead symbols across non-test imperative files
    let mut global_ref_counts: HashMap<&str, usize> = HashMap::new();
    for a in analyses {
        for r in &a.referenced_identifiers {
            *global_ref_counts.entry(r.as_str()).or_insert(0) += 1;
        }
    }

    let mut total_defined_symbols = 0usize;
    let mut dead_defined_symbols = 0usize;

    for a in analyses {
        total_satd += a.satd_count;
        agent_stub_count += a.agent_stub_count;
        total_agent_defs += a.agent_defs;
        total_agent_evals += a.agent_evals;

        if a.is_test {
            if a.language.is_imperative() {
                test_sloc += a.sloc;
                test_assertions += a.assertions;
            }
            continue;
        }

        // Count inline test SLOC & assertions (e.g., Rust #[cfg(test)] mod tests) toward M10
        if a.language.is_imperative() && (a.inline_test_sloc > 0 || a.assertions > 0) {
            test_sloc += a.inline_test_sloc;
            test_assertions += a.assertions;
        }

        if matches!(a.language, Language::Python | Language::TypeScript) {
            has_py_or_ts = true;
            py_ts_sloc += a.sloc;
            total_type_suppressions += a.type_suppressions;
        }

        // Exclude HCL from imperative M1/M2 function denominators and M13 runtime hygiene
        if !a.language.is_imperative() {
            continue;
        }

        total_silent_failures += a.silent_failures;

        for f in &a.functions {
            let weight = f.sloc.max(1);
            imp_fn_sloc += weight;
            if f.ccog >= 15 {
                ccog_high_sloc += weight;
                high_ccog_fn_count += 1;
            }
            if f.ccog >= 25 {
                ccog_very_high_sloc += weight;
            }
            if f.sloc >= 60 {
                unit_size_high_sloc += weight;
                high_size_fn_count += 1;
            }
            if f.mccabe >= 15 {
                mccabe_high_sloc += weight;
            }
        }

        for sym in &a.defined_symbols {
            total_defined_symbols += 1;
            // Definition itself counts as 1 identifier occurrence in its own file; >= 2 means referenced!
            let count = global_ref_counts.get(sym.as_str()).copied().unwrap_or(0);
            if count <= 1 {
                dead_defined_symbols += 1;
            }
        }
    }

    let pct = |num: usize, den: usize| -> f64 {
        if den == 0 {
            0.0
        } else {
            ((num as f64 / den as f64) * 100.0).clamp(0.0, 100.0)
        }
    };

    let satd_per_kloc = if total_sloc == 0 {
        0.0
    } else {
        (total_satd as f64 / total_sloc as f64) * 1000.0
    };

    let assertion_density_100loc = if test_sloc == 0 {
        0.0
    } else {
        (test_assertions as f64 / test_sloc as f64) * 100.0
    };

    let agent_eval_coverage_pct = if total_agent_defs == 0 {
        None
    } else {
        Some(((total_agent_evals.min(total_agent_defs) as f64 / total_agent_defs as f64) * 100.0).clamp(0.0, 100.0))
    };

    let type_suppression_per_kloc = if !has_py_or_ts {
        None
    } else if py_ts_sloc == 0 {
        Some(0.0)
    } else {
        Some((total_type_suppressions as f64 / py_ts_sloc as f64) * 1000.0)
    };

    AstAggregateMetrics {
        total_sloc,
        ccog_high_risk_pct: pct(ccog_high_sloc, imp_fn_sloc),
        ccog_very_high_pct: pct(ccog_very_high_sloc, imp_fn_sloc),
        unit_size_high_risk_pct: pct(unit_size_high_sloc, imp_fn_sloc),
        mccabe_high_risk_pct: pct(mccabe_high_sloc, imp_fn_sloc),
        dead_symbol_pct: pct(dead_defined_symbols, total_defined_symbols),
        assertion_density_100loc,
        satd_per_kloc,
        agent_stub_count: agent_stub_count as i64,
        agent_eval_coverage_pct,
        type_suppression_per_kloc,
        silent_failure_count: total_silent_failures as i64,
        high_ccog_fn_count,
        high_size_fn_count,
        total_satd,
    }
}

fn extract_function_name(node: tree_sitter::Node<'_>, bytes: &[u8]) -> String {
    if let Some(name_node) = node.child_by_field_name("name") {
        if let Ok(s) = name_node.utf8_text(bytes) {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
    }
    if let Some(decl) = node.child_by_field_name("declarator") {
        if let Some(id) = find_first_identifier(decl, bytes) {
            return id;
        }
    }
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            if matches!(
                child.kind(),
                "identifier" | "simple_identifier" | "property_identifier" | "field_identifier"
            ) {
                if let Ok(s) = child.utf8_text(bytes) {
                    return s.trim().to_string();
                }
            }
        }
    }
    "<anonymous>".to_string()
}

fn find_first_identifier(node: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    if matches!(
        node.kind(),
        "identifier" | "field_identifier" | "qualified_identifier"
    ) {
        return node.utf8_text(bytes).ok().map(|s| s.trim().to_string());
    }
    for i in 0..node.named_child_count() {
        if let Some(child) = node.named_child(i) {
            if let Some(found) = find_first_identifier(child, bytes) {
                return Some(found);
            }
        }
    }
    None
}

fn count_sloc(source: &str, lang: Language) -> usize {
    let mut count = 0usize;
    let mut in_block_comment = false;
    for line in source.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if in_block_comment {
            if t.contains("*/") {
                in_block_comment = false;
            }
            continue;
        }
        if matches!(lang, Language::Python | Language::Hcl) && t.starts_with('#') {
            continue;
        }
        if t.starts_with("//") {
            continue;
        }
        if t.starts_with("/*") {
            if !t.contains("*/") {
                in_block_comment = true;
            }
            continue;
        }
        count += 1;
    }
    count
}

fn parse_import_text(lang: Language, raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = raw.trim();
    match lang {
        Language::Python => {
            if let Some(rest) = trimmed.strip_prefix("from ") {
                if let Some((mod_path, _)) = rest.split_once(" import") {
                    let m = mod_path.trim();
                    if !m.is_empty() {
                        out.push(m.to_string());
                    }
                }
            } else if let Some(rest) = trimmed.strip_prefix("import ") {
                for part in rest.split(',') {
                    let cleaned = part.split(" as ").next().unwrap_or("").trim();
                    if !cleaned.is_empty() {
                        out.push(cleaned.to_string());
                    }
                }
            }
        }
        Language::TypeScript | Language::JavaScript => {
            let re = Regex::new(r#"['"]([^'"]+)['"]"#).unwrap();
            if let Some(cap) = re.captures(trimmed) {
                out.push(cap[1].to_string());
            }
        }
        Language::Go => {
            let re = Regex::new(r#""([^"]+)""#).unwrap();
            if let Some(cap) = re.captures(trimmed) {
                out.push(cap[1].to_string());
            }
        }
        Language::Java | Language::Kotlin => {
            let cleaned = trimmed
                .trim_start_matches("import ")
                .trim_start_matches("static ")
                .trim_end_matches(';')
                .trim();
            if !cleaned.is_empty() {
                out.push(cleaned.to_string());
            }
        }
        Language::Rust => {
            let cleaned = trimmed
                .trim_start_matches("pub ")
                .trim_start_matches("use ")
                .trim_end_matches(';')
                .trim();
            if !cleaned.is_empty() {
                out.push(cleaned.to_string());
            }
        }
        Language::Cpp => {
            let re = Regex::new(r#"[<"]([^>"]+)[>"]"#).unwrap();
            if let Some(cap) = re.captures(trimmed) {
                out.push(cap[1].to_string());
            }
        }
        Language::Hcl | Language::Other => {}
    }
    out
}

/// Defensive silent-failure catch detector:
/// Ignores catches with explanatory comments, logging/printing, re-raise/re-throw,
/// or meaningful recovery logic. Flags empty catch bodies or bare `except: pass`.
fn is_silent_failure_catch(catch_text: &str, lang: Language) -> bool {
    // Isolate ONLY the catch body so exception class names like `ValueError` never trigger false negatives
    let body = match lang {
        Language::Python => catch_text
            .lines()
            .skip(1)
            .collect::<Vec<_>>()
            .join("\n"),
        _ => {
            if let (Some(open), Some(close)) = (catch_text.find('{'), catch_text.rfind('}')) {
                if close > open {
                    catch_text[open + 1..close].to_string()
                } else {
                    return false;
                }
            } else {
                return false;
            }
        }
    };

    let lower = body.to_ascii_lowercase();

    // Explanatory comment inside catch body signals intentional suppression
    for comment_marker in ["#", "//", "/*"] {
        if let Some(pos) = lower.find(comment_marker) {
            let comment_tail = &lower[pos..];
            if comment_tail.contains("intentional")
                || comment_tail.contains("ignore")
                || comment_tail.contains("expected")
                || comment_tail.contains("noop")
                || comment_tail.contains("no-op")
                || comment_tail.contains("ok")
                || comment_tail.contains("fallback")
                || comment_tail.contains("safe")
            {
                return false;
            }
        }
    }

    // Logging, rethrowing, or reporting inside catch body is NOT a silent failure
    for active in [
        "log", "warn", "error", "print", "trace", "debug", "raise", "throw", "panic", "metric",
        "sentry", "span", "return ",
    ] {
        if lower.contains(active) {
            return false;
        }
    }

    match lang {
        Language::Python => {
            let body_lines: Vec<&str> = body
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with('#'))
                .collect();
            body_lines.is_empty()
                || body_lines
                    .iter()
                    .all(|&l| l == "pass" || l == "..." || l == "continue")
        }
        _ => {
            let non_empty: Vec<&str> = body
                .lines()
                .map(|l| l.trim())
                .filter(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("/*"))
                .collect();
            non_empty.is_empty()
        }
    }
}

fn extract_symbols_and_refs(
    source: &str,
    lang: Language,
    functions: &[FunctionMetric],
    exports: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let lines: Vec<&str> = source.lines().collect();
    let mut defined = Vec::new();

    for f in functions {
        if f.name == "<anonymous>"
            || is_entry_or_lifecycle_name(&f.name)
            || exports.contains(&f.name)
        {
            continue;
        }
        let line_idx = f.start_line.saturating_sub(1);
        let def_line = lines.get(line_idx).copied().unwrap_or("");
        let prev_line = if line_idx > 0 {
            lines.get(line_idx - 1).copied().unwrap_or("")
        } else {
            ""
        };
        if is_di_or_public_exported(def_line, prev_line, lang) {
            continue;
        }
        defined.push(f.name.clone());
    }

    let ident_re = ident_regex();
    let mut refs = Vec::new();
    for m in ident_re.find_iter(source) {
        refs.push(m.as_str().to_string());
    }
    (defined, refs)
}

fn is_entry_or_lifecycle_name(name: &str) -> bool {
    matches!(
        name,
        "main" | "init" | "new" | "default" | "setup" | "teardown" | "constructor" | "run"
    ) || name.starts_with("test_")
        || name.starts_with("Test")
        || (name.starts_with("__") && name.ends_with("__"))
}

fn is_di_or_public_exported(def_line: &str, prev_line: &str, lang: Language) -> bool {
    let prev = prev_line.trim();
    let cur = def_line.trim();
    // Decorators / annotations / attributes (FastAPI, Flask, Spring, Angular, pytest, Axum, etc.)
    if prev.starts_with('@') || prev.starts_with("#[") {
        return true;
    }
    match lang {
        Language::TypeScript | Language::JavaScript => cur.starts_with("export "),
        Language::Rust => cur.starts_with("pub ") || cur.starts_with("pub("),
        Language::Java | Language::Kotlin => cur.contains("public ") || cur.contains("@Override"),
        Language::Go => {
            // Exported Go functions start with an uppercase letter
            cur.strip_prefix("func ")
                .and_then(|s| s.chars().next())
                .map(|c| c.is_ascii_uppercase())
                .unwrap_or(false)
        }
        _ => false,
    }
}

fn ident_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]{1,}\b").unwrap())
}

fn count_satd(source: &str) -> usize {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)(?:#|//|/\*).*?\b(TODO|FIXME|HACK|XXX|WORKAROUND|TECHDEBT)\b").unwrap()
    });
    source.lines().filter(|l| re.is_match(l)).count()
}

fn comment_has_satd(comment_text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)\b(TODO|FIXME|HACK|XXX|WORKAROUND|TECHDEBT)\b").unwrap()
    });
    re.is_match(comment_text)
}

fn comment_has_type_suppression(comment_text: &str, lang: Language) -> bool {
    static PY_RE: OnceLock<Regex> = OnceLock::new();
    static TS_RE: OnceLock<Regex> = OnceLock::new();
    match lang {
        Language::Python => PY_RE
            .get_or_init(|| Regex::new(r"(?i)\btype:\s*ignore\b|\bpyright:\s*ignore\b").unwrap())
            .is_match(comment_text),
        Language::TypeScript => TS_RE
            .get_or_init(|| Regex::new(r"@ts-ignore\b|@ts-expect-error\b|@ts-nocheck\b").unwrap())
            .is_match(comment_text),
        _ => false,
    }
}

fn count_python_cast_any(source: &str) -> usize {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\bcast\s*\(\s*Any\b").unwrap());
    re.find_iter(source).count()
}

fn is_exempt_stub_candidate(
    node: tree_sitter::Node<'_>,
    lang: Language,
    bytes: &[u8],
) -> bool {
    match lang {
        Language::Python => {
            // Exempt @abstractmethod / @overload methods and conditional runtime capability guards
            let mut cur = node.parent();
            while let Some(p) = cur {
                if p.kind() == "decorated_definition" {
                    let txt = p.utf8_text(bytes).unwrap_or("");
                    if txt.contains("@abstractmethod") || txt.contains("@overload") {
                        return true;
                    }
                }
                if p.kind() == "if_statement" {
                    return true;
                }
                cur = p.parent();
            }
            false
        }
        Language::Java => {
            // Exempt @Override immutable collection UnsupportedOperationException stubs
            let mut cur = node.parent();
            while let Some(p) = cur {
                if p.kind() == "method_declaration" {
                    let txt = p.utf8_text(bytes).unwrap_or("");
                    if txt.contains("@Override") && txt.contains("UnsupportedOperationException") {
                        return true;
                    }
                }
                cur = p.parent();
            }
            false
        }
        _ => false,
    }
}

fn is_silent_failure_node(node: tree_sitter::Node<'_>, node_text: &str, lang: Language) -> bool {
    match lang {
        Language::Rust => {
            // Only flag catch-all `Err(_) => {}` or `Err(_e) => ()` without explanatory comment
            let Some(arrow) = node_text.find("=>") else {
                return false;
            };
            let pat = node_text[..arrow].trim();
            let val = node_text[arrow + 2..].trim().trim_end_matches(',').trim();
            let is_err_pat = pat.starts_with("Err(_") || pat == "Err(_)";
            if !is_err_pat {
                return false;
            }
            if val == "()" || val == "{}" {
                return true;
            }
            if val.starts_with('{') && val.ends_with('}') {
                let inner = val[1..val.len() - 1].trim();
                return inner.is_empty();
            }
            false
        }
        Language::Go => {
            // Flag `_ = someCall(...)` when discarding an error-looking call without explanatory comment
            let trimmed = node_text.trim();
            if trimmed.contains("//") || trimmed.contains("/*") {
                return false;
            }
            // Ignore `for _, v := range ...`
            if node.parent().is_some_and(|p| p.kind() == "range_clause") {
                return false;
            }
            // Only flag single `_ = fn(...)` (not `_, ok := map[k]`)
            let Some(eq_idx) = trimmed.find('=') else {
                return false;
            };
            let lhs = trimmed[..eq_idx].trim().trim_end_matches(':').trim();
            let rhs = trimmed[eq_idx + 1..].trim();
            lhs == "_"
                && rhs.contains('(')
                && !rhs.starts_with("fmt.")
                && !rhs.starts_with("io.Copy")
        }
        _ => is_silent_failure_catch(node_text, lang),
    }
}

fn rust_cfg_test_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"cfg\s*\([^)]*\btest\b").unwrap())
}

fn rust_test_attr_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?:^|[:\[\s,])(?:test|bench|rstest|proptest|tokio::test|async_std::test)\b")
            .unwrap()
    })
}

fn is_rust_test_context(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let mut root = node;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        if child.kind() == "inner_attribute_item" {
            let txt = child.utf8_text(bytes).unwrap_or("");
            if rust_cfg_test_re().is_match(txt) {
                return true;
            }
        } else if child.is_named() && !matches!(child.kind(), "line_comment" | "block_comment") {
            break;
        }
    }

    let check_prev_attrs = |target: tree_sitter::Node<'_>| -> bool {
        let mut prev = target.prev_named_sibling();
        while let Some(p) = prev {
            match p.kind() {
                "attribute_item" => {
                    let txt = p.utf8_text(bytes).unwrap_or("");
                    if rust_cfg_test_re().is_match(txt) || rust_test_attr_re().is_match(txt) {
                        return true;
                    }
                }
                "line_comment" | "block_comment" => {}
                _ => break,
            }
            prev = p.prev_named_sibling();
        }
        false
    };

    if check_prev_attrs(node) {
        return true;
    }

    let mut parent = node.parent();
    while let Some(p) = parent {
        if matches!(p.kind(), "mod_item" | "impl_item" | "function_item") {
            if check_prev_attrs(p) {
                return true;
            }
            if let Some(body) = p.child_by_field_name("body") {
                let mut bc = body.walk();
                for child in body.children(&mut bc) {
                    if child.kind() == "inner_attribute_item" {
                        let txt = child.utf8_text(bytes).unwrap_or("");
                        if rust_cfg_test_re().is_match(txt) {
                            return true;
                        }
                    } else if child.is_named()
                        && !matches!(child.kind(), "line_comment" | "block_comment")
                    {
                        break;
                    }
                }
            }
        }
        parent = p.parent();
    }
    false
}

/// Cross-language inline test context check (works across all 9 languages).
pub fn is_inline_test_context(
    node: tree_sitter::Node<'_>,
    lang: Language,
    bytes: &[u8],
) -> bool {
    match lang {
        Language::Rust => is_rust_test_context(node, bytes),
        Language::Python => {
            let mut cur = Some(node);
            while let Some(n) = cur {
                match n.kind() {
                    "function_definition" => {
                        let name = extract_function_name(n, bytes);
                        if name.starts_with("test_") {
                            return true;
                        }
                    }
                    "class_definition" => {
                        let name = extract_function_name(n, bytes);
                        if name.starts_with("Test") {
                            return true;
                        }
                    }
                    "decorated_definition" => {
                        let txt = n.utf8_text(bytes).unwrap_or("");
                        if txt.contains("@pytest.") || txt.contains("@unittest.") {
                            return true;
                        }
                    }
                    _ => {}
                }
                cur = n.parent();
            }
            false
        }
        Language::TypeScript | Language::JavaScript => {
            let mut cur = Some(node);
            while let Some(n) = cur {
                if n.kind() == "call_expression" {
                    if let Some(func) = n.child_by_field_name("function") {
                        let fn_txt = func.utf8_text(bytes).unwrap_or("").trim();
                        if matches!(
                            fn_txt,
                            "describe"
                                | "it"
                                | "test"
                                | "suite"
                                | "beforeEach"
                                | "afterEach"
                                | "beforeAll"
                                | "afterAll"
                                | "describe.only"
                                | "describe.skip"
                                | "it.only"
                                | "it.skip"
                                | "test.only"
                                | "test.skip"
                        ) {
                            return true;
                        }
                    }
                } else if n.kind() == "if_statement" {
                    if let Some(cond) = n.child_by_field_name("condition") {
                        let cond_txt = cond.utf8_text(bytes).unwrap_or("");
                        if cond_txt.contains("import.meta.vitest") {
                            return true;
                        }
                    }
                }
                cur = n.parent();
            }
            false
        }
        Language::Java | Language::Kotlin => {
            let mut cur = Some(node);
            while let Some(n) = cur {
                if matches!(
                    n.kind(),
                    "method_declaration" | "class_declaration" | "function_declaration"
                ) {
                    let txt = n.utf8_text(bytes).unwrap_or("");
                    // Inspect ONLY the declaration header/annotations before `{` (never the body!)
                    let header = txt.split('{').next().unwrap_or("");
                    if header.contains("@Test")
                        || header.contains("@ParameterizedTest")
                        || header.contains("@RepeatedTest")
                        || header.contains("@BeforeEach")
                        || header.contains("@AfterEach")
                        || header.contains("@BeforeAll")
                        || header.contains("@AfterAll")
                    {
                        return true;
                    }
                }
                cur = n.parent();
            }
            false
        }
        Language::Go => {
            let mut cur = Some(node);
            while let Some(n) = cur {
                if n.kind() == "function_declaration" {
                    let name = extract_function_name(n, bytes);
                    if name.starts_with("Test")
                        || name.starts_with("Benchmark")
                        || name.starts_with("Fuzz")
                        || name.starts_with("Example")
                    {
                        return true;
                    }
                }
                cur = n.parent();
            }
            false
        }
        Language::Cpp => {
            let mut cur = Some(node);
            while let Some(n) = cur {
                if n.kind() == "function_definition" {
                    let txt = n.utf8_text(bytes).unwrap_or("");
                    let head = txt.lines().next().unwrap_or("").trim();
                    if head.starts_with("TEST(")
                        || head.starts_with("TEST_F(")
                        || head.starts_with("TEST_P(")
                        || head.starts_with("TYPED_TEST(")
                        || head.starts_with("TEST_CASE(")
                        || head.starts_with("SCENARIO(")
                        || head.starts_with("BOOST_AUTO_TEST_CASE(")
                    {
                        return true;
                    }
                }
                cur = n.parent();
            }
            false
        }
        Language::Hcl | Language::Other => false,
    }
}

/// Walks the AST top-down and collects minimal non-overlapping byte spans of inline test blocks
/// (e.g. Rust `#[cfg(test)] mod tests { ... }`, TS `if (import.meta.vitest) { ... }`, Java `@Test`,
/// Python `def test_*`, Go `func Test*`, C++ `TEST(...)`) so SLOC and M3 clone extraction skip them.
fn collect_inline_test_spans(
    root: tree_sitter::Node<'_>,
    lang: Language,
    bytes: &[u8],
) -> Vec<(usize, usize)> {
    let mut spans = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        let is_candidate = match lang {
            Language::Rust => matches!(node.kind(), "mod_item" | "function_item" | "impl_item"),
            Language::Python => {
                matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "decorated_definition"
                )
            }
            Language::TypeScript | Language::JavaScript => {
                matches!(node.kind(), "call_expression" | "if_statement")
            }
            Language::Java | Language::Kotlin => matches!(
                node.kind(),
                "method_declaration" | "class_declaration" | "function_declaration"
            ),
            Language::Go => node.kind() == "function_declaration",
            Language::Cpp => node.kind() == "function_definition",
            _ => false,
        };
        if is_candidate && is_inline_test_context(node, lang, bytes) {
            spans.push((node.start_byte(), node.end_byte()));
            continue;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if child.is_named() {
                stack.push(child);
            }
        }
    }
    spans.sort_by_key(|&(s, _)| s);
    // Merge overlapping spans
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in spans {
        if let Some(last) = merged.last_mut() {
            if s <= last.1 {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    merged
}

/// Replaces bytes inside `spans` with spaces while preserving `\n` so line numbers remain exact!
fn mask_byte_spans_with_newlines(source: &str, spans: &[(usize, usize)]) -> String {
    if spans.is_empty() {
        return source.to_string();
    }
    let mut out = String::with_capacity(source.len());
    let mut pos = 0usize;
    for &(s, e) in spans {
        let s = s.min(source.len());
        let e = e.min(source.len());
        if s > pos {
            out.push_str(&source[pos..s]);
        }
        if e > s {
            for ch in source[s..e].chars() {
                if ch == '\n' {
                    out.push('\n');
                }
            }
        }
        pos = pos.max(e);
    }
    if pos < source.len() {
        out.push_str(&source[pos..]);
    }
    out
}

fn count_agents_and_evals(source: &str, is_test: bool) -> (usize, usize) {
    static AGENT_DEF_RE: OnceLock<Regex> = OnceLock::new();
    static AGENT_EVAL_RE: OnceLock<Regex> = OnceLock::new();
    let def_re = AGENT_DEF_RE.get_or_init(|| {
        Regex::new(r"\b(?:Llm|Sequential|Parallel|Loop|Custom|Root|Base)?Agent\s*\(").unwrap()
    });
    let eval_re = AGENT_EVAL_RE.get_or_init(|| {
        Regex::new(r"(?i)\b(?:AgentEvaluator|evalset|evaluate_agent|test_.*agent|eval_.*agent)\b")
            .unwrap()
    });

    let defs = if is_test {
        0
    } else {
        def_re.find_iter(source).count()
    };
    let evals = eval_re.find_iter(source).count();
    (defs, evals)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_function_branches_attributed_only_to_innermost() {
        let py = r#"
def outer(x):
    def inner(y):
        if y > 0:
            if y > 10:
                return y
        return 0
    if x > 0:
        return inner(x)
    return -1
"#;
        let a = analyze_source("src/nested.py", Language::Python, false, py);
        assert_eq!(a.functions.len(), 2);
        let outer = a.functions.iter().find(|f| f.name == "outer").unwrap();
        let inner = a.functions.iter().find(|f| f.name == "inner").unwrap();
        // Outer has only 1 `if` -> mccabe = 2, ccog = 1 (not contaminated by inner's 2 ifs!)
        assert_eq!(outer.mccabe, 2);
        assert_eq!(outer.ccog, 1);
        // Inner has 2 nested `if`s -> mccabe = 3, ccog = 1 + (1 + 1) = 3
        assert_eq!(inner.mccabe, 3);
        assert_eq!(inner.ccog, 3);
    }

    #[test]
    fn silent_failure_defensive_filter_respects_comments_and_logging() {
        let py = r#"
def f():
    try:
        work()
    except ValueError:
        pass
    try:
        work()
    except KeyError:
        # intentional fallback when cache key absent
        pass
    try:
        work()
    except RuntimeError as e:
        logger.error("boom %s", e)
"#;
        let a = analyze_source("src/err.py", Language::Python, false, py);
        assert_eq!(a.silent_failures, 1);
    }

    #[test]
    fn excludes_inline_test_blocks_across_languages_while_counting_assertions() {
        // 1. Rust #[cfg(test)] mod tests
        let rs = r#"
pub fn add(a: i32, b: i32) -> i32 {
    a + b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn huge_inline_test_helper() {
        if true {
            assert_eq!(add(1, 2), 3);
            assert_ne!(add(1, 2), 4);
        }
    }
}
"#;
        let a_rs = analyze_source("src/lib.rs", Language::Rust, false, rs);
        assert_eq!(a_rs.functions.len(), 1);
        assert_eq!(a_rs.functions[0].name, "add");
        assert!(a_rs.inline_test_sloc > 0);
        assert_eq!(a_rs.assertions, 2);

        // 2. Python inline test function inside module
        let py = r#"
def prod_fn(x):
    return x + 1

def test_prod_fn():
    assert prod_fn(1) == 2
"#;
        let a_py = analyze_source("src/mod.py", Language::Python, false, py);
        assert_eq!(a_py.functions.len(), 1);
        assert_eq!(a_py.functions[0].name, "prod_fn");
        assert_eq!(a_py.assertions, 1);

        // 3. TypeScript inline Vitest block
        let ts = r#"
export function sum(a: number, b: number): number {
  return a + b;
}

if (import.meta.vitest) {
  test('adds', () => {
    expect(sum(1, 2)).toBe(3);
  });
}
"#;
        let a_ts = analyze_source("src/math.ts", Language::TypeScript, false, ts);
        assert_eq!(a_ts.functions.len(), 1);
        assert_eq!(a_ts.functions[0].name, "sum");
        assert_eq!(a_ts.assertions, 1);

        // 4. Java @Test method
        let java = r#"
class Calc {
    int prod(int x) { return x * 2; }
    @Test
    void checksProd() { assertEquals(4, prod(2)); }
}
"#;
        let a_java = analyze_source("src/Calc.java", Language::Java, false, java);
        assert_eq!(a_java.functions.len(), 1);
        assert_eq!(a_java.functions[0].name, "prod");
        assert_eq!(a_java.assertions, 1);

        // 5. Go Test* function
        let go_src = r#"
package calc
func Prod(x int) int { return x * 2 }
func TestProd(t *testing.T) { t.Errorf("boom") }
"#;
        let a_go = analyze_source("calc.go", Language::Go, false, go_src);
        assert_eq!(a_go.functions.len(), 1);
        assert_eq!(a_go.functions[0].name, "Prod");
        assert_eq!(a_go.assertions, 1);
    }
}
