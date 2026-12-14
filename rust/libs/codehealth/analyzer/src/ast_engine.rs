use crate::ast_hygiene::{
    comment_has_satd, comment_has_type_suppression, count_agents_and_evals, count_python_cast_any,
    count_satd, is_exempt_stub_candidate, is_silent_failure_node,
};
use crate::ast_imports::parse_import_text;
use crate::ast_inline_tests::collect_inline_test_spans;
use crate::ast_metrics::{RawFn, RawSpan, build_function_metrics, extract_symbols_and_refs};
use crate::ast_syntax::{count_sloc, extract_function_name, mask_byte_spans_with_newlines};
use crate::cache;
use crate::clones::extract_statement_blocks;
use crate::discovery::{DiscoveredFile, Language};
use crate::sast::scan_secrets_in_text;
use rayon::prelude::*;
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use streaming_iterator::StreamingIterator;
use tree_sitter::{Parser, Query, QueryCursor, Tree};

pub use crate::ast_inline_tests::is_inline_test_context;
pub use crate::ast_metrics::aggregate_ast_metrics;
pub use crate::ast_syntax::{compile_query, language_for, query_source_for};
pub use crate::ast_types::{AstAggregateMetrics, FileAnalysis, FunctionMetric};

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
    let (agent_defs, agent_evals) = count_agents_and_evals(source, is_test);
    let mut analysis = FileAnalysis {
        path: rel_path.to_string(),
        language,
        is_test,
        sloc: total_file_sloc,
        agent_defs,
        agent_evals,
        secrets_count: scan_secrets_in_text(rel_path, source).len(),
        ..Default::default()
    };

    let Some((ts_lang, query)) = load_grammar_and_query(language, rel_path) else {
        populate_non_ast_fallback(&mut analysis, source);
        return analysis;
    };
    let Some(tree) = parse_source_tree(&ts_lang, source) else {
        return analysis;
    };

    populate_ast_analysis(&mut analysis, &query, tree.root_node(), source, total_file_sloc);
    analysis
}

fn load_grammar_and_query(
    language: Language,
    rel_path: &str,
) -> Option<(tree_sitter::Language, Query)> {
    let ts_lang = language_for(language, rel_path)?;
    let query = compile_query(language, rel_path).ok()?;
    Some((ts_lang, query))
}

fn populate_non_ast_fallback(analysis: &mut FileAnalysis, source: &str) {
    if !analysis.is_test {
        analysis.statement_blocks = extract_statement_blocks(source);
        analysis.satd_count = count_satd(source);
    }
}

fn parse_source_tree(ts_lang: &tree_sitter::Language, source: &str) -> Option<Tree> {
    let mut parser = Parser::new();
    parser.set_language(ts_lang).ok()?;
    parser.parse(source, None)
}

fn populate_ast_analysis(
    analysis: &mut FileAnalysis,
    query: &Query,
    root: tree_sitter::Node<'_>,
    source: &str,
    total_file_sloc: usize,
) {
    let bytes = source.as_bytes();
    let inline_test_spans =
        compute_inline_test_spans(root, analysis.language, analysis.is_test, bytes);
    let inline_test_sloc = count_spans_sloc(source, &inline_test_spans, analysis.language);
    let prod_source = (!analysis.is_test)
        .then(|| mask_byte_spans_with_newlines(source, &inline_test_spans));
    if let Some(ref ps) = prod_source {
        analysis.statement_blocks = extract_statement_blocks(ps);
    }

    let mut collector = collect_captures(query, root, analysis, bytes, &inline_test_spans);
    add_python_cast_suppressions(&mut collector, analysis.language, prod_source.as_deref());

    let functions = build_function_metrics(
        &collector.raw_fns,
        &collector.raw_branches,
        &collector.raw_nestings,
        &collector.raw_bool_ops,
    );
    let (defined_symbols, referenced_identifiers) =
        collect_symbols_if_imperative(source, analysis.language, &functions, &collector.exports);

    apply_collected_metrics(
        analysis,
        collector,
        functions,
        (defined_symbols, referenced_identifiers),
        (total_file_sloc, inline_test_sloc),
    );
}

fn compute_inline_test_spans(
    root: tree_sitter::Node<'_>,
    language: Language,
    is_test: bool,
    bytes: &[u8],
) -> Vec<(usize, usize)> {
    if is_test {
        Vec::new()
    } else {
        collect_inline_test_spans(root, language, bytes)
    }
}

fn count_spans_sloc(source: &str, spans: &[(usize, usize)], language: Language) -> usize {
    spans
        .iter()
        .map(|&(s, e)| count_sloc(source.get(s..e).unwrap_or(""), language))
        .sum()
}

fn add_python_cast_suppressions(
    collector: &mut CaptureCollector,
    language: Language,
    prod_source: Option<&str>,
) {
    if language == Language::Python {
        if let Some(ps) = prod_source {
            collector.type_suppressions += count_python_cast_any(ps);
        }
    }
}

fn collect_symbols_if_imperative(
    source: &str,
    language: Language,
    functions: &[FunctionMetric],
    exports: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    if language.is_imperative() {
        extract_symbols_and_refs(source, language, functions, exports)
    } else {
        (Vec::new(), Vec::new())
    }
}

fn apply_collected_metrics(
    analysis: &mut FileAnalysis,
    collector: CaptureCollector,
    functions: Vec<FunctionMetric>,
    symbols: (Vec<String>, Vec<String>),
    slocs: (usize, usize),
) {
    let (total_file_sloc, inline_test_sloc) = slocs;
    analysis.sloc = if analysis.is_test {
        total_file_sloc
    } else {
        total_file_sloc.saturating_sub(inline_test_sloc)
    };
    analysis.inline_test_sloc = inline_test_sloc;
    analysis.functions = functions;
    analysis.imports = collector.imports.into_iter().collect();
    analysis.defined_symbols = symbols.0;
    analysis.referenced_identifiers = symbols.1;
    analysis.assertions = collector.assertions;
    analysis.satd_count = collector.satd_count;
    analysis.agent_stub_count = collector.agent_stub_count;
    analysis.agent_defs += collector.agent_defs;
    analysis.type_suppressions = collector.type_suppressions;
    analysis.silent_failures = collector.silent_failures;
}

struct CaptureContext<'a> {
    language: Language,
    bytes: &'a [u8],
    node: tree_sitter::Node<'a>,
    span: (usize, usize),
    node_text: &'a str,
    node_in_test: bool,
}

type CaptureHandler = fn(&mut CaptureCollector, &CaptureContext<'_>);

const CAPTURE_HANDLERS: &[(&str, CaptureHandler)] = &[
    ("function", CaptureCollector::handle_function),
    ("branch", CaptureCollector::handle_branch),
    ("nesting", CaptureCollector::handle_nesting),
    ("boolean_op", CaptureCollector::handle_boolean_op),
    ("import", CaptureCollector::handle_import),
    ("export", CaptureCollector::handle_export),
    ("assertion", CaptureCollector::handle_assertion),
    ("stub", CaptureCollector::handle_stub),
    ("stub_candidate", CaptureCollector::handle_stub_candidate),
    ("silent_failure_candidate", CaptureCollector::handle_silent_failure),
    ("catch", CaptureCollector::handle_silent_failure),
    ("type_suppression", CaptureCollector::handle_type_suppression),
    ("comment", CaptureCollector::handle_comment),
    ("agent_tool_call", CaptureCollector::handle_agent_tool),
    ("agent_tool_impl", CaptureCollector::handle_agent_tool),
];

#[derive(Default)]
struct CaptureCollector {
    raw_fns: Vec<RawFn>,
    raw_branches: Vec<RawSpan>,
    raw_nestings: Vec<RawSpan>,
    raw_bool_ops: Vec<RawSpan>,
    imports: BTreeSet<String>,
    exports: BTreeSet<String>,
    assertions: usize,
    satd_count: usize,
    agent_stub_count: usize,
    agent_defs: usize,
    type_suppressions: usize,
    silent_failures: usize,
    seen_fn_spans: HashSet<(usize, usize)>,
    seen_branch_spans: HashSet<(usize, usize)>,
    seen_nesting_spans: HashSet<(usize, usize)>,
    seen_bool_spans: HashSet<(usize, usize)>,
    seen_assertion_spans: HashSet<(usize, usize)>,
    seen_stub_spans: HashSet<(usize, usize)>,
    seen_silent_spans: HashSet<(usize, usize)>,
    seen_type_supp_spans: HashSet<(usize, usize)>,
    seen_comment_spans: HashSet<(usize, usize)>,
    seen_agent_tool_spans: HashSet<(usize, usize)>,
}

fn collect_captures(
    query: &Query,
    root: tree_sitter::Node<'_>,
    analysis: &FileAnalysis,
    bytes: &[u8],
    inline_test_spans: &[(usize, usize)],
) -> CaptureCollector {
    let mut collector = CaptureCollector::default();
    let capture_names = query.capture_names();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, root, bytes);
    while let Some(m) = matches.next() {
        for cap in m.captures {
            let cap_name = capture_names[cap.index as usize];
            collector.dispatch(
                cap_name,
                cap.node,
                analysis.language,
                analysis.is_test,
                bytes,
                inline_test_spans,
            );
        }
    }
    collector
}

fn span_inside_any(span: (usize, usize), spans: &[(usize, usize)]) -> bool {
    spans.iter().any(|&(ts, te)| ts <= span.0 && span.1 <= te)
}

fn is_prod_imperative(ctx: &CaptureContext<'_>) -> bool {
    ctx.language.is_imperative() && !ctx.node_in_test
}

fn record_prod_span(
    ctx: &CaptureContext<'_>,
    seen: &mut HashSet<(usize, usize)>,
    out: &mut Vec<RawSpan>,
) {
    if is_prod_imperative(ctx) && seen.insert(ctx.span) {
        out.push(RawSpan {
            start_byte: ctx.span.0,
            end_byte: ctx.span.1,
        });
    }
}

impl CaptureCollector {
    fn dispatch(
        &mut self,
        cap_name: &str,
        node: tree_sitter::Node<'_>,
        language: Language,
        is_test: bool,
        bytes: &[u8],
        inline_test_spans: &[(usize, usize)],
    ) {
        let Some(&(_, handler)) = CAPTURE_HANDLERS.iter().find(|&&(k, _)| k == cap_name) else {
            return;
        };
        let span = (node.start_byte(), node.end_byte());
        let node_in_test = is_test
            || span_inside_any(span, inline_test_spans)
            || is_inline_test_context(node, language, bytes);
        let ctx = CaptureContext {
            language,
            bytes,
            node,
            span,
            node_text: node.utf8_text(bytes).unwrap_or(""),
            node_in_test,
        };
        handler(self, &ctx);
    }

    fn handle_function(&mut self, ctx: &CaptureContext<'_>) {
        if !is_prod_imperative(ctx) || !self.seen_fn_spans.insert(ctx.span) {
            return;
        }
        self.raw_fns.push(RawFn {
            name: extract_function_name(ctx.node, ctx.bytes),
            start_byte: ctx.span.0,
            end_byte: ctx.span.1,
            start_line: ctx.node.start_position().row + 1,
            end_line: ctx.node.end_position().row + 1,
            sloc: count_sloc(ctx.node_text, ctx.language),
        });
    }

    fn handle_branch(&mut self, ctx: &CaptureContext<'_>) {
        record_prod_span(ctx, &mut self.seen_branch_spans, &mut self.raw_branches);
    }

    fn handle_nesting(&mut self, ctx: &CaptureContext<'_>) {
        record_prod_span(ctx, &mut self.seen_nesting_spans, &mut self.raw_nestings);
    }

    fn handle_boolean_op(&mut self, ctx: &CaptureContext<'_>) {
        record_prod_span(ctx, &mut self.seen_bool_spans, &mut self.raw_bool_ops);
    }

    fn handle_import(&mut self, ctx: &CaptureContext<'_>) {
        if ctx.node_in_test {
            return;
        }
        self.imports
            .extend(parse_import_text(ctx.language, ctx.node_text));
    }

    fn handle_export(&mut self, ctx: &CaptureContext<'_>) {
        if ctx.node_in_test {
            return;
        }
        let sym = ctx.node_text.trim();
        if !sym.is_empty() {
            self.exports.insert(sym.to_string());
        }
    }

    fn handle_assertion(&mut self, ctx: &CaptureContext<'_>) {
        if ctx.node_in_test
            && ctx.language.is_imperative()
            && self.seen_assertion_spans.insert(ctx.span)
        {
            self.assertions += 1;
        }
    }

    fn handle_stub(&mut self, ctx: &CaptureContext<'_>) {
        if is_prod_imperative(ctx) && self.seen_stub_spans.insert(ctx.span) {
            self.agent_stub_count += 1;
        }
    }

    fn handle_stub_candidate(&mut self, ctx: &CaptureContext<'_>) {
        if is_prod_imperative(ctx)
            && self.seen_stub_spans.insert(ctx.span)
            && !is_exempt_stub_candidate(ctx.node, ctx.language, ctx.bytes)
        {
            self.agent_stub_count += 1;
        }
    }

    fn handle_silent_failure(&mut self, ctx: &CaptureContext<'_>) {
        if is_prod_imperative(ctx)
            && self.seen_silent_spans.insert(ctx.span)
            && is_silent_failure_node(ctx.node, ctx.node_text, ctx.language)
        {
            self.silent_failures += 1;
        }
    }

    fn handle_type_suppression(&mut self, ctx: &CaptureContext<'_>) {
        if !ctx.node_in_test
            && matches!(ctx.language, Language::Python | Language::TypeScript)
            && self.seen_type_supp_spans.insert(ctx.span)
        {
            self.type_suppressions += 1;
        }
    }

    fn handle_comment(&mut self, ctx: &CaptureContext<'_>) {
        if ctx.node_in_test || !self.seen_comment_spans.insert(ctx.span) {
            return;
        }
        if comment_has_satd(ctx.node_text) {
            self.satd_count += 1;
        }
        if matches!(ctx.language, Language::Python | Language::TypeScript)
            && comment_has_type_suppression(ctx.node_text, ctx.language)
        {
            self.type_suppressions += 1;
        }
    }

    fn handle_agent_tool(&mut self, ctx: &CaptureContext<'_>) {
        if !ctx.node_in_test && self.seen_agent_tool_spans.insert(ctx.span) {
            self.agent_defs += 1;
        }
    }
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

    #[test]
    fn ast_modules_are_acyclic_clone_free_and_below_complexity_thresholds() {
        let sources: &[(&str, &str)] = &[
            ("src/lib.rs", include_str!("lib.rs")),
            ("src/ast_types.rs", include_str!("ast_types.rs")),
            ("src/ast_syntax.rs", include_str!("ast_syntax.rs")),
            ("src/ast_imports.rs", include_str!("ast_imports.rs")),
            ("src/ast_hygiene.rs", include_str!("ast_hygiene.rs")),
            ("src/ast_inline_tests.rs", include_str!("ast_inline_tests.rs")),
            ("src/ast_metrics.rs", include_str!("ast_metrics.rs")),
            ("src/ast_engine.rs", include_str!("ast_engine.rs")),
            ("src/cache.rs", include_str!("cache.rs")),
            ("src/clones.rs", include_str!("clones.rs")),
        ];

        let analyses: Vec<FileAnalysis> = sources
            .iter()
            .map(|&(path, src)| analyze_source(path, Language::Rust, false, src))
            .collect();

        for a in &analyses {
            assert_eq!(a.agent_stub_count, 0, "stub found in {}", a.path);
            assert_eq!(a.silent_failures, 0, "silent failure found in {}", a.path);
            assert_eq!(a.satd_count, 0, "SATD found in {}", a.path);
            for f in &a.functions {
                assert!(
                    f.sloc <= 45,
                    "{}::{} SLOC={} > 45",
                    a.path,
                    f.name,
                    f.sloc
                );
                assert!(
                    f.ccog <= 12,
                    "{}::{} CCog={} > 12",
                    a.path,
                    f.name,
                    f.ccog
                );
                assert!(
                    f.mccabe <= 10,
                    "{}::{} McCabe={} > 10",
                    a.path,
                    f.name,
                    f.mccabe
                );
            }
        }

        let dsm = crate::dsm::compute_dsm(&analyses);
        assert_eq!(
            dsm.cyclic_component_count, 0,
            "unexpected M7 cycles: {:?}",
            dsm.cycles
        );

        let clones = crate::clones::compute_clones(&analyses);
        assert!(
            clones.pairs.is_empty(),
            "unexpected M3 clones: {:?}",
            clones.pairs
        );
    }
}
