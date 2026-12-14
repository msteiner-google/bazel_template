use crate::ast_hygiene::{is_di_or_public_exported, is_entry_or_lifecycle_name};
use crate::ast_types::{AstAggregateMetrics, FileAnalysis, FunctionMetric};
use crate::discovery::Language;
use regex::Regex;
use std::collections::{BTreeSet, HashMap};
use std::sync::OnceLock;

pub(crate) struct RawFn {
    pub name: String,
    pub start_byte: usize,
    pub end_byte: usize,
    pub start_line: usize,
    pub end_line: usize,
    pub sloc: usize,
}

pub(crate) struct RawSpan {
    pub start_byte: usize,
    pub end_byte: usize,
}

pub(crate) fn build_function_metrics(
    raw_fns: &[RawFn],
    raw_branches: &[RawSpan],
    raw_nestings: &[RawSpan],
    raw_bool_ops: &[RawSpan],
) -> Vec<FunctionMetric> {
    let branches_by_fn = bucket_spans_by_fn(raw_fns, raw_branches);
    let nestings_by_fn = bucket_spans_by_fn(raw_fns, raw_nestings);
    let bool_ops_by_fn = count_bool_ops_by_fn(raw_fns, raw_bool_ops);

    raw_fns
        .iter()
        .enumerate()
        .map(|(i, f)| {
            let mccabe = 1 + branches_by_fn[i].len() + bool_ops_by_fn[i];
            let ccog = compute_ccog(&branches_by_fn[i], &nestings_by_fn[i], bool_ops_by_fn[i]);
            FunctionMetric {
                name: f.name.clone(),
                start_line: f.start_line,
                end_line: f.end_line,
                sloc: f.sloc,
                mccabe,
                ccog,
            }
        })
        .collect()
}

fn find_innermost_fn(raw_fns: &[RawFn], span: &RawSpan) -> Option<usize> {
    raw_fns
        .iter()
        .enumerate()
        .filter(|(_, f)| f.start_byte <= span.start_byte && span.end_byte <= f.end_byte)
        .min_by_key(|(_, f)| f.end_byte - f.start_byte)
        .map(|(i, _)| i)
}

fn bucket_spans_by_fn<'a>(raw_fns: &[RawFn], spans: &'a [RawSpan]) -> Vec<Vec<&'a RawSpan>> {
    let mut by_fn: Vec<Vec<&'a RawSpan>> = vec![Vec::new(); raw_fns.len()];
    for sp in spans {
        if let Some(idx) = find_innermost_fn(raw_fns, sp) {
            by_fn[idx].push(sp);
        }
    }
    by_fn
}

fn count_bool_ops_by_fn(raw_fns: &[RawFn], bool_ops: &[RawSpan]) -> Vec<usize> {
    let mut counts = vec![0usize; raw_fns.len()];
    for bo in bool_ops {
        if let Some(idx) = find_innermost_fn(raw_fns, bo) {
            counts[idx] += 1;
        }
    }
    counts
}

fn compute_ccog(branches: &[&RawSpan], nestings: &[&RawSpan], bool_ops: usize) -> usize {
    // Campbell (2018): each branch adds 1 + count of strictly enclosing @nesting nodes in the same function;
    // boolean operator sequences add +1 with zero nesting penalty.
    let branch_cost: usize = branches
        .iter()
        .map(|b| {
            let depth = nestings
                .iter()
                .filter(|n| n.start_byte < b.start_byte && b.end_byte <= n.end_byte)
                .count();
            1 + depth
        })
        .sum();
    bool_ops + branch_cost
}

pub(crate) fn extract_symbols_and_refs(
    source: &str,
    lang: Language,
    functions: &[FunctionMetric],
    exports: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    let lines: Vec<&str> = source.lines().collect();
    let defined = functions
        .iter()
        .filter(|f| is_internal_defined_symbol(f, &lines, lang, exports))
        .map(|f| f.name.clone())
        .collect();
    let refs = ident_regex()
        .find_iter(source)
        .map(|m| m.as_str().to_string())
        .collect();
    (defined, refs)
}

fn is_internal_defined_symbol(
    f: &FunctionMetric,
    lines: &[&str],
    lang: Language,
    exports: &BTreeSet<String>,
) -> bool {
    if f.name == "<anonymous>" || is_entry_or_lifecycle_name(&f.name) || exports.contains(&f.name) {
        return false;
    }
    let line_idx = f.start_line.saturating_sub(1);
    let def_line = lines.get(line_idx).copied().unwrap_or("");
    let prev_line = line_idx
        .checked_sub(1)
        .and_then(|i| lines.get(i).copied())
        .unwrap_or("");
    !is_di_or_public_exported(def_line, prev_line, lang)
}

fn ident_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z_][A-Za-z0-9_]{1,}\b").unwrap())
}

/// Computes aggregate M1, M2, M4, M10, M12, M13 metrics from all `FileAnalysis` entries.
/// Declarative `Language::Hcl` files are excluded from M1/M2 function denominators and M13 runtime hygiene!
pub fn aggregate_ast_metrics(analyses: &[FileAnalysis]) -> AstAggregateMetrics {
    let total_sloc: usize = analyses.iter().map(|a| a.sloc).sum();
    let global_refs = build_global_ref_counts(analyses);
    let mut acc = AggregateAcc::default();
    for a in analyses {
        acc.add_file(a, &global_refs);
    }
    acc.into_metrics(total_sloc)
}

fn build_global_ref_counts(analyses: &[FileAnalysis]) -> HashMap<&str, usize> {
    let mut counts = HashMap::new();
    for a in analyses {
        for r in &a.referenced_identifiers {
            *counts.entry(r.as_str()).or_insert(0) += 1;
        }
    }
    counts
}

#[derive(Default)]
struct AggregateAcc {
    imp_fn_sloc: usize,
    ccog_high_sloc: usize,
    ccog_very_high_sloc: usize,
    unit_size_high_sloc: usize,
    mccabe_high_sloc: usize,
    high_ccog_fn_count: usize,
    high_size_fn_count: usize,
    test_sloc: usize,
    test_assertions: usize,
    total_satd: usize,
    agent_stub_count: usize,
    total_agent_defs: usize,
    total_agent_evals: usize,
    has_py_or_ts: bool,
    py_ts_sloc: usize,
    total_type_suppressions: usize,
    total_silent_failures: usize,
    total_defined_symbols: usize,
    dead_defined_symbols: usize,
}

impl AggregateAcc {
    fn add_file(&mut self, file: &FileAnalysis, global_refs: &HashMap<&str, usize>) {
        self.total_satd += file.satd_count;
        self.agent_stub_count += file.agent_stub_count;
        self.total_agent_defs += file.agent_defs;
        self.total_agent_evals += file.agent_evals;
        if file.is_test {
            self.add_test_file(file);
            return;
        }
        self.add_prod_file(file, global_refs);
    }

    fn add_test_file(&mut self, file: &FileAnalysis) {
        if file.language.is_imperative() {
            self.test_sloc += file.sloc;
            self.test_assertions += file.assertions;
        }
    }

    fn add_prod_file(&mut self, file: &FileAnalysis, global_refs: &HashMap<&str, usize>) {
        if file.language.is_imperative() && (file.inline_test_sloc > 0 || file.assertions > 0) {
            self.test_sloc += file.inline_test_sloc;
            self.test_assertions += file.assertions;
        }
        if matches!(file.language, Language::Python | Language::TypeScript) {
            self.has_py_or_ts = true;
            self.py_ts_sloc += file.sloc;
            self.total_type_suppressions += file.type_suppressions;
        }
        if !file.language.is_imperative() {
            return;
        }
        self.total_silent_failures += file.silent_failures;
        self.add_function_metrics(&file.functions);
        self.add_defined_symbols(&file.defined_symbols, global_refs);
    }

    fn add_function_metrics(&mut self, functions: &[FunctionMetric]) {
        for f in functions {
            self.add_single_function(f);
        }
    }

    fn add_single_function(&mut self, f: &FunctionMetric) {
        let weight = f.sloc.max(1);
        self.imp_fn_sloc += weight;
        if f.ccog >= 15 {
            self.ccog_high_sloc += weight;
            self.high_ccog_fn_count += 1;
        }
        if f.ccog >= 25 {
            self.ccog_very_high_sloc += weight;
        }
        if f.sloc >= 60 {
            self.unit_size_high_sloc += weight;
            self.high_size_fn_count += 1;
        }
        if f.mccabe >= 15 {
            self.mccabe_high_sloc += weight;
        }
    }

    fn add_defined_symbols(&mut self, symbols: &[String], global_refs: &HashMap<&str, usize>) {
        self.total_defined_symbols += symbols.len();
        // Definition itself counts as 1 identifier occurrence in its own file; >= 2 means referenced!
        self.dead_defined_symbols += symbols
            .iter()
            .filter(|sym| global_refs.get(sym.as_str()).copied().unwrap_or(0) <= 1)
            .count();
    }

    fn into_metrics(self, total_sloc: usize) -> AstAggregateMetrics {
        AstAggregateMetrics {
            total_sloc,
            ccog_high_risk_pct: pct(self.ccog_high_sloc, self.imp_fn_sloc),
            ccog_very_high_pct: pct(self.ccog_very_high_sloc, self.imp_fn_sloc),
            unit_size_high_risk_pct: pct(self.unit_size_high_sloc, self.imp_fn_sloc),
            mccabe_high_risk_pct: pct(self.mccabe_high_sloc, self.imp_fn_sloc),
            dead_symbol_pct: pct(self.dead_defined_symbols, self.total_defined_symbols),
            assertion_density_100loc: per_n(self.test_assertions, self.test_sloc, 100.0),
            satd_per_kloc: per_n(self.total_satd, total_sloc, 1000.0),
            agent_stub_count: self.agent_stub_count as i64,
            agent_eval_coverage_pct: optional_eval_coverage(
                self.total_agent_evals,
                self.total_agent_defs,
            ),
            type_suppression_per_kloc: optional_type_suppression(
                self.has_py_or_ts,
                self.total_type_suppressions,
                self.py_ts_sloc,
            ),
            silent_failure_count: self.total_silent_failures as i64,
            high_ccog_fn_count: self.high_ccog_fn_count,
            high_size_fn_count: self.high_size_fn_count,
            total_satd: self.total_satd,
        }
    }
}

fn pct(num: usize, den: usize) -> f64 {
    if den == 0 {
        return 0.0;
    }
    ((num as f64 / den as f64) * 100.0).clamp(0.0, 100.0)
}

fn per_n(num: usize, den: usize, scale: f64) -> f64 {
    if den == 0 {
        return 0.0;
    }
    (num as f64 / den as f64) * scale
}

fn optional_eval_coverage(evals: usize, defs: usize) -> Option<f64> {
    (defs > 0).then(|| pct(evals.min(defs), defs))
}

fn optional_type_suppression(has_py_or_ts: bool, suppressions: usize, sloc: usize) -> Option<f64> {
    has_py_or_ts.then(|| per_n(suppressions, sloc, 1000.0))
}
