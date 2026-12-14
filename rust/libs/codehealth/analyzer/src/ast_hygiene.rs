use crate::discovery::Language;
use regex::Regex;
use std::sync::OnceLock;

const COMMENT_MARKERS: &[&str] = &["#", "//", "/*"];

const SUPPRESSION_COMMENT_WORDS: &[&str] = &[
    "intentional",
    "ignore",
    "expected",
    "noop",
    "no-op",
    "ok",
    "fallback",
    "safe",
];

const ACTIVE_CATCH_MARKERS: &[&str] = &[
    "log", "warn", "error", "print", "trace", "debug", "raise", "throw", "panic", "metric",
    "sentry", "span", "return ",
];

type ExportCheck = fn(&str) -> bool;

const EXPORT_CHECKS: &[(Language, ExportCheck)] = &[
    (Language::TypeScript, is_js_ts_exported_line),
    (Language::JavaScript, is_js_ts_exported_line),
    (Language::Rust, is_rust_pub_line),
    (Language::Java, is_jvm_public_line),
    (Language::Kotlin, is_jvm_public_line),
    (Language::Go, is_go_exported_func_line),
];

pub(crate) fn is_entry_or_lifecycle_name(name: &str) -> bool {
    matches!(
        name,
        "main" | "init" | "new" | "default" | "setup" | "teardown" | "constructor" | "run"
    ) || name.starts_with("test_")
        || name.starts_with("Test")
        || (name.starts_with("__") && name.ends_with("__"))
}

pub(crate) fn is_di_or_public_exported(def_line: &str, prev_line: &str, lang: Language) -> bool {
    let prev = prev_line.trim();
    if prev.starts_with('@') || prev.starts_with("#[") {
        return true;
    }
    let cur = def_line.trim();
    EXPORT_CHECKS
        .iter()
        .find(|&&(l, _)| l == lang)
        .is_some_and(|&(_, check)| check(cur))
}

fn is_js_ts_exported_line(cur: &str) -> bool {
    cur.starts_with("export ")
}

fn is_rust_pub_line(cur: &str) -> bool {
    cur.starts_with("pub ") || cur.starts_with("pub(")
}

fn is_jvm_public_line(cur: &str) -> bool {
    cur.contains("public ") || cur.contains("@Override")
}

fn is_go_exported_func_line(cur: &str) -> bool {
    cur.strip_prefix("func ")
        .and_then(|s| s.chars().next())
        .is_some_and(|c| c.is_ascii_uppercase())
}

pub(crate) fn count_satd(source: &str) -> usize {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)(?:#|//|/\*).*?\b(TODO|FIXME|HACK|XXX|WORKAROUND|TECHDEBT)\b").unwrap()
    });
    source.lines().filter(|l| re.is_match(l)).count()
}

pub(crate) fn comment_has_satd(comment_text: &str) -> bool {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| {
        Regex::new(r"(?i)\b(TODO|FIXME|HACK|XXX|WORKAROUND|TECHDEBT)\b").unwrap()
    });
    re.is_match(comment_text)
}

pub(crate) fn comment_has_type_suppression(comment_text: &str, lang: Language) -> bool {
    static PY_RE: OnceLock<Regex> = OnceLock::new();
    static TS_RE: OnceLock<Regex> = OnceLock::new();
    if lang == Language::Python {
        return PY_RE
            .get_or_init(|| Regex::new(r"(?i)\btype:\s*ignore\b|\bpyright:\s*ignore\b").unwrap())
            .is_match(comment_text);
    }
    if lang == Language::TypeScript {
        return TS_RE
            .get_or_init(|| Regex::new(r"@ts-ignore\b|@ts-expect-error\b|@ts-nocheck\b").unwrap())
            .is_match(comment_text);
    }
    false
}

pub(crate) fn count_python_cast_any(source: &str) -> usize {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"\bcast\s*\(\s*Any\b").unwrap());
    re.find_iter(source).count()
}

pub(crate) fn count_agents_and_evals(source: &str, is_test: bool) -> (usize, usize) {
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

pub(crate) fn is_exempt_stub_candidate(
    node: tree_sitter::Node<'_>,
    lang: Language,
    bytes: &[u8],
) -> bool {
    if lang == Language::Python {
        return has_matching_ancestor(node, |p| is_python_stub_exempt_ancestor(p, bytes));
    }
    if lang == Language::Java {
        return has_matching_ancestor(node, |p| is_java_override_unsupported(p, bytes));
    }
    false
}

fn has_matching_ancestor(
    node: tree_sitter::Node<'_>,
    predicate: impl Fn(tree_sitter::Node<'_>) -> bool,
) -> bool {
    let mut cur = node.parent();
    while let Some(p) = cur {
        if predicate(p) {
            return true;
        }
        cur = p.parent();
    }
    false
}

fn is_python_stub_exempt_ancestor(p: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if p.kind() == "if_statement" {
        return true;
    }
    if p.kind() != "decorated_definition" {
        return false;
    }
    let txt = p.utf8_text(bytes).unwrap_or("");
    txt.contains("@abstractmethod") || txt.contains("@overload")
}

fn is_java_override_unsupported(p: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if p.kind() != "method_declaration" {
        return false;
    }
    let txt = p.utf8_text(bytes).unwrap_or("");
    txt.contains("@Override") && txt.contains("UnsupportedOperationException")
}

pub(crate) fn is_silent_failure_node(
    node: tree_sitter::Node<'_>,
    node_text: &str,
    lang: Language,
) -> bool {
    if lang == Language::Rust {
        return is_rust_silent_err_arm(node_text);
    }
    if lang == Language::Go {
        return is_go_silent_discard(node, node_text);
    }
    is_silent_failure_catch(node_text, lang)
}

fn is_rust_silent_err_arm(node_text: &str) -> bool {
    let Some(arrow) = node_text.find("=>") else {
        return false;
    };
    let pat = node_text[..arrow].trim();
    if !pat.starts_with("Err(_") {
        return false;
    }
    let val = node_text[arrow + 2..].trim().trim_end_matches(',').trim();
    is_empty_rust_arm_body(val)
}

fn is_empty_rust_arm_body(val: &str) -> bool {
    if matches!(val, "()" | "{}") {
        return true;
    }
    val.strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .is_some_and(|inner| inner.trim().is_empty())
}

fn is_go_silent_discard(node: tree_sitter::Node<'_>, node_text: &str) -> bool {
    let trimmed = node_text.trim();
    if has_inline_comment(trimmed) || is_in_go_range_clause(node) {
        return false;
    }
    let Some(eq_idx) = trimmed.find('=') else {
        return false;
    };
    let lhs = trimmed[..eq_idx].trim().trim_end_matches(':').trim();
    let rhs = trimmed[eq_idx + 1..].trim();
    lhs == "_" && is_non_exempt_go_call(rhs)
}

fn has_inline_comment(text: &str) -> bool {
    text.contains("//") || text.contains("/*")
}

fn is_in_go_range_clause(node: tree_sitter::Node<'_>) -> bool {
    node.parent().is_some_and(|p| p.kind() == "range_clause")
}

fn is_non_exempt_go_call(rhs: &str) -> bool {
    rhs.contains('(') && !rhs.starts_with("fmt.") && !rhs.starts_with("io.Copy")
}

/// Defensive silent-failure catch detector:
/// Ignores catches with explanatory comments, logging/printing, re-raise/re-throw,
/// or meaningful recovery logic. Flags empty catch bodies or bare `except: pass`.
fn is_silent_failure_catch(catch_text: &str, lang: Language) -> bool {
    let Some(body) = extract_catch_body(catch_text, lang) else {
        return false;
    };
    let lower = body.to_ascii_lowercase();
    if has_explanatory_suppression_comment(&lower) || has_active_catch_handling(&lower) {
        return false;
    }
    is_empty_catch_body(&body, lang)
}

fn extract_catch_body(catch_text: &str, lang: Language) -> Option<String> {
    if lang == Language::Python {
        return Some(catch_text.lines().skip(1).collect::<Vec<_>>().join("\n"));
    }
    let open = catch_text.find('{')?;
    let close = catch_text.rfind('}')?;
    (close > open).then(|| catch_text[open + 1..close].to_string())
}

fn has_explanatory_suppression_comment(lower_body: &str) -> bool {
    COMMENT_MARKERS.iter().any(|marker| {
        lower_body.find(marker).is_some_and(|pos| {
            let tail = &lower_body[pos..];
            SUPPRESSION_COMMENT_WORDS.iter().any(|w| tail.contains(w))
        })
    })
}

fn has_active_catch_handling(lower_body: &str) -> bool {
    ACTIVE_CATCH_MARKERS.iter().any(|m| lower_body.contains(m))
}

fn is_empty_catch_body(body: &str, lang: Language) -> bool {
    if lang == Language::Python {
        return body
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .all(|l| matches!(l, "pass" | "..." | "continue"));
    }
    !body
        .lines()
        .map(str::trim)
        .any(|l| !l.is_empty() && !l.starts_with("//") && !l.starts_with("/*"))
}
