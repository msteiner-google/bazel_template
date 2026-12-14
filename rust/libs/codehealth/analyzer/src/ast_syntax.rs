use crate::discovery::Language;
use anyhow::{Context, Result, anyhow};
use tree_sitter::Query;

const QUERY_PYTHON: &str = include_str!("../queries/python.scm");
const QUERY_TYPESCRIPT: &str = include_str!("../queries/typescript.scm");
const QUERY_JAVASCRIPT: &str = include_str!("../queries/javascript.scm");
const QUERY_JAVA: &str = include_str!("../queries/java.scm");
const QUERY_KOTLIN: &str = include_str!("../queries/kotlin.scm");
const QUERY_GO: &str = include_str!("../queries/go.scm");
const QUERY_RUST: &str = include_str!("../queries/rust.scm");
const QUERY_CPP: &str = include_str!("../queries/cpp.scm");
const QUERY_HCL: &str = include_str!("../queries/hcl.scm");

const STATIC_GRAMMARS: &[(Language, fn() -> tree_sitter::Language)] = &[
    (Language::Python, || tree_sitter_python::LANGUAGE.into()),
    (Language::JavaScript, || {
        tree_sitter_javascript::LANGUAGE.into()
    }),
    (Language::Java, || tree_sitter_java::LANGUAGE.into()),
    (Language::Kotlin, || tree_sitter_kotlin_ng::LANGUAGE.into()),
    (Language::Go, || tree_sitter_go::LANGUAGE.into()),
    (Language::Rust, || tree_sitter_rust::LANGUAGE.into()),
    (Language::Cpp, || tree_sitter_cpp::LANGUAGE.into()),
    (Language::Hcl, || tree_sitter_hcl::LANGUAGE.into()),
];

const QUERY_TABLE: &[(Language, &str)] = &[
    (Language::Python, QUERY_PYTHON),
    (Language::TypeScript, QUERY_TYPESCRIPT),
    (Language::JavaScript, QUERY_JAVASCRIPT),
    (Language::Java, QUERY_JAVA),
    (Language::Kotlin, QUERY_KOTLIN),
    (Language::Go, QUERY_GO),
    (Language::Rust, QUERY_RUST),
    (Language::Cpp, QUERY_CPP),
    (Language::Hcl, QUERY_HCL),
];

/// Returns the `tree_sitter::Language` grammar for `lang` (distinguishing `.tsx` vs `.ts`).
pub fn language_for(lang: Language, rel_path: &str) -> Option<tree_sitter::Language> {
    if lang == Language::TypeScript {
        return Some(typescript_language_for(rel_path));
    }
    STATIC_GRAMMARS
        .iter()
        .find(|&&(l, _)| l == lang)
        .map(|&(_, build)| build())
}

fn typescript_language_for(rel_path: &str) -> tree_sitter::Language {
    if rel_path.to_ascii_lowercase().ends_with(".tsx") {
        tree_sitter_typescript::LANGUAGE_TSX.into()
    } else {
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into()
    }
}

/// Returns the embedded `.scm` query text for `lang`.
pub fn query_source_for(lang: Language) -> Option<&'static str> {
    QUERY_TABLE
        .iter()
        .find(|&&(l, _)| l == lang)
        .map(|&(_, src)| src)
}

/// Compiles the `.scm` query for `lang` against its pinned grammar.
pub fn compile_query(lang: Language, rel_path: &str) -> Result<Query> {
    let ts_lang = language_for(lang, rel_path)
        .ok_or_else(|| anyhow!("no tree-sitter grammar for {lang:?}"))?;
    let src =
        query_source_for(lang).ok_or_else(|| anyhow!("no query pack for {lang:?}"))?;
    Query::new(&ts_lang, src)
        .with_context(|| format!("failed to compile tree-sitter query for {lang:?}"))
}

pub(crate) fn extract_function_name(node: tree_sitter::Node<'_>, bytes: &[u8]) -> String {
    named_field_text(node, "name", bytes)
        .or_else(|| {
            node.child_by_field_name("declarator")
                .and_then(|decl| find_first_identifier(decl, bytes))
        })
        .or_else(|| first_direct_identifier(node, bytes))
        .unwrap_or_else(|| "<anonymous>".to_string())
}

fn named_field_text(node: tree_sitter::Node<'_>, field: &str, bytes: &[u8]) -> Option<String> {
    let child = node.child_by_field_name(field)?;
    let trimmed = child.utf8_text(bytes).ok()?.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn first_direct_identifier(node: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| {
            matches!(
                child.kind(),
                "identifier" | "simple_identifier" | "property_identifier" | "field_identifier"
            )
        })
        .find_map(|child| child.utf8_text(bytes).ok().map(|s| s.trim().to_string()))
}

fn find_first_identifier(node: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    if matches!(
        node.kind(),
        "identifier" | "field_identifier" | "qualified_identifier"
    ) {
        return node.utf8_text(bytes).ok().map(|s| s.trim().to_string());
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .find_map(|child| find_first_identifier(child, bytes))
}

pub(crate) fn count_sloc(source: &str, lang: Language) -> usize {
    let mut in_block_comment = false;
    source
        .lines()
        .filter(|line| is_code_line(line.trim(), lang, &mut in_block_comment))
        .count()
}

fn is_code_line(trimmed: &str, lang: Language, in_block_comment: &mut bool) -> bool {
    if trimmed.is_empty() {
        return false;
    }
    if *in_block_comment {
        *in_block_comment = !trimmed.contains("*/");
        return false;
    }
    if is_line_comment(trimmed, lang) {
        return false;
    }
    if trimmed.starts_with("/*") {
        *in_block_comment = !trimmed.contains("*/");
        return false;
    }
    true
}

fn is_line_comment(trimmed: &str, lang: Language) -> bool {
    trimmed.starts_with("//")
        || (matches!(lang, Language::Python | Language::Hcl) && trimmed.starts_with('#'))
}

/// Replaces bytes inside `spans` with spaces while preserving `\n` so line numbers remain exact!
pub(crate) fn mask_byte_spans_with_newlines(source: &str, spans: &[(usize, usize)]) -> String {
    if spans.is_empty() {
        return source.to_string();
    }
    let mut out = String::with_capacity(source.len());
    let mut pos = 0usize;
    for &(raw_s, raw_e) in spans {
        let s = raw_s.min(source.len());
        let e = raw_e.min(source.len());
        if s > pos {
            out.push_str(&source[pos..s]);
        }
        if e > s {
            push_preserved_newlines(&source[s..e], &mut out);
        }
        pos = pos.max(e);
    }
    if pos < source.len() {
        out.push_str(&source[pos..]);
    }
    out
}

fn push_preserved_newlines(slice: &str, out: &mut String) {
    let newlines = slice.bytes().filter(|&b| b == b'\n').count();
    out.extend(std::iter::repeat_n('\n', newlines));
}
