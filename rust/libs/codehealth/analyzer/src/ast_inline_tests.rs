use crate::ast_syntax::extract_function_name;
use crate::discovery::Language;
use regex::Regex;
use std::sync::OnceLock;

type InlineTestChecker = fn(tree_sitter::Node<'_>, &[u8]) -> bool;

const INLINE_TEST_CHECKERS: &[(Language, InlineTestChecker)] = &[
    (Language::Rust, is_rust_test_context),
    (Language::Python, is_python_test_context),
    (Language::TypeScript, is_js_ts_test_context),
    (Language::JavaScript, is_js_ts_test_context),
    (Language::Java, is_jvm_test_context),
    (Language::Kotlin, is_jvm_test_context),
    (Language::Go, is_go_test_context),
    (Language::Cpp, is_cpp_test_context),
];

const INLINE_TEST_CANDIDATE_KINDS: &[(Language, &[&str])] = &[
    (Language::Rust, &["mod_item", "function_item", "impl_item"]),
    (
        Language::Python,
        &[
            "function_definition",
            "class_definition",
            "decorated_definition",
        ],
    ),
    (Language::TypeScript, &["call_expression", "if_statement"]),
    (Language::JavaScript, &["call_expression", "if_statement"]),
    (
        Language::Java,
        &[
            "method_declaration",
            "class_declaration",
            "function_declaration",
        ],
    ),
    (
        Language::Kotlin,
        &[
            "method_declaration",
            "class_declaration",
            "function_declaration",
        ],
    ),
    (Language::Go, &["function_declaration"]),
    (Language::Cpp, &["function_definition"]),
];

const JS_TEST_CALL_NAMES: &[&str] = &[
    "describe",
    "it",
    "test",
    "suite",
    "beforeEach",
    "afterEach",
    "beforeAll",
    "afterAll",
    "describe.only",
    "describe.skip",
    "it.only",
    "it.skip",
    "test.only",
    "test.skip",
];

const JVM_TEST_ANNOTATIONS: &[&str] = &[
    "@Test",
    "@ParameterizedTest",
    "@RepeatedTest",
    "@BeforeEach",
    "@AfterEach",
    "@BeforeAll",
    "@AfterAll",
];

const GO_TEST_PREFIXES: &[&str] = &["Test", "Benchmark", "Fuzz", "Example"];

const CPP_TEST_PREFIXES: &[&str] = &[
    "TEST(",
    "TEST_F(",
    "TEST_P(",
    "TYPED_TEST(",
    "TEST_CASE(",
    "SCENARIO(",
    "BOOST_AUTO_TEST_CASE(",
];

/// Cross-language inline test context check (works across all 9 languages).
pub fn is_inline_test_context(
    node: tree_sitter::Node<'_>,
    lang: Language,
    bytes: &[u8],
) -> bool {
    INLINE_TEST_CHECKERS
        .iter()
        .find(|&&(l, _)| l == lang)
        .is_some_and(|&(_, check)| check(node, bytes))
}

/// Walks the AST top-down and collects minimal non-overlapping byte spans of inline test blocks
/// so SLOC and M3 clone extraction skip them.
pub(crate) fn collect_inline_test_spans(
    root: tree_sitter::Node<'_>,
    lang: Language,
    bytes: &[u8],
) -> Vec<(usize, usize)> {
    let kinds = candidate_kinds_for(lang);
    if kinds.is_empty() {
        return Vec::new();
    }
    let mut spans = Vec::new();
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if kinds.contains(&node.kind()) && is_inline_test_context(node, lang, bytes) {
            spans.push((node.start_byte(), node.end_byte()));
            continue;
        }
        push_named_children(node, &mut stack);
    }
    merge_spans(spans)
}

fn candidate_kinds_for(lang: Language) -> &'static [&'static str] {
    INLINE_TEST_CANDIDATE_KINDS
        .iter()
        .find(|&&(l, _)| l == lang)
        .map(|&(_, kinds)| kinds)
        .unwrap_or(&[])
}

fn push_named_children<'a>(node: tree_sitter::Node<'a>, stack: &mut Vec<tree_sitter::Node<'a>>) {
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        stack.push(child);
    }
}

fn merge_spans(mut spans: Vec<(usize, usize)>) -> Vec<(usize, usize)> {
    spans.sort_by_key(|&(s, _)| s);
    let mut merged: Vec<(usize, usize)> = Vec::new();
    for (s, e) in spans {
        if let Some(last) = merged.last_mut().filter(|last| s <= last.1) {
            last.1 = last.1.max(e);
        } else {
            merged.push((s, e));
        }
    }
    merged
}

fn has_matching_node_or_ancestor(
    node: tree_sitter::Node<'_>,
    predicate: impl Fn(tree_sitter::Node<'_>) -> bool,
) -> bool {
    let mut cur = Some(node);
    while let Some(n) = cur {
        if predicate(n) {
            return true;
        }
        cur = n.parent();
    }
    false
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
    if has_leading_cfg_test_inner_attr(find_root(node), bytes) {
        return true;
    }
    if has_preceding_rust_test_attr(node, bytes) {
        return true;
    }
    node.parent()
        .is_some_and(|p| has_matching_node_or_ancestor(p, |n| is_rust_test_container(n, bytes)))
}

fn find_root(mut node: tree_sitter::Node<'_>) -> tree_sitter::Node<'_> {
    while let Some(p) = node.parent() {
        node = p;
    }
    node
}

fn is_rust_comment_kind(kind: &str) -> bool {
    matches!(kind, "line_comment" | "block_comment")
}

fn is_cfg_test_attr(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    node.utf8_text(bytes)
        .is_ok_and(|txt| rust_cfg_test_re().is_match(txt))
}

fn is_rust_test_attr(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    node.utf8_text(bytes)
        .is_ok_and(|txt| rust_cfg_test_re().is_match(txt) || rust_test_attr_re().is_match(txt))
}

fn has_leading_cfg_test_inner_attr(container: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let mut cursor = container.walk();
    for child in container.children(&mut cursor) {
        if child.kind() == "inner_attribute_item" {
            if is_cfg_test_attr(child, bytes) {
                return true;
            }
            continue;
        }
        if child.is_named() && !is_rust_comment_kind(child.kind()) {
            break;
        }
    }
    false
}

fn has_preceding_rust_test_attr(target: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let mut prev = target.prev_named_sibling();
    while let Some(p) = prev {
        if p.kind() == "attribute_item" && is_rust_test_attr(p, bytes) {
            return true;
        }
        if p.kind() != "attribute_item" && !is_rust_comment_kind(p.kind()) {
            break;
        }
        prev = p.prev_named_sibling();
    }
    false
}

fn is_rust_test_container(p: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if !matches!(p.kind(), "mod_item" | "impl_item" | "function_item") {
        return false;
    }
    if has_preceding_rust_test_attr(p, bytes) {
        return true;
    }
    p.child_by_field_name("body")
        .is_some_and(|body| has_leading_cfg_test_inner_attr(body, bytes))
}

fn is_python_test_context(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    has_matching_node_or_ancestor(node, |n| is_python_test_node(n, bytes))
}

fn is_python_test_node(n: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if n.kind() == "function_definition" {
        return extract_function_name(n, bytes).starts_with("test_");
    }
    if n.kind() == "class_definition" {
        return extract_function_name(n, bytes).starts_with("Test");
    }
    if n.kind() == "decorated_definition" {
        let txt = n.utf8_text(bytes).unwrap_or("");
        return txt.contains("@pytest.") || txt.contains("@unittest.");
    }
    false
}

fn is_js_ts_test_context(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    has_matching_node_or_ancestor(node, |n| is_js_ts_test_node(n, bytes))
}

fn is_js_ts_test_node(n: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if n.kind() == "call_expression" {
        return n
            .child_by_field_name("function")
            .and_then(|f| f.utf8_text(bytes).ok())
            .is_some_and(|txt| JS_TEST_CALL_NAMES.contains(&txt.trim()));
    }
    if n.kind() == "if_statement" {
        return n
            .child_by_field_name("condition")
            .and_then(|c| c.utf8_text(bytes).ok())
            .is_some_and(|txt| txt.contains("import.meta.vitest"));
    }
    false
}

fn is_jvm_test_context(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    has_matching_node_or_ancestor(node, |n| is_jvm_test_node(n, bytes))
}

fn is_jvm_test_node(n: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if !matches!(
        n.kind(),
        "method_declaration" | "class_declaration" | "function_declaration"
    ) {
        return false;
    }
    let txt = n.utf8_text(bytes).unwrap_or("");
    let header = txt.split('{').next().unwrap_or("");
    JVM_TEST_ANNOTATIONS.iter().any(|ann| header.contains(ann))
}

fn is_go_test_context(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    has_matching_node_or_ancestor(node, |n| is_go_test_node(n, bytes))
}

fn is_go_test_node(n: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if n.kind() != "function_declaration" {
        return false;
    }
    let name = extract_function_name(n, bytes);
    GO_TEST_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn is_cpp_test_context(node: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    has_matching_node_or_ancestor(node, |n| is_cpp_test_node(n, bytes))
}

fn is_cpp_test_node(n: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    if n.kind() != "function_definition" {
        return false;
    }
    let txt = n.utf8_text(bytes).unwrap_or("");
    let head = txt.lines().next().unwrap_or("").trim();
    CPP_TEST_PREFIXES.iter().any(|p| head.starts_with(p))
}
