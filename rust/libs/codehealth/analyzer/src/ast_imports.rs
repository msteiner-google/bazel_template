use crate::discovery::Language;
use regex::Regex;
use std::sync::OnceLock;

type ImportParser = fn(&str) -> Vec<String>;

const IMPORT_PARSERS: &[(Language, ImportParser)] = &[
    (Language::Python, parse_python_import),
    (Language::TypeScript, parse_js_ts_import),
    (Language::JavaScript, parse_js_ts_import),
    (Language::Go, parse_go_import),
    (Language::Java, parse_jvm_import),
    (Language::Kotlin, parse_jvm_import),
    (Language::Rust, parse_rust_import),
    (Language::Cpp, parse_cpp_import),
];

pub(crate) fn parse_import_text(lang: Language, raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    IMPORT_PARSERS
        .iter()
        .find(|&&(l, _)| l == lang)
        .map(|&(_, parser)| parser(trimmed))
        .unwrap_or_default()
}

fn parse_python_import(trimmed: &str) -> Vec<String> {
    if let Some(rest) = trimmed.strip_prefix("from ") {
        return parse_python_from_import(rest);
    }
    let Some(rest) = trimmed.strip_prefix("import ") else {
        return Vec::new();
    };
    rest.split(',')
        .map(|part| part.split(" as ").next().unwrap_or("").trim())
        .filter(|cleaned| !cleaned.is_empty())
        .map(str::to_string)
        .collect()
}

fn parse_python_from_import(rest: &str) -> Vec<String> {
    rest.split_once(" import")
        .map(|(mod_path, _)| mod_path.trim())
        .filter(|m| !m.is_empty())
        .map(|m| vec![m.to_string()])
        .unwrap_or_default()
}

fn parse_js_ts_import(trimmed: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"['"]([^'"]+)['"]"#).unwrap());
    capture_first_group(re, trimmed)
}

fn parse_go_import(trimmed: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#""([^"]+)""#).unwrap());
    capture_first_group(re, trimmed)
}

fn parse_cpp_import(trimmed: &str) -> Vec<String> {
    static RE: OnceLock<Regex> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"[<"]([^>"]+)[>"]"#).unwrap());
    capture_first_group(re, trimmed)
}

fn capture_first_group(re: &Regex, text: &str) -> Vec<String> {
    re.captures(text)
        .map(|cap| vec![cap[1].to_string()])
        .unwrap_or_default()
}

fn parse_jvm_import(trimmed: &str) -> Vec<String> {
    let cleaned = trimmed
        .trim_start_matches("import ")
        .trim_start_matches("static ")
        .trim_end_matches(';')
        .trim();
    non_empty_vec(cleaned)
}

fn parse_rust_import(trimmed: &str) -> Vec<String> {
    let cleaned = trimmed
        .trim_start_matches("pub ")
        .trim_start_matches("use ")
        .trim_end_matches(';')
        .trim();
    non_empty_vec(cleaned)
}

fn non_empty_vec(s: &str) -> Vec<String> {
    if s.is_empty() {
        Vec::new()
    } else {
        vec![s.to_string()]
    }
}
