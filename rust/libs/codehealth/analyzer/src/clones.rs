pub use crate::ast_types::StatementBlock;
use crate::ast_types::FileAnalysis;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

const COMMENT_PREFIXES: &[&str] = &["//", "#", "/*", "*"];

type BlockLoc<'a> = (&'a str, usize, usize, usize);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ClonePair {
    pub sloc: usize,
    pub file_a: String,
    pub start_a: usize,
    pub end_a: usize,
    pub file_b: String,
    pub start_b: usize,
    pub end_b: usize,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct CloneResult {
    pub clone_density_pct: f64,
    pub pairs: Vec<ClonePair>,
}

/// M3: Computes statement-block clone density percentage AND concrete duplicated block pairs
/// across non-test source files.
pub fn compute_clones(analyses: &[FileAnalysis]) -> CloneResult {
    let (total_sloc, occurrences) = collect_block_occurrences(analyses);
    if total_sloc == 0 {
        return CloneResult::default();
    }

    let (cloned_lines, mut pairs) = build_clone_pairs(&occurrences);
    pairs.sort_by(|a, b| {
        b.sloc
            .cmp(&a.sloc)
            .then_with(|| a.file_a.cmp(&b.file_a))
            .then_with(|| a.start_a.cmp(&b.start_a))
    });

    let clone_density_pct = ((cloned_lines as f64 / total_sloc as f64) * 100.0).clamp(0.0, 100.0);
    CloneResult {
        clone_density_pct,
        pairs,
    }
}

fn collect_block_occurrences<'a>(
    analyses: &'a [FileAnalysis],
) -> (usize, HashMap<String, Vec<BlockLoc<'a>>>) {
    let mut total_sloc = 0usize;
    let mut occurrences: HashMap<String, Vec<BlockLoc<'a>>> = HashMap::new();
    for file in analyses {
        if file.is_test || !file.language.is_supported_ast() {
            continue;
        }
        total_sloc += file.sloc;
        collect_file_blocks(file, &mut occurrences);
    }
    (total_sloc, occurrences)
}

fn collect_file_blocks<'a>(
    file: &'a FileAnalysis,
    occurrences: &mut HashMap<String, Vec<BlockLoc<'a>>>,
) {
    for block in &file.statement_blocks {
        let line_count = block.text.lines().count();
        if line_count < 5 {
            continue;
        }
        let hash = hash_block(&block.text);
        occurrences.entry(hash).or_default().push((
            file.path.as_str(),
            block.start_line,
            block.end_line,
            line_count,
        ));
    }
}

fn build_clone_pairs(occurrences: &HashMap<String, Vec<BlockLoc<'_>>>) -> (usize, Vec<ClonePair>) {
    let mut cloned_lines = 0usize;
    let mut pairs = Vec::new();
    for locs in occurrences.values() {
        if locs.len() >= 2 {
            cloned_lines += append_pairs_for_locs(locs, &mut pairs);
        }
    }
    (cloned_lines, pairs)
}

fn append_pairs_for_locs(locs: &[BlockLoc<'_>], pairs: &mut Vec<ClonePair>) -> usize {
    let anchor = locs[0];
    let sloc = anchor.3;
    for dup in locs.iter().skip(1) {
        pairs.push(ClonePair {
            sloc,
            file_a: anchor.0.to_string(),
            start_a: anchor.1,
            end_a: anchor.2,
            file_b: dup.0.to_string(),
            start_b: dup.1,
            end_b: dup.2,
        });
    }
    (locs.len() - 1) * sloc
}

/// Thin wrapper returning only M3 clone density %.
pub fn compute_clone_density_pct(analyses: &[FileAnalysis]) -> f64 {
    compute_clones(analyses).clone_density_pct
}

/// Extracts normalized multi-line statement blocks (>= 5 lines) with 1-indexed line spans.
pub fn extract_statement_blocks(source: &str) -> Vec<StatementBlock> {
    let mut blocks = Vec::new();
    let mut current: Vec<(usize, String)> = Vec::new();

    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || is_comment_line(trimmed) {
            flush_chunks(&mut current, &mut blocks);
            continue;
        }
        let normalized = trimmed.split_whitespace().collect::<Vec<_>>().join(" ");
        current.push((idx + 1, normalized));
    }

    flush_chunks(&mut current, &mut blocks);
    blocks
}

fn is_comment_line(trimmed: &str) -> bool {
    COMMENT_PREFIXES.iter().any(|p| trimmed.starts_with(p))
}

fn flush_chunks(current: &mut Vec<(usize, String)>, out: &mut Vec<StatementBlock>) {
    if current.len() >= 5 {
        push_chunks(current, out);
    }
    current.clear();
}

fn push_chunks(lines: &[(usize, String)], out: &mut Vec<StatementBlock>) {
    for chunk in lines.chunks(5) {
        if chunk.len() == 5 {
            let start_line = chunk.first().map(|(l, _)| *l).unwrap_or(1);
            let end_line = chunk.last().map(|(l, _)| *l).unwrap_or(start_line);
            let text = chunk
                .iter()
                .map(|(_, s)| s.as_str())
                .collect::<Vec<_>>()
                .join("\n");
            out.push(StatementBlock {
                text,
                start_line,
                end_line,
            });
        }
    }
}

fn hash_block(block: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(block.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::discovery::Language;

    #[test]
    fn detects_duplicated_statement_blocks_and_pairs() {
        let code = "a = 1\nb = 2\nc = a + b\nd = c * 2\nreturn d\n";
        let blocks = extract_statement_blocks(code);
        assert_eq!(blocks.len(), 1);
        assert_eq!(blocks[0].start_line, 1);
        assert_eq!(blocks[0].end_line, 5);

        let f1 = FileAnalysis {
            path: "a.py".into(),
            language: Language::Python,
            is_test: false,
            sloc: 10,
            statement_blocks: blocks.clone(),
            ..Default::default()
        };
        let f2 = FileAnalysis {
            path: "b.py".into(),
            language: Language::Python,
            is_test: false,
            sloc: 10,
            statement_blocks: blocks,
            ..Default::default()
        };
        let res = compute_clones(&[f1, f2]);
        assert!((res.clone_density_pct - 25.0).abs() < 0.01);
        assert_eq!(res.pairs.len(), 1);
        assert_eq!(res.pairs[0].sloc, 5);
    }
}
