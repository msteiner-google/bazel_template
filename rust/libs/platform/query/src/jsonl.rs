//! Streaming JSON Lines (`.jsonl`) reader supporting single files and recursive directories.

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use walkdir::WalkDir;

use crate::QueryError;

/// Reads newline-delimited JSON records from a single `.jsonl` file or a directory tree.
#[derive(Debug, Clone)]
pub struct JsonlReader {
    path: PathBuf,
}

impl JsonlReader {
    /// Creates a new reader targeting a single `.jsonl` file or a directory of `*.jsonl` files.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the configured file or directory root path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Resolves the ordered list of `.jsonl` files to read.
    ///
    /// - If `path` is a file, returns `[path]`.
    /// - If `path` is a directory, recursively collects all `*.jsonl` files sorted deterministically
    ///   by path.
    pub fn discover_files(&self) -> Result<Vec<PathBuf>, QueryError> {
        let metadata = std::fs::metadata(&self.path)?;
        if metadata.is_file() {
            return Ok(vec![self.path.clone()]);
        }
        if !metadata.is_dir() {
            return Err(QueryError::Config(format!(
                "JSONL path `{}` is neither a file nor a directory",
                self.path.display()
            )));
        }

        let mut files = Vec::new();
        for entry in WalkDir::new(&self.path) {
            let entry = entry.map_err(|err| {
                let io_err = err
                    .into_io_error()
                    .unwrap_or_else(|| std::io::Error::other("walkdir traversal error"));
                QueryError::Io(io_err)
            })?;
            if entry.file_type().is_file()
                && entry
                    .path()
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
            {
                files.push(entry.into_path());
            }
        }
        files.sort();
        Ok(files)
    }

    /// Streams all non-blank lines and deserializes them into `T`, returning an error on the first
    /// malformed line.
    pub fn read_strict<T: DeserializeOwned>(&self) -> Result<Vec<T>, QueryError> {
        self.read_impl(false)
    }

    /// Streams all non-blank lines and deserializes them into `T`, logging a warning and skipping
    /// any malformed line.
    pub fn read_lenient<T: DeserializeOwned>(&self) -> Result<Vec<T>, QueryError> {
        self.read_impl(true)
    }

    fn read_impl<T: DeserializeOwned>(&self, lenient: bool) -> Result<Vec<T>, QueryError> {
        let files = self.discover_files()?;
        let mut items = Vec::new();
        for file_path in files {
            read_jsonl_file(&file_path, lenient, &mut items)?;
        }
        Ok(items)
    }
}

fn read_jsonl_file<T: DeserializeOwned>(
    file_path: &Path,
    lenient: bool,
    items: &mut Vec<T>,
) -> Result<(), QueryError> {
    let file = File::open(file_path)?;
    let reader = BufReader::new(file);

    for (idx, line_result) in reader.lines().enumerate() {
        let line = line_result?;
        if let Some(item) = parse_jsonl_line(file_path, idx + 1, &line, lenient)? {
            items.push(item);
        }
    }
    Ok(())
}

fn parse_jsonl_line<T: DeserializeOwned>(
    file_path: &Path,
    line_no: usize,
    line: &str,
    lenient: bool,
) -> Result<Option<T>, QueryError> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }

    match serde_json::from_str::<T>(trimmed) {
        Ok(item) => Ok(Some(item)),
        Err(err) if lenient => {
            tracing::warn!(
                path = %file_path.display(),
                line = line_no,
                error = %err,
                "skipping malformed JSONL line"
            );
            Ok(None)
        }
        Err(err) => Err(QueryError::Decode(format!(
            "{}:{}: {}",
            file_path.display(),
            line_no,
            err
        ))),
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use serde::Deserialize;
    use tempfile::tempdir;

    use super::*;

    #[derive(Debug, Deserialize, PartialEq, Eq)]
    struct Record {
        id: u32,
        name: String,
    }

    #[test]
    fn single_file_strict_and_lenient() {
        let dir = tempdir().expect("create tempdir");
        let valid_path = dir.path().join("valid.jsonl");
        fs::write(
            &valid_path,
            "\n{\"id\": 1, \"name\": \"one\"}\n   \n{\"id\": 2, \"name\": \"two\"}\n",
        )
        .expect("write valid jsonl");

        let reader = JsonlReader::new(&valid_path);
        let strict: Vec<Record> = reader.read_strict().expect("strict read valid file");
        assert_eq!(
            strict,
            vec![
                Record {
                    id: 1,
                    name: "one".to_string()
                },
                Record {
                    id: 2,
                    name: "two".to_string()
                },
            ]
        );

        let mixed_path = dir.path().join("mixed.jsonl");
        fs::write(
            &mixed_path,
            "{\"id\": 10, \"name\": \"ok\"}\n{not-valid-json}\n{\"id\": 20, \"name\": \"also-ok\"}\n",
        )
        .expect("write mixed jsonl");

        let mixed_reader = JsonlReader::new(&mixed_path);
        let err = mixed_reader
            .read_strict::<Record>()
            .expect_err("strict mode must fail on malformed line");
        assert!(matches!(err, QueryError::Decode(_)));

        let lenient: Vec<Record> = mixed_reader
            .read_lenient()
            .expect("lenient mode should skip malformed line");
        assert_eq!(
            lenient,
            vec![
                Record {
                    id: 10,
                    name: "ok".to_string()
                },
                Record {
                    id: 20,
                    name: "also-ok".to_string()
                },
            ]
        );
    }

    #[test]
    fn directory_recursive_deterministic_order_strict_and_lenient() {
        let dir = tempdir().expect("create tempdir");
        let sub_a = dir.path().join("a");
        let sub_b = dir.path().join("b");
        fs::create_dir_all(&sub_a).expect("mkdir a");
        fs::create_dir_all(&sub_b).expect("mkdir b");

        // Write files out of order and include a non-jsonl file that must be ignored.
        fs::write(
            sub_b.join("02.jsonl"),
            "{\"id\": 3, \"name\": \"b-first\"}\n",
        )
        .expect("write b/02.jsonl");
        fs::write(
            sub_a.join("01.jsonl"),
            "{\"id\": 1, \"name\": \"a-first\"}\n\n{\"id\": 2, \"name\": \"a-second\"}\n",
        )
        .expect("write a/01.jsonl");
        fs::write(dir.path().join("ignored.json"), "{\"id\": 999, \"name\": \"nope\"}\n")
            .expect("write ignored.json");

        let reader = JsonlReader::new(dir.path());
        let strict: Vec<Record> = reader.read_strict().expect("strict dir read");
        assert_eq!(
            strict,
            vec![
                Record {
                    id: 1,
                    name: "a-first".to_string()
                },
                Record {
                    id: 2,
                    name: "a-second".to_string()
                },
                Record {
                    id: 3,
                    name: "b-first".to_string()
                },
            ]
        );

        // Add a file with a malformed line and verify strict errors while lenient recovers.
        fs::write(
            sub_b.join("03.jsonl"),
            "bad-line\n{\"id\": 4, \"name\": \"b-second\"}\n",
        )
        .expect("write b/03.jsonl");

        assert!(matches!(
            reader.read_strict::<Record>(),
            Err(QueryError::Decode(_))
        ));

        let lenient: Vec<Record> = reader.read_lenient().expect("lenient dir read");
        assert_eq!(
            lenient,
            vec![
                Record {
                    id: 1,
                    name: "a-first".to_string()
                },
                Record {
                    id: 2,
                    name: "a-second".to_string()
                },
                Record {
                    id: 3,
                    name: "b-first".to_string()
                },
                Record {
                    id: 4,
                    name: "b-second".to_string()
                },
            ]
        );
    }
}
