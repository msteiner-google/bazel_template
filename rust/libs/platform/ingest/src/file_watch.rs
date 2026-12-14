use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, ErrorKind, Seek, SeekFrom};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use tokio_util::sync::CancellationToken;

use crate::{
    EnvelopeHandler, IngestError, IngestWorker, PayloadFormat, RawEnvelope, WorkerError, sha256_hex,
};

const SOURCE_KIND: &str = "file_watch";

/// Background pull worker that polls a single file or a directory of `*.jsonl` files
/// for newly appended newline-delimited JSON records.
#[derive(Debug, Clone)]
pub struct FileWatchWorker {
    path: PathBuf,
    poll_interval: Duration,
    max_bytes: usize,
}

impl FileWatchWorker {
    pub fn new(path: impl Into<PathBuf>, poll_interval_ms: u64, max_bytes: usize) -> Self {
        Self {
            path: path.into(),
            poll_interval: Duration::from_millis(poll_interval_ms.max(1)),
            max_bytes,
        }
    }

    async fn poll_once(
        &self,
        handler: &Arc<dyn EnvelopeHandler>,
        offsets: &mut BTreeMap<PathBuf, u64>,
        shutdown: &CancellationToken,
    ) -> Result<(), WorkerError> {
        let files = discover_files(self.path.clone()).await?;
        for file_path in files {
            if shutdown.is_cancelled() {
                break;
            }
            let prev_offset = offsets.get(&file_path).copied().unwrap_or(0);
            let (effective_start, lines) =
                read_complete_lines(file_path.clone(), prev_offset).await?;

            if effective_start < prev_offset {
                offsets.insert(file_path.clone(), effective_start);
            }

            for (line_offset, next_offset, raw_line) in lines {
                if shutdown.is_cancelled() {
                    break;
                }

                let trimmed = trim_line_endings(&raw_line);
                if trimmed.is_empty() || trimmed.iter().all(|b| b.is_ascii_whitespace()) {
                    offsets.insert(file_path.clone(), next_offset);
                    continue;
                }

                if trimmed.len() > self.max_bytes {
                    tracing::warn!(
                        source_kind = SOURCE_KIND,
                        file = %file_path.display(),
                        byte_offset = line_offset,
                        size = trimmed.len(),
                        max_bytes = self.max_bytes,
                        "skipping oversized JSONL line"
                    );
                    offsets.insert(file_path.clone(), next_offset);
                    continue;
                }

                let mut headers = BTreeMap::new();
                headers.insert("file_path".to_string(), file_path.display().to_string());
                headers.insert("byte_offset".to_string(), line_offset.to_string());

                let message_id = sha256_hex(trimmed);
                let envelope = RawEnvelope {
                    message_id: message_id.clone(),
                    source_kind: SOURCE_KIND,
                    content_type: PayloadFormat::Json,
                    bytes: trimmed.to_vec(),
                    headers,
                };

                match handler.handle(envelope).await {
                    Ok(()) => {
                        offsets.insert(file_path.clone(), next_offset);
                    }
                    Err(IngestError::TransientFailure(err)) => {
                        tracing::warn!(
                            source_kind = SOURCE_KIND,
                            file = %file_path.display(),
                            byte_offset = line_offset,
                            message_id = %message_id,
                            error = %err,
                            "transient error handling JSONL line; retaining offset for retry"
                        );
                        offsets.insert(file_path.clone(), line_offset);
                        break;
                    }
                    Err(err) => {
                        tracing::warn!(
                            source_kind = SOURCE_KIND,
                            file = %file_path.display(),
                            byte_offset = line_offset,
                            message_id = %message_id,
                            error = %err,
                            "permanent error handling JSONL line; advancing past malformed line"
                        );
                        offsets.insert(file_path.clone(), next_offset);
                    }
                }
            }
        }
        Ok(())
    }
}

#[async_trait]
impl IngestWorker for FileWatchWorker {
    fn kind(&self) -> &'static str {
        SOURCE_KIND
    }

    async fn run(
        self: Box<Self>,
        handler: Arc<dyn EnvelopeHandler>,
        shutdown: CancellationToken,
    ) -> Result<(), WorkerError> {
        if self.path.as_os_str().is_empty() {
            return Err(WorkerError::Config(
                "file_watch path must not be empty".to_string(),
            ));
        }

        let mut offsets: BTreeMap<PathBuf, u64> = BTreeMap::new();

        loop {
            if shutdown.is_cancelled() {
                break;
            }

            self.poll_once(&handler, &mut offsets, &shutdown).await?;

            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {
                    tracing::info!(worker = self.kind(), "file_watch worker shutting down");
                    break;
                }
                _ = tokio::time::sleep(self.poll_interval) => {}
            }
        }

        Ok(())
    }
}

fn trim_line_endings(line: &[u8]) -> &[u8] {
    let without_lf = line.strip_suffix(b"\n").unwrap_or(line);
    without_lf.strip_suffix(b"\r").unwrap_or(without_lf)
}

async fn discover_files(root: PathBuf) -> Result<Vec<PathBuf>, std::io::Error> {
    tokio::task::spawn_blocking(move || {
        let meta = match fs::metadata(&root) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };

        if meta.is_file() {
            return Ok(vec![root]);
        }

        if !meta.is_dir() {
            return Ok(Vec::new());
        }

        let mut files = Vec::new();
        for entry in fs::read_dir(&root)? {
            let entry = entry?;
            let path = entry.path();
            if entry.file_type()?.is_file() && path.extension() == Some(OsStr::new("jsonl")) {
                files.push(path);
            }
        }
        files.sort();
        Ok(files)
    })
    .await
    .map_err(|err| std::io::Error::other(format!("file discovery task failed: {err}")))?
}

/// Reads all newline-terminated lines starting from `start_offset`.
/// Returns `(effective_start_offset, Vec<(line_start_offset, line_end_offset, raw_bytes)>)`.
async fn read_complete_lines(
    path: PathBuf,
    start_offset: u64,
) -> Result<(u64, Vec<(u64, u64, Vec<u8>)>), std::io::Error> {
    tokio::task::spawn_blocking(move || {
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(err) if err.kind() == ErrorKind::NotFound => {
                return Ok((start_offset, Vec::new()));
            }
            Err(err) => return Err(err),
        };

        let file_len = file.metadata()?.len();
        let effective_start = if file_len < start_offset {
            0
        } else {
            start_offset
        };

        if file_len == effective_start {
            return Ok((effective_start, Vec::new()));
        }

        file.seek(SeekFrom::Start(effective_start))?;
        let mut reader = BufReader::new(file);
        let mut offset = effective_start;
        let mut lines = Vec::new();
        let mut buf = Vec::new();

        loop {
            buf.clear();
            let n = reader.read_until(b'\n', &mut buf)?;
            if n == 0 {
                break;
            }
            if !buf.ends_with(b"\n") {
                // Wait for the producer to finish writing the line terminator.
                break;
            }
            let next_offset = offset + (n as u64);
            lines.push((offset, next_offset, std::mem::take(&mut buf)));
            offset = next_offset;
        }

        Ok((effective_start, lines))
    })
    .await
    .map_err(|err| std::io::Error::other(format!("file read task failed: {err}")))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tempfile::NamedTempFile;
    use tokio::sync::{Mutex, Notify};

    struct RecordingHandler {
        received: Mutex<Vec<RawEnvelope>>,
        notify: Notify,
        fail_first_transient: AtomicUsize,
    }

    impl RecordingHandler {
        fn new(fail_first_transient: usize) -> Arc<Self> {
            Arc::new(Self {
                received: Mutex::new(Vec::new()),
                notify: Notify::new(),
                fail_first_transient: AtomicUsize::new(fail_first_transient),
            })
        }
    }

    #[async_trait]
    impl EnvelopeHandler for RecordingHandler {
        async fn handle(&self, envelope: RawEnvelope) -> Result<(), IngestError> {
            let remaining = self.fail_first_transient.load(Ordering::SeqCst);
            if remaining > 0
                && self
                    .fail_first_transient
                    .compare_exchange(remaining, remaining - 1, Ordering::SeqCst, Ordering::SeqCst)
                    .is_ok()
            {
                return Err(IngestError::TransientFailure("retry me".into()));
            }

            if envelope.bytes == b"BAD_LINE" {
                return Err(IngestError::ValidationFailed("malformed".into()));
            }

            self.received.lock().await.push(envelope);
            self.notify.notify_one();
            Ok(())
        }
    }

    #[tokio::test]
    async fn detects_appended_lines_retries_transient_skips_permanent_and_shuts_down() {
        let mut temp = NamedTempFile::new().unwrap();
        writeln!(temp, r#"{{"seq":1}}"#).unwrap();
        temp.flush().unwrap();

        let handler = RecordingHandler::new(1);
        let worker = Box::new(FileWatchWorker::new(temp.path(), 20, 4096));
        assert_eq!(worker.kind(), "file_watch");

        let shutdown = CancellationToken::new();
        let worker_handle = tokio::spawn(worker.run(handler.clone(), shutdown.clone()));

        // Wait for the first line to succeed after one transient retry.
        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if handler.received.lock().await.len() >= 1 {
                    break;
                }
                handler.notify.notified().await;
            }
        })
        .await
        .expect("timed out waiting for first line");

        // Append a malformed line (permanent error -> skipped) followed by a valid line.
        writeln!(temp, "BAD_LINE").unwrap();
        writeln!(temp).unwrap();
        writeln!(temp, r#"{{"seq":2}}"#).unwrap();
        temp.flush().unwrap();

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if handler.received.lock().await.len() >= 2 {
                    break;
                }
                handler.notify.notified().await;
            }
        })
        .await
        .expect("timed out waiting for second line");

        shutdown.cancel();
        let run_result = tokio::time::timeout(Duration::from_secs(2), worker_handle)
            .await
            .expect("worker did not exit after cancellation")
            .expect("worker task panicked");
        assert!(run_result.is_ok());

        let received = handler.received.lock().await;
        assert_eq!(received.len(), 2);
        assert_eq!(received[0].source_kind, "file_watch");
        assert_eq!(received[0].content_type, PayloadFormat::Json);
        assert_eq!(received[0].bytes, br#"{"seq":1}"#);
        assert_eq!(received[1].bytes, br#"{"seq":2}"#);
    }

    #[tokio::test]
    async fn watches_jsonl_files_in_directory_and_ignores_other_extensions() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("ignored.txt"), "{\"seq\":0}\n").unwrap();
        fs::write(dir.path().join("events.jsonl"), "{\"seq\":1}\n").unwrap();

        let handler = RecordingHandler::new(0);
        let worker = Box::new(FileWatchWorker::new(dir.path(), 20, 4096));
        let shutdown = CancellationToken::new();
        let worker_handle = tokio::spawn(worker.run(handler.clone(), shutdown.clone()));

        tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if handler.received.lock().await.len() >= 1 {
                    break;
                }
                handler.notify.notified().await;
            }
        })
        .await
        .expect("timed out waiting for directory jsonl line");

        shutdown.cancel();
        tokio::time::timeout(Duration::from_secs(2), worker_handle)
            .await
            .expect("worker did not exit after cancellation")
            .expect("worker task panicked")
            .expect("worker returned error");

        let received = handler.received.lock().await;
        assert_eq!(received.len(), 1);
        assert_eq!(received[0].bytes, br#"{"seq":1}"#);
    }
}
