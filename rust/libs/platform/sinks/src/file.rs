use async_trait::async_trait;
use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::{OutboundRecord, PublishReceipt, RecordSink, SinkError, SinkHealth};

fn serialize_jsonl_buffer(records: &[OutboundRecord], sink_name: &str) -> Result<Vec<u8>, SinkError> {
    let mut buf = Vec::new();
    for record in records {
        let json = record.json.as_ref().ok_or_else(|| {
            SinkError::Permanent(format!(
                "{sink_name} sink requires OutboundRecord.json for record `{}`",
                record.idempotency_key
            ))
        })?;
        serde_json::to_writer(&mut buf, json).map_err(|e| {
            SinkError::Permanent(format!("failed to serialize record JSON: {e}"))
        })?;
        buf.push(b'\n');
    }
    Ok(buf)
}

fn ensure_parent_dirs(path: &Path) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    Ok(())
}

/// Mutex-guarded JSONL file appender. Automatically creates parent directories.
pub struct FileSink {
    path: PathBuf,
    lock: Arc<Mutex<()>>,
}

impl FileSink {
    pub fn new(path: impl Into<PathBuf>) -> Result<Self, SinkError> {
        let path = path.into();
        if path.as_os_str().is_empty() {
            return Err(SinkError::Config("file sink path cannot be empty".into()));
        }
        Ok(Self {
            path,
            lock: Arc::new(Mutex::new(())),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

#[async_trait]
impl RecordSink for FileSink {
    fn kind(&self) -> &'static str {
        "file"
    }

    async fn check_ready(&self) -> Result<SinkHealth, SinkError> {
        let path = self.path.clone();
        let lock = Arc::clone(&self.lock);
        let result = tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let _guard = lock
                .lock()
                .map_err(|_| std::io::Error::other("file sink mutex poisoned"))?;
            ensure_parent_dirs(&path)?;
            let _file = OpenOptions::new().create(true).append(true).open(&path)?;
            Ok(())
        })
        .await
        .map_err(|e| SinkError::Io(std::io::Error::other(e)))?;

        match result {
            Ok(()) => Ok(SinkHealth {
                ready: true,
                kind: self.kind(),
                detail: format!("writable path: {}", self.path.display()),
            }),
            Err(err) => Ok(SinkHealth {
                ready: false,
                kind: self.kind(),
                detail: format!("cannot open `{}`: {err}", self.path.display()),
            }),
        }
    }

    async fn publish(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError> {
        let mut receipts = self.publish_batch(std::slice::from_ref(record)).await?;
        receipts.pop().ok_or_else(|| {
            SinkError::Io(std::io::Error::other("file publish_batch returned empty receipts"))
        })
    }

    async fn publish_batch(
        &self,
        records: &[OutboundRecord],
    ) -> Result<Vec<PublishReceipt>, SinkError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }

        let payload = serialize_jsonl_buffer(records, self.kind())?;
        let path = self.path.clone();
        let lock = Arc::clone(&self.lock);

        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let _guard = lock
                .lock()
                .map_err(|_| std::io::Error::other("file sink mutex poisoned"))?;
            ensure_parent_dirs(&path)?;
            let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
            file.write_all(&payload)?;
            file.flush()?;
            Ok(())
        })
        .await
        .map_err(|e| SinkError::Io(std::io::Error::other(e)))??;

        let receipts = records
            .iter()
            .map(|r| PublishReceipt {
                kind: self.kind(),
                idempotency_key: r.idempotency_key.clone(),
                remote_id: None,
            })
            .collect();
        Ok(receipts)
    }
}

/// Mutex-guarded JSONL writer to standard output.
#[derive(Default)]
pub struct StdoutSink {
    lock: Arc<Mutex<()>>,
}

impl StdoutSink {
    pub fn new() -> Self {
        Self {
            lock: Arc::new(Mutex::new(())),
        }
    }
}

#[async_trait]
impl RecordSink for StdoutSink {
    fn kind(&self) -> &'static str {
        "stdout"
    }

    async fn check_ready(&self) -> Result<SinkHealth, SinkError> {
        Ok(SinkHealth {
            ready: true,
            kind: self.kind(),
            detail: "stdout writable".to_string(),
        })
    }

    async fn publish(&self, record: &OutboundRecord) -> Result<PublishReceipt, SinkError> {
        let mut receipts = self.publish_batch(std::slice::from_ref(record)).await?;
        receipts.pop().ok_or_else(|| {
            SinkError::Io(std::io::Error::other(
                "stdout publish_batch returned empty receipts",
            ))
        })
    }

    async fn publish_batch(
        &self,
        records: &[OutboundRecord],
    ) -> Result<Vec<PublishReceipt>, SinkError> {
        if records.is_empty() {
            return Ok(Vec::new());
        }

        let payload = serialize_jsonl_buffer(records, self.kind())?;
        let lock = Arc::clone(&self.lock);

        tokio::task::spawn_blocking(move || -> std::io::Result<()> {
            let _guard = lock
                .lock()
                .map_err(|_| std::io::Error::other("stdout sink mutex poisoned"))?;
            let stdout = std::io::stdout();
            let mut handle = stdout.lock();
            handle.write_all(&payload)?;
            handle.flush()?;
            Ok(())
        })
        .await
        .map_err(|e| SinkError::Io(std::io::Error::other(e)))??;

        let receipts = records
            .iter()
            .map(|r| PublishReceipt {
                kind: self.kind(),
                idempotency_key: r.idempotency_key.clone(),
                remote_id: None,
            })
            .collect();
        Ok(receipts)
    }
}
