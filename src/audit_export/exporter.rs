//! The exporter (docs/design-audit-export.md, Delivery of metadata): the replica holding the lock
//! sends each table in (created_at, guid) order after its position and keeps the position.
use super::{record, sender::OtlpSender};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use prost::Message as _;
use sqlx::types::chrono::Utc;
use state::{AuditExportStore, ExportLock, ExportRow};
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::watch;
use utils::{
    audit_export::{AuditExportConfig, ExportPosition, ExportPositions},
    retention::AuditKind,
};

const BATCH_ROWS: i64 = 500;

#[derive(Debug, Clone, Copy)]
pub struct Timings {
    /// Pause when every kind has caught up.
    pub poll: Duration,
    /// Pause before asking for the lock again.
    pub lock_retry: Duration,
    /// How often a moving position is written to `settings`.
    pub checkpoint: Duration,
    pub backoff_min: Duration,
    pub backoff_max: Duration,
}

impl Default for Timings {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(1),
            lock_retry: Duration::from_secs(5),
            checkpoint: Duration::from_secs(60),
            backoff_min: Duration::from_secs(1),
            backoff_max: Duration::from_secs(300),
        }
    }
}

/// Waits `d`; true when the server is stopping.
async fn wait(stop: &mut watch::Receiver<bool>, d: Duration) -> bool {
    if *stop.borrow() {
        return true;
    }
    tokio::select! {
        _ = tokio::time::sleep(d) => *stop.borrow(),
        r = stop.changed() => r.is_err() || *stop.borrow(),
    }
}

/// Runs until the server stops: takes the lock while the export is started, then sends.
pub async fn run(store: AuditExportStore, sender: Arc<OtlpSender>, t: Timings, mut stop: watch::Receiver<bool>) {
    loop {
        if matches!(store.config().await, Some(c) if c.running) {
            match store.try_lock().await {
                Ok(Some(lock)) => {
                    log::info!("audit export: this replica sends");
                    let mut session = Session {
                        store: store.clone(),
                        sender: sender.clone(),
                        lock,
                        t,
                        doc: ExportPositions::default(),
                        loaded: false,
                        dirty: false,
                        last_write: Instant::now(),
                    };
                    if session.run(&mut stop).await {
                        return;
                    }
                    log::info!("audit export: this replica stopped sending");
                }
                Ok(None) => {}
                Err(e) => log::error!("{e}"),
            }
        }
        if wait(&mut stop, t.lock_retry).await {
            return;
        }
    }
}

enum PassError {
    /// The lock connection or a query failed: let go of the lock.
    Db(String),
    /// The receiver refused the batch or could not be reached: retry, the position stays.
    Send(String, Vec<String>),
}

/// Bytes of a request without records, plus room for the longer length prefixes of a full request.
fn envelope_len() -> usize {
    record::request(Vec::new()).encoded_len() + 8
}

/// The records of the leading rows whose request fits `limit` bytes (at least one row), and the last row taken.
fn take_batch(kind: AuditKind, rows: &[ExportRow], limit: usize) -> Option<(Vec<LogRecord>, &ExportRow)> {
    let mut records = Vec::new();
    let mut bytes = envelope_len();
    for row in rows {
        let r = record::log_record(kind, row);
        let len = r.encoded_len();
        let len = 1 + prost::encoding::encoded_len_varint(len as u64) + len;
        if !records.is_empty() && bytes + len > limit {
            break;
        }
        bytes += len;
        records.push(r);
    }
    let last = rows.get(records.len().checked_sub(1)?)?;
    Some((records, last))
}

struct Session {
    store: AuditExportStore,
    sender: Arc<OtlpSender>,
    lock: ExportLock,
    t: Timings,
    doc: ExportPositions,
    loaded: bool,
    dirty: bool,
    last_write: Instant,
}

impl Session {
    /// Sends until stopped. True when the server stops; false when this replica lets go of the lock.
    async fn run(&mut self, stop: &mut watch::Receiver<bool>) -> bool {
        let mut backoff = self.t.backoff_min;
        loop {
            if *stop.borrow() {
                self.checkpoint().await;
                return true;
            }
            let Some(cfg) = self.store.config().await else {
                if wait(stop, self.t.poll).await {
                    return true;
                }
                continue;
            };
            if !cfg.running {
                // Stop: the position is written.
                self.checkpoint().await;
                return false;
            }
            if (!self.loaded || cfg.epoch != self.doc.epoch) && !self.reload(cfg.epoch).await {
                if wait(stop, self.t.poll).await {
                    return true;
                }
                continue;
            }
            let pause = match self.pass(&cfg).await {
                Ok(more) => {
                    backoff = self.t.backoff_min;
                    self.clear_error().await;
                    if self.dirty && self.last_write.elapsed() >= self.t.checkpoint {
                        self.checkpoint().await;
                    }
                    if more { Duration::ZERO } else { self.t.poll }
                }
                Err(PassError::Db(e)) => {
                    log::error!("audit export: {e}");
                    self.checkpoint().await;
                    return false;
                }
                Err(PassError::Send(e, guids)) => {
                    log::error!("audit export: batch not delivered, retry in {}s: {e}; guids {}", backoff.as_secs(), guids.join(","));
                    self.fail(&e).await;
                    let until = Instant::now() + backoff;
                    backoff = (backoff * 2).min(self.t.backoff_max);
                    // Stop and "Export from…" take effect within `poll`, not after the backoff.
                    while Instant::now() < until {
                        if wait(stop, self.t.poll.min(until.saturating_duration_since(Instant::now()))).await {
                            self.checkpoint().await;
                            return true;
                        }
                        match self.store.config().await {
                            Some(c) if c.running && c.epoch == cfg.epoch => {}
                            _ => break,
                        }
                    }
                    continue;
                }
            };
            if wait(stop, pause).await {
                self.checkpoint().await;
                return true;
            }
        }
    }

    /// Takes the stored position of `epoch` (a new start or "Export from" on any replica).
    async fn reload(&mut self, epoch: u64) -> bool {
        match self.store.positions().await {
            Some(Some(doc)) if doc.epoch == epoch => {
                self.doc = doc;
                self.loaded = true;
                self.dirty = false;
                true
            }
            _ => false,
        }
    }

    /// One batch per kind, each request within the payload limit; true when a kind has more rows waiting.
    async fn pass(&mut self, cfg: &AuditExportConfig) -> Result<bool, PassError> {
        let limit = self.lock.commit_limit().await.map_err(|e| PassError::Db(e.to_string()))?;
        let mut more = false;
        for kind in AuditKind::ALL {
            let key = kind.key();
            let pos = self.doc.kinds.get(key).cloned().unwrap_or_else(|| ExportPosition::at(limit));
            let rows = self.lock.batch(kind, &pos, limit, BATCH_ROWS).await.map_err(|e| PassError::Db(e.to_string()))?;
            let Some((records, last)) = take_batch(kind, &rows, cfg.settings.payload_bytes()) else { continue };
            let taken = records.len();
            if let Err(e) = self.sender.send(&record::request(records)).await {
                return Err(PassError::Send(e.message, rows[..taken].iter().map(|r| record::guid_text(&r.guid)).collect()));
            }
            let next = ExportPosition::after(last.created_at, &last.guid);
            self.set(key, next);
            more |= taken < rows.len() || rows.len() as i64 == BATCH_ROWS;
        }
        if !more {
            self.doc.through = Some(limit);
            self.dirty = true;
        }
        Ok(more)
    }

    fn set(&mut self, key: &str, p: ExportPosition) {
        self.doc.kinds.insert(key.to_string(), p);
        self.dirty = true;
    }

    async fn checkpoint(&mut self) {
        if !self.dirty {
            return;
        }
        match self.store.put_positions(&self.doc).await {
            Some(_) => {
                self.dirty = false;
                self.last_write = Instant::now();
            }
            None => log::error!("audit export: cannot write the position"),
        }
    }

    /// Failing shows on every replica's console at once.
    async fn fail(&mut self, message: &str) {
        let first = self.doc.failing_since.is_none();
        if first {
            self.doc.failing_since = Some(Utc::now());
        }
        if first || self.doc.last_error.as_deref() != Some(message) {
            self.doc.last_error = Some(message.to_string());
            self.dirty = true;
            self.checkpoint().await;
        }
    }

    async fn clear_error(&mut self) {
        if self.doc.failing_since.take().is_some() {
            self.doc.last_error = None;
            self.dirty = true;
            self.checkpoint().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(i: u8, pad: usize) -> ExportRow {
        ExportRow {
            guid: vec![i; 16],
            created_at: sqlx::types::chrono::DateTime::from_timestamp(1_767_261_600 + i64::from(i), 0).unwrap(),
            fields: serde_json::json!({"area": 5, "iop": 32, "info": {"pad": "x".repeat(pad)}}),
        }
    }

    #[test]
    fn a_batch_fills_the_payload_limit_and_an_oversized_record_goes_alone() {
        let rows: Vec<_> = (0..4).map(|i| row(i, 400 * 1024)).collect();
        let (records, last) = take_batch(AuditKind::Console, &rows, 1024 * 1024).unwrap();
        assert_eq!((records.len(), last.guid.clone()), (2, vec![1; 16]));
        assert!(record::request(records).encoded_len() <= 1024 * 1024);
        let (records, _) = take_batch(AuditKind::Console, &rows, 2048 * 1024).unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(take_batch(AuditKind::Console, &rows, 16 * 1024).unwrap().0.len(), 1, "a record over the limit goes alone");
        assert!(take_batch(AuditKind::Console, &[], 1024 * 1024).is_none());
    }
}
