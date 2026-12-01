//! Audit log export to an OTLP receiver (docs/design-audit-export.md): the exporter task, the
//! sender and the content flag devices read from the heartbeat.
pub mod content;
pub mod exporter;
pub mod record;
pub mod sender;

use state::AuditExportStore;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use utils::audit_export::{AuditContent, AuditExportConfig, ExportTestResult};

const FLAG_REFRESH: Duration = Duration::from_secs(30);

/// Bytes of clipboard text devices add to their audit calls; 0 while content is off.
#[derive(Default)]
pub struct ContentFlag(AtomicU64);

impl ContentFlag {
    pub fn get(&self) -> Option<AuditContent> {
        let max = self.0.load(Ordering::Relaxed);
        (max > 0).then_some(AuditContent { on: true, max })
    }

    fn set(&self, max: Option<u64>) {
        self.0.store(max.unwrap_or(0), Ordering::Relaxed);
    }
}

/// Content is on only with an endpoint, while the export is started, and when the console turned it on.
/// Devices get the SIEM payload limit: their audit call must fit it (and the 2 MiB request limit).
pub fn content_max(configured: bool, c: &AuditExportConfig) -> Option<u64> {
    (configured && c.running && c.settings.content).then(|| c.settings.payload_bytes() as u64)
}

/// Rocket state of the export.
pub struct AuditExport {
    sender: Option<Arc<sender::OtlpSender>>,
    queue: std::sync::OnceLock<content::ContentQueue>,
    pub flag: Arc<ContentFlag>,
    stop: tokio::sync::watch::Sender<bool>,
    task: Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl AuditExport {
    pub fn new(sender: Option<sender::OtlpSender>) -> Self {
        Self {
            sender: sender.map(Arc::new),
            queue: std::sync::OnceLock::new(),
            flag: Arc::default(),
            stop: tokio::sync::watch::channel(false).0,
            task: Mutex::new(None),
        }
    }

    /// The chart's endpoint; `None`: not configured.
    pub fn endpoint(&self) -> Option<&str> {
        self.sender.as_deref().map(sender::OtlpSender::endpoint)
    }

    pub fn sender(&self) -> Option<&sender::OtlpSender> {
        self.sender.as_deref()
    }

    /// Reads the content setting now (after a console change on this replica).
    pub async fn refresh_flag(&self, store: &AuditExportStore) {
        if let Some(c) = store.config().await {
            self.flag.set(content_max(self.sender.is_some(), &c));
        }
    }

    /// Starts the exporter at liftoff; without an endpoint there is nothing to send.
    pub fn spawn(&self, store: AuditExportStore) {
        let Some(sender) = self.sender.clone() else { return };
        let _ = self.queue.set(content::ContentQueue::start(sender.clone(), content::QUEUE_BYTES));
        // Each replica reads the content setting every 30 s; a heartbeat never reads the database for it.
        let (flag, flag_store) = (self.flag.clone(), store.clone());
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(FLAG_REFRESH);
            loop {
                tick.tick().await;
                if let Some(c) = flag_store.config().await {
                    flag.set(content_max(true, &c));
                }
            }
        });
        let handle = tokio::spawn(exporter::run(store, sender, exporter::Timings::default(), self.stop.subscribe()));
        *self.task.lock().unwrap() = Some(handle);
    }

    /// The content record of a stored clipboard row, while content is on: queued at once, never stored.
    /// Reads the stored setting, not the cached flag, so a Stop on another replica counts at once.
    pub async fn content(&self, store: &AuditExportStore, guid: &[u8], request: &utils::AuditClipboardRequest) {
        if request.content_dropped {
            log::info!("audit content: the device sent none (over the request limit), guid {}", record::guid_text(guid));
        }
        let (Some(text), Some(queue)) = (request.content.as_deref(), self.queue.get()) else { return };
        let Some(config) = store.config().await else {
            log::warn!("audit content: cannot read the export settings, content dropped, guid {}", record::guid_text(guid));
            return;
        };
        if content_max(true, &config).is_none() {
            return;
        }
        let Some(row) = store.clipboard_row(guid).await else { return };
        let record = content::fitted_record(&row, text, request.content_truncated, config.settings.payload_bytes());
        queue.push(record::guid_text(guid), record);
    }

    /// Clean shutdown: the exporter writes its position and ends; waits at most 5 s.
    pub async fn shutdown(&self) {
        self.stop.send_replace(true);
        let handle = self.task.lock().unwrap().take();
        if let Some(handle) = handle {
            let _ = tokio::time::timeout(Duration::from_secs(5), handle).await;
        }
    }

    /// Ends the exporter at once without writing its position, as a crash would (tests).
    pub fn abort_exporter(&self) {
        if let Some(handle) = self.task.lock().unwrap().take() {
            handle.abort();
        }
    }
}

/// "Send test record": one `rustdesk.audit.test` record, also while stopped.
pub async fn send_test(sender: &sender::OtlpSender) -> ExportTestResult {
    let started = Instant::now();
    let result = sender.send(&record::request(vec![record::test_record()])).await;
    let millis = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let at = sqlx::types::chrono::Utc::now();
    match result {
        Ok(status) => ExportTestResult { at, ok: true, status: Some(status), millis, error: None },
        Err(e) => ExportTestResult { at, ok: false, status: e.status, millis, error: Some(e.message) },
    }
}
