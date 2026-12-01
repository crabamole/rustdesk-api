//! The stored audit export settings and position (docs/design-audit-export.md, Storage).
use crate::database::{export::{ExportLock, ExportRow}, Database};
use sqlx::types::chrono::{DateTime, Utc};
use utils::{
    audit_export::{AuditExportConfig, AuditExportSettings, ExportPosition, ExportPositions, ExportTestResult, StartFrom},
    retention::AuditKind,
};

const CONFIG: &str = "audit_export";
const POSITION: &str = "audit_export_position";
const LAST_TEST: &str = "audit_export_last_test";

#[derive(Clone)]
pub struct AuditExportStore {
    pub(crate) db: Database,
}

/// A start or a move of the position, for the console log.
#[derive(Debug)]
pub struct StartChange {
    pub old: AuditExportConfig,
    pub new: AuditExportConfig,
    pub old_position: Option<ExportPositions>,
    pub new_position: ExportPositions,
}

#[derive(Debug)]
pub enum StartError {
    /// The request cannot be done (409).
    Conflict(String),
    Db(String),
}

impl AuditExportStore {
    pub async fn config(&self) -> Option<AuditExportConfig> {
        Some(match self.db.get_setting(CONFIG).await? {
            Some(v) => serde_json::from_str(&v).unwrap_or_else(|e| {
                log::error!("audit_export setting unreadable, the export stays stopped: {e}");
                AuditExportConfig::default()
            }),
            None => AuditExportConfig::default(),
        })
    }

    pub async fn put_config(&self, c: &AuditExportConfig) -> Option<()> {
        self.db.put_setting(CONFIG, &serde_json::to_string(c).ok()?).await
    }

    pub async fn positions(&self) -> Option<Option<ExportPositions>> {
        Some(self.db.get_setting(POSITION).await?.and_then(|v| serde_json::from_str(&v).ok()))
    }

    /// `Some(false)`: a newer epoch is stored (an administrator moved the position).
    pub async fn put_positions(&self, p: &ExportPositions) -> Option<bool> {
        self.db.put_export_positions(&serde_json::to_string(p).ok()?, p.epoch).await
    }

    pub async fn last_test(&self) -> Option<Option<ExportTestResult>> {
        Some(self.db.get_setting(LAST_TEST).await?.and_then(|v| serde_json::from_str(&v).ok()))
    }

    pub async fn put_last_test(&self, t: &ExportTestResult) -> Option<()> {
        self.db.put_setting(LAST_TEST, &serde_json::to_string(t).ok()?).await
    }

    /// Stores the content and payload settings; never starts or stops sending.
    pub async fn save_settings(&self, s: &AuditExportSettings) -> Option<(AuditExportSettings, AuditExportSettings)> {
        let old = self.config().await?.settings;
        let whole = AuditExportConfig { settings: *s, ..Default::default() };
        self.db
            .put_setting_member_settings(CONFIG, &serde_json::to_string(&whole).ok()?, &serde_json::to_string(s).ok()?)
            .await?;
        Some((old, *s))
    }

    /// Starts sending, or moves the position while sending ("Export from…").
    pub async fn start(&self, from: &StartFrom) -> Result<StartChange, StartError> {
        let db = |m: &str| StartError::Db(m.to_string());
        let old = self.config().await.ok_or_else(|| db("cannot read the export settings"))?;
        let old_position = self.positions().await.ok_or_else(|| db("cannot read the export position"))?;
        let mut new = old;
        new.running = true;
        let new_position = match from {
            StartFrom::Continue => old_position
                .clone()
                .filter(|p| p.epoch == old.epoch)
                .ok_or_else(|| StartError::Conflict("no earlier position: start from now or from a time".into()))?,
            StartFrom::Now | StartFrom::At(_) => {
                let t = match from {
                    StartFrom::At(t) => *t,
                    _ => self.now().await.ok_or_else(|| db("cannot read the database time"))?,
                };
                new.epoch = old.epoch + 1;
                let p = ExportPositions::starting(new.epoch, t);
                if self.put_positions(&p).await != Some(true) {
                    return Err(db("cannot save the export position"));
                }
                p
            }
        };
        self.put_config(&new).await.ok_or_else(|| db("cannot save the export settings"))?;
        Ok(StartChange { old, new, old_position, new_position })
    }

    /// The exporter notices within a second, writes its position and lets go of the lock.
    pub async fn stop(&self) -> Option<(AuditExportConfig, AuditExportConfig)> {
        let old = self.config().await?;
        let new = AuditExportConfig { running: false, ..old };
        self.put_config(&new).await?;
        Some((old, new))
    }

    pub async fn try_lock(&self) -> Result<Option<ExportLock>, String> {
        self.db.try_export_lock().await.map_err(|e| format!("audit export lock: {e}"))
    }

    pub async fn clipboard_row(&self, guid: &[u8]) -> Option<ExportRow> {
        self.db.export_clipboard_row(guid).await
    }

    pub async fn now(&self) -> Option<DateTime<Utc>> {
        self.db.db_now().await
    }
}

/// Per kind, the time before which the purge may delete: the export position while sending.
/// Without an endpoint (`configured` false) nothing sends, so a started export holds nothing.
/// `None`: cannot read the export state (the purge then deletes nothing).
pub(crate) async fn export_holds(db: &Database, configured: bool) -> Option<Vec<(AuditKind, DateTime<Utc>)>> {
    let store = AuditExportStore { db: db.clone() };
    if !store.config().await?.running || !configured {
        return Some(Vec::new());
    }
    let positions = store.positions().await?.unwrap_or_default();
    let keep_all = DateTime::from_timestamp(0, 0)?;
    Some(
        AuditKind::ALL
            .iter()
            .map(|&k| (k, positions.kinds.get(k.key()).map_or(keep_all, |p: &ExportPosition| p.t)))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn store() -> AuditExportStore {
        AuditExportStore { db: Database::new(&crate::testing::fresh_database_url().await).await.unwrap() }
    }

    #[tokio::test]
    async fn start_stop_and_continue_keep_one_position_per_kind() {
        let s = store().await;
        assert!(matches!(s.start(&StartFrom::Continue).await, Err(StartError::Conflict(_))), "nothing to continue on the first start");
        let first = s.start(&StartFrom::Now).await.unwrap();
        assert!(first.new.running && first.new.epoch == 1 && first.new_position.kinds.len() == 6);
        assert_eq!(s.positions().await.unwrap().unwrap(), first.new_position);
        let (old, new) = s.stop().await.unwrap();
        assert!(old.running && !new.running && new.epoch == 1);
        let again = s.start(&StartFrom::Continue).await.unwrap();
        assert_eq!((again.new.epoch, again.new_position.clone()), (1, first.new_position.clone()), "continue keeps the position");
        let t = DateTime::from_timestamp(first.new_position.kinds["conn"].t.timestamp() - 86_400, 0).unwrap();
        let moved = s.start(&StartFrom::At(t)).await.unwrap();
        assert!(moved.old.running, "Export from while sending");
        assert_eq!((moved.new.epoch, moved.new_position.kinds["file"].t), (2, t));
        assert_eq!(s.put_positions(&first.new_position).await, Some(false), "the exporter of epoch 1 cannot overwrite");
    }

    #[tokio::test]
    async fn saving_settings_never_starts_or_stops() {
        let s = store().await;
        s.start(&StartFrom::Now).await.unwrap();
        let mut next = AuditExportSettings::default();
        next.content = true;
        let (old, new) = s.save_settings(&next).await.unwrap();
        assert!(!old.content && new.content);
        assert!(s.config().await.unwrap().running);
    }

    #[tokio::test]
    async fn saving_settings_keeps_a_stop_that_came_first() {
        let s = store().await;
        s.start(&StartFrom::Now).await.unwrap();
        s.stop().await.unwrap();
        let mut next = AuditExportSettings::default();
        next.content = true;
        s.save_settings(&next).await.unwrap();
        let c = s.config().await.unwrap();
        assert!(!c.running && c.epoch == 1 && c.settings.content);
        let fresh = store().await;
        fresh.save_settings(&next).await.unwrap();
        assert!(fresh.config().await.unwrap().settings.content, "saved without an earlier row");
    }
}
