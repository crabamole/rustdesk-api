//! Audit log export (docs/design-audit-export.md): console settings, the stored state and the
//! export position of each kind.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use rocket_okapi::okapi::schemars;
use rocket_okapi::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::retention::AuditKind;

pub const MIN_CONTENT_CAP_KIB: u32 = 1;
pub const MAX_CONTENT_CAP_KIB: u32 = 1024;
pub const DEFAULT_CONTENT_CAP_KIB: u32 = 64;

/// Which kinds go out; a kind missing in stored JSON is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ExportKinds {
    pub conn: bool,
    pub file: bool,
    pub login: bool,
    pub alarm: bool,
    pub clipboard: bool,
    pub console: bool,
}

impl Default for ExportKinds {
    fn default() -> Self {
        Self { conn: true, file: true, login: true, alarm: true, clipboard: true, console: true }
    }
}

impl ExportKinds {
    pub fn get(&self, kind: AuditKind) -> bool {
        match kind {
            AuditKind::Conn => self.conn, AuditKind::File => self.file, AuditKind::Login => self.login,
            AuditKind::Alarm => self.alarm, AuditKind::Clipboard => self.clipboard, AuditKind::Console => self.console,
        }
    }
}

/// What "Save settings" stores: the kinds and the clipboard content settings. Body of `PUT /api/audit/export/settings`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct AuditExportSettings {
    pub kinds: ExportKinds,
    /// Clipboard text goes out too (best effort, never stored).
    pub content: bool,
    /// Content cap in KiB, 1 to 1024.
    pub content_cap_kib: u32,
}

impl Default for AuditExportSettings {
    fn default() -> Self {
        Self { kinds: ExportKinds::default(), content: false, content_cap_kib: DEFAULT_CONTENT_CAP_KIB }
    }
}

impl AuditExportSettings {
    pub fn validate(&self) -> Result<(), String> {
        if !(MIN_CONTENT_CAP_KIB..=MAX_CONTENT_CAP_KIB).contains(&self.content_cap_kib) {
            return Err(format!(
                "content_cap_kib: {} is out of range ({MIN_CONTENT_CAP_KIB} to {MAX_CONTENT_CAP_KIB})",
                self.content_cap_kib
            ));
        }
        Ok(())
    }
}

/// The `audit_export` setting. `epoch` changes when an administrator moves the position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AuditExportConfig {
    pub settings: AuditExportSettings,
    pub running: bool,
    pub epoch: u64,
}

/// The last row sent of one table: its `created_at` and its guid as hex.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
pub struct ExportPosition {
    #[schemars(with = "String")]
    pub t: DateTime<Utc>,
    pub guid: String,
}

impl ExportPosition {
    /// Before every row written at `t` or later.
    pub fn at(t: DateTime<Utc>) -> Self {
        Self { t, guid: "00".repeat(16) }
    }

    pub fn after(t: DateTime<Utc>, guid: &[u8]) -> Self {
        Self { t, guid: guid.iter().map(|b| format!("{b:02x}")).collect() }
    }

    pub fn guid_bytes(&self) -> Vec<u8> {
        (0..self.guid.len() / 2)
            .filter_map(|i| u8::from_str_radix(self.guid.get(2 * i..2 * i + 2)?, 16).ok())
            .collect()
    }
}

/// The `audit_export_position` setting: one position per kind key, and the exporter's state.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct ExportPositions {
    pub epoch: u64,
    /// Every kind is sent up to this time (the commit limit of the last pass that caught up).
    #[schemars(with = "Option<String>")]
    pub through: Option<DateTime<Utc>>,
    pub kinds: BTreeMap<String, ExportPosition>,
    #[schemars(with = "Option<String>")]
    pub failing_since: Option<DateTime<Utc>>,
    pub last_error: Option<String>,
}

impl ExportPositions {
    pub fn starting(epoch: u64, t: DateTime<Utc>) -> Self {
        Self {
            epoch,
            kinds: AuditKind::ALL.iter().map(|k| (k.key().to_string(), ExportPosition::at(t))).collect(),
            ..Default::default()
        }
    }
}

/// Where "Start export…" or "Export from…" begins.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartFrom {
    Continue,
    Now,
    At(DateTime<Utc>),
}

impl StartFrom {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "continue" => Ok(Self::Continue),
            "now" => Ok(Self::Now),
            t => DateTime::parse_from_rfc3339(t)
                .map(|t| Self::At(t.with_timezone(&Utc)))
                .map_err(|_| format!("from: {t:?} is not \"continue\", \"now\" or an RFC 3339 time")),
        }
    }
}

/// Body of `POST /api/audit/export/start`: `continue`, `now` or an RFC 3339 time.
#[derive(Debug, Clone, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditExportStart {
    pub from: String,
}

/// The last "Send test record": the `audit_export_last_test` setting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct ExportTestResult {
    #[schemars(with = "String")]
    pub at: DateTime<Utc>,
    pub ok: bool,
    pub status: Option<u16>,
    pub millis: u64,
    pub error: Option<String>,
}

/// Heartbeat `audit_content`: devices add clipboard text up to `max` bytes to their audit calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditContent {
    pub on: bool,
    pub max: u64,
}

/// `GET /api/audit/export`.
#[derive(Debug, Serialize, JsonSchema)]
pub struct AuditExportResponse {
    /// The chart's endpoint; `None`: not configured, the export is off.
    pub endpoint: Option<String>,
    pub settings: AuditExportSettings,
    /// `not_configured`, `stopped`, `sending` or `failing`.
    pub state: String,
    /// Started in the console; can be true while `not_configured` (the endpoint was removed), so Stop stays reachable.
    pub running: bool,
    pub position: Option<ExportPositions>,
    /// Seconds between the database time and `position.through`, while sending.
    pub lag_secs: Option<i64>,
    pub last_test: Option<ExportTestResult>,
    /// Kinds the last purge kept because of the export position: the position time (Unix seconds).
    pub purge_held: BTreeMap<String, i64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(s: &str) -> DateTime<Utc> {
        DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
    }

    #[test]
    fn settings_default_and_cap_range() {
        let s = AuditExportSettings::default();
        assert!(s.kinds.get(AuditKind::Alarm) && !s.content && s.content_cap_kib == 64);
        assert!(AuditExportSettings { content_cap_kib: 0, ..s }.validate().is_err());
        assert!(AuditExportSettings { content_cap_kib: 1025, ..s }.validate().is_err());
        assert!(AuditExportSettings { content_cap_kib: 1024, ..s }.validate().is_ok());
        let stored: AuditExportConfig = serde_json::from_str(r#"{"settings":{"kinds":{"alarm":false}},"running":true}"#).unwrap();
        assert!(!stored.settings.kinds.get(AuditKind::Alarm) && stored.settings.kinds.get(AuditKind::Conn), "a missing kind is on");
        assert!(serde_json::from_str::<AuditExportSettings>(r#"{"kinds":{},"contnet":true}"#).is_err(), "typos are refused");
    }

    #[test]
    fn positions_order_by_time_then_guid() {
        let a = ExportPosition::after(t("2026-12-01T10:00:00Z"), &[0x01, 0xff]);
        let b = ExportPosition::after(t("2026-12-01T10:00:00Z"), &[0x02, 0x00]);
        let c = ExportPosition::at(t("2026-12-01T10:00:01Z"));
        assert!(a < b && b < c);
        assert!(ExportPosition::at(t("2026-12-01T10:00:00Z")) < a, "the start of a time is before its rows");
        assert_eq!(a.guid_bytes(), vec![0x01, 0xff]);
        assert_eq!(ExportPosition::at(c.t).guid_bytes(), vec![0u8; 16]);
        let p = ExportPositions::starting(3, c.t);
        assert_eq!((p.epoch, p.kinds.len(), p.kinds["conn"].clone()), (3, 6, c));
    }

    #[test]
    fn start_from_takes_continue_now_or_a_time() {
        assert!(matches!(StartFrom::parse("continue"), Ok(StartFrom::Continue)));
        assert!(matches!(StartFrom::parse("now"), Ok(StartFrom::Now)));
        assert!(matches!(StartFrom::parse("2026-12-01T10:02:00+08:00"), Ok(StartFrom::At(x)) if x == t("2026-12-01T02:02:00Z")));
        assert!(StartFrom::parse("yesterday").is_err());
    }
}
