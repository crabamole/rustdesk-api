//! Audit log export (docs/design-audit-export.md): console settings, the stored state and the
//! export position of each kind.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use rocket_okapi::okapi::schemars;
use rocket_okapi::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::retention::AuditKind;

pub const MIN_PAYLOAD_KIB: u32 = 16;
pub const MAX_PAYLOAD_KIB: u32 = 2048;
pub const DEFAULT_PAYLOAD_KIB: u32 = 1024;

/// The stored export settings. Unknown fields are ignored, so settings stored by earlier builds still read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AuditExportSettings {
    /// Clipboard text goes out too (best effort, never stored).
    pub content: bool,
    /// The largest OTLP request the receiver accepts, in KiB (16 to 2048).
    pub payload_kib: u32,
}

impl Default for AuditExportSettings {
    fn default() -> Self {
        Self { content: false, payload_kib: DEFAULT_PAYLOAD_KIB }
    }
}

impl AuditExportSettings {
    /// The payload limit in bytes; a stored value out of range counts as the nearest bound.
    pub fn payload_bytes(&self) -> usize {
        self.payload_kib.clamp(MIN_PAYLOAD_KIB, MAX_PAYLOAD_KIB) as usize * 1024
    }
}

/// Body of `PUT /api/audit/export/settings`.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditExportSettingsUpdate {
    /// Clipboard text goes out too (best effort, never stored).
    pub content: bool,
    /// The largest OTLP request the receiver accepts, in KiB (16 to 2048).
    pub payload_kib: u32,
}

impl AuditExportSettingsUpdate {
    pub fn validate(&self) -> Result<AuditExportSettings, String> {
        if !(MIN_PAYLOAD_KIB..=MAX_PAYLOAD_KIB).contains(&self.payload_kib) {
            return Err(format!("payload_kib: {} is out of range ({MIN_PAYLOAD_KIB} to {MAX_PAYLOAD_KIB})", self.payload_kib));
        }
        Ok(AuditExportSettings { content: self.content, payload_kib: self.payload_kib })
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
    fn settings_read_old_json_and_the_body_takes_content_and_payload() {
        let s = AuditExportSettings::default();
        assert!(!s.content && s.payload_kib == 1024 && s.payload_bytes() == 1024 * 1024);
        let stored: AuditExportConfig = serde_json::from_str(
            r#"{"settings":{"kinds":{"alarm":false},"content":true,"content_cap_kib":128},"running":true,"epoch":2}"#).unwrap();
        assert_eq!((stored.settings, stored.running, stored.epoch), (AuditExportSettings { content: true, payload_kib: 1024 }, true, 2),
            "settings of an earlier build still read");
        assert_eq!(AuditExportSettings { content: false, payload_kib: 0 }.payload_bytes(), 16 * 1024, "a hand-edited value counts as the nearest bound");
        let body: AuditExportSettingsUpdate = serde_json::from_str(r#"{"content":true,"payload_kib":2048}"#).unwrap();
        assert_eq!(body.validate(), Ok(AuditExportSettings { content: true, payload_kib: 2048 }));
        for kib in [15, 2049] {
            assert!(AuditExportSettingsUpdate { content: false, payload_kib: kib }.validate().unwrap_err().starts_with("payload_kib:"), "{kib}");
        }
        for bad in [r#"{"content":true}"#, r#"{"content":true,"payload_kib":64,"content_cap_kib":64}"#, r#"{"kinds":{},"content":true,"payload_kib":64}"#] {
            assert!(serde_json::from_str::<AuditExportSettingsUpdate>(bad).is_err(), "{bad}");
        }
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
