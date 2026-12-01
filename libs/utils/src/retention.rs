//! Audit log retention policy (rustdesk docs/design-audit-retention.md §2): one limit for every audit log.
use std::collections::BTreeMap;

use rocket_okapi::okapi::schemars;
use rocket_okapi::JsonSchema;
use serde::{Deserialize, Serialize};

/// One kind of audit log and its table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuditKind { Conn, File, Login, Alarm, Clipboard, Console }

impl AuditKind {
    pub const ALL: [AuditKind; 6] = [Self::Conn, Self::File, Self::Login, Self::Alarm, Self::Clipboard, Self::Console];

    pub fn key(self) -> &'static str {
        match self {
            Self::Conn => "conn", Self::File => "file", Self::Login => "login",
            Self::Alarm => "alarm", Self::Clipboard => "clipboard", Self::Console => "console",
        }
    }

    pub fn table(self) -> &'static str {
        match self {
            Self::Conn => "audit_conn_event", Self::File => "audit_file", Self::Login => "audit_login",
            Self::Alarm => "audit_alarm", Self::Clipboard => "audit_clipboard", Self::Console => "audit_console",
        }
    }

    pub fn from_key(key: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.key() == key)
    }
}

pub const MIN_DAYS: u32 = 7;
pub const MAX_DAYS: u32 = 3650;
pub const DEFAULT_DAYS: u32 = 365;

/// The `audit_retention` setting: days every audit log is kept; 0 keeps every row. Unknown fields
/// are ignored, so a stored value without `days` takes the default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AuditRetention {
    pub days: u32,
}

impl Default for AuditRetention {
    fn default() -> Self {
        Self { days: DEFAULT_DAYS }
    }
}

/// `PUT /api/audit/retention` body.
#[derive(Debug, Clone, Copy, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditRetentionUpdate {
    /// 0 keeps every row; otherwise 7 to 3650.
    pub days: u32,
}

/// The last purge: unix seconds and rows deleted per kind key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct AuditPurgeRun {
    pub at: i64,
    pub deleted: BTreeMap<String, u64>,
    /// Kinds whose purge the audit export held back: the export position time (Unix seconds).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub held: BTreeMap<String, i64>,
}

impl AuditRetention {
    pub fn defaults() -> Self {
        Self::default()
    }

    /// 0, or `MIN_DAYS` to `MAX_DAYS`.
    pub fn validate(&self) -> Result<(), String> {
        if self.days != 0 && !(MIN_DAYS..=MAX_DAYS).contains(&self.days) {
            return Err(format!("days: {} is out of range (0, or {MIN_DAYS} to {MAX_DAYS})", self.days));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_parse_from_their_keys() {
        for k in AuditKind::ALL {
            assert_eq!(AuditKind::from_key(k.key()), Some(k));
        }
        assert_eq!(AuditKind::from_key("nope"), None);
        let run: AuditPurgeRun = serde_json::from_str(r#"{"at":1,"deleted":{}}"#).unwrap();
        assert!(run.held.is_empty(), "runs stored before the export have no holds");
    }

    #[test]
    fn stored_json_without_days_takes_the_default() {
        let r: AuditRetention = serde_json::from_str(r#"{"conn":0,"clipboard":30,"console":730}"#).unwrap();
        assert_eq!(r.days, 365, "the per-kind JSON of earlier builds is not read");
        let r: AuditRetention = serde_json::from_str(r#"{"days":30}"#).unwrap();
        assert_eq!(r.days, 30);
    }

    #[test]
    fn days_is_0_or_7_to_3650_and_the_body_takes_only_days() {
        for ok in [0, 7, 365, 3650] {
            assert!(AuditRetention { days: ok }.validate().is_ok(), "{ok}");
        }
        for bad in [1, 6, 3651] {
            assert!(AuditRetention { days: bad }.validate().unwrap_err().starts_with("days:"), "{bad}");
        }
        assert_eq!(serde_json::from_str::<AuditRetentionUpdate>(r#"{"days":30}"#).unwrap().days, 30);
        for bad in [r#"{"clipboard":30}"#, r#"{"days":30,"conn":0}"#, "{}"] {
            assert!(serde_json::from_str::<AuditRetentionUpdate>(bad).is_err(), "{bad}");
        }
    }
}
