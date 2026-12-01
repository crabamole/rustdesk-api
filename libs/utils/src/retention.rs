//! Audit log retention policy (rustdesk docs/design-audit-retention.md §2).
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

/// Days each kind is kept; 0 keeps every row. A kind missing in stored JSON takes its default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(default)]
pub struct AuditRetention {
    pub conn: u32,
    pub file: u32,
    pub login: u32,
    pub alarm: u32,
    pub clipboard: u32,
    pub console: u32,
}

impl Default for AuditRetention {
    fn default() -> Self {
        Self { conn: 365, file: 365, login: 365, alarm: 365, clipboard: 365, console: 730 }
    }
}

/// `PUT /api/audit/retention` body; a kind left out keeps its value.
#[derive(Debug, Clone, Default, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AuditRetentionUpdate {
    pub conn: Option<u32>,
    pub file: Option<u32>,
    pub login: Option<u32>,
    pub alarm: Option<u32>,
    pub clipboard: Option<u32>,
    pub console: Option<u32>,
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

    pub fn days(&self, kind: AuditKind) -> u32 {
        match kind {
            AuditKind::Conn => self.conn, AuditKind::File => self.file, AuditKind::Login => self.login,
            AuditKind::Alarm => self.alarm, AuditKind::Clipboard => self.clipboard, AuditKind::Console => self.console,
        }
    }

    /// `self` with `u` applied; the first out-of-range value is an error and nothing changes.
    pub fn apply(&self, u: &AuditRetentionUpdate) -> Result<Self, String> {
        let next = Self {
            conn: u.conn.unwrap_or(self.conn),
            file: u.file.unwrap_or(self.file),
            login: u.login.unwrap_or(self.login),
            alarm: u.alarm.unwrap_or(self.alarm),
            clipboard: u.clipboard.unwrap_or(self.clipboard),
            console: u.console.unwrap_or(self.console),
        };
        for kind in AuditKind::ALL {
            let d = next.days(kind);
            if d != 0 && !(MIN_DAYS..=MAX_DAYS).contains(&d) {
                return Err(format!("{}: {d} days is out of range (0, or {MIN_DAYS} to {MAX_DAYS})", kind.key()));
            }
        }
        Ok(next)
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
    fn missing_kinds_take_the_default() {
        let r: AuditRetention = serde_json::from_str(r#"{"clipboard":30}"#).unwrap();
        assert_eq!(r.clipboard, 30);
        assert_eq!(r.conn, 365);
        assert_eq!(r.console, 730);
    }

    #[test]
    fn apply_keeps_kinds_left_out_and_refuses_out_of_range() {
        let r = AuditRetention::defaults();
        let next = r.apply(&AuditRetentionUpdate { file: Some(0), ..Default::default() }).unwrap();
        assert_eq!((next.file, next.conn), (0, 365));
        assert!(r.apply(&AuditRetentionUpdate { login: Some(6), ..Default::default() }).unwrap_err().starts_with("login:"));
        assert!(r.apply(&AuditRetentionUpdate { alarm: Some(3651), ..Default::default() }).is_err());
        assert!(r.apply(&AuditRetentionUpdate { alarm: Some(7), ..Default::default() }).is_ok());
    }
}
