// Copyright (c) 2024 Ronan LE MEILLAT for SCTG Development
//
// This file is part of the SCTGDesk project.
//
// SCTGDesk is free software: you can redistribute it and/or modify
// it under the terms of the Affero General Public License version 3 as
// published by the Free Software Foundation.
//
// SCTGDesk is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// Affero General Public License for more details.
//
// You should have received a copy of the Affero General Public License
// along with SCTGDesk. If not, see <https://www.gnu.org/licenses/agpl-3.0.html>.
use std::collections::{HashMap, BTreeMap};
use std::fmt;
use std::sync::Arc;

use oauth2::oauth_provider::OAuthProvider;
use rocket_okapi::okapi::schemars;
use rocket_okapi::JsonSchema;
use serde::de::Visitor;
use serde::{Deserialize, Deserializer, Serialize};

use crate::Token;

pub type SessionId = u64;
pub type UserId = Vec<u8>;

struct BoolVisitor;

impl<'de> Visitor<'de> for BoolVisitor {
    type Value = Option<bool>;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("a boolean or a string 'true', 'false', '0', '1'")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(Some(value))
    }

    fn visit_str<E>(self, value: &str) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        match value {
            "true" | "1" => Ok(Some(true)),
            "false" | "0" => Ok(Some(false)),
            _ => Err(serde::de::Error::custom(
                "expected 'true', 'false', '0', '1'",
            )),
        }
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(None)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E>
    where
        E: serde::de::Error,
    {
        Ok(None)
    }
}

fn from_str_to_bool<'de, D>(deserializer: D) -> Result<Option<bool>, D::Error>
where
    D: Deserializer<'de>,
{
    deserializer.deserialize_any(BoolVisitor)
}

fn from_bool_to_str<S>(val: &Option<bool>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match val {
        Some(true) => serializer.serialize_str("true"),
        Some(false) => serializer.serialize_str("false"),
        None => serializer.serialize_none(),
    }
}
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, Default, JsonSchema)]
pub struct AddressBook {
    pub ab: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub owner: Option<Vec<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<u32>,
}

impl AddressBook {
    pub fn empty() -> Self {
        Self {
            ab: "{}".to_string(),
            name: None,
            owner: None,
            rule: None,
        }
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct SystemInfo {
    pub cpu: Option<String>,
    pub hostname: Option<String>,
    pub id: Option<String>,
    pub memory: Option<String>,
    pub os: Option<String>,
    pub username: Option<String>,
    pub uuid: Option<String>,
    pub version: Option<String>,
    pub ip: Option<String>,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct LoginRequest {
    pub username: String,
    pub password: String,
    pub id: String,
    pub uuid: String,
}

#[derive(Deserialize, Serialize, Debug, JsonSchema, Clone, Default)]
pub struct UserInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    pub admin: bool
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct LoginReply {
    #[serde(rename = "type")]
    pub response_type: String,
    pub user: UserInfo,
    pub access_token: Token,
}
#[derive(Serialize, Debug, JsonSchema)]
pub struct LogoutReply {
    pub data: String,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct CurrentUserRequest {
    pub id: String,
    pub uuid: String,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct CurrentUserResponse {
    pub error: bool,
    #[serde(flatten)]
    pub data: UserInfo,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct AbRequest {
    pub data: String,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct AuditRequest {
    #[serde(default)]
    #[serde(rename = "Id")]
    pub id_: usize,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub uuid: String,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct AuditConnRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub conn_id: i64,
    #[serde(default)]
    pub session_id: u64,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub ip: String,
    #[serde(default)]
    pub action: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub os_login: Option<String>,
    #[serde(default)]
    pub conn_audit_ref: Option<String>,
    #[serde(default)]
    pub note: Option<String>,
    /// `authorized` record: `[controller id, controller name]`.
    #[serde(default)]
    pub peer: Option<Vec<String>>,
    /// `authorized` record: 0 remote desktop, 1 file transfer, 2 port forward, 3 camera, 4 terminal.
    #[serde(default, rename = "type")]
    pub conn_type: Option<i16>,
    #[serde(default)]
    pub primary_auth: Option<i32>,
    #[serde(default)]
    pub two_factor: Option<i32>,
}

/// `PUT /api/audit` body (spec §8): end-of-session note by GUID.
#[derive(Deserialize, Debug, JsonSchema)]
pub struct AuditNoteRequest {
    pub guid: String,
    #[serde(default)]
    pub note: String,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct AuditFileRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub peer_id: String,
    #[serde(default)]
    pub conn_id: i64,
    #[serde(default, rename = "type")]
    pub file_type: i8,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub is_file: bool,
    #[serde(default)]
    pub info: String,
    #[serde(default)]
    pub nonce: String,
}

#[derive(Deserialize, Debug, JsonSchema)]
pub struct AuditAlarmRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub typ: i8,
    #[serde(default)]
    pub info: String,
    #[serde(default)]
    pub conn_id: i64,
    #[serde(default)]
    pub nonce: String,
    #[serde(default)]
    pub conn_audit_ref: Option<String>,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditRefResponse {
    #[serde(rename = "ref")]
    pub conn_ref: String,
    /// The viewer is the device's owner; the device admits it without a password.
    pub same_user: bool,
    /// The key that signed the owner's login (base64); the device compares it with its own.
    pub owner_pk: String,
}

/// `GET /api/audits/*` query parameters (audit-api-spec.md §9.1), normalised server-side.
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditQuery {
    pub offset: i64,
    pub limit: i64,
    pub created_at: Option<String>,
    pub pattern: Option<String>,
    pub conn_type: Option<i16>,
}

/// Ours: extra filters of `GET /api/audits/conn` (docs/design-console-activity.md).
#[derive(Default, Debug)]
pub struct AuditConnFilter {
    /// LIKE pattern on the viewer's user name.
    pub user: Option<String>,
    /// LIKE pattern on the viewer ID, viewer name or address.
    pub viewer: Option<String>,
    /// Connections open at any time in [from, to] (Unix seconds).
    pub from: Option<i64>,
    pub to: Option<i64>,
}

/// `GET /api/audits/conn` row (audit-api-spec.md §9.2).
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditConnLog {
    pub guid: String,
    pub remote: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_name: Option<String>,
    /// Viewer machine from the session user's latest login on that viewer ID (self-reported).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_os: Option<String>,
    /// Client address of that login; the session's own address is `ip`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_login_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    // Absent (not null) so `audits.py` prints "Not Logged In" only when this key is missing.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conn_type: Option<i16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_auth: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub two_factor: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conn_id: Option<i64>,
    pub created_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end_time: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    pub active: bool,
    /// An admin asked the device to close this connection.
    pub disconnect_requested: bool,
    /// The device sent a heartbeat in the last 60 s (the device list's online rule).
    pub device_online: bool,
    /// The device's last heartbeat, Unix seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_last_online: Option<i64>,
}

/// `GET /api/audits/conn/<guid>`: one connection and its records, oldest first (docs/design-console-activity.md).
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditConnDetail {
    pub conn: AuditConnLog,
    pub events: Vec<AuditConnEvent>,
    /// More than `AUDIT_CONN_EVENT_LIMIT` events exist; `events` holds the first ones.
    pub truncated: bool,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditConnEvent {
    /// Unix seconds.
    pub time: i64,
    /// `conn`, `file`, `clipboard` or `alarm`.
    pub kind: String,
    pub row: serde_json::Value,
}

pub const AUDIT_CONN_EVENT_LIMIT: usize = 1000;

/// The connection a disconnect request names, for the console log and the endpoint's answer.
#[derive(Debug)]
pub struct AuditConnTarget {
    pub device: String,
    pub conn_id: Option<i64>,
    pub viewer: Option<String>,
    pub user: Option<String>,
    pub ended: bool,
    /// This request set `disconnect_at`; false for a repeat or an ended row.
    pub marked: bool,
}

/// `GET /api/audits/file` row (audit-api-spec.md §9.2).
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditFileLog {
    pub guid: String,
    pub remote: String,
    /// The device's hostname, when it reported one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(rename = "type")]
    pub direction: i16,
    pub path: String,
    pub is_file: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub num: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub files: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    pub created_at: i64,
    /// The connection this record belongs to (docs/design-console-activity.md), or null.
    pub conn: Option<String>,
}

#[derive(Deserialize, JsonSchema)]
pub struct AuditClipboardRequest {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub uuid: String,
    #[serde(default)]
    pub peer_id: String,
    #[serde(default)]
    pub conn_id: i64,
    #[serde(default, rename = "type")]
    pub clipboard_type: i8,
    #[serde(default)]
    pub format: String,
    #[serde(default)]
    pub size: i64,
    /// `type` 2: bytes on the device clipboard before the size limit cut.
    #[serde(default)]
    pub orig_size: Option<i64>,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub info: String,
    #[serde(default)]
    pub nonce: String,
    /// The clipboard text, while the heartbeat's `audit_content` is on (docs/design-audit-export.md).
    /// Passed to the audit export only; never stored or logged.
    #[serde(default)]
    pub content: Option<String>,
    #[serde(default)]
    pub content_truncated: bool,
    /// Older devices: `content` was left out because the call would have exceeded the request limit.
    #[serde(default)]
    pub content_dropped: bool,
}

/// Without the clipboard text: the handler logs requests at debug level.
impl std::fmt::Debug for AuditClipboardRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditClipboardRequest")
            .field("id", &self.id)
            .field("uuid", &self.uuid)
            .field("peer_id", &self.peer_id)
            .field("conn_id", &self.conn_id)
            .field("clipboard_type", &self.clipboard_type)
            .field("format", &self.format)
            .field("size", &self.size)
            .field("orig_size", &self.orig_size)
            .field("truncated", &self.truncated)
            .field("info", &self.info)
            .field("nonce", &self.nonce)
            .field("content_bytes", &self.content.as_ref().map(String::len))
            .field("content_truncated", &self.content_truncated)
            .field("content_dropped", &self.content_dropped)
            .finish()
    }
}

/// `GET /api/audits/clipboard` row (audit-api-spec.md §15).
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditClipboardLog {
    pub guid: String,
    pub remote: String,
    /// The device's hostname, when it reported one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remote_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub peer_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    #[serde(rename = "type")]
    pub direction: i16,
    pub format: String,
    pub size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub orig_size: Option<i64>,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ip: Option<String>,
    pub created_at: i64,
    /// The connection this record belongs to (docs/design-console-activity.md), or null.
    pub conn: Option<String>,
}

/// `GET /api/audits/alarm` row (audit-api-spec.md §9.2).
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditAlarmLog {
    pub guid: String,
    pub typ: i16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub info: serde_json::Value,
    pub created_at: i64,
    /// The connection this record belongs to (docs/design-console-activity.md), or null.
    pub conn: Option<String>,
}

/// `GET /api/audits/login` row: one OIDC login and how it ended.
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditLoginLog {
    pub guid: String,
    pub created_at: i64,
    /// `ok`, `idp_denied`, `idp_error`, `inactive` or `refused`.
    pub outcome: String,
    pub detail: String,
    /// `native`, `web` or `console`.
    pub client: String,
    pub user: String,
    /// Self-reported by the client when it started the login.
    pub rustdesk_id: String,
    pub hostname: String,
    pub os: String,
    pub ip: String,
}

/// A login's outcome, written to `audit_login`.
#[derive(Debug, Default)]
pub struct LoginRecord {
    pub outcome: &'static str,
    pub detail: String,
    pub client: &'static str,
    /// OIDC subject; links the row to the account when it exists.
    pub sub: Option<String>,
    pub user_name: String,
    pub rustdesk_id: String,
    pub hostname: String,
    pub os: String,
    pub ip: String,
}

/// `GET /api/audits/console` row (audit-api-spec.md §9.2).
#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditConsoleLog {
    pub guid: String,
    pub typ: i16,
    pub iop: i16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operator: Option<String>,
    pub info: serde_json::Value,
    pub created_at: i64,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct AuditPage<T> {
    pub total: i64,
    pub data: Vec<T>,
}

/// `GET /api/viewers` row: a machine known only from its users' logins. Times are Unix seconds.
#[derive(Serialize, Debug, JsonSchema)]
pub struct ViewerDevice {
    pub id: String,
    pub hostname: String,
    pub os: String,
    /// Client address of the latest login, resolved through trusted proxies.
    pub login_ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    pub first_seen: i64,
    pub last_login: i64,
    pub last_seen: i64,
}

/// Device, connection and alarm counts of the dashboard.
#[derive(Serialize, Debug, JsonSchema)]
pub struct OverviewCounts {
    pub devices: OverviewDevices,
    /// Connection records with no end time.
    pub connections_active: i64,
    /// Alarm records of the last 24 hours.
    pub alarms_24h: i64,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct OverviewDevices {
    pub total: i64,
    /// Seen in the last 60 seconds, the rule of the device list's `online` filter.
    pub online: i64,
    /// Waiting for admission (`admission = 0`).
    pub pending: i64,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct OverviewExport {
    /// `not_configured`, `stopped`, `sending` or `failing`.
    pub state: String,
    pub lag_secs: Option<i64>,
}

/// Server switches set in the chart; read-only.
#[derive(Serialize, Debug, JsonSchema)]
pub struct OverviewSettings {
    /// `DEVICE_ADMISSION=Y`.
    pub device_admission: bool,
    /// `ADMISSION_WEBHOOK_URL` set (with device admission on).
    pub admission_webhook: bool,
    /// `SAME_USER_ACCESS=Y`.
    pub same_user_access: bool,
    /// `OAUTH2_CREATE_USER=1`.
    pub oauth2_create_user: bool,
    /// `AUDIT_EXPORT_ENDPOINT` set.
    pub audit_export: bool,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct Overview {
    #[serde(flatten)]
    pub counts: OverviewCounts,
    pub export_status: OverviewExport,
    pub settings: OverviewSettings,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct ViewerList {
    pub total: i64,
    pub data: Vec<ViewerDevice>,
}

// {
//    peers: [{id: "abcd", username: "", hostname: "", platform: "", alias: "", tags: ["", "", ...]}, ...],
//    tags: [],
// }

#[derive(Serialize, Debug, JsonSchema)]
pub struct Ab {
    pub tags: Vec<String>,
    pub peers: Vec<AbPeer>,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct AbGetResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    pub data: String,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct AbPersonal {
    pub guid: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbSettingsResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub max_peer_one_ab: u32,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbProfile {
    pub guid: String,
    pub name: String,
    pub owner: String,
    pub note: Option<String>,
    pub rule: u32,
}

impl Default for AbProfile {
    fn default() -> Self {
        AbProfile {
            guid: "".to_string(),
            name: "".to_string(),
            owner: "".to_string(),
            note: None,
            rule: 0,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbSharedProfilesResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub total: u32,
    pub data: Vec<AbProfile>,
}

impl Default for AbSharedProfilesResponse {
    fn default() -> Self {
        AbSharedProfilesResponse {
            error: None,
            total: 0,
            data: Vec::new(),
        }
    }
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbPeer {
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub platform: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
    #[serde(
        rename = "forceAlwaysRelay",
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "from_str_to_bool",
        serialize_with = "from_bool_to_str"
    )]
    pub force_always_relay: Option<bool>,
    #[serde(rename = "rdpPort")]
    pub rdp_port: Option<String>,
    #[serde(rename = "rdpUsername", skip_serializing_if = "Option::is_none")]
    pub rdp_username: Option<String>,
    #[serde(rename = "loginName", skip_serializing_if = "Option::is_none")]
    pub login_name: Option<String>, //login username
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "from_str_to_bool",
        serialize_with = "from_bool_to_str"
    )]
    pub same_server: Option<bool>,
}
impl Default for AbPeer {
    fn default() -> Self {
        AbPeer {
            id: "".to_string(),
            hash: Some("".to_string()),
            password: Some("".to_string()),
            username: Some("".to_string()),
            hostname: Some("".to_string()),
            platform: Some("".to_string()),
            alias: Some("".to_string()),
            tags: Some(Vec::new()),
            force_always_relay: Some(false),
            rdp_port: Some("".to_string()),
            rdp_username: Some("".to_string()),
            login_name: Some("".to_string()),
            same_server: None,
        }
    }
}

impl AbPeer {
    pub fn default_test() -> Self {
        AbPeer {
            id: "123456789".to_string(),
            hash: Some("0".to_string()),
            password: Some("none".to_string()),
            username: Some("someone".to_string()),
            hostname: Some("unknown".to_string()),
            platform: Some("windows".to_string()),
            alias: Some("Test peer".to_string()),
            tags: Some(Vec::new()),
            force_always_relay: Some(false),
            rdp_port: Some("".to_string()),
            rdp_username: Some("".to_string()),
            login_name: Some("user".to_string()),
            same_server: None,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbTag {
    pub name: String,
    pub color: u32,
}
impl Default for AbTag {
    fn default() -> Self {
        AbTag {
            name: "TAG1".to_string(),
            color: 4288585374,
        }
    }
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbTagRenameRequest {
    pub old: String,
    pub new: String,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct AbPeersResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub total: u32,
    pub data: Vec<AbPeer>,
}
impl Default for AbPeersResponse {
    fn default() -> Self {
        AbPeersResponse {
            error: None,
            total: 0,
            data: Vec::new(),
        }
    }
}
impl AbPeersResponse {
    pub fn default_test() -> Self {
        AbPeersResponse {
            error: None,
            total: 1,
            data: vec![AbPeer::default_test()],
        }
    }
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct HeartbeatRequest {
    pub id: String,
    pub modified_at: u64,
    pub uuid: String,
    pub ver: u32,
    /// Live connection ids; absent when the device has none.
    #[serde(default)]
    pub conns: Vec<i64>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct SystemInfoRequest {
    pub cpu: String,
    pub hostname: String,
    pub id: String,
    pub memory: String,
    pub os: String,
    pub username: String,
    pub uuid: String,
    pub version: String,
}

#[derive(Serialize, Debug, JsonSchema)]
pub struct UsersResponse {
    pub msg: String,
    pub total: u32,
    pub data: String,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct User {
    name: String,
    password: String,
    #[serde(rename = "confirm-password")]
    confirm_password: String,
    email: String,
    is_admin: bool,
    #[serde(rename = "group_name")]
    group_name: String,
    note: String,
}

#[derive(Serialize, Deserialize, Debug, JsonSchema)]
pub struct UpdateUserRequest {
    pub uuid: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub is_admin: Option<bool>,
    #[serde(default, rename = "group_name", skip_serializing_if = "Option::is_none")]
    pub group_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<i32>,
}
impl Default for UpdateUserRequest {
    fn default() -> Self {
        UpdateUserRequest {
            uuid: uuid::Uuid::new_v4().to_string(),
            name: None,
            email: None,
            is_admin: None,
            group_name: None,
            note: None,
            status: None,
        }
    }
}
#[derive(Serialize, Deserialize, Clone, JsonSchema, Debug)]
pub struct OidcDeviceInfo {
    pub name: String,
    pub os: String,
    pub r#type: String,
}

impl Default for OidcDeviceInfo {
    fn default() -> Self {
        OidcDeviceInfo {
            name: "".to_string(),
            os: "".to_string(),
            r#type: "".to_string(),
        }
    }
}
#[derive(Serialize, Deserialize, JsonSchema, Debug)]
pub struct OidcAuthRequest {
    #[serde(rename = "deviceInfo")]
    pub device_info: OidcDeviceInfo,
    pub id: String,
    pub op: String,
    pub uuid: String,
    #[serde(default, rename = "returnTo")]
    pub return_to: String,
    #[serde(default, rename = "codeChallenge")]
    pub code_challenge: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Clone, Debug)]
pub struct OidcAuthUrl {
    pub code: String,
    pub url: String,
}

#[derive(Serialize, Deserialize, JsonSchema, Debug, Clone)]
pub struct OidcTokenRequest {
    pub result: String,
    #[serde(rename = "codeVerifier")]
    pub code_verifier: String,
    pub id: String,
    pub uuid: String,
    /// Device's signature of its owner proof (`device_owner`); empty for viewers and stock clients.
    #[serde(rename = "ownerSignature", default)]
    pub owner_signature: String,
    /// Base64 key that signed `owner_signature` when the device's key changed; empty otherwise.
    #[serde(rename = "ownerPk", default)]
    pub owner_pk: String,
}

// OIDC response
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize, JsonSchema)]
#[repr(i32)]
pub enum OidcUserStatus {
    Disabled = 0,
    Normal = 1,
    Unverified = -1,
}
impl Default for OidcUserStatus {
    fn default() -> Self {
        OidcUserStatus::Normal
    }
}
impl Into<i32> for OidcUserStatus {
    fn into(self) -> i32 {
        self as i32
    }
}

impl Into<i64> for OidcUserStatus {
    fn into(self) -> i64 {
        self as i64
    }
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct OidcResponse {
    pub access_token: String,
    #[serde(rename = "type")]
    pub type_field: String,
    pub tfa_type: String,
    pub secret: String,
    pub user: OidcUser,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct OidcUser {
    pub name: String,
    pub email: String,
    pub note: String,
    pub status: i64,
    pub info: OidcUserInfo,
    pub is_admin: bool,
    pub third_auth_type: String,
}

#[derive(Debug, Serialize, Deserialize, JsonSchema)]
pub struct OidcUserInfo {
    pub email_verification: bool,
    pub email_alarm_notification: bool,
    pub login_device_whitelist: Vec<String>,
    pub other: HashMap<String, String>,
}

#[derive(Clone)]
pub struct OidcState {
    pub id: String,           // is id of the Rustdesk client
    pub uuid: String,         // is uuid of the Rustdesk client
    pub code: Option<String>, // is openid_code
    pub auth_token: Option<String>,
    pub redirect_url: Option<String>,
    pub callback_url: Option<String>,
    pub provider: Option<Arc<dyn OAuthProvider>>,
    pub sub: Option<String>, // is the OIDC subject, the user's identity
    pub name: Option<String>,
    pub email: Option<String>,
    /// When the login started (Unix seconds); pending logins expire.
    pub created_at: u64,
    /// Where the callback sends the one-time result: the starter's loopback or page.
    pub return_to: String,
    /// PKCE challenge of the starter; its verifier redeems the result.
    pub code_challenge: String,
    pub provider_login: Option<oauth2::pkce::ProviderLogin>,
    /// One-time value handed to `return_to`, and when it was issued (Unix seconds).
    pub result: Option<String>,
    pub result_at: u64,
    /// What the starting client said it is, and where it asked from; recorded for the viewer list.
    pub device_name: String,
    pub device_os: String,
    pub requester_ip: Option<String>,
    /// `client` for native RustDesk clients, other values for browsers.
    pub device_type: String,
    /// The login code (`oidc_login.code`), the owner proof's challenge.
    pub login_code: String,
}
impl Default for OidcState {
    fn default() -> Self {
        OidcState {
            id: "".to_string(),
            uuid: "".to_string(),
            code: None,
            auth_token: None,
            redirect_url: None,
            callback_url: None,
            provider: None,
            sub: None,
            name: None,
            email: None,
            created_at: 0,
            return_to: String::new(),
            code_challenge: String::new(),
            provider_login: None,
            result: None,
            result_at: 0,
            device_name: String::new(),
            device_os: String::new(),
            requester_ip: None,
            device_type: String::new(),
            login_code: String::new(),
        }
    }
}

#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
pub struct OidcTokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub id_token: String,
}

#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
struct JwtClaims {
    sub: String,
    email: String,
    name: String,
    iat: i64,
    exp: i64,
    iss: String,
    aud: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AddUserRequest {
    pub name: String,
    pub email: String,
    pub is_admin: bool,
    pub group_name: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct EnableUserRequest {
    pub rows: Vec<String>,
    pub disable: bool,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct Provider {
    name: String,
    order_index: u32,
    enabled: bool,
    client_id: String,
    client_secret: String,
    authorization_endpoint: String,
    token_endpoint: String,
    userinfo_endpoint: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct UserListResponse {
    pub guid: String,
    pub name: String,
    pub email: String,
    pub note: Option<String>,
    pub status: i32,
    pub group_name: String,
    pub is_admin: bool,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct UserList {
    pub msg: String,
    pub total: u32,
    pub data: Vec<UserListResponse>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct SoftwareVersionResponse {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct PeersResponse {
    pub msg: String,
    pub total: u32,
    pub data: Vec<Peer>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema, Debug, Default)]
pub struct PeerInfo {
    pub cpu: Option<String>,
    pub hostname: Option<String>,
    pub id: Option<String>,
    pub memory: Option<String>,
    pub os: Option<String>,
    pub username: Option<String>,
    pub version: Option<String>,
    pub ip: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct Peer{
    pub guid: String,
    pub id: String,
    pub status: i32,
    pub strategy_name: String,
    pub last_online: String,
    pub info: PeerInfo,
    pub admission: Admission,
    /// When the admission webhook was last called for this device, and its result.
    pub admission_webhook_at: Option<String>,
    pub admission_webhook_result: Option<String>,
}

/// One device for the console's device page (design-console-devices.md).
#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct PeerDetail {
    #[serde(flatten)]
    pub peer: Peer,
    pub created_at: Option<String>,
    pub admission_at: Option<String>,
    pub admission_by: Option<String>,
    /// The user whose live login owns the device (rustdesk design-same-user-access.md), if any.
    pub signed_in: Option<String>,
    pub same_user_access: bool,
    pub policy: PeerPolicyState,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct PeerPolicyState {
    pub name: String,
    /// The policy stamp the device reported in its last heartbeat.
    pub policy_modified_at: Option<i64>,
    /// None when the device has reported no stamp.
    pub up_to_date: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct GroupsResponse {
    pub msg: String,
    pub total: u32,
    pub data: Vec<Group>,
}

pub type GroupInfo = String;
#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct Group {
    pub guid: String,
    pub name: String,
    pub team: String,
    pub created_at: String,
    pub access_to: Vec<String>,
    pub accessed_from: Vec<String>,
    pub note: Option<String>,
    pub info: GroupInfo,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbSharedAddRequest {
    pub name: String,
    pub note: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbRule {
    pub guid: String,
    pub user: Option<String>,
    pub group: Option<String>,
    pub rule: u32,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbRulesResponse {
    pub msg: String,
    pub total: u32,
    pub data: Vec<AbRule>,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbRuleAddRequest {
    pub guid: String, // address book guid
    pub user: Option<String>, // user=None and group=None means all users
    pub group: Option<String>,
    pub rule: u32,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct AbRuleDeleteRequest {
    pub guid: String, // rule guid
}

#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
pub struct AddGoupRequest {
    pub name: String,
    pub note: String,
    pub allowed_outgoings: Vec<String>,
    pub allowed_incomings: Vec<String>,
}

#[derive(Debug, Serialize, Deserialize, Clone, JsonSchema)]
pub struct UpdateGoupRequest {
    pub guid: String,
    pub name: String,
    pub note: String,
    pub allowed_outgoings: Vec<String>,
    pub allowed_incomings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, Default)]
pub struct AbSharedNameRequest {
    pub name: Option<String>,
    pub note: Option<String>,
    pub guid: String,
}

#[derive(Serialize, Deserialize, Clone, JsonSchema)]
pub struct DeleteUserRequest {
    pub rows: Vec<String>,
}

/// One setting the device policy can manage.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct PolicyKeyInfo {
    pub key: String,
    pub label: String,
    pub values: Vec<String>,
}

/// A strategy in `GET /api/strategies` (Pro's `strategies.py list` reads `guid` and `name`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
pub struct StrategySummary {
    pub guid: String,
    pub name: String,
    /// Epoch milliseconds; devices report the value they last received.
    pub modified_at: i64,
}

/// A strategy with its managed options. A key missing from `options` is not managed;
/// `""` resets it to the device's default.
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
pub struct Strategy {
    pub guid: String,
    pub name: String,
    pub modified_at: i64,
    pub options: BTreeMap<String, String>,
    /// The settings a policy may manage, for the webconsole.
    pub keys: Vec<PolicyKeyInfo>,
}

#[derive(Debug, Deserialize, JsonSchema)]
pub struct UpdateStrategyRequest {
    pub options: BTreeMap<String, String>,
}

/// A device's admission state (rustdesk docs/design-device-admission.md); `peer.admission`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Admission {
    Pending,
    Admitted,
    Rejected,
}

impl Admission {
    pub fn code(self) -> i16 {
        match self {
            Admission::Pending => 0,
            Admission::Admitted => 1,
            Admission::Rejected => 2,
        }
    }

    pub fn from_code(code: i16) -> Option<Self> {
        match code {
            0 => Some(Admission::Pending),
            1 => Some(Admission::Admitted),
            2 => Some(Admission::Rejected),
            _ => None,
        }
    }
}

/// Reply to `/api/heartbeat`; the client applies `strategy` when present (`hbbs_http/sync.rs`).
#[derive(Debug, PartialEq, Serialize, JsonSchema)]
pub struct HeartbeatResponse {
    pub modified_at: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<StrategyPush>,
    /// Connection ids the device closes (audit-api-spec.md §10).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disconnect: Vec<i64>,
    /// The device's admission state, only with DEVICE_ADMISSION=Y (rustdesk docs/design-device-admission.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub admission: Option<Admission>,
    /// Clipboard text devices add to their clipboard audit calls (docs/design-audit-export.md); absent: off.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub audit_content: Option<crate::audit_export::AuditContent>,
}

/// Body of `POST /api/peers/<id>/admission`.
#[derive(Debug, Deserialize, JsonSchema)]
pub struct AdmissionRequest {
    pub admission: Admission,
}

#[derive(Debug, PartialEq, Serialize, JsonSchema)]
pub struct StrategyPush {
    pub config_options: BTreeMap<String, String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_clipboard_request_never_prints_its_text() {
        let r: AuditClipboardRequest = serde_json::from_str(r#"{"id":"d","type":1,"content":"secret text","content_truncated":true}"#).unwrap();
        assert_eq!((r.content.as_deref(), r.content_truncated, r.content_dropped), (Some("secret text"), true, false));
        let printed = format!("{r:?}");
        assert!(!printed.contains("secret"), "{printed}");
        assert!(printed.contains("content_bytes: Some(11)"), "{printed}");
    }

    // --- BoolVisitor / from_str_to_bool / from_bool_to_str ---

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct BoolWrapper {
        #[serde(deserialize_with = "from_str_to_bool", serialize_with = "from_bool_to_str")]
        val: Option<bool>,
    }

    #[test]
    fn bool_deser_from_true_string() {
        let w: BoolWrapper = serde_json::from_str(r#"{"val":"true"}"#).unwrap();
        assert_eq!(w.val, Some(true));
    }

    #[test]
    fn bool_deser_from_false_string() {
        let w: BoolWrapper = serde_json::from_str(r#"{"val":"false"}"#).unwrap();
        assert_eq!(w.val, Some(false));
    }

    #[test]
    fn bool_deser_from_1_string() {
        let w: BoolWrapper = serde_json::from_str(r#"{"val":"1"}"#).unwrap();
        assert_eq!(w.val, Some(true));
    }

    #[test]
    fn bool_deser_from_0_string() {
        let w: BoolWrapper = serde_json::from_str(r#"{"val":"0"}"#).unwrap();
        assert_eq!(w.val, Some(false));
    }

    #[test]
    fn bool_deser_from_bool_true() {
        let w: BoolWrapper = serde_json::from_str(r#"{"val":true}"#).unwrap();
        assert_eq!(w.val, Some(true));
    }

    #[test]
    fn bool_deser_from_bool_false() {
        let w: BoolWrapper = serde_json::from_str(r#"{"val":false}"#).unwrap();
        assert_eq!(w.val, Some(false));
    }

    #[test]
    fn bool_deser_from_null() {
        let w: BoolWrapper = serde_json::from_str(r#"{"val":null}"#).unwrap();
        assert_eq!(w.val, None);
    }

    #[test]
    fn bool_deser_invalid_string() {
        let result: Result<BoolWrapper, _> = serde_json::from_str(r#"{"val":"maybe"}"#);
        assert!(result.is_err());
    }

    #[test]
    fn bool_ser_true() {
        let w = BoolWrapper { val: Some(true) };
        let json = serde_json::to_string(&w).unwrap();
        assert!(json.contains(r#""val":"true""#));
    }

    #[test]
    fn bool_ser_false() {
        let w = BoolWrapper { val: Some(false) };
        let json = serde_json::to_string(&w).unwrap();
        assert!(json.contains(r#""val":"false""#));
    }

    #[test]
    fn bool_ser_none() {
        let w = BoolWrapper { val: None };
        let json = serde_json::to_string(&w).unwrap();
        assert!(json.contains(r#""val":null"#));
    }

    // --- AbPeer serde with BoolVisitor fields ---

    #[test]
    fn ab_peer_serde_roundtrip() {
        let peer = AbPeer::default_test();
        let json = serde_json::to_string(&peer).unwrap();
        let recovered: AbPeer = serde_json::from_str(&json).unwrap();
        assert_eq!(recovered.id, peer.id);
        assert_eq!(recovered.force_always_relay, peer.force_always_relay);
        assert_eq!(recovered.same_server, peer.same_server);
    }

    #[test]
    fn ab_peer_force_relay_serialized_as_string() {
        let peer = AbPeer {
            force_always_relay: Some(true),
            ..AbPeer::default()
        };
        let json = serde_json::to_string(&peer).unwrap();
        assert!(json.contains(r#""forceAlwaysRelay":"true""#));
    }

    #[test]
    fn ab_peer_deser_force_relay_from_string() {
        let json = r#"{"id":"test","forceAlwaysRelay":"true","rdpPort":""}"#;
        let peer: AbPeer = serde_json::from_str(json).unwrap();
        assert_eq!(peer.force_always_relay, Some(true));
    }

    #[test]
    fn ab_peer_deser_force_relay_from_bool() {
        let json = r#"{"id":"test","forceAlwaysRelay":false,"rdpPort":""}"#;
        let peer: AbPeer = serde_json::from_str(json).unwrap();
        assert_eq!(peer.force_always_relay, Some(false));
    }

    #[test]
    fn ab_peer_skip_none_fields() {
        let peer = AbPeer {
            id: "test".to_string(),
            hash: None,
            password: None,
            username: None,
            hostname: None,
            platform: None,
            alias: None,
            tags: None,
            force_always_relay: None,
            rdp_port: None,
            rdp_username: None,
            login_name: None,
            same_server: None,
        };
        let json = serde_json::to_string(&peer).unwrap();
        assert!(!json.contains("hash"));
        assert!(!json.contains("username"));
        assert!(!json.contains("forceAlwaysRelay"));
    }

    // --- AddressBook ---

    #[test]
    fn address_book_empty() {
        let ab = AddressBook::empty();
        assert_eq!(ab.ab, "{}");
        assert!(ab.name.is_none());
        assert!(ab.owner.is_none());
        assert!(ab.rule.is_none());
    }

    #[test]
    fn address_book_serde_roundtrip() {
        let ab = AddressBook {
            ab: r#"{"peers":[],"tags":[]}"#.to_string(),
            name: Some("work".to_string()),
            owner: Some(vec![1, 2, 3]),
            rule: Some(1),
        };
        let json = serde_json::to_string(&ab).unwrap();
        let recovered: AddressBook = serde_json::from_str(&json).unwrap();
        assert_eq!(ab, recovered);
    }

    #[test]
    fn address_book_skip_none_fields() {
        let ab = AddressBook::empty();
        let json = serde_json::to_string(&ab).unwrap();
        assert!(!json.contains("name"));
        assert!(!json.contains("owner"));
        assert!(!json.contains("rule"));
    }

    // --- OidcUserStatus ---

    #[test]
    fn oidc_user_status_into_i32() {
        let disabled: i32 = OidcUserStatus::Disabled.into();
        let normal: i32 = OidcUserStatus::Normal.into();
        let unverified: i32 = OidcUserStatus::Unverified.into();
        assert_eq!(disabled, 0);
        assert_eq!(normal, 1);
        assert_eq!(unverified, -1);
    }

    #[test]
    fn oidc_user_status_into_i64() {
        let normal: i64 = OidcUserStatus::Normal.into();
        assert_eq!(normal, 1);
    }

    #[test]
    fn oidc_user_status_default() {
        assert_eq!(OidcUserStatus::default(), OidcUserStatus::Normal);
    }

    #[test]
    fn oidc_user_status_serde_roundtrip() {
        let status = OidcUserStatus::Disabled;
        let json = serde_json::to_string(&status).unwrap();
        let recovered: OidcUserStatus = serde_json::from_str(&json).unwrap();
        assert_eq!(status, recovered);
    }

    // --- OidcState ---

    #[test]
    fn oidc_state_default() {
        let state = OidcState::default();
        assert_eq!(state.id, "");
        assert_eq!(state.uuid, "");
        assert!(state.code.is_none());
        assert!(state.auth_token.is_none());
        assert!(state.provider.is_none());
    }

    // --- AbProfile ---

    #[test]
    fn ab_profile_default() {
        let p = AbProfile::default();
        assert_eq!(p.guid, "");
        assert_eq!(p.name, "");
        assert_eq!(p.owner, "");
        assert_eq!(p.rule, 0);
        assert!(p.note.is_none());
    }

    #[test]
    fn ab_profile_serde_roundtrip() {
        let p = AbProfile {
            guid: "abc-123".to_string(),
            name: "test ab".to_string(),
            owner: "admin".to_string(),
            note: Some("a note".to_string()),
            rule: 2,
        };
        let json = serde_json::to_string(&p).unwrap();
        let recovered: AbProfile = serde_json::from_str(&json).unwrap();
        assert_eq!(recovered.guid, p.guid);
        assert_eq!(recovered.name, p.name);
        assert_eq!(recovered.rule, p.rule);
    }

    // --- AbTag ---

    #[test]
    fn ab_tag_default() {
        let tag = AbTag::default();
        assert_eq!(tag.name, "TAG1");
        assert_eq!(tag.color, 4288585374);
    }

    #[test]
    fn ab_tag_serde_roundtrip() {
        let tag = AbTag { name: "work".to_string(), color: 123456 };
        let json = serde_json::to_string(&tag).unwrap();
        let recovered: AbTag = serde_json::from_str(&json).unwrap();
        assert_eq!(recovered.name, "work");
        assert_eq!(recovered.color, 123456);
    }

    // --- LoginRequest / LoginReply / CurrentUser ---

    #[test]
    fn login_request_deser() {
        let json = r#"{"username":"admin","password":"pass","id":"123","uuid":"abc-def"}"#;
        let req: LoginRequest = serde_json::from_str(json).unwrap();
        assert_eq!(req.username, "admin");
        assert_eq!(req.id, "123");
    }

    #[test]
    fn current_user_response_flattens_user_info() {
        let resp = CurrentUserResponse {
            error: false,
            data: UserInfo {
                name: "admin".to_string(),
                email: Some("a@b.com".to_string()),
                admin: true,
            },
        };
        let json = serde_json::to_string(&resp).unwrap();
        assert!(json.contains(r#""name":"admin""#));
        assert!(json.contains(r#""error":false"#));
        // flattened, not nested under "data"
        assert!(!json.contains(r#""data":"#));
    }

    // --- UpdateUserRequest ---

    #[test]
    fn update_user_request_default_has_uuid() {
        let req = UpdateUserRequest::default();
        assert!(!req.uuid.is_empty());
        assert!(req.name.is_none());
        assert!(req.status.is_none());
    }

    #[test]
    fn update_user_request_serde_skip_none() {
        let req = UpdateUserRequest {
            uuid: "test-uuid".to_string(),
            name: Some("newname".to_string()),
            ..UpdateUserRequest::default()
        };
        let json = serde_json::to_string(&req).unwrap();
        assert!(json.contains("newname"));
        assert!(!json.contains("email"));
        assert!(!json.contains("password"));
    }

    // --- OidcDeviceInfo ---

    #[test]
    fn oidc_device_info_default() {
        let d = OidcDeviceInfo::default();
        assert_eq!(d.name, "");
        assert_eq!(d.os, "");
        assert_eq!(d.r#type, "");
    }

    // --- AbPeersResponse ---

    #[test]
    fn ab_peers_response_default() {
        let r = AbPeersResponse::default();
        assert!(r.error.is_none());
        assert_eq!(r.total, 0);
        assert!(r.data.is_empty());
    }

    #[test]
    fn ab_peers_response_default_test() {
        let r = AbPeersResponse::default_test();
        assert_eq!(r.total, 1);
        assert_eq!(r.data.len(), 1);
        assert_eq!(r.data[0].id, "123456789");
    }

    // --- AbSharedProfilesResponse ---

    #[test]
    fn ab_shared_profiles_response_default() {
        let r = AbSharedProfilesResponse::default();
        assert!(r.error.is_none());
        assert_eq!(r.total, 0);
        assert!(r.data.is_empty());
    }

    // --- PeerInfo ---

    #[test]
    fn peer_info_default() {
        let p = PeerInfo::default();
        assert!(p.cpu.is_none());
        assert!(p.hostname.is_none());
    }

    // --- EnableUserRequest ---

    #[test]
    fn enable_user_request_serde() {
        let req = EnableUserRequest {
            rows: vec!["user1".to_string(), "user2".to_string()],
            disable: true,
        };
        let json = serde_json::to_string(&req).unwrap();
        let recovered: EnableUserRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(recovered.rows.len(), 2);
        assert!(recovered.disable);
    }

    // --- SoftwareVersionResponse ---

    #[test]
    fn software_version_response_skip_none() {
        let r = SoftwareVersionResponse { server: None, client: Some("1.0".to_string()) };
        let json = serde_json::to_string(&r).unwrap();
        assert!(!json.contains("server"));
        assert!(json.contains(r#""client":"1.0""#));
    }

    // --- AbSharedNameRequest ---

    #[test]
    fn ab_shared_name_request_default() {
        let r = AbSharedNameRequest::default();
        assert!(r.name.is_none());
        assert!(r.note.is_none());
        assert_eq!(r.guid, "");
    }
    #[test]
    fn admission_codes_and_json() {
        for a in [Admission::Pending, Admission::Admitted, Admission::Rejected] {
            assert_eq!(Admission::from_code(a.code()), Some(a));
        }
        assert_eq!(Admission::from_code(3), None);
        assert_eq!(serde_json::to_string(&Admission::Pending).unwrap(), r#""pending""#);
        assert_eq!(serde_json::from_str::<Admission>(r#""rejected""#).unwrap(), Admission::Rejected);
    }
}
