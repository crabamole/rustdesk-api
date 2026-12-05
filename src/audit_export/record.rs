//! Audit rows as OTLP log records. `docs/audit-export.md` is the contract every field here follows.
use opentelemetry_proto::tonic::{
    collector::logs::v1::ExportLogsServiceRequest,
    common::v1::{any_value, AnyValue, ArrayValue, InstrumentationScope, KeyValue, KeyValueList},
    logs::v1::{LogRecord, ResourceLogs, ScopeLogs, SeverityNumber},
    resource::v1::Resource,
};
use serde_json::{json, Value};
use sqlx::types::chrono::{DateTime, Utc};
use state::ExportRow;
use utils::{console_log as c, retention::AuditKind};

/// Semantic-conventions version of the attribute names (`client.address`, `user.name`, `service.*`).
pub const SCHEMA_URL: &str = "https://opentelemetry.io/schemas/1.27.0";
pub const OCSF_VERSION: &str = "1.3.0";
pub const TEST_EVENT: &str = "rustdesk.audit.test";
pub const CONTENT_EVENT: &str = "rustdesk.audit.clipboard.content";

pub fn event_name(kind: AuditKind) -> &'static str {
    match kind {
        AuditKind::Conn => "rustdesk.audit.conn",
        AuditKind::File => "rustdesk.audit.file",
        AuditKind::Login => "rustdesk.audit.login",
        AuditKind::Alarm => "rustdesk.audit.alarm",
        AuditKind::Console => "rustdesk.audit.console",
        AuditKind::Clipboard => "rustdesk.audit.clipboard",
    }
}

/// A 16-byte guid as a UUID, anything else as hex.
pub fn guid_text(guid: &[u8]) -> String {
    uuid::Uuid::from_slice(guid).map(|u| u.to_string()).unwrap_or_else(|_| guid.iter().map(|b| format!("{b:02x}")).collect())
}

/// JSON as an OTLP value; `null` has none (map keys with `null` are left out).
fn any_value(v: &Value) -> Option<AnyValue> {
    use any_value::Value as V;
    let value = match v {
        Value::Null => return None,
        Value::Bool(b) => V::BoolValue(*b),
        Value::Number(n) => match n.as_i64() {
            Some(i) => V::IntValue(i),
            None => V::DoubleValue(n.as_f64().unwrap_or_default()),
        },
        Value::String(s) => V::StringValue(s.clone()),
        Value::Array(a) => V::ArrayValue(ArrayValue { values: a.iter().filter_map(any_value).collect() }),
        Value::Object(o) => V::KvlistValue(KeyValueList { values: o.iter().filter_map(|(k, v)| Some(kv(k, any_value(v)?))).collect() }),
    };
    Some(AnyValue { value: Some(value) })
}

fn kv(key: &str, value: AnyValue) -> KeyValue {
    KeyValue { key: key.to_string(), value: Some(value), ..Default::default() }
}

fn nanos(t: DateTime<Utc>) -> u64 {
    t.timestamp_nanos_opt().and_then(|n| u64::try_from(n).ok()).unwrap_or(0)
}

fn is_role_change(iop: i64) -> bool {
    iop == i64::from(c::IOP_PROMOTE_ADMIN) || iop == i64::from(c::IOP_DEMOTE_ADMIN)
}

fn ocsf_class(kind: AuditKind, f: &Value) -> Option<i64> {
    match kind {
        AuditKind::Conn => Some(4001),
        AuditKind::File => Some(4010),
        AuditKind::Login => Some(3002),
        AuditKind::Alarm => Some(2004),
        AuditKind::Console => (!is_role_change(f.get("iop").and_then(Value::as_i64).unwrap_or(-1))).then_some(3004),
        AuditKind::Clipboard => None,
    }
}

/// Flat attributes: few, semantic-convention names where they exist (a SIEM may index each one).
fn attributes(kind: AuditKind, row: &ExportRow) -> Vec<KeyValue> {
    let f = &row.fields;
    let pick = |name: &'static str, field: &str| (name, f.get(field).cloned().unwrap_or(Value::Null));
    let mut a = vec![("rustdesk.audit.guid", json!(guid_text(&row.guid)))];
    if let Some(class) = ocsf_class(kind, f) {
        a.push(("rustdesk.ocsf.class_uid", json!(class)));
    }
    a.extend(match kind {
        AuditKind::Conn => vec![
            pick("rustdesk.conn.guid", "conn_guid"), pick("rustdesk.conn.action", "action"), pick("rustdesk.device.id", "device_id"),
            pick("rustdesk.peer.id", "peer_id"), pick("user.name", "user"), pick("client.address", "ip"), pick("rustdesk.conn.type", "conn_type"),
        ],
        AuditKind::File => vec![
            pick("rustdesk.device.id", "device_id"), pick("rustdesk.peer.id", "peer_id"), pick("user.name", "user"),
            pick("client.address", "ip"), pick("rustdesk.file.direction", "direction"),
        ],
        AuditKind::Login => vec![
            pick("rustdesk.device.id", "device_id"), pick("user.name", "user"), pick("client.address", "ip"), pick("rustdesk.login.outcome", "outcome"),
        ],
        AuditKind::Alarm => vec![pick("rustdesk.device.id", "device_id"), pick("user.name", "user"), pick("rustdesk.alarm.type", "alarm_type")],
        AuditKind::Console => vec![pick("user.name", "operator"), pick("rustdesk.console.iop", "iop")],
        AuditKind::Clipboard => vec![
            pick("rustdesk.device.id", "device_id"), pick("rustdesk.peer.id", "peer_id"), pick("user.name", "user"),
            pick("client.address", "ip"), pick("rustdesk.clipboard.direction", "direction"), pick("rustdesk.clipboard.size", "size"),
        ],
    });
    a.into_iter()
        .filter(|(_, v)| !v.is_null() && v.as_str() != Some(""))
        .filter_map(|(k, v)| Some(kv(k, any_value(&v)?)))
        .collect()
}

fn ocsf(class_uid: i64, category_uid: i64, activity_id: i64, activity_name: &str, time: i64, guid: &str) -> Value {
    json!({
        "class_uid": class_uid, "category_uid": category_uid, "activity_id": activity_id, "activity_name": activity_name,
        "type_uid": class_uid * 100 + activity_id, "severity_id": 1, "time": time,
        "metadata": {"version": OCSF_VERSION, "uid": guid,
            "product": {"name": "rustdesk-api", "vendor_name": "crabamole", "version": env!("CARGO_PKG_VERSION")}},
    })
}

fn alarm_label(t: i64) -> String {
    match t {
        0 => "Access outside the IP whitelist".into(),
        1 => "Over 30 consecutive access attempts".into(),
        2 => "Multiple access attempts within one minute".into(),
        3 => "Over 30 consecutive login attempts".into(),
        4 => "Multiple login attempts within one minute".into(),
        5 => "Multiple login attempts within one hour".into(),
        6 => "Too many attempts from an IPv6 prefix".into(),
        7 => "Terminal login backoff".into(),
        8 => "Terminal login busy".into(),
        9 => "Session scope violation".into(),
        10 => "Access outside the ID whitelist".into(),
        t => format!("Alarm {t}"),
    }
}

fn console_area(area: i64) -> &'static str {
    match area {
        0 => "Group", 1 => "User", 2 => "Device", 3 => "Address book", 4 => "Policy", 5 => "Audit",
        _ => "Other",
    }
}

fn console_activity(iop: i64) -> (i64, &'static str) {
    match i16::try_from(iop).unwrap_or(-1) {
        c::IOP_ADD_GROUP | c::IOP_ADD_USER | c::IOP_ADD_ADDRESS_BOOK | c::IOP_ADD_AB_PERMISSION => (1, "Create"),
        c::IOP_DELETE_GROUPS | c::IOP_DELETE_USER | c::IOP_DELETE_ADDRESS_BOOK | c::IOP_DELETE_AB_PERMISSION => (4, "Delete"),
        c::IOP_UPDATE_GROUP | c::IOP_UPDATE_USER | c::IOP_ENABLE_USERS | c::IOP_DISABLE_USERS | c::IOP_CHANGE_ADDRESS_BOOK_NAME
        | c::IOP_UPDATE_POLICY | c::IOP_RESET_DEVICE_KEY | c::IOP_DEVICE_KEY_CHANGED | c::IOP_ADMIT_DEVICE | c::IOP_REJECT_DEVICE
        | c::IOP_SET_DEVICE_PENDING | c::IOP_UPDATE_AUDIT_RETENTION | c::IOP_UPDATE_AUDIT_EXPORT => (3, "Update"),
        _ => (99, "Other"),
    }
}

/// The body: an OCSF 1.3 event where the kind has a class, our own documented map otherwise.
fn body(kind: AuditKind, row: &ExportRow) -> Value {
    let f = &row.fields;
    let s = |k: &str| f.get(k).cloned().unwrap_or(Value::Null);
    let guid = guid_text(&row.guid);
    let time = row.created_at.timestamp_millis();
    match kind {
        AuditKind::Conn => {
            let action = f.get("action").and_then(Value::as_str).unwrap_or_default();
            let (id, name) = match action {
                "open" => (1, "Open"),
                "close" => (2, "Close"),
                other => (99, other),
            };
            let mut b = ocsf(4001, 4, id, name, time, &guid);
            b["src_endpoint"] = json!({"uid": s("peer_id"), "ip": s("ip")});
            b["dst_endpoint"] = json!({"uid": s("device_id")});
            b["actor"] = json!({"user": {"name": s("user")}});
            b["unmapped"] = json!({"conn_guid": s("conn_guid"), "action": action, "conn_type": s("conn_type"), "note": s("note"), "info": s("info")});
            b
        }
        AuditKind::File => {
            // type 0: device → viewer (the viewer downloads); 1: viewer → device (upload).
            let (id, name) = if f.get("direction").and_then(Value::as_i64) == Some(1) { (1, "Upload") } else { (2, "Download") };
            let path = f.get("path").and_then(Value::as_str).unwrap_or_default();
            let file_name = path.rsplit(['/', '\\']).next().unwrap_or_default();
            let mut b = ocsf(4010, 4, id, name, time, &guid);
            b["file"] = json!({"path": path, "name": file_name, "type_id": if f.get("is_file").and_then(Value::as_bool) == Some(false) { 2 } else { 1 }});
            b["src_endpoint"] = json!({"uid": s("peer_id"), "ip": s("ip")});
            b["dst_endpoint"] = json!({"uid": s("device_id")});
            b["actor"] = json!({"user": {"name": s("user")}});
            b["unmapped"] = json!({"conn_id": s("conn_id"), "conn_guid": s("conn_guid"), "direction": s("direction")});
            b
        }
        AuditKind::Login => {
            let ok = f.get("outcome").and_then(Value::as_str) == Some("ok");
            let mut b = ocsf(3002, 3, 1, "Logon", time, &guid);
            b["status_id"] = json!(if ok { 1 } else { 2 });
            b["status"] = json!(if ok { "Success" } else { "Failure" });
            b["status_detail"] = s("detail");
            b["user"] = json!({"name": s("user")});
            b["src_endpoint"] = json!({"ip": s("ip"), "hostname": s("hostname"), "uid": s("device_id"), "os": {"name": s("os"), "type_id": 0}});
            b["unmapped"] = json!({"outcome": s("outcome"), "client": s("client")});
            b
        }
        AuditKind::Alarm => {
            let typ = f.get("alarm_type").and_then(Value::as_i64).unwrap_or(-1);
            let mut b = ocsf(2004, 2, 1, "Create", time, &guid);
            b["finding_info"] = json!({"uid": guid, "title": alarm_label(typ), "types": [alarm_label(typ)]});
            b["unmapped"] = json!({"alarm_type": typ, "device_id": s("device_id"), "user": s("user"), "conn_id": s("conn_id"), "conn_guid": s("conn_guid"), "info": s("info")});
            b
        }
        AuditKind::Console => {
            let iop = f.get("iop").and_then(Value::as_i64).unwrap_or(-1);
            if is_role_change(iop) {
                let action = if iop == i64::from(c::IOP_PROMOTE_ADMIN) { "promote" } else { "demote" };
                return json!({"type": "role_change", "action": action, "operator": s("operator"), "info": s("info"), "time": time});
            }
            let (id, name) = console_activity(iop);
            let mut b = ocsf(3004, 3, id, name, time, &guid);
            b["actor"] = json!({"user": {"name": s("operator")}});
            b["entity"] = json!({"type": console_area(f.get("area").and_then(Value::as_i64).unwrap_or(-1)), "data": s("info")});
            b["unmapped"] = json!({"area": s("area"), "iop": iop});
            b
        }
        AuditKind::Clipboard => json!({"type": s("direction"), "format": s("format"), "size": s("size"), "orig_size": s("orig_size"), "truncated": s("truncated"), "conn_guid": s("conn_guid")}),
    }
}

pub fn log_record(kind: AuditKind, row: &ExportRow) -> LogRecord {
    LogRecord {
        time_unix_nano: nanos(row.created_at),
        observed_time_unix_nano: nanos(Utc::now()),
        severity_number: SeverityNumber::Info as i32,
        severity_text: "INFO".into(),
        event_name: event_name(kind).into(),
        attributes: attributes(kind, row),
        body: any_value(&body(kind, row)),
        ..Default::default()
    }
}

/// The clipboard record of `row` with the text in its body; the attributes are the metadata record's.
pub fn content_record(row: &ExportRow, content: &str, truncated: bool) -> LogRecord {
    let mut r = log_record(AuditKind::Clipboard, row);
    r.event_name = CONTENT_EVENT.into();
    let mut b = body(AuditKind::Clipboard, row);
    b["content"] = json!(content);
    b["content_truncated"] = json!(truncated);
    r.body = any_value(&b);
    r
}

pub fn test_record() -> LogRecord {
    let now = nanos(Utc::now());
    LogRecord {
        time_unix_nano: now,
        observed_time_unix_nano: now,
        severity_number: SeverityNumber::Info as i32,
        severity_text: "INFO".into(),
        event_name: TEST_EVENT.into(),
        attributes: vec![kv("rustdesk.audit.guid", AnyValue { value: Some(any_value::Value::StringValue(uuid::Uuid::new_v4().to_string())) })],
        body: Some(AnyValue { value: Some(any_value::Value::StringValue("test from rustdesk-api".into())) }),
        ..Default::default()
    }
}

/// `service.instance.id`: the pod name the chart passes, else the host name.
fn instance_id() -> String {
    ["POD_NAME", "HOSTNAME"]
        .iter()
        .find_map(|v| std::env::var(v).ok().filter(|s| !s.is_empty()))
        .or_else(|| std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()))
        .unwrap_or_else(|| "unknown".into())
}

pub fn request(records: Vec<LogRecord>) -> ExportLogsServiceRequest {
    let text = |s: String| AnyValue { value: Some(any_value::Value::StringValue(s)) };
    ExportLogsServiceRequest {
        resource_logs: vec![ResourceLogs {
            resource: Some(Resource {
                attributes: vec![
                    kv("service.name", text("rustdesk-api".into())),
                    kv("service.version", text(env!("CARGO_PKG_VERSION").into())),
                    kv("service.instance.id", text(instance_id())),
                ],
                ..Default::default()
            }),
            scope_logs: vec![ScopeLogs {
                scope: Some(InstrumentationScope { name: "rustdesk-api.audit".into(), version: env!("CARGO_PKG_VERSION").into(), ..Default::default() }),
                log_records: records,
                schema_url: SCHEMA_URL.into(),
            }],
            schema_url: SCHEMA_URL.into(),
        }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use opentelemetry_proto::tonic::common::v1::any_value::Value as V;

    fn row(fields: Value) -> ExportRow {
        ExportRow { guid: uuid::Uuid::nil().as_bytes().to_vec(), created_at: DateTime::from_timestamp(1_767_261_600, 5_000).unwrap(), fields }
    }

    fn attr(r: &LogRecord, key: &str) -> Option<V> {
        r.attributes.iter().find(|a| a.key == key)?.value.clone()?.value
    }

    fn body_field(r: &LogRecord, key: &str) -> Option<V> {
        match r.body.clone()?.value? {
            V::KvlistValue(l) => l.values.into_iter().find(|kv| kv.key == key)?.value?.value,
            _ => None,
        }
    }

    #[test]
    fn each_kind_becomes_one_log_record() {
        let cases = [
            (AuditKind::Conn, json!({"action":"open","conn_guid":"c-1","device_id":"dev1","peer_id":"v1","user":"bob","ip":"203.0.113.5","conn_type":0,"info":{"session_id":5}}),
             "rustdesk.audit.conn", Some(4001), ("rustdesk.conn.guid", V::StringValue("c-1".into()))),
            (AuditKind::File, json!({"device_id":"dev1","peer_id":"v1","user":"bob","direction":1,"path":"/tmp/a.txt","is_file":true,"ip":"203.0.113.5"}),
             "rustdesk.audit.file", Some(4010), ("rustdesk.file.direction", V::IntValue(1))),
            (AuditKind::Login, json!({"outcome":"ok","detail":"","client":"native","user":"bob","device_id":"dev1","hostname":"h","os":"linux","ip":"203.0.113.5"}),
             "rustdesk.audit.login", Some(3002), ("client.address", V::StringValue("203.0.113.5".into()))),
            (AuditKind::Alarm, json!({"alarm_type":9,"device_id":"dev1","user":null,"info":{"ip":"203.0.113.5"}}),
             "rustdesk.audit.alarm", Some(2004), ("rustdesk.alarm.type", V::IntValue(9))),
            (AuditKind::Console, json!({"area":5,"iop":32,"operator":"admin","info":{"old":{},"new":{}}}),
             "rustdesk.audit.console", Some(3004), ("user.name", V::StringValue("admin".into()))),
            (AuditKind::Clipboard, json!({"device_id":"dev1","peer_id":"v1","user":"bob","direction":2,"format":"text","size":4096,"orig_size":5120,"truncated":true,"ip":"203.0.113.5"}),
             "rustdesk.audit.clipboard", None, ("rustdesk.clipboard.size", V::IntValue(4096))),
        ];
        for (kind, fields, name, class, (key, value)) in cases {
            let r = log_record(kind, &row(fields));
            assert_eq!(r.event_name, name);
            assert_eq!(r.time_unix_nano, 1_767_261_600_000_005_000);
            assert_eq!(r.severity_number, SeverityNumber::Info as i32);
            assert_eq!(attr(&r, "rustdesk.audit.guid"), Some(V::StringValue("00000000-0000-0000-0000-000000000000".into())));
            assert_eq!(attr(&r, key), Some(value), "{name}");
            assert_eq!(attr(&r, "rustdesk.ocsf.class_uid"), class.map(V::IntValue), "{name}");
            assert_eq!(body_field(&r, "class_uid"), class.map(V::IntValue), "{name}");
        }
    }

    #[test]
    fn conn_guid_is_exported_for_file_alarm_and_clipboard() {
        let guid = "11111111-2222-3333-4444-555555555555";
        let g = |kind| body(kind, &row(json!({"conn_guid": guid})));
        assert_eq!(g(AuditKind::File)["unmapped"]["conn_guid"], guid);
        assert_eq!(g(AuditKind::Alarm)["unmapped"]["conn_guid"], guid);
        assert_eq!(g(AuditKind::Clipboard)["conn_guid"], guid);
        assert!(body(AuditKind::File, &row(json!({})))["unmapped"]["conn_guid"].is_null());
    }

    #[test]
    fn ocsf_activities_and_our_own_maps() {
        let close = log_record(AuditKind::Conn, &row(json!({"action":"close","conn_guid":"c-1"})));
        assert_eq!(body_field(&close, "activity_id"), Some(V::IntValue(2)));
        let note = log_record(AuditKind::Conn, &row(json!({"action":"note","conn_guid":"c-1","note":"done"})));
        assert_eq!((body_field(&note, "activity_id"), body_field(&note, "activity_name")), (Some(V::IntValue(99)), Some(V::StringValue("note".into()))));
        let failed = log_record(AuditKind::Login, &row(json!({"outcome":"idp_denied","user":"bob"})));
        assert_eq!(body_field(&failed, "status_id"), Some(V::IntValue(2)));
        let ok = log_record(AuditKind::Login, &row(json!({"outcome":"ok","os":"linux"})));
        let os = match body_field(&ok, "src_endpoint") {
            Some(V::KvlistValue(l)) => l.values.into_iter().find(|kv| kv.key == "os").and_then(|kv| kv.value?.value),
            _ => None,
        };
        let Some(V::KvlistValue(os)) = os else { panic!("os object missing") };
        assert!(os.values.iter().any(|kv| kv.key == "type_id" && kv.value.as_ref().and_then(|v| v.value.clone()) == Some(V::IntValue(0))));
        let promote = log_record(AuditKind::Console, &row(json!({"area":1,"iop":23,"operator":null,"info":{}})));
        assert_eq!(attr(&promote, "rustdesk.ocsf.class_uid"), None, "role changes have no OCSF 1.3 class");
        assert_eq!(body_field(&promote, "type"), Some(V::StringValue("role_change".into())));
        let clip = log_record(AuditKind::Clipboard, &row(json!({"direction":1,"format":"html","size":3,"orig_size":null,"truncated":false})));
        assert_eq!(body_field(&clip, "format"), Some(V::StringValue("html".into())));
    }

    #[test]
    fn a_null_or_empty_field_adds_no_attribute() {
        let r = log_record(AuditKind::Login, &row(json!({"outcome":"ok","user":"bob","device_id":"","ip":null})));
        assert_eq!(attr(&r, "rustdesk.device.id"), None);
        assert_eq!(attr(&r, "client.address"), None);
    }

    #[test]
    fn content_is_in_the_body_only() {
        let r = content_record(&row(json!({"direction":1,"format":"text","size":6,"user":"bob"})), "secret", false);
        assert_eq!(r.event_name, CONTENT_EVENT);
        assert_eq!(body_field(&r, "content"), Some(V::StringValue("secret".into())));
        assert_eq!(body_field(&r, "content_truncated"), Some(V::BoolValue(false)));
        assert!(r.attributes.iter().all(|a| !format!("{:?}", a.value).contains("secret")));
        assert_eq!(attr(&r, "rustdesk.audit.guid"), Some(V::StringValue("00000000-0000-0000-0000-000000000000".into())));
    }

    #[test]
    fn the_request_names_the_service_and_schema() {
        let req = request(vec![test_record()]);
        let rl = &req.resource_logs[0];
        let res = rl.resource.as_ref().unwrap();
        let name = res.attributes.iter().find(|a| a.key == "service.name").and_then(|a| a.value.clone()?.value);
        assert_eq!(name, Some(V::StringValue("rustdesk-api".into())));
        assert!(res.attributes.iter().any(|a| a.key == "service.instance.id"));
        assert_eq!((rl.schema_url.as_str(), rl.scope_logs[0].schema_url.as_str()), (SCHEMA_URL, SCHEMA_URL));
        let t = &rl.scope_logs[0].log_records[0];
        assert_eq!(t.event_name, TEST_EVENT);
        assert_eq!(t.body.clone().unwrap().value, Some(V::StringValue("test from rustdesk-api".into())));
    }
}
