//! The audit export against a fake OTLP receiver (docs/design-audit-export.md).
use flate2::read::GzDecoder;
use opentelemetry_proto::tonic::{
    collector::logs::v1::ExportLogsServiceRequest,
    common::v1::any_value::Value as Av,
    logs::v1::LogRecord,
};
use prost::Message;
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rustdesk_api::build_rocket_with_db;
use serde_json::{json, Value};
use sqlx::types::chrono;
use std::future::Future;
use std::io::Read;
use std::sync::{
    atomic::{AtomicU16, Ordering},
    Arc, Mutex,
};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use utils::audit_export::StartFrom;

/// A fake OTLP/HTTP receiver: answers `status`, keeps every record of a 2xx request.
struct Receiver {
    url: String,
    status: Arc<AtomicU16>,
    records: Arc<Mutex<Vec<LogRecord>>>,
}

async fn receiver() -> Receiver {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let status = Arc::new(AtomicU16::new(200));
    let records: Arc<Mutex<Vec<LogRecord>>> = Arc::default();
    let (st, rec) = (status.clone(), records.clone());
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            let (st, rec) = (st.clone(), rec.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 16384];
                let body = loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                        let len = head.lines().find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            break buf[end + 4..end + 4 + len].to_vec();
                        }
                    }
                };
                let code = st.load(Ordering::SeqCst);
                if code / 100 == 2 {
                    let mut raw = Vec::new();
                    GzDecoder::new(body.as_slice()).read_to_end(&mut raw).unwrap();
                    let req = ExportLogsServiceRequest::decode(raw.as_slice()).unwrap();
                    rec.lock().unwrap().extend(req.resource_logs.into_iter().flat_map(|r| r.scope_logs).flat_map(|s| s.log_records));
                }
                let resp = format!("HTTP/1.1 {code} X\r\ncontent-length: 7\r\nconnection: close\r\n\r\nrefused");
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    Receiver { url, status, records }
}

impl Receiver {
    fn got(&self, event: &str) -> Vec<LogRecord> {
        self.records.lock().unwrap().iter().filter(|r| r.event_name == event).cloned().collect()
    }

    /// Console records whose body carries `marker`.
    fn console_with(&self, marker: &str) -> usize {
        self.got("rustdesk.audit.console").iter().filter(|r| format!("{:?}", r.body).contains(marker)).count()
    }

    /// Waits up to 30 s for `cond`.
    async fn wait(&self, cond: impl Fn(&Self) -> bool) -> bool {
        for _ in 0..300 {
            if cond(self) {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        false
    }
}

/// Waits up to 30 s for `check`.
async fn eventually<F: FnMut() -> Fut, Fut: Future<Output = bool>>(mut check: F) -> bool {
    for _ in 0..300 {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    false
}

fn attr(r: &LogRecord, key: &str) -> Option<String> {
    match r.attributes.iter().find(|a| a.key == key)?.value.as_ref()?.value.as_ref()? {
        Av::StringValue(s) => Some(s.clone()),
        Av::IntValue(i) => Some(i.to_string()),
        Av::BoolValue(b) => Some(b.to_string()),
        _ => None,
    }
}

async fn fresh_db() -> String {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| std::env::set_var("TRUSTED_PROXIES", "10.244.0.0/16"));
    state::testing::fresh_database_url().await
}

async fn client_on(db_url: &str, endpoint: Option<&str>) -> Client {
    let mut figment = rocket::Config::figment()
        .merge(("port", 0))
        .merge(("public_url", "https://rustdesk.example.com"))
        .merge(("secret_key", "hPRYyVRiMyxpw5sBB1XeCMN1kFsDCqKvBi2QJxBVHQk="));
    if let Some(e) = endpoint {
        figment = figment.merge(("audit_export_endpoint", e));
    }
    Client::tracked(build_rocket_with_db(figment, db_url).await).await.unwrap()
}

async fn login_admin(client: &Client) -> String {
    let state = client.rocket().state::<state::ApiState>().unwrap();
    state.test_oidc_login(&"admin".to_string()).await;
    state.set_admin("admin@example.org", true).await.unwrap();
    let (_, token) = state.test_oidc_login(&"admin".to_string()).await.unwrap();
    token.to_base64()
}

fn auth(token: &str) -> Header<'static> {
    Header::new("Authorization", format!("Bearer {token}"))
}

/// One console log row whose info carries `marker`.
async fn console(state: &state::ApiState, marker: &str) {
    state.log_console(None, 5, 99, json!({ "marker": marker })).await;
}

fn nanos_to_time(n: u64) -> chrono::DateTime<chrono::Utc> {
    chrono::DateTime::from_timestamp((n / 1_000_000_000) as i64, (n % 1_000_000_000) as u32).unwrap()
}

#[rocket::async_test]
async fn test_export_sends_from_the_start_and_continues_after_stop() {
    let r = receiver().await;
    let client = client_on(&fresh_db().await, Some(&r.url)).await;
    let state = client.rocket().state::<state::ApiState>().unwrap();
    let store = state.audit_export_store();
    console(state, "m-before").await;
    store.start(&StartFrom::Now).await.unwrap();
    console(state, "m-one").await;
    assert!(r.wait(|r| r.console_with("m-one") == 1).await, "a row written after the start goes out");

    store.stop().await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    console(state, "m-two").await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(r.console_with("m-two"), 0, "nothing goes out while stopped");
    store.start(&StartFrom::Continue).await.unwrap();
    assert!(r.wait(|r| r.console_with("m-two") == 1).await, "continue leaves no gap");

    let one = r.got("rustdesk.audit.console").into_iter().find(|x| format!("{:?}", x.body).contains("m-one")).unwrap();
    let guid = attr(&one, "rustdesk.audit.guid");
    store.start(&StartFrom::At(nanos_to_time(one.time_unix_nano - 1_000_000))).await.unwrap();
    assert!(r.wait(|r| r.console_with("m-one") == 2).await, "Export from re-sends");
    let again: Vec<_> = r.got("rustdesk.audit.console").into_iter().filter(|x| format!("{:?}", x.body).contains("m-one")).collect();
    assert_eq!(attr(&again[1], "rustdesk.audit.guid"), guid, "with the same guid");

    store.stop().await.unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;
    console(state, "m-three").await;
    store.start(&StartFrom::Now).await.unwrap();
    console(state, "m-four").await;
    assert!(r.wait(|r| r.console_with("m-four") == 1).await);
    assert_eq!((r.console_with("m-three"), r.console_with("m-before")), (0, 0), "From now skips rows written while stopped");
    // A new epoch stores `through` only at a checkpoint (60 s, Stop, shutdown): Stop writes it.
    store.stop().await.unwrap();
    let s = &store;
    assert!(
        eventually(|| async move { s.positions().await.flatten().is_some_and(|p| p.through.is_some()) }).await,
        "Stop writes the position with the time it caught up to"
    );
}

#[rocket::async_test]
async fn test_export_resends_after_a_forced_restart() {
    let r = receiver().await;
    let db = fresh_db().await;
    let first = client_on(&db, Some(&r.url)).await;
    let state = first.rocket().state::<state::ApiState>().unwrap();
    state.audit_export_store().start(&StartFrom::Now).await.unwrap();
    console(state, "m-crash").await;
    assert!(r.wait(|r| r.console_with("m-crash") == 1).await);
    // Ends before its 60 s checkpoint: the stored position is still the start.
    first.rocket().state::<rustdesk_api::audit_export::AuditExport>().unwrap().abort_exporter();
    let _second = client_on(&db, Some(&r.url)).await;
    assert!(r.wait(|r| r.console_with("m-crash") == 2).await, "the next exporter re-sends from the stored position");
}

#[rocket::async_test]
async fn test_export_failing_shows_the_error_and_holds_the_position() {
    let r = receiver().await;
    r.status.store(401, Ordering::SeqCst);
    let client = client_on(&fresh_db().await, Some(&r.url)).await;
    let state = client.rocket().state::<state::ApiState>().unwrap();
    let store = state.audit_export_store();
    store.start(&StartFrom::Now).await.unwrap();
    console(state, "m-held").await;
    let s = &store;
    assert!(eventually(|| async move {
        s.positions().await.flatten().is_some_and(|p| p.failing_since.is_some() && p.last_error.as_deref().is_some_and(|e| e.contains("401")))
    }).await, "a 401 shows as Failing with its error");
    r.status.store(200, Ordering::SeqCst);
    assert!(r.wait(|r| r.console_with("m-held") == 1).await, "the refused batch goes out once the receiver takes it");
    assert!(eventually(|| async move { s.positions().await.flatten().is_some_and(|p| p.failing_since.is_none()) }).await);
}

async fn api(client: &Client, token: &str, method: &str, path: &str, body: Option<&str>) -> (Status, Value) {
    let req = match method {
        "GET" => client.get(path.to_string()),
        "PUT" => client.put(path.to_string()),
        _ => client.post(path.to_string()),
    }
    .header(auth(token));
    let req = match body {
        Some(b) => req.header(ContentType::JSON).body(b.to_string()),
        None => req,
    };
    let resp = req.dispatch().await;
    let status = resp.status();
    (status, resp.into_json().await.unwrap_or(Value::Null))
}

#[rocket::async_test]
async fn test_export_api_round_trip() {
    let r = receiver().await;
    let client = client_on(&fresh_db().await, Some(&r.url)).await;
    let admin = login_admin(&client).await;
    let (s, body) = api(&client, &admin, "GET", "/api/audit/export", None).await;
    assert_eq!((s, body["state"].as_str(), body["endpoint"].as_str()), (Status::Ok, Some("stopped"), Some(r.url.as_str())));
    assert_eq!(body["settings"], json!({"content": false, "payload_kib": 1024}));

    for bad in [r#"{"content":true,"payload_kib":15}"#, r#"{"content":true,"payload_kib":2049}"#, r#"{"content":true}"#,
        r#"{"content":true,"payload_kib":64,"content_cap_kib":64}"#, r#"{"kinds":{"alarm":false},"content":true,"payload_kib":64}"#] {
        assert_ne!(api(&client, &admin, "PUT", "/api/audit/export/settings", Some(bad)).await.0, Status::Ok, "{bad}");
    }
    let (s, body) = api(&client, &admin, "PUT", "/api/audit/export/settings", Some(r#"{"content":true,"payload_kib":2048}"#)).await;
    assert_eq!((s, body["settings"].clone(), body["state"].as_str()), (Status::Ok, json!({"content": true, "payload_kib": 2048}), Some("stopped")), "saving never starts");

    assert_eq!(api(&client, &admin, "POST", "/api/audit/export/start", Some(r#"{"from":"continue"}"#)).await.0, Status::Conflict);
    assert_eq!(api(&client, &admin, "POST", "/api/audit/export/start", Some(r#"{"from":"yesterday"}"#)).await.0, Status::BadRequest);
    let (s, body) = api(&client, &admin, "POST", "/api/audit/export/start", Some(r#"{"from":"now"}"#)).await;
    assert_eq!((s, body["state"].as_str()), (Status::Ok, Some("sending")));
    assert!(body["position"]["kinds"]["conn"]["t"].is_string());
    let (s, _) = api(&client, &admin, "POST", "/api/audit/export/start", Some(r#"{"from":"2026-01-01T00:00:00Z"}"#)).await;
    assert_eq!(s, Status::Ok, "Export from while sending");

    let (s, test) = api(&client, &admin, "POST", "/api/audit/export/test", None).await;
    assert_eq!((s, test["ok"].as_bool(), test["status"].as_u64()), (Status::Ok, Some(true), Some(200)));
    assert!(r.wait(|r| !r.got("rustdesk.audit.test").is_empty()).await);
    assert_eq!(api(&client, &admin, "GET", "/api/audit/export", None).await.1["last_test"]["ok"], true);

    let (s, body) = api(&client, &admin, "POST", "/api/audit/export/stop", None).await;
    assert_eq!((s, body["state"].as_str()), (Status::Ok, Some("stopped")));
    let (_, log) = api(&client, &admin, "GET", "/api/audits/console?current=1&pageSize=20", None).await;
    let iops: Vec<i64> = log["data"].as_array().unwrap().iter().filter_map(|row| row["iop"].as_i64()).collect();
    for iop in [33, 34, 36, 37, 35] {
        assert!(iops.contains(&iop), "console log has iop {iop}: {iops:?}");
    }
}

#[rocket::async_test]
async fn test_export_without_an_endpoint_is_not_configured() {
    let client = client_on(&fresh_db().await, None).await;
    let admin = login_admin(&client).await;
    let (s, body) = api(&client, &admin, "GET", "/api/audit/export", None).await;
    assert_eq!((s, body["state"].as_str(), body["endpoint"].is_null()), (Status::Ok, Some("not_configured"), true));
    assert_eq!(api(&client, &admin, "POST", "/api/audit/export/start", Some(r#"{"from":"now"}"#)).await.0, Status::Conflict);
    assert_eq!(api(&client, &admin, "POST", "/api/audit/export/test", None).await.0, Status::Conflict);
    // Started before the endpoint left the chart: Stop still works.
    let store = client.rocket().state::<state::ApiState>().unwrap().audit_export_store();
    store.put_config(&utils::audit_export::AuditExportConfig { running: true, epoch: 1, ..Default::default() }).await.unwrap();
    let (_, body) = api(&client, &admin, "GET", "/api/audit/export", None).await;
    assert_eq!((body["state"].as_str(), body["running"].as_bool()), (Some("not_configured"), Some(true)));
    let (s, body) = api(&client, &admin, "POST", "/api/audit/export/stop", None).await;
    assert_eq!((s, body["running"].as_bool()), (Status::Ok, Some(false)));
}

#[rocket::async_test]
async fn test_export_api_refuses_non_admins() {
    let client = client_on(&fresh_db().await, None).await;
    login_admin(&client).await;
    let state = client.rocket().state::<state::ApiState>().unwrap();
    state.test_oidc_login(&"carol".to_string()).await;
    state.set_admin("carol@example.org", true).await.unwrap();
    state.set_admin("carol@example.org", false).await.unwrap();
    let (_, token) = state.test_oidc_login(&"carol".to_string()).await.unwrap();
    let carol = token.to_base64();
    for (method, path, body) in [
        ("GET", "/api/audit/export", None),
        ("PUT", "/api/audit/export/settings", Some("{}")),
        ("POST", "/api/audit/export/start", Some(r#"{"from":"now"}"#)),
        ("POST", "/api/audit/export/stop", None),
        ("POST", "/api/audit/export/test", None),
    ] {
        let s = api(&client, &carol, method, path, body).await.0;
        assert!(s == Status::Unauthorized || s == Status::Forbidden, "{method} {path}: {s}");
    }
}

trait SignedBody {
    fn signed_body(self, path: &str, body: impl AsRef<[u8]>) -> Self;
}

impl SignedBody for rocket::local::asynchronous::LocalRequest<'_> {
    fn signed_body(self, path: &str, body: impl AsRef<[u8]>) -> Self {
        let header = state::device_call::testing::test_header(path, body.as_ref());
        self.header(Header::new(state::device_call::HEADER, header)).body(body)
    }
}

/// Heartbeat of device `hb1`; the test registers it once (`peer.id` is unique).
async fn heartbeat(client: &Client) -> Value {
    let resp = client.post("/api/heartbeat").header(ContentType::JSON)
        .signed_body("/api/heartbeat", r#"{"id":"hb1","modified_at":0,"uuid":"aGIx","ver":1}"#).dispatch().await;
    assert_eq!(resp.status(), Status::Ok);
    resp.into_json().await.unwrap()
}

#[rocket::async_test]
async fn test_heartbeat_names_content_only_while_it_goes_out() {
    let r = receiver().await;
    let client = client_on(&fresh_db().await, Some(&r.url)).await;
    client.rocket().state::<state::ApiState>().unwrap().test_register_device("hb1", "aGIx").await;
    let admin = login_admin(&client).await;
    assert!(heartbeat(&client).await.get("audit_content").is_none(), "off by default");
    api(&client, &admin, "PUT", "/api/audit/export/settings", Some(r#"{"content":true,"payload_kib":2048}"#)).await;
    assert!(heartbeat(&client).await.get("audit_content").is_none(), "content on, but the export is stopped");
    api(&client, &admin, "POST", "/api/audit/export/start", Some(r#"{"from":"now"}"#)).await;
    assert_eq!(heartbeat(&client).await["audit_content"], json!({"on": true, "max": 2097152}));
    api(&client, &admin, "PUT", "/api/audit/export/settings", Some(r#"{"content":true,"payload_kib":16}"#)).await;
    assert_eq!(heartbeat(&client).await["audit_content"], json!({"on": true, "max": 16384}), "devices get the SIEM payload limit");
    api(&client, &admin, "POST", "/api/audit/export/stop", None).await;
    assert!(heartbeat(&client).await.get("audit_content").is_none());
}

async fn post_clipboard(client: &Client, nonce: &str, content: Option<&str>) {
    let mut body = json!({"id": "clip1", "uuid": "Y2xpcDE=", "peer_id": "viewer1", "conn_id": 1, "type": 1,
        "format": "text", "size": 10, "info": "{}", "nonce": nonce});
    if let Some(c) = content {
        body["content"] = json!(c);
        body["content_truncated"] = json!(false);
    }
    let body = body.to_string();
    let resp = client.post("/api/audit/clipboard").header(ContentType::JSON)
        .signed_body("/api/audit/clipboard", body).dispatch().await;
    assert_eq!(resp.status(), Status::Ok);
    assert_eq!(resp.into_string().await.unwrap_or_default(), "");
}

fn body_text(r: &LogRecord, key: &str) -> Option<Av> {
    match r.body.clone()?.value? {
        Av::KvlistValue(l) => l.values.into_iter().find(|kv| kv.key == key)?.value?.value,
        _ => None,
    }
}

#[rocket::async_test]
async fn test_clipboard_content_after_a_stop_on_another_replica_is_ignored() {
    let r = receiver().await;
    let client = client_on(&fresh_db().await, Some(&r.url)).await;
    let admin = login_admin(&client).await;
    let state = client.rocket().state::<state::ApiState>().unwrap();
    state.test_register_device("clip1", "Y2xpcDE=").await;
    api(&client, &admin, "PUT", "/api/audit/export/settings", Some(r#"{"content":true,"payload_kib":1024}"#)).await;
    api(&client, &admin, "POST", "/api/audit/export/start", Some(r#"{"from":"now"}"#)).await;
    post_clipboard(&client, "n-r1", Some("secret-one")).await;
    assert!(r.wait(|r| r.got("rustdesk.audit.clipboard.content").len() == 1).await);
    // Stopped through the store, as another replica would: this replica's flag still says on.
    state.audit_export_store().stop().await.unwrap();
    post_clipboard(&client, "n-r2", Some("secret-two")).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(r.got("rustdesk.audit.clipboard.content").len(), 1, "content sent after the stop is ignored");
}

#[rocket::async_test]
async fn test_clipboard_content_goes_out_only_while_on_and_is_never_stored() {
    let r = receiver().await;
    let client = client_on(&fresh_db().await, Some(&r.url)).await;
    let admin = login_admin(&client).await;
    let state = client.rocket().state::<state::ApiState>().unwrap();
    state.test_register_device("clip1", "Y2xpcDE=").await;
    post_clipboard(&client, "n-c0", Some("secret-zero")).await;
    api(&client, &admin, "PUT", "/api/audit/export/settings", Some(r#"{"content":true,"payload_kib":16}"#)).await;
    api(&client, &admin, "POST", "/api/audit/export/start", Some(r#"{"from":"now"}"#)).await;

    let long = format!("secret-one {}", "é".repeat(10_000));
    post_clipboard(&client, "n-c1", Some(&long)).await;
    assert!(r.wait(|r| !r.got("rustdesk.audit.clipboard.content").is_empty()).await, "the content record goes out at once");
    let content = r.got("rustdesk.audit.clipboard.content").remove(0);
    let Some(Av::StringValue(text)) = body_text(&content, "content") else { panic!("no content") };
    assert!(text.starts_with("secret-one") && text.len() < 16 * 1024 && text.len() > 15 * 1024, "cut to fit the payload limit at a character boundary: {}", text.len());
    assert_eq!(body_text(&content, "content_truncated"), Some(Av::BoolValue(true)));
    let guid = attr(&content, "rustdesk.audit.guid");
    assert!(r.wait(|r| r.got("rustdesk.audit.clipboard").iter().any(|m| attr(m, "rustdesk.audit.guid") == guid)).await,
        "the metadata record of the same transfer arrives with the same guid");

    api(&client, &admin, "PUT", "/api/audit/export/settings", Some(r#"{"content":false,"payload_kib":16}"#)).await;
    post_clipboard(&client, "n-c2", Some("secret-two")).await;
    assert!(r.wait(|r| r.got("rustdesk.audit.clipboard").len() >= 2).await);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(r.got("rustdesk.audit.clipboard.content").len(), 1, "no content while off, none from before the start");
    for table in ["audit_clipboard", "audit_console", "settings"] {
        assert_eq!(state.count_rows_containing_for_test(table, "secret-").await, 0, "{table} holds no clipboard text");
    }
}
