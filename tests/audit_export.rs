//! The audit export against a fake OTLP receiver (docs/design-audit-export.md).
use flate2::read::GzDecoder;
use opentelemetry_proto::tonic::{
    collector::logs::v1::ExportLogsServiceRequest,
    common::v1::any_value::Value as Av,
    logs::v1::LogRecord,
};
use prost::Message;
#[allow(unused_imports)]
use rocket::http::{ContentType, Header, Status};
use rocket::local::asynchronous::Client;
use rustdesk_api::build_rocket_with_db;
#[allow(unused_imports)]
use serde_json::{json, Value};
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

#[allow(dead_code)]
async fn login_admin(client: &Client) -> String {
    let state = client.rocket().state::<state::ApiState>().unwrap();
    state.test_oidc_login(&"admin".to_string()).await;
    state.set_admin("admin@example.org", true).await.unwrap();
    let (_, token) = state.test_oidc_login(&"admin".to_string()).await.unwrap();
    token.to_base64()
}

#[allow(dead_code)]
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
    store.start(&StartFrom::At(nanos_to_time(one.time_unix_nano) - chrono::TimeDelta::milliseconds(1))).await.unwrap();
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
