//! OTLP/HTTP with protobuf and gzip, on reqwest (docs/design-audit-export.md, Transport): our own
//! sender, so each batch has a result.
use flate2::{write::GzEncoder, Compression};
use opentelemetry_proto::tonic::collector::logs::v1::ExportLogsServiceRequest;
use prost::Message;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_ENCODING, CONTENT_TYPE};
use std::{
    io::Write,
    path::{Path, PathBuf},
    time::Duration,
};

const TIMEOUT: Duration = Duration::from_secs(30);

/// Where records go, from the chart.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ExportTarget {
    /// Base URL; records go to `<endpoint>/v1/logs`.
    pub endpoint: String,
    /// A mounted Secret: each file is one HTTP header.
    pub headers_dir: Option<PathBuf>,
    /// A mounted Secret: `ca.crt`, optional `tls.crt` and `tls.key`.
    pub tls_dir: Option<PathBuf>,
}

impl ExportTarget {
    /// `None` without an endpoint: the export is off.
    pub fn from_figment(f: &rocket::figment::Figment) -> Option<Self> {
        let get = |k: &str| f.extract_inner::<String>(k).ok().map(|v| v.trim().to_string()).filter(|v| !v.is_empty());
        Some(Self {
            endpoint: get("audit_export_endpoint")?.trim_end_matches('/').to_string(),
            headers_dir: get("audit_export_headers_dir").map(PathBuf::from),
            tls_dir: get("audit_export_tls_dir").map(PathBuf::from),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SendError {
    /// The HTTP status of a non-2xx reply; `None` when no reply came.
    pub status: Option<u16>,
    pub message: String,
}

pub struct OtlpSender {
    endpoint: String,
    url: String,
    headers: HeaderMap,
    client: reqwest::Client,
}

impl OtlpSender {
    pub fn new(target: &ExportTarget) -> Result<Self, String> {
        let endpoint = target.endpoint.trim_end_matches('/').to_string();
        let url = format!("{endpoint}/v1/logs");
        reqwest::Url::parse(&url).map_err(|e| format!("audit export endpoint {:?}: {e}", target.endpoint))?;
        let headers = match &target.headers_dir {
            Some(dir) => read_headers(dir)?,
            None => HeaderMap::new(),
        };
        let mut builder = reqwest::Client::builder().timeout(TIMEOUT).redirect(reqwest::redirect::Policy::none());
        if let Some(dir) = &target.tls_dir {
            builder = with_tls(builder, dir)?;
        }
        let client = builder.build().map_err(|e| format!("audit export client: {e}"))?;
        Ok(Self { endpoint, url, headers, client })
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// One `ExportLogsServiceRequest`; `Ok` with the status of a 2xx reply.
    pub async fn send(&self, req: &ExportLogsServiceRequest) -> Result<u16, SendError> {
        let body = gzip(&req.encode_to_vec()).map_err(|e| SendError { status: None, message: format!("gzip: {e}") })?;
        let resp = self
            .client
            .post(&self.url)
            .headers(self.headers.clone())
            .header(CONTENT_TYPE, "application/x-protobuf")
            .header(CONTENT_ENCODING, "gzip")
            .body(body)
            .send()
            .await
            .map_err(|e| SendError { status: None, message: error_chain(&e.without_url()) })?;
        let status = resp.status().as_u16();
        if resp.status().is_success() {
            return Ok(status);
        }
        let text = resp.text().await.unwrap_or_default();
        let brief: String = text.chars().take(256).collect();
        Err(SendError { status: Some(status), message: format!("HTTP {status}: {}", brief.trim()) })
    }
}

pub fn gzip(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut e = GzEncoder::new(Vec::new(), Compression::default());
    e.write_all(data)?;
    e.finish()
}

/// reqwest's message plus its causes ("connection refused" sits in a source).
fn error_chain(e: &dyn std::error::Error) -> String {
    let mut s = e.to_string();
    let mut source = e.source();
    while let Some(cause) = source {
        s.push_str(": ");
        s.push_str(&cause.to_string());
        source = cause.source();
    }
    s
}

/// Each file of `dir` is one header: the file name is the header name, its content the value. Dot
/// entries (`..data` of a mounted Secret) are skipped. Values are never logged.
fn read_headers(dir: &Path) -> Result<HeaderMap, String> {
    let mut map = HeaderMap::new();
    let entries = std::fs::read_dir(dir).map_err(|e| format!("audit export headers {}: {e}", dir.display()))?;
    for entry in entries {
        let entry = entry.map_err(|e| format!("audit export headers {}: {e}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().to_string();
        let path = entry.path();
        if name.starts_with('.') || !path.is_file() {
            continue;
        }
        let value = std::fs::read_to_string(&path).map_err(|e| format!("audit export header {name}: {e}"))?;
        let header = HeaderName::from_bytes(name.as_bytes()).map_err(|_| format!("audit export header {name:?}: not a header name"))?;
        if header == CONTENT_TYPE || header == CONTENT_ENCODING {
            return Err(format!("audit export header {name}: the sender sets this header itself"));
        }
        let mut value = HeaderValue::from_str(value.trim_end_matches(['\r', '\n']))
            .map_err(|_| format!("audit export header {name}: the value is not a valid header value"))?;
        value.set_sensitive(true);
        map.insert(header, value);
    }
    Ok(map)
}

fn with_tls(mut builder: reqwest::ClientBuilder, dir: &Path) -> Result<reqwest::ClientBuilder, String> {
    let read = |n: &str| match std::fs::read(dir.join(n)) {
        Ok(v) => Ok(Some(v)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("audit export {n}: {e}")),
    };
    if let Some(ca) = read("ca.crt")? {
        let certs = reqwest::Certificate::from_pem_bundle(&ca).map_err(|e| format!("audit export ca.crt: {e}"))?;
        if certs.is_empty() {
            return Err("audit export ca.crt: no certificate in the file".into());
        }
        for cert in certs {
            builder = builder.add_root_certificate(cert);
        }
    }
    match (read("tls.crt")?, read("tls.key")?) {
        (Some(crt), Some(key)) => {
            let identity = reqwest::Identity::from_pem(&[key.as_slice(), b"\n", crt.as_slice()].concat()).map_err(|e| format!("audit export client certificate: {e}"))?;
            builder = builder.identity(identity);
        }
        (None, None) => {}
        _ => return Err("audit export: tls.crt and tls.key go together".into()),
    }
    Ok(builder)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type Seen = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

    /// HTTP stub: answers `status`, records each request's head and body.
    async fn stub(status: u16) -> (String, Seen) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let seen: Seen = Arc::default();
        let seen2 = seen.clone();
        tokio::spawn(async move {
            while let Ok((mut sock, _)) = listener.accept().await {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 { break; }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..end]).to_string();
                        let len = head.lines().find_map(|l| l.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0))).unwrap_or(0);
                        if buf.len() >= end + 4 + len {
                            seen2.lock().unwrap().push((head, buf[end + 4..end + 4 + len].to_vec()));
                            break;
                        }
                    }
                }
                let resp = format!("HTTP/1.1 {status} X\r\ncontent-length: 4\r\nconnection: close\r\n\r\nnope");
                let _ = sock.write_all(resp.as_bytes()).await;
            }
        });
        (url, seen)
    }

    fn temp_dir(files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("otlp-headers-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(dir.join("..2026_12_01")).unwrap();
        for (name, value) in files {
            std::fs::write(dir.join(name), value).unwrap();
        }
        dir
    }

    #[tokio::test]
    async fn a_batch_goes_as_gzip_protobuf_with_the_secret_headers() {
        use flate2::read::GzDecoder;
        use std::io::Read;
        let (url, seen) = stub(200).await;
        let dir = temp_dir(&[("Authorization", "Bearer t-123\n"), ("X-Scope-OrgID", "tenant1")]);
        let sender = OtlpSender::new(&ExportTarget { endpoint: url, headers_dir: Some(dir.clone()), tls_dir: None }).unwrap();
        let req = crate::audit_export::record::request(vec![crate::audit_export::record::test_record()]);
        assert_eq!(sender.send(&req).await, Ok(200));
        let (head, body) = seen.lock().unwrap().remove(0);
        let head = head.to_ascii_lowercase();
        assert!(head.starts_with("post /v1/logs "), "{head}");
        for h in ["content-type: application/x-protobuf", "content-encoding: gzip", "authorization: bearer t-123", "x-scope-orgid: tenant1"] {
            assert!(head.contains(h), "{h} in {head}");
        }
        let mut raw = Vec::new();
        GzDecoder::new(body.as_slice()).read_to_end(&mut raw).unwrap();
        assert_eq!(ExportLogsServiceRequest::decode(raw.as_slice()).unwrap(), req);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[tokio::test]
    async fn every_non_2xx_and_transport_error_is_an_error() {
        let (url, _) = stub(401).await;
        let sender = OtlpSender::new(&ExportTarget { endpoint: url, ..Default::default() }).unwrap();
        let req = crate::audit_export::record::request(vec![]);
        let e = sender.send(&req).await.unwrap_err();
        assert_eq!(e.status, Some(401));
        assert!(e.message.starts_with("HTTP 401: nope"), "{}", e.message);
        let closed = OtlpSender::new(&ExportTarget { endpoint: "http://127.0.0.1:9".into(), ..Default::default() }).unwrap();
        assert_eq!(closed.send(&req).await.unwrap_err().status, None);
    }

    #[tokio::test]
    async fn a_transport_error_does_not_carry_the_endpoint_url() {
        let closed = OtlpSender::new(&ExportTarget { endpoint: "http://user:secret@127.0.0.1:9".into(), ..Default::default() }).unwrap();
        let e = closed.send(&crate::audit_export::record::request(vec![])).await.unwrap_err();
        assert_eq!(e.status, None);
        assert!(!e.message.is_empty() && !e.message.contains("secret") && !e.message.contains("/v1/logs"), "{}", e.message);
    }

    #[test]
    fn bad_targets_are_refused() {
        assert!(OtlpSender::new(&ExportTarget { endpoint: "not a url".into(), ..Default::default() }).is_err());
        let dir = temp_dir(&[("Bad Header", "x")]);
        assert!(OtlpSender::new(&ExportTarget { endpoint: "http://127.0.0.1:9".into(), headers_dir: Some(dir.clone()), tls_dir: None }).is_err());
        std::fs::remove_dir_all(dir).unwrap();
        let tls = temp_dir(&[("tls.crt", "x")]);
        let e = OtlpSender::new(&ExportTarget { endpoint: "https://127.0.0.1:9".into(), headers_dir: None, tls_dir: Some(tls.clone()) }).err().unwrap();
        assert!(e.contains("tls.crt and tls.key"), "{e}");
        std::fs::remove_dir_all(tls).unwrap();
    }

    fn pem_cert() -> (String, String) {
        let c = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        (c.cert.pem(), c.key_pair.serialize_pem())
    }

    #[test]
    fn tls_files_are_read_and_checked() {
        let (a, _) = pem_cert();
        let (b, _) = pem_cert();
        let t = |dir: &PathBuf| OtlpSender::new(&ExportTarget { endpoint: "https://127.0.0.1:9/".into(), headers_dir: None, tls_dir: Some(dir.clone()) });
        let bundle = temp_dir(&[("ca.crt", &format!("{a}{b}"))]);
        assert_eq!(t(&bundle).unwrap().endpoint(), "https://127.0.0.1:9");
        let (crt, key) = pem_cert();
        let mtls = temp_dir(&[("ca.crt", &a), ("tls.crt", &crt), ("tls.key", &key)]);
        assert!(t(&mtls).is_ok());
        let bad = temp_dir(&[("ca.crt", "not pem")]);
        assert!(t(&bad).err().unwrap().contains("ca.crt"));
        let unreadable = temp_dir(&[]);
        std::fs::create_dir(unreadable.join("ca.crt")).unwrap();
        assert!(t(&unreadable).err().unwrap().contains("ca.crt"));
        for d in [bundle, mtls, bad, unreadable] {
            std::fs::remove_dir_all(d).unwrap();
        }
    }

    #[test]
    fn fixed_headers_cannot_come_from_the_secret() {
        let dir = temp_dir(&[("Content-Type", "text/plain")]);
        let e = OtlpSender::new(&ExportTarget { endpoint: "http://127.0.0.1:9".into(), headers_dir: Some(dir.clone()), tls_dir: None }).err().unwrap();
        assert!(e.contains("sets this header itself"), "{e}");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn the_target_comes_from_the_figment() {
        let f = rocket::figment::Figment::new();
        assert_eq!(ExportTarget::from_figment(&f), None);
        let f = f.merge(("audit_export_endpoint", "https://otel.example.com:4318/")).merge(("audit_export_headers_dir", "/h"));
        assert_eq!(ExportTarget::from_figment(&f), Some(ExportTarget {
            endpoint: "https://otel.example.com:4318".into(), headers_dir: Some("/h".into()), tls_dir: None,
        }));
    }
}
