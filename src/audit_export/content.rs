//! Clipboard content records (docs/design-audit-export.md, Clipboard content): a memory queue in
//! the replica that received the call, sent at once, 3 tries, never stored.
use super::{record, sender::OtlpSender};
use opentelemetry_proto::tonic::logs::v1::LogRecord;
use prost::Message as _;
use std::{
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::mpsc;

pub const QUEUE_BYTES: usize = 16 * 1024 * 1024;
const TRIES: u64 = 3;

struct Item {
    guid: String,
    record: LogRecord,
    size: usize,
}

pub struct ContentQueue {
    tx: mpsc::UnboundedSender<Item>,
    bytes: Arc<AtomicUsize>,
    limit: usize,
}

impl ContentQueue {
    pub fn start(sender: Arc<OtlpSender>, limit: usize) -> Self {
        let (tx, mut rx) = mpsc::unbounded_channel::<Item>();
        let bytes = Arc::new(AtomicUsize::new(0));
        let in_queue = bytes.clone();
        tokio::spawn(async move {
            while let Some(item) = rx.recv().await {
                let req = record::request(vec![item.record]);
                for attempt in 1..=TRIES {
                    match sender.send(&req).await {
                        Ok(_) => break,
                        Err(e) if attempt == TRIES => {
                            log::warn!("audit content dropped after {TRIES} tries, guid {}: {}", item.guid, e.message);
                        }
                        Err(_) => tokio::time::sleep(Duration::from_secs(attempt)).await,
                    }
                }
                in_queue.fetch_sub(item.size, Ordering::AcqRel);
            }
        });
        Self { tx, bytes, limit }
    }

    /// Queues one record; false when the queue is full (the record is dropped and logged by guid).
    pub fn push(&self, guid: String, record: LogRecord) -> bool {
        let size = record.encoded_len();
        if self.bytes.fetch_add(size, Ordering::AcqRel) + size > self.limit {
            self.bytes.fetch_sub(size, Ordering::AcqRel);
            log::warn!("audit content dropped, the queue is full, guid {guid}");
            return false;
        }
        if self.tx.send(Item { guid, record, size }).is_err() {
            self.bytes.fetch_sub(size, Ordering::AcqRel);
            return false;
        }
        true
    }
}

/// The longest prefix of `text` within `max` bytes that ends on a character boundary, and whether it was cut.
pub fn cut(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }
    let mut end = max;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    (&text[..end], true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit_export::sender::ExportTarget;

    #[test]
    fn the_cut_ends_on_a_character_boundary() {
        assert_eq!(cut("aé", 2), ("a", true));
        assert_eq!(cut("abc", 3), ("abc", false));
        assert_eq!(cut("abcd", 3), ("abc", true));
    }

    #[tokio::test]
    async fn the_queue_drops_at_its_limit() {
        // A receiver that accepts and never answers: the first record stays in flight.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });
        let sender = Arc::new(OtlpSender::new(&ExportTarget { endpoint: url, ..Default::default() }).unwrap());
        let r = record::test_record();
        let queue = ContentQueue::start(sender, r.encoded_len() * 3);
        for i in 0..3 {
            assert!(queue.push(format!("g{i}"), r.clone()), "record {i} fits");
        }
        assert!(!queue.push("g3".into(), r.clone()), "the fourth is over the limit and dropped");
    }
}
