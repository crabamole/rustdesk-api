//! Database reads of the audit export (docs/design-audit-export.md, Delivery of metadata): the
//! advisory lock on its own connection, the commit limit, and batches after a position.
use super::Database;
use sqlx::{postgres::PgRow, types::chrono::{DateTime, Utc}, Connection, PgConnection, Row};
use utils::{audit_export::ExportPosition, retention::AuditKind};

/// `application_name` of every pool connection; the commit limit counts these sessions only.
pub const APPLICATION_NAME: &str = "rustdesk-api";
/// Advisory lock key of the exporter: one replica sends.
const AUDIT_EXPORT_LOCK: i64 = 0x6175_6469_745f_6578; // "audit_ex"

/// One audit row for the export: its key and its fields.
#[derive(Debug, Clone)]
pub struct ExportRow {
    pub guid: Vec<u8>,
    pub created_at: DateTime<Utc>,
    pub fields: serde_json::Value,
}

/// The exporter's own connection, holding the lock; the lock frees when the connection closes.
pub struct ExportLock(PgConnection);

const CONN: &str = "SELECT a.guid, a.created_at, jsonb_build_object(\
    'action', a.action, \
    'conn_guid', CASE WHEN length(a.conn_guid) = 16 THEN encode(a.conn_guid, 'hex')::uuid::text ELSE encode(a.conn_guid, 'hex') END, \
    'device_id', convert_from(o.remote, 'UTF8'), 'peer_id', convert_from(a.local, 'UTF8'), 'conn_type', a.type, \
    'note', a.note, 'user', u.name, 'ip', o.info::jsonb->>'ip', 'info', a.info::jsonb - 'uuid') AS fields \
    FROM audit_conn_event a \
    LEFT JOIN audit_conn_event o ON o.guid = a.conn_guid AND o.action = 'open' \
    LEFT JOIN \"user\" u ON u.guid = o.\"user\"";
const FILE: &str = "SELECT a.guid, a.created_at, jsonb_build_object(\
    'device_id', convert_from(a.remote, 'UTF8'), 'peer_id', convert_from(a.local, 'UTF8'), 'user', u.name, \
    'direction', a.type, 'path', a.path, 'is_file', a.is_file <> 0, 'ip', a.info::jsonb->'info'->>'ip', \
    'conn_id', (a.info::jsonb->>'conn_id')::bigint, 'conn_guid', (SELECT encode(g, 'hex')::uuid::text FROM audit_conn_for(a.remote, a.info::jsonb->>'uuid', (a.info::jsonb->>'conn_id')::bigint, a.created_at) g WHERE length(g) = 16)) AS fields \
    FROM audit_file a LEFT JOIN \"user\" u ON u.guid = a.\"user\"";
const LOGIN: &str = "SELECT uuid_send(a.guid) AS guid, a.created_at, jsonb_build_object(\
    'outcome', a.outcome, 'detail', a.detail, 'client', a.client, 'user', a.user_name, 'device_id', a.rustdesk_id, \
    'hostname', a.hostname, 'os', a.os, 'ip', a.ip) AS fields \
    FROM audit_login a";
const ALARM: &str = "SELECT a.guid, a.created_at, jsonb_build_object(\
    'alarm_type', a.type, 'device_id', convert_from(a.device, 'UTF8'), 'user', u.name, \
    'info', a.info::jsonb->'info', 'conn_id', (a.info::jsonb->>'conn_id')::bigint, 'conn_guid', (SELECT encode(g, 'hex')::uuid::text FROM audit_conn_for(a.device, a.info::jsonb->>'uuid', (a.info::jsonb->>'conn_id')::bigint, a.created_at) g WHERE length(g) = 16)) AS fields \
    FROM audit_alarm a LEFT JOIN \"user\" u ON u.guid = a.\"user\"";
const CONSOLE: &str = "SELECT a.guid, a.created_at, jsonb_build_object(\
    'area', a.type, 'iop', a.iop, 'operator', u.name, 'info', a.info::jsonb) AS fields \
    FROM audit_console a LEFT JOIN \"user\" u ON u.guid = a.operator";
const CLIPBOARD: &str = "SELECT a.guid, a.created_at, jsonb_build_object(\
    'device_id', convert_from(a.remote, 'UTF8'), 'peer_id', convert_from(a.local, 'UTF8'), 'user', u.name, \
    'direction', a.type, 'format', a.format, 'size', a.size, 'orig_size', a.orig_size, 'truncated', a.truncated, \
    'ip', a.info::jsonb->'info'->>'ip', 'conn_id', (a.info::jsonb->>'conn_id')::bigint, 'conn_guid', (SELECT encode(g, 'hex')::uuid::text FROM audit_conn_for(a.remote, a.info::jsonb->>'uuid', (a.info::jsonb->>'conn_id')::bigint, a.created_at) g WHERE length(g) = 16)) AS fields \
    FROM audit_clipboard a LEFT JOIN \"user\" u ON u.guid = a.\"user\"";

fn select(kind: AuditKind) -> &'static str {
    match kind {
        AuditKind::Conn => CONN,
        AuditKind::File => FILE,
        AuditKind::Login => LOGIN,
        AuditKind::Alarm => ALARM,
        AuditKind::Console => CONSOLE,
        AuditKind::Clipboard => CLIPBOARD,
    }
}

fn export_row(r: &PgRow) -> Result<ExportRow, sqlx::Error> {
    Ok(ExportRow { guid: r.try_get("guid")?, created_at: r.try_get("created_at")?, fields: r.try_get("fields")? })
}

impl ExportLock {
    /// Rows before this time are committed or never will be: the oldest open transaction of this
    /// server's sessions (other than this one), or now.
    pub async fn commit_limit(&mut self) -> Result<DateTime<Utc>, sqlx::Error> {
        sqlx::query_scalar(
            "SELECT LEAST(now(), (SELECT min(xact_start) FROM pg_stat_activity \
             WHERE application_name = $1 AND datname = current_database() AND state <> 'idle' AND pid <> pg_backend_pid()))",
        )
        .bind(APPLICATION_NAME)
        .fetch_one(&mut self.0)
        .await
    }

    /// Up to `max` rows of `kind` after `after` and before `limit`, in (created_at, guid) order.
    pub async fn batch(&mut self, kind: AuditKind, after: &ExportPosition, limit: DateTime<Utc>, max: i64) -> Result<Vec<ExportRow>, sqlx::Error> {
        // audit_login.guid is uuid; a uuid orders like its 16 bytes.
        let key = if kind == AuditKind::Login { "encode($2, 'hex')::uuid" } else { "$2" };
        let sql = format!(
            "{} WHERE (a.created_at, a.guid) > ($1, {key}) AND a.created_at < $3 ORDER BY a.created_at, a.guid LIMIT $4",
            select(kind)
        );
        let rows = sqlx::query(&sql).bind(after.t).bind(after.guid_bytes()).bind(limit).bind(max).fetch_all(&mut self.0).await?;
        rows.iter().map(export_row).collect()
    }
}

impl Database {
    /// The export lock on a connection of its own; `None` while another replica holds it.
    pub async fn try_export_lock(&self) -> Result<Option<ExportLock>, sqlx::Error> {
        let mut conn = self.pool.acquire().await?.detach();
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)").bind(AUDIT_EXPORT_LOCK).fetch_one(&mut conn).await?;
        if locked {
            return Ok(Some(ExportLock(conn)));
        }
        let _ = conn.close().await;
        Ok(None)
    }

    /// Writes `audit_export_position` unless a newer epoch is stored; `Some(false)`: not written.
    pub async fn put_export_positions(&self, json: &str, epoch: u64) -> Option<bool> {
        let epoch = i64::try_from(epoch).ok()?;
        sqlx::query(
            "INSERT INTO settings (key, value) VALUES ('audit_export_position', $1) \
             ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value \
             WHERE COALESCE((settings.value::jsonb->>'epoch')::bigint, 0) <= $2",
        )
        .bind(json)
        .bind(epoch)
        .execute(&self.pool)
        .await
        .map(|r| r.rows_affected() == 1)
        .map_err(|e| log::error!("put_export_positions error: {e:?}"))
        .ok()
    }

    /// One clipboard row as the export reads it, for its content record.
    pub async fn export_clipboard_row(&self, guid: &[u8]) -> Option<ExportRow> {
        let row = sqlx::query(&format!("{CLIPBOARD} WHERE a.guid = $1"))
            .bind(guid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("export_clipboard_row error: {e:?}"))
            .ok()??;
        export_row(&row).map_err(|e| log::error!("export_clipboard_row decode error: {e:?}")).ok()
    }

    /// The database clock, which `created_at` uses.
    pub async fn db_now(&self) -> Option<DateTime<Utc>> {
        sqlx::query_scalar("SELECT now()").fetch_one(&self.pool).await.map_err(|e| log::error!("db_now error: {e:?}")).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn db() -> Database {
        Database::new(&crate::testing::fresh_database_url().await).await.unwrap()
    }

    fn start() -> ExportPosition {
        ExportPosition::at(DateTime::from_timestamp(0, 0).unwrap())
    }

    fn guids(rows: &[ExportRow]) -> Vec<Vec<u8>> {
        rows.iter().map(|r| r.guid.clone()).collect()
    }

    async fn console_row(db: &Database, guid: &str, at: &str) {
        sqlx::query("INSERT INTO audit_console (guid, type, iop, info, created_at) VALUES ($1, 0, 1, '{}', $2::timestamptz)")
            .bind(guid.as_bytes()).bind(at).execute(&db.pool).await.unwrap();
    }

    #[tokio::test]
    async fn rows_come_in_time_and_guid_order_after_the_position() {
        let db = db().await;
        console_row(&db, "b", "2026-01-01 10:00:00+00").await;
        console_row(&db, "a", "2026-01-01 10:00:00+00").await;
        console_row(&db, "z", "2026-01-01 09:00:00+00").await;
        let mut lock = db.try_export_lock().await.unwrap().unwrap();
        let limit = lock.commit_limit().await.unwrap();
        let rows = lock.batch(AuditKind::Console, &start(), limit, 500).await.unwrap();
        assert_eq!(guids(&rows), [b"z".to_vec(), b"a".to_vec(), b"b".to_vec()]);
        let rest = lock.batch(AuditKind::Console, &ExportPosition::after(rows[1].created_at, &rows[1].guid), limit, 500).await.unwrap();
        assert_eq!(guids(&rest), [b"b".to_vec()]);
        assert_eq!(rest[0].fields["iop"], 1);
        assert_eq!(lock.batch(AuditKind::Console, &start(), limit, 1).await.unwrap().len(), 1, "max rows");
    }

    #[tokio::test]
    async fn a_row_of_an_open_transaction_waits_for_its_commit() {
        let db = db().await;
        let app: String = sqlx::query_scalar("SELECT current_setting('application_name')").fetch_one(&db.pool).await.unwrap();
        assert_eq!(app, APPLICATION_NAME);
        let mut lock = db.try_export_lock().await.unwrap().unwrap();
        let mut tx = db.pool.begin().await.unwrap();
        sqlx::query("INSERT INTO audit_console (guid, type, iop, info) VALUES ('early'::bytea, 0, 1, '{}')").execute(&mut *tx).await.unwrap();
        sqlx::query("INSERT INTO audit_console (guid, type, iop, info) VALUES ('later'::bytea, 0, 1, '{}')").execute(&db.pool).await.unwrap();
        let limit = lock.commit_limit().await.unwrap();
        let rows = lock.batch(AuditKind::Console, &start(), limit, 500).await.unwrap();
        assert!(rows.is_empty(), "nothing at or after the open transaction's start goes out: {:?}", guids(&rows));
        tx.commit().await.unwrap();
        let limit = lock.commit_limit().await.unwrap();
        let rows = lock.batch(AuditKind::Console, &start(), limit, 500).await.unwrap();
        assert_eq!(guids(&rows), [b"early".to_vec(), b"later".to_vec()], "the late commit is not passed over");
    }

    #[tokio::test]
    async fn one_replica_holds_the_lock_until_its_connection_closes() {
        let db = db().await;
        let first = db.try_export_lock().await.unwrap();
        assert!(first.is_some());
        assert!(db.try_export_lock().await.unwrap().is_none());
        drop(first);
        for _ in 0..50 {
            if db.try_export_lock().await.unwrap().is_some() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        }
        panic!("the lock stayed taken after its connection closed");
    }

    #[tokio::test]
    async fn every_kind_reads_its_fields() {
        let db = db().await;
        for sql in [
            "INSERT INTO audit_conn_event (guid, conn_guid, action, remote, info) VALUES ('o'::bytea, 'o'::bytea, 'open', 'dev1'::bytea, '{\"ip\":\"203.0.113.5\",\"uuid\":\"dXVpZA==\"}')",
            "INSERT INTO audit_conn_event (guid, conn_guid, action, type, local) VALUES ('au'::bytea, 'o'::bytea, 'authorized', 0, 'v1'::bytea)",
            "INSERT INTO audit_file (guid, remote, local, type, path, is_file, info) VALUES ('f'::bytea, 'dev1'::bytea, 'v1'::bytea, 1, '/tmp/a', 1, '{\"conn_id\":3,\"info\":{\"ip\":\"203.0.113.5\"}}')",
            "INSERT INTO audit_login (outcome, client, user_name, ip) VALUES ('ok', 'native', 'bob', '203.0.113.5')",
            "INSERT INTO audit_alarm (guid, type, info, device) VALUES ('al'::bytea, 9, '{\"info\":{}}', 'dev1'::bytea)",
            "INSERT INTO audit_clipboard (guid, remote, local, type, format, size, info) VALUES ('c'::bytea, 'dev1'::bytea, 'v1'::bytea, 2, 'text', 5, '{\"info\":{\"ip\":\"203.0.113.5\"}}')",
        ] {
            sqlx::query(sql).execute(&db.pool).await.unwrap();
        }
        let mut lock = db.try_export_lock().await.unwrap().unwrap();
        let limit = lock.commit_limit().await.unwrap();
        let read = |kind| (kind, start());
        let mut fields = Vec::new();
        for (kind, after) in [AuditKind::Conn, AuditKind::File, AuditKind::Login, AuditKind::Alarm, AuditKind::Clipboard].map(read) {
            fields.push(lock.batch(kind, &after, limit, 500).await.unwrap().into_iter().map(|r| r.fields).collect::<Vec<_>>());
        }
        assert_eq!((fields[0].len(), fields[0][1]["action"].as_str(), fields[0][1]["device_id"].as_str()), (2, Some("authorized"), Some("dev1")));
        assert_eq!(fields[0][0]["ip"], "203.0.113.5");
        assert_eq!((fields[0][0]["info"].get("uuid"), &fields[0][0]["info"]["ip"]), (None, &serde_json::json!("203.0.113.5")), "the device uuid is not exported");
        assert_eq!((fields[1][0]["path"].as_str(), fields[1][0]["is_file"].as_bool(), fields[1][0]["ip"].as_str()), (Some("/tmp/a"), Some(true), Some("203.0.113.5")));
        assert_eq!(fields[2][0]["user"], "bob");
        assert_eq!(fields[3][0]["alarm_type"], 9);
        assert_eq!((fields[4][0]["size"].as_i64(), fields[4][0]["direction"].as_i64()), (Some(5), Some(2)));
        assert_eq!(db.export_clipboard_row(b"c").await.unwrap().fields["format"], "text");
        let login = lock.batch(AuditKind::Login, &start(), limit, 500).await.unwrap();
        let after = ExportPosition::after(login[0].created_at, &login[0].guid);
        assert!(lock.batch(AuditKind::Login, &after, limit, 500).await.unwrap().is_empty(), "uuid guids compare as their bytes");
    }

    #[tokio::test]
    async fn conn_guid_links_file_alarm_and_clipboard_records() {
        let db = db().await;
        let guid = "11111111-2222-3333-4444-555555555555";
        let info = |conn: i64| format!(r#"{{"conn_id":{conn},"uuid":"dXVpZA==","info":{{"ip":"203.0.113.5"}}}}"#);
        for sql in [
            format!("INSERT INTO audit_conn_event (guid, conn_guid, action, remote, info, created_at) VALUES (decode('{0}', 'hex'), decode('{0}', 'hex'), 'open', 'dev1'::bytea, '{1}', now() - interval '1 minute')", guid.replace('-', ""), info(3)),
            format!("INSERT INTO audit_file (guid, remote, local, type, path, is_file, info) VALUES ('f1'::bytea, 'dev1'::bytea, 'v1'::bytea, 1, '/tmp/a', 1, '{}')", info(3)),
            format!("INSERT INTO audit_file (guid, remote, local, type, path, is_file, info) VALUES ('f2'::bytea, 'dev1'::bytea, 'v1'::bytea, 1, '/tmp/a', 1, '{}')", info(99)),
            format!("INSERT INTO audit_alarm (guid, type, info, device) VALUES ('al'::bytea, 9, '{}', 'dev1'::bytea)", info(3)),
            format!("INSERT INTO audit_clipboard (guid, remote, local, type, format, size, info) VALUES ('c'::bytea, 'dev1'::bytea, 'v1'::bytea, 2, 'text', 5, '{}')", info(3)),
        ] {
            sqlx::query(&sql).execute(&db.pool).await.unwrap();
        }
        let mut lock = db.try_export_lock().await.unwrap().unwrap();
        let limit = lock.commit_limit().await.unwrap();
        let file = lock.batch(AuditKind::File, &start(), limit, 500).await.unwrap();
        let alarm = lock.batch(AuditKind::Alarm, &start(), limit, 500).await.unwrap();
        let by = |rows: &[ExportRow], g: &[u8]| rows.iter().find(|r| r.guid == g).unwrap().fields["conn_guid"].clone();
        assert_eq!(by(&file, b"f1"), guid);
        assert!(by(&file, b"f2").is_null(), "another conn_id links to nothing");
        assert_eq!(by(&alarm, b"al"), guid);
        assert_eq!(db.export_clipboard_row(b"c").await.unwrap().fields["conn_guid"], guid);
    }

    #[tokio::test]
    async fn a_position_of_an_older_epoch_is_not_written() {
        let db = db().await;
        assert_eq!(db.put_export_positions(r#"{"epoch":2}"#, 2).await, Some(true));
        assert_eq!(db.put_export_positions(r#"{"epoch":1}"#, 1).await, Some(false));
        assert_eq!(db.get_setting("audit_export_position").await, Some(Some(r#"{"epoch":2}"#.to_string())));
        assert_eq!(db.put_export_positions(r#"{"epoch":3}"#, 3).await, Some(true));
    }

    #[tokio::test]
    async fn connections_ask_the_server_for_keepalives() {
        let db = db().await;
        let idle: String = sqlx::query_scalar("SELECT current_setting('tcp_keepalives_idle')").fetch_one(&db.pool).await.unwrap();
        assert_eq!(idle, "30");
    }
}
