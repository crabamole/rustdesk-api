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
use crate::types;
use crate::UserId;
use sqlx::{
    postgres::{PgConnection, PgPool, PgPoolOptions},
    Connection, Row,
};
use std::collections::BTreeMap;
use std::env;
use std::time::Duration;
use utils::guid_into_uuid;
use utils::types::AddressBook;
use utils::Admission;
use utils::AbPeer;
use utils::AbRule;
use utils::AbTag;
use utils::CpuCount;
use utils::Group;
use utils::OidcState;
use utils::Peer;
use utils::Platform;
use utils::StrategySummary;
use utils::UpdateUserRequest;
use utils::UserListResponse;

pub mod export;

use base64::prelude::{Engine as _, BASE64_STANDARD};

/// `%q%` for LIKE/ILIKE, with the user's own `%`, `_` and `\` matched literally.
fn like_contains(q: &str) -> String {
    let escaped = q.replace('\\', "\\\\").replace('%', "\\%").replace('_', "\\_");
    format!("%{escaped}%")
}

use uuid::Uuid;

#[derive(Clone)]
pub struct Database {
    pool: PgPool,
}

#[cfg(any(test, feature = "test-util"))]
pub(crate) struct AuditConnRow {
    pub conn_type: Option<i16>,
    pub local: Option<Vec<u8>>,
    pub end_time: Option<String>,
    pub info: String,
    pub note: Option<String>,
}

#[cfg(test)]
pub(crate) struct AuditFileRow {
    pub remote: Vec<u8>,
    pub local: Option<Vec<u8>>,
    pub user: Option<Vec<u8>>,
    pub info: String,
}

#[cfg(test)]
pub(crate) struct AuditClipboardRow {
    pub remote: Vec<u8>,
    pub local: Option<Vec<u8>>,
    pub user: Option<Vec<u8>>,
    pub info: String,
    pub format: String,
    pub size: i64,
}

#[cfg(test)]
pub(crate) struct AuditAlarmRow {
    pub user: Option<Vec<u8>>,
    pub info: String,
}

#[cfg(any(test, feature = "test-util"))]
pub struct DatabaseConnection {
    pool: PgPool,
}

pub struct DatabaseUserInfo {
    pub active: bool,
    pub admin: bool,
}

#[cfg(any(test, feature = "test-util"))]
macro_rules! unwrap_or_return_tuple {
    ($first:expr, $opt:expr) => {
        match $opt {
            Some(v) => v,
            None => return ($first, None),
        }
    };
}

pub type DbError = Box<dyn std::error::Error + Send + Sync>;

/// A `MigrateError` (checksum mismatch, downgrade, ...) is permanent: it will not heal by
/// waiting, unlike a connection error. Callers use this to pick a log level.
fn is_migrate_error(e: &DbError) -> bool {
    e.downcast_ref::<sqlx::migrate::MigrateError>().is_some()
}

/// Runs one audit write without waiting for the WAL flush: a database crash may lose the last
/// audit rows, never corrupt them, and connection setup no longer waits on the disk.
async fn execute_async_commit<'q>(
    pool: &PgPool,
    query: sqlx::query::Query<'q, sqlx::Postgres, sqlx::postgres::PgArguments>,
) -> Result<sqlx::postgres::PgQueryResult, sqlx::Error> {
    let mut tx = pool.begin().await?;
    sqlx::query("SET LOCAL synchronous_commit = off").execute(&mut *tx).await?;
    let res = query.execute(&mut *tx).await?;
    tx.commit().await?;
    Ok(res)
}

/// Advisory lock key of the audit purge: only one replica purges at a time.
pub(crate) const AUDIT_PURGE_LOCK: i64 = 0x6175_6469_745f_7072; // "audit_pr"
const AUDIT_PURGE_BATCH: i64 = 10_000;

impl Database {
    #[cfg(test)]
    pub(crate) fn pool_for_test(&self) -> &PgPool {
        &self.pool
    }

    /// `None`: database error; `Some(None)`: no row for `key`.
    pub async fn get_setting(&self, key: &str) -> Option<Option<String>> {
        sqlx::query_scalar("SELECT value FROM settings WHERE key = $1")
            .bind(key).fetch_optional(&self.pool).await
            .map_err(|e| log::error!("get_setting {key} error: {e:?}")).ok()
    }

    /// Replaces only the `settings` member of a JSON setting in one statement, so a concurrent change of the
    /// other members is not overwritten; `insert` is the whole value when the row does not exist.
    pub async fn put_setting_member_settings(&self, key: &str, insert: &str, member: &str) -> Option<()> {
        sqlx::query("INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE \
                     SET value = jsonb_set(settings.value::jsonb, '{settings}', $3::jsonb)::text")
            .bind(key).bind(insert).bind(member).execute(&self.pool).await
            .map(|_| ()).map_err(|e| log::error!("put_setting_member_settings {key} error: {e:?}")).ok()
    }

    pub async fn put_setting(&self, key: &str, value: &str) -> Option<()> {
        sqlx::query("INSERT INTO settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
            .bind(key).bind(value).execute(&self.pool).await
            .map(|_| ()).map_err(|e| log::error!("put_setting {key} error: {e:?}")).ok()
    }

    /// Deletes (or with `dry_run` counts) rows older than each limit above 0, in batches.
    /// `Ok(None)`: another replica holds the purge lock.
    pub async fn purge_audit(
        &self,
        limits: &[(utils::retention::AuditKind, u32)],
        holds: &[(utils::retention::AuditKind, sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>)],
        dry_run: bool,
    )
        -> Result<Option<Vec<(utils::retention::AuditKind, u64)>>, sqlx::Error> {
        let mut conn = self.pool.acquire().await?;
        let locked: bool = sqlx::query_scalar("SELECT pg_try_advisory_lock($1)").bind(AUDIT_PURGE_LOCK).fetch_one(&mut *conn).await?;
        if !locked {
            return Ok(None);
        }
        let result: Result<Vec<(utils::retention::AuditKind, u64)>, sqlx::Error> = async {
            let mut out = Vec::new();
            for &(kind, days) in limits.iter().filter(|(_, d)| *d > 0) {
                let days = i32::try_from(days).map_err(|_| sqlx::Error::Protocol(format!("{} limit {days} is too large", kind.key())))?;
                let hold = holds.iter().find(|(k, _)| *k == kind).map(|(_, t)| *t);
                if kind == utils::retention::AuditKind::Conn {
                    out.push((kind, purge_audit_conns(&mut conn, days, hold, dry_run).await?));
                    continue;
                }
                let t = kind.table();
                let n = if dry_run {
                    sqlx::query_scalar::<_, i64>(&format!("SELECT COUNT(*) FROM {t} WHERE created_at < now() - make_interval(days => $1) \
                         AND ($2::timestamptz IS NULL OR created_at < $2)"))
                        .bind(days).bind(hold).fetch_one(&mut *conn).await? as u64
                } else {
                    let mut total = 0u64;
                    loop {
                        let n = sqlx::query(&format!(
                            "DELETE FROM {t} WHERE ctid IN (SELECT ctid FROM {t} WHERE created_at < now() - make_interval(days => $1) \
                             AND ($3::timestamptz IS NULL OR created_at < $3) LIMIT $2)"))
                            .bind(days).bind(AUDIT_PURGE_BATCH).bind(hold).execute(&mut *conn).await?.rows_affected();
                        total += n;
                        if n < AUDIT_PURGE_BATCH as u64 { break; }
                    }
                    total
                };
                out.push((kind, n));
            }
            Ok(out)
        }.await;
        // Unlock on every path: the connection goes back to the pool and would keep the lock.
        if let Err(e) = sqlx::query("SELECT pg_advisory_unlock($1)").bind(AUDIT_PURGE_LOCK).execute(&mut *conn).await {
            log::error!("audit purge unlock error: {e:?}");
            let _ = conn.detach().close().await;
        }
        result.map(Some)
    }
}

/// Connections whose `open` event is older than `days` (or with `dry_run` only counted); each goes
/// with all its events. With a `hold`, a connection with an event at or after it stays.
async fn purge_audit_conns(
    conn: &mut PgConnection,
    days: i32,
    hold: Option<sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>>,
    dry_run: bool,
) -> Result<u64, sqlx::Error> {
    let old = |h: &str| format!(
        "o.action = 'open' AND o.created_at < now() - make_interval(days => $1) AND ({h}::timestamptz IS NULL OR NOT EXISTS \
         (SELECT 1 FROM audit_conn_event x WHERE x.conn_guid = o.guid AND x.created_at >= {h}))"
    );
    if dry_run {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM audit_conn_event o WHERE {}", old("$2")))
            .bind(days).bind(hold).fetch_one(&mut *conn).await?;
        return Ok(n as u64);
    }
    let mut total = 0u64;
    loop {
        let n: i64 = sqlx::query_scalar(&format!(
            "WITH c AS (SELECT o.guid FROM audit_conn_event o WHERE {} LIMIT $2), \
             d AS (DELETE FROM audit_conn_event e USING c WHERE e.conn_guid = c.guid) \
             SELECT COUNT(*) FROM c", old("$3")))
            .bind(days).bind(AUDIT_PURGE_BATCH).bind(hold).fetch_one(&mut *conn).await?;
        total += n as u64;
        if n < AUDIT_PURGE_BATCH {
            break;
        }
    }
    Ok(total)
}

impl Database {
    /// One attempt: connect and apply migrations.
    pub async fn new(url: &str) -> Result<Self, DbError> {
        // sqlx's pool retries internally on connection errors until `acquire_timeout` (default
        // 30s) elapses, then reports the generic "pool timed out" error, hiding the real cause
        // and stretching our retry cadence past the spec's 1/2/4/5s backoff. Make one plain
        // connection attempt first so the real error (e.g. connection refused) surfaces
        // immediately, then build the pool.
        PgConnection::connect(url).await?.close().await?;

        let max_connections: u32 = env::var("MAX_DATABASE_CONNECTIONS")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or((num_cpus::get() * 4) as u32);
        // The export's commit limit counts only this server's sessions (docs/design-audit-export.md).
        let options = url.parse::<sqlx::postgres::PgConnectOptions>()?.application_name(export::APPLICATION_NAME)
            .options([("tcp_keepalives_idle", "30"), ("tcp_keepalives_interval", "10"), ("tcp_keepalives_count", "3")]);
        let pool = PgPoolOptions::new()
            .max_connections(max_connections)
            .acquire_timeout(Duration::from_secs(5))
            .connect_with(options)
            .await?;
        sqlx::migrate!("./migrations").run(&pool).await?;
        Ok(Database { pool })
    }

    /// Connect and migrate, retrying until it succeeds. Kubernetes' startupProbe
    /// decides when to give up and restart the container.
    pub async fn connect_with_retry(url: &str) -> Self {
        let mut backoff = crate::retry::Backoff::new();
        loop {
            match Self::new(url).await {
                Ok(db) => return db,
                Err(e) => {
                    let delay = backoff.next_delay();
                    if is_migrate_error(&e) {
                        // Checksum mismatch, downgrade, etc: these never heal on their own, but
                        // we still retry (the startupProbe decides when to give up). Log at
                        // `error` so a CrashLoop from this is diagnosable at a glance.
                        log::error!(
                            "database migration failed ({e}), retrying in {}s",
                            delay.as_secs()
                        );
                    } else {
                        log::warn!("database not ready ({e}), retrying in {}s", delay.as_secs());
                    }
                    tokio::time::sleep(delay).await;
                }
            }
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_close(&self) {
        self.pool.close().await;
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn find_user_by_name(
        &self,
        username: &str,
    ) -> (
        DatabaseConnection,
        Option<(UserId, Option<String>, DatabaseUserInfo)>,
    ) {
        let conn = DatabaseConnection {
            pool: self.pool.clone(),
        };

        let res = sqlx::query(
            "SELECT guid, status, role, email FROM \"user\" WHERE name = $1",
        )
        .bind(username)
        .fetch_one(&self.pool)
        .await;

        let res = unwrap_or_return_tuple!(conn, res.ok());

        let user_id: UserId = res.try_get::<Vec<u8>, _>("guid").unwrap();
        let email: Option<String> = res.try_get::<Option<String>, _>("email").unwrap_or(None);
        let status: i16 = res.try_get::<i16, _>("status").unwrap_or(0);
        let role: i16 = res.try_get::<i16, _>("role").unwrap_or(0);
        let dbi = DatabaseUserInfo {
            active: status == 1,
            admin: role == 1,
        };

        (conn, Some((user_id, email, dbi)))
    }

    pub async fn get_legacy_address_book(&self, user_id: UserId) -> Option<AddressBook> {
        let res = sqlx::query(
            "SELECT ab FROM ab_legacy WHERE user_guid = $1",
        )
        .bind(&user_id)
        .fetch_one(&self.pool)
        .await
        .ok()?;

        let ab_str: String = res.try_get::<String, _>("ab").unwrap_or_default();
        let ab = AddressBook {
            ab: ab_str,
            ..Default::default()
        };

        Some(ab)
    }

    pub async fn update_legacy_address_books(
        &self,
        values: Vec<(UserId, AddressBook)>,
    ) -> Option<()> {
        let values_count = values.len() as u64;
        let mut total_affected = 0u64;

        for (user_guid, ab) in &values {
            let res = sqlx::query(
                "INSERT INTO ab_legacy (user_guid, ab) VALUES ($1, $2) \
                 ON CONFLICT (user_guid) DO UPDATE SET ab = $2",
            )
            .bind(user_guid)
            .bind(&ab.ab)
            .execute(&self.pool)
            .await
            .ok()?
            .rows_affected();
            total_affected += res;
        }

        if total_affected != values_count {
            return None;
        }

        Some(())
    }

    pub async fn ui_get_all_users(&self) -> Option<Vec<types::UserInfo>> {
        let rows = sqlx::query(
            r#"SELECT
                "user".guid as id,
                "user".status,
                "user".role,
                "user".name as username,
                ab_legacy.ab
            FROM
                "user"
                LEFT JOIN ab_legacy
                    ON ab_legacy.user_guid = "user".guid"#,
        )
        .fetch_all(&self.pool)
        .await
        .ok()?;

        let mut users = Vec::new();
        for row in rows {
            let info = types::UserInfo {
                id: row.try_get::<Vec<u8>, _>("id").unwrap_or_default(),
                active: row.try_get::<i16, _>("status").unwrap_or(0) != 0,
                admin: row.try_get::<i16, _>("role").unwrap_or(0) != 0,
                username: row.try_get::<String, _>("username").unwrap_or_default(),
                address_book: row.try_get::<String, _>("ab").unwrap_or_default(),
            };
            users.push(info);
        }

        Some(users)
    }

    pub async fn ui_get_user_info(&self, username: String) -> Option<types::UserInfo> {
        let row = sqlx::query(
            r#"SELECT
                "user".guid as id,
                "user".status,
                "user".role,
                "user".name as username,
                ab_legacy.ab
            FROM
                "user"
                LEFT JOIN ab_legacy
                    ON ab_legacy.user_guid = "user".guid
            WHERE
                "user".name = $1"#,
        )
        .bind(&username)
        .fetch_one(&self.pool)
        .await
        .ok()?;

        Some(types::UserInfo {
            id: row.try_get::<Vec<u8>, _>("id").unwrap_or_default(),
            active: row.try_get::<i16, _>("status").unwrap_or(0) != 0,
            admin: row.try_get::<i16, _>("role").unwrap_or(0) != 0,
            username: row.try_get::<String, _>("username").unwrap_or_default(),
            address_book: row.try_get::<String, _>("ab").unwrap_or_default(),
        })
    }

    pub async fn create_user(
        &self,
        username: String,
        admin: bool,
    ) -> Option<UserId> {
        let guid = Uuid::new_v4().as_bytes().to_vec();
        let role: i16 = if admin { 1 } else { 0 };

        sqlx::query(
            "INSERT INTO \"user\" (guid, status, role, name, grp, team) \
             VALUES ($1, 1, $2, $3, \
             (SELECT guid FROM grp WHERE name = 'Default'), \
             (SELECT guid FROM team WHERE name = 'Default'))",
        )
        .bind(&guid)
        .bind(role)
        .bind(&username)
        .execute(&self.pool)
        .await
        .ok()?;

        Some(guid)
    }

    /// `{guid, name, email}` of each user in `uuids` that exists, for console log rows.
    pub async fn user_refs(&self, uuids: &[String]) -> Vec<serde_json::Value> {
        let guids: Vec<Vec<u8>> = uuids.iter().filter_map(|u| utils::uuid_into_guid(u)).collect();
        sqlx::query("SELECT guid, name, email FROM \"user\" WHERE guid = ANY($1)")
            .bind(&guids)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| log::error!("user_refs error: {e:?}"))
            .unwrap_or_default()
            .iter()
            .map(|r| serde_json::json!({
                "guid": utils::guid_into_uuid(r.try_get::<Vec<u8>, _>("guid").unwrap_or_default()),
                "name": r.try_get::<Option<String>, _>("name").ok().flatten(),
                "email": r.try_get::<Option<String>, _>("email").ok().flatten(),
            }))
            .collect()
    }

    pub async fn delete_user(&self, uuid: &str) -> Option<()> {
        let user_id = Uuid::parse_str(uuid);
        if user_id.is_err() {
            log::error!("delete user error: {:?}", uuid);
            return None;
        }
        let user_id = user_id.unwrap().as_bytes().to_vec();

        let deleted = sqlx::query("DELETE FROM \"user\" WHERE guid = $1")
            .bind(&user_id)
            .execute(&self.pool)
            .await
            .ok()?
            .rows_affected();
        if deleted == 0 {
            return None;
        }

        sqlx::query("DELETE FROM ab_legacy WHERE user_guid = $1")
            .bind(&user_id)
            .execute(&self.pool)
            .await
            .ok();

        sqlx::query("DELETE FROM ab WHERE owner = $1")
            .bind(&user_id)
            .execute(&self.pool)
            .await
            .ok();

        sqlx::query("DELETE FROM session WHERE \"user\" = $1")
            .bind(&user_id)
            .execute(&self.pool)
            .await
            .ok();

        Some(())
    }

    pub async fn update_systeminfo(&self, systeminfo: utils::SystemInfo) -> Option<()> {
        // Peers are identified by the (id, uuid) pair reported in this upload;
        // without both there is no single row to patch.
        let id = systeminfo.id.clone()?;
        let uuid = systeminfo.uuid.clone()?;
        let uuid_decoded = BASE64_STANDARD.decode(uuid).ok()?;

        // hbbs owns `ip`; drop it and any absent (null) field so the merge
        // below cannot erase what hbbs or a prior upload already stored.
        let mut patch = serde_json::to_value(&systeminfo).ok()?;
        if let serde_json::Value::Object(map) = &mut patch {
            map.remove("ip");
            // The UUID ties the ID to the machine (hbbs, audit records); device lists must not show it.
            map.remove("uuid");
            map.retain(|_, v| !v.is_null());
        }

        let res = sqlx::query(
            "UPDATE peer \
             SET info = (COALESCE(NULLIF(info, ''), '{}')::jsonb || $1::jsonb)::text \
             WHERE id = $2 AND uuid = $3",
        )
        .bind(&patch)
        .bind(&id)
        .bind(&uuid_decoded)
        .execute(&self.pool)
        .await
        .ok()?
        .rows_affected();

        if res == 0 {
            None
        } else {
            Some(())
        }
    }

    pub async fn update_heartbeat(&self, heartbeat: utils::HeartbeatRequest) -> Option<()> {
        let uuid = heartbeat.uuid.clone();
        let uuid_decoded = BASE64_STANDARD.decode(uuid);
        if uuid_decoded.is_ok() {
            let uuid_decoded = uuid_decoded.unwrap();
            log::debug!(
                "uuid_decoded: {:?} {:?}",
                uuid_decoded,
                String::from_utf8(uuid_decoded.clone())
            );
            let res = sqlx::query(
                "UPDATE peer SET last_online = current_timestamp, policy_modified_at = $2 WHERE uuid = $1",
            )
            .bind(&uuid_decoded)
            .bind(heartbeat.modified_at as i64)
            .execute(&self.pool)
            .await;
            if res.is_err() {
                log::debug!("update_heartbeat error: {:?}", res.as_ref().err());
                return None;
            }
            let res = res.unwrap().rows_affected();

            if res == 0 {
                return None;
            } else {
                log::debug!("update_heartbeat row affected: {:?}", res);
                return Some(());
            }
        }
        None
    }

    /// The account for an OIDC identity, created on first login. `sub` is the identity;
    /// `name` and `email` are display data refreshed on every login. An account without a
    /// subject (created before 0004, or by an admin) is adopted when exactly one has `email`.
    pub async fn get_user_for_oauth2(
        &self,
        sub: &str,
        name: &str,
        email: Option<&str>,
    ) -> Option<(UserId, String, DatabaseUserInfo)> {
        if self.user_by_oidc_sub(sub).await.is_some() {
            self.refresh_oidc_user(sub, name, email).await;
        } else if !self.adopt_user_by_email(sub, name, email).await {
            self.create_oidc_user(sub, name, email).await;
        }
        self.user_by_oidc_sub(sub).await
    }

    async fn user_by_oidc_sub(&self, sub: &str) -> Option<(UserId, String, DatabaseUserInfo)> {
        let row = sqlx::query("SELECT guid, status, role, name FROM \"user\" WHERE oidc_sub = $1")
            .bind(sub)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("get_user_for_oauth2 lookup error: {e:?}"))
            .ok()??;
        let dbi = DatabaseUserInfo {
            active: row.try_get::<i16, _>("status").unwrap_or(0) == 1,
            admin: row.try_get::<i16, _>("role").unwrap_or(0) == 1,
        };
        Some((row.try_get("guid").ok()?, row.try_get("name").ok()?, dbi))
    }

    async fn refresh_oidc_user(&self, sub: &str, name: &str, email: Option<&str>) {
        let res = sqlx::query("UPDATE \"user\" SET name = $2, email = $3 WHERE oidc_sub = $1")
            .bind(sub)
            .bind(name)
            .bind(email)
            .execute(&self.pool)
            .await;
        if let Err(e) = res {
            log::error!("get_user_for_oauth2 refresh error: {e:?}");
        }
    }

    async fn adopt_user_by_email(&self, sub: &str, name: &str, email: Option<&str>) -> bool {
        let Some(email) = email else { return false };
        let candidates: Vec<Vec<u8>> =
            match sqlx::query_scalar("SELECT guid FROM \"user\" WHERE oidc_sub IS NULL AND email = $1")
                .bind(email)
                .fetch_all(&self.pool)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    log::error!("get_user_for_oauth2 adopt lookup error: {e:?}");
                    return false;
                }
            };
        let [guid] = candidates.as_slice() else { return false };
        let res = sqlx::query("UPDATE \"user\" SET oidc_sub = $2, name = $3 WHERE guid = $1 AND oidc_sub IS NULL")
            .bind(guid)
            .bind(sub)
            .bind(name)
            .execute(&self.pool)
            .await;
        matches!(res, Ok(r) if r.rows_affected() == 1)
    }

    async fn create_oidc_user(&self, sub: &str, name: &str, email: Option<&str>) {
        let active: i16 = if env::var("OAUTH2_CREATE_USER").unwrap_or_default() == "1" { 1 } else { 0 };
        let user_guid = Uuid::new_v4().as_bytes().to_vec();
        let inserted = sqlx::query(
            "INSERT INTO \"user\"(guid, grp, team, status, role, name, email, oidc_sub) \
             VALUES ($1, \
             (SELECT guid FROM grp WHERE name = 'Default'), \
             (SELECT guid FROM team WHERE name = 'Default'), $2, 0, $3, $4, $5) \
             ON CONFLICT (oidc_sub) DO NOTHING",
        )
        .bind(&user_guid)
        .bind(active)
        .bind(name)
        .bind(email)
        .bind(sub)
        .execute(&self.pool)
        .await;
        match inserted {
            Ok(r) if r.rows_affected() == 1 => {}
            Ok(_) => return, // a concurrent first login created it
            Err(e) => {
                log::error!("get_user_for_oauth2 error while creating user: {e:?}");
                return;
            }
        }
        // Clients label the personal book themselves; the name only has to be unique.
        let ab_name = format!("personal:{}", Uuid::from_slice(&user_guid).map(|u| u.to_string()).unwrap_or_default());
        let res = sqlx::query("INSERT INTO ab(guid, name, owner, personal, info) VALUES ($1, $2, $3, 1, '{}')")
            .bind(Uuid::new_v4().as_bytes().to_vec())
            .bind(ab_name)
            .bind(&user_guid)
            .execute(&self.pool)
            .await;
        if let Err(e) = res {
            log::error!("get_user_for_oauth2 error while creating ab: {e:?}");
        }
    }

    /// Finds the one user whose email is `email` (case-insensitive). Errors list the
    /// candidates when several users share it.
    pub async fn resolve_user(&self, email: &str) -> Result<(UserId, String), String> {
        let rows = sqlx::query("SELECT guid, name, oidc_sub FROM \"user\" WHERE lower(email) = lower($1)")
            .bind(email)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| format!("database error: {e}"))?;
        let field = |r: &sqlx::postgres::PgRow, c: &str| r.try_get::<Option<String>, _>(c).ok().flatten().unwrap_or_default();
        match rows.as_slice() {
            [] => Err(format!("no user has email {email:?}; users are created on their first OIDC login")),
            [r] => Ok((r.try_get::<Vec<u8>, _>("guid").unwrap_or_default(), field(r, "name"))),
            many => Err(format!(
                "{email:?} belongs to {} users; fix it at the IdP or in the console:\n{}",
                many.len(),
                many.iter()
                    .map(|r| format!("  name={} sub={}", field(r, "name"), field(r, "oidc_sub")))
                    .collect::<Vec<_>>()
                    .join("\n")
            )),
        }
    }

    /// Promotes (active admin) or demotes the user with email `email` (see
    /// `resolve_user`) and returns its display name. Promoting also hands over shared
    /// address books whose owner was deleted.
    pub async fn set_admin(&self, email: &str, admin: bool) -> Result<String, String> {
        let (guid, name) = self.resolve_user(email).await?;
        let sql = if admin {
            "UPDATE \"user\" SET role = 1, status = 1 WHERE guid = $1"
        } else {
            "UPDATE \"user\" SET role = 0 WHERE guid = $1"
        };
        sqlx::query(sql)
            .bind(&guid)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("database error: {e}"))?;
        if admin {
            // Shared address books left ownerless by migration 0002.
            sqlx::query(
                "UPDATE ab SET owner = $1 WHERE personal = 0 AND owner NOT IN (SELECT guid FROM \"user\")",
            )
            .bind(&guid)
            .execute(&self.pool)
            .await
            .map_err(|e| format!("database error while adopting shared address books: {e}"))?;
        }
        Ok(name)
    }

    pub async fn get_personal_address_book(&self, user_id: UserId) {
        let _res = sqlx::query(
            "SELECT guid FROM ab WHERE owner = $1 AND personal = 1",
        )
        .bind(&user_id)
        .fetch_one(&self.pool)
        .await
        .ok();
    }

    pub async fn get_ab_personal_guid(&self, user_id: UserId) -> Option<String> {
        let res = sqlx::query(
            r#"SELECT a.guid FROM ab as a, "user" as u
               WHERE u.guid = $1 AND a.personal = 1 AND a.owner = u.guid AND u.status = 1"#,
        )
        .bind(&user_id)
        .fetch_one(&self.pool)
        .await;
        if res.is_err() {
            log::error!("get_ab_personal_guid error: {:?}", res.as_ref().err());
            return None;
        }

        let res = res.unwrap();
        let guid_bytes: Vec<u8> = res.try_get::<Vec<u8>, _>("guid").unwrap();
        let guid_u8: Result<[u8; 16], _> = guid_bytes.try_into();
        if guid_u8.is_err() {
            log::error!("get_ab_personal_guid error: {:?}", guid_u8);
            return None;
        }
        let guid_u8: [u8; 16] = guid_u8.unwrap();
        let guid = Uuid::from_bytes(guid_u8).to_string();
        Some(guid)
    }

    /// Share rule `user_id` holds on address book `ab`: 3 (full control) for
    /// the owner, for admins on shared books, else the highest `ab_rule` granted
    /// to the user or their group. Other users' personal books are always 0.
    /// None if the book does not exist.
    pub async fn get_ab_rule_for_user(&self, ab: &str, user_id: &UserId, is_admin: bool) -> Option<u32> {
        let ab_guid = Uuid::parse_str(ab).ok()?.as_bytes().to_vec();
        let row = sqlx::query(
            r#"SELECT a.owner = $2 AS is_owner, a.personal,
                  (SELECT MAX(r.rule) FROM ab_rule r
                   WHERE r.ab = a.guid
                     AND (r."user" = $2 OR r.grp IN (SELECT grp FROM "user" WHERE guid = $2))) AS rule
               FROM ab a WHERE a.guid = $1"#,
        )
        .bind(&ab_guid)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .ok()??;
        if row.try_get::<bool, _>("is_owner").unwrap_or(false) {
            return Some(3);
        }
        if row.try_get::<i16, _>("personal").unwrap_or(1) != 0 {
            return Some(0);
        }
        if is_admin {
            return Some(3);
        }
        let rule = row.try_get::<Option<i16>, _>("rule").ok().flatten().unwrap_or(0);
        Some(rule.max(0) as u32)
    }

    pub async fn add_peer_to_ab(&self, ab: &str, ab_peer: AbPeer) -> Option<()> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("add_peer_to_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let ab_peer_guid = Uuid::new_v4().as_bytes().to_vec();
        let ab_peer_json = rocket::serde::json::to_string(&ab_peer).unwrap();

        // Delete existing peer with same ab+id first
        let res = sqlx::query("DELETE FROM ab_peer WHERE ab = $1 AND id = $2")
            .bind(&ab_guid)
            .bind(&ab_peer.id)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("add_peer_to_ab delete error: {:?}", res.as_ref().err());
        }

        let res = sqlx::query(
            "INSERT INTO ab_peer (guid, ab, peer, id, note, created_at, info) \
             VALUES ($1, $2, (SELECT guid FROM peer WHERE id = $3), $3, $4, current_timestamp, $5) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&ab_peer_guid)
        .bind(&ab_guid)
        .bind(&ab_peer.id)
        .bind("")
        .bind(&ab_peer_json)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("add_peer_to_ab error: {:?}", res.as_ref().err());
            return None;
        }
        Some(())
    }

    pub async fn get_peers_from_ab(&self, ab: &str) -> Option<Vec<AbPeer>> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_peers_from_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query(
            "SELECT info FROM ab_peer WHERE ab_peer.ab = $1",
        )
        .bind(&ab_guid)
        .fetch_all(&self.pool)
        .await;
        if res.is_err() {
            log::error!("get_peers_from_ab error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        let mut ab_peers = Vec::new();
        for row in res {
            let info: String = row.try_get::<String, _>("info").unwrap_or_default();
            let ab_peer: AbPeer = rocket::serde::json::from_str(&info).unwrap();
            log::debug!("ab_peer: {:?}", ab_peer);
            ab_peers.push(ab_peer);
        }
        Some(ab_peers)
    }

    pub async fn delete_peer_from_ab(&self, ab: &str, id: &str) -> Option<()> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("delete_peer_from_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query("DELETE FROM ab_peer WHERE ab = $1 AND id = $2")
            .bind(&ab_guid)
            .bind(id)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("delete_peer_from_ab error: {:?}", res.as_ref().err());
            return None;
        }
        Some(())
    }

    pub async fn get_ab_peer(&self, ab: &str, id: &str) -> Option<AbPeer> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_ab_peer error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query(
            "SELECT info FROM ab_peer WHERE ab_peer.ab = $1 AND ab_peer.id = $2",
        )
        .bind(&ab_guid)
        .bind(id)
        .fetch_one(&self.pool)
        .await;
        if res.is_err() {
            log::error!("get_ab_peer error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        let info: String = res.try_get::<String, _>("info").unwrap_or_default();
        let ab_peer: AbPeer = rocket::serde::json::from_str(&info).unwrap();
        Some(ab_peer)
    }

    pub async fn add_tag_to_ab(&self, ab: &str, tag: AbTag) -> Option<()> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("add_tag_to_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();

        // Delete existing tag first, then insert
        let res = sqlx::query("DELETE FROM ab_tag WHERE ab = $1 AND name = $2")
            .bind(&ab_guid)
            .bind(&tag.name)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("add_tag_to_ab delete error: {:?}", res.as_ref().err());
        }

        let color_val = tag.color as i64;
        let res = sqlx::query(
            "INSERT INTO ab_tag (ab, name, color) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
        )
        .bind(&ab_guid)
        .bind(&tag.name)
        .bind(color_val)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("add_tag_to_ab error: {:?}", res.as_ref().err());
            return None;
        }
        Some(())
    }

    pub async fn get_ab_tags(&self, ab: &str) -> Option<Vec<AbTag>> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_ab_tags error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query("SELECT name, color FROM ab_tag WHERE ab = $1")
            .bind(&ab_guid)
            .fetch_all(&self.pool)
            .await;
        if res.is_err() {
            log::error!("get_ab_tags error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        let mut ab_tags = Vec::new();
        for row in res {
            let ab_tag = AbTag {
                name: row.try_get::<String, _>("name").unwrap_or_default(),
                color: row.try_get::<i64, _>("color").unwrap_or(0) as u32,
            };
            ab_tags.push(ab_tag);
        }
        Some(ab_tags)
    }

    pub async fn get_ab_tag(&self, ab: &str, tag: &str) -> Option<AbTag> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_ab_tag error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query("SELECT name, color FROM ab_tag WHERE ab = $1 AND name = $2")
            .bind(&ab_guid)
            .bind(tag)
            .fetch_all(&self.pool)
            .await;
        if res.is_err() {
            log::error!("get_ab_tags error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        if res.is_empty() {
            return None;
        }
        let ab_tag = AbTag {
            name: res[0].try_get::<String, _>("name").unwrap_or_default(),
            color: res[0].try_get::<i64, _>("color").unwrap_or(0) as u32,
        };
        Some(ab_tag)
    }

    pub async fn rename_ab_tag(&self, ab: &str, old_name: &str, tag: AbTag) -> Option<()> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("rename_ab_tag error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let color_val = tag.color as i64;
        let res = sqlx::query(
            "UPDATE ab_tag SET name = $1, color = $2 WHERE ab = $3 AND name = $4",
        )
        .bind(&tag.name)
        .bind(color_val)
        .bind(&ab_guid)
        .bind(old_name)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("rename_ab_tag error: {:?}", res.as_ref().err());
            return None;
        }
        Some(())
    }

    pub async fn delete_tag_from_ab(&self, ab: &str, tag: &str) -> Option<()> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("delete_tag_from_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query("DELETE FROM ab_tag WHERE ab = $1 AND name = $2")
            .bind(&ab_guid)
            .bind(tag)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("delete_tag_from_ab error: {:?}", res.as_ref().err());
            return None;
        }
        Some(())
    }

    pub async fn add_user(
        &self,
        name: String,
        email: String,
        is_admin: bool,
        group_name: String,
    ) -> Option<()> {
        let user_guid = Uuid::new_v4().as_bytes().to_vec();
        let ab_name = format!("{}'s Personal Address Book", name);
        let res = sqlx::query("SELECT guid FROM grp WHERE name = $1")
            .bind(&group_name)
            .fetch_all(&self.pool)
            .await;
        if res.is_err() {
            log::error!("add_user error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        if res.is_empty() {
            return None;
        }
        let group_guid: Vec<u8> = res[0].try_get::<Vec<u8>, _>("guid").unwrap();
        let ab_guid = Uuid::new_v4().as_bytes().to_vec();
        let role: i16 = if is_admin { 1 } else { 0 };

        let res = sqlx::query(
            "INSERT INTO \"user\"(guid, grp, team, status, role, name, email) \
             VALUES ($1, $2, (SELECT guid FROM team WHERE name = 'Default'), 1, $3, $4, $5) \
             ON CONFLICT DO NOTHING",
        )
        .bind(&user_guid)
        .bind(&group_guid)
        .bind(role)
        .bind(&name)
        .bind(&email)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("add_user error: {:?}", res.as_ref().err());
            return None;
        }

        let res = sqlx::query(
            "INSERT INTO ab(guid, name, owner, personal, info) \
             VALUES ($1, $2, $3, 1, '{}') ON CONFLICT DO NOTHING",
        )
        .bind(&ab_guid)
        .bind(&ab_name)
        .bind(&user_guid)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("add_user ab error: {:?}", res.as_ref().err());
            return None;
        }
        Some(())
    }

    pub async fn user_change_status(&self, uuid: &str, status: u32) -> Option<()> {
        let guid = Uuid::parse_str(uuid);
        if guid.is_err() {
            log::error!("change_user_status error: {:?}", guid);
            return None;
        }
        let guid = guid.unwrap().as_bytes().to_vec();
        let status_val = status as i16;
        let res = sqlx::query("UPDATE \"user\" SET status = $1 WHERE guid = $2")
            .bind(status_val)
            .bind(&guid)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("change_user_status error: {:?}", res.as_ref().err());
            return None;
        }
        if res.is_ok_and(|r| r.rows_affected() == 0) {
            return None;
        }
        // A disabled user is logged out at once, as at logout; their device ownership ends with the sessions.
        if status == 0 {
            if let Err(e) = sqlx::query("DELETE FROM session WHERE \"user\" = $1").bind(&guid).execute(&self.pool).await {
                log::error!("change_user_status: delete sessions: {:?}", e);
                return None;
            }
        }
        Some(())
    }

    /// One page of users ordered by name; `name`/`email` are LIKE patterns, `q` a substring of either.
    pub async fn get_all_users(
        &self,
        guid: Option<&[u8]>,
        name: Option<&str>,
        email: Option<&str>,
        q: Option<&str>,
        status: Option<i16>,
        offset: i64,
        limit: i64,
    ) -> Option<(i64, Vec<UserListResponse>)> {
        const WHERE: &str = r#"WHERE "user".name LIKE $1
                AND ($2::text IS NULL OR "user".email LIKE $2)
                AND ($3::text IS NULL OR "user".name ILIKE $3 OR "user".email ILIKE $3)
                AND ($4::smallint IS NULL OR "user".status = $4)
                AND ($5::bytea IS NULL OR "user".guid = $5)"#;
        let name_filter = name.unwrap_or("%");
        let q = q.map(like_contains);
        let total: i64 = sqlx::query_scalar(&format!(r#"SELECT count(*) FROM "user" {WHERE}"#))
            .bind(name_filter)
            .bind(email)
            .bind(&q)
            .bind(status)
            .bind(guid)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("get_all_users count error: {e:?}"))
            .ok()?;
        let res = sqlx::query(&format!(
            r#"SELECT
                "user".guid as id,
                "user".status,
                "user".role,
                "user".name as username,
                "user".email as email,
                "user".note as note,
                grp.name as group_name
            FROM
                "user"
                LEFT JOIN grp
                    ON "user".grp = grp.guid
            {WHERE}
            ORDER BY "user".name, "user".guid
            LIMIT $6
            OFFSET $7"#
        ))
        .bind(name_filter)
        .bind(email)
        .bind(&q)
        .bind(status)
        .bind(guid)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await;
        if res.is_err() {
            log::error!("get_all_users error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        let mut users: Vec<UserListResponse> = Vec::new();
        for row in res {
            let id_bytes: Vec<u8> = row.try_get::<Vec<u8>, _>("id").unwrap_or_default();
            let guid_u8: Result<[u8; 16], _> = id_bytes.try_into();
            if guid_u8.is_err() {
                log::error!("get_all_users guid error: {:?}", guid_u8);
                return None;
            }
            let guid_u8: [u8; 16] = guid_u8.unwrap();
            let guid = Uuid::from_bytes(guid_u8).to_string();
            let user = UserListResponse {
                guid,
                name: row.try_get::<String, _>("username").unwrap_or_default(),
                email: row
                    .try_get::<Option<String>, _>("email")
                    .unwrap_or(None)
                    .unwrap_or_default(),
                note: row.try_get::<Option<String>, _>("note").unwrap_or(None),
                status: row.try_get::<i16, _>("status").unwrap_or(0) as i32,
                is_admin: row.try_get::<i16, _>("role").unwrap_or(0) != 0,
                group_name: row
                    .try_get::<Option<String>, _>("group_name")
                    .unwrap_or(None)
                    .unwrap_or_else(|| "Defaut".to_string()),
            };
            users.push(user);
        }
        Some((total, users))
    }

    pub async fn user_update(
        &self,
        user_id: UserId,
        user_parameters: UpdateUserRequest,
    ) -> Option<()> {
        let mut set_clauses = Vec::new();
        let mut query_params: Vec<String> = Vec::new();
        let mut param_idx = 1u32;

        if user_parameters.name.is_some() && !user_parameters.name.as_ref().unwrap().is_empty() {
            set_clauses.push(format!("name = ${}", param_idx));
            query_params.push(user_parameters.name.unwrap());
            param_idx += 1;
        }
        if user_parameters.email.is_some() && !user_parameters.email.as_ref().unwrap().is_empty() {
            set_clauses.push(format!("email = ${}", param_idx));
            query_params.push(user_parameters.email.unwrap());
            param_idx += 1;
        }
        if user_parameters.note.is_some() && !user_parameters.note.as_ref().unwrap().is_empty() {
            set_clauses.push(format!("note = ${}", param_idx));
            query_params.push(user_parameters.note.unwrap());
            param_idx += 1;
        }
        if let Some(status) = user_parameters.status {
            set_clauses.push(format!("status = CAST(${} AS integer)", param_idx));
            query_params.push(status.to_string());
            param_idx += 1;
        }
        if let Some(is_admin) = user_parameters.is_admin {
            set_clauses.push(format!("role = CAST(${} AS integer)", param_idx));
            query_params.push(if is_admin { "1" } else { "0" }.to_string());
            param_idx += 1;
        }
        // An unknown group matches no row, so the update fails instead of clearing the group.
        let mut group_exists = String::new();
        if let Some(group) = user_parameters.group_name.filter(|g| !g.is_empty()) {
            set_clauses.push(format!("grp = (SELECT guid FROM grp WHERE name = ${})", param_idx));
            group_exists = format!(" AND EXISTS (SELECT 1 FROM grp WHERE name = ${})", param_idx);
            query_params.push(group);
            param_idx += 1;
        }

        if set_clauses.is_empty() {
            return Some(());
        }

        let query = format!(
            "UPDATE \"user\" SET {} WHERE guid = ${}{}",
            set_clauses.join(", "),
            param_idx,
            group_exists
        );

        log::debug!("query: {:?}", query);
        let mut res = sqlx::query(&query);
        for param in query_params {
            res = res.bind(param);
        }
        let res = res.bind(user_id).execute(&self.pool).await;
        if res.is_err() {
            log::error!("user_update error: {:?}", res.as_ref().err());
            return None;
        }
        if res.is_ok_and(|r| r.rows_affected() == 0) {
            return None;
        }
        Some(())
    }

    /// One page of peers ordered by ID; `q` is a substring of the ID or the reported hostname.
    /// With `owner`, only devices whose owner session is live and belongs to that active user.
    /// With `online`, only devices whose last heartbeat is (or is not) less than 60 s old.
    pub async fn get_peers(&self, owner: Option<&[u8]>, q: Option<&str>, status: Option<i16>, admission: Option<i16>, online: Option<bool>, offset: i64, limit: i64) -> Option<(i64, Vec<Peer>)> {
        const WHERE: &str = "WHERE ($1::text IS NULL OR id ILIKE $1 \
               OR COALESCE(NULLIF(info, ''), '{}')::jsonb->>'hostname' ILIKE $1) \
             AND ($2::smallint IS NULL OR status = $2) \
             AND ($3::bytea IS NULL OR EXISTS (SELECT 1 FROM session s JOIN \"user\" u ON u.guid = s.\"user\" \
               WHERE s.id = peer.owner_session AND s.\"user\" = $3 AND s.expiry_at > NOW()::text AND u.status = 1)) \
             AND ($4::smallint IS NULL OR admission = $4) \
             AND ($5::bool IS NULL OR COALESCE(NULLIF(last_online, '')::timestamptz > now() - interval '60 seconds', false) = $5)";
        let q = q.map(like_contains);
        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM peer {WHERE}"))
            .bind(&q)
            .bind(status)
            .bind(owner)
            .bind(admission)
            .bind(online)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("get_peers count error: {e:?}"))
            .ok()?;
        let res = sqlx::query(&format!(
            "SELECT guid, id, uuid, status, info, last_online, admission, admission_webhook_at, admission_webhook_result FROM peer {WHERE} ORDER BY id, guid LIMIT $6 OFFSET $7"
        ))
        .bind(&q)
        .bind(status)
        .bind(owner)
        .bind(admission)
        .bind(online)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("get_peers query error: {e:?}"))
        .ok()?;

        let mut peers: Vec<Peer> = Vec::new();
        for row in res {
            let guid_bytes: Vec<u8> = row.try_get::<Vec<u8>, _>("guid").unwrap_or_default();
            let uuid = guid_into_uuid(guid_bytes).unwrap_or("".to_string());
            let info_str: String = row.try_get::<String, _>("info").unwrap_or_default();
            let info_str = if info_str.is_empty() { "{}".to_string() } else { info_str };
            let peer_info = serde_json::from_str::<utils::PeerInfo>(&info_str);
            if peer_info.is_err() {
                log::error!("get_peers error: {:?}", peer_info);
                return None;
            }
            let peer_info = peer_info.unwrap();
            let last_online: String = row
                .try_get::<String, _>("last_online")
                .unwrap_or_default();
            let status: i16 = row.try_get::<i16, _>("status").unwrap_or(0);
            peers.push(Peer {
                id: row.try_get::<String, _>("id").unwrap_or_default(),
                guid: uuid,
                info: peer_info,
                last_online: last_online.into(),
                status: status as i32,
                strategy_name: "-".to_string(),
                admission: row.try_get::<i16, _>("admission").ok().and_then(Admission::from_code).unwrap_or(Admission::Admitted),
                admission_webhook_at: row.try_get::<Option<String>, _>("admission_webhook_at").ok().flatten(),
                admission_webhook_result: row.try_get::<Option<String>, _>("admission_webhook_result").ok().flatten(),
            });
        }
        Some((total, peers))
    }

    /// Device `id` with its admission times, the user whose live session owns it, and the policy
    /// stamp it last reported. `Some(None)` when there is no such device; `None` on a database error.
    pub async fn get_peer_detail(&self, id: &str) -> Option<Option<(Peer, Option<String>, Option<String>, Option<String>, Option<String>, Option<i64>)>> {
        let row = sqlx::query(
            "SELECT p.guid, p.id, p.status, p.info, p.last_online, p.admission, p.admission_webhook_at, \
                    p.admission_webhook_result, p.created_at, p.admission_at, p.admission_by, p.policy_modified_at, \
                    u.name AS signed_in \
             FROM peer p \
             LEFT JOIN session s ON s.id = p.owner_session AND s.expiry_at > NOW()::text \
             LEFT JOIN \"user\" u ON u.guid = s.\"user\" AND u.status = 1 \
             WHERE p.id = $1",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("get_peer_detail error: {e:?}"))
        .ok()?;
        let Some(row) = row else { return Some(None) };
        let guid_bytes: Vec<u8> = row.try_get::<Vec<u8>, _>("guid").unwrap_or_default();
        let info_str: String = row.try_get::<String, _>("info").unwrap_or_default();
        let info_str = if info_str.is_empty() { "{}".to_string() } else { info_str };
        let info = serde_json::from_str::<utils::PeerInfo>(&info_str)
            .map_err(|e| log::error!("get_peer_detail info error: {e:?}"))
            .ok()?;
        let peer = Peer {
            id: row.try_get::<String, _>("id").unwrap_or_default(),
            guid: guid_into_uuid(guid_bytes).unwrap_or_default(),
            info,
            last_online: row.try_get::<String, _>("last_online").unwrap_or_default(),
            status: row.try_get::<i16, _>("status").unwrap_or(0) as i32,
            strategy_name: "-".to_string(),
            admission: row.try_get::<i16, _>("admission").ok().and_then(Admission::from_code).unwrap_or(Admission::Admitted),
            admission_webhook_at: row.try_get::<Option<String>, _>("admission_webhook_at").ok().flatten(),
            admission_webhook_result: row.try_get::<Option<String>, _>("admission_webhook_result").ok().flatten(),
        };
        Some(Some((
            peer,
            row.try_get::<Option<String>, _>("created_at").ok().flatten(),
            row.try_get::<Option<String>, _>("admission_at").ok().flatten(),
            row.try_get::<Option<String>, _>("admission_by").ok().flatten(),
            row.try_get::<Option<String>, _>("signed_in").ok().flatten(),
            row.try_get::<Option<i64>, _>("policy_modified_at").ok().flatten(),
        )))
    }

    /// One page of groups ordered by name; `q` is a substring of the name.
    pub async fn get_groups(&self, q: Option<&str>, offset: i64, limit: i64) -> Option<(i64, Vec<Group>)> {
        const WHERE: &str = "WHERE ($1::text IS NULL OR name ILIKE $1)";
        let q = q.map(like_contains);
        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM grp {WHERE}"))
            .bind(&q)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("get_groups count error: {e:?}"))
            .ok()?;
        let res = sqlx::query(&format!(
            "SELECT guid, team, name, note, created_at, info FROM grp {WHERE} ORDER BY name, guid LIMIT $2 OFFSET $3"
        ))
        .bind(&q)
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await;
        if res.is_err() {
            log::error!("get_groups error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        let mut groups: Vec<Group> = Vec::new();
        for row in &res {
            let guid_bytes: Vec<u8> = row.try_get::<Vec<u8>, _>("guid").unwrap_or_default();
            let team_bytes: Vec<u8> = row.try_get::<Vec<u8>, _>("team").unwrap_or_default();
            let guid = guid_into_uuid(guid_bytes).unwrap_or("".to_string());
            let team = guid_into_uuid(team_bytes).unwrap_or("".to_string());
            groups.push(Group {
                guid,
                name: row.try_get::<String, _>("name").unwrap_or_default(),
                team,
                note: row.try_get::<Option<String>, _>("note").unwrap_or(None),
                created_at: row
                    .try_get::<String, _>("created_at")
                    .unwrap_or_default()
                    .into(),
                access_to: Vec::<String>::new(),
                accessed_from: Vec::<String>::new(),
                info: row.try_get::<String, _>("info").unwrap_or("{}".to_string()),
            });
        }
        Some((total, groups))
    }

    pub async fn delete_shared_address_book(&self, guid: &str) -> Option<()> {
        let ab_guid = Uuid::parse_str(guid);
        if ab_guid.is_err() {
            log::error!("delete_ab error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();

        sqlx::query("DELETE FROM ab_peer WHERE ab = $1")
            .bind(&ab_guid)
            .execute(&self.pool)
            .await
            .ok();
        sqlx::query("DELETE FROM ab_rule WHERE ab = $1")
            .bind(&ab_guid)
            .execute(&self.pool)
            .await
            .ok();
        let res = sqlx::query("DELETE FROM ab WHERE guid = $1")
            .bind(&ab_guid)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("delete_ab error: {:?}", res.as_ref().err());
            return None;
        }
        if res.is_ok_and(|r| r.rows_affected() == 0) {
            return None;
        }
        Some(())
    }

    pub async fn get_shared_address_books(&self, user_id: UserId) -> Option<Vec<AddressBook>> {
        let res = sqlx::query(
            r#"SELECT
                ab.guid,
                ab.name,
                ab.owner,
                COALESCE(MaxRule.rule, 0) as rule
            FROM
                ab
            JOIN
                (SELECT ab, MAX(rule) as rule
                FROM ab_rule
                WHERE "user" = $1 OR grp IN (SELECT grp FROM "user" WHERE guid = $1)
                GROUP BY ab) as MaxRule
            ON ab.guid = MaxRule.ab
            WHERE
                personal = 0"#,
        )
        .bind(&user_id)
        .fetch_all(&self.pool)
        .await
        .ok()?;
        let mut address_books: Vec<AddressBook> = Vec::new();
        for row in res {
            let guid_bytes: Vec<u8> = row.try_get::<Vec<u8>, _>("guid").unwrap_or_default();
            let owner_bytes: Vec<u8> = row.try_get::<Vec<u8>, _>("owner").unwrap_or_default();
            let access_level = row.try_get::<i32, _>("rule").unwrap_or(0) as u32;
            address_books.push(AddressBook {
                ab: guid_into_uuid(guid_bytes).unwrap_or("".to_string()),
                name: Some(row.try_get::<String, _>("name").unwrap_or_default()),
                owner: Some(owner_bytes),
                rule: Some(access_level),
                ..Default::default()
            });
        }
        Some(address_books)
    }

    pub async fn get_ab_rules(
        &self,
        _offset: u32,
        _page_size: u32,
        ab: &str,
    ) -> Option<Vec<AbRule>> {
        let ab_guid = Uuid::parse_str(ab);
        if ab_guid.is_err() {
            log::error!("get_ab_rules error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query(
            r#"SELECT
                r.guid,
                u.name as username,
                g.name as groupname,
                r.rule
            FROM
                ab_rule r
            LEFT JOIN
                "user" u ON u.guid = r."user"
            LEFT JOIN
                grp g ON g.guid = r.grp
            WHERE
                ab = $1"#,
        )
        .bind(&ab_guid)
        .fetch_all(&self.pool)
        .await;
        if res.is_err() {
            log::error!("get_ab_rules error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        let mut ab_rules = Vec::new();
        for row in res {
            let guid_bytes: Vec<u8> = row.try_get::<Vec<u8>, _>("guid").unwrap_or_default();
            let uuid = guid_into_uuid(guid_bytes).unwrap_or("".to_string());
            let user: Option<String> = row.try_get::<Option<String>, _>("username").unwrap_or(None);
            let group: Option<String> =
                row.try_get::<Option<String>, _>("groupname").unwrap_or(None);
            let ab_rule = AbRule {
                user,
                group,
                rule: row.try_get::<i16, _>("rule").unwrap_or(0) as u32,
                guid: uuid,
            };
            ab_rules.push(ab_rule);
        }
        Some(ab_rules)
    }

    pub async fn delete_ab_rule(&self, rule: &str) -> Option<()> {
        let rule_guid = Uuid::parse_str(rule);
        if rule_guid.is_err() {
            log::error!("delete_ab_rule error: {:?}", rule_guid);
            return None;
        }
        let rule_guid = rule_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query("DELETE FROM ab_rule WHERE guid = $1")
            .bind(&rule_guid)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("delete_ab_rule error: {:?}", res.as_ref().err());
            return None;
        }
        if res.is_ok_and(|r| r.rows_affected() == 0) {
            return None;
        }
        Some(())
    }

    pub async fn add_ab_rule(&self, rule: AbRule) -> Option<()> {
        let rule_guid = Uuid::new_v4().as_bytes().to_vec();
        let ab_guid = Uuid::parse_str(&rule.guid);
        if ab_guid.is_err() {
            log::error!("add_ab_rule error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();
        let user_guid = if rule.user.is_some() {
            let uuid = Uuid::parse_str(&rule.user.unwrap());
            if uuid.is_err() {
                None
            } else {
                Some(uuid.unwrap().as_bytes().to_vec())
            }
        } else {
            None
        };

        let group_guid = if rule.group.is_some() {
            let uuid = Uuid::parse_str(&rule.group.unwrap());
            if uuid.is_err() {
                None
            } else {
                Some(uuid.unwrap().as_bytes().to_vec())
            }
        } else {
            None
        };

        let rule_val = rule.rule as i16;
        let res = sqlx::query(
            "INSERT INTO ab_rule (guid, ab, \"user\", grp, rule) \
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(&rule_guid)
        .bind(&ab_guid)
        .bind(&user_guid)
        .bind(&group_guid)
        .bind(rule_val)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("add_ab_rule error: {:?}", res.as_ref().err());
            return None;
        }
        Some(())
    }

    pub async fn get_peers_count(&self, platform: Platform) -> u32 {
        let filter = match platform {
            Platform::Windows => "windows%",
            // "<distro> / Linux <version>": the distro id varies, so match
            // the long OS version after the separator.
            Platform::Linux => "% / linux%",
            Platform::MacOS => "macos%",
            Platform::Android => "android%",
            Platform::All => "%",
            _ => "unknown%",
        };

        let sql = "SELECT COUNT(*) as count FROM peer WHERE info::json->>'os' ILIKE $1";

        let res = sqlx::query(sql)
            .bind(filter)
            .fetch_one(&self.pool)
            .await
            .ok();
        if res.is_none() {
            return 0;
        }
        let res = res.unwrap();
        res.try_get::<i64, _>("count").unwrap_or(0) as u32
    }

    pub async fn get_cpus_count(&self) -> Vec<CpuCount> {
        let sql = "SELECT COALESCE(trim(info::json->>'cpu'),'unknown') as cpu, \
             COUNT(*) AS machine_count FROM peer GROUP BY cpu";

        let res = sqlx::query(sql).fetch_all(&self.pool).await.ok();
        if res.is_none() {
            return Vec::new();
        }
        let res = res.unwrap();
        let mut cpu_counts = Vec::new();
        for row in res {
            let cpu = row
                .try_get::<String, _>("cpu")
                .unwrap_or_else(|_| "unknown".to_string());
            let total = row.try_get::<i64, _>("machine_count").unwrap_or(0) as u32;
            cpu_counts.push(CpuCount { cpu, total });
        }
        cpu_counts
    }

    pub async fn get_group(&self, guid: &str) -> Option<Group> {
        let group_guid = Uuid::parse_str(guid);
        if group_guid.is_err() {
            log::error!("get_group error: {:?}", group_guid);
            return None;
        }
        let group_guid = group_guid.unwrap().as_bytes().to_vec();
        let res = sqlx::query(
            "SELECT guid, team, name, note, created_at, info FROM grp WHERE guid = $1",
        )
        .bind(&group_guid)
        .fetch_one(&self.pool)
        .await;
        if res.is_err() {
            log::error!("get_group error: {:?}", res.as_ref().err());
            return None;
        }
        let res = res.unwrap();
        let guid_bytes: Vec<u8> = res.try_get::<Vec<u8>, _>("guid").unwrap_or_default();
        let team_bytes: Vec<u8> = res.try_get::<Vec<u8>, _>("team").unwrap_or_default();
        let guid = guid_into_uuid(guid_bytes).unwrap_or("".to_string());
        let team = guid_into_uuid(team_bytes).unwrap_or("".to_string());
        Some(Group {
            guid,
            name: res.try_get::<String, _>("name").unwrap_or_default(),
            team,
            note: res.try_get::<Option<String>, _>("note").unwrap_or(None),
            created_at: res
                .try_get::<String, _>("created_at")
                .unwrap_or_default()
                .into(),
            access_to: Vec::<String>::new(),
            accessed_from: Vec::<String>::new(),
            info: res
                .try_get::<String, _>("info")
                .unwrap_or("{}".to_string()),
        })
    }

    pub async fn create_group(&self, name: &str, team: &str, note: &str) -> Option<()> {
        let group_guid = Uuid::new_v4().as_bytes().to_vec();

        let res = sqlx::query(
            "INSERT INTO grp(guid, team, name, note, created_at, info) \
             VALUES ($1, (SELECT guid FROM team WHERE name = $2), $3, $4, current_timestamp, '{}') \
             ON CONFLICT DO NOTHING",
        )
        .bind(&group_guid)
        .bind(team)
        .bind(name)
        .bind(note)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("create_group error: {:?}", res.as_ref().err());
            return None;
        }
        if res.is_ok_and(|r| r.rows_affected() == 0) {
            return None;
        }
        Some(())
    }

    pub async fn update_group(
        &self,
        guid: &str,
        name: &str,
        team: &str,
        note: &str,
    ) -> Option<()> {
        let group_guid = Uuid::parse_str(guid);
        if group_guid.is_err() {
            log::error!("update_group error: {:?}", group_guid);
            return None;
        }
        let group_guid = group_guid.unwrap().as_bytes().to_vec();

        let res = sqlx::query(
            "UPDATE grp SET team = (SELECT guid FROM team WHERE name = $1), \
             name = $2, note = $3, created_at = current_timestamp WHERE guid = $4",
        )
        .bind(team)
        .bind(name)
        .bind(note)
        .bind(&group_guid)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("update_group error: {:?}", res.as_ref().err());
            return None;
        }
        if res.is_ok_and(|r| r.rows_affected() == 0) {
            return None;
        }
        Some(())
    }

    pub async fn delete_group(&self, guid: &str) -> Option<()> {
        let group_guid = Uuid::parse_str(guid);
        if group_guid.is_err() {
            log::error!("delete_group error: {:?}", group_guid);
            return None;
        }
        let group_guid = group_guid.unwrap().as_bytes().to_vec();

        let res = sqlx::query("DELETE FROM grp WHERE guid = $1")
            .bind(&group_guid)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("delete_group error: {:?}", res.as_ref().err());
            return None;
        }
        if res.is_ok_and(|r| r.rows_affected() == 0) {
            return None;
        }
        Some(())
    }

    pub async fn list_strategies(&self) -> Option<Vec<StrategySummary>> {
        let rows = sqlx::query("SELECT guid, name, modified_at FROM strategy ORDER BY created_at, guid")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| log::error!("list_strategies error: {e:?}"))
            .ok()?;
        rows.iter()
            .map(|row| {
                Some(StrategySummary {
                    guid: guid_into_uuid(row.get("guid"))?,
                    name: row.get("name"),
                    modified_at: row.get("modified_at"),
                })
            })
            .collect()
    }

    pub async fn get_strategy(&self, guid: &str) -> Option<(StrategySummary, BTreeMap<String, String>)> {
        let guid_bytes = Uuid::parse_str(guid).ok()?.as_bytes().to_vec();
        let row = sqlx::query("SELECT name, modified_at, options FROM strategy WHERE guid = $1")
            .bind(&guid_bytes)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("get_strategy error: {e:?}"))
            .ok()??;
        let options: String = row.get("options");
        let options = serde_json::from_str(&options)
            .map_err(|e| log::error!("strategy {guid} has invalid options: {e}"))
            .unwrap_or_default();
        let summary = StrategySummary {
            guid: guid.to_string(),
            name: row.get("name"),
            modified_at: row.get("modified_at"),
        };
        Some((summary, options))
    }

    /// Saves `options` and bumps `modified_at` so every device receives them on its next heartbeat.
    pub async fn set_strategy_options(&self, guid: &str, options: &BTreeMap<String, String>) -> Option<i64> {
        let json = serde_json::to_string(options).ok()?;
        self.touch_strategy(guid, Some(json)).await
    }

    /// Bumps `modified_at` only: devices receive the policy again, reverting local changes.
    pub async fn bump_strategy(&self, guid: &str) -> Option<i64> {
        self.touch_strategy(guid, None).await
    }

    async fn touch_strategy(&self, guid: &str, options: Option<String>) -> Option<i64> {
        let guid_bytes = Uuid::parse_str(guid).ok()?.as_bytes().to_vec();
        // Strictly increasing, so two saves in the same millisecond still differ.
        sqlx::query_scalar(
            "UPDATE strategy SET options = COALESCE($1, options), \
             modified_at = GREATEST((extract(epoch FROM clock_timestamp()) * 1000)::bigint, modified_at + 1) \
             WHERE guid = $2 RETURNING modified_at",
        )
        .bind(options)
        .bind(&guid_bytes)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("touch_strategy error: {e:?}"))
        .ok()
        .flatten()
    }

    pub async fn add_shared_address_book(&self, name: &str, owner: &str) -> Option<String> {
        let ab_guid = Uuid::new_v4().as_bytes().to_vec();
        let rule_guid = Uuid::new_v4().as_bytes().to_vec();
        let owner_guid = Uuid::parse_str(owner);
        if owner_guid.is_err() {
            log::error!("add_shared_address_book error: {:?}", owner_guid);
            return None;
        }
        let owner_guid = owner_guid.unwrap().as_bytes().to_vec();

        let res = sqlx::query(
            "INSERT INTO ab(guid, name, owner, personal, info) \
             VALUES ($1, $2, $3, 0, '{}') ON CONFLICT DO NOTHING",
        )
        .bind(&ab_guid)
        .bind(name)
        .bind(&owner_guid)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("add_shared_address_book ab error: {:?}", res.as_ref().err());
            return None;
        }

        let res = sqlx::query(
            "INSERT INTO ab_rule(guid, ab, \"user\", grp, rule) \
             VALUES ($1, $2, $3, NULL, 3) ON CONFLICT DO NOTHING",
        )
        .bind(&rule_guid)
        .bind(&ab_guid)
        .bind(&owner_guid)
        .execute(&self.pool)
        .await;
        if res.is_err() {
            log::error!("add_shared_address_book rule error: {:?}", res.as_ref().err());
            return None;
        }

        Some(guid_into_uuid(ab_guid)?)
    }

    pub async fn insert_session(&self, token_id: &str, user_id: &[u8], ttl_secs: i64) -> Option<()> {
        // Logins are the only source of rows, so pruning here keeps the table to live sessions.
        if let Err(e) = sqlx::query("DELETE FROM session WHERE expiry_at <= NOW()::text")
            .execute(&self.pool)
            .await
        {
            log::warn!("removing expired sessions failed: {e}");
        }
        let expiry_expr = format!("NOW() + INTERVAL '{} seconds'", ttl_secs);
        let query = format!(
            "INSERT INTO session (id, ttl_secs, \"user\", expiry_at, created_at) \
             VALUES ($1, $2, $3, {}, current_timestamp)",
            expiry_expr
        );
        sqlx::query(&query)
            .bind(token_id)
            .bind(ttl_secs as i32)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .ok()?;
        Some(())
    }

    pub async fn find_session_user(&self, token_id: &str) -> Option<Vec<u8>> {
        let now_expr = "NOW()::text";
        let query = format!(
            "SELECT \"user\" FROM session WHERE id = $1 AND expiry_at > {}",
            now_expr
        );
        let row = sqlx::query(&query)
            .bind(token_id)
            .fetch_optional(&self.pool)
            .await
            .ok()?;
        row.map(|r| r.try_get::<Vec<u8>, _>("user").unwrap())
    }

    pub async fn delete_session(&self, token_id: &str) -> Option<()> {
        sqlx::query("DELETE FROM session WHERE id = $1")
            .bind(token_id)
            .execute(&self.pool)
            .await
            .ok()?;
        Some(())
    }

    pub async fn get_user_info_by_id(&self, user_id: &[u8]) -> Option<(String, bool)> {
        let row = sqlx::query(
            "SELECT name, role FROM \"user\" WHERE guid = $1 AND status = 1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .ok()?;
        row.map(|r| {
            let name: String = r.try_get::<String, _>("name").unwrap_or_default();
            let admin: bool = r.try_get::<i16, _>("role").unwrap_or(0) == 1;
            (name, admin)
        })
    }

    pub async fn update_shared_address_book(&self, guid: &str, name: &str) -> Option<()> {
        let ab_guid = Uuid::parse_str(guid);
        if ab_guid.is_err() {
            log::error!("update_shared_address_book error: {:?}", ab_guid);
            return None;
        }
        let ab_guid = ab_guid.unwrap().as_bytes().to_vec();

        let res = sqlx::query("UPDATE ab SET name = $1 WHERE guid = $2")
            .bind(name)
            .bind(&ab_guid)
            .execute(&self.pool)
            .await;
        if res.is_err() {
            log::error!("update_shared_address_book error: {:?}", res.as_ref().err());
            return None;
        }
        if res.is_ok_and(|r| r.rows_affected() == 0) {
            return None;
        }
        Some(())
    }

    /// The connection's `open` event. `Some(false)`: an `open` event with this record's nonce exists already.
    pub async fn insert_audit_conn(
        &self,
        guid: &[u8],
        remote: &[u8],
        user: Option<&[u8]>,
        note: Option<&str>,
        info: &str,
    ) -> Option<bool> {
        let res = execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_conn_event (guid, conn_guid, action, remote, \"user\", note, info) \
             VALUES ($1, $1, 'open', $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(guid)
        .bind(remote)
        .bind(user)
        .bind(note)
        .bind(info)
        )
        .await
        .ok()?;
        Some(res.rows_affected() == 1)
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) async fn audit_conn_rows(&self, remote: &str) -> Vec<AuditConnRow> {
        sqlx::query("SELECT type, local, end_time::text AS end_time, info::text AS info, note FROM audit_conn_state WHERE remote = $1 ORDER BY created_at")
            .bind(remote.as_bytes())
            .fetch_all(&self.pool)
            .await
            .unwrap()
            .iter()
            .map(|r| AuditConnRow {
                conn_type: r.get("type"),
                local: r.get("local"),
                end_time: r.get("end_time"),
                info: r.get("info"),
                note: r.get("note"),
            })
            .collect()
    }

    /// Ends a connection: its `close` event; a connection closed already keeps its first close.
    pub async fn close_audit_conn(&self, guid: &[u8], reason: &str) -> Option<()> {
        execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_conn_event (guid, conn_guid, action, info) VALUES ($1, $2, 'close', $3) ON CONFLICT DO NOTHING",
        )
        .bind(Uuid::new_v4().as_bytes().to_vec())
        .bind(guid)
        .bind(serde_json::json!({ "reason": reason }).to_string())
        )
        .await
        .ok()?;
        Some(())
    }

    /// Spec §4: the random session id is the viewer's only proof of participation.
    pub async fn set_audit_conn_note_by_session(&self, id: &str, session_id: u64, note: &str) -> Option<()> {
        let res = execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_conn_event (guid, conn_guid, action, note) \
             SELECT $4, s.guid, 'note', $3 FROM audit_conn_state s \
             WHERE s.remote = $1 AND s.info->>'session_id' = $2 ORDER BY s.created_at DESC LIMIT 1",
        )
        .bind(id.as_bytes())
        .bind(session_id.to_string())
        .bind(note)
        .bind(Uuid::new_v4().as_bytes().to_vec())
        )
        .await
        .map_err(|e| log::error!("set_audit_conn_note_by_session error: {e:?}"))
        .ok()?;
        (res.rows_affected() > 0).then_some(())
    }

    /// Owner check for §7/§8: rows without a resolved viewer user are open to any logged-in caller.
    pub async fn find_active_audit_conn(
        &self,
        id: &str,
        session_id: &str,
        conn_type: i16,
        caller: &[u8],
    ) -> Option<Vec<u8>> {
        sqlx::query(
            "SELECT guid FROM audit_conn_state WHERE remote = $1 AND type = $2 AND end_time IS NULL \
             AND info->>'session_id' = $3 AND (\"user\" IS NULL OR \"user\" = $4) \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(id.as_bytes())
        .bind(conn_type)
        .bind(session_id)
        .bind(caller)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("find_active_audit_conn error: {e:?}"))
        .ok()??
        .try_get("guid")
        .ok()
    }

    pub async fn set_audit_conn_note_by_guid(&self, guid: &[u8], note: &str, caller: &[u8]) -> Result<bool, sqlx::Error> {
        let res = execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_conn_event (guid, conn_guid, action, note) \
             SELECT $4, s.guid, 'note', $2 FROM audit_conn_state s \
             WHERE s.guid = $1 AND (s.\"user\" IS NULL OR s.\"user\" = $3)",
        )
            .bind(guid)
            .bind(note)
            .bind(caller)
            .bind(Uuid::new_v4().as_bytes().to_vec())
            )
            .await?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn find_audit_conn_by_nonce(&self, nonce: &str) -> Option<Vec<u8>> {
        sqlx::query("SELECT guid FROM audit_conn_event WHERE action = 'open' AND info::jsonb->>'nonce' = $1 LIMIT 1")
            .bind(nonce)
            .fetch_optional(&self.pool)
            .await
            .ok()??
            .try_get("guid")
            .ok()
    }

    /// The most recent open row of one connection; `conn_id` alone repeats after the client restarts.
    pub async fn find_open_audit_conn(&self, id: &str, uuid: &str, conn_id: i64) -> Option<Vec<u8>> {
        sqlx::query(
            "SELECT guid FROM audit_conn_state WHERE remote = $1 AND end_time IS NULL \
             AND info->>'uuid' = $2 AND (info->>'conn_id')::bigint = $3 \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(id.as_bytes())
        .bind(uuid)
        .bind(conn_id)
        .fetch_optional(&self.pool)
        .await
        .ok()??
        .try_get("guid")
        .ok()
    }

    pub async fn end_open_audit_conns(&self, id: &str, uuid: &str, conn_id: i64, except: &[u8]) -> Option<()> {
        execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_conn_event (guid, conn_guid, action, info) \
             SELECT uuid_send(gen_random_uuid()), s.guid, 'close', '{\"reason\":\"replaced\"}' FROM audit_conn_state s \
             WHERE s.remote = $1 AND s.end_time IS NULL \
             AND s.info->>'uuid' = $2 AND (s.info->>'conn_id')::bigint = $3 AND s.guid <> $4 \
             ON CONFLICT DO NOTHING",
        )
        .bind(id.as_bytes())
        .bind(uuid)
        .bind(conn_id)
        .bind(except)
        )
        .await
        .ok()?;
        Some(())
    }

    /// Ends the device's open rows whose connection is not in its heartbeat's `alive` list
    /// (spec §10); rows younger than `grace_secs` may predate the heartbeat's snapshot.
    pub async fn end_audit_conns_not_alive(&self, id: &str, uuid: &str, alive: &[i64], grace_secs: i64) -> Option<()> {
        execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_conn_event (guid, conn_guid, action, info) \
             SELECT uuid_send(gen_random_uuid()), s.guid, 'close', '{\"reason\":\"not_alive\"}' FROM audit_conn_state s \
             WHERE s.remote = $1 AND s.end_time IS NULL AND s.info->>'uuid' = $2 \
             AND NOT ((s.info->>'conn_id')::bigint = ANY($3)) \
             AND s.created_at < NOW() - make_interval(secs => $4) \
             ON CONFLICT DO NOTHING",
        )
        .bind(id.as_bytes())
        .bind(uuid)
        .bind(alive)
        .bind(grace_secs as f64)
        )
        .await
        .map_err(|e| log::error!("end_audit_conns_not_alive error: {e:?}"))
        .ok()?;
        Some(())
    }

    /// Stores the `authorized` record as its own event: connection type, controller id and the `info` patch.
    pub async fn set_audit_conn_authorized(
        &self,
        guid: &[u8],
        conn_type: Option<i16>,
        controller_id: Option<&str>,
        patch: &str,
    ) -> Option<()> {
        execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_conn_event (guid, conn_guid, action, type, local, info) \
             VALUES ($1, $2, 'authorized', $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(Uuid::new_v4().as_bytes().to_vec())
        .bind(guid)
        .bind(conn_type)
        .bind(controller_id.map(str::as_bytes))
        .bind(patch)
        )
        .await
        .ok()?;
        Some(())
    }

    pub async fn find_audit_file_by_nonce(&self, nonce: &str) -> bool {
        sqlx::query("SELECT 1 FROM audit_file WHERE info::jsonb->>'nonce' = $1 LIMIT 1")
            .bind(nonce)
            .fetch_optional(&self.pool)
            .await
            .map_or(false, |row| row.is_some())
    }

    pub async fn find_audit_clipboard_by_nonce(&self, nonce: &str) -> bool {
        sqlx::query("SELECT 1 FROM audit_clipboard WHERE info::jsonb->>'nonce' = $1 LIMIT 1")
            .bind(nonce)
            .fetch_optional(&self.pool)
            .await
            .map_or(false, |row| row.is_some())
    }

    pub async fn find_audit_alarm_by_nonce(&self, nonce: &str) -> bool {
        sqlx::query("SELECT 1 FROM audit_alarm WHERE info::jsonb->>'nonce' = $1 LIMIT 1")
            .bind(nonce)
            .fetch_optional(&self.pool)
            .await
            .map_or(false, |row| row.is_some())
    }

    pub async fn insert_audit_file(
        &self,
        guid: &[u8],
        remote: &[u8],
        local: Option<&[u8]>,
        file_type: i8,
        path: &str,
        is_file: bool,
        info: &str,
        user: Option<&[u8]>,
    ) -> Option<()> {
        let is_file_i: i8 = if is_file { 1 } else { 0 };
        execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_file (guid, remote, local, type, path, is_file, info, \"user\") VALUES ($1, $2, $3, $4, $5, $6, $7, $8) ON CONFLICT DO NOTHING",
        )
        .bind(guid)
        .bind(remote)
        .bind(local)
        .bind(file_type as i16)
        .bind(path)
        .bind(is_file_i as i16)
        .bind(info)
        .bind(user)
        )
        .await
        .ok()?;
        Some(())
    }

    pub async fn insert_audit_clipboard(
        &self,
        guid: &[u8],
        remote: &[u8],
        local: Option<&[u8]>,
        clipboard_type: i8,
        format: &str,
        size: i64,
        orig_size: Option<i64>,
        truncated: bool,
        info: &str,
        user: Option<&[u8]>,
    ) -> Option<()> {
        execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_clipboard (guid, remote, local, type, format, size, orig_size, truncated, info, \"user\") VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT DO NOTHING",
        )
        .bind(guid)
        .bind(remote)
        .bind(local)
        .bind(clipboard_type as i16)
        .bind(format)
        .bind(size)
        .bind(orig_size)
        .bind(truncated)
        .bind(info)
        .bind(user)
        )
        .await
        .ok()?;
        Some(())
    }

    #[cfg(test)]
    pub(crate) async fn audit_clipboard_row_for_test(&self, nonce: &str) -> AuditClipboardRow {
        let r = sqlx::query(
            "SELECT remote, local, \"user\", info, format, size FROM audit_clipboard WHERE info::jsonb->>'nonce' = $1 LIMIT 1",
        )
        .bind(nonce)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        AuditClipboardRow {
            remote: r.get("remote"),
            local: r.get("local"),
            user: r.get("user"),
            info: r.get("info"),
            format: r.get("format"),
            size: r.get("size"),
        }
    }

    #[cfg(test)]
    pub(crate) async fn audit_file_row_for_test(&self, nonce: &str) -> AuditFileRow {
        let r = sqlx::query(
            "SELECT remote, local, \"user\", info FROM audit_file WHERE info::jsonb->>'nonce' = $1 LIMIT 1",
        )
        .bind(nonce)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        AuditFileRow {
            remote: r.get("remote"),
            local: r.get("local"),
            user: r.get("user"),
            info: r.get("info"),
        }
    }

    #[cfg(any(test, feature = "test-util"))]
    pub(crate) async fn count_rows_containing_for_test(&self, table: &str, text: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} t WHERE t::text LIKE $1"))
            .bind(format!("%{text}%"))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    #[cfg(test)]
    pub(crate) async fn count_nonce_rows_for_test(&self, table: &str, nonce: &str) -> i64 {
        sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} WHERE info::jsonb->>'nonce' = $1"))
            .bind(nonce)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    #[cfg(test)]
    pub(crate) async fn audit_alarm_row_for_test(&self, nonce: &str) -> AuditAlarmRow {
        let r = sqlx::query(
            "SELECT \"user\", info FROM audit_alarm WHERE info::jsonb->>'nonce' = $1 LIMIT 1",
        )
        .bind(nonce)
        .fetch_one(&self.pool)
        .await
        .unwrap();
        AuditAlarmRow { user: r.get("user"), info: r.get("info") }
    }

    /// User of a connection's most recent row; file and alarm records carry no ref of their own.
    pub async fn audit_conn_user(&self, id: &str, uuid: &str, conn_id: i64) -> Option<Vec<u8>> {
        sqlx::query(
            "SELECT \"user\" FROM audit_conn_event WHERE action = 'open' AND remote = $1 \
             AND info::jsonb->>'uuid' = $2 AND (info::jsonb->>'conn_id')::bigint = $3 \
             ORDER BY created_at DESC LIMIT 1",
        )
        .bind(id.as_bytes())
        .bind(uuid)
        .bind(conn_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("audit_conn_user error: {e:?}"))
        .ok()??
        .try_get("user")
        .ok()
    }

    pub async fn insert_audit_alarm(
        &self,
        guid: &[u8],
        alarm_type: i8,
        info: &str,
        user: Option<&[u8]>,
        device: Option<&[u8]>,
    ) -> Option<()> {
        execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_alarm (guid, type, info, \"user\", device) VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
        )
        .bind(guid)
        .bind(alarm_type as i16)
        .bind(info)
        .bind(user)
        .bind(device)
        )
        .await
        .ok()?;
        Some(())
    }

    /// Whether `(id, uuid)` is a device hbbs registered; `uuid` is base64 as in device records.
    pub async fn is_registered_device(&self, id: &str, uuid: &str) -> bool {
        let Ok(uuid) = BASE64_STANDARD.decode(uuid) else { return false };
        sqlx::query_scalar::<_, i32>("SELECT 1 FROM peer WHERE id = $1 AND uuid = $2")
            .bind(id)
            .bind(uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("is_registered_device error: {e:?}"))
            .ok()
            .flatten()
            .is_some()
    }

    /// The key device `id` registered with hbbs; `uuid` is the raw machine UUID.
    pub async fn peer_pk(&self, id: &str, uuid: &[u8]) -> Option<Vec<u8>> {
        sqlx::query_scalar("SELECT pk FROM peer WHERE id = $1 AND uuid = $2")
            .bind(id)
            .bind(uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("peer_pk error: {e:?}"))
            .ok()?
    }

    /// Makes `session` the owner of device `id`, unless the device re-registered with another key meanwhile.
    pub async fn set_peer_owner(&self, id: &str, session: &str, pk: &[u8]) -> Option<bool> {
        sqlx::query("UPDATE peer SET owner_session = $2, owner_pk = $3 WHERE id = $1 AND pk = $3")
            .bind(id)
            .bind(session)
            .bind(pk)
            .execute(&self.pool)
            .await
            .map_err(|e| log::error!("set_peer_owner error: {e:?}"))
            .ok()
            .map(|r| r.rows_affected() == 1)
    }

    /// Approves `pk` as the next key of device `id` and makes `session` its owner, when the device's
    /// live owner session belongs to active `user`; hbbs takes `approved_pk` once.
    pub async fn approve_peer_key(&self, id: &str, uuid: &[u8], session: &str, pk: &[u8], user: &[u8]) -> Option<bool> {
        sqlx::query(
            "UPDATE peer p SET approved_pk = $4, owner_session = $3, owner_pk = $4 \
             FROM session s JOIN \"user\" u ON u.guid = s.\"user\" \
             WHERE p.id = $1 AND p.uuid = $2 AND s.id = p.owner_session AND s.\"user\" = $5 \
             AND s.expiry_at > NOW()::text AND u.status = 1",
        )
        .bind(id)
        .bind(uuid)
        .bind(session)
        .bind(pk)
        .bind(user)
        .execute(&self.pool)
        .await
        .map_err(|e| log::error!("approve_peer_key error: {e:?}"))
        .ok()
        .map(|r| r.rows_affected() == 1)
    }

    /// Empties the key and the owner of device `id`, so hbbs takes the key of its next
    /// registration (design-device-key-change.md). None on error, Some(None) for an unknown
    /// device, else whether it had a key.
    pub async fn reset_peer_key(&self, id: &str) -> Option<Option<bool>> {
        let rows: Vec<bool> = sqlx::query_scalar(
            "WITH old AS (SELECT guid, pk FROM peer WHERE id = $1 FOR UPDATE) \
             UPDATE peer p SET pk = ''::bytea, owner_session = NULL, owner_pk = NULL \
             FROM old WHERE p.guid = old.guid RETURNING length(old.pk) > 0",
        )
        .bind(id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("reset_peer_key error: {e:?}"))
        .ok()?;
        Some(if rows.is_empty() { None } else { Some(rows.contains(&true)) })
    }

    /// Sets the admission state of device `id` (design-device-admission.md). None on error,
    /// Some(None) for an unknown device, else the state it had.
    pub async fn set_peer_admission(&self, id: &str, admission: i16, by: &str) -> Option<Option<i16>> {
        let rows: Vec<i16> = sqlx::query_scalar(
            "WITH old AS (SELECT guid, admission FROM peer WHERE id = $1 FOR UPDATE) \
             UPDATE peer p SET admission = $2, admission_at = current_timestamp::text, admission_by = $3 \
             FROM old WHERE p.guid = old.guid RETURNING old.admission",
        )
        .bind(id)
        .bind(admission)
        .bind(by)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("set_peer_admission error: {e:?}"))
        .ok()?;
        Some(rows.first().copied())
    }

    /// Sets the enabled flag (`status`, 0 = disabled) of the device with `guid`. None on error,
    /// Some(None) for an unknown or malformed guid, else its ID and the status it had.
    pub async fn set_peer_status(&self, guid: &str, status: i16) -> Option<Option<(String, i16)>> {
        let Some(guid) = utils::uuid_into_guid(guid) else { return Some(None) };
        let rows: Vec<(String, i16)> = sqlx::query_as(
            "UPDATE peer p SET status = $2 \
             FROM (SELECT guid, id, status FROM peer WHERE guid = $1 FOR UPDATE) old \
             WHERE p.guid = old.guid RETURNING old.id, old.status",
        )
        .bind(guid)
        .bind(status)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("set_peer_status error: {e:?}"))
        .ok()?;
        Some(rows.into_iter().next())
    }

    /// The admission state of device `id` registered from machine `uuid`.
    pub async fn peer_admission(&self, id: &str, uuid: &[u8]) -> Option<i16> {
        sqlx::query_scalar("SELECT admission FROM peer WHERE id = $1 AND uuid = $2")
            .bind(id)
            .bind(uuid)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("peer_admission error: {e:?}"))
            .ok()
            .flatten()
    }

    /// A pending device's facts for the admission webhook; owner only while its session is live.
    pub async fn webhook_pending_device(&self, id: &str) -> Option<crate::admission::WebhookDevice> {
        let row = sqlx::query(
            "SELECT p.id, COALESCE(NULLIF(p.info, ''), '{}') AS info, p.created_at, \
                    u.name AS owner_name, u.email AS owner_email, g.name AS owner_group \
             FROM peer p \
             LEFT JOIN session s ON s.id = p.owner_session AND s.expiry_at > NOW()::text \
             LEFT JOIN \"user\" u ON u.guid = s.\"user\" AND u.status = 1 \
             LEFT JOIN grp g ON g.guid = u.grp \
             WHERE p.id = $1 AND p.admission = 0",
        )
        .bind(id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("webhook_pending_device error: {e:?}"))
        .ok()??;
        let info: serde_json::Value = serde_json::from_str(&row.try_get::<String, _>("info").unwrap_or_default()).unwrap_or_default();
        let field = |k: &str| info.get(k).and_then(|v| v.as_str()).unwrap_or_default().to_string();
        let owner = row.try_get::<Option<String>, _>("owner_name").ok().flatten().map(|name| crate::admission::WebhookOwner {
            name,
            email: row.try_get::<Option<String>, _>("owner_email").ok().flatten().unwrap_or_default(),
            group: row.try_get::<Option<String>, _>("owner_group").ok().flatten().unwrap_or_default(),
        });
        Some(crate::admission::WebhookDevice {
            id: row.try_get("id").unwrap_or_default(),
            hostname: field("hostname"),
            os: field("os"),
            username: field("username"),
            ip: field("ip"),
            owner,
            first_seen: row.try_get("created_at").unwrap_or_default(),
        })
    }

    /// Stores when the webhook was last called for device `id` and what came back.
    pub async fn record_webhook_result(&self, id: &str, result: &str) {
        if let Err(e) = sqlx::query("UPDATE peer SET admission_webhook_at = current_timestamp::text, admission_webhook_result = $2 WHERE id = $1")
            .bind(id)
            .bind(result)
            .execute(&self.pool)
            .await
        {
            log::error!("record_webhook_result error: {e:?}");
        }
    }

    /// Claims a background webhook call for pending device `id`: true when none ran in the last 30 seconds.
    pub async fn claim_webhook_call(&self, id: &str) -> bool {
        sqlx::query(
            "UPDATE peer SET admission_webhook_at = current_timestamp::text \
             WHERE id = $1 AND admission = 0 \
             AND (admission_webhook_at IS NULL OR admission_webhook_at::timestamptz < now() - interval '30 seconds')",
        )
        .bind(id)
        .execute(&self.pool)
        .await
        .map(|r| r.rows_affected() == 1)
        .unwrap_or_else(|e| {
            log::error!("claim_webhook_call error: {e:?}");
            false
        })
    }

    /// Applies a webhook decision while device `id` is still pending; true when it changed.
    pub async fn apply_webhook_decision(&self, id: &str, admission: i16) -> bool {
        sqlx::query(
            "UPDATE peer SET admission = $2, admission_at = current_timestamp::text, admission_by = 'webhook' \
             WHERE id = $1 AND admission = 0",
        )
        .bind(id)
        .bind(admission)
        .execute(&self.pool)
        .await
        .map_err(|e| log::error!("apply_webhook_decision error: {e:?}"))
        .is_ok_and(|r| r.rows_affected() == 1)
    }

    pub async fn peer_exists(&self, id: &str) -> bool {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM peer WHERE id = $1")
            .bind(id)
            .fetch_one(&self.pool)
            .await
            .is_ok_and(|n| n > 0)
    }

    /// The owner key of device `id` when its owner session is live and belongs to active `user`.
    pub async fn same_user_owner_pk(&self, user: &[u8], id: &str) -> Option<Vec<u8>> {
        sqlx::query_scalar(
            "SELECT p.owner_pk FROM peer p JOIN session s ON s.id = p.owner_session \
             JOIN \"user\" u ON u.guid = s.\"user\" \
             WHERE p.id = $1 AND s.\"user\" = $2 AND s.expiry_at > NOW()::text AND u.status = 1 \
             AND p.owner_pk IS NOT NULL",
        )
        .bind(id)
        .bind(user)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("same_user_owner_pk error: {e:?}"))
        .ok()?
    }

    /// Stores a ref minted for `user`; refs a day old are dropped, a connection uses its ref within seconds.
    pub async fn insert_audit_conn_ref(&self, conn_ref: &str, user: &[u8], target: &str) -> Option<()> {
        execute_async_commit(&self.pool, sqlx::query("DELETE FROM audit_conn_ref WHERE created_at < now() - interval '1 day'")
            )
            .await
            .map_err(|e| log::error!("insert_audit_conn_ref purge error: {e:?}"))
            .ok()?;
        execute_async_commit(&self.pool, sqlx::query("INSERT INTO audit_conn_ref (ref, \"user\", target) VALUES ($1, $2, $3)")
            .bind(conn_ref)
            .bind(user)
            .bind(target)
            )
            .await
            .map_err(|e| log::error!("insert_audit_conn_ref error: {e:?}"))
            .ok()?;
        Some(())
    }

    /// The viewer behind `conn_ref`, when it was minted for a connection to `target`.
    pub async fn resolve_audit_conn_ref(&self, conn_ref: &str, target: &str) -> Option<Vec<u8>> {
        sqlx::query("SELECT \"user\" FROM audit_conn_ref WHERE ref = $1 AND target = $2")
            .bind(conn_ref)
            .bind(target)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("resolve_audit_conn_ref error: {e:?}"))
            .ok()??
            .try_get("user")
            .map_err(|e| log::error!("resolve_audit_conn_ref decode error: {e:?}"))
            .ok()
    }

    /// Records a native client's OIDC login: the machine, its user, and the login time.
    /// Last login wins: an existing row moves to whoever signed in on the machine most recently.
    pub async fn upsert_viewer_device(&self, id: &str, uuid: &str, hostname: &str, os: &str, login_ip: &str, user: &[u8]) -> Option<()> {
        sqlx::query(
            "INSERT INTO viewer_device (id, uuid, hostname, os, login_ip, \"user\") VALUES ($1, $2, $3, $4, $5, $6) \
             ON CONFLICT (id, uuid, \"user\") DO UPDATE SET hostname = EXCLUDED.hostname, os = EXCLUDED.os, \
             login_ip = EXCLUDED.login_ip, last_login = now(), last_seen = now()",
        )
        .bind(id)
        .bind(uuid)
        .bind(hostname)
        .bind(os)
        .bind(login_ip)
        .bind(user)
        .execute(&self.pool)
        .await
        .map_err(|e| log::error!("upsert_viewer_device error: {e:?}"))
        .ok()?;
        Some(())
    }

    pub async fn viewer_machine(&self, id: &str, user: &[u8]) -> Option<(String, String, String)> {
        sqlx::query_as(
            "SELECT hostname, os, login_ip FROM viewer_device WHERE id = $1 AND \"user\" = $2 ORDER BY last_login DESC LIMIT 1",
        )
        .bind(id)
        .bind(user)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("viewer_machine error: {e:?}"))
        .ok()?
    }

    pub async fn insert_audit_login(&self, r: &utils::LoginRecord) -> Option<()> {
        execute_async_commit(&self.pool, sqlx::query(
            "INSERT INTO audit_login (outcome, detail, client, \"user\", user_name, rustdesk_id, hostname, os, ip) \
             VALUES ($1, $2, $3, (SELECT guid FROM \"user\" WHERE oidc_sub = $4), $5, $6, $7, $8, $9)",
        )
        .bind(r.outcome)
        .bind(&r.detail)
        .bind(r.client)
        .bind(&r.sub)
        .bind(&r.user_name)
        .bind(&r.rustdesk_id)
        .bind(&r.hostname)
        .bind(&r.os)
        .bind(&r.ip)
        )
        .await
        .map_err(|e| log::error!("insert_audit_login error: {e:?}"))
        .ok()?;
        Some(())
    }

    /// Stores a started login; `Some(false)` when `code` is taken. Expired logins are removed first.
    pub async fn insert_oidc_login(&self, code: &str, login: &OidcState, provider: Option<oauth2::Provider>, ttl_secs: u64) -> Option<bool> {
        // Logins are the only source of rows, so pruning here keeps the table to live logins.
        if let Err(e) = sqlx::query("DELETE FROM oidc_login WHERE created_at < now() - make_interval(secs => $1)")
            .bind(ttl_secs as f64)
            .execute(&self.pool)
            .await
        {
            log::warn!("removing expired OIDC logins failed: {e}");
        }
        let provider: Option<String> = provider.map(Into::into);
        let pl = login.provider_login.as_ref();
        let res = sqlx::query(
            "INSERT INTO oidc_login (code, provider, callback_url, provider_state, provider_nonce, code_verifier, \
             return_to, code_challenge, rustdesk_id, uuid, device_name, device_os, device_type, requester_ip) \
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14) ON CONFLICT (code) DO NOTHING",
        )
        .bind(code)
        .bind(provider)
        .bind(&login.callback_url)
        .bind(pl.map(|l| l.state.as_str()))
        .bind(pl.map(|l| l.nonce.as_str()))
        .bind(pl.map(|l| l.code_verifier.as_str()))
        .bind(&login.return_to)
        .bind(&login.code_challenge)
        .bind(&login.id)
        .bind(&login.uuid)
        .bind(&login.device_name)
        .bind(&login.device_os)
        .bind(&login.device_type)
        .bind(&login.requester_ip)
        .execute(&self.pool)
        .await
        .map_err(|e| log::error!("insert_oidc_login error: {e:?}"))
        .ok()?;
        Some(res.rows_affected() == 1)
    }

    pub async fn get_oidc_login(&self, code: &str, ttl_secs: u64) -> Option<OidcState> {
        let sql = format!(
            "SELECT {OIDC_LOGIN_COLUMNS} FROM oidc_login WHERE code = $1 AND created_at >= now() - make_interval(secs => $2)"
        );
        let row = sqlx::query(&sql)
            .bind(code)
            .bind(ttl_secs as f64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("get_oidc_login error: {e:?}"))
            .ok()??;
        oidc_login_from_row(&row).map_err(|e| log::error!("get_oidc_login decode error: {e:?}")).ok().map(|(l, _)| l)
    }

    /// Marks the callback of a pending login as run; only the first caller on any pod gets the login.
    pub async fn claim_oidc_callback(&self, code: &str, ttl_secs: u64) -> Option<(OidcState, Option<oauth2::Provider>)> {
        let sql = format!(
            "UPDATE oidc_login SET callback_at = now() WHERE code = $1 AND callback_at IS NULL \
             AND created_at >= now() - make_interval(secs => $2) RETURNING {OIDC_LOGIN_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(code)
            .bind(ttl_secs as f64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("claim_oidc_callback error: {e:?}"))
            .ok()??;
        oidc_login_from_row(&row).map_err(|e| log::error!("claim_oidc_callback decode error: {e:?}")).ok()
    }

    /// Stores who the IdP says signed in and the one-time result of a claimed login.
    pub async fn finish_oidc_login(&self, code: &str, sub: &str, name: Option<&str>, email: Option<&str>, result: &str) -> Option<()> {
        let res = sqlx::query(
            "UPDATE oidc_login SET sub = $2, name = $3, email = $4, result = $5, result_at = now() WHERE code = $1",
        )
        .bind(code)
        .bind(sub)
        .bind(name)
        .bind(email)
        .bind(result)
        .execute(&self.pool)
        .await
        .map_err(|e| log::error!("finish_oidc_login error: {e:?}"))
        .ok()?;
        (res.rows_affected() == 1).then_some(())
    }

    pub async fn delete_oidc_login(&self, code: &str) -> Option<()> {
        sqlx::query("DELETE FROM oidc_login WHERE code = $1")
            .bind(code)
            .execute(&self.pool)
            .await
            .map_err(|e| log::error!("delete_oidc_login error: {e:?}"))
            .ok()?;
        Some(())
    }

    /// Removes a pending login the IdP ended with an error; `None` once its callback ran.
    pub async fn take_failed_oidc_login(&self, code: &str, ttl_secs: u64) -> Option<OidcState> {
        let sql = format!(
            "DELETE FROM oidc_login WHERE code = $1 AND callback_at IS NULL \
             AND created_at >= now() - make_interval(secs => $2) RETURNING {OIDC_LOGIN_COLUMNS}"
        );
        let row = sqlx::query(&sql)
            .bind(code)
            .bind(ttl_secs as f64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("take_failed_oidc_login error: {e:?}"))
            .ok()??;
        oidc_login_from_row(&row).map_err(|e| log::error!("take_failed_oidc_login decode error: {e:?}")).ok().map(|(l, _)| l)
    }

    /// Removes the login holding `result`, so each result is redeemed once on any pod; the bool
    /// tells whether the result is older than `ttl_secs`.
    pub async fn take_oidc_result(&self, result: &str, ttl_secs: u64) -> Option<(OidcState, bool)> {
        let sql = format!(
            "DELETE FROM oidc_login WHERE result = $1 RETURNING {OIDC_LOGIN_COLUMNS}, \
             coalesce(result_at < now() - make_interval(secs => $2), true) AS expired"
        );
        let row = sqlx::query(&sql)
            .bind(result)
            .bind(ttl_secs as f64)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| log::error!("take_oidc_result error: {e:?}"))
            .ok()??;
        let (login, _) = oidc_login_from_row(&row).map_err(|e| log::error!("take_oidc_result decode error: {e:?}")).ok()?;
        Some((login, row.try_get("expired").ok()?))
    }

    /// Makes a login `secs` older. Test-only.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_age_oidc_login(&self, code: &str, secs: u64) -> bool {
        sqlx::query(
            "UPDATE oidc_login SET created_at = created_at - make_interval(secs => $2), \
             result_at = result_at - make_interval(secs => $2) WHERE code = $1",
        )
        .bind(code)
        .bind(secs as f64)
        .execute(&self.pool)
        .await
        .map(|r| r.rows_affected() == 1)
        .unwrap_or(false)
    }

    /// A device's stored info JSON. Test-only.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_peer_info(&self, id: &str) -> String {
        sqlx::query_scalar("SELECT info FROM peer WHERE id = $1").bind(id).fetch_one(&self.pool).await.expect("peer info")
    }

    /// Registers a device as hbbs would; `uuid` is base64 as in device records. Test-only.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_register_device(&self, id: &str, uuid: &str) {
        let uuid = BASE64_STANDARD.decode(uuid).expect("base64 uuid");
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, info) VALUES ($1, $2, $3, $4, '{}')")
            .bind(Uuid::new_v4().as_bytes().to_vec())
            .bind(id)
            .bind(uuid)
            .bind(crate::device_call::testing::test_pk().to_vec())
            .execute(&self.pool)
            .await
            .expect("insert peer");
    }

    /// Sets the key a registered device holds. Test-only.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_set_device_pk(&self, id: &str, pk: &[u8]) {
        sqlx::query("UPDATE peer SET pk = $2 WHERE id = $1").bind(id).bind(pk).execute(&self.pool).await.expect("set pk");
    }

    /// Makes the session of `token_id` the owner of device `id`. Test-only.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_set_device_owner(&self, id: &str, token_id: &str) {
        sqlx::query("UPDATE peer SET owner_session = $2 WHERE id = $1").bind(id).bind(token_id).execute(&self.pool).await.expect("set owner");
    }

    /// The key the owner of device `id` approved. Test-only.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_approved_pk(&self, id: &str) -> Option<Vec<u8>> {
        sqlx::query_scalar("SELECT approved_pk FROM peer WHERE id = $1").bind(id).fetch_one(&self.pool).await.expect("approved pk")
    }

    /// Runs one SQL statement. Test-only.
    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_exec_sql(&self, sql: &str) {
        sqlx::query(sql).execute(&self.pool).await.expect("test sql");
    }

    #[cfg(any(test, feature = "test-util"))]
    pub async fn test_age_viewer_device(&self, id: &str, secs: i64) {
        sqlx::query(
            "UPDATE viewer_device SET first_seen = first_seen - make_interval(secs => $2), \
             last_login = last_login - make_interval(secs => $2), last_seen = last_seen - make_interval(secs => $2) WHERE id = $1",
        )
        .bind(id)
        .bind(secs as f64)
        .execute(&self.pool)
        .await
        .unwrap();
    }

    /// Bumps `last_seen` of a machine `user` logged in on; returns whether a row matched.
    pub async fn touch_viewer_device(&self, id: &str, uuid: &str, user: &[u8]) -> Option<bool> {
        let res = sqlx::query("UPDATE viewer_device SET last_seen = now() WHERE id = $1 AND uuid = $2 AND \"user\" = $3")
            .bind(id)
            .bind(uuid)
            .bind(user)
            .execute(&self.pool)
            .await
            .map_err(|e| log::error!("touch_viewer_device error: {e:?}"))
            .ok()?;
        Some(res.rows_affected() > 0)
    }

    /// Viewer machines, most recently seen first; IDs that registered with hbbs are devices, not viewers.
    pub async fn list_viewer_devices(&self, offset: i64, limit: i64) -> Option<(i64, Vec<utils::ViewerDevice>)> {
        const WHERE: &str = "WHERE NOT EXISTS (SELECT 1 FROM peer p WHERE p.id = v.id)";
        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM viewer_device v {WHERE}"))
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("list_viewer_devices count error: {e:?}"))
            .ok()?;
        let rows = sqlx::query(&format!(
            "SELECT v.id, v.hostname, v.os, v.login_ip, u.name AS user_name, \
               extract(epoch FROM v.first_seen)::bigint AS first_seen, \
               extract(epoch FROM v.last_login)::bigint AS last_login, \
               extract(epoch FROM v.last_seen)::bigint AS last_seen \
             FROM viewer_device v LEFT JOIN \"user\" u ON u.guid = v.\"user\" {WHERE} \
             ORDER BY v.last_seen DESC, v.id, v.uuid, v.\"user\" LIMIT $1 OFFSET $2"
        ))
        .bind(limit)
        .bind(offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("list_viewer_devices query error: {e:?}"))
        .ok()?;
        let mut data = Vec::with_capacity(rows.len());
        for row in &rows {
            data.push(utils::ViewerDevice {
                id: row.try_get("id").ok()?,
                hostname: row.try_get("hostname").ok()?,
                os: row.try_get("os").ok()?,
                login_ip: row.try_get("login_ip").ok()?,
                user: row.try_get("user_name").ok()?,
                first_seen: row.try_get("first_seen").ok()?,
                last_login: row.try_get("last_login").ok()?,
                last_seen: row.try_get("last_seen").ok()?,
            });
        }
        Some((total, data))
    }

    /// Marks an open connection for disconnect, keeping the first request's time; None for an unknown guid.
    pub async fn audit_conn_disconnect(&self, guid: &[u8]) -> Option<utils::AuditConnTarget> {
        let row: (String, Option<i64>, Option<String>, Option<String>, bool) = sqlx::query_as(
            "SELECT convert_from(a.remote, 'UTF8'), (a.info->>'conn_id')::bigint, convert_from(a.local, 'UTF8'), \
               u.name, a.end_time IS NOT NULL \
             FROM audit_conn_state a LEFT JOIN \"user\" u ON u.guid = a.\"user\" WHERE a.guid = $1",
        )
        .bind(guid)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("audit_conn_disconnect read error: {e:?}"))
        .ok()??;
        let (device, conn_id, viewer, user, ended) = row;
        let mut marked = false;
        if !ended {
            marked = sqlx::query(
                "INSERT INTO audit_conn_event (guid, conn_guid, action) SELECT $1, $2, 'disconnect_request' \
                 WHERE NOT EXISTS (SELECT 1 FROM audit_conn_event WHERE conn_guid = $2 AND action = 'close') \
                 ON CONFLICT DO NOTHING",
            )
                .bind(Uuid::new_v4().as_bytes().to_vec())
                .bind(guid)
                .execute(&self.pool)
                .await
                .map_err(|e| log::error!("audit_conn_disconnect update error: {e:?}"))
                .ok()?
                .rows_affected()
                == 1;
        }
        Some(utils::AuditConnTarget { device, conn_id, viewer, user, ended, marked })
    }

    /// `conn_id`s of the device's open rows marked for disconnect that it still lists in `alive`.
    pub async fn audit_conns_to_disconnect(&self, id: &str, uuid: &str, alive: &[i64]) -> Vec<i64> {
        sqlx::query_scalar(
            "SELECT (info->>'conn_id')::bigint FROM audit_conn_state \
             WHERE remote = $1 AND end_time IS NULL AND disconnect_at IS NOT NULL \
             AND info->>'uuid' = $2 AND (info->>'conn_id')::bigint = ANY($3)",
        )
        .bind(id.as_bytes())
        .bind(uuid)
        .bind(alive)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("audit_conns_to_disconnect error: {e:?}"))
        .unwrap_or_default()
    }

    /// Admin read API (audit-api-spec.md §9): newest first, `created_at` filters at/after (UTC).
    pub async fn list_audit_conns(&self, q: &utils::AuditQuery, f: &utils::AuditConnFilter) -> Option<(i64, Vec<utils::AuditConnLog>)> {
        const WHERE: &str = "WHERE ($1::text IS NULL OR a.created_at >= ($1::timestamp AT TIME ZONE 'UTC')) \
             AND ($2::text IS NULL OR convert_from(a.remote, 'UTF8') LIKE $2 \
                  OR EXISTS (SELECT 1 FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8') \
                             AND COALESCE(NULLIF(p.info, ''), '{}')::jsonb->>'hostname' LIKE $2)) \
             AND ($3::smallint IS NULL OR a.type = $3) \
             AND ($4::text IS NULL OR EXISTS (SELECT 1 FROM \"user\" fu WHERE fu.guid = a.\"user\" AND fu.name LIKE $4)) \
             AND ($5::text IS NULL OR convert_from(a.local, 'UTF8') LIKE $5 OR a.info->>'peer_name' LIKE $5 OR a.info->>'ip' LIKE $5) \
             AND ($6::bigint IS NULL OR a.end_time IS NULL OR a.end_time >= to_timestamp($6)) \
             AND ($7::bigint IS NULL OR a.created_at <= to_timestamp($7))";

        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM audit_conn_state a {WHERE}"))
            .bind(&q.created_at)
            .bind(&q.pattern)
            .bind(q.conn_type)
            .bind(&f.user)
            .bind(&f.viewer)
            .bind(f.from)
            .bind(f.to)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("list_audit_conns count error: {e:?}"))
            .ok()?;

        let rows = sqlx::query(&format!(
            "SELECT a.guid, convert_from(a.remote, 'UTF8') AS remote, \
               (SELECT COALESCE(NULLIF(p.info, ''), '{{}}')::jsonb->>'hostname' FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')) AS remote_name, \
               convert_from(a.local, 'UTF8') AS peer_id, i->>'peer_name' AS peer_name, \
               i->>'peer_hostname' AS peer_hostname, i->>'peer_os' AS peer_os, i->>'peer_login_ip' AS peer_login_ip, u.name AS user_name, \
               i->>'ip' AS ip, a.type, (i->>'primary_auth')::int AS primary_auth, (i->>'two_factor')::int AS two_factor, \
               i->>'session_id' AS session_id, (i->>'conn_id')::bigint AS conn_id, \
               extract(epoch FROM a.created_at)::bigint AS created_at, \
               extract(epoch FROM a.end_time)::bigint AS end_time, a.note, a.disconnect_at IS NOT NULL AS disconnect_requested, \
               COALESCE((SELECT NULLIF(p.last_online, '')::timestamptz > now() - interval '60 seconds' FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')), false) AS device_online, \
               (SELECT extract(epoch FROM NULLIF(p.last_online, '')::timestamptz)::bigint FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')) AS device_last_online \
             FROM audit_conn_state a CROSS JOIN LATERAL (SELECT a.info AS i) j \
             LEFT JOIN \"user\" u ON u.guid = a.\"user\" {WHERE} \
             ORDER BY a.created_at DESC LIMIT $8 OFFSET $9"
        ))
        .bind(&q.created_at)
        .bind(&q.pattern)
        .bind(q.conn_type)
        .bind(&f.user)
        .bind(&f.viewer)
        .bind(f.from)
        .bind(f.to)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("list_audit_conns query error: {e:?}"))
        .ok()?;

        let mut data = Vec::with_capacity(rows.len());
        for row in &rows {
            data.push(audit_conn_log_from_row(row)?);
        }
        Some((total, data))
    }

    /// One connection and its records (docs/design-console-activity.md); None on error, Some(None) when unknown.
    pub async fn get_audit_conn_detail(&self, guid: &[u8]) -> Option<Option<utils::AuditConnDetail>> {
        let conn_row = sqlx::query(
            "SELECT a.guid, convert_from(a.remote, 'UTF8') AS remote, \
               (SELECT COALESCE(NULLIF(p.info, ''), '{}')::jsonb->>'hostname' FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')) AS remote_name, \
               convert_from(a.local, 'UTF8') AS peer_id, i->>'peer_name' AS peer_name, \
               i->>'peer_hostname' AS peer_hostname, i->>'peer_os' AS peer_os, i->>'peer_login_ip' AS peer_login_ip, u.name AS user_name, \
               i->>'ip' AS ip, a.type, (i->>'primary_auth')::int AS primary_auth, (i->>'two_factor')::int AS two_factor, \
               i->>'session_id' AS session_id, (i->>'conn_id')::bigint AS conn_id, \
               extract(epoch FROM a.created_at)::bigint AS created_at, \
               extract(epoch FROM a.end_time)::bigint AS end_time, a.note, a.disconnect_at IS NOT NULL AS disconnect_requested, \
               COALESCE((SELECT NULLIF(p.last_online, '')::timestamptz > now() - interval '60 seconds' FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')), false) AS device_online, \
               (SELECT extract(epoch FROM NULLIF(p.last_online, '')::timestamptz)::bigint FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')) AS device_last_online, \
               a.remote AS device, a.created_at AS start_ts, a.end_time AS end_ts \
             FROM audit_conn_state a CROSS JOIN LATERAL (SELECT a.info AS i) j \
             LEFT JOIN \"user\" u ON u.guid = a.\"user\" WHERE a.guid = $1",
        )
        .bind(guid)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| log::error!("get_audit_conn_detail conn error: {e:?}"))
        .ok()?;
        let Some(conn_row) = conn_row else {
            return Some(None);
        };
        let conn = audit_conn_log_from_row(&conn_row)?;
        let device: Vec<u8> = audit_try_get(&conn_row, "device")?;
        let start: sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc> = audit_try_get(&conn_row, "start_ts")?;
        let end: Option<sqlx::types::chrono::DateTime<sqlx::types::chrono::Utc>> = audit_try_get(&conn_row, "end_ts")?;
        let limit = utils::AUDIT_CONN_EVENT_LIMIT as i64 + 1;

        let mut merged: Vec<(f64, utils::AuditConnEvent)> = Vec::new();

        let rows = sqlx::query(
            "SELECT action, extract(epoch FROM created_at)::bigint AS t, extract(epoch FROM created_at)::float8 AS ts, \
               type, convert_from(local, 'UTF8') AS peer_id, note, info::jsonb AS info \
             FROM audit_conn_event WHERE conn_guid = $1 ORDER BY created_at, guid LIMIT $2",
        )
        .bind(guid)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("get_audit_conn_detail events error: {e:?}"))
        .ok()?;
        for row in &rows {
            let action: String = audit_try_get(row, "action")?;
            let conn_type: Option<i16> = audit_try_get(row, "type")?;
            let peer_id: Option<String> = audit_try_get(row, "peer_id")?;
            let note: Option<String> = audit_try_get(row, "note")?;
            let mut info: serde_json::Value = audit_try_get(row, "info")?;
            if let Some(o) = info.as_object_mut() {
                for k in ["uuid", "nonce", "conn_id"] {
                    o.remove(k);
                }
            }
            merged.push((
                audit_try_get(row, "ts")?,
                utils::AuditConnEvent {
                    time: audit_try_get(row, "t")?,
                    kind: "conn".to_string(),
                    row: serde_json::json!({
                        "action": action, "conn_type": conn_type, "peer_id": peer_id, "note": note, "info": info,
                    }),
                },
            ));
        }

        let linked = "audit_conn_for(a.{dev}, j.i->>'uuid', (j.i->>'conn_id')::bigint, a.created_at) = $1 \
             AND a.{dev} = $2 AND a.created_at >= $3 AND ($4::timestamptz IS NULL OR a.created_at <= $4)";
        let tail = "ORDER BY a.created_at, a.guid LIMIT $5";
        let ts = "extract(epoch FROM a.created_at)::float8 AS ts";

        let rows = sqlx::query(&format!(
            "SELECT a.guid, convert_from(a.remote, 'UTF8') AS remote, \
               (SELECT COALESCE(NULLIF(p.info, ''), '{{}}')::jsonb->>'hostname' FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')) AS remote_name, \
               audit_conn_for(a.remote, j.i->>'uuid', (j.i->>'conn_id')::bigint, a.created_at) AS conn_guid, \
               convert_from(a.local, 'UTF8') AS peer_id, \
               u.name AS user_name, a.type, a.path, a.is_file, \
               extract(epoch FROM a.created_at)::bigint AS created_at, \
               j.i->'info' AS raw_info, {ts} \
             FROM audit_file a CROSS JOIN LATERAL (SELECT a.info::jsonb AS i) j \
             LEFT JOIN \"user\" u ON u.guid = a.\"user\" WHERE {} {tail}",
            linked.replace("{dev}", "remote")
        ))
        .bind(guid)
        .bind(&device)
        .bind(start)
        .bind(end)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("get_audit_conn_detail files error: {e:?}"))
        .ok()?;
        for row in &rows {
            let r = audit_file_log_from_row(row)?;
            merged.push((audit_try_get(row, "ts")?, utils::AuditConnEvent {
                time: r.created_at,
                kind: "file".to_string(),
                row: serde_json::to_value(&r).ok()?,
            }));
        }

        let rows = sqlx::query(&format!(
            "SELECT a.guid, convert_from(a.remote, 'UTF8') AS remote, \
               (SELECT COALESCE(NULLIF(p.info, ''), '{{}}')::jsonb->>'hostname' FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')) AS remote_name, \
               audit_conn_for(a.remote, j.i->>'uuid', (j.i->>'conn_id')::bigint, a.created_at) AS conn_guid, \
               convert_from(a.local, 'UTF8') AS peer_id, \
               u.name AS user_name, a.type, a.format, a.size, a.orig_size, a.truncated, \
               extract(epoch FROM a.created_at)::bigint AS created_at, \
               j.i->'info' AS raw_info, {ts} \
             FROM audit_clipboard a CROSS JOIN LATERAL (SELECT a.info::jsonb AS i) j \
             LEFT JOIN \"user\" u ON u.guid = a.\"user\" WHERE {} {tail}",
            linked.replace("{dev}", "remote")
        ))
        .bind(guid)
        .bind(&device)
        .bind(start)
        .bind(end)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("get_audit_conn_detail clipboards error: {e:?}"))
        .ok()?;
        for row in &rows {
            let r = audit_clipboard_log_from_row(row)?;
            merged.push((audit_try_get(row, "ts")?, utils::AuditConnEvent {
                time: r.created_at,
                kind: "clipboard".to_string(),
                row: serde_json::to_value(&r).ok()?,
            }));
        }

        let rows = sqlx::query(&format!(
            "SELECT a.guid, a.type, convert_from(a.device, 'UTF8') AS device, \
               (SELECT COALESCE(NULLIF(p.info, ''), '{{}}')::jsonb->>'hostname' FROM peer p WHERE p.id = convert_from(a.device, 'UTF8')) AS device_name, \
               audit_conn_for(a.device, j.i->>'uuid', (j.i->>'conn_id')::bigint, a.created_at) AS conn_guid, \
               u.name AS user_name, \
               j.i->'info' AS raw_info, \
               extract(epoch FROM a.created_at)::bigint AS created_at, {ts} \
             FROM audit_alarm a CROSS JOIN LATERAL (SELECT a.info::jsonb AS i) j \
             LEFT JOIN \"user\" u ON u.guid = a.\"user\" WHERE {} {tail}",
            linked.replace("{dev}", "device")
        ))
        .bind(guid)
        .bind(&device)
        .bind(start)
        .bind(end)
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("get_audit_conn_detail alarms error: {e:?}"))
        .ok()?;
        for row in &rows {
            let r = audit_alarm_log_from_row(row)?;
            merged.push((audit_try_get(row, "ts")?, utils::AuditConnEvent {
                time: r.created_at,
                kind: "alarm".to_string(),
                row: serde_json::to_value(&r).ok()?,
            }));
        }

        merged.sort_by(|a, b| a.0.total_cmp(&b.0));
        let truncated = merged.len() > utils::AUDIT_CONN_EVENT_LIMIT;
        merged.truncate(utils::AUDIT_CONN_EVENT_LIMIT);
        Some(Some(utils::AuditConnDetail {
            conn,
            events: merged.into_iter().map(|(_, e)| e).collect(),
            truncated,
        }))
    }

    /// Stores one console log row; `operator` is None for the CLI.
    pub async fn insert_audit_console(&self, operator: Option<&[u8]>, typ: i16, iop: i16, info: &str) -> Option<()> {
        sqlx::query("INSERT INTO audit_console (guid, type, operator, iop, info) VALUES ($1, $2, $3, $4, $5)")
            .bind(Uuid::new_v4().as_bytes().to_vec())
            .bind(typ)
            .bind(operator)
            .bind(iop)
            .bind(info)
            .execute(&self.pool)
            .await
            .map_err(|e| log::error!("insert_audit_console error: {e:?}"))
            .ok()?;
        Some(())
    }

    /// Admin read API (audit-api-spec.md §9): console rows, newest first; `pattern` matches the operator name.
    pub async fn list_audit_consoles(&self, q: &utils::AuditQuery) -> Option<(i64, Vec<utils::AuditConsoleLog>)> {
        const FROM: &str = "FROM audit_console c LEFT JOIN \"user\" u ON u.guid = c.operator \
             WHERE ($1::text IS NULL OR c.created_at >= ($1::timestamp AT TIME ZONE 'UTC')) \
             AND ($2::text IS NULL OR (CASE WHEN c.operator IS NULL THEN 'CLI' ELSE COALESCE(u.name, '(deleted user)') END) LIKE $2)";
        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) {FROM}"))
            .bind(&q.created_at)
            .bind(&q.pattern)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("list_audit_consoles count error: {e:?}"))
            .ok()?;
        let rows: Vec<(Vec<u8>, i16, i16, Option<String>, String, i64)> = sqlx::query_as(&format!(
            "SELECT c.guid, c.type, c.iop, CASE WHEN c.operator IS NULL THEN 'CLI' ELSE COALESCE(u.name, '(deleted user)') END, c.info, \
               extract(epoch FROM c.created_at)::bigint {FROM} \
             ORDER BY c.created_at DESC, c.guid LIMIT $3 OFFSET $4"
        ))
        .bind(&q.created_at)
        .bind(&q.pattern)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("list_audit_consoles query error: {e:?}"))
        .ok()?;
        let mut data = Vec::with_capacity(rows.len());
        for (guid, typ, iop, operator, info, created_at) in rows {
            data.push(utils::AuditConsoleLog {
                guid: guid_into_uuid(guid)?,
                typ,
                iop,
                operator,
                info: serde_json::from_str(&info).unwrap_or(serde_json::Value::String(info)),
                created_at,
            });
        }
        Some((total, data))
    }

    /// Admin read API (audit-api-spec.md §9): file transfer / clipboard-file rows.
    ///
    /// `info.info` is read as plain jsonb (`j.i->'info'`, never cast from text) because a
    /// client-controlled `POST /api/audit/file` can store a non-JSON string there (§12.1 is
    /// unauthenticated); casting that string to jsonb in SQL would 500 every page. Parsing
    /// happens in Rust instead, in `audit_file_log_from_row`.
    pub async fn list_audit_files(&self, q: &utils::AuditQuery, user: Option<&str>) -> Option<(i64, Vec<utils::AuditFileLog>)> {
        const WHERE: &str = "WHERE ($1::text IS NULL OR a.created_at >= ($1::timestamp AT TIME ZONE 'UTC')) \
             AND ($2::text IS NULL OR convert_from(a.remote, 'UTF8') LIKE $2) \
             AND ($3::text IS NULL OR u.name LIKE $3)";

        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM audit_file a LEFT JOIN \"user\" u ON u.guid = a.\"user\" {WHERE}"))
            .bind(&q.created_at)
            .bind(&q.pattern)
            .bind(user)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("list_audit_files count error: {e:?}"))
            .ok()?;

        let rows = sqlx::query(&format!(
            "SELECT a.guid, convert_from(a.remote, 'UTF8') AS remote, \
               (SELECT COALESCE(NULLIF(p.info, ''), '{{}}')::jsonb->>'hostname' FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')) AS remote_name, \
               audit_conn_for(a.remote, j.i->>'uuid', (j.i->>'conn_id')::bigint, a.created_at) AS conn_guid, \
               convert_from(a.local, 'UTF8') AS peer_id, \
               u.name AS user_name, a.type, a.path, a.is_file, \
               extract(epoch FROM a.created_at)::bigint AS created_at, \
               j.i->'info' AS raw_info \
             FROM audit_file a CROSS JOIN LATERAL (SELECT a.info::jsonb AS i) j \
             LEFT JOIN \"user\" u ON u.guid = a.\"user\" {WHERE} \
             ORDER BY a.created_at DESC LIMIT $4 OFFSET $5"
        ))
        .bind(&q.created_at)
        .bind(&q.pattern)
            .bind(user)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("list_audit_files query error: {e:?}"))
        .ok()?;

        let mut data = Vec::with_capacity(rows.len());
        for row in &rows {
            data.push(audit_file_log_from_row(row)?);
        }
        Some((total, data))
    }

    /// Admin read API (audit-api-spec.md §15): clipboard text arrivals; `info.info` is read as
    /// plain jsonb for the reason given at `list_audit_files`.
    pub async fn list_audit_clipboards(&self, q: &utils::AuditQuery, user: Option<&str>) -> Option<(i64, Vec<utils::AuditClipboardLog>)> {
        const WHERE: &str = "WHERE ($1::text IS NULL OR a.created_at >= ($1::timestamp AT TIME ZONE 'UTC')) \
             AND ($2::text IS NULL OR convert_from(a.remote, 'UTF8') LIKE $2) \
             AND ($3::text IS NULL OR u.name LIKE $3)";

        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM audit_clipboard a LEFT JOIN \"user\" u ON u.guid = a.\"user\" {WHERE}"))
            .bind(&q.created_at)
            .bind(&q.pattern)
            .bind(user)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("list_audit_clipboards count error: {e:?}"))
            .ok()?;

        let rows = sqlx::query(&format!(
            "SELECT a.guid, convert_from(a.remote, 'UTF8') AS remote, \
               (SELECT COALESCE(NULLIF(p.info, ''), '{{}}')::jsonb->>'hostname' FROM peer p WHERE p.id = convert_from(a.remote, 'UTF8')) AS remote_name, \
               audit_conn_for(a.remote, j.i->>'uuid', (j.i->>'conn_id')::bigint, a.created_at) AS conn_guid, \
               convert_from(a.local, 'UTF8') AS peer_id, \
               u.name AS user_name, a.type, a.format, a.size, a.orig_size, a.truncated, \
               extract(epoch FROM a.created_at)::bigint AS created_at, \
               j.i->'info' AS raw_info \
             FROM audit_clipboard a CROSS JOIN LATERAL (SELECT a.info::jsonb AS i) j \
             LEFT JOIN \"user\" u ON u.guid = a.\"user\" {WHERE} \
             ORDER BY a.created_at DESC LIMIT $4 OFFSET $5"
        ))
        .bind(&q.created_at)
        .bind(&q.pattern)
            .bind(user)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("list_audit_clipboards query error: {e:?}"))
        .ok()?;

        let mut data = Vec::with_capacity(rows.len());
        for row in &rows {
            data.push(audit_clipboard_log_from_row(row)?);
        }
        Some((total, data))
    }

    /// Admin read API (audit-api-spec.md §9): security alarm rows.
    ///
    /// Same reasoning as `list_audit_files`: `info.info` is read as plain jsonb and parsed in
    /// Rust (`audit_alarm_log_from_row`), never cast from text in SQL.
    pub async fn list_audit_alarms(&self, q: &utils::AuditQuery, user: Option<&str>) -> Option<(i64, Vec<utils::AuditAlarmLog>)> {
        const WHERE: &str = "WHERE ($1::text IS NULL OR a.created_at >= ($1::timestamp AT TIME ZONE 'UTC')) \
             AND ($2::text IS NULL OR convert_from(a.device, 'UTF8') LIKE $2) \
             AND ($3::text IS NULL OR u.name LIKE $3)";

        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM audit_alarm a LEFT JOIN \"user\" u ON u.guid = a.\"user\" {WHERE}"))
            .bind(&q.created_at)
            .bind(&q.pattern)
            .bind(user)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("list_audit_alarms count error: {e:?}"))
            .ok()?;

        let rows = sqlx::query(&format!(
            "SELECT a.guid, a.type, convert_from(a.device, 'UTF8') AS device, \
               (SELECT COALESCE(NULLIF(p.info, ''), '{{}}')::jsonb->>'hostname' FROM peer p WHERE p.id = convert_from(a.device, 'UTF8')) AS device_name, \
               audit_conn_for(a.device, j.i->>'uuid', (j.i->>'conn_id')::bigint, a.created_at) AS conn_guid, \
               u.name AS user_name, \
               j.i->'info' AS raw_info, \
               extract(epoch FROM a.created_at)::bigint AS created_at \
             FROM audit_alarm a CROSS JOIN LATERAL (SELECT a.info::jsonb AS i) j \
             LEFT JOIN \"user\" u ON u.guid = a.\"user\" {WHERE} \
             ORDER BY a.created_at DESC LIMIT $4 OFFSET $5"
        ))
        .bind(&q.created_at)
        .bind(&q.pattern)
            .bind(user)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("list_audit_alarms query error: {e:?}"))
        .ok()?;

        let mut data = Vec::with_capacity(rows.len());
        for row in &rows {
            data.push(audit_alarm_log_from_row(row)?);
        }
        Some((total, data))
    }

    /// Admin read API: login rows, newest first; `q.pattern` is a LIKE pattern on the user name.
    pub async fn list_audit_logins(&self, q: &utils::AuditQuery, outcome: Option<&str>) -> Option<(i64, Vec<utils::AuditLoginLog>)> {
        const WHERE: &str = "WHERE ($1::text IS NULL OR created_at >= ($1::timestamp AT TIME ZONE 'UTC')) \
             AND ($2::text IS NULL OR user_name LIKE $2) AND ($3::text IS NULL OR outcome = $3)";

        let total: i64 = sqlx::query_scalar(&format!("SELECT count(*) FROM audit_login {WHERE}"))
            .bind(&q.created_at)
            .bind(&q.pattern)
            .bind(outcome)
            .fetch_one(&self.pool)
            .await
            .map_err(|e| log::error!("list_audit_logins count error: {e:?}"))
            .ok()?;

        let rows: Vec<(String, i64, String, String, String, String, String, String, String, String)> = sqlx::query_as(&format!(
            "SELECT guid::text, extract(epoch FROM created_at)::bigint, outcome, detail, client, user_name, \
               rustdesk_id, hostname, os, ip FROM audit_login {WHERE} \
             ORDER BY created_at DESC LIMIT $4 OFFSET $5"
        ))
        .bind(&q.created_at)
        .bind(&q.pattern)
        .bind(outcome)
        .bind(q.limit)
        .bind(q.offset)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| log::error!("list_audit_logins query error: {e:?}"))
        .ok()?;

        let data = rows
            .into_iter()
            .map(|(guid, created_at, outcome, detail, client, user, rustdesk_id, hostname, os, ip)| utils::AuditLoginLog {
                guid, created_at, outcome, detail, client, user, rustdesk_id, hostname, os, ip,
            })
            .collect();
        Some((total, data))
    }
}

/// Rows written before this branch double-encoded `info.info` as a JSON string, and an
/// unauthenticated client can store an arbitrary non-JSON string there (§12.1). Parse a JSON
/// string's content when it is itself valid JSON; otherwise keep it as the plain string value.
fn normalise_audit_info(raw: Option<serde_json::Value>) -> serde_json::Value {
    match raw {
        Some(serde_json::Value::String(s)) => {
            serde_json::from_str(&s).unwrap_or(serde_json::Value::String(s))
        }
        Some(v) => v,
        None => serde_json::Value::Null,
    }
}

/// `try_get` one column, logging and returning `None` on a mapping error (database.rs audit reads).
fn audit_try_get<'r, T: sqlx::Decode<'r, sqlx::Postgres> + sqlx::Type<sqlx::Postgres>>(
    row: &'r sqlx::postgres::PgRow,
    column: &'static str,
) -> Option<T> {
    row.try_get(column)
        .map_err(|e| log::error!("audit read: column {column} error: {e:?}"))
        .ok()
}

fn audit_conn_log_from_row(row: &sqlx::postgres::PgRow) -> Option<utils::AuditConnLog> {
    let guid: Vec<u8> = audit_try_get(row, "guid")?;
    let end_time: Option<i64> = audit_try_get(row, "end_time")?;
    Some(utils::AuditConnLog {
        guid: guid_into_uuid(guid)?,
        remote: audit_try_get(row, "remote")?,
        remote_name: audit_try_get(row, "remote_name")?,
        peer_id: audit_try_get(row, "peer_id")?,
        peer_name: audit_try_get(row, "peer_name")?,
        peer_hostname: audit_try_get(row, "peer_hostname")?,
        peer_os: audit_try_get(row, "peer_os")?,
        peer_login_ip: audit_try_get(row, "peer_login_ip")?,
        user: audit_try_get(row, "user_name")?,
        ip: audit_try_get(row, "ip")?,
        conn_type: audit_try_get(row, "type")?,
        primary_auth: audit_try_get(row, "primary_auth")?,
        two_factor: audit_try_get(row, "two_factor")?,
        session_id: audit_try_get(row, "session_id")?,
        conn_id: audit_try_get(row, "conn_id")?,
        created_at: audit_try_get(row, "created_at")?,
        end_time,
        note: audit_try_get(row, "note")?,
        active: end_time.is_none(),
        disconnect_requested: audit_try_get(row, "disconnect_requested")?,
        device_online: audit_try_get(row, "device_online")?,
        device_last_online: audit_try_get(row, "device_last_online")?,
    })
}

fn audit_file_log_from_row(row: &sqlx::postgres::PgRow) -> Option<utils::AuditFileLog> {
    let guid: Vec<u8> = audit_try_get(row, "guid")?;
    let is_file: i16 = audit_try_get(row, "is_file")?;
    let raw_info: Option<serde_json::Value> = audit_try_get(row, "raw_info")?;
    let info = normalise_audit_info(raw_info);
    Some(utils::AuditFileLog {
        guid: guid_into_uuid(guid)?,
        remote: audit_try_get(row, "remote")?,
        remote_name: audit_try_get(row, "remote_name")?,
        peer_id: audit_try_get(row, "peer_id")?,
        user: audit_try_get(row, "user_name")?,
        direction: audit_try_get(row, "type")?,
        path: audit_try_get(row, "path")?,
        is_file: is_file != 0,
        num: info.get("num").and_then(serde_json::Value::as_i64),
        files: info.get("files").cloned(),
        ip: info.get("ip").and_then(serde_json::Value::as_str).map(str::to_owned),
        created_at: audit_try_get(row, "created_at")?,
        conn: audit_try_get::<Option<Vec<u8>>>(row, "conn_guid")?.and_then(guid_into_uuid),
    })
}

fn audit_clipboard_log_from_row(row: &sqlx::postgres::PgRow) -> Option<utils::AuditClipboardLog> {
    let guid: Vec<u8> = audit_try_get(row, "guid")?;
    let raw_info: Option<serde_json::Value> = audit_try_get(row, "raw_info")?;
    let info = normalise_audit_info(raw_info);
    Some(utils::AuditClipboardLog {
        guid: guid_into_uuid(guid)?,
        remote: audit_try_get(row, "remote")?,
        remote_name: audit_try_get(row, "remote_name")?,
        peer_id: audit_try_get(row, "peer_id")?,
        user: audit_try_get(row, "user_name")?,
        direction: audit_try_get(row, "type")?,
        format: audit_try_get(row, "format")?,
        size: audit_try_get(row, "size")?,
        orig_size: audit_try_get(row, "orig_size")?,
        truncated: audit_try_get(row, "truncated")?,
        ip: info.get("ip").and_then(serde_json::Value::as_str).map(str::to_owned),
        created_at: audit_try_get(row, "created_at")?,
        conn: audit_try_get::<Option<Vec<u8>>>(row, "conn_guid")?.and_then(guid_into_uuid),
    })
}

fn audit_alarm_log_from_row(row: &sqlx::postgres::PgRow) -> Option<utils::AuditAlarmLog> {
    let guid: Vec<u8> = audit_try_get(row, "guid")?;
    let raw_info: Option<serde_json::Value> = audit_try_get(row, "raw_info")?;
    Some(utils::AuditAlarmLog {
        guid: guid_into_uuid(guid)?,
        typ: audit_try_get(row, "type")?,
        device: audit_try_get(row, "device")?,
        device_name: audit_try_get(row, "device_name")?,
        user: audit_try_get(row, "user_name")?,
        info: normalise_audit_info(raw_info),
        created_at: audit_try_get(row, "created_at")?,
        conn: audit_try_get::<Option<Vec<u8>>>(row, "conn_guid")?.and_then(guid_into_uuid),
    })
}

const OIDC_LOGIN_COLUMNS: &str = "code, provider, callback_url, provider_state, provider_nonce, code_verifier, return_to, \
    code_challenge, rustdesk_id, uuid, device_name, device_os, device_type, requester_ip, sub, name, email, result, \
    extract(epoch FROM created_at)::bigint AS created_secs, coalesce(extract(epoch FROM result_at)::bigint, 0) AS result_secs";

/// A stored login and the type of its provider.
fn oidc_login_from_row(row: &sqlx::postgres::PgRow) -> Result<(OidcState, Option<oauth2::Provider>), sqlx::Error> {
    let provider_login = match (
        row.try_get::<Option<String>, _>("provider_state")?,
        row.try_get::<Option<String>, _>("provider_nonce")?,
        row.try_get::<Option<String>, _>("code_verifier")?,
    ) {
        (Some(state), Some(nonce), Some(code_verifier)) => Some(oauth2::pkce::ProviderLogin { state, nonce, code_verifier }),
        _ => None,
    };
    let provider = row
        .try_get::<Option<String>, _>("provider")?
        .and_then(|p| {
            serde_json::from_value(serde_json::Value::String(p.clone()))
                .map_err(|_| log::warn!("stored OIDC provider {p:?} is unknown"))
                .ok()
        });
    let login = OidcState {
        id: row.try_get("rustdesk_id")?,
        uuid: row.try_get("uuid")?,
        callback_url: row.try_get("callback_url")?,
        sub: row.try_get("sub")?,
        name: row.try_get("name")?,
        email: row.try_get("email")?,
        created_at: row.try_get::<i64, _>("created_secs")?.max(0) as u64,
        return_to: row.try_get("return_to")?,
        code_challenge: row.try_get("code_challenge")?,
        provider_login,
        result: row.try_get("result")?,
        result_at: row.try_get::<i64, _>("result_secs")?.max(0) as u64,
        device_name: row.try_get("device_name")?,
        device_os: row.try_get("device_os")?,
        requester_ip: row.try_get("requester_ip")?,
        device_type: row.try_get("device_type")?,
        login_code: row.try_get("code")?,
        ..Default::default()
    };
    Ok((login, provider))
}

#[cfg(test)]
mod tests {
    use super::*;
    use utils::AbTag;

    async fn bare_db() -> Database {
        Database::new(&crate::testing::fresh_database_url().await)
            .await
            .unwrap()
    }

    /// A new database with only the migrations before `version`, for migration tests.
    async fn pool_migrated_before(version: i64) -> (String, PgPool) {
        let url = crate::testing::fresh_database_url().await;
        let pool = PgPoolOptions::new().max_connections(2).connect(&url).await.unwrap();
        let mut migrator = sqlx::migrate!("./migrations");
        migrator.migrations = migrator.migrations.iter().filter(|m| m.version < version).cloned().collect::<Vec<_>>().into();
        migrator.run(&pool).await.unwrap();
        (url, pool)
    }

    #[tokio::test]
    async fn conn_rows_become_events() {
        let (url, pool) = pool_migrated_before(21).await;
        sqlx::query(
            "INSERT INTO audit_conn (guid, type, remote, local, created_at, end_time, note, info, \"user\", disconnect_at) VALUES \
             ('g-open'::bytea, NULL, 'dev'::bytea, NULL, '2026-01-01 10:00:00+00', NULL, NULL, \
              '{\"uuid\":\"u\",\"conn_id\":1,\"session_id\":0,\"nonce\":\"n1\",\"ip\":\"203.0.113.1\"}', 'usr'::bytea, NULL), \
             ('g-done'::bytea, 0, 'dev'::bytea, 'viewer'::bytea, '2026-01-01 11:00:00+00', '2026-01-01 11:30:00.000', 'hi', \
              '{\"uuid\":\"u\",\"conn_id\":2,\"session_id\":9,\"nonce\":\"n2\",\"ip\":\"203.0.113.2\",\"peer_name\":\"bob\",\"primary_auth\":2}', NULL, \
              '2026-01-01 11:20:00+00')",
        )
        .execute(&pool)
        .await
        .unwrap();
        pool.close().await;
        let db = Database::new(&url).await.unwrap();

        let actions: Vec<(String, i64)> = sqlx::query_as("SELECT action, COUNT(*) FROM audit_conn_event GROUP BY action ORDER BY action")
            .fetch_all(&db.pool).await.unwrap();
        assert_eq!(actions, vec![
            ("authorized".to_string(), 1), ("close".to_string(), 1), ("disconnect_request".to_string(), 1),
            ("note".to_string(), 1), ("open".to_string(), 2),
        ]);
        type StateRow = (Vec<u8>, Option<i16>, Option<Vec<u8>>, Option<String>, Option<i64>, Option<String>, Option<String>, Option<String>, bool, Option<Vec<u8>>);
        let rows: Vec<StateRow> = sqlx::query_as(
            "SELECT guid, type, local, note, extract(epoch FROM end_time)::bigint, info->>'peer_name', info->>'nonce', info->>'ip', \
               disconnect_at IS NOT NULL, \"user\" FROM audit_conn_state ORDER BY created_at",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap();
        assert_eq!(rows[0], (b"g-open".to_vec(), None, None, None, None, None, Some("n1".into()), Some("203.0.113.1".into()), false, Some(b"usr".to_vec())));
        assert_eq!(rows[1], (b"g-done".to_vec(), Some(0), Some(b"viewer".to_vec()), Some("hi".into()), Some(1767267000),
            Some("bob".into()), Some("n2".into()), Some("203.0.113.2".into()), true, None));
        let gone: bool = sqlx::query_scalar("SELECT to_regclass('audit_conn') IS NULL").fetch_one(&db.pool).await.unwrap();
        assert!(gone, "audit_conn is dropped");
    }

    #[test]
    fn no_audit_table_is_updated() {
        let needle = ["UPDATE ", "AUDIT_"].concat();
        for (name, src) in [("database.rs", include_str!("database.rs")), ("state.rs", include_str!("state.rs"))] {
            assert!(!src.to_ascii_uppercase().contains(&needle), "{name} updates an audit table");
        }
    }

    /// A database with an OIDC user `admin` promoted to admin, as most tests expect.
    async fn test_db() -> Database {
        let db = bare_db().await;
        db.get_user_for_oauth2("admin", "admin", Some("admin@example.org"))
            .await
            .unwrap();
        db.set_admin("admin@example.org", true).await.unwrap();
        db
    }

    #[tokio::test]
    async fn audit_created_at_columns_are_timestamptz() {
        let db = test_db().await;
        let types: Vec<(String, String)> = sqlx::query_as(
            "SELECT table_name::text, data_type::text FROM information_schema.columns \
             WHERE column_name = 'created_at' AND table_name IN \
             ('audit_conn_event','audit_file','audit_alarm','audit_console','audit_clipboard','audit_login') ORDER BY 1")
            .fetch_all(&db.pool).await.unwrap();
        assert_eq!(types.len(), 6);
        for (table, ty) in types {
            assert_eq!(ty, "timestamp with time zone", "{table}");
        }
    }

    macro_rules! db_test {
        ($name:ident, |$db:ident| $body:block) => {
            #[tokio::test]
            async fn $name() {
                let $db = test_db().await;
                $body
            }
        };
    }

    #[tokio::test]
    async fn new_fails_fast_on_unreachable_database() {
        // Port 1 refuses connections; a single attempt must return an error, not hang or panic,
        // and the error must carry the real cause rather than sqlx's internal pool-timeout wrapper.
        let res = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            Database::new("postgres://postgres:postgres@127.0.0.1:1/none"),
        )
        .await
        .expect("Database::new did not return");
        let msg = match res {
            Ok(_) => panic!("connecting to a port that refuses connections must fail"),
            Err(e) => e.to_string(),
        };
        assert!(
            !msg.to_lowercase().contains("pool timed out"),
            "error should surface the underlying cause, not sqlx's pool-timeout wrapper: {msg}"
        );
    }

    #[test]
    fn is_migrate_error_distinguishes_permanent_migration_failures_from_connection_errors() {
        let migrate: DbError = Box::new(sqlx::migrate::MigrateError::VersionMissing(1));
        assert!(is_migrate_error(&migrate));

        let connection: DbError = Box::new(std::io::Error::other("connection refused"));
        assert!(!is_migrate_error(&connection));
    }

    #[tokio::test]
    async fn connect_with_retry_returns_once_database_is_reachable() {
        let url = crate::testing::fresh_database_url().await;
        let db = Database::connect_with_retry(&url).await;
        let (groups,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM grp WHERE name = 'Default'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(groups, 1, "migrations ran");
    }

    #[tokio::test]
    async fn migrations_are_applied_and_idempotent() {
        let url = crate::testing::fresh_database_url().await;
        let first = Database::new(&url).await.unwrap();
        let applied: Vec<(i64, bool)> =
            sqlx::query_as("SELECT version, success FROM _sqlx_migrations ORDER BY version")
                .fetch_all(&first.pool)
                .await
                .unwrap();
        assert_eq!(applied, (1..=24).map(|v| (v, true)).collect::<Vec<_>>());
        first.pool.close().await;

        // Second start on the same database must not fail or duplicate rows.
        let second = Database::new(&url).await.unwrap();
        let (groups,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM grp WHERE name = 'Default'")
            .fetch_one(&second.pool)
            .await
            .unwrap();
        assert_eq!(groups, 1);
    }

    #[tokio::test]
    async fn migrations_create_the_unlogged_presence_tables() {
        let db = bare_db().await;
        let tables: Vec<(String, String)> = sqlx::query_as(
            "SELECT relname::text, relpersistence::text FROM pg_class \
             WHERE relname IN ('hbbs_pod', 'peer_presence') ORDER BY relname",
        )
        .fetch_all(&db.pool)
        .await
        .unwrap();
        assert_eq!(tables, vec![("hbbs_pod".into(), "u".into()), ("peer_presence".into(), "u".into())]);
        let index: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM pg_indexes WHERE indexname = 'peer_presence_pod'")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(index, 1);
    }

    db_test!(find_default_admin_user, |db| {
        let (_, result) = db.find_user_by_name("admin").await;
        assert!(result.is_some());
        let (user_id, email, info) = result.unwrap();
        assert!(!user_id.is_empty());
        assert_eq!(email, Some("admin@example.org".to_string()));
        assert!(info.admin);
        assert!(info.active);
    });

    db_test!(find_nonexistent_user, |db| {
        let (_, result) = db.find_user_by_name("nonexistent").await;
        assert!(result.is_none());
    });

    #[tokio::test]
    async fn migrations_remove_the_seeded_admin() {
        let db = bare_db().await;
        assert!(db.find_user_by_name("admin").await.1.is_none());
        let users: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM \"user\"")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(users, 0);
        let personal: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ab WHERE personal = 1")
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(personal, 0, "the seeded admin's personal address book goes with it");
    }

    #[tokio::test]
    async fn migrations_drop_the_password_column() {
        let db = bare_db().await;
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.columns WHERE table_name = 'user' AND column_name = 'password'",
        )
        .fetch_one(&db.pool)
        .await
        .unwrap();
        assert_eq!(n, 0);
    }

    #[tokio::test]
    async fn oauth2_login_never_promotes() {
        let db = bare_db().await;
        let (_, _, info) = db
            .get_user_for_oauth2("first", "first", Some("first@example.org"))
            .await
            .unwrap();
        assert!(!info.admin, "admins are promoted manually, never by logging in");
    }

    #[tokio::test]
    async fn promote_makes_an_active_admin_and_adopts_ownerless_shared_books() {
        let db = bare_db().await;
        let (user_id, _, _) = db
            .get_user_for_oauth2("first", "first", Some("first@example.org"))
            .await
            .unwrap();
        assert_eq!(db.set_admin("first@example.org", true).await.unwrap(), "first");
        let (_, found) = db.find_user_by_name("first").await;
        let (_, _, info) = found.unwrap();
        assert!(info.admin && info.active);

        let owners: Vec<Vec<u8>> = sqlx::query_scalar("SELECT owner FROM ab WHERE personal = 0")
            .fetch_all(&db.pool)
            .await
            .unwrap();
        assert!(!owners.is_empty(), "the seeded shared address book is kept");
        assert!(owners.iter().all(|o| *o == user_id));
    }

    db_test!(demote_removes_admin, |db| {
        assert!(db.set_admin("admin@example.org", false).await.is_ok());
        let (_, found) = db.find_user_by_name("admin").await;
        assert!(!found.unwrap().2.admin);
    });

    db_test!(set_admin_on_unknown_user_fails, |db| {
        assert!(db.set_admin("nobody@example.org", true).await.is_err());
    });

    db_test!(same_display_name_different_people_get_different_accounts, |db| {
        let (a, _, _) = db.get_user_for_oauth2("sub-a", "John Smith", Some("john.a@example.org")).await.unwrap();
        let (b, _, _) = db.get_user_for_oauth2("sub-b", "John Smith", Some("john.b@example.org")).await.unwrap();
        assert_ne!(a, b, "a second John Smith must not get the first one's account");
        let books: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM ab WHERE personal = 1 AND owner IN ($1, $2)")
            .bind(&a)
            .bind(&b)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        assert_eq!(books, 2, "each gets a personal address book");
    });

    db_test!(same_subject_is_the_same_account_even_after_a_rename, |db| {
        let (a, _, _) = db.get_user_for_oauth2("sub-x", "Old Name", Some("x@example.org")).await.unwrap();
        let (b, name, _) = db.get_user_for_oauth2("sub-x", "New Name", Some("x@example.org")).await.unwrap();
        assert_eq!(a, b);
        assert_eq!(name, "New Name", "display name follows the IdP");
    });

    db_test!(users_without_email_do_not_collide, |db| {
        let (a, _, _) = db.get_user_for_oauth2("sub-1", "One", None).await.unwrap();
        let (b, _, _) = db.get_user_for_oauth2("sub-2", "Two", None).await.unwrap();
        assert_ne!(a, b);
    });

    db_test!(an_account_without_subject_is_adopted_by_email, |db| {
        db.add_user("pre".to_string(), "pre@example.org".to_string(), false, "Default".to_string()).await.unwrap();
        let (_, found) = db.find_user_by_name("pre").await;
        let (pre_id, _, _) = found.unwrap();
        let (id, name, _) = db.get_user_for_oauth2("sub-pre", "Pre Provisioned", Some("pre@example.org")).await.unwrap();
        assert_eq!(id, pre_id, "the pre-created account is linked, not duplicated");
        assert_eq!(name, "Pre Provisioned");
    });

    db_test!(set_admin_matches_the_email_only, |db| {
        db.get_user_for_oauth2("sub-a", "John Smith", Some("John.Smith@example.org")).await.unwrap();
        assert!(db.set_admin("John Smith", true).await.is_err(), "a name is not an email");
        assert!(db.set_admin("sub-a", true).await.is_err(), "a subject is not an email");
        assert_eq!(db.set_admin("john.smith@example.org", true).await.unwrap(), "John Smith", "case-insensitive");
    });

    db_test!(set_admin_refuses_an_email_shared_by_several_users, |db| {
        db.get_user_for_oauth2("sub-a", "John A", Some("shared@example.org")).await.unwrap();
        db.get_user_for_oauth2("sub-b", "John B", Some("shared@example.org")).await.unwrap();
        let err = db.set_admin("shared@example.org", true).await.unwrap_err();
        assert!(err.contains("2 users") && err.contains("John A") && err.contains("John B"), "{err}");
    });

    db_test!(get_user_for_oauth2_creates_inactive_non_admin_user, |db| {
        // OAUTH2_CREATE_USER is unset, so the new user is inactive non-admin.
        assert!(std::env::var("OAUTH2_CREATE_USER").is_err());
        let result = db
            .get_user_for_oauth2("oauth2-test-user", "oauth2-test-user", Some("oauth2-test@example.org"))
            .await;
        assert!(result.is_some());
        let (_, name, info) = result.unwrap();
        assert_eq!(name, "oauth2-test-user");
        assert!(!info.active, "status defaults to inactive without OAUTH2_CREATE_USER=1");
        assert!(!info.admin, "role is always non-admin for oauth2-provisioned users");
    });

    db_test!(add_user_and_find, |db| {
        let result = db
            .add_user(
                "testuser".to_string(),
                "test@example.com".to_string(),
                false,
                "Default".to_string(),
            )
            .await;
        assert!(result.is_some());
        let (_, found) = db.find_user_by_name("testuser").await;
        assert!(found.is_some());
        let (_, _, info) = found.unwrap();
        assert!(info.active);
        assert!(!info.admin);
    });

    db_test!(add_admin_user, |db| {
        db.add_user(
            "superadmin".to_string(),
            "super@example.com".to_string(),
            true,
            "Default".to_string(),
        )
        .await;
        let (_, found) = db.find_user_by_name("superadmin").await;
        let (_, _, info) = found.unwrap();
        assert!(info.admin);
    });

    db_test!(ui_get_all_users_returns_admin, |db| {
        let users = db.ui_get_all_users().await;
        assert!(users.is_some());
        let users = users.unwrap();
        assert!(!users.is_empty());
        assert!(users.iter().any(|u| u.username == "admin"));
    });

    db_test!(ui_get_user_info, |db| {
        let info = db.ui_get_user_info("admin".to_string()).await;
        assert!(info.is_some());
        let info = info.unwrap();
        assert_eq!(info.username, "admin");
        assert!(info.admin);
        assert!(info.active);
    });

    db_test!(ui_get_user_info_nonexistent, |db| {
        let info = db.ui_get_user_info("nobody".to_string()).await;
        assert!(info.is_none());
    });

    db_test!(delete_user_invalid_uuid, |db| {
        let result = db.delete_user("not-a-uuid").await;
        assert!(result.is_none());
    });

    async fn session_exists(db: &Database, id: &str) -> bool {
        let (n,): (i64,) = sqlx::query_as("SELECT COUNT(*) FROM session WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap();
        n == 1
    }

    db_test!(insert_session_removes_expired_sessions, |db| {
        let user = admin_guid(&db).await;
        db.insert_session("expired", &user, -60).await.unwrap();
        db.insert_session("valid", &user, 3600).await.unwrap();
        db.insert_session("new", &user, 3600).await.unwrap();
        assert!(!session_exists(&db, "expired").await);
        assert!(session_exists(&db, "valid").await);
        assert!(session_exists(&db, "new").await);
    });

    db_test!(delete_user_removes_their_sessions, |db| {
        let (user, _, _) = db.get_user_for_oauth2("bob", "bob", None).await.unwrap();
        let admin = admin_guid(&db).await;
        db.insert_session("bob-session", &user, 3600).await.unwrap();
        db.insert_session("admin-session", &admin, 3600).await.unwrap();
        let guid = Uuid::from_slice(&user).unwrap().to_string();
        db.delete_user(&guid).await.unwrap();
        assert!(!session_exists(&db, "bob-session").await);
        assert!(session_exists(&db, "admin-session").await);
    });

    db_test!(user_change_status, |db| {
        let (_, user) = db.find_user_by_name("admin").await;
        let (user_id, _, _) = user.unwrap();
        let guid = Uuid::from_slice(&user_id).unwrap().to_string();
        let result = db.user_change_status(&guid, 0).await;
        assert!(result.is_some());
        let (_, found) = db.find_user_by_name("admin").await;
        let (_, _, info) = found.unwrap();
        assert!(!info.active);
    });

    db_test!(user_change_status_invalid_uuid, |db| {
        let result = db.user_change_status("invalid", 0).await;
        assert!(result.is_none());
    });

    db_test!(get_all_users_with_pagination, |db| {
        for i in 1..=3 {
            db.add_user(format!("user{i}"), format!("u{i}@e.com"), false, "Default".to_string()).await;
        }
        let (total, all) = db.get_all_users(None, None, None, None, None, 0, 100).await.unwrap();
        assert_eq!(total, all.len() as i64);
        assert!(total >= 4);

        // Pages are disjoint, ordered by name, and each reports the full total.
        let (t1, p1) = db.get_all_users(None, None, None, None, None, 0, 2).await.unwrap();
        let (t2, p2) = db.get_all_users(None, None, None, None, None, 2, 2).await.unwrap();
        assert_eq!((t1, t2), (total, total));
        assert_eq!(p1.len(), 2);
        let names: Vec<_> = p1.iter().chain(p2.iter()).map(|u| u.name.clone()).collect();
        let expected: Vec<_> = all.iter().take(names.len()).map(|u| u.name.clone()).collect();
        assert_eq!(names, expected);
        let mut sorted = expected.clone();
        sorted.sort();
        assert_eq!(expected, sorted);
    });

    db_test!(get_all_users_with_name_filter, |db| {
        let (total, filtered) = db.get_all_users(None, Some("admin"), None, None, None, 0, 100).await.unwrap();
        assert_eq!(total, 1);
        assert_eq!(filtered.len(), 1);
        // Seeded admin in 0001_initial.sql: status=1 (active), role=1 (admin).
        assert_eq!(filtered[0].status, 1);
        assert!(filtered[0].is_admin);
    });

    db_test!(get_all_users_search_and_status, |db| {
        db.add_user("Alice_Smith".to_string(), "alice@corp.example".to_string(), false, "Default".to_string()).await;
        db.add_user("bob".to_string(), "bob@corp.example".to_string(), false, "Default".to_string()).await;
        let (total, found) = db.get_all_users(None, None, None, Some("ALICE"), None, 0, 100).await.unwrap();
        assert_eq!((total, found[0].name.as_str()), (1, "Alice_Smith"));
        // `q` matches the email too, and its `_` is literal rather than a wildcard.
        assert_eq!(db.get_all_users(None, None, None, Some("corp.example"), None, 0, 100).await.unwrap().0, 2);
        assert_eq!(db.get_all_users(None, None, None, Some("e_S"), None, 0, 100).await.unwrap().0, 1);
        assert_eq!(db.get_all_users(None, None, None, Some("e%S"), None, 0, 100).await.unwrap().0, 0);

        let (_, bob) = db.find_user_by_name("bob").await;
        db.user_change_status(&guid_into_uuid(bob.unwrap().0).unwrap(), 0).await;
        let (_, enabled) = db.get_all_users(None, None, None, None, Some(1), 0, 100).await.unwrap();
        assert!(enabled.iter().all(|u| u.status == 1));
        assert!(!enabled.iter().any(|u| u.name == "bob"));
        let (_, disabled) = db.get_all_users(None, None, None, None, Some(0), 0, 100).await.unwrap();
        assert_eq!(disabled.iter().map(|u| u.name.as_str()).collect::<Vec<_>>(), ["bob"]);
    });

    db_test!(get_all_users_includes_users_without_email, |db| {
        sqlx::query(r#"UPDATE "user" SET email = NULL WHERE name = 'admin'"#)
            .execute(&db.pool)
            .await
            .unwrap();
        let (_, users) = db.get_all_users(None, None, None, None, None, 0, 100).await.unwrap();
        assert!(users.iter().any(|u| u.name == "admin"));
    });

    db_test!(get_ab_personal_guid_for_admin, |db| {
        let (_, user) = db.find_user_by_name("admin").await;
        let (user_id, _, _) = user.unwrap();
        let guid = db.get_ab_personal_guid(user_id).await;
        assert!(guid.is_some());
        assert!(Uuid::parse_str(&guid.unwrap()).is_ok());
    });

    db_test!(get_groups_returns_default, |db| {
        let groups = db.get_groups(None, 0, 100).await;
        assert!(groups.is_some());
        let groups = groups.unwrap().1;
        assert!(!groups.is_empty());
        assert!(groups.iter().any(|g| g.name == "Default"));
    });

    db_test!(create_and_get_group, |db| {
        let result = db.create_group("TestGroup", "Default", "A note").await;
        assert!(result.is_some());
        let groups = db.get_groups(None, 0, 100).await.unwrap().1;
        let found = groups.iter().find(|g| g.name == "TestGroup");
        assert!(found.is_some());
        assert_eq!(found.unwrap().note, Some("A note".to_string()));
    });

    db_test!(update_group, |db| {
        db.create_group("OldName", "Default", "old").await;
        let groups = db.get_groups(None, 0, 100).await.unwrap().1;
        let group = groups.iter().find(|g| g.name == "OldName").unwrap();
        let result = db
            .update_group(&group.guid, "NewName", "Default", "new")
            .await;
        assert!(result.is_some());
        let updated = db.get_group(&group.guid).await;
        assert!(updated.is_some());
        assert_eq!(updated.unwrap().name, "NewName");
    });

    db_test!(delete_group, |db| {
        db.create_group("ToDelete", "Default", "").await;
        let groups = db.get_groups(None, 0, 100).await.unwrap().1;
        let group = groups.iter().find(|g| g.name == "ToDelete").unwrap();
        let result = db.delete_group(&group.guid).await;
        assert!(result.is_some());
        let after = db.get_group(&group.guid).await;
        assert!(after.is_none());
    });

    db_test!(delete_group_invalid_uuid, |db| {
        let result = db.delete_group("bad-uuid").await;
        assert!(result.is_none());
    });

    db_test!(get_group_invalid_uuid, |db| {
        let result = db.get_group("bad-uuid").await;
        assert!(result.is_none());
    });

    db_test!(default_strategy_is_seeded_and_empty, |db| {
        let list = db.list_strategies().await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].guid, utils::policy::DEFAULT_STRATEGY_GUID);
        assert_eq!(list[0].name, "Default");
        let (s, options) = db.get_strategy(utils::policy::DEFAULT_STRATEGY_GUID).await.unwrap();
        assert!(s.modified_at > 0);
        assert!(options.is_empty());
    });

    db_test!(set_strategy_options_saves_and_bumps, |db| {
        let guid = utils::policy::DEFAULT_STRATEGY_GUID;
        let before = db.get_strategy(guid).await.unwrap().0.modified_at;
        let opts: std::collections::BTreeMap<String, String> =
            [("enable-clipboard".to_string(), "N".to_string())].into();
        let m1 = db.set_strategy_options(guid, &opts).await.unwrap();
        let m2 = db.set_strategy_options(guid, &opts).await.unwrap();
        assert!(m1 > before && m2 > m1, "{before} {m1} {m2}");
        let (s, saved) = db.get_strategy(guid).await.unwrap();
        assert_eq!((s.modified_at, saved), (m2, opts));
    });

    db_test!(bump_strategy_changes_only_modified_at, |db| {
        let guid = utils::policy::DEFAULT_STRATEGY_GUID;
        let opts: std::collections::BTreeMap<String, String> =
            [("access-mode".to_string(), "view".to_string())].into();
        let m1 = db.set_strategy_options(guid, &opts).await.unwrap();
        let m2 = db.bump_strategy(guid).await.unwrap();
        assert!(m2 > m1);
        assert_eq!(db.get_strategy(guid).await.unwrap().1, opts);
    });

    db_test!(unknown_strategy_is_none, |db| {
        let unknown = "00000000-0000-0000-0000-000000000000";
        assert!(db.get_strategy(unknown).await.is_none());
        assert!(db.get_strategy("not-a-guid").await.is_none());
        assert!(db.set_strategy_options(unknown, &Default::default()).await.is_none());
        assert!(db.bump_strategy(unknown).await.is_none());
    });

    db_test!(add_user_with_group, |db| {
        let result = db
            .add_user(
                "groupuser".to_string(),
                "group@test.com".to_string(),
                false,
                "Default".to_string(),
            )
            .await;
        assert!(result.is_some());
        let (_, found) = db.find_user_by_name("groupuser").await;
        assert!(found.is_some());
    });

    db_test!(add_user_nonexistent_group_fails, |db| {
        let result = db
            .add_user(
                "baduser".to_string(),
                "bad@test.com".to_string(),
                false,
                "NonexistentGroup".to_string(),
            )
            .await;
        assert!(result.is_none());
    });

    db_test!(ab_tag_crud, |db| {
        let (_, user) = db.find_user_by_name("admin").await;
        let (user_id, _, _) = user.unwrap();
        let ab_guid = db.get_ab_personal_guid(user_id).await.unwrap();

        let tag = AbTag {
            name: "important".to_string(),
            color: 0xFF0000,
        };
        let result = db.add_tag_to_ab(&ab_guid, tag).await;
        assert!(result.is_some());

        let tags = db.get_ab_tags(&ab_guid).await;
        assert!(tags.is_some());
        let tags = tags.unwrap();
        assert!(tags.iter().any(|t| t.name == "important"));

        let tag = db.get_ab_tag(&ab_guid, "important").await;
        assert!(tag.is_some());
        assert_eq!(tag.unwrap().color, 0xFF0000);

        let renamed = AbTag {
            name: "critical".to_string(),
            color: 0x00FF00,
        };
        let result = db.rename_ab_tag(&ab_guid, "important", renamed).await;
        assert!(result.is_some());
        let tag = db.get_ab_tag(&ab_guid, "critical").await;
        assert!(tag.is_some());

        let result = db.delete_tag_from_ab(&ab_guid, "critical").await;
        assert!(result.is_some());
        let tag = db.get_ab_tag(&ab_guid, "critical").await;
        assert!(tag.is_none());
    });

    db_test!(ab_tag_invalid_uuid, |db| {
        let tag = AbTag {
            name: "t".to_string(),
            color: 0,
        };
        assert!(db.add_tag_to_ab("bad", tag).await.is_none());
        assert!(db.get_ab_tags("bad").await.is_none());
        assert!(db.get_ab_tag("bad", "t").await.is_none());
        assert!(
            db.rename_ab_tag(
                "bad",
                "t",
                AbTag {
                    name: "x".to_string(),
                    color: 0
                }
            )
            .await
            .is_none()
        );
        assert!(db.delete_tag_from_ab("bad", "t").await.is_none());
    });

    db_test!(get_ab_tag_nonexistent, |db| {
        let (_, user) = db.find_user_by_name("admin").await;
        let (user_id, _, _) = user.unwrap();
        let ab_guid = db.get_ab_personal_guid(user_id).await.unwrap();
        let tag = db.get_ab_tag(&ab_guid, "nonexistent").await;
        assert!(tag.is_none());
    });

    db_test!(shared_address_book_crud, |db| {
        let (_, user) = db.find_user_by_name("admin").await;
        let (user_id, _, _) = user.unwrap();
        let owner_uuid = Uuid::from_slice(&user_id).unwrap().to_string();

        let ab_guid = db
            .add_shared_address_book("Shared AB", &owner_uuid)
            .await;
        assert!(ab_guid.is_some());
        let ab_guid = ab_guid.unwrap();
        assert!(Uuid::parse_str(&ab_guid).is_ok());

        let result = db
            .update_shared_address_book(&ab_guid, "Renamed AB")
            .await;
        assert!(result.is_some());

        let result = db.delete_shared_address_book(&ab_guid).await;
        assert!(result.is_some());
    });

    db_test!(shared_address_book_invalid_owner, |db| {
        let result = db.add_shared_address_book("Test", "bad-uuid").await;
        assert!(result.is_none());
    });

    db_test!(delete_shared_address_book_invalid_uuid, |db| {
        assert!(db.delete_shared_address_book("bad").await.is_none());
    });

    db_test!(update_shared_address_book_invalid_uuid, |db| {
        assert!(db.update_shared_address_book("bad", "n").await.is_none());
    });

    async fn insert_peer_with_os(db: &Database, id: &str, os: &str) {
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, info) VALUES ($1, $2, $3, $4, $5)")
            .bind(Uuid::new_v4().as_bytes().to_vec())
            .bind(id)
            .bind(id.as_bytes().to_vec())
            .bind(vec![0u8; 32])
            .bind(format!(r#"{{"os":"{os}"}}"#))
            .execute(&db.pool)
            .await
            .unwrap();
    }

    // The client reports os as "<distribution_id> / <long_os_version>"
    // (rustdesk src/common.rs). On Linux distribution_id is the distro name,
    // so Linux cannot be matched by prefix.
    db_test!(get_peers_count_by_platform, |db| {
        insert_peer_with_os(&db, "p-ubuntu", "ubuntu / Linux 26.04 Ubuntu").await;
        insert_peer_with_os(&db, "p-debian", "debian / Linux 12 Debian").await;
        insert_peer_with_os(&db, "p-win", "windows / Windows 10 Pro").await;
        insert_peer_with_os(&db, "p-mac", "macos / macOS 15.0 Sequoia").await;
        insert_peer_with_os(&db, "p-android", "android / Android 14").await;
        assert_eq!(db.get_peers_count(Platform::Linux).await, 2);
        assert_eq!(db.get_peers_count(Platform::Windows).await, 1);
        assert_eq!(db.get_peers_count(Platform::MacOS).await, 1);
        assert_eq!(db.get_peers_count(Platform::Android).await, 1);
        assert_eq!(db.get_peers_count(Platform::All).await, 5);
    });

    db_test!(get_peers_count_empty, |db| {
        let count = db.get_peers_count(Platform::All).await;
        assert_eq!(count, 0);
    });

    db_test!(get_cpus_count_empty, |db| {
        let cpus = db.get_cpus_count().await;
        assert!(cpus.is_empty());
    });

    async fn insert_peer(db: &Database, id: &str, status: i16, hostname: &str) {
        let guid = Uuid::new_v4();
        sqlx::query("INSERT INTO peer(guid, id, uuid, pk, status, info) VALUES ($1, $2, $1, ''::bytea, $3, $4)")
            .bind(guid.as_bytes().to_vec())
            .bind(id)
            .bind(status)
            .bind(serde_json::json!({ "hostname": hostname }).to_string())
            .execute(&db.pool)
            .await
            .unwrap();
    }

    db_test!(audit_writes_skip_the_wal_flush_without_leaking_it, |db| {
        sqlx::query("CREATE TABLE commit_mode (v text)").execute(&db.pool).await.unwrap();
        super::execute_async_commit(&db.pool, sqlx::query("INSERT INTO commit_mode SELECT current_setting('synchronous_commit')"))
            .await
            .unwrap();
        let used: String = sqlx::query_scalar("SELECT v FROM commit_mode").fetch_one(&db.pool).await.unwrap();
        assert_eq!(used, "off");
        // SET LOCAL ends with the transaction: other writes on these connections stay synchronous.
        for _ in 0..5 {
            let now: String = sqlx::query_scalar("SHOW synchronous_commit").fetch_one(&db.pool).await.unwrap();
            assert_eq!(now, "on");
        }
    });

    db_test!(get_peers_empty, |db| {
        let (total, peers) = db.get_peers(None, None, None, None, None, 0, 100).await.unwrap();
        assert_eq!(total, 0);
        assert!(peers.is_empty());
    });

    db_test!(get_peers_returns_status, |db| {
        insert_peer(&db, "peer-status-test", 2, "h").await;
        let (_, peers) = db.get_peers(None, None, None, None, None, 0, 100).await.unwrap();
        let peer = peers
            .iter()
            .find(|p| p.id == "peer-status-test")
            .expect("inserted peer should be returned");
        assert_eq!(peer.status, 2, "status must round-trip from the smallint column");
    });

    db_test!(get_peers_pages_by_id, |db| {
        for i in (0..25).rev() {
            insert_peer(&db, &format!("p{i:02}"), 1, &format!("host-{i:02}")).await;
        }
        let mut seen = Vec::new();
        for offset in (0..25).step_by(10) {
            let (total, page) = db.get_peers(None, None, None, None, None, offset, 10).await.unwrap();
            assert_eq!(total, 25);
            seen.extend(page.into_iter().map(|p| p.id));
        }
        let expected: Vec<_> = (0..25).map(|i| format!("p{i:02}")).collect();
        assert_eq!(seen, expected);
        let (total, past_end) = db.get_peers(None, None, None, None, None, 30, 10).await.unwrap();
        assert_eq!((total, past_end.len()), (25, 0));
    });

    db_test!(get_peers_search_and_status, |db| {
        insert_peer(&db, "111", 1, "Finance-Laptop").await;
        insert_peer(&db, "222", 1, "dev-box").await;
        insert_peer(&db, "333", 0, "finance-desktop").await;
        sqlx::query("INSERT INTO peer(guid, id, uuid, pk, info) VALUES ($1, '444', $1, ''::bytea, '')")
            .bind(Uuid::new_v4().as_bytes().to_vec())
            .execute(&db.pool)
            .await
            .unwrap();
        let ids = |r: Option<(i64, Vec<Peer>)>| r.unwrap().1.into_iter().map(|p| p.id).collect::<Vec<_>>();
        assert_eq!(ids(db.get_peers(None, Some("finance"), None, None, None, 0, 100).await), ["111", "333"]);
        assert_eq!(ids(db.get_peers(None, Some("22"), None, None, None, 0, 100).await), ["222"]);
        assert_eq!(ids(db.get_peers(None, Some("finance"), Some(1), None, None, 0, 100).await), ["111"]);
        // An empty `info` (no sysinfo yet) is listed, not an error.
        assert_eq!(ids(db.get_peers(None, None, Some(1), None, None, 0, 100).await), ["111", "222", "444"]);
    });

    db_test!(get_peers_hides_devices_of_expired_sessions_or_disabled_owners, |db| {
        insert_peer(&db, "owned", 1, "h").await;
        let admin = db.find_user_by_name("admin").await.1.unwrap().0;
        let own = |r: Option<(i64, Vec<Peer>)>| r.unwrap().1.into_iter().map(|p| p.id).collect::<Vec<_>>();
        db.insert_session("s1", &admin, 3600).await.unwrap();
        db.test_set_device_owner("owned", "s1").await;
        assert_eq!(own(db.get_peers(Some(&admin), None, None, None, None, 0, 10).await), ["owned"]);
        sqlx::query("UPDATE session SET expiry_at = (NOW() - INTERVAL '1 second')::text WHERE id = 's1'")
            .execute(&db.pool)
            .await
            .unwrap();
        assert!(own(db.get_peers(Some(&admin), None, None, None, None, 0, 10).await).is_empty(), "expired session");
        db.insert_session("s2", &admin, 3600).await.unwrap();
        db.test_set_device_owner("owned", "s2").await;
        let guid = Uuid::from_slice(&admin).unwrap().to_string();
        db.user_change_status(&guid, 0).await.unwrap();
        assert!(own(db.get_peers(Some(&admin), None, None, None, None, 0, 10).await).is_empty(), "disabled owner");
    });

    db_test!(get_groups_pages_and_search, |db| {
        for name in ["Sales", "Finance", "Engineering"] {
            db.create_group(name, "Default", "").await;
        }
        let (total, first) = db.get_groups(None, 0, 2).await.unwrap();
        assert_eq!(total, 4);
        assert_eq!(first.iter().map(|g| g.name.as_str()).collect::<Vec<_>>(), ["Default", "Engineering"]);
        let (total, found) = db.get_groups(Some("nan"), 0, 10).await.unwrap();
        assert_eq!((total, found[0].name.as_str()), (1, "Finance"));
    });

    db_test!(get_shared_address_books_for_admin, |db| {
        let (_, user) = db.find_user_by_name("admin").await;
        let (user_id, _, _) = user.unwrap();
        let abs = db.get_shared_address_books(user_id).await;
        assert!(abs.is_some());
        let abs = abs.unwrap();
        assert!(!abs.is_empty());
        // Seeded in 0001_initial.sql: ab_rule grants the Default group rule=3
        // on the Default shared address book. The rule column is computed
        // via COALESCE(MAX(smallint), 0), which Postgres resolves to
        // integer, not bigint or smallint.
        assert_eq!(abs[0].rule, Some(3));
    });

    db_test!(legacy_address_book_not_found, |db| {
        let result = db.get_legacy_address_book(vec![0, 1, 2]).await;
        assert!(result.is_none());
    });

    db_test!(update_legacy_address_books, |db| {
        let (_, user) = db.find_user_by_name("admin").await;
        let (user_id, _, _) = user.unwrap();
        let ab = AddressBook {
            ab: r#"[{"id":"123"}]"#.to_string(),
            ..Default::default()
        };
        let result = db
            .update_legacy_address_books(vec![(user_id.clone(), ab)])
            .await;
        assert!(result.is_some());
        let fetched = db.get_legacy_address_book(user_id).await;
        assert!(fetched.is_some());
        assert!(fetched.unwrap().ab.contains("123"));
    });

    fn make_ab_peer(id: &str) -> AbPeer {
        AbPeer {
            id: id.to_string(),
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
        }
    }

    db_test!(ab_peer_crud_invalid_uuid, |db| {
        let peer = make_ab_peer("test");
        assert!(db.add_peer_to_ab("bad-uuid", peer).await.is_none());
        assert!(db.get_peers_from_ab("bad-uuid").await.is_none());
        assert!(db.get_ab_peer("bad-uuid", "test").await.is_none());
        assert!(db.delete_peer_from_ab("bad-uuid", "test").await.is_none());
    });

    db_test!(ab_rules_invalid_uuid, |db| {
        assert!(db.get_ab_rules(0, 100, "bad").await.is_none());
        assert!(db.delete_ab_rule("bad").await.is_none());
        let rule = AbRule {
            guid: "bad".to_string(),
            user: None,
            group: None,
            rule: 1,
        };
        assert!(db.add_ab_rule(rule).await.is_none());
    });

    db_test!(user_update_name_and_status, |db| {
        db.add_user(
            "updatable".to_string(),
            "upd@e.com".to_string(),
            false,
            "Default".to_string(),
        )
        .await;
        let (_, user) = db.find_user_by_name("updatable").await;
        let (user_id, _, _) = user.unwrap();

        let params = UpdateUserRequest {
            uuid: String::new(),
            name: Some("renamed".to_string()),
            email: None,
            note: None,
            status: Some(0),
            is_admin: Some(true),
            group_name: None,
        };
        let result = db.user_update(user_id, params).await;
        assert!(result.is_some());
        let (_, found) = db.find_user_by_name("renamed").await;
        assert!(found.is_some());
        let (_, _, info) = found.unwrap();
        assert!(!info.active);
        assert!(info.admin);
    });

    db_test!(insert_audit_conn, |db| {
        let guid = Uuid::new_v4();
        let result = db.insert_audit_conn(guid.as_bytes(), b"peer1", None, None, r#"{"nonce":"test1","session_id":100}"#).await;
        assert_eq!(result, Some(true));
    });

    db_test!(audit_conn_end_time, |db| {
        let guid = Uuid::new_v4();
        db.insert_audit_conn(guid.as_bytes(), b"peer2", None, None, r#"{"nonce":"test2","session_id":200}"#).await;
        assert!(db.close_audit_conn(guid.as_bytes(), "device").await.is_some());
        assert!(db.close_audit_conn(guid.as_bytes(), "device").await.is_some(), "a second close is no error");
        assert!(db.audit_conn_rows("peer2").await[0].end_time.is_some());
    });

    /// An open connection with an `authorized` event of type 0, as `find_active_audit_conn` needs.
    async fn authorized_conn(db: &Database, remote: &[u8], info: &str, user: Option<&[u8]>) -> Uuid {
        let guid = Uuid::new_v4();
        db.insert_audit_conn(guid.as_bytes(), remote, user, None, info).await.unwrap();
        db.set_audit_conn_authorized(guid.as_bytes(), Some(0), None, "{}").await.unwrap();
        guid
    }

    db_test!(find_active_audit_conn_match, |db| {
        let guid = authorized_conn(&db, b"peer3", r#"{"nonce":"test3","session_id":300}"#, None).await;
        assert_eq!(db.find_active_audit_conn("peer3", "300", 0, b"caller").await, Some(guid.as_bytes().to_vec()));
    });

    db_test!(find_active_audit_conn_match_u64_session_id, |db| {
        let guid = authorized_conn(&db, b"peer_u64", r#"{"nonce":"test_u64","session_id":18446744073709551615}"#, None).await;
        assert_eq!(db.find_active_audit_conn("peer_u64", "18446744073709551615", 0, b"caller").await, Some(guid.as_bytes().to_vec()));
    });

    db_test!(find_active_audit_conn_closed, |db| {
        let guid = authorized_conn(&db, b"peer4", r#"{"nonce":"test4","session_id":400}"#, None).await;
        db.close_audit_conn(guid.as_bytes(), "device").await;
        assert!(db.find_active_audit_conn("peer4", "400", 0, b"caller").await.is_none());
    });

    db_test!(find_active_audit_conn_other_user_is_hidden, |db| {
        let guid = authorized_conn(&db, b"peer5", r#"{"nonce":"test5","session_id":500}"#, Some(b"owner")).await;
        assert_eq!(db.find_active_audit_conn("peer5", "500", 0, b"owner").await, Some(guid.as_bytes().to_vec()));
        assert_eq!(db.find_active_audit_conn("peer5", "500", 0, b"someone_else").await, None);
    });

    db_test!(get_audit_conn_detail_limit, |db| {
        let guid = Uuid::new_v4();
        sqlx::query("INSERT INTO audit_conn_event (guid, conn_guid, action, remote, info) VALUES ($1, $1, 'open', 'limit-dev', '{\"uuid\":\"u\",\"conn_id\":7,\"nonce\":\"lim\"}')")
            .bind(guid.as_bytes().to_vec())
            .execute(&db.pool)
            .await
            .unwrap();
        sqlx::query(
            "INSERT INTO audit_file (guid, remote, local, type, path, is_file, info) \
             SELECT uuid_send(gen_random_uuid()), 'limit-dev', 'viewer', 1, '/f', 1, '{\"uuid\":\"u\",\"conn_id\":7}' FROM generate_series(1, 1001)",
        )
        .execute(&db.pool)
        .await
        .unwrap();
        let d = db.get_audit_conn_detail(guid.as_bytes()).await.unwrap().unwrap();
        assert_eq!(d.events.len(), 1000);
        assert!(d.truncated);
        assert!(db.get_audit_conn_detail(Uuid::new_v4().as_bytes()).await.unwrap().is_none());
    });

    db_test!(insert_audit_file_basic, |db| {
        let guid = Uuid::new_v4();
        let info = r#"{"nonce":"ftest1"}"#;
        let result = db.insert_audit_file(guid.as_bytes(), b"remote1", Some(b"local1"), 1, "/tmp/f.txt", true, info, None).await;
        assert!(result.is_some());
    });

    db_test!(insert_audit_alarm_basic, |db| {
        let guid = Uuid::new_v4();
        let info = r#"{"nonce":"atest1"}"#;
        let result = db.insert_audit_alarm(guid.as_bytes(), 1, info, None, Some(b"device1")).await;
        assert!(result.is_some());
    });

    db_test!(find_audit_conn_by_nonce_match, |db| {
        let guid = Uuid::new_v4();
        let info = r#"{"nonce":"unique_nonce_1","session_id":500}"#;
        db.insert_audit_conn(guid.as_bytes(), b"peer5", None, None, info).await;
        let found = db.find_audit_conn_by_nonce("unique_nonce_1").await;
        assert!(found.is_some());
        assert_eq!(found.unwrap(), guid.as_bytes().to_vec());
    });

    db_test!(find_audit_conn_by_nonce_miss, |db| {
        let found = db.find_audit_conn_by_nonce("nonexistent").await;
        assert!(found.is_none());
    });

    db_test!(heartbeat_no_peer, |db| {
        let hb = utils::HeartbeatRequest {
            id: "test".to_string(),
            uuid: BASE64_STANDARD.encode("nonexistent"),
            modified_at: 0,
            ver: 1,
            conns: vec![],
        };
        let result = db.update_heartbeat(hb).await;
        assert!(result.is_none());
    });

    db_test!(heartbeat_invalid_base64, |db| {
        let hb = utils::HeartbeatRequest {
            id: "test".to_string(),
            uuid: "not-base64!!!".to_string(),
            modified_at: 0,
            ver: 1,
            conns: vec![],
        };
        let result = db.update_heartbeat(hb).await;
        assert!(result.is_none());
    });

    db_test!(heartbeat_stores_policy_stamp, |db| {
        db.test_register_device("stamp-peer", "c3RhbXA=").await;
        let hb = utils::HeartbeatRequest {
            id: "stamp-peer".into(),
            modified_at: 42,
            uuid: "c3RhbXA=".into(),
            ver: 0,
            conns: vec![],
        };
        assert!(db.update_heartbeat(hb).await.is_some());
        let stamp: Option<i64> =
            sqlx::query_scalar("SELECT policy_modified_at FROM peer WHERE id = 'stamp-peer'")
                .fetch_one(&db.pool)
                .await
                .unwrap();
        assert_eq!(stamp, Some(42));
    });

    db_test!(smallint_columns_decode_correctly, |db| {
        let (_, admin) = db.find_user_by_name("admin").await;
        let (_, _, info) = admin.expect("admin missing");
        assert!(info.admin, "role smallint decoded wrong");
        assert!(info.active, "status smallint decoded wrong");
        let users = db.ui_get_all_users().await.unwrap();
        assert!(users.iter().any(|u| u.username == "admin" && u.admin));
        let (name, is_admin) = db.get_user_info_by_id(&admin_guid(&db).await).await.unwrap();
        assert_eq!((name.as_str(), is_admin), ("admin", true));
    });

    async fn admin_guid(db: &Database) -> Vec<u8> {
        let (_, u) = db.find_user_by_name("admin").await;
        u.unwrap().0
    }

    async fn insert_peer_with_uuid_info(db: &Database, id: &str, uuid_bytes: &[u8], info: &str) {
        sqlx::query("INSERT INTO peer (guid, id, uuid, pk, info) VALUES ($1, $2, $3, $4, $5)")
            .bind(Uuid::new_v4().as_bytes().to_vec())
            .bind(id)
            .bind(uuid_bytes.to_vec())
            .bind(vec![0u8; 32])
            .bind(info)
            .execute(&db.pool)
            .await
            .unwrap();
    }

    async fn peer_info(db: &Database, id: &str) -> serde_json::Value {
        let info_str: String = sqlx::query("SELECT info FROM peer WHERE id = $1")
            .bind(id)
            .fetch_one(&db.pool)
            .await
            .unwrap()
            .try_get("info")
            .unwrap();
        serde_json::from_str(&info_str).unwrap()
    }

    db_test!(update_systeminfo_touches_only_the_reporting_device, |db| {
        let machine_uuid = b"machine-1";
        insert_peer_with_uuid_info(
            &db,
            "dev-old",
            machine_uuid,
            r#"{"ip":"172.18.0.1","hostname":"old"}"#,
        )
        .await;
        insert_peer_with_uuid_info(&db, "dev-new", machine_uuid, r#"{"ip":"203.0.113.5"}"#).await;

        let systeminfo = utils::SystemInfo {
            cpu: None,
            hostname: Some("ws-1".to_string()),
            id: Some("dev-new".to_string()),
            memory: None,
            os: Some("Linux".to_string()),
            username: None,
            uuid: Some(BASE64_STANDARD.encode(machine_uuid)),
            version: None,
            ip: None,
        };
        let result = db.update_systeminfo(systeminfo).await;
        assert!(result.is_some());

        let new_info = peer_info(&db, "dev-new").await;
        assert_eq!(new_info["ip"], "203.0.113.5");
        assert_eq!(new_info["hostname"], "ws-1");
        assert_eq!(new_info["os"], "Linux");

        let old_info = peer_info(&db, "dev-old").await;
        assert_eq!(old_info["ip"], "172.18.0.1");
        assert_eq!(old_info["hostname"], "old");
    });

    db_test!(update_systeminfo_never_writes_ip, |db| {
        let machine_uuid = b"machine-1";
        insert_peer_with_uuid_info(&db, "dev-1", machine_uuid, r#"{"ip":"203.0.113.5"}"#).await;

        let systeminfo = utils::SystemInfo {
            cpu: None,
            hostname: Some("ws-1".to_string()),
            id: Some("dev-1".to_string()),
            memory: None,
            os: None,
            username: None,
            uuid: Some(BASE64_STANDARD.encode(machine_uuid)),
            version: None,
            ip: Some("10.0.0.9".to_string()),
        };
        let result = db.update_systeminfo(systeminfo).await;
        assert!(result.is_some());

        let info = peer_info(&db, "dev-1").await;
        assert_eq!(info["ip"], "203.0.113.5");
    });

    db_test!(update_systeminfo_keeps_fields_the_upload_lacks, |db| {
        let machine_uuid = b"machine-1";
        insert_peer_with_uuid_info(
            &db,
            "dev-1",
            machine_uuid,
            r#"{"cpu":"x","hostname":"ws-1"}"#,
        )
        .await;

        let systeminfo = utils::SystemInfo {
            cpu: None,
            hostname: Some("ws-2".to_string()),
            id: Some("dev-1".to_string()),
            memory: None,
            os: None,
            username: None,
            uuid: Some(BASE64_STANDARD.encode(machine_uuid)),
            version: None,
            ip: None,
        };
        let result = db.update_systeminfo(systeminfo).await;
        assert!(result.is_some());

        let info = peer_info(&db, "dev-1").await;
        assert_eq!(info["cpu"], "x");
        assert_eq!(info["hostname"], "ws-2");
    });

    db_test!(update_systeminfo_requires_matching_id_and_uuid, |db| {
        let machine_uuid = b"machine-1";
        insert_peer_with_uuid_info(&db, "dev-1", machine_uuid, r#"{"hostname":"old"}"#).await;

        let systeminfo = utils::SystemInfo {
            cpu: None,
            hostname: Some("ws-2".to_string()),
            id: Some("dev-1".to_string()),
            memory: None,
            os: None,
            username: None,
            uuid: Some(BASE64_STANDARD.encode(b"machine-2")),
            version: None,
            ip: None,
        };
        let result = db.update_systeminfo(systeminfo).await;
        assert!(result.is_none());
        let info = peer_info(&db, "dev-1").await;
        assert_eq!(info["hostname"], "old");

        let systeminfo_no_id = utils::SystemInfo {
            cpu: None,
            hostname: Some("ws-3".to_string()),
            id: None,
            memory: None,
            os: None,
            username: None,
            uuid: Some(BASE64_STANDARD.encode(machine_uuid)),
            version: None,
            ip: None,
        };
        let result = db.update_systeminfo(systeminfo_no_id).await;
        assert!(result.is_none());
    });

    async fn admin_id(db: &Database) -> Vec<u8> {
        db.get_user_for_oauth2("admin", "admin", None).await.unwrap().0
    }

    async fn age_viewer(db: &Database, id: &str, secs: i64) {
        db.test_age_viewer_device(id, secs).await;
    }

    db_test!(viewer_login_inserts_then_updates, |db| {
        let user = admin_id(&db).await;
        db.upsert_viewer_device("111", "u1", "pc-old", "linux", "192.0.2.1", &user).await.unwrap();
        age_viewer(&db, "111", 3600).await;
        db.upsert_viewer_device("111", "u1", "pc-new", "windows", "192.0.2.2", &user).await.unwrap();
        let (total, rows) = db.list_viewer_devices(0, 10).await.unwrap();
        assert_eq!(total, 1);
        assert_eq!((rows[0].hostname.as_str(), rows[0].os.as_str(), rows[0].login_ip.as_str()), ("pc-new", "windows", "192.0.2.2"));
        assert_eq!(rows[0].user.as_deref(), Some("admin"));
        assert!(rows[0].first_seen < rows[0].last_login);
        assert_eq!(rows[0].last_login, rows[0].last_seen);
    });

    db_test!(viewer_touch_updates_only_existing_rows_of_the_user, |db| {
        let user = admin_id(&db).await;
        assert_eq!(db.touch_viewer_device("222", "u2", &user).await, Some(false));
        assert_eq!(db.list_viewer_devices(0, 10).await.unwrap().0, 0);
        db.upsert_viewer_device("222", "u2", "pc", "linux", "", &user).await.unwrap();
        age_viewer(&db, "222", 3600).await;
        assert_eq!(db.touch_viewer_device("222", "u2", b"someone-else").await, Some(false));
        assert_eq!(db.touch_viewer_device("222", "u2", &user).await, Some(true));
        let rows = db.list_viewer_devices(0, 10).await.unwrap().1;
        assert!(rows[0].last_seen > rows[0].last_login);
    });

    db_test!(viewer_list_skips_registered_peers_and_pages, |db| {
        let user = admin_id(&db).await;
        for id in ["301", "302", "303"] {
            db.upsert_viewer_device(id, "u", id, "linux", "", &user).await.unwrap();
        }
        age_viewer(&db, "301", 60).await;
        insert_peer_with_os(&db, "303", "linux").await;
        let (total, rows) = db.list_viewer_devices(0, 1).await.unwrap();
        assert_eq!((total, rows.len(), rows[0].id.as_str()), (2, 1, "302"));
        let rows = db.list_viewer_devices(1, 1).await.unwrap().1;
        assert_eq!(rows[0].id, "301");
    });

    db_test!(viewer_rows_go_with_their_user, |db| {
        let (user, _, _) = db.get_user_for_oauth2("bob", "bob", None).await.unwrap();
        db.upsert_viewer_device("401", "u", "pc", "linux", "", &user).await.unwrap();
        let guid = guid_into_uuid(user).unwrap();
        db.delete_user(&guid).await.unwrap();
        assert_eq!(db.list_viewer_devices(0, 10).await.unwrap().0, 0);
    });

    fn started_oidc_login() -> OidcState {
        OidcState {
            id: "601".into(),
            uuid: "dev".into(),
            callback_url: Some("https://rustdesk.example.com/api/oidc/callback".into()),
            return_to: "/ui/login".into(),
            code_challenge: "challenge".into(),
            provider_login: Some(oauth2::pkce::ProviderLogin::new("c1")),
            device_name: "PC".into(),
            device_os: "windows".into(),
            device_type: "client".into(),
            requester_ip: Some("198.51.100.20".into()),
            ..Default::default()
        }
    }

    db_test!(oidc_login_round_trips_with_its_provider_type, |db| {
        let login = started_oidc_login();
        assert_eq!(db.insert_oidc_login("c1", &login, Some(oauth2::Provider::Dex), 180).await, Some(true));
        assert_eq!(db.insert_oidc_login("c1", &login, None, 180).await, Some(false), "codes are unique");
        assert_eq!(db.get_oidc_login("c1", 180).await.unwrap().id, "601");
        let (stored, provider) = db.claim_oidc_callback("c1", 180).await.unwrap();
        assert_eq!(provider, Some(oauth2::Provider::Dex));
        assert_eq!((stored.uuid.as_str(), stored.return_to.as_str(), stored.code_challenge.as_str()), ("dev", "/ui/login", "challenge"));
        assert_eq!((stored.device_name.as_str(), stored.device_os.as_str(), stored.device_type.as_str()), ("PC", "windows", "client"));
        assert_eq!(stored.callback_url, login.callback_url);
        assert_eq!(stored.requester_ip, login.requester_ip);
        assert!(stored.created_at > 0);
        let (got, want) = (stored.provider_login.unwrap(), login.provider_login.unwrap());
        assert_eq!((got.state, got.nonce, got.code_verifier), (want.state, want.nonce, want.code_verifier));
    });

    db_test!(oidc_callback_is_claimed_once, |db| {
        db.insert_oidc_login("c2", &started_oidc_login(), None, 180).await.unwrap();
        assert!(db.claim_oidc_callback("c2", 180).await.is_some());
        assert!(db.claim_oidc_callback("c2", 180).await.is_none());
        assert!(db.take_failed_oidc_login("c2", 180).await.is_none(), "an IdP error after the callback ran is ignored");
    });

    db_test!(oidc_failed_login_is_taken_once, |db| {
        db.insert_oidc_login("c5", &started_oidc_login(), None, 180).await.unwrap();
        assert_eq!(db.take_failed_oidc_login("c5", 180).await.unwrap().return_to, "/ui/login");
        assert!(db.take_failed_oidc_login("c5", 180).await.is_none());
    });

    db_test!(oidc_result_is_taken_once_and_reports_its_age, |db| {
        db.insert_oidc_login("c3", &started_oidc_login(), None, 180).await.unwrap();
        db.claim_oidc_callback("c3", 180).await.unwrap();
        db.finish_oidc_login("c3", "alice", Some("Alice"), None, "r3").await.unwrap();
        let (login, expired) = db.take_oidc_result("r3", 60).await.unwrap();
        assert_eq!((login.sub.as_deref(), login.name.as_deref(), login.result.as_deref(), expired), (Some("alice"), Some("Alice"), Some("r3"), false));
        assert!(db.take_oidc_result("r3", 60).await.is_none());

        db.insert_oidc_login("c4", &started_oidc_login(), None, 180).await.unwrap();
        db.finish_oidc_login("c4", "bob", None, None, "r4").await.unwrap();
        assert!(db.test_age_oidc_login("c4", 61).await);
        assert!(db.take_oidc_result("r4", 60).await.unwrap().1, "older than the result TTL");
    });

    db_test!(expired_oidc_logins_are_hidden_and_pruned, |db| {
        db.insert_oidc_login("old", &started_oidc_login(), None, 180).await.unwrap();
        assert!(db.test_age_oidc_login("old", 181).await);
        assert!(db.get_oidc_login("old", 180).await.is_none());
        assert!(db.claim_oidc_callback("old", 180).await.is_none());
        assert!(db.take_failed_oidc_login("old", 180).await.is_none());
        db.insert_oidc_login("new", &started_oidc_login(), None, 180).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM oidc_login").fetch_one(&db.pool).await.unwrap();
        assert_eq!(left, 1, "inserting prunes expired logins");
        assert!(db.delete_oidc_login("new").await.is_some());
        assert!(!db.test_age_oidc_login("new", 1).await);
    });

    db_test!(audit_nonce_is_stored_once, |db| {
        let info = r#"{"nonce":"dup"}"#;
        assert_eq!(db.insert_audit_conn(Uuid::new_v4().as_bytes(), b"p", None, None, info).await, Some(true));
        assert_eq!(db.insert_audit_conn(Uuid::new_v4().as_bytes(), b"p", None, None, info).await, Some(false));
        for _ in 0..2 {
            db.insert_audit_file(Uuid::new_v4().as_bytes(), b"p", None, 0, "/f", true, info, None).await.unwrap();
            db.insert_audit_alarm(Uuid::new_v4().as_bytes(), 0, info, None, None).await.unwrap();
        }
        for table in ["audit_conn_event", "audit_file", "audit_alarm"] {
            assert_eq!(db.count_nonce_rows_for_test(table, "dup").await, 1, "{table}");
        }
        let empty = r#"{"nonce":""}"#;
        for _ in 0..2 {
            assert_eq!(db.insert_audit_conn(Uuid::new_v4().as_bytes(), b"p", None, None, empty).await, Some(true));
        }
        assert_eq!(db.count_nonce_rows_for_test("audit_conn_event", "").await, 2, "records without a nonce are not deduplicated");
    });

    #[tokio::test]
    async fn audit_nonce_migration_keeps_duplicates_without_their_nonce() {
        let (_, pool) = pool_migrated_before(13).await;
        for _ in 0..2 {
            sqlx::query("INSERT INTO audit_conn (guid, remote, info) VALUES (gen_random_uuid()::text::bytea, 'p'::bytea, '{\"nonce\":\"dup\"}')")
                .execute(&pool).await.unwrap();
        }
        sqlx::raw_sql(include_str!("../migrations/0013_audit_nonce_unique.sql")).execute(&pool).await.unwrap();
        let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_conn").fetch_one(&pool).await.unwrap();
        assert_eq!(rows, 2, "no audit row is deleted");
        let kept: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM audit_conn WHERE info::jsonb->>'nonce' = 'dup'").fetch_one(&pool).await.unwrap();
        assert_eq!(kept, 1);
    }

    #[tokio::test]
    async fn audit_conn_ref_purge_uses_created_at_index() {
        let db = bare_db().await;
        sqlx::query("INSERT INTO audit_conn_ref (ref, \"user\", created_at) \
             SELECT 'r' || g, '\\x00'::bytea, CASE WHEN g <= 10 THEN now() - interval '2 days' ELSE now() END \
             FROM generate_series(1, 20000) g")
            .execute(&db.pool).await.unwrap();
        sqlx::query("ANALYZE audit_conn_ref").execute(&db.pool).await.unwrap();
        let plan: Vec<String> = sqlx::query_scalar(
            "EXPLAIN DELETE FROM audit_conn_ref WHERE created_at < now() - interval '1 day'")
            .fetch_all(&db.pool).await.unwrap();
        let plan = plan.join("\n");
        assert!(plan.contains("audit_conn_ref_created_at"), "purge must use the created_at index:\n{plan}");
    }
}
