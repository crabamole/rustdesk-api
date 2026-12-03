-- All audit schema changes of api-server 3.10.0 in one migration, so that a failure leaves the
-- 3.9.0 schema as it was (each migration runs in its own transaction).
-- Writes from pods still on audit_conn wait until this commits, then fail, instead of being lost.
LOCK TABLE audit_conn IN SHARE ROW EXCLUSIVE MODE;

-- Text timestamps are a remainder of the SQLite schema (design-audit-retention.md §1).
-- The created_at indexes are rebuilt by the type change. audit_conn is not changed here:
-- its rows are copied below and the table is dropped.
ALTER TABLE audit_file ALTER COLUMN created_at DROP DEFAULT,
    ALTER COLUMN created_at TYPE timestamptz USING created_at::timestamptz,
    ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE audit_alarm ALTER COLUMN created_at DROP DEFAULT,
    ALTER COLUMN created_at TYPE timestamptz USING created_at::timestamptz,
    ALTER COLUMN created_at SET DEFAULT now();
ALTER TABLE audit_console ALTER COLUMN created_at DROP DEFAULT,
    ALTER COLUMN created_at TYPE timestamptz USING created_at::timestamptz,
    ALTER COLUMN created_at SET DEFAULT now();
-- Device → viewer clipboard text (rustdesk docs/design-clipboard-device-to-viewer.md): the size on
-- the device before its size limit, and whether the text was cut. Viewer → device rows keep NULL/false.
ALTER TABLE audit_clipboard ALTER COLUMN created_at DROP DEFAULT,
    ALTER COLUMN created_at TYPE timestamptz USING created_at::timestamptz,
    ALTER COLUMN created_at SET DEFAULT now(),
    ADD COLUMN orig_size bigint,
    ADD COLUMN truncated boolean NOT NULL DEFAULT false;

-- Connection records become append-only events (docs/design-audit-export.md): one row per event,
-- each with only the fields of its event. The view audit_conn_state rebuilds a connection from
-- its `open` event and the latest other events; nothing updates a written row.
CREATE TABLE audit_conn_event (
    guid bytea PRIMARY KEY NOT NULL,
    conn_guid bytea NOT NULL,
    action text NOT NULL CHECK (action IN ('open', 'authorized', 'note', 'disconnect_request', 'close')),
    created_at timestamptz NOT NULL DEFAULT now(),
    remote bytea,
    local bytea,
    type smallint,
    "user" bytea,
    note text,
    info text NOT NULL DEFAULT '{}'
);
CREATE INDEX index_audit_conn_event_open_created_at ON audit_conn_event (created_at) WHERE action = 'open';
CREATE INDEX index_audit_conn_event_open_remote ON audit_conn_event (remote) WHERE action = 'open';
CREATE INDEX index_audit_conn_event_open_user ON audit_conn_event ("user") WHERE action = 'open';
CREATE INDEX index_audit_conn_event_conn ON audit_conn_event (conn_guid, action, created_at);
-- A retried record adds no second event; a connection closes once and is asked to disconnect once.
CREATE UNIQUE INDEX audit_conn_event_nonce ON audit_conn_event (action, (info::jsonb->>'nonce'))
    WHERE info::jsonb->>'nonce' <> '';
CREATE UNIQUE INDEX audit_conn_event_one_close ON audit_conn_event (conn_guid) WHERE action = 'close';
CREATE UNIQUE INDEX audit_conn_event_one_disconnect ON audit_conn_event (conn_guid) WHERE action = 'disconnect_request';

CREATE VIEW audit_conn_state AS
SELECT o.guid, o.remote, o.created_at, o."user", a.type, a.local,
       o.info::jsonb || COALESCE(a.info::jsonb, '{}'::jsonb) AS info,
       COALESCE(n.note, o.note) AS note,
       c.created_at AS end_time,
       d.created_at AS disconnect_at
FROM audit_conn_event o
LEFT JOIN LATERAL (SELECT e.type, e.local, e.info FROM audit_conn_event e
    WHERE e.conn_guid = o.guid AND e.action = 'authorized' ORDER BY e.created_at DESC, e.guid DESC LIMIT 1) a ON true
LEFT JOIN LATERAL (SELECT e.note FROM audit_conn_event e
    WHERE e.conn_guid = o.guid AND e.action = 'note' ORDER BY e.created_at DESC, e.guid DESC LIMIT 1) n ON true
LEFT JOIN LATERAL (SELECT e.created_at FROM audit_conn_event e
    WHERE e.conn_guid = o.guid AND e.action = 'close' LIMIT 1) c ON true
LEFT JOIN LATERAL (SELECT e.created_at FROM audit_conn_event e
    WHERE e.conn_guid = o.guid AND e.action = 'disconnect_request' LIMIT 1) d ON true
WHERE o.action = 'open';

-- Existing rows: `open` keeps the guid and the fields `new` wrote; `authorized` gets what that
-- record merged into `info`. Times the old table did not keep (authorized, note) take created_at.
INSERT INTO audit_conn_event (guid, conn_guid, action, created_at, remote, "user", info)
SELECT guid, guid, 'open', created_at::timestamptz, remote, "user",
       (info::jsonb - ARRAY['peer_name', 'primary_auth', 'two_factor', 'peer_hostname', 'peer_os', 'peer_login_ip'])::text
FROM audit_conn;
INSERT INTO audit_conn_event (guid, conn_guid, action, created_at, type, local, info)
SELECT uuid_send(gen_random_uuid()), guid, 'authorized', created_at::timestamptz, type, local,
       (info::jsonb - ARRAY['id', 'uuid', 'conn_id', 'nonce', 'ip'])::text
FROM audit_conn WHERE type IS NOT NULL OR local IS NOT NULL;
INSERT INTO audit_conn_event (guid, conn_guid, action, created_at, note)
SELECT uuid_send(gen_random_uuid()), guid, 'note', created_at::timestamptz, note FROM audit_conn WHERE note IS NOT NULL;
INSERT INTO audit_conn_event (guid, conn_guid, action, created_at)
SELECT uuid_send(gen_random_uuid()), guid, 'disconnect_request', disconnect_at FROM audit_conn WHERE disconnect_at IS NOT NULL;
INSERT INTO audit_conn_event (guid, conn_guid, action, created_at, info)
SELECT uuid_send(gen_random_uuid()), guid, 'close', end_time::timestamptz, '{"reason":"migrated"}'
FROM audit_conn WHERE end_time IS NOT NULL;

DROP TABLE audit_conn;

-- The audit export reads each table in (created_at, guid) order after a stored position
-- (docs/design-audit-export.md).
CREATE INDEX index_audit_conn_event_created_guid ON audit_conn_event (created_at, guid);
CREATE INDEX index_audit_file_created_guid ON audit_file (created_at, guid);
CREATE INDEX index_audit_login_created_guid ON audit_login (created_at, guid);
CREATE INDEX index_audit_alarm_created_guid ON audit_alarm (created_at, guid);
CREATE INDEX index_audit_console_created_guid ON audit_console (created_at, guid);
CREATE INDEX index_audit_clipboard_created_guid ON audit_clipboard (created_at, guid);
