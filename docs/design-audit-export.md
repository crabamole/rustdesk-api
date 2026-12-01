# Design: Audit Log Export (OTLP) with Optional Clipboard Content

**Status: implemented in rustdesk-api (not released); clipboard content needs the next client release.**

## Goal

The api-server sends audit records to the customer's SIEM as they happen, through the
OpenTelemetry protocol (OTLP). Any SIEM that takes OTLP through an OpenTelemetry Collector can
receive them (Splunk through the Collector's HEC exporter, Elastic, Microsoft Sentinel, Grafana
Loki, and others). Every kind of audit record goes out. A SIEM or an OpenTelemetry Collector can
filter records it does not want.

Optionally, the text of clipboard transfers goes out too, in both directions. The api-server never
stores that text. It passes the text through to the export and forgets it.

## Today

- Audit records are stored in six tables: `audit_conn`, `audit_file`, `audit_login`,
  `audit_alarm`, `audit_console`, `audit_clipboard` (`docs/audit-api-spec.md`).
- `audit_conn` holds one row per connection, changed after insert: `authorized` sets type, peer
  and authentication; the viewer's note, an administrator's disconnect request and `close` set
  more columns. The other five tables are insert-only. The wire protocol (`docs/audit-api-spec.md`
  §3) defines only the three POSTs, not how they are stored.
- `created_at` is `timestamptz`, set at transaction start (`DEFAULT current_timestamp`).
- The clipboard records hold sizes only (`type` 1 viewer → device, `type` 2 device → viewer).
- The `settings (key, value)` table holds the retention policy and the last purge.
- The retention purge runs on one replica, chosen with `pg_try_advisory_lock`.
- The heartbeat reply already carries a server value that devices apply (`admission`).

## Design

### Connection events (append-only)

Every audit table becomes insert-only, so that one export method serves all kinds and a written
audit row never changes.

- A new table `audit_conn_event (guid, conn_guid, action, created_at, …)` gets one row per
  event: `open` (the `new` POST), `authorized`, `note`, `disconnect_request`, `close` (the `close`
  POST, or the server closing a connection that is no longer alive). Each row holds only the
  fields of its event. `conn_guid` is the connection's guid; the first event (`open`) has
  `guid` = `conn_guid`.
- The connection state that the console and the lookups need (type, peer, user, note, start,
  end, disconnect requested) is read from the events, with no second write: queries start from
  the `open` events (indexed by time, so paging stays cheap) and join the other events of each
  connection through an index on `(conn_guid, action, created_at)`. A later `note` replaces an
  earlier one, as today.
- The console list, the end-of-session note, the active-connection lookup, the disconnect
  request and the stale close behave as today.
- Migration: each existing `audit_conn` row becomes an `open` event (with its guid and
  `created_at`), an `authorized` event if it has a type or a controller id (`local`), a `note`
  event if it has a note, a `disconnect_request` event if it has `disconnect_at`, and a `close`
  event at `end_time` if it has one. Then `audit_conn` is dropped.
- The retention purge deletes a connection's events together, by the time of its `open` event.

### Transport

- OTLP/HTTP with protobuf: `POST <endpoint>/v1/logs`, body `ExportLogsServiceRequest`, gzip.
- The message types come from the `opentelemetry-proto` crate. The sender is our own code on the
  existing `reqwest` 0.12. We do not use the OpenTelemetry SDK, because its batch processor drops
  records without telling the caller, and it gives no result per batch.
- The api-server pushes. It opens no port, and nothing scrapes it.

### Record format

Each audit row is one `LogRecord`.

- `event_name`: a fixed name per kind (catalogue below).
- `time_unix_nano`: the row's `created_at`. `severity_number`: 9 (INFO).
- Resource: `service.name` = `rustdesk-api`, `service.version`, `service.instance.id` (pod name,
  from `POD_NAME`, which the chart sets through the Downward API; the host name when unset).
- Attributes: few and flat, because some receivers index every attribute.
  - Semantic-convention names where they exist: `client.address`, `user.name`.
  - `rustdesk.*` for the rest: `rustdesk.audit.guid`, `rustdesk.conn.guid` (connection events,
    so a SIEM groups the events of one connection), `rustdesk.device.id`,
    `rustdesk.peer.id`, `rustdesk.ocsf.class_uid` (routing hint), and kind-specific fields such
    as `rustdesk.clipboard.direction` and `rustdesk.clipboard.size`.
  - Never clipboard content.
- Body: a map. For a kind with an OCSF 1.3 class, the map has that class's shape
  (`class_uid`, `activity_id`, `metadata.version` = `1.3.0`, …). OCSF 1.3 is the version that
  current OCSF consumers accept. Clipboard and role changes have OCSF classes only from 1.9, so
  their body is our own documented map until consumers accept 1.9.
- The OTLP `schema_url` names the semantic-conventions version used.

### Event catalogue

| Kind (table) | `event_name` | Body |
|---|---|---|
| Connection (`audit_conn_event`) | `rustdesk.audit.conn` | OCSF 4001 Network Activity: `open` 1 Open, `close` 2 Close; `authorized`, `note`, `disconnect_request` 99 Other with `activity_name` |
| File (`audit_file`) | `rustdesk.audit.file` | OCSF 4010 Network File Activity |
| Login (`audit_login`) | `rustdesk.audit.login` | OCSF 3002 Authentication |
| Alarm (`audit_alarm`) | `rustdesk.audit.alarm` | OCSF 2004 Detection Finding |
| Console (`audit_console`) | `rustdesk.audit.console` | OCSF 3004 Entity Management; role changes: our own map |
| Clipboard (`audit_clipboard`) | `rustdesk.audit.clipboard` | our own map: `type`, `format`, `size`, `orig_size`, `truncated` |
| Clipboard content | `rustdesk.audit.clipboard.content` | the clipboard map, plus `content`, `content_truncated` |
| Test | `rustdesk.audit.test` | the string `test from rustdesk-api` |

`docs/audit-export.md` lists every attribute and body field per kind, and the versions. It is
the contract that SIEM mappings are written against.

### Clipboard content

- With content on, one clipboard transfer gives two records with the same
  `rustdesk.audit.guid`:
  - `rustdesk.audit.clipboard`: metadata, from the database (guaranteed, below).
  - `rustdesk.audit.clipboard.content`: the same metadata attributes plus the text in the body
    (best effort). It answers "who copied what, where, when" alone; no join is needed.
- A metadata record without its content record means the content was lost.
- The text is only in the body, never in an attribute.
- The device adds `content` (the text that was transferred; the device policy
  `clipboard-text-max-size` limits the transfer) and `content_truncated` to its clipboard audit
  call, for `type` 1 and `type` 2. The clipboard is plain text, so `format` is `text`; from older
  devices, `type` 1 can be RTF or HTML data, and `format` says which. The device cuts the text at a character boundary so that
  the JSON-encoded call fits the SIEM payload limit (the heartbeat's `max`), and then sets
  `content_truncated`. The limit is at most 2 MiB, so the call always fits the api-server. The device never drops content.
- When the content record is still larger than the SIEM payload limit (for example, the limit got smaller after the last heartbeat), the api-server cuts its text at a character boundary so that the record fits; `content_truncated` is then true.
- The api-server stores the metadata row as today and never the text. It puts the content record
  in a memory queue of at most 16 MiB in the replica that received the call, and that replica
  sends it at once. When the queue is full, or after 3 failed tries, the record is dropped and
  the api-server logs one line with the guid (never the text). Older devices can send
  `content_dropped` (content left out); the api-server logs one line with the guid.
- Content is never sent later: it was never stored. Content written while the export is stopped,
  or before content was turned on, never goes out.

### Delivery of metadata

- One replica sends, chosen with `pg_try_advisory_lock`. The exporter holds the lock on its own
  database connection for as long as it sends (the retention purge takes its lock per run). When
  that replica stops, its connection closes, the lock frees, and another replica takes over at the
  stored position.
- Each table has a position: a time and a guid. The exporter reads
  `WHERE (created_at, guid) > ($t, $guid) AND created_at < $limit ORDER BY created_at, guid`,
  for every kind, in batches of up to 500 records or the payload limit (below). Each table gets an index
  on `(created_at, guid)`.
- `$limit` keeps a late commit from being passed. `created_at` is the transaction start, and a row
  is visible only after its commit, so a row with an earlier `created_at` can appear after the
  position has moved past it. Every row that is not yet committed has a `created_at` at or after
  the start of its own open transaction, so the exporter reads only rows before
  `min(now(), oldest xact_start)` of the api-server's open transactions in `pg_stat_activity`
  (`application_name = 'rustdesk-api'`, which the pool sets; `state <> 'idle'`; not its own
  session). Backups and manual sessions do not hold the export back. Measured: 0.14 ms.
- After an HTTP 2xx, the position moves in memory. It is written to `settings` every 60 seconds
  while it moves, and on Stop and on a clean shutdown. After a crash the next exporter re-sends
  up to 60 seconds of records with the same guids (at-least-once delivery).
- On an error the exporter retries with backoff from 1 s to 5 min. The position does not move,
  so nothing is lost. The console shows the error.
- A record larger than the payload limit goes alone in its own request. If the receiver refuses
  it, the normal retry applies and the console shows the failure.
- While the export is started and an endpoint is configured, the retention purge never deletes
  rows at or after a table's export position, so rows are not lost while the export is Failing. A connection is deleted
  only when all its events are before the position. The console shows that the
  purge is held, and since when.

### Settings

**Chart** (only what the console must not change):

```yaml
auditExport:
  endpoint: https://otel-collector.example:4318   # base URL; records go to <endpoint>/v1/logs
  headersSecret: ""        # Secret whose keys become HTTP headers (for example Authorization)
  caSecret: ""             # optional CA bundle, client certificate and key (mTLS)
```

Without `endpoint`, the export is off, the console shows "not configured", and devices never send
content. An export started before the endpoint was removed holds nothing; the console still shows
Stop for it. The destination is in the chart so that a console administrator cannot redirect audit
data, and because it goes with the Secret. The chart also sets `POD_NAME` (Downward API).

**Console** (Audit settings → Audit export; administrators only):

```
Endpoint   https://otel-collector.example:4318 (from the chart)   [ Send test record ]
           Last test: 2026-12-01 10:02 — OK (HTTP 200, 120 ms)
           [ ] Clipboard content   SIEM payload limit [ 1024 ] KiB     [ Save settings ]
State      Sending — position 2026-12-01 10:05, 3 s behind   [ Stop export ] [ Export from… ]
```

- "Save settings" stores Clipboard content and the payload limit. It never starts or stops sending.
- SIEM payload limit: the largest OTLP request the api-server sends, 16 to 2048 KiB, default 1024.
  It applies to every record kind and is measured before gzip.
- "Start export…" (when stopped) opens a dialog:
  - "Continue from <position>" (default when an earlier position exists): no gap.
  - "From now" (default on the first start): skips rows written while stopped.
  - "From <date and time>": history or a re-send.
- "Export from…" (when sending) moves the position to a chosen time.
- The dialogs say that a time before the current position re-sends records (same guids), and
  that content is never re-sent.
- The State row shows Stopped, Sending (position and lag), or Failing (since when, last error).
- "Send test record" sends one `rustdesk.audit.test` record, also while stopped, and shows the
  HTTP status and time, or the error.
- Each Save, Start, Stop, Export from and test goes to the console audit log, with old and new
  values.

**Storage** (`settings` table):

| key | value |
|---|---|
| `audit_export` | content on/off, payload limit, state |
| `audit_export_position` | one position per table under `kinds`: `{"kinds":{"conn":{"t":"…","guid":"…"},…},…}`, plus the run state every replica shows: `epoch`, `through`, `failing_since`, `last_error` |
| `audit_export_last_test` | time and result of the last test |

**Device:** the heartbeat reply gets a field `audit_content`, for example
`{"on":true,"max":1048576}`. `max` is the SIEM payload limit in bytes. The device and the
api-server also have a fixed 2 MiB limit per request. A missing field means off. The api-server sends "on" only while an
endpoint is configured, the export is started and content is on. Each replica keeps this value in
memory and reads it again from `settings` every 30 seconds, so a heartbeat does not read the
database for it; a change reaches devices within 30 seconds plus one heartbeat. Content that
arrives in that time is checked against `settings` on each call and ignored once content is off
or the export is stopped (also when `settings` cannot be read).

**Dependencies** (api-server): `opentelemetry-proto` (message types), `prost` (encoding), `flate2`
(gzip).

## API

Administrators only:

- `GET /api/audit/export`: settings, state, position, lag, last error, last test.
- `PUT /api/audit/export/settings`: `content` and `payload_kib`.
- `POST /api/audit/export/start`: `{"from":"continue"|"now"|"<RFC 3339 time>"}`. While
  sending, a time moves the position ("Export from…").
- `POST /api/audit/export/stop`.
- `POST /api/audit/export/test`.

## Errors

- Endpoint unreachable, TLS error, or a non-2xx reply: retry with backoff; State shows Failing.
- Any non-2xx reply, also HTTP 400, is retried: metadata delivery is at least once, so the
  exporter never skips a batch on its own. A batch the receiver keeps refusing holds the export
  in Failing; the server log names the guids of that batch. An administrator fixes the receiver,
  or moves the position past the batch with "Export from" (a deliberate skip, in the console
  audit log).
- Content records are the exception: best effort, dropped after 3 failed tries (above).
- The api-server restarts: the exporter starts again from the stored position if the state is
  Sending.

## Limits

- Content is best effort: it is lost when the queue is full, the endpoint is down, or the pod
  stops before sending. The metadata record still arrives.
- Delivery of metadata is at least once: duplicates after a crash, after "Export from", after a clean shutdown during a slow send (beyond the 5 s shutdown wait, so no checkpoint is written), or after a replica that lost its lock writes an older position; in each case the next exporter re-sends from the stored position, with no loss.
- An api-server transaction that stays open holds the export back; the State row shows the lag.
- A replica that dies without closing its connection holds the export for about one minute
  (server-side keepalive), then another replica takes over.
- While the export is Failing, the retention purge is held, so the audit tables grow.
- The OCSF bodies follow 1.3; clipboard and role changes use our own map.
- No SIEM maps these records into its own security model by itself; the customer writes a small
  mapping against `docs/audit-export.md`.
- Older devices send no content.
- RTF or HTML clipboard data that is not UTF-8 is sent with replacement characters (U+FFFD), and
  `content_truncated` can then be true although the raw data was not cut.

## Version Pairing

The next rustdesk-api release (export, console, heartbeat field). Content also needs the next
client release on devices. Metadata export works with any client.

## Tests

- Unit: one row of each kind to a `LogRecord`; position ordering (time plus guid); the content
  queue drops at its limit; the device cuts content at a character boundary.
- Connection events: the console list, notes, the active lookup, disconnect and stale close give
  the same results as before; the migration turns existing rows into events; no `UPDATE` on any
  audit table remains.
- Commit limit: a row inserted in a transaction that is still open is not sent, and no later
  row is sent before it; after its commit both go, in order, and none is skipped.
- Purge: rows at or after the export position stay while the export is started.
- Integration (`make test`): a fake OTLP receiver checks start, stop, continue, "Export from";
  re-send after a forced restart; a 401 shown in the state; content only while on, and never in
  the database.
- E2E: an OpenTelemetry Collector with a file exporter in the test deployment. A connection and a
  clipboard record with content on (sent by a simulated device; the native paste is in the
  native matrix) appear in its output with the right attributes; the text is
  not in PostgreSQL.
