# Audit Export: Record Contract

The api-server sends each audit record as one OpenTelemetry log record. This page lists every
field. Write SIEM mappings against it. Design and limits: [design-audit-export.md](design-audit-export.md).

## Transport

- OTLP/HTTP, protobuf, gzip: `POST <endpoint>/v1/logs` with an `ExportLogsServiceRequest`.
  `<endpoint>` and the HTTP headers (for example `Authorization`) come from the Helm chart
  (`auditExport.endpoint`, `auditExport.headersSecret`, `auditExport.caSecret`).
- Each request has a 30 s timeout. The sender does not follow redirects.
- A 2xx reply accepts the batch. Any other reply, or no reply, is retried with backoff from 1 s
  to 5 min; the export position does not move.
- Metadata records are delivered at least once: the same `rustdesk.audit.guid` can arrive twice
  (after a crash of the sending replica, or after "Export from…"). Deduplicate on it.
- Content records (`rustdesk.audit.clipboard.content`) are best effort and never re-sent.

## Versions

| Item | Value |
|---|---|
| OTLP `schema_url` (resource and scope) | `https://opentelemetry.io/schemas/1.27.0` |
| OCSF version in bodies (`metadata.version`) | `1.3.0` |
| Instrumentation scope | name `rustdesk-api.audit`, version = api-server version |

## Resource

| Attribute | Value |
|---|---|
| `service.name` | `rustdesk-api` |
| `service.version` | the api-server version |
| `service.instance.id` | the pod name (`POD_NAME`), or the host name |

## Every record

| Field | Value |
|---|---|
| `event_name` | per kind, below |
| `time_unix_nano` | when the record was written (`created_at`) |
| `observed_time_unix_nano` | when it was sent |
| `severity_number` / `severity_text` | 9 / `INFO` |
| attribute `rustdesk.audit.guid` | the record's guid (UUID text); stable across re-sends |
| attribute `rustdesk.ocsf.class_uid` | the OCSF class of the body (int); absent for our own maps |

Attributes with no value are left out. Clipboard text is never in an attribute.

## Kinds

| `event_name` | Source | OCSF class (body) |
|---|---|---|
| `rustdesk.audit.conn` | connection events | 4001 Network Activity |
| `rustdesk.audit.file` | file transfers | 4010 Network File Activity |
| `rustdesk.audit.login` | OIDC logins | 3002 Authentication |
| `rustdesk.audit.alarm` | security alarms | 2004 Detection Finding |
| `rustdesk.audit.console` | console actions | 3004 Entity Management; role changes: own map |
| `rustdesk.audit.clipboard` | clipboard transfers | own map |
| `rustdesk.audit.clipboard.content` | clipboard text (optional) | own map |
| `rustdesk.audit.test` | "Send test record" | body is the string `test from rustdesk-api` |

Every OCSF body has `class_uid`, `category_uid`, `activity_id`, `activity_name`, `type_uid`
(`class_uid * 100 + activity_id`), `severity_id` 1, `time` (ms), and
`metadata` `{version: "1.3.0", uid: <guid>, product: {name: "rustdesk-api", vendor_name: "crabamole", version}}`.
Fields without an OCSF place are under `unmapped`.

### `rustdesk.audit.conn`

One record per connection event; group them by `rustdesk.conn.guid`.

| Attribute | Value |
|---|---|
| `rustdesk.conn.guid` | the connection's guid (the guid of its `open` event) |
| `rustdesk.conn.action` | `open`, `authorized`, `note`, `disconnect_request`, `close` |
| `rustdesk.device.id` | the controlled device's RustDesk ID |
| `rustdesk.peer.id` | the viewer's RustDesk ID (`authorized` only) |
| `user.name` | the viewer's account, when known |
| `client.address` | the viewer's IP address as the device saw it |
| `rustdesk.conn.type` | connection type (`authorized` only): 0 remote control, 1 file transfer, 2 port forward, 3 view camera, 4 terminal |

Body: `activity_id` 1 `Open` (`open`), 2 `Close` (`close`), 99 with `activity_name` = the action
(`authorized`, `note`, `disconnect_request`); `src_endpoint {uid: peer id, ip}`,
`dst_endpoint {uid: device id}`, `actor.user.name`; `unmapped {conn_guid, action, conn_type, note, info}`.
`info` of `open`: `id`, `uuid`, `conn_id`, `session_id`, `nonce`, `ip`; of `authorized`:
`session_id`, `peer_name`, `primary_auth`, `two_factor`, `peer_hostname`, `peer_os`,
`peer_login_ip`, `nonce`; of `close`: `reason` (`device`, `replaced`, `not_alive`, `migrated`).

### `rustdesk.audit.file`

Attributes: `rustdesk.device.id`, `rustdesk.peer.id`, `user.name`, `client.address`,
`rustdesk.file.direction` (0 device → viewer, 1 viewer → device).
Body: `activity_id` 2 `Download` (direction 0) or 1 `Upload` (direction 1);
`file {path, name, type_id: 1 file | 2 folder}`, `src_endpoint`, `dst_endpoint`, `actor.user.name`;
`unmapped {conn_id, direction}`.

### `rustdesk.audit.login`

Attributes: `rustdesk.device.id` (self-reported), `user.name`, `client.address`,
`rustdesk.login.outcome` (`ok`, `idp_denied`, `idp_error`, `inactive`, `refused`).
Body: `activity_id` 1 `Logon`; `status_id` 1 and `status` `Success` (outcome `ok`) or 2 and `Failure`;
`status_detail`; `user {name}`; `src_endpoint {ip, hostname, uid, os {name, type_id: 0}}`; `unmapped {outcome, client}`.

### `rustdesk.audit.alarm`

Attributes: `rustdesk.device.id`, `user.name`, `rustdesk.alarm.type` (audit-api-spec.md §6).
Body: `activity_id` 1 `Create`; `finding_info {uid, title, types}`;
`unmapped {alarm_type, device_id, user, conn_id, info}`.

### `rustdesk.audit.console`

Attributes: `user.name` (the operator; absent for the CLI), `rustdesk.console.iop`
(audit-api-spec.md §9.4).
Body: `activity_id` 1 `Create`, 3 `Update`, 4 `Delete` or 99 `Other` by `iop`; `actor.user.name`;
`entity {type: Group|User|Device|Address book|Policy|Audit, data: <info>}`; `unmapped {area, iop}`.
Role changes (`iop` 23 promote, 24 demote) have no OCSF 1.3 class: body
`{type: "role_change", action: "promote"|"demote", operator, info, time}` and no `rustdesk.ocsf.class_uid`.

### `rustdesk.audit.clipboard`

Attributes: `rustdesk.device.id`, `rustdesk.peer.id`, `user.name`, `client.address`,
`rustdesk.clipboard.direction` (1 viewer → device, 2 device → viewer), `rustdesk.clipboard.size`.
Body (own map): `{type, format, size, orig_size, truncated}`; `format` is `text`, `rtf` or `html`;
`orig_size` and `truncated` describe the policy cut of `type` 2.

### `rustdesk.audit.clipboard.content`

Sent only while "Clipboard content" is on. Same `rustdesk.audit.guid` and attributes as the
`rustdesk.audit.clipboard` record of the same transfer. Body: the clipboard map plus
`content` (the text, cut to the content cap at a character boundary; for `type` 1 in RTF or
HTML, the data in that format) and `content_truncated`. A metadata record without its content
record means the content was lost. The api-server never stores the text.

## Test record

`POST /api/audit/export/test` sends one `rustdesk.audit.test` record and waits for the reply.
The request can take up to 30 s (the sender timeout).
