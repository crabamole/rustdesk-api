# Audit Export: Record Contract

The api-server sends each audit record as one OpenTelemetry log record. This page lists every
field. Write SIEM mappings against it. Design and limits: [design-audit-export.md](design-audit-export.md).

## Transport

- OTLP/HTTP, protobuf, gzip: `POST <endpoint>/v1/logs` with an `ExportLogsServiceRequest`.
  `<endpoint>` and the HTTP headers (for example `Authorization`) come from the Helm chart
  (`auditExport.endpoint`, `auditExport.headersSecret`, `auditExport.caSecret`).
- Each request is at most the SIEM payload limit (console Audit settings → Audit export, 16–2048 KiB, default 1024), measured before gzip. A single record larger than the limit is sent alone.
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
| `service.instance.id` | `POD_NAME`, then `HOSTNAME`, then `/etc/hostname`, then `unknown` |

## Every record

| Field | Value |
|---|---|
| `event_name` | per kind, below |
| `time_unix_nano` | when the record was written (`created_at`) |
| `observed_time_unix_nano` | when the batch was built |
| `severity_number` / `severity_text` | 9 / `INFO` |
| attribute `rustdesk.audit.guid` | the record's guid: UUID text for a 16-byte guid, lowercase hex otherwise; stable across re-sends. `rustdesk.conn.guid` follows the same rule |
| attribute `rustdesk.ocsf.class_uid` | the OCSF class of the body (int); absent for our own maps |

Attributes with no value are left out. Keys with a null value are also left out of bodies, at any depth. Clipboard text is never in an attribute.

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

| Kind | `class_uid` | `category_uid` |
|---|---|---|
| conn | 4001 | 4 |
| file | 4010 | 4 |
| login | 3002 | 3 |
| alarm | 2004 | 2 |
| console | 3004 | 3 |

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
`info` of `open`: `id`, `conn_id`, `session_id`, `nonce`, `ip` (a fallback row, created at `authorized`, has only `id`, `conn_id`, `nonce`); of `authorized`:
`session_id`, `peer_name`, `primary_auth`, `two_factor`, `peer_hostname`, `peer_os`,
`peer_login_ip` (`peer_hostname`, `peer_os` and `peer_login_ip` exist only when known), `nonce`; of `close`: `reason` (`device`, `replaced`, `not_alive`, `migrated`).

### `rustdesk.audit.file`

Attributes: `rustdesk.device.id`, `rustdesk.peer.id`, `user.name`, `client.address`,
`rustdesk.file.direction` (0 device → viewer, 1 viewer → device).
Body: `activity_id` 2 `Download` (direction 0) or 1 `Upload` (direction 1);
`file {path, name, type_id: 1 file | 2 folder}`, `src_endpoint`, `dst_endpoint`, `actor.user.name`;
`unmapped {conn_id, conn_guid, direction}`; `conn_guid` is the connection the record belongs to (docs/design-console-activity.md), or null.

### `rustdesk.audit.login`

Attributes: `rustdesk.device.id` (self-reported), `user.name`, `client.address`,
`rustdesk.login.outcome` (`ok`, `idp_denied`, `idp_error`, `inactive`, `refused`).
Body: `activity_id` 1 `Logon`; `status_id` 1 and `status` `Success` (outcome `ok`) or 2 and `Failure`;
`status_detail`; `user {name}`; `src_endpoint {ip, hostname, uid, os {name, type_id: 0}}`; `unmapped {outcome, client}`.

### `rustdesk.audit.alarm`

Attributes: `rustdesk.device.id`, `user.name`, `rustdesk.alarm.type` (audit-api-spec.md §6).
Body: `activity_id` 1 `Create`; `finding_info {uid, title, types}`;
`unmapped {alarm_type, device_id, user, conn_id, conn_guid, info}`; `unmapped.conn_guid` is the connection the record belongs to (docs/design-console-activity.md), or null.
`finding_info.title` and `finding_info.types[0]` carry the label below. `finding_info.uid` is the guid.

| Alarm type | Label |
|---|---|
| 0 | Access outside the IP whitelist |
| 1 | Over 30 consecutive access attempts |
| 2 | Multiple access attempts within one minute |
| 3 | Over 30 consecutive login attempts |
| 4 | Multiple login attempts within one minute |
| 5 | Multiple login attempts within one hour |
| 6 | Too many attempts from an IPv6 prefix |
| 7 | Terminal login backoff |
| 8 | Terminal login busy |
| 9 | Session scope violation |
| 10 | Access outside the ID whitelist |
| other `n` | `Alarm n` |

### `rustdesk.audit.console`

Attributes: `user.name` (the operator; absent for the CLI), `rustdesk.console.iop`
(audit-api-spec.md §9.4).
Body: `activity_id` 1 `Create`, 3 `Update`, 4 `Delete` or 99 `Other` by `iop`; `actor.user.name`;
`entity {type: Group|User|Device|Address book|Policy|Audit|Other, data: <info>}`; `unmapped {area, iop}`.

| `activity_id` | `activity_name` | `iop` (label) |
|---|---|---|
| 1 | Create | 1 Add Group, 2 Add User, 15 Add Address Book, 20 Add AB Permission |
| 4 | Delete | 4 Delete Groups, 13 Delete User, 16 Delete Address Book, 21 Delete AB Permission |
| 3 | Update | 6 Enable Users, 7 Disable Users, 10 Update Group, 11 Update User, 17 Change Address Book Name, 25 Update Policy, 27 Reset Device Key, 28 Device Key Changed, 29 Admit Device, 30 Reject Device, 31 Set Device Pending, 32 Update Audit Retention, 33 Update Audit Export |
| 99 | Other | 0 User Login, 3 Add Device, 5 Disconnect Device, 8 Enable Devices, 9 Disable Devices, 12 Update Device, 14 Delete Device, 18 Delete Devices in AB Recycle Bin, 19 Empty AB Recycle Bin, 22 Update AB Permission, 26 Re-push Policy, 34 Start Audit Export, 35 Stop Audit Export, 36 Move Audit Export Position, 37 Send Audit Export Test |

Role changes (`iop` 23 promote, 24 demote) have no OCSF 1.3 class: body
`{type: "role_change", action: "promote"|"demote", operator, info, time}` and no `rustdesk.ocsf.class_uid`.

### `rustdesk.audit.clipboard`

Attributes: `rustdesk.device.id`, `rustdesk.peer.id`, `user.name`, `client.address`,
`rustdesk.clipboard.direction` (1 viewer → device, 2 device → viewer), `rustdesk.clipboard.size`.
Body (own map): `{type, format, size, orig_size, truncated, conn_guid}`; `conn_guid` is the connection the record belongs to (docs/design-console-activity.md), or null; `format` is `text` (`rtf` or `html` appear only from older devices);
`type` equals `rustdesk.clipboard.direction`. `orig_size` and `truncated` describe the device policy cut (`clipboard-text-max-size`), for both types; older devices send them for `type` 2 only. An absent `truncated` means false.

### `rustdesk.audit.clipboard.content`

Sent only while "Clipboard content" is on. Same `rustdesk.audit.guid` and attributes as the
`rustdesk.audit.clipboard` record of the same transfer. Body: the clipboard map plus
`content` (the transferred text; the device cuts it so that its audit call fits the payload limit, and the api-server cuts a content record that is still larger than the limit; for `type` 1 from older devices in RTF or
HTML, the data in that format) and `content_truncated` (true when either cut it). A metadata record without its content
record means the content was lost. The api-server never stores the text.

## Test record

`POST /api/audit/export/test` sends one `rustdesk.audit.test` record. It uses the send time and carries only `rustdesk.audit.guid` (a random UUID). The request waits for the reply.
The request can take up to 30 s (the sender timeout).
