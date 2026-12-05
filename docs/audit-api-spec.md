# Audit Logging API Specification

Contract an API server must implement so that **unmodified upstream RustDesk
clients** produce complete audit logs, plus the admin read API used by
RustDesk Pro tooling.

Implementation status of this repo: §14.

**Sources**

| Source | Used for | Reference |
|---|---|---|
| Upstream client `rustdesk/rustdesk` | Ground truth for every client → server call | master @ `58ff78a82`, hbb_common @ `229b9045` |
| Upstream PR #15759 (`7eb915011`) "Audit retry nonce" | Response / retry / nonce contract | commit message |
| Upstream PR #15407 (`989bf80fe`) "controller user attribution" | `conn_audit_ref` flow | commit message |
| `res/audits.py` (upstream) | Admin read API (`/api/audits/*`) | official Pro API script |
| RustDesk Pro docs — [Audit Logs](https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/audit-logs/), [Console](https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/console/), [Admin Role](https://rustdesk.com/docs/en/self-host/rustdesk-server-pro/admin-role/) | Event catalogue, UI columns, retention, permissions | doc.rustdesk.com @ `6fb9f56` |

RustDesk Pro publishes **no OpenAPI / REST reference**. Client-facing endpoints
(§2–§8, §10–§11) are derived from client code only; the admin read API (§9) from
`audits.py` only.

Marking: **[C]** verified in upstream client code, **[PR]** stated in an
upstream PR message, **[D]** documented in Pro docs, **[S]** from `audits.py`,
**[I]** inference — not verifiable without Pro server source.

---

## 1. Overview

```
 controlling client                hbbs                     controlled client            api-server
 ──────────────────                ────                     ─────────────────            ──────────
 PunchHoleRequest{token} ───────▶  resolve token → user
                                   PunchHole/RequestRelay/
                                   FetchLocalAddr
                                   {controlled_context:
                                    conn_audit_ref} ──────▶
                                                            on_open
                                                            POST /api/audit/conn {action:new, conn_audit_ref} ──▶
                                                            login ok
                                                            POST /api/audit/conn {peer,type,...}              ──▶
 GET /api/audit/conn/active ─────────────────────────────────────────────────────────────────────────────────▶
     ◀──────────────────────────────────────────────────────────────────────────────────── "guid"
                                                            file / clipboard files
                                                            POST /api/audit/file                               ──▶
                                                            security events
                                                            POST /api/audit/alarm                              ──▶
 POST /api/audit/conn {id,session_id,note}  (menu note) ─────────────────────────────────────────────────────▶
                                                            loop exit
                                                            POST /api/audit/conn {action:close}                ──▶
 PUT  /api/audit {guid,note}  (end-of-session note) ─────────────────────────────────────────────────────────▶
```

| # | Endpoint | Sender | Auth header | Purpose |
|---|---|---|---|---|
| §3 | `POST /api/audit/conn` | controlled (Rust) | none | connection lifecycle: new / authorized / close |
| §4 | `POST /api/audit/conn` (note body) | controlling (Rust) | none | note typed during session |
| §5 | `POST /api/audit/file` | controlled (Rust) | none | file transfer & clipboard-file events |
| §6 | `POST /api/audit/alarm` | controlled (Rust) | none | security alarms |
| §7 | `GET /api/audit/conn/active` | controlling (Flutter) | Bearer | fetch conn log GUID for end-of-session note |
| §8 | `PUT /api/audit` | controlling (Flutter) | Bearer | end-of-session note by GUID |
| §9 | `GET /api/audits/{conn,file,alarm,console}` | admin tooling / console | Bearer | query logs |
| §10 | `POST /api/heartbeat` (existing) | controlled | none | web-console disconnect by `conn_id` |
| §11 | hbbs `ControlledContext` | hbbs | — | controller-user attribution |

---

## 2. Common transport contract

### 2.1 Base URL and when audit is off [C]

`get_audit_server(api, custom, typ)` → `"{api_server}/api/audit/{typ}"` (`src/common.rs`).
Audit is **disabled client-side** (no request sent) when:

- API server resolves empty: `register-device=N` builtin option, or neither
  `api-server` nor `custom-rendezvous-server` set. Fallback when only the
  rendezvous server is set: `http://<rendezvous-host>:21114`.
- API server host is `rustdesk.com` or `*.rustdesk.com`.
- Controlling side only: user is not logged in (empty `access_token`).

### 2.2 Request format [C]

- `Content-Type: application/json`, UTF-8 JSON body.
- Rust-side audit POSTs (§3–§6) send **no `Authorization` header**. The
  controlled device is generally not logged in. Our builds sign them with the
  device key instead (`X-Device-Signature`, see §12.1); stock clients do not.
- Flutter calls (§7, §8) send `Authorization: Bearer <access_token>`.
- Transport: 12 s timeout per attempt; TLS retry variants; on transport error
  or 5xx a single fallback via the hbbs raw-TCP proxy. With
  `USE_RAW_TCP_FOR_API=Y` and WebSocket off the TCP proxy is used directly.
  The server may therefore see the same request via a reverse proxy **and**
  via hbbs's TCP proxy.

### 2.3 Response contract for §3, §5, §6 [C][PR]

Implemented in `Connection::post_audit_async`. **Success is a 2xx with an
empty (or whitespace-only) body.**

| Server response | Client behaviour |
|---|---|
| 2xx, empty body | stored — done |
| 2xx, `{"error": "<non-empty>"}` | retry |
| 2xx, any other non-empty body | retry ("unexpected response body") |
| 5xx, 408, 429 | retry |
| other 4xx | drop immediately, error logged |
| transport error | retry |

Retry schedule: max 3 attempts, backoff 10 s then 30 s, no attempt started
after 120 s; last attempt lands by ≈204 s.

### 2.4 Nonce deduplication [C][PR]

Every §3/§5/§6 record carries `nonce` (UUIDv4, unique per record, stable
across that record's retries). The server must:

1. Remember each nonce for **≥ 5 minutes** (client bounds its retry window
   to fit inside 300 s).
2. Answer a duplicate nonce as **already stored** (2xx, empty body).
3. Answer a **concurrent** duplicate (first attempt still being written) as
   stored, not as an error [PR].
4. **Release the nonce if the write fails**, and answer `{"error": ...}` (or
   5xx) so the retry stores the record.

Records from older clients may carry an empty or missing `nonce`; they must be
stored without dedup. Note body (§4) has no nonce.

### 2.5 Ordering [C]

- Conn records (§3) for one connection are sent **sequentially** through a
  per-connection queue; each waits for the previous one's retries. Order
  `new` → `authorized` → `close` is guaranteed per connection, but a slow
  server response delays later records.
- File (§5) and alarm (§6) posts are fire-and-forget tasks, **not** ordered
  relative to conn records. A file or alarm record may arrive before the
  `authorized` conn record.

### 2.6 Common identity fields [C]

| Field | Type | Meaning |
|---|---|---|
| `id` | string | controlled device's RustDesk ID |
| `uuid` | string | base64 of controlled device hardware UUID (same as heartbeat/sysinfo) |
| `conn_id` | integer (i32) | per-process connection counter on the controlled device. Unique only within one process lifetime **[I]**; same value as heartbeat `conns` |
| `session_id` | integer (**u64**) | controller's random session id; full 64-bit range. Must be parsed as unsigned 64-bit, never float/i64 |
| `nonce` | string | see §2.4 |

**Connection key.** `(id, uuid, conn_id)` identifies one connection across
its `new` / `authorized` / `close` / file / alarm records **[I]** (the only
fields present on all of them). A controlled-process restart resets
`conn_id`, so a server should prefer the most recent not-closed row for the
key.

---

## 3. `POST /api/audit/conn` — connection lifecycle

Sent by the controlled device. Three record kinds, distinguished by body shape.

### 3.1 `new` — connection opened (before login) [C]

Trigger: `on_open`, after IP-whitelist and "only-conn-window-open" checks pass.
Rejected connections send no `new` (IP whitelist rejection sends alarm 0).

```json
{
  "action": "new",
  "ip": "203.0.113.5",
  "conn_audit_ref": "<opaque, optional>",
  "id": "123456789", "uuid": "<b64>", "conn_id": 17,
  "session_id": 0,
  "nonce": "<uuidv4>"
}
```

- `ip`: controller's IP as seen by the controlled device (IPv4-mapped IPv6
  normalised to IPv4). Relay connections report the relay's view **[I]**.
- `session_id` is always `0` here (LoginRequest not yet received).
- `conn_audit_ref`: present only if non-empty; see §11.

Server: create a conn log row, `start_time = now`, no type yet ("Not Logged
In" [D][S]). If `conn_audit_ref` resolves, cache the controller-user snapshot
keyed by the connection key for later file/alarm attribution [PR].

### 3.2 `authorized` — login succeeded [C]

No `action` field. Recognised by presence of `peer` / `type`.

```json
{
  "peer": ["987654321", "alice-laptop"],
  "type": 0,
  "primary_auth": 2,
  "two_factor": 1,
  "id": "...", "uuid": "...", "conn_id": 17,
  "session_id": 18446744073709551615,
  "nonce": "..."
}
```

| Field | Values |
|---|---|
| `peer` | `[controller_id, controller_name]` (2-element array) |
| `type` | 0 remote desktop, 1 file transfer, 2 port forward (incl. RDP), 3 view camera, 4 terminal |
| `primary_auth` (omitted if none) | 1 click-accept, 2 temporary password, 3 permanent password, 4 switch sides, 5 same user (owner of the device, design-same-user-access.md) |
| `two_factor` (omitted if none) | 1 TOTP, 2 trusted device. Always absent when `primary_auth` is 1 or 4 |

Server: update the row matching the connection key: set `conn_type`,
controller peer id/name, `session_id`, authentication fields.
If no `new` row exists (e.g. it was dropped), create one **[I]**.

Maps to Pro console "Authentication" column [D]: Click Confirmation,
One-time Password, Permanent Password, Switch Sides; 2FA Code, Trusted Device.

### 3.3 `close` — connection ended [C]

```json
{ "action": "close", "id": "...", "uuid": "...", "conn_id": 17, "session_id": <u64 or 0>, "nonce": "..." }
```

Sent for every connection that passed `on_open`, authorized or not. **Carries
no `conn_audit_ref`, and its nonce differs from the `new` record's.** Server
must match by connection key and set `end_time = now`.

### 3.4 Unknown shapes

A body with an unrecognised `action` should be answered 2xx empty (don't make
the client retry a record it will never be able to fix) and logged **[I]**.

---

## 4. `POST /api/audit/conn` — note from the session menu [C]

Sent by the **controlling** client (Rust `send_note`) when the user picks
"Note" in the session toolbar (Flutter: visible when not
`disable-account`, forces login; Sciter: visible when audit URL non-empty).

```json
{ "id": "<controlled peer id, may contain @server suffix>", "session_id": <u64>, "note": "text" }
```

- No `action`, `nonce`, `uuid`, `conn_id`; no auth header.
- Single attempt (plain `post_request`), response ignored.
- Recognised by presence of `note` and absence of `action` / `conn_id`.

Server: attach `note` to the conn row(s) with device `id` (strip any
`@server` suffix **[I]**) and `session_id`, preferring the most recent. The
random u64 `session_id` is the only proof of participation **[I]**.

---

## 5. `POST /api/audit/file` — file transfer and clipboard files [C]

```json
{
  "id": "<controlled id>", "uuid": "<b64>",
  "peer_id": "<controller id>",
  "conn_id": 17,
  "type": 0,
  "path": "/home/bob/Documents",
  "is_file": false,
  "info": "{\"ip\":\"203.0.113.5\",\"name\":\"alice-laptop\",\"num\":42,\"files\":[[\"a.pdf\",1048576],[\"b.txt\",12]]}",
  "nonce": "<uuidv4>"
}
```

| Field | Meaning |
|---|---|
| `type` | 0 `RemoteSend` (controlled → controller, download), 1 `RemoteReceive` (controller → controlled, upload) |
| `path` | directory / file path on the controlled device; `""` for clipboard file copy; `"Remote print"` for printer jobs |
| `is_file` | true iff a single file was transferred (one entry with empty name) |
| `info` | **JSON-encoded string**: `ip`, `name` (controller name), `num` (total file count), `files` (≤10 `[name, size]` pairs, largest first; names relative to `path`) |

Triggers (all **[C]**, `src/server/connection.rs`):

| Event | `type` | `path` |
|---|---|---|
| controller uploads files (`FileAction::Receive`) | 1 | destination dir |
| controller downloads files / printer job | 0 | source path / `"Remote print"` |
| controller pastes clipboard files into this device | 1 | `""` |
| this device's clipboard files served to controller (unix / Windows CM) | 0 | `""` |

Server: store; attribute controller user via cached snapshot for
`(id, conn_id)` [PR]. Pro console shows direction, file path, size or count,
top-10 files [D].

---

## 6. `POST /api/audit/alarm` — security alarms [C]

```json
{
  "id": "<controlled id>", "uuid": "<b64>",
  "typ": 1,
  "info": "{\"ip\":\"203.0.113.5\",\"id\":\"987654321\",\"name\":\"alice\"}",
  "conn_id": 17,
  "nonce": "<uuidv4>",
  "conn_audit_ref": "<only for typ 0 and 10, if non-empty>"
}
```

Field is **`typ`**, not `type`. `info` is a JSON-encoded string.

| `typ` | Name | Trigger | `info` | Source |
|---|---|---|---|---|
| 0 | IpWhitelist | controller IP not in `whitelist` (before login) | `{ip}` | [C][D][S] |
| 1 | ExceedThirtyAttempts | >30 failed attempts from IP | `{ip,id,name}` | [C][D][S] |
| 2 | SixAttemptsWithinOneMinute | >6 failures within a minute | `{ip,id,name}` | [C][D][S] |
| 3 | Over 30 consecutive **login** attempts | account login (server-side) | — | [D][S], not sent by client |
| 4 | Multiple login attempts within one minute | account login (server-side) | — | [D][S], not sent by client |
| 5 | Multiple login attempts within one hour | account login (server-side) | — | [D][S], not sent by client |
| 6 | ExceedIPv6PrefixAttempts | IPv6 /64 >60, /56 >80, /48 >100 failures | `{ip,id,name}` | [C][D] |
| 7 | TerminalOsLoginBackoff | terminal OS-credential login blocked by backoff | `{ip,id,name}` | [C]; doc wording mapping [I] |
| 8 | TerminalOsLoginConcurrency | Windows terminal OS login concurrency gate busy | `{ip,id,name}` | [C]; doc wording mapping [I] |
| 9 | SessionScopeViolation | out-of-scope message in session, only if `allow-scope-violation-alarm=Y` | `{id,name,ip,conn_type,message}` | [C][D] |
| 10 | IdWhitelist | controller ID not in `id-whitelist` | `{id,ip,name}` | [C] only (not in Pro docs) |

Alarm 9 `conn_type` ∈ `remote|file_transfer|port_forward|view_camera|terminal|unknown`;
`message` is the offending message family (e.g. `key_event`, `file_action`,
`misc.chat_message`).

Alarms 3–5 are generated **by the API server** on user-account login
failures (`POST /api/login`), not posted by clients [D][S].

Server: store; resolve controller user from `conn_audit_ref` (typ 0, 10) or
cached snapshot via `(id, conn_id)` [PR]. Pro console columns: Type, From
(controller / login device), Target (controlled device / account), Time [D].

---

## 7. `GET /api/audit/conn/active` — fetch conn log GUID [C]

Sent by the controlling Flutter client after each connect (peer-info
event), only when all hold: not `disable-account`; logged in; non-public API
server; local option `allow-ask-for-note=Y` (default off).

```
GET /api/audit/conn/active?id=<peer id>&session_id=<u64 decimal>&conn_type=<0..4>
Authorization: Bearer <token>
```

`conn_type` uses §3.2 values (RDP maps to 2).

| Response | Client behaviour |
|---|---|
| 200, JSON string `"<guid>"` non-empty | stored as the session's audit GUID |
| 200, `null` or `""` | retry (up to 6 attempts, 1-1-2-2-3 s apart) |
| 200, non-string JSON / invalid JSON | retry |
| non-200 | give up immediately |

The retries exist because this races the controlled side's `authorized`
record (§3.2), which is the first to carry `session_id` and `type`.

Server: find the not-closed conn row with device `id`, `session_id`,
`conn_type`; return its GUID as a JSON string, else `""` with 200 **[I]**.
Should verify the bearer token is valid, and **[I]** that the caller is the
controller of that row (controller user or `peer` id).

---

## 8. `PUT /api/audit` — end-of-session note by GUID [C]

Shown on session close when `allow-ask-for-note=Y`, a GUID was obtained (§7),
and no note was already sent via §4 in this connection.

```
PUT /api/audit
Authorization: Bearer <token>
{ "guid": "<from §7>", "note": "text" }
```

Only sent for non-empty notes; 6 s timeout; 200 = success, anything else
logged, no retry. Note: URL is `{api_server}/api/audit`, not under
`/api/audit/conn`.

Server: authenticate; set `note` on the row with that GUID **[I]** (should
check the caller is its controller).

---

## 9. Admin read API — `GET /api/audits/{kind}` [S][D]

`kind` ∈ `conn`, `file`, `alarm`, `console`. Bearer token with **Audit Log**
permission. Our server adds `login` (OIDC sign-ins; not in Pro) [D].

### 9.1 Query parameters [S]

| Param | Kinds | Notes |
|---|---|---|
| `current` | all | page number, 1-based, default 1 |
| `pageSize` | all | default 10 (max undocumented) |
| `created_at` | all | UTC `YYYY-MM-DD HH:MM:SS.000`; records created at/after **[I]** |
| `remote` | conn, file | controlled device id; SQL-LIKE pattern |
| `conn_type` | conn | exact, 0–4 |
| `device` | alarm | SQL-LIKE pattern |
| `operator` | console | username, SQL-LIKE pattern |
| `user` | login | user name, SQL-LIKE pattern [D] |
| `outcome` | login | exact: `ok`, `idp_denied`, `idp_error`, `inactive`, `refused` [D] |

`audits.py` wraps string filters as `%value%` unless the value contains `%`
or equals `-`; the server therefore receives LIKE patterns and applies
`LIKE` **[S][I]**.

### 9.2 Response [S]

```json
{ "total": 123, "data": [ { ... }, ... ] }
```

Error: body with `"error"` key. Ordering undocumented (newest first **[I]**).

Row fields known from `audits.py`: `created_at`, `end_time` (Unix seconds),
`conn_type` (absent = "Not Logged In"), `typ` (alarm, console), `iop`
(console). All other fields are printed verbatim by the script and are not
specified; we define them to cover the Pro console columns [D]:

| Kind | Fields (ours) |
|---|---|
| conn | `guid`, `remote` (controlled id), `remote_name`*, `peer_id`, `peer_name`, `peer_hostname`†, `peer_os`†, `peer_login_ip`†, `user` (controller user, if attributed), `ip`, `conn_type`, `primary_auth`, `two_factor`, `session_id` (string), `conn_id`, `created_at`, `end_time`, `note`, `active` (bool) |
| file | `guid`, `remote`, `peer_id`, `user`, `type` (direction), `path`, `is_file`, `num`, `files`, `ip`, `created_at` |
| alarm | `guid`, `typ`, `device`, `user`, `info` (object), `created_at` |
| console | `guid`, `typ`, `iop`, `operator`, `info` (object), `created_at` |
| login | `guid`, `created_at`, `outcome`, `detail`, `client` (`native`, `web`, `console`), `user` (name at login time), `rustdesk_id`‡, `hostname`‡, `os`‡, `ip` |

\* `remote_name` looked up from the peer table.
† The viewer machine, copied into the row when `authorized` arrives: the hostname, OS and client address (resolved through trusted proxies) of the latest native login of the row's `user` on that viewer ID (`viewer_device`). `ip` stays the session's own address; the two differ when the viewer changed networks or addresses since logging in. Absent for unattributed rows, web viewers and stock clients that never logged in. Self-reported by the viewer at login.
‡ Self-reported by the client when the login started. One row per login that reached the OIDC callback; see rustdesk `docs/design-login-audit.md`.

### 9.3 Related Pro features [D] (not wire-specified)

- **Disconnect** an active connection (needs `audits.edit`): implemented via
  heartbeat (§10).
- **Edit note** from the console (needs `audits.view`).
- **Export CSV** of current filter, max 1000 rows.
- **Retention**: Settings → Log Retention (Days); 0 = forever; hourly purge.
- **Visibility**: admins see all; "Only admin can access logs" setting;
  non-admins see personal logs (their devices as either side, or they are the
  controller / operator). Permissions `audits.view` (1281), `audits.edit` (1282).

### 9.4 Console log codes [S]

`typ`: 0 Group, 1 User, 2 Device, 3 Address Book management, 4 Policy (ours), 5 Audit (ours) (Pro docs also
list Admin Roles / Control Roles management — codes undocumented).

`iop`: 0 User Login, 1 Add Group, 2 Add User, 3 Add Device, 4 Delete Groups,
5 Disconnect Device, 6 Enable Users, 7 Disable Users, 8 Enable Devices,
9 Disable Devices, 10 Update Group, 11 Update User, 12 Update Device,
13 Delete User, 14 Delete Device, 15 Add Address Book, 16 Delete Address
Book, 17 Change Address Book Name, 18 Delete Devices in AB Recycle Bin,
19 Empty AB Recycle Bin, 20 Add AB Permission, 21 Delete AB Permission,
22 Update AB Permission.

Ours [D]: `typ` 4 Policy, 5 Audit; Pro's `iop` 8 Enable Devices and 9 Disable Devices are written too (`typ` 2, `info.device`; `POST /api/devices/<guid>/enable|disable`); `iop` 23 Promote Admin, 24 Demote Admin (CLI), 25 Update Policy, 26 Re-push Policy, 27 Reset Device Key (`typ` 2, `info.device`; `POST /api/peers/<id>/reset-key` and CLI `peer reset-key`, rustdesk `docs/design-device-key-change.md`), 28 Device Key Changed (`typ` 2, `info.device`, `info.via = "owner-login"`; the operator is the device's owner, whose login on the device approved its new key), 29 Admit Device, 30 Reject Device, 31 Set Device Pending (`typ` 2, `info.device`; `POST /api/peers/<id>/admission` and CLI `peer admit|reject|pending`, rustdesk `docs/design-device-admission.md`; also written with `info.via = "webhook"` and `info.reason` when the admission webhook decides). 32 Update Audit Retention (`typ` 5, `info.old` and `info.new` hold the whole policy; `PUT /api/audit/retention`, §12.3). 33 Update Audit Export, 34 Start Audit Export, 35 Stop Audit Export, 36 Move Audit Export Position, 37 Send Audit Export Test (`typ` 5; `info.old`/`info.new`, or the test result for 37; `/api/audit/export`, docs/audit-export.md). CLI rows have no `operator` (listed as `CLI`) and `info.via = "cli"`. Implemented: one row per successful admin change (rustdesk `docs/design-console-audit.md`). User rows name each user as `{guid, name, email}` (`info.users`, or `info.user` for Update User), so a row stays readable after the user is deleted.

Console records are generated by the API server itself for admin/user actions
on its own API; no client involvement.

---

## 10. Disconnect via heartbeat (existing endpoint) [C]

`POST /api/heartbeat` request includes `"conns": [conn_id, ...]` (all live
connections, authorized or not). If the response contains
`"disconnect": [conn_id, ...]`, the controlled client closes those
connections ("Closed manually by web console"). A console "Disconnect" action
on a conn log row queues its `conn_id` for the row's device and returns it on
that device's next heartbeat.

Implemented: `POST /api/audits/conn/<guid>/disconnect` (admin; 404 unknown, 409 ended) sets the row's `disconnect_at`; each heartbeat that lists that `conn_id` gets it in `disconnect` until the row ends.

---

## 11. Controller attribution — `ControlledContext` (hbbs) [C][PR]

`rendezvous.proto`: `message ControlledContext { string conn_audit_ref = 1; }`,
carried in `PunchHole.controlled_context` (9), `RequestRelay.controlled_context`
(10), `FetchLocalAddr.controlled_context` (5).
Fields 2 `same_user` and 3 `owner_pk` carry the `/api/audit/ref` answer `same_user` / `owner_pk` (base64 in JSON, bytes in the proto) when `SAME_USER_ACCESS=Y` and the viewer owns the device.

1. Controlling client sends its access token in `PunchHoleRequest.token` /
   `RequestRelay.token`.
2. hbbs resolves the token to a user and puts an opaque `conn_audit_ref` into
   the message it forwards to the controlled device.
3. Controlled device echoes it in conn `new` (§3.1) and alarms 0/10 (§6).
4. API server resolves the ref to the controller user and caches it per
   connection key for file/alarm attribution. A ref attributes only records
   of the device it was minted for (`POST /api/audit/ref?target=<id>`);
   records of other devices keep no user.

The ref format is server-defined and opaque to clients **[PR]**. Direct-IP and
LAN connections never carry a ref (no user attribution) [C]. This is an
**hbbs + API server** feature; unmodified controlling clients already send the
token.

---

## 12. Server policy (not dictated by the client)

### 12.1 Device writes

§3–§6, §15, the heartbeat (§10) and sysinfo carry no credentials in stock RustDesk. Validation **[I]**:
accept only with `X-Device-Signature: <ts>.<sig>`, an Ed25519 signature by the key the device
registered with hbbs (`peer.pk` for the body's `id` + `uuid`) over
`"device-call" 0 ts 0 path 0 hex(sha256(body))`, with `ts` within 300 s; otherwise answer 401 and
do nothing. Stock clients cannot sign, so their records and heartbeats are refused. Design: rustdesk
`docs/design-signed-device-calls.md`. §4 notes are accepted only if
`(id, session_id)` matches an existing row. The UUID is never returned by device
lists (`GET /api/peers`, `GET /api/peer-list`) or stored in a device's system info, so knowing an ID
is not enough to write for it. Design: rustdesk `docs/design-audit-authentication.md`.

### 12.2 Client IP behind proxies

`ip` in conn/file/alarm/clipboard records is what the controlled device saw, which is
the address hbbs resolved for the controller. Behind reverse proxies it is the
real client address only when the proxies are configured as trusted
(`TRUSTED_PROXIES`, chart `realIp`); otherwise it is a proxy address **[I]**.

### 12.3 Retention

Implemented **[I]**. One limit in days applies to every audit log. 0 keeps every row; any other
value must be 7 to 3650. The default is 365 days. It applies until an admin changes the limit.
The purge runs table by table:

| Kind | Table |
|---|---|
| `conn` | `audit_conn_event` |
| `file` | `audit_file` |
| `login` | `audit_login` |
| `alarm` | `audit_alarm` |
| `clipboard` | `audit_clipboard` |
| `console` | `audit_console` |

Connection records are append-only events (`open`, `authorized`, `note`, `disconnect_request`,
`close`, docs/design-audit-export.md). The purge deletes a connection with all its events, by the
time of its `open` event; the count is connections.

**Upgrade.** Migration 0021 rewrites four audit tables, copies `audit_conn` into
`audit_conn_event`, and locks them while it runs. It is one transaction: if it fails, the schema
stays as it was. Back up first. While it runs, the new api-server answers `/livez` but not `/readyz`, so it gets no
traffic and is not restarted; audit writes and audit pages on running replicas wait for the
lock. One minute after the first
start, the default policy deletes audit rows older than 365 days. To keep every row, insert this
before the upgrade:

```sql
INSERT INTO settings(key,value) VALUES ('audit_retention','{"days":0}');
```

- The limit is stored in `settings`, key `audit_retention`, value `{"days":365}`. A stored value
  without `days` takes the default. A stored value that is not valid JSON, or a `days` out of
  range, stops the purge: it deletes nothing and logs the error.
- `GET /api/audit/retention` (admin) returns `days`, `default` and `last_purge`
  (`at` in Unix seconds, `deleted` rows per kind).
- `PUT /api/audit/retention` (admin) takes `{"days":N}`. A value out of range gives 400, and
  nothing is saved. Each change writes a console row (§9.4, `iop` 32).
- The console "Audit settings" page has an Audit retention section to read and set the limit.
- Each api-server replica purges once an hour. A Postgres advisory lock lets one replica purge at a
  time. Rows with `created_at` older than the limit are deleted.
- CLI: `rustdesk-api audit purge [--dry-run]` purges now, or prints the rows each kind would lose.
  It exits 1 when another replica holds the lock.

Design: [design-audit-retention.md](https://github.com/crabamole/rustdesk/blob/master/docs/design-audit-retention.md).

---

## 13. Open questions

1. Pro's exact conn-row matching for `authorized` / `close` (we specify
   `(id, uuid, conn_id)`, most-recent not-closed).
2. ~~`conn_audit_ref` encoding (signed token vs. lookup id) — ours to choose.~~
   **Answered:** a stored lookup ref. `POST /api/audit/ref` mints a random
   32-hex id in `audit_conn_ref (ref, "user", target, created_at)` for the
   bearer's own user and the target device; refs older than 24 h are purged on
   next mint.
3. `pageSize` maximum and sort order of `/api/audits/*`.
4. Console `typ`/`iop` codes for admin/control role, 2FA, password reset.
5. ~~Whether §4 notes append or overwrite an existing note (Pro console lets
   the note be edited; we specify overwrite).~~
   **Answered:** overwrite — implemented and matches.

---

## 14. Implementation status (sctgdesk-api-server / sctgdesk-server)

**As of 2026-10-03** — api-server `feat/audit-logging` @ `caec60f19`, hbbs
`feat/audit-logging` @ `94b9f3f0e`; §2.3, §2.4, §3 and §7 rows updated
2026-10-02; §2.3, §3.1, §4, §5, §6, §7, §8, §9, §9.3 and §11 rows updated
2026-10-03 (controller-user attribution, note paths, admin read API).
Verified by code reading; items marked **(live)** were also probed against a
running deployment.

Legend: ✅ conforms · ⚠️ partial / deviates · ❌ missing

### 14.1 Client-facing endpoints

| Spec | Status | Finding |
|---|---|---|
| §2.3 success = empty 2xx | ✅ | All three endpoints answer an empty body once stored (`/conn` returned the row GUID until 2026-10-02, which made the client retry every `new`). |
| §2.3 failure → `{"error"}` / 5xx | ✅ | All three endpoints answer `{"error": ...}` when a record is not stored, so the client retries. |
| §2.4 nonce dedup | ✅ | Unique index on `info::jsonb->>'nonce'` per table (migration 0013, empty nonces excluded); inserts use `ON CONFLICT DO NOTHING`, so a record retried onto two api-server pods at once is stored once. `new` stores its row before ending older open rows of the same key, so a losing pod ends nothing. The `authorized` fallback row carries that record's nonce. No nonce release needed (no claim state), no 5-min expiry (harmless). |
| §2.6 `session_id` as u64 | ✅ | Fixed on `fix/audit-session-id-u64`: request field is `u64` and the active-conn lookup compares as u64. Previously `i64`, so values > i64::MAX (≈ half of all random session ids) got **422 (live)** and the record was dropped. |
| §3.1 `new` | ✅ | Row with `type` NULL ("Not Logged In"); an older open row with the same connection key is ended first (the client restarted). `ip`, `uuid`, `conn_id`, `session_id` live in the `info` JSON text. `conn_audit_ref` now resolves via `audit_conn_ref` and stores the controller user on the row (§11). |
| §3.2 `authorized` | ✅ | Matched by connection key (most recent open row; created if the `new` record was lost). Stores `type`, controller id in `local`, and `peer_name`, `primary_auth`, `two_factor`, `session_id` in `info`, plus `peer_hostname`/`peer_os`/`peer_login_ip` when the row's user logged in natively from that viewer ID. |
| §3.3 `close` | ✅ | Matched by connection key `(id, uuid, conn_id)`, most recent open row (§2.6) → sets `end_time`. Until 2026-10-02 it never matched (224/224 rows on a self-hosted instance had no `end_time`). |
| §3.4 unknown shape → 2xx empty | ✅ | |
| — lost `close` on client restart | ✅ | The Linux client restarts `--server` right after the last connection closes, before the `close` record (§3.3) is sent. A heartbeat now ends the device's open rows (same `id` and `uuid`) whose `conn_id` is not in its `conns` list, once they are 30 s old (younger rows may postdate the heartbeat's snapshot). |
| — `login` action branch | — | Removed 2026-10-02; no client sends `action:"login"`. |
| §4 menu note | ✅ | Recognised by empty `action`, a `note`, no `peer`/`type`, empty `uuid`. Applied to the most recent row matching `remote = id` (`@server` suffix stripped) and `info.session_id = session_id`. Always answers 2xx empty. |
| §5 file | ✅ | Stored with `remote`=`id` (controlled device), `local`=`peer_id` (viewer) — migration 0006. `info` is stored as an object. An unknown connection key is stored unattributed (`user` NULL); only a DB failure answers `{"error":...}` so the client retries (§2.3). Attributed to the connection row's `user` (by `(id, uuid, conn_id)`) when known. |
| §15 clipboard | ✅ | `POST /api/audit/clipboard` stored with `remote`=`id`, `local`=`peer_id`, `type` (1 or 2), `format`, `size`, `orig_size`, `truncated`; same nonce dedupe and attribution as §5. |
| §6 alarm | ✅ | Stored with `typ`, `device`=`id`; `info` stored as an object. Not-stored answers `{"error":...}`. Attributed from `conn_audit_ref` (typ 0, 10, via `audit_conn_ref`) or else the connection row's `user` (§11) when known. |
| §6 alarms 3–5 (account login) | ❌ | `/api/login` generates no alarms. |
| §7 `GET /api/audit/conn/active` | ✅ | Requires a login (Bearer) and returns only the caller's own rows or rows with no attributed user — rows attributed to someone else answer `""`. |
| §8 `PUT /api/audit` | ✅ | Implemented: owner of the row's `user` (or an unattributed row) may set `note`; overwrites any existing note. 400/404 otherwise. |
| §10 heartbeat `disconnect` | ✅ | `POST /api/audits/conn/<guid>/disconnect` (admin) sets `disconnect_at`; heartbeat returns `disconnect` for open rows where it is set and `conn_id` is in `conns`, repeating until the row ends. |
| §11 `ControlledContext` (hbbs) | ✅ | hbbs bumped `hbb_common` to `69cea8d`. A token on `PunchHoleRequest`/`RequestRelay` calls `POST /api/audit/ref` (5 s bound) to mint a ref, forwarded in `ControlledContext` on `PunchHole`/`FetchLocalAddr`/`RequestRelay`; a 404 (older api-server) falls back to `/api/currentUser` without a ref. The request names the target device (`?target=<id>`); the api-server answers 422 without it, so hbbs and the api-server are upgraded together. The controlling-side viewer token is stripped from the forwarded `RequestRelay`. `LOGGED_IN_ONLY=Y` now also applies to relay requests. With `LOGGED_IN_ONLY=Y`, an unreachable api-server (timeout or any non-login answer) refuses the request with "Your session expired." rather than falling back. |
| §2.2 hbbs raw-TCP API proxy | ❌ | hbbs does not handle `HttpProxyRequest`; the client's fallback path fails (only matters with `USE_RAW_TCP_FOR_API=Y` or during 5xx). |

### 14.2 Admin / console

| Spec | Status | Finding |
|---|---|---|
| §9 `GET /api/audits/{conn,file,alarm,console}` | ✅ | Implemented, `audits.py`-compatible, admin only; `console` kind returns one row per admin change, newest first, with Pro paging. |
| §15 `GET /api/audits/clipboard` (ours) | ✅ | Admin only; newest first; same query parameters as §9.1. |
| §9 `GET /api/audits/login` (ours) | ✅ | OIDC sign-ins with outcome; console "Logins" tab. |
| §9.3 console UI (logs pages, disconnect, edit note, CSV export) | ⚠️ | Webconsole has a new "Audit log" page (conn/file/clipboard/alarm/login). Edit-note-from-console and CSV export are not implemented. |
| §9.3 retention | ✅ | One limit in days, set in the console or `PUT /api/audit/retention`; hourly purge and CLI `audit purge` (§12.3). |
| §9.3 visibility / permissions | ❌ | No `audits.view` / `audits.edit` model; nothing to read anyway. |
| §9.4 console audit (`audit_console`) | ✅ | Admin and CLI changes logged (typ 0–4, Pro's codes plus 23–26); CLI rows have no operator and `info.via = "cli"`; console shown as "CLI". |
| §12.1 write validation | ✅ | conn/file/alarm/clipboard records, heartbeats and sysinfo only with a valid device signature (401 otherwise). Refs bound to their target device. |

### 14.3 Schema (`libs/state/migrations/0001_initial.sql`)

| Issue | Impact |
|---|---|
| `created_at` / `end_time` are `text` | sorting/filtering by time is string-based; §9 needs Unix seconds |
| No columns for `ip`, `uuid`, `conn_id`, `session_id`, `nonce`, `peer` id/name, auth fields, controller user | matching (§2.6) and filtering (§9.1) require JSON parsing of `info` |
| No indexes on audit tables | every lookup is a full scan |
| `guid bytea` | fine; §7/§8 expose it as a UUID string |

### 14.4 Tests

| Layer | Coverage |
|---|---|
| Unit (`database.rs` `db_test!`) | insert / end_time / find_active / nonce helpers in isolation |
| Integration (`tests/integration.rs`) | legacy `POST /api/audit` only |
| E2E | legacy `POST /api/audit` only — no lifecycle, file, alarm, note, GUID, or read tests |

### 14.5 Summary

All client-facing write paths (§3.1–§8) now work, including both note paths
(§4, §8), the GUID lookup (§7, now authenticated and scoped to the caller),
and controller-user attribution end to end (§11, §3.1, §5, §6). The admin
read API (§9) and a webconsole "Audit log" page (§9.3) are implemented.
Console Disconnect, console (admin action) logging and the clipboard text audit (§15) are also implemented.
Still open: CSV export, alarms 3–5, hbbs's raw-TCP API
proxy (§2.2).

---

## 15. `POST /api/audit/clipboard` — clipboard text transfers (crabamole, not upstream)

Upstream clients and RustDesk Pro have no clipboard-text audit. crabamole devices write one record
for each transfer of clipboard text:

- `type` 1 (cRustDesk 1.5.0-4 and later): text from a viewer arrived on the device. A program on
  the device read the clipboard, the device requested the text, and the viewer's non-empty reply
  arrived for that request. Design: crabamole/rustdesk `docs/design-clipboard-monitoring.md`.
- `type` 2 (cRustDesk releases after 1.5.1-1): the device sent its text to a viewer. A program on
  the viewer computer read the clipboard, the viewer requested the text, and the device sent a
  non-empty reply. Design: crabamole/rustdesk `docs/design-clipboard-device-to-viewer.md`.

```json
{
  "id": "<controlled id>", "uuid": "<b64>",
  "peer_id": "<controller id>",
  "conn_id": 17,
  "type": 2,
  "format": "text",
  "size": 4096,
  "orig_size": 5120,
  "truncated": true,
  "info": "{\"ip\":\"203.0.113.5\",\"name\":\"alice-laptop\"}",
  "nonce": "<uuidv4>"
}
```

| Field | Meaning |
|---|---|
| `type` | 1: controller → controlled, as `RemoteReceive` in §5. 2: controlled → controller. |
| `format` | `text`; `rtf` or `html` appear only from older devices (`type` 1) |
| `size` | bytes of the text that moved, after decompression; never the content |
| `orig_size` | Bytes before the device's size limit (`clipboard-text-max-size`) cut the text: on the device clipboard (`type` 2) or in the viewer's reply (`type` 1). Older devices send it for `type` 2 only. |
| `truncated` | `true` when the device cut the text. Absent means `false`. |
| `info` | **JSON-encoded string**: controller `ip` and `name` |

While the heartbeat answer has `audit_content` `{"on": true, "max": <bytes>}` (docs/design-audit-export.md),
the device adds `content` (the transferred text; from older devices, `type` 1 can be RTF or HTML
data) and `content_truncated`. `max` is the SIEM payload limit. The device cuts the text at a
character boundary so that the JSON-encoded call fits `max` (at most 2 MiB), and sets
`content_truncated`. Older devices can send `content_dropped: true` without `content`; the
api-server accepts it and logs the guid. The api-server stores the record as before and never the
text: it passes the text to the audit export as a `rustdesk.audit.clipboard.content` record
(docs/audit-export.md).

- Transport: §2 (signed device call, `nonce` deduplication, response contract §2.3).
- Server: store; attribute the controller user through the connection as for §5.
- Admin read: `GET /api/audits/clipboard`, same query parameters as §9.1; rows carry `orig_size`
  (when known) and `truncated`. The console shows them in a Clipboard tab (Time, Device, Viewer,
  User, Direction, Format, Size, Address); a cut size reads "4096 B (cut from 5120 B)".
- No record for timeouts, empty replies, a closed direction, or clipboard files (§5).
