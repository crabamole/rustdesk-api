# Console activity: one connection and everything in it

Status: implemented 2026-12-05, not released.

Part 3 of the console revamp (see `design-console-foundation.md`). Part 1 put every page on one
visual system; part 2 added the device page. This part lets an administrator investigate one
remote connection: what was opened, which files and clipboard text moved, which alarms fired.

## Terms

- **Connection**: one link from one viewer to one device, from accept to close. On the device it
  is one `Connection` (`rustdesk/src/server/connection.rs`) numbered by `conn_id`, a counter of the
  device's process that starts again at 1 after a restart. The api-server stores it as the events
  of one connection guid (`audit_conn_event`, view `audit_conn_state`). A remote desktop window and
  a file transfer window are two connections.
- **Login session**: a user's sign-in (`session` table, `peer.owner_session`). Not part of this
  design. This document never says "session" for a connection.

## Problem

The Audit log has one tab per record kind (Connections, Files, Clipboard, Alarms, Logins, Console).
File, clipboard and alarm records carry the device's `conn_id`, but no page links them to their
connection. To see what happened in one connection, an administrator compares device IDs and times
across three tabs by hand. The Connections tab filters only by device and type, so a connection is
hard to find from a user, a viewer or a time.

## Goals

- One page per connection with its summary and a timeline of all its records.
- Links to that page from file, clipboard and alarm rows, from the Connections tab and from the
  device page.
- Find a connection by user, viewer or address, and time range.
- A SIEM record of a file, clipboard or alarm names its connection.

## API (rustdesk-api)

All endpoints below are ours; RustDesk Pro's `audits.py` has list endpoints only.
`docs/pro-api-compatibility.md` lists each addition as ours.

### Link rule

A file, clipboard or alarm record belongs to the connection that has:

- the same device (`remote` for file and clipboard, `device` for alarms) and the same machine
  `uuid` (`info.uuid`), the keys `audit_conn_user` already uses to find a record's user,
- the same `conn_id` (`info.conn_id` of the record and of the connection's `open` event),
- the latest `open` time at or before the record's time,

and that was not closed before the record's time. Otherwise the record has no connection. The
latest-open rule keeps a device restart (counter back at 1) from linking to an older connection.

The rule is one Postgres function (`audit_conn_for`, a migration), used by the endpoint, the list field and the export.
Records are linked when read; no column is added and no write path changes.

### `GET /api/audits/conn/<guid>`

Admin only; 404 for an unknown or malformed guid; 401 for a non-admin.

- `conn`: the row `/api/audits/conn` returns for this connection.
- `events`: oldest first, at most 1000. Each has `time` (Unix seconds), `kind` (`conn`, `file`,
  `clipboard`, `alarm`) and `row`:
  - `conn`: one event of the connection (`open`, `authorized`, `note`, `disconnect_request`,
    `close`) with its own fields; `close` keeps its reason;
  - `file`, `clipboard`, `alarm`: the row the kind's list endpoint returns.
- `truncated`: true when more than 1000 events exist.

### `conn` on list rows

Rows of `/api/audits/file`, `/api/audits/clipboard` and `/api/audits/alarm` get `conn`: the linked
connection guid, or null. Pro clients ignore the field.

### Filters on `GET /api/audits/conn`

New, optional, combined with AND and with the existing `remote` and `conn_type`:

- `user`: the viewer's user name, contains-match.
- `viewer`: the viewer ID, viewer name or address, contains-match.
- `from`, `to` (Unix seconds): connections open at any time in the range: start ≤ `to`, and end ≥
  `from` or still active.

An invalid value returns 400, as an invalid `created_at` does.

### Export

File and alarm records get `unmapped.conn_guid` (OCSF body), clipboard records get `conn_guid`
(our own body map), by the link rule; null when nothing matches. Connection records already carry
`unmapped.conn_guid`. `docs/audit-export.md` lists the field.

## Console

### Connection page

Route `/ui/audit/conn/<guid>`, a child of the shell.

```
← Audit log   Connection   office-pc-01 (123456789) ← jdoe-laptop (987654321)
┌ Summary ─────────────────────────────────────────────────────────────┐
│ Type  Remote desktop     User   jdoe       Address 203.0.113.10        │
│ Auth  Permanent password Start  10:02:11   End     10:41:05 (38 min)   │
│ Note  fixed printer                          [Disconnect] (if active)  │
└──────────────────────────────────────────────────────────────────────┘
Timeline                         [All] [Files] [Clipboard] [Alarms]
10:02:11  Connection  Opened from 203.0.113.10
10:02:15  Connection  Authorized: Permanent password
10:05:40  File        Upload to device  C:\Users\jdoe\a.pdf (1 file)
10:07:02  Clipboard   Viewer → device   text, 120 B
10:41:05  Connection  Closed
```

- **Summary**: the fields and labels of a Connections row (`utilities/audit.ts`). The device links
  to its device page. Disconnect works as on the list, with the same confirmation.
- **Timeline**: one row per event, oldest first; chips filter by kind; labels from the same
  helpers as the tabs.
- **States**: unknown guid shows "Connection not found" with a link to the Audit log; a failed
  load shows the error and Retry; a cut timeline says "Showing the first 1000 events".
- **Active connection** (no `close` event): the header status is a green dot and "Active", or
  "Disconnecting…" after a disconnect request; End shows "— (12 min so far)" and the Disconnect
  button; the timeline ends at the latest event and a Refresh button loads the page again (no
  automatic polling). An ended connection shows a grey "Ended".
- **Device offline**: a connection without `close` stays open while its device sends no heartbeat
  (power off, network loss); the heartbeat's `alive` list closes it only when the device is back.
  When the device's `last_online` is older than 60 s (the device list's online rule), the status
  reads "Active · device offline since 10:41". `conn` in the API gets `device_online` (bool) and
  `device_last_online`; read time only, no new state. The Connections tab's End cell shows the same
  label.

### Ways to the page

- Connections tab: a row click opens it; the Disconnect button does not.
- Files, Clipboard and Alarms tabs: a column "Connection" with a link when the row has `conn`.
- Device page, Recent activity: a connection row opens it.
- A SIEM record's `conn_guid` in the URL.

### Connections tab filters

The toolbar adds User, Viewer / address, From and To next to Device and Type. All filters of the
tab live in the URL query, so Back and a pasted link show the same list.

From and To are typed in the browser's time zone and sent as Unix seconds; the URL keeps the
seconds, so a pasted link means the same instant for every reader.

Times: the whole console shows and reads times in the browser's time zone (`toLocaleString`,
`datetime-local` inputs; the audit export's start time too). This part follows that rule and adds
no zone label. A time copied from a SIEM that logs in UTC must be converted by the reader.

### Device and viewer IDs

People remember the RustDesk ID. Today the Connections tab shows the device name instead of its
ID when the device has a name, while the Device filter matches only the ID. On every tab that has
a device or viewer, the cell shows the ID (monospace) followed by the name (muted) when there is
one. The Device filter matches the ID or the device name: `remote` on the connection list also
matches the name (ours; an ID pattern from a Pro client matches as before).

## Testing

- `make test` passes, coverage above 80 %:
  - link rule: a record links to its connection; after a device restart `conn_id` 1 links to the
    new connection; a record after close links to nothing; another device with the same `conn_id`
    does not link;
  - `GET /api/audits/conn/<guid>`: events of all kinds in order, 404, 401, the 1000 limit with
    `truncated`;
  - `conn` on file, clipboard and alarm rows;
  - filters: `user`, `viewer`, and `from`/`to` with a connection that started before the range and
    ended in it, one still active, one that ended before it; a bad value gives 400;
  - export: `conn_guid` on file, clipboard and alarm records.
- End-to-end, with a simulated device that posts signed records (as the audit attribution tests
  do), so the timeline is exact: open, authorized, clipboard, file, close; the connection page
  shows them in order; a file row's link opens the same page; the user and time filters find the
  connection and survive Back; an open connection of a device without heartbeat shows "device
  offline".

## Not in this part

- Linking logins and console actions to a connection (no `conn_id`; a match by user and time is a
  guess).
- A mixed feed of all kinds.
- New filters on the Files, Clipboard and Alarms tabs.
- Following one viewer across connections (the viewer's `session_id`).
- People and settings pages (parts 4 and 5).
