# Console devices: device list and device detail page

Status: implemented 2026-12-05, not released.

Part 2 of the console revamp (see `design-console-foundation.md`). Part 1 put every page on one
visual system. This part adds a device detail page and makes the device list more useful.

The database already holds data that no page shows: client version, CPU, memory, first seen,
last online, who admitted a device and when, the admission webhook answer, and the user signed
in on the device. An admin who looks into one device must today open the Audit log and filter by
ID, kind by kind.

## Goals

- One page per device with its identity, admission, access and recent activity.
- A link to that page that works in a ticket or a chat (`/ui/devices/<id>`).
- A list that shows client version and last seen, and filters on online status.

## API (rustdesk-api)

- **`GET /api/peers/<id>`** (admin only). One device:
  - the fields of a `/api/peer-list` row;
  - `created_at`, `admission_at`, `admission_by`;
  - `signed_in`: the name of the user whose live session owns the device (`peer.owner_session`,
    user active), or none; `same_user_access`: the value of the `SAME_USER_ACCESS` switch;
  - `policy`: the policy name, `policy_modified_at` (last stamp the device reported) and
    `up_to_date` (that stamp equals the policy's `modified_at`; none when the device has not
    reported one).

  An unknown ID returns 404; a non-admin gets 401, as on the other admin endpoints.
- **Migration 0022** adds `peer.policy_modified_at` (bigint, null). The heartbeat stores the
  `modified_at` the device sends. A device without a heartbeat since the upgrade shows "unknown".
- **`GET /api/peer-list`** gets a parameter `online` (`true` or `false`): online means
  `last_online` less than 60 s old (a heartbeat in the last minute). The console's online dot uses
  the same rule and no longer checks `status`. `info.version` and `last_online` are already in each
  row.
- `peer.status` is RustDesk Pro's device enabled flag (clients list devices with `status=1`); no
  code sets it yet. Giving it a meaning (disable a device) is a separate part, see "Not in this
  part".
- Recent activity uses the existing audit endpoints with `pageSize=5`:
  `/api/audits/conn?remote=<id>`, `/api/audits/file?remote=<id>`, `/api/audits/alarm?device=<id>`.
- `docs/pro-api-compatibility.md` lists the new endpoint.

## Device detail page

Route `/ui/devices/<id>`, a child of the shell. The top bar title is the hostname, or the ID when
there is no hostname.

```
← Devices   office-pc-01     123456789 ⧉   ● Online   [Admit][Reject][⋯]
┌ Identity ──────────────────┐ ┌ Admission ──────────────────────┐
│ OS       Windows 10        │ │ State     Admitted              │
│ Version  1.5.1-2           │ │ Decided   2026-11-16 by admin   │
│ CPU/RAM  i5 / 8 GB         │ │ Webhook   2026-11-16 · approve  │
│ IP       203.0.113.10      │ ├ Access ─────────────────────────┤
│ User     jdoe (desktop)    │ │ Signed in alice (same-user: on) │
│ First    2026-09-21        │ │ Policy    Default · up to date  │
│ Last     now               │ └─────────────────────────────────┘
└────────────────────────────┘
Recent activity                                   Open in Audit log →
[Connections] [Files] [Alarms]
```

- **Header**: back link to the list (keeps its filters), hostname, ID with copy, status dot.
  The admission actions (Admit, Reject, Move to pending) show only when device admission is on;
  "⋯" holds Ask webhook (when the webhook is set) and Reset key. Same actions and confirmations
  as the list's row menu.
- **Cards**: Identity, Admission, Access. Key–value lists on the tokens; a value the device never
  sent shows "—". Two columns at 768 px and wider, one column below.
- **Recent activity**: tabs Connections, Files, Alarms; the last 5 records of each, in compact
  columns that use the Audit log page's label helpers (`utilities/audit.ts`). "Open in Audit log" goes to
  `/ui/audit?kind=<tab>&device=<id>`; the Audit log page reads `device` from the URL into its
  device filter (one filter for every kind).
- **States**: unknown ID shows "Device not found" with a link to the list; a failed load shows the
  error and Retry; after an action the page loads again and shows a toast.

## Device list

- New columns **Version** and **Last seen** (relative, for example "2 h ago"; the full time on
  hover).
- A **Columns** menu in the toolbar turns columns on and off (TanStack column visibility, already
  registered). The choice is kept per browser in `localStorage` (`console-devices-columns`). With
  no saved choice, IP and Version are hidden below 768 px.
- A **Status** select: all, online, offline; sent as `online`.
- A row click opens the device page; the "⋯" menu stays and does not open it.
- Search text and filters live in the URL query (`?q=&online=&admission=`), so the back link and
  the browser's Back return to the same list.

## Testing

- `make test` passes, coverage above 80 %: `GET /api/peers/<id>` (fields, 404, 401 for a
  non-admin), the heartbeat stores `policy_modified_at` and `up_to_date` follows it, the list
  `online` filter.
- End-to-end, on the test devices:
  - open the Linux device from the list; identity values, the signed-in user after a device login,
    "up to date" after a heartbeat;
  - recent activity shows a connection the test made; "Open in Audit log" lands on the filtered
    page;
  - Admit / Reject / Ask webhook from the detail page change the state;
  - the status filter shows only online devices and survives Back.
- Screenshots of list and detail, dark and light, at 1440 px and 390 px, for the maintainer before
  release.

## Not in this part

- Sorting and bulk actions on the list.
- Disabling a device (`peer.status`): its own small part with its own design. Planned meaning:
  hbbs refuses a disabled device whether admission is on or off, and client device lists leave it
  out; Pro's `POST /api/devices/{guid}/disable|enable`.
- Editing device data (note, tags) and deleting a device.
- An asset owner ("this device belongs to user X"); "signed in" is the live login only.
- Activity, people and settings pages (parts 3 to 5).
