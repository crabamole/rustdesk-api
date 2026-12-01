# Console settings simplification

Status: proposed 2026-12-02.

The console has three groups of settings: device policy, audit export and audit retention. This
change removes the options that add work for an administrator but give no real choice.

## Pages

- The menu item **Policy** becomes **Device policy**. The page keeps its content: it pushes
  settings to devices, with its own save and re-push rules.
- New menu item **Server settings**, after Device policy. It holds the Export and the Retention
  sections, in that order.
- **Audit log** shows only the log tables.

## Audit export

- The six "Send" checkboxes are removed. The export always sends every kind of audit record. A
  SIEM or an OpenTelemetry Collector can filter records it does not want.
- The content cap is removed. Clipboard content in the audit is the text that was transferred;
  the device policy `clipboard-text-max-size` limits it (see Device policy). When content is on,
  the api-server gives devices 2 MiB in the heartbeat field `audit_content`, the api-server's
  request limit. Above it the device sends the record without content and sets
  `content_dropped`, as now. The device code for this does not change.
- New setting **Payload limit**: the largest OTLP request the receiver accepts, in KiB. It
  applies to every record kind. Default 1024 (the current fixed batch size); range 16 to 5120.
  - The exporter fills each request up to the limit.
  - A content record larger than the limit gets its text cut, at a character boundary, so the
    record fits; `content_truncated` is then true.
  - Any other record larger than the limit is sent alone in its own request. If the receiver
    refuses it, the normal retry applies and the console shows the failure.
- The Export section keeps: the endpoint (from the chart), Send test record, Clipboard content
  on/off, Payload limit, and Start/Stop.
- `PUT /api/audit/export/settings` takes `content` (true or false) and `payload_kib`.
- The exporter reads every kind. The rule for a kind that is turned off is removed.

## Audit retention

- One limit for all audit logs: `days`, default 365. 0 keeps every row; any other value must be
  7 to 3650.
- Stored in `settings`, key `audit_retention`, value `{"days":365}`. The per-kind JSON is not
  read; retention is not released yet, so nothing is migrated.
- `GET /api/audit/retention` returns `days`, `default` and the last purge, with the rows deleted
  for each kind. `PUT /api/audit/retention` takes `{"days":N}`.
- The purge still runs table by table and keeps the export purge hold.

## Device policy

Devices apply settings in the stock RustDesk order: `Override > Strategy > User > Default`
([advanced settings](https://rustdesk.com/docs/en/self-host/client-configuration/advanced-settings/)).
A value fixed by the device build in `override-settings` takes precedence over the policy. This
does not change.

- `enable-file-copy-paste` is removed from the allow-list. In stock RustDesk it is a viewer
  session setting, not a device permission: a device allows file copy and paste when clipboard and
  file transfer are on. A device that already stored a pushed value keeps it, as for any key that
  leaves the policy; the value has no effect, because the viewer reads its own defaults file.
- The "Device default" state is removed from the console and the API. Each key is "Not managed"
  or one of its values. For every key, the device default equals one of the listed values.
- The page gets one line: "Settings fixed by the device build take precedence over the policy."
- `clipboard-text-max-size` limits both directions. It is our own key, not a stock one. Label:
  "Clipboard text size limit". Viewer to device, the device cuts the text it receives to the
  limit before a program on the device reads it. This is a client change; older clients limit
  device to viewer only. The clipboard audit row records `orig_size` and `truncated` for both
  types.
- The other 15 keys keep their stock meaning.
- Release notes say: "File copy and paste is removed from the device policy; it had no effect.
  File transfer controls it."

## Tests

- API: export settings take only `content`; retention takes and returns `days`; a policy with
  `enable-file-copy-paste` or an empty value is refused with 400.
- E2E: the Server settings page saves export and retention settings; the Audit log page has no
  settings sections; the Device policy page has no "Device default" option.
