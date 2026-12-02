# Console settings simplification

Status: implemented 2026-12-02, not released.

The console has three groups of settings: device policy, audit export and audit retention. This
change removes the options that add work for an administrator but give no real choice.

## Pages

- The menu item **Policy** becomes **Device policy**. The page keeps its content: it pushes
  settings to devices, with its own save and re-push rules.
- New menu item **Audit settings**, after Audit log. It holds the Audit export (SIEM) and the
  Audit retention sections, in that order, under one line: "Settings for the audit logs: where
  they are sent and how long they are kept."
- **Audit log** shows only the log tables.

## Audit export

- The six "Send" checkboxes are removed. The export always sends every kind of audit record. A
  SIEM or an OpenTelemetry Collector can filter records it does not want.
- The content cap is removed. Clipboard content in the audit is the text that was transferred;
  the device policy `clipboard-text-max-size` limits the transfer (see Device policy).
- Payload limits:
  1. **SIEM payload limit**, a console setting: the largest OTLP request the api-server sends.
     Default 1024 KiB; range 16 to 2048 KiB. It applies to every record kind.
  2. **api-server**: a fixed 2 MiB limit on each JSON request it receives (as now).
  3. **Device**: a fixed 2 MiB limit on each request it sends to the api-server.
  4. A device's clipboard audit call is bound by the SIEM payload limit.
- The heartbeat field `audit_content` gives devices the SIEM payload limit while content is on.
  The device cuts the text, at a character boundary, so that the JSON-encoded audit call fits the
  SIEM payload limit, and sets `content_truncated`. The limit is at most 2 MiB, so the call always
  fits the api-server. The device no longer drops content (`content_dropped` goes away).
- The exporter fills each OTLP request up to the SIEM payload limit. If the limit got smaller after
  a device's last heartbeat, the api-server cuts a content record's text so that it fits. Any other
  record larger than the limit is sent alone; if the receiver refuses it, the normal retry applies
  and the console shows the failure.
- The size is measured before gzip.
- The Export section keeps: the endpoint (from the chart), Send test record, Clipboard content
  on/off, SIEM payload limit, and Start/Stop.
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

Known limit: the policy is a batch update, not a lock. As in stock RustDesk, the device writes the
pushed values into its stored options, the same place where its own settings go, and only when
the policy changes in the console. A device's user can change a setting afterwards, until the
next Save or Re-push. A setting that must hold against the device's user belongs in the device
build's `override-settings`. Enforcing the policy on the device was considered (2026-12-02); on
Linux and macOS it needs root to own the heartbeat and the policy, which changes how the client's
processes work, so it is not done.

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

## Clipboard formats

- The clipboard carries plain text only, in both directions.
- Why:
  - Users expect a copy and paste to behave the same way in both directions. Device to viewer is
    already text only.
  - The controls on clipboard data are the direction switch, the size limit and the audit. They do
    not depend on the format, so RTF and HTML add no control; they only add more bytes.
  - With text only, a cut at the size limit always gives valid text. A cut RTF or HTML document
    can lose its end markup.
  - Every clipboard audit record has the same format, which makes SIEM rules simpler.
  - If users later ask for formatting, a device policy key can add it, with plain text as the
    default. Choosing text only now does not prevent that.
- Viewer to device: native and web viewers offer only the text format; RTF and HTML are no longer
  offered. A device ignores an RTF or HTML offer or reply from an older viewer.
- So every clipboard audit record has `format` `text`, and a cut never breaks markup.
- Release notes say: "Copy and paste into a device is plain text only, as in the other direction.
  RTF and HTML formatting is no longer sent."
- Release notes say: "File copy and paste is removed from the device policy; it had no effect.
  File transfer controls it."

## Tests

- API: export settings take only `content`; retention takes and returns `days`; a policy with
  `enable-file-copy-paste` or an empty value is refused with 400.
- E2E: the Audit settings page saves export and retention settings; the Audit log page has no
  settings sections; the Device policy page has no "Device default" option.
