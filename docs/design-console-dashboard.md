# Console dashboard: what needs action now

Status: design, 2026-12-05.

Part 5 of the console revamp (see `design-console-foundation.md`). The dashboard becomes a status page:
an administrator opens the console and sees, in one look, the state of the fleet and what needs
action. Each item links to the page where the administrator acts.

## Approaches

- **One endpoint, `GET /api/overview` (chosen).** It returns every count and server switch in one
  response. One request per page load, one place to test, and the switches need a new endpoint
  anyway.
- **Reuse the list endpoints.** The page reads `total` from the device, alarm and connection lists
  with `pageSize=1`, plus a new switches endpoint and an `active` filter on connections. About six
  requests per load, and the count logic is spread over the console.

RustDesk Pro describes no dashboard content; its console opens on a welcome page.

## Design

### Page

`/ui/dashboard`, first item of the Overview group, and the page `/ui/` opens (today: Devices).

| Item | Value | Link |
|---|---|---|
| Devices | online / total | Devices, status filter Online |
| Pending admission | count; shown only when device admission is on | Devices, admission filter Pending |
| Active connections | count of connections with no end | Audit log, Connections tab |
| Alarms, last 24 h | count | Audit log, Alarms tab |
| Audit export | state (not configured, sending, stopped, failing) and lag | Audit settings |

A tile whose value needs action is marked: pending above 0, alarms above 0, export failing or
stopped.

**Server settings** (read-only, set in the chart): device admission, admission webhook, same-user
access, new OIDC users active, audit export. Each shows On or Off and the environment variable that
sets it.

The page loads once when opened; a Refresh button loads again. No polling.

### Devices page

The status and admission filters are kept in the URL query (`status=online`,
`admission=pending`), so the dashboard links open the list filtered.

### API

`GET /api/overview`, admin only, ours:

```json
{
  "devices": { "total": 0, "online": 0, "pending": 0 },
  "connections_active": 0,
  "alarms_24h": 0,
  "export": { "state": "not_configured", "lag_secs": null },
  "settings": {
    "device_admission": false,
    "admission_webhook": false,
    "same_user_access": false,
    "oauth2_create_user": false,
    "audit_export": false
  }
}
```

- `online` uses the same rule as the device list's online filter; `pending` counts devices waiting
  for admission.
- `connections_active`: connection records with no end time.
- `alarms_24h`: alarm records created in the last 24 hours.
- `export`: the same values as `GET /api/audit/export`.
- `settings`: read from the same functions the server uses to apply each switch.

### Removed

The OS and CPU charts, the `chart.js` dependency, and the two endpoints only they use:
`GET /api/peers/count/{platform}` and `GET /api/peers/cpus`. `docs/pro-api-compatibility.md` drops
those rows and lists `/api/overview`.

## Testing

- `make test`, coverage above 80 %: `/api/overview` counts (online, pending, active connections,
  alarms in and out of the 24 h window) and a non-admin gets 403.
- End-to-end: `/ui/` opens the dashboard; the tiles show the values; the Devices tile opens the
  Devices list filtered to online.

## Not in this part

- Editable server settings (they stay in the chart).
- Charts or history over time.
- License, SMTP, LDAP or relay settings from RustDesk Pro (not used here).
