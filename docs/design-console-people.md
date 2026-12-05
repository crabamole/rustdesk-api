# Console people: trace what one person did

Status: implemented 2026-12-05, not released.

Part 4 of the console revamp (see `design-console-foundation.md`). An administrator opens a user from
the Users list and sees that person's records in the Audit log.

## Approaches

- **Audit log filtered by user (chosen).** A click on a user opens the Audit log with a User filter
  that applies to every tab. It reuses the lists, labels and connection links of part 3.
- **User details page with tabs.** The same lists under a user header; it duplicates the Audit log.
- **User page with one mixed timeline.** The only view that does not exist today, but it needs a new
  endpoint that pages across five tables. Left for later, if the tabs prove hard to read.

RustDesk Pro has no user details page; its audit lists filter by device, and the console log by
operator.

## Design

### Users list

The user name is a link to `/ui/audit?kind=conn&user=<name>`. The Edit button still opens the edit
dialog.

### Audit log

One User filter, kept in the URL query (`user`), applies to every tab and stays when the tab changes.

| Tab | Matches |
|---|---|
| Connections | the viewer's user (exists, `user`) |
| Logins | the user who logged in (exists, `user`) |
| Console | the operator (exists, `operator`) |
| Files, Clipboard, Alarms | the record's user, the User column of the tab (new) |

A contains-match on the user name, as in part 3: `jdoe` also matches `jdoe2`. Records without a user
do not match.

### API

`GET /api/audits/file`, `/api/audits/clipboard` and `/api/audits/alarm` get an optional `user`
filter (contains-match on the name of the record's stored user, combined with AND). Ours;
`docs/pro-api-compatibility.md` lists it.

## Testing

- `make test`, coverage above 80 %: the `user` filter on file, clipboard and alarm lists returns only
  that user's rows.
- End-to-end: a click on a user in the Users list opens the Audit log filtered by that user; a tab
  change keeps the filter.

## Not in this part

- A user details page or a mixed timeline.
- Offboarding (who removes a person, what happens to their shared address books; delete today
  removes every address book the person owns).
- Cross-group access rules, device groups, delegated admin roles.
