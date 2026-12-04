# Console foundation: design system and app shell

Status: implemented 2026-12-04, not released.

The web console (`webconsole/`) came from sctgdesk. Each page has its own markup and styles: three
table header colours, three kinds of row actions, a dead notification bell, a page-title band, no
dark mode, and tables that do not fit a phone. All pages are one route (`/ui/index`) that shows or
hides cards.

This change gives the console one visual system and one app shell, and moves every existing page
onto it. It is the first of five parts of the console revamp:

1. **Foundation** (this document): tokens, shared components, shell, routes; same features.
2. Devices: device list and a device detail page.
3. Activity: one audit view over all record kinds; follow one session across kinds.
4. People and access: users, groups, address books, user detail page.
5. Settings and dashboard: settings pages and a dashboard with useful content.

Parts 2 to 5 get their own design documents.

## Goals

- One look on every page: the same table, buttons, badges, forms and dialogs.
- Each page has a URL; reload, links and the back button work.
- Dark mode first, light mode on request; usable at 390 px width.
- No feature change and no API change. Every page keeps its API calls and its behaviour.

## Visual direction

"Dense ops": dark first, compact rows, monospace for machine values. Mockup chosen by the
maintainer on 2026-12-04 (option B of three).

- Default theme dark. The theme toggle in the top bar cycles dark, light and system; the choice is
  kept in `localStorage` (`console-theme`). With no saved choice, the console uses dark.
- Tokens are CSS variables on `:root`, set for dark and for `[data-theme=light]`. Tailwind reads
  them through `theme.extend.colors` (for example `bg-panel`, `text-muted`, `border-line`). No
  component uses a literal colour.

| Token | Role |
|---|---|
| `bg` | page background |
| `panel` | sidebar, table header, dialogs |
| `line` | borders, row separators |
| `fg` | main text |
| `muted` | secondary text, column headers |
| `accent` | links, focus ring, primary button, current nav item (cyan) |
| `ok`, `warn`, `danger`, `idle` | states: online, pending, error, offline |

- Type: Inter for text, a monospace face for IDs, keys, IP addresses and hashes. Numbers in tables
  use tabular figures. Body text 13 px, table text 12 px.
- Density: table rows about 28 px high; page padding 12 px; controls 28 px high.

## App shell

- **Sidebar** (left, 200 px; a drawer under 768 px), grouped:
  - Overview: Dashboard
  - Devices: Devices, Viewers
  - Activity: Audit log
  - People: Users, Groups, Address books
  - Settings: Device policy, Audit settings
- The bottom of the sidebar shows one muted line: version, source link, "based on
  sctgdesk-api-server", AGPL-3.0 (the credit and licence link stay; they replace the footer).
- **Top bar**: page title, a short summary where the page has one (for example "4 · 1 online · 1
  pending"), the theme toggle, and the user menu (name, admin role, Sign out).
- Removed: the notification bell (it does nothing), the page-title band, the old footer.
- Viewers moves from the Devices page to its own page.

## Routes

The shell is a parent route; each page is a child route.

| Route | Page |
|---|---|
| `/ui/dashboard` | Dashboard |
| `/ui/devices` | Devices |
| `/ui/viewers` | Viewers |
| `/ui/audit` | Audit log; the record kind is a query value (`?kind=conn`) |
| `/ui/users` | Users |
| `/ui/groups` | Groups |
| `/ui/address-books` | Address books |
| `/ui/policy` | Device policy |
| `/ui/audit-settings` | Audit settings |

- `/ui/index` redirects to `/ui/devices` (the old start page, and the target after login).
- `/ui/login` and `/ui/forbidden` stay, restyled with the tokens.
- After login, the console opens the page that was asked for before login (kept in the browser tab's session storage); otherwise Devices.
- The server already returns `index.html` for any path under `/ui/` that is not a file
  (`webconsole_vue` in `src/lib.rs`), so deep links need no server change.

## Shared components

New directory `webconsole/src/ui/`. Each part is small and styled only with tokens.

| Part | Use |
|---|---|
| `AppShell`, `SideNav`, `TopBar` | page frame, nav groups, phone drawer |
| `DataTable` | table markup and states over TanStack Table (below) |
| `Pager` | Previous / Next and "1–20 of 57"; replaces `ListPager` |
| `Toolbar` | search, filter selects and the primary button on one row; wraps on a phone |
| `Button` | primary, secondary, danger, ghost; small size |
| `RowMenu` | "⋯" menu with the row's actions; replaces stacked buttons and "Actions ▾" |
| `Badge`, `StatusDot` | states with one colour each on every page |
| `Dialog` | replaces `Modal`; confirmations are in the page |
| `Field`, `Input`, `Select`, `Switch` | label, help text and error under each control |
| `CopyText` | monospace value with a copy button; replaces `ClipboardButton` |
| `Toast` | short result after an action ("Saved", or the error) |
| `SettingsSection` | title, description, body and Save |

Menus, dialogs, select lists and switches use headlessui (already a dependency) for keyboard,
focus and ARIA. Our code only styles them.

### DataTable

- Table state comes from `@tanstack/vue-table` **9.3.1**, pinned to the exact version. Only the
  features in use are registered: `rowSortingFeature`, `rowSelectionFeature`,
  `columnVisibilityFeature` (measured 11.3 KB gzip; all 17 features would be 24.7 KB).
- Paging, search and filters stay on the server: only `manualSorting` is on (the paging
  and filtering features are not registered), and `usePagedList` (`utilities/paged.ts`) still loads the data.
- In the foundation, no page turns on sorting or selection; the features are registered so parts
  2 to 4 can use them without a new dependency. A column sorts only when the API can sort by it.
- `DataTable` renders: sticky header, dense rows, an empty state with a message per page, a
  loading row, an error row, and horizontal scroll inside the table on a narrow screen.
- Pages give columns as definitions (as `utilities/audit.ts` does today) instead of hand-written
  `<th>` and `<td>`.

## Dependencies

- Add: `@tanstack/vue-table` 9.3.1 (MIT).
- Remove: `flowbite`, `@pqina/flip`; components `FlipCard`, `FlipClock`, `BasicCard`; the LD-JSON
  script (`config/StructuredLDJson.ts`, `addJsonLD` in `main.ts`).
- Keep: `chart.js` for the two dashboard charts until part 5 decides the dashboard; `jdenticon`
  for the user avatar; `sctgDeskStore` (it holds the session).
- The license list (`gulp licenses`) follows the dependency change.

## Moving the pages

Each existing card is rebuilt on the shared parts with the same API calls and features:
Dashboard, Devices (with admission webhook line and row actions), Viewers, Users (add, edit,
activate, delete), Groups (with rules), Address books (personal and shared, rules), Device policy
(save, re-push), Audit log (six kinds, filters, paging), Audit settings (export, test record,
retention), login and forbidden pages.

User-visible text keeps its meaning. Labels may change where the old one was wrong or clumsy; each
such change is listed in the pull request.

## Testing

- `make test` passes, coverage above 80 % (no Rust change is expected).
- The end-to-end console tests find elements by text and role. Tests whose labels, routes or
  positions change are updated with this change, and the full console suite runs on a test
  deployment.
- Every page is checked by screenshot in dark and light at 1440 px and 390 px; the maintainer sees
  the screenshots before release.
- No unit tests are added for the components; the e2e suite covers them.

## Not in this part

- New pages, new columns, sorting, bulk actions, device or user detail pages (parts 2 to 4).
- A new dashboard (part 5).
- Any API change.
