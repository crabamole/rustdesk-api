# Console sign-in page: show less, explain more

Status: design, 2026-12-06.

## Why

The sign-in page shows `rustdesk-api v<version>` to anyone who opens it, and
`GET /api/software/version/server` returns the version without sign-in. A visitor learns which
component runs and its exact version, and can look up what that version contains. Only signed-in
administrators need the version.

The page also leaves the user without feedback: nothing shows while the sign-in completes, errors
are generic and offer no next step, and with no provider set up the card is empty.

## Goals

- Before sign-in, show nothing that names the component, its version, or that this is an
  administrator page.
- Show each step of the sign-in and give every failure a next step.
- Keep the version visible after sign-in (sidebar footer).

Non-goals: a new layout, an operator-set notice text, changes to the OIDC flow.

## Approaches

- **A. Quiet grid (chosen).** The current centered card, on a faint dot grid with a soft accent
  glow, with a short line under the heading and the missing states. No new setting.
- **B. Brand panel.** A large logo fills the left half; sign-in on the right. Fuller on wide
  screens, but the panel is decoration only.
- **C. A with an operator notice.** A plus a chart value for an "authorized use only" text.
  Not needed now; A can take it later without a layout change.

## Design

### Page

```
┌────────────────────────────────┐
│          [crabamole]           │
│            Sign in             │
│ Continue with your organization│
│            account.            │
│ ┌────────────────────────────┐ │
│ │ ⚿ Login with OIDC          │ │
│ └────────────────────────────┘ │
└────────────────────────────────┘
crabamole                (corner)
```

- Background: dot grid with a soft accent glow behind the card, from the console tokens, in both
  themes.
- The button text is always `Login with OIDC`; the provider name is not shown. With no provider
  configured, the button is not shown.
- A small `crabamole` mark in the bottom-left corner (the project name only).

### States

| When | Card shows |
|---|---|
| Returned from the provider, token exchange running | Spinner and `Signing in…`; button disabled |
| Stored sign-in state missing (session expired) | `Your sign-in session expired.` and `Try again` |
| Token exchange refused, or the provider returned an error | `Sign-in failed.` and `Try again` |
| No provider configured, or the provider list cannot be read | `Sign-in is not available. Contact your administrator.` |

`Try again` starts the sign-in again. Messages never give the reason for a refusal; the server
log has it. A signed-in user who is not an administrator still gets the existing forbidden page.

### Version

- `GET /api/software/version/server` requires an administrator session (`AuthenticatedAdmin`);
  without one it returns 401. `docs/pro-api-compatibility.md` notes the change.
- The console reads the version only after sign-in, with the session's API configuration (today
  `main.ts` reads it at start-up, before sign-in, without a token). The sidebar footer shows it
  as today.

## Testing

- `make test`, coverage above 80 %: the version endpoint returns 401 without a session and the
  version with an administrator session.
- End-to-end: the sign-in page shows no version and no provider name; the button reads
  `Login with OIDC`; a sign-in with an expired state shows the session-expired message and
  Try again; after sign-in the footer shows the version.

## Left to the builder

Exact spacing, glow size and dot spacing, the icon drawing, and the spinner.
