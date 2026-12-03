# add-native-browser-approval-profile

> **PENDING** a fresh independent read of the same-computer scope. D1
> is resolved and is not the reason for this banner.

Bead `identikey-core-quf.2`. Architecture rigor, human-gate. Initial
architecture draft by Fable 5.2 (`claude-fable-5-2`), 2026-12-03. This is
a draft for independent review, not a review verdict and not an accepted
contract.

**D1 is resolved as same-computer only** (`docs/shapes/sign-in.md`
section 4, J5; root DECISION 3). There is no pairing-code remote
journey. O1 through O6 stay as in `steer.md`. A fresh independent
read is required because the prior reviews covered the remote draft.

**Preparation (2026-12-03).** Inputs: core `f3b67f8`, protocol `94f7209`
(the `identikey-auth` challenge, verify, nonce and signer sources are
unchanged since the `25d17a0` that core's lockfile pins), desktop
`42d8fd7`. Read: `docs/native-self-custody.md` (browser boundary,
lines 264-319), root bead grant and steer notes, living specs
`oidc-provider`, `pq-state-chain`, `xid-resolution`. The sibling
contract `add-native-identity-authority` (quf.1) is a draft, so this
profile names an authority interface against that draft and
does not pin its bytes. Outcome: **new contract, decision-ready**.
Authority: root bead GRANT 2026-12-03 covers preparing this contract.
It does not cover weakening a relay guarantee, so the banner stays
PENDING until D1 is answered and an independent reader accepts.

## Why

Native login means a person approves a browser's sign-in with a key the
desktop app holds. The hard part is not the signature. It is which
browser gets the session. An attacker can start a genuine sign-in in
their own browser and send the victim its genuine link and number. If
the app can be pointed at that request, a careful, correctly bound
signature logs the attacker in. This change defines what the person
approves, how a request reaches the app, and which browser may collect
the result, for a browser on the same computer and for a browser on
another device. It says plainly what each journey does not defend.

## What

New capability `native-browser-approval`:

- **The app mints the ticket.** The app never accepts a request
  reference from outside: no link payload, QR, pasted text, typed
  request number, or file. A request reaches the app only by being
  attached to a ticket the app itself created. An attacker-originated
  request therefore has no way into the victim's app.
- **Same computer:** the app opens the local default browser at the
  issuer with a one-time attach secret. That browser claims the ticket
  and, on a click, attaches its own pending request.
- **No remote pairing.** A browser on another computer is not approved
  by a code from the app. `mode` is `local` or the request is
  rejected. Passkeys are a later intention.
- **A dedicated signature purpose.** The app signs a dCBOR array
  whose third element is a byte string of the canonical transcript,
  domain `identikey-auth/v1` / `browser-approval`, with the
  operational key. The Challenge wire is not reused. The transcript
  binds issuer, purpose, request, server randomness, ticket, mode,
  browser binding, XID, authority state, key, time, and for OIDC the
  client, redirect, PKCE challenge, nonce, scope and state.
- **The browser finishes the login.** A first-party request sets that
  browser's account session. An OIDC request returns the ordinary
  PKCE-bound code to the relying party. The app never sees a code or a
  token and never calls `/token`.
- **Approval and completion check current authority** through the
  interface quf.1 will supply, inside one database transaction each,
  ordered against revocation.
- **Session provenance stays inside the OP.** No new token claim.
  Pairwise `sub` is unchanged.

## Impact

- Capabilities: ADDED `native-browser-approval`. No living requirement
  is modified. It relies on `oidc-provider` "Authorization code with
  PKCE" and "One seam computes every token subject" as they stand.
- ADRs: will amend `docs/ARCHITECTURE.md` with a new ADR-016 and short
  notes on ADR-005, ADR-007, ADR-008 and ADR-009. The proposed text is
  in `adr-amendment.md`. The orchestrator applies it at fold.
- Protocol: a new standard `identikey-browser-approval-v1.md` and a
  purpose tag in `identikey-auth`. Written by the implementation node,
  from `design.md`.
- Storage: two new tables and provenance columns (described in
  `design.md`, built by quf.8).

## User journey & surfaces

Surfaces: the hosted pages at the issuer (`crates/identikey-server/src/pages.rs`)
and the identikey-desktop app window.

- **Working, same computer.** On the sign-in page the person chooses
  "Use the IdentiKey app". The page waits. They open the app (the page
  may offer a link that only wakes it) and choose "Sign in to a browser
  on this computer", then the identity. The app opens a browser tab at
  the issuer. The tab says which sign-in it found and asks "Attach this
  sign-in to the IdentiKey app?". After the click the app shows the
  issuer, the purpose, and for a relying party its client id and
  redirect host. The person approves. The browser finishes: the account
  page, or the redirect back to the relying party.
- **Not offered.** A browser on another computer is not approved with
  a pairing code. The app has no "sign in on another device" action
  for this profile.
- **Empty.** The app-opened tab finds no pending sign-in in that
  browser. It offers to start a first-party sign-in there, and says
  that a sign-in begun in a different browser or a private window
  cannot be picked up from this one.
- **Failed.** Expired, cancelled, denied, attached twice, authority
  changed, or stale state: both the page and the app name the reason
  and offer to start again. Nothing is half signed in.
- **Off.** The routes are mounted only when a flag is exactly `1`
  (unset is 404). There is no remote opt-in. A non-local mode is
  turns it on in the app.

## Out of scope

- Runtime code, migrations, the protocol standard text and vectors:
  `identikey-core-quf.8` (`add-native-browser-login`).
- The adversarial spike for the same-computer hypotheses and the relay
  test suite: `identikey-core-quf.8`.
- Inception bytes, the authority history, its store and resolution:
  `identikey-core-quf.1`, `.4`, `.5`, `.6`, `.7`.
- Release policy, ADR-007 resolver diversity evidence, ADR-008
  pre-rotation support evidence: `identikey-core-quf.3`, `.9`,
  `identikey-core-zan.5`.
- Root-signed PQ session opening: `identikey-core-pgz.2`
  (`add-pq-session-proof`). It is not this login.
- Browser extension, phone app, a passkey on the native identity,
  guardian or other recovery authority, hosted-account migration,
  witnesses, timestamps, EVM: not in this campaign.
- The URN direct-token grant and its client-binding gap
  (`provider.rs:617-619`): unchanged, tracked where it is.
