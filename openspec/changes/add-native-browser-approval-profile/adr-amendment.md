# Proposed amendment to docs/ARCHITECTURE.md

Author: Fable 5.2 (`claude-fable-5-2`), 2026-12-03. Proposed text only.
This node does not edit `docs/ARCHITECTURE.md`. The orchestrator
applies it at fold, after D1 is answered and the contract is accepted.
Text marked `[D1]` depends on that answer and is written for option A.

## New: ADR-016

> ## ADR-016: Native browser approval — the app mints the ticket, the browser finishes the login
>
> **Context.** A native identity signs in to a browser by approving in
> the desktop app with a locally held operational key. A correct
> signature over a correctly bound request still logs in the wrong
> person if the request came from an attacker's browser. An attacker
> can create a genuine request and send the victim its genuine link
> and number. Matching numbers, a browser secret, and showing the
> request's context do not stop that: the attacker relays the number,
> the secret only says who may collect the result, and the context of
> a genuine request is genuine.
>
> **Decision.**
>
> 1. **The app accepts no request reference.** No link payload, QR,
>    pasted text, typed request number, or file leads to an approval
>    screen. The app mints a ticket at a pinned issuer, a browser
>    attaches its pending request to that ticket, and the app reads
>    the request from the issuer.
> 2. **Same computer:** the app has the operating system open the
>    issuer's attach page with a one-time 256-bit secret. The browser
>    that receives it claims the ticket on load and attaches on a
>    click.
> 3. **No remote pairing.** This profile does not approve a browser
>    on another computer. `mode` is `local`. Any other value is
>    rejected. A passkey sign-in is a later intention and is not a
>    reserved meaning of this field.
> 4. **The approval is its own signature purpose.** The operational
>    key signs a dCBOR array `["identikey-auth/v1",
>    "browser-approval", bstr(canonical transcript bytes)]`. A third
>    element that is the map itself is rejected. The transcript binds
>    issuer, purpose, mode,
>    request, server randomness, ticket, browser binding, time, XID,
>    authority state, key, and for OIDC the client, redirect, PKCE
>    challenge, scope, nonce and state. The identikey-auth Challenge
>    is not reused: its one signing domain, the URN grant that accepts
>    any issuer-audience Response, and the generic signers that would
>    sign it blind make a digest in its nonce a convention where a
>    separation is needed.
> 5. **The browser finishes.** First-party approval sets that
>    browser's account session. OIDC approval returns the ordinary
>    PKCE-bound code. The app never holds a code or a token and never
>    calls `/token`.
> 6. **Authority is checked twice, in order.** Approval and completion
>    each check the identity's accepted authority inside one
>    transaction, under a lock that orders them against a head
>    advance. A request completes at most once. If the response is
>    lost, the person starts again.
> 7. **Provenance is internal.** The OP records which key and which
>    authority state made a session and rechecks the key on refresh
>    and on sensitive operations. No token carries any of it.
>
> **What this claims.** A request an attacker created in their own
> browser cannot reach the victim's approval screen by being sent to
> the victim. On the same computer, under the stated assumptions, only
> a browser in the person's own session can attach a request.
>
> **What this does not claim.** There is no remote pairing journey, so
> this profile does not claim one is phishing resistant. A victim who
> could give a pairing code to an attacker is outside this profile. The
> historical limit was: a person who gives the code to an attacker, or
> types it into a page that is not the
> issuer's, and then approves, would sign the attacker in. That path
> is not built. On the same computer, a victim who clicks attach on
> an attacker's ticket is signed in to the attacker's identity (login
> CSRF). The same-computer tests pin that limit. A transcript with
> any mode other than `local` is rejected.
>
> **Consequences.** Two new tables and a provenance reference on
> sessions. A custom URL scheme and an open-URL call in the desktop
> app. A new protocol standard, `identikey-browser-approval-v1.md`.
> The device grant and the group approval page are not precedents for
> any security claim here.

## Notes on existing ADRs

**ADR-005** (URN grant requires an identikey-auth Response). Add:

> **Native browser approval (ADR-016).** A browser approval is not a
> Challenge Response and does not satisfy this grant. Its signature
> uses the `browser-approval` purpose tag and fails verification as a
> Response. The URN grant stays a separate direct-token path with its
> own open client-binding gap.

**ADR-007** (resolver diversity). Add under the native-history note:

> The OP checking a native approval against its own accepted history
> is verification, not resolution. It does not count toward, and does
> not waive, the C3/C4 requirement of two resolvers with one outside
> IdentiKey.

**ADR-008** (pre-rotation). Add:

> A committed successor is not an operational key. It cannot sign a
> native browser approval, and enabling native login does not enable
> pre-rotation. The support gate before the first C4 identity stands.

**ADR-009** (pairwise `sub`). Add:

> Native browser approval adds no token claim. The XID, the approving
> key, its fingerprint, the authority state digest, and the approval
> mode stay in the OP's internal provenance record. The signed
> approval transcript links a XID to a client under the user's own
> signature, so it is held for the owner only and is not part of the
> pairwise export.
