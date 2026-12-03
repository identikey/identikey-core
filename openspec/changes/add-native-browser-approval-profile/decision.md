# Decisions for add-native-browser-approval-profile

Author: Fable 5.2 (`claude-fable-5-2`), 2026-12-03. Prepared for the
quf.2 builder and the orchestrator. Nothing here is decided by this
file.

## D1 (human): what the remote-browser journey may claim

**Status: resolved, 2026-12-03. Option D. B is a later intention.**
Verified from thread `5b256ade-8291-4e51-9ff7-b19c1ed62518`: Duke
approved no pairing-code remote journey, and at 20:39:53 UTC told
Fable to bring that decision here. That follows the 20:36 "leave
undecided" dialog and replaces it. Root DECISION 3. Shape:
`docs/shapes/sign-in.md` section 4, J1 and J5.

This profile and quf.8 are same-computer app approval only. There is
no pairing code, no check value, and no per-identity remote opt-in.
A passkey as a sign-in-only operational key is not this change. It
never recovers identity control. RELAY-6 is not accepted, because
that journey is not in the profile. Keeping `mode` with the only
legal value `local` does not reserve a remote meaning. A later
remote mechanism needs its own reviewed profile change.

The text below is the question as it was asked. The steer of 2026-12-03 put remote
browsers in the first release and said that is "not acceptance of a
weaker relay policy". I could not find a mechanism, inside the allowed
surfaces, that makes a remote browser relay resistant. So this is a
tradeoff only the human can make.

### Why no mechanism was found

In the remote journey the browser and the signer are on different
devices and the person is the only link between them. Relay resistance
needs something the attacker cannot forward. The known ones are:

- the browser platform attesting the origin to a credential (WebAuthn),
- a proximity channel between the two devices that the platform runs
  (the Bluetooth step of cross-device passkeys),
- a browser extension talking to the app.

All three are outside this campaign: no extension, no phone app, no
passkey on the native identity, and a web page cannot run the platform
proximity channel itself. What is left is a person carrying a code in
one direction or the other, and a person can be told to carry it to
the wrong place. Showing context, matching numbers, a browser secret,
and asking "is this your browser?" do not change that
(`design.md` section 7.2).

Inspected: `protocol:docs/standards/identikey-auth-challenge-v1.md`
(sections 4, 7, 8.1), `protocol:crates/identikey-auth/src/{challenge,verify,nonce,signer,attestation,state}.rs`,
`core:crates/identikey-oidc/src/{provider,device}.rs`,
`core:crates/identikey-keys/src/{managed_challenge,group_approval}.rs`,
`core:crates/identikey-server/src/{main,account}.rs`,
`core:openspec/specs/oidc-provider/spec.md` (device grant, lines
103-115), `desktop:src-tauri/src/{identity,wallet,lib}.rs`,
`core:docs/native-self-custody.md:292-299`. The device grant and the
group approval page are precedents for plumbing only. Neither is a
relay defence and this draft inherits no claim from them.

### Options

**A. App-originated pairing code, residual risk accepted in writing
(recommended).** The draft as written. The app shows a code, the
person types it into the browser, the browser shows a check value, the
person types that into the app and approves.

- Gives: an attacker's own request cannot be pushed to the victim
  (G1). A blind guess of the code cannot be approved (RELAY-4). The
  attack now needs the victim to hand a code to the attacker or to a
  fake page, where a device-grant style flow needs only an approval on
  genuine pages.
- Does not give: defence against real-time phishing or a phone call
  that collects the code and relays the check value (N1, RELAY-6).
- Carries: remote is off per identity until its owner turns it on in
  the app; sessions record `mode = remote` internally; no surface may
  call the remote journey phishing resistant.
- Cost: none beyond the draft. Remote ships in the first release.

**B. Remote requires an origin-bound credential in that browser.** A
passkey or security key registered to the native identity as an
operational key. The remote browser then signs in with WebAuthn and
the app is not involved at sign-in.

- Gives: phishing resistance from the browser platform.
- Costs: a new credential class on the native identity, WebAuthn keys
  in the authority history (quf.1 and quf.4 change), an enrolment
  journey for each remote browser, and it is no longer approval by the
  native app. It is scope growth for the campaign.

**C. Option A plus a network guard.** Refuse a remote attach unless
the browser and the app reach the OP from the same address.

- Gives: the remote attacker must share the victim's network.
- Costs: fails honest users on a phone network, a VPN, or two
  networks. Still not relay resistant. The OP records and compares
  addresses.

**D. Same computer only in the first release.** Remote waits for a
mechanism from option B or a later platform channel.

- Gives: every shipped journey carries G1 and G2 with no N1.
- Costs: reverses the steer. Not something this node may choose.

### Recommendation

A, if the human accepts N1 in those words. It is the only option that
keeps remote in the first release without growing the campaign, its
guarantee is stated exactly, and RELAY-6 pins the limit so the claim
cannot drift. If N1 is not acceptable, B is the honest route to a
remote journey that resists relay, and it needs a new intention.

Sub-question if A or C: should remote be **off until the owner turns
it on** (recommended, because N4 otherwise exposes people who never
use it), or on by default?

### What the answer changes

- A: the spec requirement "Remote attachment is by a pairing code
  typed into the browser" stands, its heading loses the PENDING mark,
  and the change can go to independent review and then activate.
- B: that requirement and the remote parts of `design.md` are removed,
  quf.1 and quf.4 are told, and a new intention is opened.
- C: A, plus one requirement for the guard and its failure messages.
- D: the remote requirement, `mode`, `chk`, and the remote tests are
  removed. The root bead's steer note is amended by the human.

## Orchestrator decisions (2026-12-03)

Recorded in `steer.md` and root DECISION 2. D1 is resolved as option
D (see the status at the top of this file). These decisions do not
accept a remote relay risk, because that journey is not in the profile.

- **O1. Decided.** Dedicated `browser-approval` purpose. A generic
  Challenge signature is not an approval. Direct-token URN behavior
  stays as it is. Reversal changes this profile only, before release.
- **O2. Decided.** Same-computer attachment is the app asking the
  operating system to open the issuer's attach page. Hypothesis H1
  and the leakage tests are still owed by quf.8. An unsuccessful
  spike returns the mechanism to the orchestrator. There is no
  automatic fallback that changes the security claim.
- **O3. Decided.** An unsigned ticket mint is acceptable. It creates
  no identity authority and no session. Issuance and storage stay
  bounded. A mint must not reveal whether an account exists, and a
  cap on a declared XID must not become an unrestricted lockout of
  that identity. The independent review checks those controls.
- **O4. Decided.** Signed approval evidence is kept while a session
  or refresh lineage derived from it is live, or while an issued
  token from it is still inside its validity window. No extra
  indefinite forensic store. After that, operator pruning is bounded.
  Internal session provenance stays separate from the raw signed
  transcript. The owner may read the evidence. No public or client
  claim, and no copy in the pairwise export. quf.8 pins the retention
  references and any grace the cleanup transaction needs.
- **O5. Decided.** Completion is at most once. If the completion
  commit succeeds and the response, session, or code is not issued,
  the person starts again. Nothing reports success before issuance.
  This is an availability tradeoff. It is not a durable-session
  guarantee. Independent review covers the commit and mint boundary
  and the revocation order.
- **O6. Decided.** `identikey-protocol` owns the application
  standard, the purpose tag, and the vectors. quf.8 publishes and
  implements this profile with the core and desktop integration.
  This node stages the reviewed contract only. No local protocol
  variant.
