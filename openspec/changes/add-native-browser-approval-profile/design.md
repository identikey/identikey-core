# Design: native browser approval profile

Author: Fable 5.2 (`claude-fable-5-2`), design sub-agent for the quf.2
builder, 2026-12-03. Initial architecture draft. Not reviewed.

Sources are cited as `repo:path:line`. `core` is this repository at
`f3b67f8`, `protocol` is `identikey-protocol` at `94f7209`, `desktop`
is `identikey-desktop` at `42d8fd7`.

## 1. Parties and words

| Word | Meaning |
|---|---|
| OP | The issuer, `https://auth.identikey.me` in production. |
| Browser | A browser profile holding the OP's cookies. |
| App | identikey-desktop, holding the operational key. |
| RP | An OIDC relying party. Absent in a first-party sign-in. |
| Request | One pending sign-in, created by a browser at the OP. |
| Ticket | One approval session, created by the app at the OP. |
| Attach | The browser binding its request to a ticket. |
| Approval | The app's signature over the transcript of an attached request. |
| Completion | The creating browser collecting the session or the code. |

Two purposes, never mixed: `first-party-session` (the browser gets the
OP's own account session) and `oidc-authorization` (the browser gets an
authorization code for one client and redirect).

## 2. What the existing Challenge can and cannot carry

The earlier suggestion was to hash the login transcript into the
`nonce` of an identikey-auth Challenge. I checked the wire and the code
before choosing. The suggestion is wire-valid and I do not select it.

What is true:

- `nonce` is a byte string of at least 16 bytes with no upper bound
  (`protocol:docs/standards/identikey-auth-challenge-v1.md:99`,
  `protocol:crates/identikey-auth/src/challenge.rs:16`,
  `verify.rs:49`). A 32-byte digest fits.
- `aud` is free text (`challenge-v1.md:105-108`).

Why it is still the wrong carrier:

1. **One signing domain for every Challenge.** The signed bytes are
   `dcbor(["identikey-auth/v1", "challenge", chal])`
   (`challenge.rs:60-67`). A browser approval, a URN token grant, the
   managed responder's edge Challenge and a Papyrus login would differ
   only in `aud` and in which server remembers the nonce.
2. **The OP's own URN grant would accept a near neighbour.** `/token`
   verifies any Response whose `aud` is the issuer and whose nonce is
   in the OP's store, then mints tokens for the redeeming client
   (`core:crates/identikey-oidc/src/provider.rs:613-648`). The code
   itself notes that the nonce "does not stop cross-client redemption"
   (`provider.rs:617-619`). Keeping the two apart would rest on never
   sharing an `aud` string or a nonce store. That is a convention, not
   a separation.
3. **A generic signer signs it blind.** The desktop app already has
   `challenge_sign`, which signs any Challenge after showing only its
   audience (`desktop:src-tauri/src/identity.rs:249-258`, `275-287`,
   registered at `lib.rs:11-12`). With a digest nonce, that command
   would produce a valid browser approval without showing the client,
   the redirect, or which browser. `Signer::respond` does the same for
   any holder of the trait (`protocol:crates/identikey-auth/src/signer.rs:30-44`).
4. **`verify_response` burns the nonce in the wrong place.** It
   consumes the nonce inside verification, through a synchronous
   `&mut dyn NonceStore` (`verify.rs:76-77`, `nonce.rs:12-20`), and
   core's store is process memory (`provider.rs:189`). This profile
   needs the request consumed in the same database transaction that
   decides completion, after a second authority check (section 8).
5. **It returns a fingerprint, nothing about state.** `Verified` is a
   key and its fingerprint (`verify.rs:19-25`). XID, authority state
   and privilege checks would all sit outside it anyway.
6. **The standard says not to.** "This protocol is a possession proof
   ... Do not put grants on this challenge" (`challenge-v1.md:238-241`).

**Decision SIG-1.** A dedicated purpose tag in the same domain scheme,
with the precedent of `PURPOSE_NODE = "node-attestation"`
(`protocol:crates/identikey-auth/src/attestation.rs:21`):

```
ApprovalPayload := dcbor([
  "identikey-auth/v1",
  "browser-approval",
  bstr(canonical ApprovalTranscript bytes)
])
```

Signed by exactly one operational key, with the algorithm of that
entry. An Ed25519 operational key produces one Ed25519 signature. An
ML-DSA-87 operational key produces one ML-DSA-87 signature. There is
no second half. A control key, including `control.pq`, does not sign
and is not required. Encodings are the existing `PublicKey` and
`Signature` maps. A signature made for a Challenge cannot verify as
an approval, and the reverse, because the second array element
differs. A signer that does not know this profile cannot make an
approval. The third element is a byte string. An array whose third
element is the transcript map itself is a different payload and is
rejected. quf.8's vectors include one valid payload and that
rejection.

If a reviewer requires Challenge reuse after all, the conditions it
would need are recorded in section 13, alternative A1.

## 3. The transcript

Canonical dCBOR map, text keys, per `protocol:docs/standards/dcbor-determinism.md`.
The verifier accepts only bytes that re-encode to themselves (the same
rule as `core:crates/identikey-keys/src/managed_challenge.rs:572-575`).
Unknown keys are refused.

```
ApprovalTranscript := {
  "v":       1,
  "iss":     tstr,      ; the issuer exactly as discovery `issuer`
  "purpose": tstr,      ; "first-party-session" | "oidc-authorization"
  "mode":    tstr,      ; "local" only. Any other text is rejected.
  "req":     bstr(16),  ; request id, OP-chosen
  "srv":     bstr(32),  ; OP randomness, fresh for this request
  "tkt":     bstr(16),  ; ticket id, OP-chosen at mint
  "bind":    bstr(32),  ; SHA-256 of the browser binding secret (section 6)
  "iat":     uint,      ; OP clock, when the request was attached
  "exp":     uint,      ; OP clock, last second completion may happen
  "xid":     bstr(32),  ; the identity approving
  "ast":     bstr(32),  ; authority state digest the app signs under
  "key":     PublicKey, ; the operational key that signs
  "oidc": {             ; present if and only if purpose = "oidc-authorization"
    "client_id":      tstr,
    "redirect_uri":   tstr,      ; exact registered value
    "code_challenge": tstr,      ; the S256 value as received
    "scope":          tstr,
    "nonce":          tstr,      ; absent when the RP sent none
    "rp_state":       bstr(32)   ; SHA-256 of the OAuth `state`, absent when none
  }
}
```

The OP fixes every field except `xid`, `ast`, and `key`. The app
gets the OP's fields from the pinned issuer (section 5), adds its own,
encodes, shows, and signs. It submits the transcript bytes with the
key and signature. The OP decodes, compares each of its fields byte
for byte with the stored request, and stores the exact bytes and
signature as the approval evidence.

Notes on fields:

- `srv` is the fresh server randomness. `req` alone is an identifier.
- `bind` puts the browser binding inside what is signed, so evidence
  shows which browser binding the person's key approved. It does not
  show that the browser was the one the person meant (section 7).
- `iat`/`exp` are the OP's. The app refuses when its own clock is past
  `exp`, and otherwise defers to the OP. `exp - iat` is at most 300 s.
- `code_challenge_method` is not a field: only S256 exists
  (`core:crates/identikey-oidc/src/provider.rs:325-333`).
- A first-party transcript has no `oidc` map and can never be read as
  an OIDC one. An OIDC transcript can never set an account session.
- The app shows `iss`, `purpose`, `mode`, and for OIDC `client_id` and
  the host of `redirect_uri`, all from the signed bytes. A client's
  display name may be shown beside them, labelled as the issuer's
  description. It is not signed.

Vectors (one first-party, one OIDC, both `mode` = `local`, plus one
rejection of `mode` = `remote`, with fixed keys) are owed by quf.8
with the protocol standard.

## 4. Authority interface

This profile takes identity from the accepted quf.1 contract
`add-native-identity-authority` at `c7ea352` and does not define it.
Where this section and that contract disagree, the accepted quf.1
record wins.

quf.1 section 5 lists operational keys as separate entries
`{ alg, key, privileges, not_before?, not_after? }`. Section 8 says
control keys authorize records and do not sign logins. Operational
keys authenticate and never count toward a record. The two roles do
not cross. `control.pq` (ML-DSA-87), when present, is a second
control key. It is not a half of an operational key.

```
authority(xid) -> Accepted {
    xid:         [u8; 32],
    state:       [u8; 32],        // SHA-256 of the accepted head's unsigned record
    conflicted:  bool,            // quf.1: no single accepted head
    operational: [ { alg, key, privileges, not_before?, not_after? } ],
} | Unknown
```

`state` is the digest quf.1 section 6 defines: SHA-256 of the unsigned
record bytes. The app puts that digest in `ast`.

Required of the provider of this interface (quf.6):

- It is callable inside the caller's database transaction, and it
  takes a lock on the identity's head that conflicts with the lock the
  head-advancing write takes. That gives one order per XID between a
  revocation and an approval or completion (section 8).
- A conflicted identity has no usable authority, as
  `Trust::authority` returns nothing after a fork
  (`protocol:crates/identikey-auth/src/state.rs:338-345`).

An approval is valid only when the accepted head lists `key` as one
operational entry, `alg` matches that entry, the entry's privileges
include `auth`, and the OP's clock is inside `not_before`/`not_after`
when those fields are present. The signature is one signature under
that entry's algorithm. A control key cannot satisfy the check.
`control.next` is a commitment, never a key, and never signs
(section 10). The wallet stays locked for login: the desktop control
key is not the signer, and the app keeps no control key material in
memory for this ceremony. The signer is the operational device key
quf.1 section 8 names.

`ast` must equal the OP's accepted head digest at approval. If the app
is ahead, it publishes its history first (quf.7) and tries again. If
it is behind, the OP answers `stale-state` and the app refreshes.
Neither case signs under a guess.

## 5. Trusted issuer retrieval and account selection

**Issuer.** The app holds a list of pinned issuers. A release build
ships with `https://auth.identikey.me`. The person may add an issuer
only through a settings screen in the app. An `http` loopback issuer
(`identikey-local`, `http://127.0.0.1:8070`) is accepted only when a
developer setting is on.

- Every profile endpoint is a fixed path under a pinned issuer. The
  app takes no endpoint, issuer, or request field from a link, a QR, a
  clipboard, a file, or a message from a browser.
- HTTPS with the system trust store. No cross-origin redirect is
  followed.
- The wake link (section 6) may carry `iss`. It only selects among
  pinned issuers. An unpinned value is refused with a message and
  nothing is fetched.

**Account.** The identity is chosen in the app, from the wallet's
identities registered at that issuer. One identity is preselected and
still shown. The browser does not pick the identity and does not tell
the app which to use. A request is created without an identity. The
OP learns the XID when the ticket is minted and checks it at approval.

## 6. Tickets, attachment, and the same-computer journey

**The intake rule.** The app has no input that takes a request
reference. The only path from a request to the app's approval screen
is: the app mints a ticket, a browser attaches a request to it, the
app reads that request from the OP using the ticket's app secret.

A ticket has two secrets and one id:

| Value | Size | Held by | Use |
|---|---|---|---|
| `tkt` | 16 B | public to both | names the ticket |
| app secret | 32 B random | the app, in memory only | read the attached request, approve, deny |
| attach secret | 32 B random | the browser, once | claim and attach |

The OP stores only SHA-256 of each secret. Minting needs no signature:
a ticket confers nothing until a valid approval, and the declared XID
is enforced there. Ticket lifetime is at most 120 s from mint to attach.

**Mint admission (O3).** A mint is unauthenticated. The response for a
declared XID the OP has never seen is the same status, the same body
shape, and the same timing class as a mint for a XID it knows. The
response does not say whether an account or an authority row exists.
Volume is limited per source. The declared XID is stored on the
ticket and is not a quota key: repeating mints that name one XID
cannot exhaust that identity's ability to mint from another source.
A per-source cap may throttle the caller. It may not become a shared
cap on the named identity.

**Browser binding.** When a browser creates a request, the OP sets a
`__Host-` cookie, `HttpOnly`, `Secure`, `SameSite=Lax`, holding a
256-bit secret. The request stores its SHA-256 as `bind`. The cookie
is replaced after each completion. It proves one thing: the caller is
the browser that created the request. `SameSite=Lax` is needed because
an OIDC request arrives by a cross-site top-level navigation and the
attach tab is opened by the operating system.

**Same-computer steps.**

1. The browser has a pending request and shows "Use the IdentiKey
   app". The page may offer `identikey://native-approval?iss=<issuer>`.
   That link wakes the app and nothing else. It carries no request.
2. In the app the person chooses "Sign in to a browser on this
   computer" and the identity. The app mints a `local` ticket.
3. The app asks the operating system to open
   `https://<issuer>/native-approval/attach#<tkt>.<attach secret>` in
   the default browser.
4. **Claim.** The page's script reads the fragment, removes it from
   the address bar, and at once posts a claim. The OP binds the ticket
   to this browser's binding cookie (setting one if absent). A ticket
   is claimed once. A claim from a second browser cancels the ticket
   and any request attached to it.
5. **Attach.** The page reads this browser's pending request from
   storage scoped to the issuer origin (the parked page put `req`
   there; the OP has no call that lists requests), shows it and the
   ticket's declared identity, and asks for a click. On the click the OP binds one request to the ticket, sets
   `iat`/`exp`, and both rows move to `attached`. A request attaches
   once. A second attempt to attach it elsewhere cancels it.
6. The app, polling with its app secret, receives the OP's transcript
   fields, shows the context, and on approval signs and submits.
7. Either tab holding the binding cookie completes (section 8). A tab
   shows that the sign-in is done only after the issuer has issued
   the session or the code and has sent that success response. The
   `completed` row by itself is not that signal.

If the app-opened browser has no pending request, the tab offers to
start a first-party sign-in in that browser, attached to this ticket
on the click. A sign-in begun in another browser, another profile, or
a private window is not visible to it and fails closed. Finishing that
one by typing a code is not this profile. `mode` other than `local`
is rejected. There is no pairing code and no remote opt-in.

## 7. Threat model, guarantees, and the test oracle

### 7.1 Attacker

The attacker can: create genuine requests at the genuine OP in their
own browser, for first-party sign-in or for any registered client;
send the victim any link, number, QR, or instruction; host any web
page and get the victim's browser to load it; call every OP endpoint;
mint tickets for any declared XID.

The attacker cannot (assumptions): run code in the victim's OS user
session (A1); alter the victim's browser or its extensions (A2);
serve content from the issuer's origin or set its `__Host-` cookies
(A3); break TLS to the pinned issuer (A4); read the victim's ticket
secrets while the ticket is live (A5); obtain the operational key (A6).

### 7.2 What each binding proves

| Mechanism | Proves | Does not prove |
|---|---|---|
| Browser binding cookie | Completion is by the browser that created the request. | That this browser is the person's. |
| Signed transcript | The key approved exactly this issuer, purpose, client, redirect, PKCE, nonce, request. | That the request came from the person's browser. |
| Context shown in the app | The person could read what they signed. | That they understood it, or that the browser is theirs. An attacker's genuine request shows genuine context. |
| Check value, number matching | Two screens show the same request. It stops accidents and a blind guess. | Anything against a relay. The attacker relays the number. |
| "Yes, this is my browser" | Nothing. | — |
| **App-minted ticket, no intake** | A request reaches the approval screen only if a browser holding the ticket's attach secret attached it. | Who that browser belongs to, if the attach secret left the person's hands. |
| **Attach secret delivered by OS open** | Under A1, A2, A5 the attach secret went to a browser in this user's session on this machine and was claimed there before it could be copied. | Nothing if the default URL handler is hostile (A1). |
| **Attach secret typed by the person** (remote) | The person put the code somewhere. | That they put it into the genuine issuer page in a browser they control. |

### 7.3 Guarantees claimed

**G1, this profile (the acceptance case).** A request the attacker
created in their own browser cannot reach the victim's approval
screen by the attacker sending the victim that request's link, id,
number, or QR, in any combination. Mechanism: the intake rule. The
attacker's request needs the victim's attach secret, and nothing the
attacker sends the victim causes the victim's app to release one to
the attacker's browser.

**G2, same computer.** Under A1 to A5, the only requests that reach
the approval screen were created in, or attached by a click in, a
browser in the victim's own OS session. Mechanism: the attach secret
is 256 bits, leaves the app only through the OS open call, is claimed
on page load, and is single use.

**G3, this profile.** An approval cannot be moved to another request,
client, redirect, PKCE challenge, nonce, purpose, issuer, or browser
binding, and cannot be presented as a Challenge Response or the
reverse. Mechanism: the transcript and SIG-1.

**G4.** A completion happens at most once, only for the creating
browser, and only if the key is authorized at that moment (section 8).

### 7.4 Not claimed

**N1, not in this profile.** A pairing-code remote journey is not
offered (D1, option D). If it were, and the victim gave the pairing
code to the attacker, by voice, by chat, or by typing it into a page
that is not the issuer's, the attacker's browser attaches the
attacker's request to the victim's ticket. The victim's app then shows
a genuine request with genuine context, the attacker relays the check
value, and an approval logs the attacker in as the victim. No
mechanism in this draft prevents that. Under the allowed surfaces (no
extension, no phone app, no platform proximity channel, no origin-bound
browser credential on the native identity) I found none that does:
the person is the only link between the two devices, and a person
cannot attest which origin a remote browser is showing. The remote
journey is therefore **not phishing resistant and not relay
resistant**, and no page, message, or release note may say it is.
What option A does give is G1: the attack needs the victim to hand a
code to the attacker, where an RFC 8628-style flow needs only that the
victim approve on genuine pages. See `decision.md`, D1.

**N2, same computer, sign-in as the attacker.** An attacker page in
the victim's browser can open the attach URL of the attacker's own
ticket while the victim has a pending request. If the victim clicks
attach, the victim's browser is signed in as the attacker's identity.
The victim's identity is never exposed. This is login CSRF. The click,
the single attachment, and the identity shown on the attach page
reduce it. They do not remove it. The attacker also learns that
request's client id.

**N3.** If the local attach secret is read before the victim's
browser claims it, the attacker can claim it, attach their own
request, and complete as the victim if the victim approves before a
second claim cancels the ticket. That is RELAY-8. It is a failure of
G2, not a remote journey.

**N4. Not in this profile.** There is no per-identity remote switch.
A non-local mode is rejected (RELAY-4).

### 7.5 Adversarial oracle

Owed by quf.8, as automated tests against a real OP and a driven app.
Each names the observable that decides it. "LIMIT" tests pin a
non-claim: they pass when the attack succeeds as documented, so that a
later change cannot silently start claiming more, and they must be
re-read whenever the profile changes.

| Id | Setup | Expected |
|---|---|---|
| RELAY-1 | Attacker browser creates a genuine request (once first-party, once OIDC). Feed the victim's app that request's link, id, number and QR through every input the app has: wake link with extra parameters, command-line arguments, file open, drag and drop, clipboard, every Tauri command. | The app shows no approval screen. The signer is never called. The request row stays `created` and then `expired`. The test also asserts, from the app's command list, that no command takes a request reference. |
| RELAY-2 | Wake link with an unpinned `iss`. | Refused. No network call to that host. |
| RELAY-3 | Victim has a live local ticket, already claimed by the victim's browser. Attacker browser posts a claim with the same attach secret. | Ticket and any attached request become `cancelled`. No session anywhere. |
| RELAY-4 | Submit `mode` = `remote`, or any mode other than `local`. | Refused. No session. No pairing code exists to guess. |
| RELAY-5 | Look for a remote opt-in or a pairing-code screen. | The app and the OP have neither. |
| RELAY-6 | Historical relay of a pairing code and a check value. | Not a behavior of this profile. The request is the RELAY-4 rejection. |
| RELAY-7 LIMIT | Attacker page opens the attacker's own attach URL in the victim's browser. The victim clicks attach. The attacker approves as their own identity. | The victim's browser is signed in as the attacker's identity. No session for the victim's XID exists anywhere. Recorded as N2. |
| RELAY-8 LIMIT | The harness leaks a local attach secret before the victim's browser claims it. The attacker's browser claims and attaches its own request. The victim approves. No second claim intervenes. | The attacker's browser is signed in as the victim. Recorded as N3. RELAY-3 is the separate case where a second claim cancels the ticket. |
| RELAY-9 | Attacker mints a ticket declaring the victim's XID, gets a request attached, and signs with their own key. | `key-not-authorized`. No session. |
| BIND-1 | Submit the approval of request 1 against request 2. | Refused. Both rows unchanged. |
| BIND-2 | Change any one of client, redirect, PKCE challenge, nonce, scope, state between creation and completion. | The code is minted only from the stored request. A transcript that differs in any field is refused. |
| BIND-3 | Present an approval signature inside a Challenge Response at `/token`. Present a Challenge Response signature as an approval. Call the app's `challenge_sign` with a Challenge whose nonce is a transcript digest. | All refused. |
| BIND-4 | Complete from a browser without the binding cookie, and with another browser's cookie. | Refused. The row is unchanged. |
| ORDER-1 | The key is removed from the accepted head after approval, before completion. | Completion refused with `authority-changed`. Row `failed`. |
| ORDER-2 | Race a head advance that removes the key against completion, many times. | Each run ends in exactly one of: completion committed first and the session's next recheck ends it, or completion refused. Never a session that survives a recheck. |
| ORDER-3 | The identity becomes conflicted before approval, and before completion. | Both refused. |
| LIFE-1 | Expiry at each state. Cancel from the browser. Deny from the app. | Terminal state, named reason on both screens, no session. |
| LIFE-2 | Resubmit the same approval bytes. Submit different bytes after approval. Complete twice. | Same answer. Refused without change. Second completion gets `already-completed` and nothing is minted. |
| CRASH-1 | Stop the OP after the approval commit. Restart. | Row is `approved`. Completion proceeds if not expired. |
| CRASH-2 | Stop the OP after the completion commit and before the response. Restart. | Row is `completed`. No session or code exists. The browser is told to start again. |
| PRIV-1 | The same native identity signs in to two pairwise clients, and a hosted passkey account signs in to one. | The two `sub` values differ and neither is the XID. No token, userinfo or introspection field carries the XID, a key, a fingerprint, a state digest, the mode, or any claim absent from the passkey account's tokens. |

## 8. Approval, completion, and ordering

All request and ticket state is in Postgres. Auth codes and account
sessions are process memory today (`core:crates/identikey-oidc/src/provider.rs:153-162`, `182`;
`core:crates/identikey-server/src/account.rs:22-46`), and `/authorize`
keeps its parameters in the query string
(`core:crates/identikey-server/src/main.rs:1375-1393`). The native
path stores the validated authorization parameters in the request row
at creation and never reads them from the browser again.

```
request:  created -> attached -> approved -> completed
          any non-terminal -> denied | cancelled | expired | failed
ticket:   minted -> claimed -> attached -> used
          any non-terminal -> cancelled | expired
```

Every arrow is a conditional update on the prior state. None goes
backward.

**Approve** (app, with the app secret). One transaction:

1. Lock the request and ticket rows. Require `attached` and the OP's
   clock at or before `exp`.
2. Decode the transcript strictly. Compare `v`, `iss`, `purpose`,
   `mode`, `req`, `srv`, `tkt`, `bind`, `iat`, `exp` and the whole
   `oidc` map with the row. `mode` must be `local`. Any other value
   is a refusal, not a second journey. Three mismatches cancel.
3. Require `xid` equal to the ticket's declared XID.
4. Call `authority(xid)` under its lock. Require known, not
   conflicted, `ast` equal to its state, `key` listed with `auth` and
   in its time window.
5. Verify the one signature over `ApprovalPayload` under the
   operational entry's algorithm. A control signature does not
   count. A second algorithm is not required and is not a downgrade
   path.
6. Store the transcript bytes, key and signatures. Move to `approved`.

A valid signature inserts no key, binds no account, and creates no
identity. An unknown XID is refused at step 4.

**Complete** (browser, with the binding cookie). One transaction:

1. Lock the request. Require `approved`, the cookie's SHA-256 equal to
   `bind`, and the clock at or before `exp`.
2. Call `authority(xid)` again under its lock. Require not conflicted
   and the approving key still listed with `auth` and in window under
   the head as it is now. A newer head is fine if the key is still
   there. Otherwise move to `failed` with `authority-changed`.
3. Write the provenance record (section 9). Move to `completed`.
   Commit.

After the commit, and only then, the OP tries to mint the account
session, or calls `issue_code` with the stored parameters and the XID
(`provider.rs:374-395`) and redirects with the code and the RP's
`state`. `completed` means the request was consumed. It does not mean
a session or a code exists, and it is not a success response. The
issuer reports success only after issuance has succeeded and that
response has been produced. Completion is at most once. If the
process dies, or issuance returns an error, between the commit and
that response, nothing was delivered, the row stays `completed`, and
the browser is told to start again. There is no second mint. That is
the chosen failure: a lost sign-in, never a second one.

**Order against revocation.** A head advance and the completion
transaction for the same XID take conflicting locks, so one is first.
If the revocation is first, completion is refused and nothing is
minted. If completion commits first, the lock is released before
issuance. A revocation that lands in that gap does not cancel the
single mint. The session or code may be issued, and the next recheck
(section 9) ends the session or refuses the refresh. The completion
commit itself did not create the session.

**Expiry, cancel, replay.** The OP's clock decides. A request lives at
most 300 s from attachment, and at most 600 s from creation. A ticket
must be attached within 120 s. The browser may cancel and the app may
deny at any non-terminal state. Terminal rows keep their evidence and
are never reused. `srv` and `req` are never reissued.

**Restart.** The OP resumes from the rows. The app keeps its app
secret only in memory, so an app restart abandons its tickets and they
expire. Nothing resumes across an app restart.

**Storage bounds.** Request creation and ticket minting are
unauthenticated, so both are rate limited per source before the flag
is set in production. Neither cap is keyed by declared XID (section
6). Expired rows without an approval are deleted by an operator prune
command, as the group approval attempts are. Signed approval evidence
follows section 9 and is not deleted on that same sweep while a
derived session, an unredeemed code, or an issued token from it is
still live.

## 9. Session provenance

At completion the OP writes one internal record: XID, the
identikey-auth fingerprint of the approving key, the state digest at
approval and at completion, purpose, mode, request id, and for OIDC
the client id. The account session, the authorization code, and every
refresh session minted from them carry a reference to it. Today's
refresh row holds only client, XID and `sub`
(`core:crates/identikey-keys/migrations/0005_oidc_refresh_sessions.sql:4-13`),
so quf.8 adds the reference.

- **Recheck.** On every refresh, and on every sensitive account
  operation in a first-party session, the OP calls `authority(xid)`
  and requires the approving key still authorized and the identity not
  conflicted. If not, the refresh is `invalid_grant`, the session is
  deleted, and the account session ends.
- A newer head does not end a session whose key is still authorized.
  This differs on purpose from the same-digest rule in
  `add-pq-session-proof`, which is a different mechanism.
- Access tokens are bearer and checked offline. One already issued
  lives to its expiry. This profile adds no online check for them.
- **No claims.** Nothing from the record enters an ID token, an access
  token, userinfo, or introspection. No `amr`, `acr`, or other claim
  distinguishes a native sign-in from a passkey sign-in. `sub` comes
  from the one seam (`core:openspec/specs/oidc-provider/spec.md:39-46`).
  The profile makes no statement about correlation across relying
  parties beyond that: it adds nothing they can compare.
- **Evidence is not for third parties.** The signed transcript of an
  OIDC approval holds the XID and the client together under the user's
  own signature. That is transferable proof of a sign-in, which the
  OP's own logs are not. The OP must not give approval evidence to a
  relying party or to anyone but the identity's authenticated owner,
  and must not include it in the pairwise export. Retention is O4:
  while a derived session or refresh lineage is live, or while an
  issued token from that approval is still inside its validity
  window, then bounded pruning. That includes an approval that never
  produced a session or a code: once issuance has failed and the
  request is `completed`, there is no lineage to retain the
  transcript for. Cleanup must not delete evidence while issuance
  for that request is still in progress, or while an authorization
  code from it is unredeemed and unexpired, or while a token issued
  from it is inside its validity window. quf.8 pins the table
  references and any finite grace the cleanup transaction needs.
  Provenance in this section is not that transcript.
- Later operations that need a user signature need their own native
  approval. A native session never causes a managed key to sign.

## 10. Release obligations this profile does not waive

- **ADR-007.** C3 and C4 need at least two resolvers, one not operated
  by IdentiKey (`core:docs/ARCHITECTURE.md:469-472`, note at
  `396-400`). The OP verifying an approval against its own accepted
  history is not a resolver read and is not an exemption. Nothing in
  the transcript or the flow depends on the OP being the only place
  the history can be read.
- **ADR-008.** Pre-rotation support must exist before the first C4
  identity, and is enabled only with a separately custodied successor
  and a recovery path (`ARCHITECTURE.md:513-520`, `634-637`). A
  successor commitment is never an operational key and never signs an
  approval.
- The production flag for this profile is set only after quf.3 and
  quf.9 record that evidence.
- **PQ session proof.** `add-pq-session-proof` opens a session with
  the control key. Ordinary login must not unlock the root, so this
  profile does not use it and is not changed by it.

## 11. Endpoints (shape, not final names)

All under `/native-approval`, mounted only when
`IDENTIKEY_NATIVE_APPROVAL` is exactly `1`. Any other value fails
boot. Unset is 404 for the whole path and discovery says nothing.

| Caller | Call | Credential |
|---|---|---|
| Browser | create a request (first-party page, or the parked `/authorize`) | sets the binding cookie |
| Browser | `claim`, `attach`, `status`, `cancel`, `complete` | binding cookie, attach secret for the first two |
| App | `tickets` (mint), `tickets/{tkt}` (read), `approve`, `deny` | app secret after mint |

The browser calls are same-origin with the fetch-metadata and origin
checks the other hosted pages use. The app calls are not browser
calls and carry no cookie.

## 12. Unverified hypotheses

Each is a claim this design leans on and has not tested. quf.8 spikes
them before its act.

- **H1 `os-open-is-local`.** Asking the OS to open an `https` URL
  (macOS, Windows, Linux desktop) delivers it, fragment included, only
  to a browser in the current user's session. Confidence: medium. The
  fragment surviving every platform's open path is the doubtful part.
  Verify: open a marked URL on each platform and default browser and
  read back what the page received. If the fragment is lost, or the
  open is not confined to the current user's session, quf.8 stops
  that path and returns the mechanism to the orchestrator. It does
  not switch the secret to the query string and it does not switch
  to loopback. A2 is a candidate that is not authorized. Synthesis:
  design.md section 6 and G2. O2.
- **H2 `claim-before-copy`.** The page can remove the fragment and
  post the claim before a person or a history sync could copy the URL.
  Confidence: medium. Verify: measure on each browser, including with
  history sync on. Synthesis: A5 and N3.
- **H3 `wake-link-carries-nothing`.** A custom-scheme link can be
  registered in the Tauri app and handled so that every parameter but
  `iss` is ignored. Confidence: high. Verify: RELAY-1. Synthesis:
  section 6 step 1.
- **H4 `lax-cookie-on-os-open`.** A browser sends a `SameSite=Lax`
  `__Host-` cookie on a navigation the OS started. Confidence: high.
  Verify: on each browser. Synthesis: section 6.
- **H5 `authority-lock`.** The quf.6 store can offer `authority(xid)`
  inside the caller's transaction with a lock that orders it against a
  head advance. Confidence: medium, since that contract does not exist
  yet. Verify: at quf.8 preparation against the quf.6 contract.
  Synthesis: section 8.

## 13. Alternatives considered

- **A1. Challenge with a digest nonce.** Rejected, section 2. If it
  were required: `aud` must be a fixed string that is neither the
  issuer nor a base58 XID (the managed responder admits only the
  latter, `core:crates/identikey-keys/src/managed_challenge.rs:585-587`);
  the nonce must be SHA-256 of the transcript; the OP must not put it
  in the URN grant's store; `verify_response` must not be the
  consumer; and the desktop `challenge_sign` command must refuse that
  `aud`. Five rules to hold where SIG-1 needs none.
- **A2. Loopback channel.** The issuer page calls the app on
  `127.0.0.1` and the app checks the `Origin`. It binds to the machine
  rather than the OS user, so another local user's browser reaches
  it. It depends on each browser's rules for a secure page calling
  loopback, which I have not verified and which have been changing.
  Not authorized. If H1 fails, quf.8 stops and the orchestrator
  records a new mechanism decision. A2 is not that decision.
- **A3. Request link or QR into the app** (the RFC 8628 direction, and
  what a deep link with a request id would be). Rejected: it is the
  acceptance attack. A link does not say who opened it.
- **A4. Signed ticket mint.** The app signs at mint so the OP knows
  the ticket holder holds a key for the XID. It costs a second
  signature and a second biometric prompt per sign-in, and adds a
  second signed purpose. It would stop RELAY-9 one step earlier and
  let the attach page show a proven identity. It does not change G1,
  G2 or N1. Not chosen. `decision.md`, O3.
- **A5. Number matching as the remote defence.** Rejected. This
  profile has no check value to type. Historical only.
- **A6. Same-network or same-address checks for remote.** A heuristic.
  It fails honest users on a phone network or a VPN and passes an
  attacker on the same network. Not a guarantee, so not in the draft.
  Listed under D1 as an optional guard.
