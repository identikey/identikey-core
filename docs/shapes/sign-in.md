# Sign-in architecture: the app, the passkey, and the hosted OP

**Status:** Shape, live. 2026-12-03. Written from a discussion between Duke
and Fable 5.2. It sits above the OpenSpec changes: it chooses among
journeys, and the changes pin the contract of each one. It is not a wire
specification and it does not claim that anything here has shipped. A shape
is the stage before `intend` (Intention plugin, `shape`); build a Direction
row with `intend --extract-from docs/shapes/sign-in.md`.

Each statement below is one of three kinds, and is marked:

- **Decided** — Duke said it on 2026-12-03.
- **Direction** — agreed in outline; needs its own intention, contract, and
  review before anything is built.
- **Open** — not designed.

Companions: [`custody-ladder.md`](../custody-ladder.md) (rungs and access
levels), [`native-self-custody.md`](../native-self-custody.md) (identity
history and the first native slice), and the changes
`add-native-identity-authority` (quf.1) and
`add-native-browser-approval-profile` (quf.2).

## 1. The bar

A person who has never heard of a private key installs one of our apps and
signs in to things. They are not asked to choose a security level, and they
are not shown a warning they would need to understand cryptography to weigh.

Three rules follow, all **decided**:

1. **No journey ships with a warning in place of a mechanism.** If a journey
   can be completed by an attacker who talks the person through it, it is not
   offered to ordinary users behind a switch. It waits for a mechanism.
2. **Each piece stands alone.** The desktop app alone is secure and usable.
   The mobile app alone is secure and usable. A browser extension may improve
   a journey and is never required for one.
3. **Minimal choices, minimal clicks.** Where two mechanisms would both work,
   the person is not asked which. The software picks.

## 2. Trust map

The hosted OP at `auth.identikey.me` is our software, and so is the app. That
gives two of the three legs. The third is a browser tab, which is not ours.

```mermaid
flowchart LR
    subgraph ours_local["Ours, on the person's device"]
        APP["IdentiKey app<br/>holds the control key<br/>and the device key"]
    end
    subgraph ours_cloud["Ours, in the cloud"]
        OP["Hosted OP<br/>auth.identikey.me"]
    end
    subgraph theirs["Not ours"]
        TAB["Browser tab<br/>showing the OP's page"]
        RP["Other websites<br/>(relying parties)"]
    end

    APP <-->|"Leg 1: pinned issuer, signed approval"| OP
    OP -->|"Leg 2: OIDC, tokens only"| RP
    TAB <-.->|"Leg 3: the gap<br/>closed only by the platform"| OP
    TAB -->|"redirect with code"| RP
```

| Leg | Ends | How it is secured | State |
|---|---|---|---|
| 1. App to OP | Ours, both | The app pins the issuer and signs. The OP verifies against the identity's authority history. | Solved by quf.1 and quf.2 |
| 2. OP to websites | Ours to theirs | OIDC. A website receives tokens and never a key. | Solved, in production |
| 3. Browser tab to OP | Theirs to ours | Only the browser platform can tell a key which origin is asking. | The gap |

Two consequences:

- **Pinning works only where both ends are our software.** In leg 1 there is
  no lookalike for an attacker to stand in. In leg 3 the person cannot tell
  our page from a copy, and the OP cannot tell which browser the person is
  sitting at. No code typed by a person fixes that, because a person can be
  told to type it somewhere else.
- **Because the OP is ours, leg 3 has to be closed for one origin only.**
  Every website that signs in through the OP inherits it. This is what
  running the hosted OP buys.

The tools that close leg 3 are the ones where software, not the person,
carries the origin:

| Tool | Who carries the origin | Needs |
|---|---|---|
| The app opens the browser itself | The operating system, on one machine | The app on that computer |
| A passkey (WebAuthn) | The browser platform | A passkey this identity has admitted |
| A passkey on a phone, by QR | The platform, plus its own Bluetooth proximity check | A phone holding the passkey |
| A browser extension talking to the app | The extension | The extension and the app; an add-on, never required |

## 3. Key ladder

**Decided:** a passkey is the root of *browser sessions*. It is not the root
of the identity. The root of the identity is the control key in the app.

```mermaid
flowchart TD
    CK["Control key<br/>in the app's wallet, locked by default<br/>Ed25519, optional ML-DSA-87"]
    REC["Authority history<br/>one record chain per identity (quf.1)"]
    DK["Device key<br/>operational, privilege: auth<br/>signs browser approvals"]
    PK["Passkey(s)<br/>operational, sign-in only<br/>bound to auth.identikey.me by the platform"]
    SESS["Browser session at the OP"]
    TOK["OIDC tokens for websites"]

    CK -->|"signs every record"| REC
    REC -->|"lists"| DK
    REC -->|"lists (direction)"| PK
    DK -->|"approves"| SESS
    PK -->|"signs in"| SESS
    SESS -->|"OP mints"| TOK
```

| Key | Where it lives | May do | May not do |
|---|---|---|---|
| Control key | The app's wallet, unlocked on purpose | Admit and revoke every other key; rotate itself | Sign a login (quf.1 section 8) |
| Device key | The app, per device | Approve a browser sign-in (quf.2) | Change the authority history |
| Passkey | Wherever the person's passkey provider keeps it | Sign in a browser at the OP's origin | Change the authority history; admit another key; stand in for the app on a sensitive action |

This matches quf.1 as accepted: operational keys authenticate and never count
toward a record, and control keys authorize records and never sign a login.
A passkey is a second kind of operational key, not a new role.

What it means for the person:

- **Signing in** needs a touch or a glance. It never unlocks the wallet.
- **Changing who can sign in** (adding a browser, adding a device, revoking
  one) needs the app, with the wallet unlocked.
- **A stolen or synced passkey is bounded.** It can open sessions until the
  app revokes it. It cannot take the identity.

This is why a passkey kept in Apple's or Google's keychain is tolerable even
though it is not what we prefer: it is a revocable sign-in key, not the root.
WebAuthn leaves the choice of provider to the person. **Direction:** accept
any passkey, show in the app whether each one is synced or bound to one
device (the authenticator reports this in its backup flags), and make
revoking one a single action.

## 4. Journey matrix

| # | Situation | Mechanism | What the person does | Guarantee | State |
|---|---|---|---|---|---|
| J1 | Same computer, app installed | The app opens the browser and approves the request it attached | One click in the app | An outsider cannot push a request at the person, and cannot attach their own browser (quf.2 section 7, subject to hypothesis H1) | First release (quf.2, quf.8) |
| J2 | Keep that browser signed in later | The app admits a passkey for that browser into the authority history | Unlock the app once, touch once | The passkey is listed by a record the control key signed | Direction |
| J3 | That browser, any later day | Passkey | Touch or glance | Origin-bound by the browser platform | Direction; the hosted page already does this for managed accounts |
| J4 | Another computer, phone in hand | Passkey on the phone, by the platform's QR flow | Scan, approve on the phone | Origin-bound, with the platform's proximity check | Direction; best with our mobile app as the provider |
| J5 | Another computer, no phone and no passkey there | None | — | — | **Decided:** not offered. No pairing-code journey. |
| J6 | A second app joins (phone joins desktop) | Code or QR between our two apps, then a record signed by the control key | Type or scan once | Both ends are our software and pin the issuer; a proximity check can be added | Direction |
| J7 | Leave the hosted account for the app | The app's control key takes over the same XID; the existing passkey stays as a sign-in key | Install, confirm | Same `sub` (ladder invariant I1) | Open, see section 8 |
| J8 | The only device is lost | — | — | — | Open, see section 8 |

J5 is the answer to decision D1 of quf.2. The pairing-code journey for a
remote browser is the one an attacker can talk a person through (RELAY-6),
so by rule 1 it is not shipped behind a switch. It is also narrow in
practice: with only a desktop app, the person must be at both computers at
once. "I am at some other computer" is the phone's journey, J4.

Typing a code survives in exactly one place, J6, where it introduces one of
our apps to another. That is rare, deliberate, and done with both devices in
hand.

## 5. The journeys

### J1. Same computer: the app approves a browser

Contract: `add-native-browser-approval-profile`, design sections 5 to 8. This
is the summary only.

```mermaid
sequenceDiagram
    actor P as Person
    participant A as App
    participant O as OP
    participant B as Browser (default, same machine)

    P->>A: Sign in to a browser on this computer
    A->>O: mint ticket (app keeps the app secret)
    A->>B: OS opens issuer/native-approval/attach#ticket.secret
    B->>O: claim ticket, bind to this browser's cookie
    P->>B: click to attach the pending sign-in
    O-->>A: transcript fields (issuer, purpose, client, browser binding)
    A->>P: show what is being approved
    P->>A: approve
    A->>O: transcript + device-key signature
    O->>O: check authority head, consume the request, one transaction
    O-->>B: session, or authorization code for the website
```

The secret that ties the browser to the app never leaves the machine and
never passes through the person. The device key signs. The wallet stays
locked.

### J2. Admitting a passkey for a browser (direction)

The first approval in a browser should end with that browser able to sign in
by itself next time. Target experience: one unlock of the app, one touch,
and after that only J3.

```mermaid
sequenceDiagram
    actor P as Person
    participant A as App
    participant O as OP
    participant B as Browser (signed in by J1)

    B->>P: Use a passkey on this browser next time?
    P->>B: yes
    B->>O: WebAuthn create, RP ID auth.identikey.me
    O-->>A: candidate passkey, over the pinned channel of this session
    A->>P: Add a passkey for this browser? (shows provider, synced or not)
    P->>A: unlock the wallet, confirm
    A->>O: next authority record listing the passkey, control-signed
    O->>O: verify record, advance the head
    O-->>B: passkey is live
```

The passkey becomes usable only when a record signed by the control key
lists it. The OP cannot admit one by itself, and a session cannot admit one.

### J3 and J4. Signing in with a passkey (direction)

```mermaid
sequenceDiagram
    actor P as Person
    participant B as Browser (any computer)
    participant PH as Passkey holder (this browser's platform, or a phone)
    participant O as OP

    B->>O: sign in (first-party, or a website's /authorize)
    O-->>B: WebAuthn challenge for auth.identikey.me
    B->>PH: get assertion (J4: QR, then the platform's Bluetooth check)
    P->>PH: touch or glance
    PH-->>B: assertion over challenge and origin
    B->>O: assertion
    O->>O: passkey is in the accepted head, not revoked
    O-->>B: session, or authorization code for the website
```

The app is not involved. Nothing the person types or reads aloud is part of
the proof, so there is nothing to relay.

### J6. A second app joins (direction, sketch)

The new app makes its device key. The two apps are introduced by a code or a
QR shown by one and read by the other. The app that holds the control key
shows what is joining, and on approval writes a record that lists the new
device key. Whether the new device also receives control material, or only a
device key, is part of the multi-device control question in
`native-self-custody.md` and is not settled here.

## 6. What each installed piece gives, alone

| Installed | Sign in on this computer | Sign in on another computer | Notes |
|---|---|---|---|
| Nothing (hosted account) | Passkey | Passkey, by the platform's means | Today's managed rung |
| Desktop app | J1, then J3 | J3 or J4 if a passkey travels there (synced, phone, or hardware key); otherwise not offered | Stands alone |
| Mobile app (later) | Same device: J1's mobile form or J3 | J4 with our app as the passkey holder | Stands alone |
| Desktop and mobile | All of the above | J4 | J6 introduces them |
| Extension (later) | Makes a browser-started sign-in reach the app without the app opening the browser | — | Add-on to the desktop app; not standalone |

## 7. Proximity and where the passkey lives

**Bluetooth.** A web page cannot run a proximity check that an attacker
cannot forward. Two places get one anyway:

- J4 gets the platform's check for free. The cross-device passkey flow
  already pairs the QR with a Bluetooth exchange between the phone and the
  computer.
- J6 can add one of our own, because both ends are our apps. The code is
  enough to ship. Proximity is hardening for later.

**Our app as the passkey provider (direction, needs a spike).** The preferred
home for a passkey is our own app, not a platform keychain. This is not only
browser-extension territory: current operating systems let an installed app
register as a system passkey provider, the way password managers do.

| Platform | Third-party provider | Evidence, 2026-12-03 |
|---|---|---|
| Windows 11 | Plugin passkey manager API, generally available since the November 2025 update | [Microsoft, Windows IT Pro blog](https://techcommunity.microsoft.com/blog/windows-itpro-blog/windows-11-expands-passkey-manager-support/4467572), [developer docs](https://learn.microsoft.com/en-us/windows/apps/develop/security/third-party) |
| Android 14+ | Credential Manager providers; some OEM devices lack it | [passkeys.dev](https://passkeys.dev/docs/reference/android/), [Google](https://developers.google.com/identity/passkeys/supported-environments) |
| iOS 17+ | Credential provider extension. Whether such a provider serves the cross-device QR flow rests on an unofficial forum reply | [Apple Developer Forums thread](https://developer.apple.com/forums/thread/829541) |
| macOS 14+ | Believed supported through the same extension type; not checked against Apple's documentation | — |
| Linux | No system provider API known; this is where the extension is needed | — |

The spike must settle, per platform: whether a Tauri app can ship the
provider, what entitlement or packaging it needs, and whether a third-party
provider can be the phone side of J4. Until it does, nothing in this shape
depends on our app being the provider. J2 to J4 work with any passkey.

## 8. Open

1. **J8, the lost device.** A surviving passkey still opens sessions and can
   change nothing, so it is not a recovery path, and by ladder invariant I2
   it must never become one. Recovery of control is the wallet backup, the
   pre-rotated successor (ADR-008, `identikey-core-zan.5`), or guardians.
   None of those is a finished journey for an ordinary person. Until one is,
   a native identity is C4.
2. **J7, leaving the hosted account.** Wanted: the app's control key takes
   over the same XID and the person's existing passkey keeps working as a
   sign-in key, so nothing about daily sign-in changes. Blocker: hosted
   signup discards the Elect private key
   (`native-self-custody.md`), so no user-held key can authorize the
   handover today. The first native slice starts with a new identity for
   that reason. The handover ceremony is its own design, and a passkey
   assertion alone must not be able to transfer the root.
3. **The passkey entry in the authority history.** quf.1 carries an
   operational `alg` or privilege it does not know and gives it nothing, so
   a passkey kind can be added without a new record version. The new
   intention must pin: the `alg` name and key encoding, the credential id,
   that the entry is meaningful only at one RP ID (a WebAuthn key in a
   portable history must not read as a general signing key), whether it
   shares `auth` or takes a narrower privilege, and the WebAuthn
   verification rules at the OP.
4. **What a passkey session may do at the OP.** Sign in to websites: yes.
   Anything that changes keys: no. The line for account-level actions in
   between is not drawn.
5. **Revocation of a live session.** quf.2 rechecks authority at refresh and
   at sensitive operations. The same rule must cover sessions opened by a
   passkey.
6. **J1 in a browser that is not the default one.** quf.2 fails closed
   there. An extension, or the app as passkey provider, would cover it.

## 9. What this changes in the work in flight

- **quf.2, decision D1: answered and applied.** No pairing-code journey
  for a remote browser. The contract was revised to the same-computer
  journey and accepted on a fresh independent read (`d7a6d08`, Astra
  round 4). This reverses the 2026-12-03 steer that put remote-browser
  approval in the first release; the root bead records it as DECISION 3
  and `native-self-custody.md` carries a section that points here. The
  transcript keeps `mode` with `local` as its only legal value. That does
  not reserve a remote meaning: a later remote mechanism needs its own
  reviewed profile change.
- **quf.3, release policy.** A native identity is C4 until a recovery
  journey exists, and a passkey never recovers control
  (`update-native-custody-release-policy`).
- **A new intention** covers J2 to J4: passkeys as sign-in keys on a native
  identity, the admission ceremony, and the provider spike. It touches
  quf.1 only by registering a new operational kind (open item 3).
- **quf.1** needs no change for this shape.
- **Not started by this shape:** J6, J7, J8, the mobile app, the extension.

## 10. How to use this shape

Change the journey matrix first when a journey is added, dropped, or moved
between "first release", "direction", and "open". Record the decision in
`ARCHITECTURE.md` as an ADR when it is made. Then open or amend the OpenSpec
change that pins that one journey's bytes, scenarios, and tests. A sequence
diagram is added here only for a journey the matrix has selected. The shape
is live while it has Direction or Open rows. When every row has shipped,
been dropped, or been recorded as an ADR, its status becomes absorbed and
the file stays.
