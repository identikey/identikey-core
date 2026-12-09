# Architecture — IdentiKey Core

**Status:** Living document. ADRs inline, amended rather than deleted.
**Date:** 2026-07-28

**Supersedes** the Keycloak-era `_bmad-output/planning-artifacts/architecture.md`, deleted
2026-08-07 (`identikey-core-sbw.1`) once it had drifted into contradicting this document on the
central fact of the pivot. It survives in history at tag `pre-rust-pivot` if provenance is ever
needed. The surviving BMAD-era material is `docs/passkey-port-spec/`, kept as the port
specification for `identikey-core-5gh.1`.

---

## What this is

The identity layer of the sovereign stack. A Rust auth server plus a web UI, serving the
**managed rungs** of the custody ladder and projecting them onto standard OIDC for relying
parties that only speak OAuth.

```
identikey-protocol/          Apache-2.0 OR BSD-2-Clause-Patent — separate repo
  identikey-auth             A4: enclave challenge/response, cipher-agile, PQ-ready
  docs/standards/            the specs + test vectors

identikey-core/  (here)      AGPL-3.0-or-later + commercial
  crates/identikey-oidc      rung 3: the OIDC provider
  crates/identikey-keys      rung 2: managed custody, consent records, C2→C3 migration
  crates/identikey-recovery  rung 1.5: guardian quorum, Shamir, MPC
  crates/identikey-server    axum binary; also serves the SSG assets
  web/                       SvelteKit, adapter-static — login / consent / account UI
```

**Scaffolded 2026-08-07.** The four crates exist, build, and pass `clippy -D warnings`
and `cargo deny check`. `identikey-keys` owns the Postgres schema (`zan.1`) and a
durable `KeysStore` (`add-keys-store`, 2026-08-16): boot requires `DATABASE_URL`,
migrates, and refuses an Elect-denied document write. C2→C3 is
`migrate_c2_to_c3` (ADR-011, folded `add-c2-c3-exit`). Devices are
`credentials` rows (`add-device-records`, 2026-08-17): `list_devices` /
`revoke_device`, no `devices` table, no `device_trust` / `is_master`.
`identikey-oidc` is a code+PKCE OP (folded 2026-08-18): pairwise salt at
boot, one `sub()` seam (HKDF-SHA-256), discovery/JWKS/authorize/token,
hashed rotating refresh, and export of the salt. Login at `/authorize` is the passkey HTML page (folded
`add-hosted-login-ui` 2026-08-27; ceremonies 2026-08-20). `/signup`
creates a C2 identity then registers a passkey; assertion still
does not insert accounts. `/authorize/dev` remains
flag-gated (`IDENTIKEY_DEV_LOGIN=1`). Confidential clients authenticate at `/token` with
`client_secret_basic` / `client_secret_post` (secrets hashed;
folded `add-confidential-clients` 2026-08-19). The URN grant
`urn:identikey:params:oauth:grant-type:challenge-response` accepts
only an `identikey-auth` `Response` (ADR-005; folded `add-urn-grant`
2026-08-19); a WebAuthn assertion is refused. OIDF **Config OP**
runs in CI (`.github/workflows/oidf-config-op.yml`). Basic OP is
documented (`docs/oidc/basic-op.json`) and is not a required CI job.
The SvelteKit app lives under `web/`, builds with `adapter-static`, and is served by
`identikey-server` after the protocol and authentication routes. The relocated application
still carries frozen TypeScript-era surfaces from tag `pre-rust-pivot`; replacing those
surfaces is separate product work.

Companion documents: [`native-self-custody.md`](./native-self-custody.md) (chosen native direction and current gaps),
[`custody-ladder.md`](./custody-ladder.md) (the normative rungs),
[`licensing-and-commons.md`](./licensing-and-commons.md),
[`passkey-requirements.md`](./passkey-requirements.md), [`LEARNINGS.md`](./LEARNINGS.md).

---

## ADR-001: `sub` is a XID — a stable identifier derived from an inception key ✅ Decided (revised 2026-07-28)

**Context.** Identity must survive both *custody* changes and *key* changes.

The first draft of this ADR set `sub` to the fingerprint of the user's current key. That gets
custody right — climbing C2 → C3 keeps the same subject — but it makes **key rotation change
the user's identity**, which is not a corner case:

- **Post-quantum migration is a scheduled rotation.** `identikey-auth` already supports hybrid
  Ed25519 + ML-DSA. Moving to PQ-only rotates every key in the system. A fingerprint-based
  `sub` therefore has a *known future date* on which every identity breaks.
- Key compromise would force a new identity — the worst possible time to lose continuity.
- Device loss, algorithm deprecation, and enclave migration are all ordinary events.

A stable identifier is required. The naive fix — a random opaque ID in our database — is worse:
it makes *us* the authority that says which key belongs to which subject, so a departing user's
`sub` becomes meaningless without our server. That is precisely the capture the project exists
to avoid.

**Decision.** `sub` is a **XID** (eXtensible IDentifier): the SHA-256 of the CBOR encoding of
the user's **inception** public signing key.

- **Self-certifying** — derived from a key, not assigned by us. No authority mints it.
- **Stable for life** — keys rotate beneath it; the XID never changes.
- **Verifiable** — the XID document carries keys, endpoints, permissions and delegations, and
  is signed by the subject's own keys.

This implies a **two-tier key model**: a long-lived *inception key* whose hash is the identity,
and *operational/device keys* that rotate freely underneath it. Rotation becomes a normal,
signed event rather than an identity break. Signal, SSH CAs and the DID family all converge on
this shape for the same reason.

**Implementation.** Adopt `bc-xid` (BCR-2024-010). Three reasons it is the obvious choice
rather than a build:

1. `XID` is already present in `bc-components` 0.31.1, which recrypt depends on today.
2. `bc-xid` is **BSD-2-Clause-Patent** — one of the two branches chosen in ADR-003, so it drops
   into `identikey-protocol` with no licence friction and satisfies ADR-002's
   no-copyleft-dependency rule.
3. It is Gordian Envelope / dCBOR native, matching `identikey-auth`'s existing wire format.

`bc-components` also ships **SSKR** (Sharded Secret Key Reconstruction), which is directly
relevant to the guardian-recovery work — worth evaluating there rather than reaching for a
separate Shamir implementation.

**Consequences.**

- Custody migration (C2 → C3) and key rotation are now *both* non-events for identity. That was
  the goal.
- The OP mints tokens *about* a XID, never *instead of* one. A C4 sole-custody user has a `sub`
  we have never held a private key for.
- **A resolution story is now required.** A stable identifier is only useful if a relying party
  can obtain current key state. Settled in **ADR-007**. ⚠️ This bullet originally argued the cost
  was "smaller than it looks" because a signed document cannot be forged, so losing our resolver
  would cost *freshness, not verifiability — availability, not trust.* **ADR-007 corrects that.**
  A resolver cannot forge a document but it can serve an **old, validly-signed** one, and after a
  compromise rotation that presents the attacker's key as current. Withholding an update is
  indistinguishable in effect from authorising the attacker, so freshness is a security property
  and resolution is partly a trust dependency.
- Supersedes the successor-key-attestation task filed under ADR-001's first draft; XID's
  rotation model covers it, except for pre-rotation (below).
- ⚠️ **`bc-xid` brings a dependency tail this ADR did not price, discovered 2026-08-07 when
  `cargo deny` first ran against the Rust workspace.** The licence reasoning above holds —
  every crate in the tail is permissive. The *supply chain* reasoning was never done:
  - `rsa` 0.9, carrying **RUSTSEC-2023-0071** (Marvin timing attack) with **no fix
    available**, via `ssh-key` inside `bc-components`. Harmless today only because
    IdentiKey performs no RSA operation; that ceases to be true the moment anything
    accepts an SSH RSA key (`identikey-core-zan.9`).
  - `pqcrypto-mldsa` / `-mlkem` / `-traits` / `-internals`, all **unmaintained because
    upstream PQClean is being archived**. This one bites where it hurts: the argument for
    a XID over a key fingerprint *is* that PQ migration is a scheduled certainty, so the
    ML-DSA implementation is not incidental — it is the thing this decision was made in
    anticipation of, and it is unmaintained beneath us (`identikey-core-zan.10`).

  Neither is a reason to revisit the decision; `bc-xid` remains the right choice. Both are
  reasons to treat "adopt a crate" as including its transitive tail, which this ADR did not.

**Hardware clarification, corrected 2026-12-02.** The 2026-08-19 amendment
incorrectly said that P-256 was not used by `identikey-auth` and generalized
Ed25519 enclave wrapping to every native backend. The auth crate supports
P-256 and Ed25519. The sibling desktop currently prefers a hardware P-256
signer and falls back to an Ed25519 OS-keychain seed; that fallback is not
proof of enclave wrapping. Report actual custody per key/backend, including
software storage, rather than infer it from the algorithm or platform.
The native direction is Ed25519 default with optional ML-DSA-87, matching the
wallet/recrypt foundation. See [native self-custody](native-self-custody.md)
for the source inventory and the ML-DSA-65 state-chain compatibility boundary.

## ADR-002: Protocol crates live in a separate repository ✅ Decided — realized 2026-08-01

**Status.** Done. [`identikey-protocol`](https://github.com/identikey/identikey-protocol) now
holds `identikey-auth`, `identikey-wallet` (the wallet engine extracted from `recrypt-cli`),
`identikey-log`, and the `ikey` CLI, under `Apache-2.0 OR BSD-2-Clause-Patent`. Recorded on the
recrypt side as D-4 (`docs/decisions/2026-08-02-protocol-tier-extraction.md`), which also
freezes the wallet compatibility surfaces. `identikey-storage-auth` stayed with recrypt as this
ADR requires. Remaining protocol work — crates.io publish, specs with test vectors, and the
`cargo-deny` gate that makes the no-copyleft rule below enforced rather than merely asserted —
is tracked in that repo's own bd workspace (`ikp-6yz`, `ikp-45w`), not here.

**Context.** `identikey-auth` is a protocol library with many consumers (recrypt, mjolnir,
Papyrus, the native app, this repo). `identikey-core` is a product. They have different
audiences, different release cadences, and — decisively — **different licences**.

**Decision.** Split `identikey-protocol` into its own repo holding `identikey-auth` and the
specs. `identikey-storage-auth` stays with recrypt.

**Consequences.**

- Consumers depend on a published crate, not on the product repo.
- **`identikey-storage-auth` must not move into the protocol workspace.** It is
  `AGPL-3.0-or-later` and depends on `recrypt-core`/`recrypt-wire`; putting it beside the
  commercially-licensed product would create exactly the entanglement the tiering avoids.
- **Standing rule: the protocol tier may never take a copyleft dependency.** One AGPL/MPL/GPL
  dep in `identikey-auth` collapses the permissive strategy. `cargo-deny` enforces a stricter
  allowlist there than elsewhere. Currently clean — `identikey-auth` has zero workspace deps.

---

## ADR-003: Protocols permissive, products copyleft-plus-commercial ✅ Decided

**Context.** The work must survive its steward (the PGP lesson), *and* fund itself. See
[`licensing-and-commons.md`](./licensing-and-commons.md) for the full analysis.

**Decision.**

| Tier | Licence |
|---|---|
| Specs | OWFa or CC-BY + patent non-assert *(pending)* |
| Protocol code | **`Apache-2.0 OR BSD-2-Clause-Patent`** |
| Products (this repo, recrypt server/cli, native app) | **`AGPL-3.0-or-later` + commercial** |

**Consequences.**

- Both protocol branches carry a *mandatory* patent grant, so the disjunction is a choice of
  compliance regime, not of protection level. This is what made `MIT OR Apache-2.0` unsafe.
- Apache gives the corporate-allowlist path; BSD-2-Clause-Patent gives GPLv2 reach, which
  matters because OpenWrt and Freifunk-adjacent firmware are GPL-2.0 and the identity primitive
  must be linkable there.
- Inbound contributions to the protocol tier must match the disjunctive expression; a
  single-licensed file silently collapses the choice for the whole crate.
- **`identikey-core` currently has no licence declared at all.** Blocking — `identikey-core-ydd.5`.

---

## ADR-004: WebAuthn RP ID is `auth.identikey.me` ✅ Decided 2026-07-28

**Context.** The RP ID is **permanent** — baked into every credential at registration; changing
it forces every user to re-enrol. It must equal, or be a registrable suffix of, the serving
origin's domain.

Domains actually held: **`identikey.io`** and **`identikey.me`** (both NameCheap, 2023).
`identikey.com` (1998, MarkMonitor) and `identikey.org` both redirect to **OneSpan's
"Authentication Servers" product page** — see the trademark note below. The gTLDs are not
obtainable, so the choice is between two ccTLDs.

**Decision.**

| Origin | Purpose | WebAuthn |
|---|---|---|
| `identikey.io` | marketing, docs, status | never |
| `app.identikey.io` | product UI | never — redirects to the OP |
| **`auth.identikey.me`** | **the OIDC provider: login, consent, account** | **yes — this is the RP ID** |

Publish `/.well-known/webauthn` on the RP ID from day one.

**Rationale 1 — a dedicated auth origin.** The usual "pick the broadest domain, you can never
widen later" advice suits a consumer product with many authenticating surfaces. **An OIDC
provider is not that shape:** auth is centralised by construction — the app redirects to the OP
and never performs WebAuthn itself. There is structurally only ever *one* first-party WebAuthn
origin, so breadth buys nothing and costs blast radius.

**Rationale 2 — `.me` over `.io`, which inverts the earlier draft.** Both are ccTLDs, so the
gTLD-durability argument is unavailable. Between them, **`.io` is the riskier name**: it has an
active, publicised sovereignty question following the Chagos/BIOT handover, while `.me`
(Montenegro) has no comparable open question. For the one identifier that can never change,
prefer the domain with no live retirement discussion attached to it.

`.me` also happens to be the better fit on two independent axes:

- **Absolute cookie isolation.** A subdomain can set a cookie on its parent; an unrelated
  eTLD+1 cannot. Keeping auth on `.me` while marketing and the app live on `.io` eliminates
  cookie-tossing and session-fixation vectors entirely, rather than merely narrowing them.
- **It reads as personal identity** — the right register for a login page on an identity
  product.

Holding both domains is not a new dependency: both are already owned and must be renewed
defensively regardless. The decision is only *which one the credential namespace rests on*.

**Rationale 3 — `auth.` rather than the `identikey.me` root.** An identity product plausibly
wants public profile pages at `identikey.me/<handle>` later, carrying user-controlled content
(display name, avatar, bio) — an XSS surface. If the root were the RP ID, that surface would
sit permanently inside it. `auth.` keeps them separated forever, at the cost of a slightly less
pretty URL. `accounts.google.com` is the precedent. **Do not later add the profile surface as
a Related Origin**, or this separation is undone.

**Related Origins does not rescue a bad RP ID choice.** It lets one RP ID serve login from many
origins; it does not make the RP ID itself relocatable. The RP ID domain is the single name
that must outlive everything.

**Consequences / accepted risk.**

- **WebAuthn at a second first-party origin would mean re-enrolling everyone.** The whole cost
  of the narrow choice. Acceptable only because an OP centralises auth.
- `identikey.me` must never lapse. Set registrar auto-renew, multi-year, with expiry monitoring
  — a lapsed RP ID domain hands the credential namespace to whoever registers it next.
- `WEBAUTHN_EXPECTED_ORIGIN` stays a strict allowlist, never a wildcard.
- Native apps point associated-domain files at `auth.identikey.me`.
- Users see `.me` at login and `.io` elsewhere. Mild, and passkeys are phishing-resistant
  regardless, but worth consistent presentation.

**Alternatives.** `auth.identikey.io` — brand-consistent, but puts the permanent identifier on
the domain with the live sovereignty question. `identikey.me` root — prettier, forecloses a
safe profile surface. `identikey.com` — unobtainable.

**Correcting earlier drafts.** (1) The first claimed XSS on any `*.identikey.io` subdomain
"can exercise the passkey" — overstated: a sibling subdomain could *obtain* an assertion but
not *use* it, since `clientDataJSON` carries the true origin and the server allowlists it.
(2) The second asserted `identikey.com` was available; that was inferred from DNS resolving
behind Cloudflare, which proves nothing about ownership. It is OneSpan's.

**Confirmed 2026-07-28** by Duke: `.me` for auth, marketing on `.io`.

**Scope of what this decision does and does not settle.** It fixes the *credential namespace*
— the one string that can never change. It does **not** settle the product name or the
marketing domain, which remain revisable and are subject to the trademark question below. If
the name has to change, `auth.identikey.me` can keep serving as the RP ID behind a differently
branded login page (the RP ID is an identifier, not a user-facing brand); losing the *domain*
is the only thing that costs re-enrolment. Do not treat this ADR as a reason to consider the
naming question closed.

**Actions this decision commits us to** (before the first production credential is written):

1. `identikey.me` — registrar lock, multi-year auto-renew, independent expiry monitoring.
2. Serve `/.well-known/webauthn` from `auth.identikey.me` from the first deploy.
3. `WEBAUTHN_EXPECTED_ORIGIN = https://auth.identikey.me` — strict allowlist, never a wildcard.
4. Never add a profile/user-content origin as a Related Origin.

---

## ADR-005: The URN grant requires an `identikey-auth` Response, not a WebAuthn assertion ✅ Decided 2026-08-01

**Context.** `urn:identikey:params:oauth:grant-type:challenge-response` lets a key holder obtain
OIDC tokens for legacy relying parties without the OP ever holding a key. The open question
(`identikey-core-h4p`) was whether a WebAuthn assertion should also satisfy it, unifying rung 1
and rung 3 behind one verifier.

**Decision.** **No.** The URN grant accepts only an `identikey-auth` `Response`.
WebAuthn authenticates through the ordinary authorization-code flow.

**Rationale.** The two prove different things, and conflating them muddles the ladder:

- The **URN grant** proves *"I hold the IdentiKey key."* Raw signature over domain-separated
  canonical dCBOR, verifier-issued nonce, audience-bound, cipher-agile with a downgrade-proof
  policy.
- A **WebAuthn assertion** proves *"I hold a passkey that is registered against an account."*
  RP-ID-bound, browser-mediated, with its own replay model (signature counters, origin binding,
  client data JSON).

Accepting both formats at the single most security-critical endpoint means two parsers, two
replay defences and two downgrade surfaces on the path that mints tokens. That is a poor trade
for a convenience that the auth-code flow already provides.

The custody-ladder framing makes it clean: WebAuthn is access level **A3**, which authenticates
you *to the party holding your key* (C1/C2) — normal OIDC. The URN grant is for **A4**, where
you hold the key yourself, at any rung. Different column *and* different row.

**Two further arguments, added when this was decided — both stronger than the original draft's.**

**Privilege separation would be defeated at the token boundary.** ADR-008 splits `bc-xid`
privileges so that at C2 the user's key holds `Elect` + `Transfer` while ours holds `Sign` +
`Auth`. A passkey is a credential holding **`Auth`**. The key that satisfies the URN grant may
hold `Sign`, `Elect`, `Transfer`. If a WebAuthn assertion could satisfy the grant, an
**`Auth`-only credential would mint tokens indistinguishable from ones backed by full key
authority** — collapsing the separation at the one place it most needs to hold.

**It makes invariant I2 enforceable structurally rather than by policy.** I2 (`custody-ladder.md`)
requires that account recovery and key recovery never merge, and calls any breach of it a release
blocker. A passkey is re-registerable through an **A1** mechanism — an email link. So if a
passkey assertion satisfied the URN grant, **an email link would transitively reach a C3 key**,
which is exactly the silent collapse to C1 that I2 forbids. Refusing the assertion at the grant
makes that unreachable by construction, rather than something a future change might quietly
reintroduce.

**Consequences.**

- One proof format, one verifier, minimal surface on the token endpoint.
- A C3/C4 user reaches their key through **local user verification**, then signs the URN grant
  challenge with it. Nothing about that flow crosses the wire to us. Note this is *not*
  necessarily WebAuthn: on a native app it is the platform biometric gating the enclave or
  keychain item, and no passkey is involved at all. WebAuthn appears at C3/C4 only in a browser
  context, via the `prf` extension used to unwrap a locally-stored key — where it is a
  key-wrapping mechanism rather than an authentication. See `custody-ladder.md`, "Local user
  verification is not an access level."
- Costs a little elegance: there is no single endpoint that "does both." Judged worth it.

---

## ADR-006: Postgres via `sqlx`; `pglite` only for genuine embedding ✅ Decided 2026-07-30

**Context.** Standardising on Postgres. recrypt currently uses SQLite via `rusqlite`, behind
already-abstracted store traits (`OwnershipStore`, `GrantStore`, `KeyspaceStore`,
`AccountStore`), so a `postgres` feature is mechanical rather than a rewrite.

**Decision.** `sqlx`, with the offline query cache committed. Real Postgres in dev and
CI. `pglite` reserved for in-process embedding (the desktop app), never as the dev default.

**Rationale.** Compile-time-checked SQL is worth the build-time friction in an auth server —
the failure mode of a wrong query here is a security bug, not a 500. And a dev/prod split
between `pglite` and Postgres diverges precisely where it hurts: concurrency, advisory locks,
and `SELECT … FOR UPDATE SKIP LOCKED` on the challenge and token tables.

**Consequences.** `DATABASE_URL` needed at build time unless the offline cache is current — CI
must verify the cache is not stale. `recrypt-server`'s direct `tokio_rusqlite` use (outside the
store traits) needs converting.

**Actions this decision commits us to:**

1. Commit `.sqlx/` and add a CI step that fails when the offline cache is stale — a cache that
   silently drifts turns compile-time SQL checking into decoration. Done as `identikey-core-xg2`.
2. Real Postgres service container in CI; no SQLite or `pglite` fallback in the test path.
3. Convert `recrypt-server`'s direct `tokio_rusqlite` usage to go through the store traits
   (`identikey-core-zan.4`) — it is the one place that bypasses the abstraction.
4. If `pglite` is ever introduced for the desktop app, it runs the *same* migrations and the
   same trait implementations, and its divergences (advisory locks, `SKIP LOCKED`) are tested
   explicitly rather than assumed equivalent.

---

## ADR-007: XID document resolution — controller-designated resolvers, threshold reads ✅ Decided 2026-08-01

**Native-history integration note (2026-12-02).** The proposed native profile
uses the extended state chain as its one authority history. This ADR's provenance
ordering must be reconciled with that choice; a native XID projection cannot
supply a second independent head. The existing C3/C4 resolver-diversity rule
below remains a release obligation. Local export or backup does not waive it.
See [native self-custody](native-self-custody.md) for the consultation outcome.

**Context.** ADR-001 makes `sub` a XID. A stable identifier is only useful if a relying party
can obtain *current* key state, so this is the remaining cost of ADR-001 (`identikey-core-zan.6`).

**Correcting the framing in `zan.6`.** That bead reasoned: the document is signed by the
subject, so a resolver can serve but not forge it — therefore losing our resolver costs
"freshness, not verifiability; an availability dependency, not a trust dependency."

**Freshness *is* a security property.** A resolver cannot forge a document, but it can serve an
old, validly-signed one. If key K1 is compromised and the user rotates to K2, the previous
document is still correctly signed and still lists K1. A resolver serving it — maliciously or
from a stale cache — presents an attacker's key as current. Withholding an update is
indistinguishable in effect from authorising the attacker. So resolution is *partly* a trust
dependency, and the design must make staleness detectable rather than assume it is benign.

**Decision.**

1. **The document declares its own resolvers.** `bc-xid` provides `resolution_methods()` — a set
   of URIs inside the signed document. The controller designates them; because the set is
   signed, relocation is a document update, not a support request. IdentiKey runs one resolver
   and is never the only permitted one.
2. **Provenance marks are the ordering primitive.** `bc-xid`'s `Provenance` gives a verifiable
   chain of revisions, so "newer" is checkable without trusting the resolver that served it.
3. **Threshold reads for consequential operations.** A relying party that needs assurance
   queries K of the N declared resolvers and takes the highest provenance mark. Disagreement
   beyond staleness — two valid documents that are not on the same chain — is a duplicity
   signal: **fail closed**, do not pick a winner.
4. **Freshness tiers by operation value.** An ordinary OIDC login may use a cached document
   within a short TTL. Key-graph changes, delegation issuance, custody migration and wallet-class
   actions require a fresh threshold read. One resolution mechanism, tiered strictness.
5. **The OP is a convenience resolver, never a root of trust.** It serves the document over a
   well-known path as an availability service. It holds no authority the document does not
   grant it.

**Rationale — what we take from KERI, and what we decline.** KERI's witness sets and duplicity
detection exist for exactly the staleness problem above, and the pattern is worth adopting:
controller-designated servers, threshold agreement, relocatable by the controller. We adopt the
*pattern* and decline the *stack*. KERI's substrate is CESR/ACDC; ours is dCBOR / Gordian
Envelope — `identikey-auth` signs over canonical dCBOR and `bc-xid` is Gordian-native. Running
both would mean a permanent translation layer between two canonical encodings, which is where
signature-verification bugs live. The Rust KERI implementations are also fragmented and thinly
adopted relative to `bc-xid`. KERI's real value to us is as an audit checklist for corner cases
we must cover anyway: partial rotation, superseding recovery, multi-sig thresholds, and
rotation of the resolver set itself.

**Consequences.**

- Resolver relocation must be a first-class, self-service ceremony, or the exit test degrades
  from "leave intact" to "leave and hope someone cached you."
- A revocation or compromise rotation needs a short TTL and a push signal; the worst case is an
  RP honouring a rotated-out key for the length of its cache.
- Rotating the *resolver set* is itself a key-graph change and must require the same authority
  as `Privilege::Update`, or the resolver set becomes the soft underbelly of the identity.
- Threshold reads cost latency on exactly the operations that can least afford to be wrong.
  Accepted: those are also the operations that can most afford the milliseconds.

**Interaction with pairwise subjects (open question 3).** If an ordinary RP sees only a pairwise
pseudonym, it cannot resolve the XID document at all — resolution serves the parties who see the
real XID. These two decisions constrain each other and should be settled together.

**K and N — resolved, and the ladder decides it.**

At C1/C2, **N=1 (IdentiKey alone) is an acceptable default**, because at those rungs IdentiKey
*already holds the key*. A dishonest custodian has no need to lie about resolution — it can
simply sign. Resolver honesty is dominated by custodian honesty, so additional resolvers buy
nothing a C2 user does not already have to assume. Cheap default, no security theatre.

At **C3/C4 the calculus inverts.** The user holds the key, so IdentiKey-as-sole-resolver is the
*only* remaining lever we would hold over an otherwise self-custodial identity — precisely the
lever the exit test exists to remove. Therefore **C3+ requires N≥2 with at least one resolver
not operated by IdentiKey**, and K=2 for the consequential tier in (4).

**This makes resolver diversity part of the C2→C3 migration ceremony** (`identikey-core-zan.2`):
climbing to self-custody without relocating resolution is a half-migration that leaves us
holding the freshness lever. The ceremony must move both, or it has not moved custody.

---

## ADR-008: Pre-rotation (scoped by rung), privilege separation, one canonicalisation ✅ Decided 2026-08-01 — revised same day

**Context.** Two questions arrived together and resolve together: does IdentiKey adopt KERI-style
pre-rotation, and does it adopt KERI itself? See ADR-007 for the resolution half of the same
discussion.

**Decision 1 — pre-rotation, yes, but scoped by rung.** Every rotation commits to the *digest of
the next key set* in advance, so a compromised current key cannot rotate the identity to an
attacker's key. **Its benefit is proportional to the separation between where the current key
lives and where the successor lives**, and is therefore not uniform across the ladder:

| Where current / successor live | Guarantee |
|---|---|
| Same party, same security domain | **None.** A hash in a document, nothing more. |
| Same party, materially colder domain (offline HSM, separate KMS and access control) | Partial — defence in depth against a partial breach. |
| Different parties | Full. |

Pre-rotation is fundamentally **hot/cold separation within one controller**: KERI assumes a
controller holding a hot signing key and a colder successor. Someone must custody the successor.

**The condition is separation, not rung.** An earlier draft of this ADR mandated pre-rotation at
C3/C4 while also publishing the table above — a contradiction, because **a C3 user with a single
device is "same party, same security domain."** The successor sits in the same enclave, behind
the same unlock, exposed to the same compromise as the hot key. For that user pre-rotation is
not merely useless, it is **strictly negative**: no protection gained, and a new way to lose the
identity.

That loss mode is real and asymmetric. Losing the committed successor does not break the
identity today — the current key still signs — it removes the ability to *ever rotate again*.
The identity is frozen to one key forever, and when that key is eventually lost, aged out, or
compromised, there is nothing to move to. A slow fuse on an identifier whose entire premise is
that it is stable for life.

**Therefore pre-rotation is optional at every rung, and is enabled by a structural condition
rather than a preference:**

- **Off by default.** Including at C3 and C4.
- **On when, and only when, the successor lives in a custody domain distinct from the hot key**
  — a second device, a hardware token, an offline HSM, or guardian-held shares.
- **Never on with the successor in the same domain as the hot key**, at any rung. That
  configuration is pure downside and the software should refuse it rather than offer it.
- At C2 the question applies to whoever holds `Elect` (see Decision 3), not to the account.

It is deliberately *not* a naked user-facing toggle. The user chooses whether to establish a
separate successor custody; enabling pre-rotation follows from that, so nobody can switch on the
loss risk without having first created the thing that earns the benefit.

**The C3 synthesis: guardians should hold the successor.** At C3 a guardian quorum already
exists for key recovery. Generating the successor into guardian-held shares puts it in a
genuinely distinct security domain (earning the full guarantee) *and* makes it recoverable
(removing the loss risk). That resolves both sides of the trade at once — but it couples
pre-rotation to guardian infrastructure (`identikey-core-vt4`), and to superseding recovery
(`identikey-core-wzr`) as the escape hatch when successor material is lost anyway. **Pre-rotation
at C3 is only safe once those exist.** It cannot ship ahead of them.

**Decision 2 — one canonicalisation: dCBOR / Gordian Envelope.** We take KERI's *ideas* and
decline its *stack*. No CESR, no ACDC, no OOBI, no KERIA.

**Decision 3 — privilege separation is what makes managed custody non-rent, not pre-rotation.**
`bc-xid` models `Elect` ("add or remove other verifiers — rotate keys") and `Transfer` ("remove
the inception key") as privileges *distinct from* `Sign` and `Auth`, assignable to different
keys. At C2 we therefore split them:

- **IdentiKey's key holds `Sign` + `Auth`** — the day-to-day signing that is the managed
  convenience the user is paying for.
- **The user's key holds `Elect` + `Transfer`** — only they can rotate keys or remove the
  inception key.

Two properties follow, and they are the point of the rung:

- **A breach of IdentiKey yields `Sign`, not `Elect`.** An attacker can sign as the user *now* —
  bad, and detectable — but cannot take over the identity. No permanent theft.
- **Exit is unilateral.** The user rotates our key out without our cooperation. Not a ceremony we
  grant them; an operation they perform. This is the exit test enforced cryptographically at the
  managed rung rather than by policy.

Pre-rotation and privilege separation are **orthogonal tools for different threats**: pre-rotation
defends a single holder against theft of their hot key; privilege separation defends the user
against their custodian. Conflating them is what produced this ADR's first draft, in which
pre-rotation was claimed to carry a benefit that in fact only privilege separation provides.

**Rationale for pre-rotation.** It is the highest-value idea in KERI and among the cheapest to
implement — a hash commitment. It matters most at C3/C4, where there is no custodian to appeal
to and key compromise is otherwise terminal for the identity. It also closes an asymmetry the
ladder would otherwise carry: at C2 a compromised key can be remediated by the custodian, at C3
it could not be. Pre-rotation gives the self-custodial rungs a defence that does not require a
custodian, which is the whole point of those rungs.

**Rationale for one canonicalisation.** `identikey-auth` signs over canonical dCBOR; `bc-xid` is
Gordian-native. KERI's substrate is CESR. Running both would mean a permanent translation layer
between two canonical encodings — and canonicalisation mismatches are precisely where
signature-verification bugs live, because both sides believe they are verifying the same bytes.
Secondary but real: the Rust KERI implementations are fragmented and thinly adopted (`keri` 28k
downloads, `keri-core` 20k, `keriox` 1.5k, `keri-rs` 285 and self-described as under active
development) next to `bc-xid`'s 38k as the reference implementation of its own spec. `bc-xid` is
also licensed **BSD-2-Clause-Patent** — already ADR-003's protocol-tier licence — and Blockchain
Commons' Gordian Principles restate our exit test in their own words. We are in the right
ecosystem already.

**What KERI is still for.** An audit checklist, not a dependency. Their corner-case work on
partial rotation, superseding recovery, multi-sig thresholds, and rotation *of the witness set
itself* is the accumulated value, and we should check our derivation against it rather than
re-discover those cases as bugs.

**Consequences.**

- **Pre-rotation is adoptable at any rotation, not only at inception.** An earlier draft of this
  ADR claimed it "cannot be retrofitted"; that was wrong. Any rotation may begin committing a
  successor. What cannot be recovered is protection for rotations that already happened
  uncommitted — and starting late is safe only if the key is *not already compromised*, since a
  breached current key can commit the attacker's own successor. Committing from inception is
  meaningfully better, but it is not a one-way door.
- **The C2→C3 migration must verify the committed digest against the user's own key** when
  a successor was committed. ⚠️ ADR-008's first draft said the migration rotation is
  "authorised by our key." **ADR-011 corrects that.** After ADR-010, the user holds `Elect`
  at C2; we cannot authorize a key-graph change. The remaining attack is a *client* that
  accepts a successor we suggested. The user's device still checks a published digest
  against the key it generated locally (`identikey-core-4qd`).
- If `bc-xid` does not implement pre-rotation, carry the commitment as an **extension assertion**
  on the XID document rather than forking the crate (`identikey-core-zan.5`).
- Losing the pre-committed successor is a way to lose *rotatability* while still holding a valid
  current key. Wherever pre-rotation is on, successor material must be covered by the C3 recovery
  design (`identikey-core-vt4`) exactly as the current key is.
- **The recovery path for lost successor material is also an attack path** — this is KERI's
  "superseding recovery" problem and we do not get to skip it. Deferred, but it must be solved
  before C3 ships, not after.
- Any future KERI interop is a bridge written at the edge, never a second encoding admitted to
  the core.

**Shipping decision: v1 ships without pre-rotation.** Recorded 2026-08-01.

It is not on the critical path. It is optional at every rung, its only compelling configuration
at C3 depends on guardian infrastructure that does not exist yet (`vt4`), and it is safely
adoptable at any later rotation. The one hazard of late adoption — a *compromised* current key
committing the attacker's own successor, cementing rather than evicting them — does not reach
the population that will want it, because climbing to C3 generates a fresh user-held key we
never possessed. The commitment starts on a key with no exposure history.

**Native-login reconciliation note (2026-12-02).** The new C4 journey exposes
a distinction between optional enablement and the implementation gate below.
Supporting pre-rotation is not the same as enabling it on a single device.
The native proposal has not yet met gate 1, and reserving an extension point
alone does not meet it. Implement the support or explicitly amend the shipping
gate before release; this note does neither. Gate 2 remains the safety boundary
when enabling it. See [native self-custody](native-self-custody.md).

**Steer decision, 2026-12-03.** The user retained the pre-rotation support
requirement for the first native C4 release. Gate 1 is not deferred or reduced
to reserving a field. Gate 2 still controls enablement: a separately custodied
successor and recovery path are prerequisites. Native-login release evidence
tracks the existing `identikey-core-zan.5` implementation obligation.

The gate, in place of "a hardening pass":

1. **Pre-rotation must exist before the first C3/C4 identity does** — not before v1 ships.
   Introduced at the C2→C3 migration rotation, which is generating a new key anyway.
2. **Never enabled without a distinct successor custody domain and a recovery path.** Enabling
   it into a single-device C3 would ship the strictly-negative configuration above.
3. **Leave the extension point now** (`identikey-core-29v`). The one thing that makes this
   expensive later is a rotation ceremony or event format with nowhere to carry the commitment,
   which would turn a retrofit into a format break across every identity. `bc-xid` preserves
   unrecognised assertions, so this should be nearly free — but confirm it before shipping
   rather than during the hardening pass.

**The C2 privilege split needs its own ADR.** Decision 3 states the mechanism but not its
mechanics. Settled as **ADR-010**.

---

## ADR-009: Pairwise `sub` by default, via an exportable server salt ✅ Decided 2026-08-02

**Context.** ADR-001 makes `sub` a XID: globally unique and self-certifying. That is exactly what
makes it *correlatable* — every relying party sees the same string, so any two RPs can collude to
link a user across services. That is a privacy regression against incumbent IdPs (Sign in with
Apple is pairwise by default) and an odd look for an identity product built on consent.
Retrofitting is impossible in the direction that matters: every issued token embeds a subject the
RP stores forever (`identikey-core-ccf.7`).

**Stock OIDC pairwise, and why it is sufficient.** The standard construction is
`sub = H(sector_identifier ‖ local_id ‖ salt)` with a **server-held salt**. An earlier draft of
this ADR rejected it as failing the exit test — reasoning that only the OP could compute or
prove the mapping, so a departing user could not prove to an RP that they are the person it
knows. **That was an over-read.** The salt is *data*. Export it, and a successor OP reproduces
every pseudonym exactly, so continuity at every relying party survives our disappearance. This
is a data-export obligation — one we already carry and can test — not a cryptographic-
architecture problem.

It also fits the exit test as narrowed: the test protects the *substrate*, not the feature set.
The substrate here is the XID, which the user controls at every rung regardless. A pairwise
`sub` is a **projection for legacy relying parties**, not the identity itself.

**Proportionality — the reason the elaborate version was wrong.** The OIDC surface is the
*legacy bridge*, not the high-assurance path. High-assurance operations run through
`identikey-auth` and the URN grant against the real key, and those counterparties are
capability-aware, so they are in *disclosed* mode anyway — capability chains need the real XID.
A construction that introduces a new class of critical user-held secret to protect the
low-assurance surface, while buying nothing on the surface that matters, is mis-proportioned.
Build the legacy bridge to legacy-bridge complexity.

**Decision.**

1. **Pairwise by default.** Ordinary RPs receive a per-sector pseudonym. The bare XID is
   disclosed only on explicit, per-RP user consent.
2. **A server-held salt, which is exportable.** `sub_rp = KDF(salt, XID, sector_identifier)`,
   computed by the OP. The salt is per-deployment secret material, **never published and never
   placed in the XID document** — a root in the document would be served publicly by every
   resolver, letting anyone compute every user's pseudonym at every sector, which is strictly
   worse than using the bare XID and irreversible the moment it happens. Its exit-test
   obligation is discharged by **export**, not by user custody: the salt (or the derived
   `sector → sub` map) is part of the user's data export.
3. **Sector identifiers per OIDC**, including `sector_identifier_uri`, so an organisation's
   several RPs can share one pseudonym deliberately.
4. **Two disclosure modes, chosen by the user, both legitimate.** This is the same shape as the
   custody ladder — a spectrum the user positions themselves on, not a setting we pick for them:

   | Mode | RP sees | RP can resolve the XID document? | Trust model |
   |---|---|---|---|
   | **Pairwise** (default) | per-sector pseudonym | **No** | ordinary OIDC — the RP trusts our token |
   | **Disclosed** (opt-in) | the bare XID | Yes | self-certifying — the RP verifies without us |

   This resolves the interaction ADR-007 flagged: a pairwise RP *cannot* resolve the XID
   document, and that is correct rather than a gap. Legacy RPs live in the ordinary OIDC trust
   model, which is what they already expect. Capability-aware RPs across the sovereign stack
   (recrypt, mjolnir, Papyrus) use disclosed mode and get the full self-certifying benefit.
5. **No first-issuance binding table, and no asserted pseudonyms.** Because the OP computes
   `sub_rp` deterministically at every rung, a user can never present someone else's pseudonym.
   The impersonation class an earlier draft had to defend against does not arise.

**Rationale — privacy is the goal, not a side effect.** Be precise about the mechanism: pairwise
prevents no *attack*. Not account takeover, not impersonation, not token forgery, not key
compromise. What it prevents is **correlation** — two relying parties, or two breach dumps,
joining their user tables to establish that user X at A is user Y at B.

Earlier drafts let that sit inside a security-shaped argument, which was wrong twice over: it
misdescribed the mechanism, and it implied that being "only" a privacy control was a demotion.
**For this product it is the point.** IdentiKey is an identity system built on consent, and an
identity system that hands every relying party a global, permanent, cross-service correlation
key has conceded the thing it exists to protect — regardless of how good its key custody is.
Making identities less correlatable, at genuinely small cost, is worth doing on its own terms.
That is the primary rationale. The arguments below are supporting, not load-bearing.

**Rationale — asymmetric reversibility, with the claim corrected.** Pairwise → disclosed is
always available later: an additional claim the user consents to per RP. Disclosed → pairwise
cannot un-correlate what an RP has already stored and may already have shared.

⚠️ But an earlier draft called that a one-way door closing at *first token issuance*, and
inherited the same framing from `ccf.7`. **That is overstated.** The door closes **per relying
party, as each one onboards** — ship a bare XID and add pairwise later, and only the RPs already
onboarded keep the global identifier. The blast radius is "RPs onboarded before the switch," not
"everyone forever." Worth recording precisely, because the corrected version is a materially
weaker argument than the one originally used to justify this decision.

**Why day one rather than deferred.** With the reversibility argument corrected, deferral was
genuinely arguable — and was recommended and rejected. The decision rests on the privacy
rationale above plus two practical points:

- **Building it now means never needing the switch.** No migration, no window during which some
  RPs hold a global identifier and others do not, and no judgement call about which RP counts as
  "third-party enough" to trigger it.
- **The cost is small in absolute terms**, which is what makes the values argument decisive
  rather than merely nice. The salt rides on secret-material infrastructure epic 7 already
  requires for JWT signing keys, and the revised construction adds **no per-rung code** — the OP
  computes the pseudonym identically at every rung, because it mints the token at every rung.

A control that is cheap and aligned with the product's purpose does not need to clear the bar of
"strictly necessary."

**Consequences.**

- **The salt is operational secret material, on the same footing as signing keys** — backed up,
  rotated only with a migration plan, and never logged. Losing it costs every user's continuity
  at every relying party simultaneously. But it is *ours* to protect, not a new burden placed on
  the user, and it does not enter the recovery design (`identikey-core-vt4`), which stays scoped
  to key material.
- **Rotating the salt breaks every pairwise `sub`.** It is therefore effectively permanent, and
  must be generated per-deployment at install rather than shipped as a default or derived from
  anything guessable.
- **Export is the exit-test obligation and must be tested as one.** A user's export includes
  enough to reproduce their pseudonyms at a successor OP. Untested export is the failure mode
  here, not cryptography.
- **The derivation must be pinned before the first token.** A pseudonym computed differently
  later silently breaks every RP account a user already has.
- Pairwise `sub` values must never be used as internal keys. The XID remains the canonical
  internal identity; the pseudonym is a projection at the token boundary only.
- **The OP can correlate its own users across sectors.** Accepted: it already can, since it
  authenticates them. Pairwise defends against *RP-to-RP* collusion, which is the threat that
  exists on this surface.

**If the OP should ever be unable to correlate, the answer is a VRF** — `sub_rp = VRF_sk(sector)`
with a proof verifiable against a key in the XID document: unlinkable across sectors, computable
only by the holder, and verifiable by the OP without holding the secret. Named so it is not
re-derived later. Out of scope here, because defending the user against *us* on the legacy OIDC
surface is not this ADR's threat model — that is what the URN grant and disclosed mode are for.

**Actions this decision commits us to:**

1. **Compute `sub` behind a single seam** — one function, never inlined at token construction —
   so the pairwise/disclosed choice is one decision point rather than scattered across every
   flow that mints a token.
2. **`subject_type` on client registration**, and `subject_types_supported` in discovery, per
   OIDC. Both `public` and `pairwise` are supported from v1; `pairwise` is the default for new
   clients and `public` requires the user's per-RP consent.
3. **Salt lifecycle**: generated per deployment at install, never shipped as a default or derived
   from anything guessable, stored with the JWT signing keys, never logged, and included in user
   data export. Rotation breaks every pairwise `sub` and is therefore not a supported operation.
4. **Test the export path**, since export — not cryptography — is the failure mode that would
   make this fail the exit test.

**Open.** Whether disclosed mode is per-RP only, or also available as a standing
"always disclose to capability-aware RPs" preference.

**Amended 2026-08-18.** The KDF is **HKDF-SHA-256** (RFC 5869), pinned in
`docs/oidc-implementation-checklist.md` and implemented by `subject()`
(`add-sub-seam`). IKM is the pairwise salt, salt is the sector identifier,
info is `identikey-oidc-sub-v1` ‖ 0x00 ‖ xid_bytes, L = 32, output is
base58btc of those 32 bytes (same alphabet as public `sub`; the bytes
are the HKDF digest, not the XID). Actions 1–4 of this ADR landed with `add-pairwise-salt`,
`add-sub-seam`, and `add-pairwise-export`.

---

## ADR-010: C2 is the privilege split, and it is C1 until the user holds Elect ✅ Decided 2026-08-16

**Implementation discrepancy recorded 2026-12-02.** Hosted `signup` in
`identikey-server/src/main.rs` constructs `c2_native`, drops the user's Elect
private, and stores `CustodyRung::C2`. This does not satisfy the user-held
Elect condition below. The private is discarded, not retained for a later
account login to export. Reconciliation requires a separate migration decision;
a browser cookie, mailbox proof, or new device proof cannot recreate it. The
first native login instead starts a new locally controlled identity. See
[native self-custody](native-self-custody.md).

**Context.** ADR-008 Decision 3 assigned `Elect` + `Transfer` to a user-held key and `Sign` +
`Auth` to IdentiKey. That is the mechanism that makes managed custody non-rent. Three mechanics
were left open (`identikey-core-av9`): how `Elect` is provisioned at signup for someone with no
device yet; what happens when they lose it; and whether a user with no key custody at all is
simply C1.

A fourth fact, discovered against `bc-xid` 0.23 rather than inferred: **the crate does not
enforce `Elect` on mutation.** `add_key` / `remove_key` are in-memory edits. The only
first-party verification mode is `XIDVerifySignature::Inception` — whoever holds the inception
*private* key can publish any successor document, regardless of the privileges written on it.
If IdentiKey keeps the inception private key, the split is a promise.

**Decision.**

1. **No user-held `Elect` + `Transfer` ⇒ the identity is C1.** C2 *is* the split. A user who
   has not yet generated a key we cannot use is a C1 customer, and we will say so. We do not
   mint a C2 document that lists privileges the user cannot exercise.

2. **Two constructions, one invariant.**
   - **C2-native.** The user's `Elect` key *is* the inception key. IdentiKey's key is a
     separate operational key holding only `Sign` + `Auth`. We never possessed inception
     private, so we cannot `Inception`-sign a rewrite.
   - **C1 → C2 promotion.** Signup without a device starts C1: our key is inception and holds
     `All`. Promotion is a single inception-signed update that adds the user's `Elect` +
     `Transfer` key (and `Verify` + `Update`, so they can change the document and the resolver
     set), adds a *new* operational key for us with `Sign` + `Auth`, **Transfers the inception
     key out of the document**, and **forgets the inception private key**. After that, the only
     authorized key-graph change is a signature from a key that holds `Elect` in the *previous*
     document. `XIDVerifySignature::Inception` is the wrong verifier at C2.

3. **Lost `Elect` does not collapse to C1 and is not A1-recoverable.** We still cannot rotate
   or take over the identity — that is the point of the split. The user also cannot exit or
   rotate until they recover `Elect`. Email/SMS/social restore *account access* (A1), never
   the `Elect` key (I2). Restoring rotatability is guardian / superseding-recovery work
   (`identikey-core-vt4`, `identikey-core-wzr`), not a support action. Holding a second `Elect`
   key (or wrapping the first to every passkey) is how a user avoids the trap; it is not
   required to *be* C2.

**Rationale.** The alternative — "C2 from the first click, we hold `Elect` until they have a
device" — is C1 with a nicer name. The alternative — "A1 restores `Elect`" — is the I2 collapse.
The alternative — "keep inception private so we can still sign document updates" — makes every
privilege in the document decorative, because inception-verify will accept a document we forged
that puts `All` back on our key.

`Verify` and `Update` travel with the user at C2 even though ADR-008 named only `Elect` +
`Transfer`. Without them the user cannot change the document or the resolver set, and C2 → C3
(ADR-007: relocation of resolution) becomes a thing we do *to* them.

**Consequences.**

- Signup is C1 until the C1 → C2 ceremony completes. The product must not advertise C2 before
  that.
- After promotion we must not persist inception private. A backup that still has it is a C1
  backup of a C2 customer — treat that as a breach-class incident, not an operational
  convenience.
- Resolvers and our own apply-path must authorize key-graph changes via `Elect` on the previous
  document, not via inception-verify. That function lives in `identikey-keys` (`authorize_elect`).
- `bc-xid` remaining the document format is unchanged. We are not forking it to add
  `XIDVerifySignature::Elect`; we wrap it.
- C2 → C3 (`identikey-core-zan.2`) starts from a document that already has the split, and must
  also move resolution (ADR-007). It does not have to invent the privilege model.

**Actions this decision commits us to:**

1. Construct C2 documents that encode the split, and refuse to call a document C2 if any key
   holds `All` or if IdentiKey's key holds `Elect`.
2. `authorize_elect` rejects our `Sign` key. A test covers the reject path.
3. Promotion Transfers inception and takes inception private by value so the happy path cannot
   keep it by accident.

---

## ADR-011: C2→C3 hands over the document, not our key ✅ Decided 2026-08-16

**Context.** Invariant I3 requires a self-service exit: same `sub`, stop paying, no permission.
`identikey-core-zan.2` originally said "the managed key is handed to the user, the server's copy
is destroyed." ADR-007 added that resolution must move too — N≥2 at C3+, at least one resolver
not operated by us — or we keep the freshness lever and the climb is a half-migration.

ADR-010 then changed the authorisation story. At C2 the user holds `Elect` + `Transfer`; we
hold `Sign` + `Auth`. `authorize_elect` rejects our Sign key. The 4qd / ADR-008 line that
"the migration rotation is authorised by our key" is therefore false, and exporting our Sign
private to the user would hand them a key that has been in our custody — a contaminated C3.

**Decision.**

1. **We do not export `managed_key_blob`.** The user signs at C3 with a key they generated
   locally, which we have never held. I3 is identity + data + connectivity, not "leave with
   the operational key we used to sign for you." Exporting our Sign private is a contaminated
   C3 — the withdrawn zan.2 sentence.

2. **`migrate_c2_to_c3` is the only climb path.** It is one transaction and one `UPDATE`
   that writes the new document, sets `managed_key_blob` NULL, and sets `rung = c3`
   (Postgres CHECKs are per-statement). It also writes `custody_events` and `consent_log`.
   **`apply_document_update` is not a climb path.** It MUST refuse a new document that is
   not valid for the stored rung (a C2 row's new document must still satisfy `is_c2`).
   Privilege-shape change that drops our Sign key only goes through `migrate_c2_to_c3`.
   Today's public `apply_document_update` can already persist a C3-shaped document and
   leave the blob — that is a defect the implementation node closes, not an acceptable
   interim.

3. **The user authorizes with Elect *private*, not Elect public.** `authorize_elect` as
   written matches public keys. The XID document is public, so naming the Elect public
   key is not authorization. `migrate_c2_to_c3` verifies a signature over the new document
   bytes by a key that holds `Elect` on the *stored* previous document. This retires
   ADR-008's "authorised by our key."

4. **Stored state must already be C2.** Fail closed unless `rung = c2` and `is_c2(stored)`.
   C1 `All` would pass a naive Elect check because `All` implies Elect — that is our key,
   not an exit.

5. **The C3 document (acceptance, not a new `is_c3` predicate).**
   - Same XID as the C2 row (I1).
   - **Keys we hold:** every Sign+Auth key on the stored C2 document (there is no
     operational-public column; the blob is opaque). None of those publics may retain
     Sign, Elect, All, Transfer, Verify, Update, Delegate, Burn, or Revoke on the new
     document.
   - **User capability:** some key we do not hold can Sign, and some key we do not hold
     can Elect (same key or a hot/cold split — ADR-008's good C3). Some user key keeps
     `Update` so later resolver relocation is possible. Do **not** require Sign and Elect
     on one key; do **not** infer C3 vs C4 from privileges. The rung column is the rung.
   - **Resolution:** N≥2 *distinct hosts*. At least one host's eTLD+1 is outside the
     operator-host allowlist (`identikey.me`, `identikey.io` — all subdomains). Hostless
     URIs (`btcr:…`) do not count as "not us." Do not CNAME-follow. Refuse localhost /
     RFC1918. We cannot prove a third-party URI is honest; we only refuse to be the
     entire set.
   - **Provenance:** if C2 had no mark, C3 must start one. The **client** creates the
     genesis mark and holds the generator. The server refuses a C3 document with no mark
     when C2 had none, and refuses a submitted document that carries generator material
     (plaintext or encrypted). We must not hold a generator that would win every future
     threshold read.

6. **`successor_digest`, when present.** v1 does not turn pre-rotation on (ADR-008). If
   the column is set, the user's device checks it against the key it generated before
   submit (`identikey-core-4qd`). The server stores the public document; it does not
   re-derive the digest.

7. **Consent.** `action = c2_to_c3`. `result = signed` means "authorized instruction
   completed," not "we produced a signature." Proof is A3 or A4 only (not A0/A1/A2).
   Insert consent first, then the event with `consent_id`.

8. **Resolver relocation is this ceremony, the first time.** Later relocation is an
   Elect-gated document write that does **not** change privilege shape, blob, or rung
   (`identikey-core-cmd`).

9. **C3→C2 is not this ceremony.** I4, later, fail closed if invoked here.

**Rationale.** Handing them our Sign key would make C3 "self-custody of a key we used to
hold." Generating a fresh user Sign key and dropping ours makes C3 a key we have never
been able to use. Relocating resolution at the same moment is what makes the climb satisfy
the exit test rather than a change of who can *sign* while we still decide what the world
believes is current. A general document-write that can drop our Sign without destroying
the blob would make the ceremony optional — so that write is refused.

**Consequences.**

- The original zan.2 sentence "managed key handed to the user" is withdrawn. Destroy, do
  not export.
- A C3 identity may still have an account row here (OIDC convenience, recovery
  subscription). That is not custody. `managed_key_blob` is the custody bit. "Stop paying"
  here means stop paying for custody, not account deletion (salt / consent export is
  ADR-009 / I3 data, a different path).
- Our convenience resolver (`identikey-core-998`) may remain one of the N. It must not be
  the only one.
- Implementation (`nod-c2-c3-exit`) closes the `apply_document_update` hole and adds
  `migrate_c2_to_c3` using the private `apply_document_update_tx` hook (or equivalent)
  inside one transaction. This ADR does not write those functions.
- Do not add an `is_c3` that means "one key has Sign+Elect." That rejects ADR-008's
  hot/cold C3, cannot tell C3 from C4, and fights `is_c2`.

**Actions this decision commits us to:**

1. Implement `migrate_c2_to_c3` and close `apply_document_update` against privilege-shape
   escape, in the implementation node — not here.
2. Fail closed on the cases in design.md (not-C2, XID change, our key as signer, no Elect
   signature, our publics still privileged, user cannot Sign or Elect or Update, resolution
   only-ours / hostless-as-not-us, missing provenance / generator present, A0/A1/A2 proof).
3. Record the climb on `consent_log` as above.

---

## ADR-012: Guilds are identikey-keyspace-v1 keyspaces; identikey-keys is a replica, not the home ✅ Decided 2026-09-01

**Context.** Lightning Mesh needs a shared secret (product word: **guild**) held by a roster
of identikeys rather than one XID — a house, a family, an access-node's member set. The wire
format for that object already exists: sibling repo identikey-protocol
`docs/standards/identikey-keyspace-v1.md` (ADR-002 split that repo out). This ADR maps that
protocol onto identikey-keys instead of re-specifying it here.

**Decision.**

1. **A guild is a keyspace (protocol), not a row.** Id is the identikey-log `content_hash`
   of the genesis op (protocol §3): outer genesis is the first admin `keyspace.join`; inner
   genesis is `keyspace.nest`. No second identifier, no eighth op kind, no guild-namespaced kind.
   Kinds stay protocol §4.1 (`keyspace.join` / `change` / `leave` / `assign-node` / `nest` /
   `epoch-begin` / `epoch-commit`). "Guild" is Lightning Mesh UI/Admin vocabulary only;
   `identikey-keys` and `identikey-log` say `keyspace`.

2. **Postgres is a cache, not the home.** identikey-core may materialize applied ops (roster,
   wraps, nested ids) for query convenience, but a keyspace's holders can continue it from
   their own log replicas if that materialization is deleted. `consent_log` stays C2
   access-credential proofs; it is not reused as the keyspace log.

3. **Admin is the protocol §6.1 roster boolean**, not a fork of it. After genesis, only a
   current admin's Ed25519 `Op.actor` may append administering kinds, with the genesis
   exception that the first joiner is valid iff `admin: true` in that same join body. Join
   and leave do **not** Elect — they never touch the member XID document.
   `authorize_elect` continues to gate XID document writes only (ADR-001, ADR-010); keyspace
   join does not call it.

4. **Wrap-target is the user's X25519 encapsulation key on the stored XID document**,
   not IdentiKey Sign+Auth, not a passkey, not a converted Schnorr signing key.
   `c2_native` + `PrivateKeyBase::new()` (bc-components 0.31) puts **BIP-340 Schnorr
   (secp256k1) + X25519** on the user key, not Ed25519 and not P-256. Protocol §7's
   `x25519-xchacha20poly1305` recipient is a 32-byte X25519 u-coordinate; that is
   the encapsulation half already in the document. Protocol §7.2 (Ed25519→X25519
   birational map) does not apply to Schnorr. Protocol §5 names Ed25519-via-X25519
   or P-256; an errata line for a native X25519 encapsulation key is the protocol
   repo's box, not a fork here.

   The C2 IdentiKey Sign+Auth key is **not** a wrap-target and **must not** appear
   on the roster or author `keyspace.*` ops. `managed_key_blob` is **not** a
   wrap-target. C1 rows have no user key and **cannot be members**. A row whose
   user X25519 private is neither sealed nor held by the user has a named wrap
   recipient but cannot unwrap. A held seal is not that case: unwrap runs under
   `encapsulation_unwrap` consent, and rewrap under `encapsulation_rewrap`
   consent. That X25519 is still not an `Op.actor`,
   an admin, or a signer. PUK rotation of that encapsulation key is an Elect
   rewrite of the XID document (`apply_document_update`) that sets the
   encapsulation seal to NULL and installs no replacement, then
   `keyspace.epoch-begin` / `epoch-commit` to retarget wraps. A later open
   against the new public fails closed. Join/leave still do not Elect.

   **Roster vs wrap.** Protocol §6 `RosterEntry.puks` admits `alg` `ed25519`,
   `x25519`, or `p256`. `ikp-2l8` landed 2026-10-13 (`8ac2c70`): `x25519` is
   the 32-byte u-coordinate of a native encapsulation key, used as
   `Wrap.recipient` directly, and it is a wrap-target only. identikey-keys
   mints `alg: "x25519"` on a §6 `RosterEntry` for a C2 row of this store.
   `admin: true` still requires an Ed25519 `actor`. A wrap-only join may
   still name that public as a §7 `Wrap.recipient` without a roster line.

   **Actor.** Schnorr cannot author `keyspace.*` and cannot be `admin: true`.
   Passkeys and A4 `identikey_auth` `device_public_key` stay `credentials` rows;
   they are not the admin companion. Until a user-held Ed25519 actor exists
   (wallet-held key, or a second Ed25519 in the document — a later named change),
   a C2 row cannot be `admin: true`. Day-one house genesis admin is that
   user-held Ed25519, **not** IdentiKey Sign+Auth.

   **Live instance.** `POST /signup` seals the user X25519 scalar from
   `PrivateKeyBase::x25519_private_key()` in `encapsulation_key_blob`
   (`IKEK` v1, under the same managed wrap key as `IKMK`, not inside
   `managed_key_blob`) and then drops the `PrivateKeyBase`. The Elect
   private is not retained. `managed_key_blob` still holds only the
   operational Ed25519 seed. Rows written before this seal keep a null
   `encapsulation_key_blob` and still cannot unwrap. With the wrap key and
   a valid `encapsulation_unwrap` consent, IdentiKey can open a PTK wrapped
   to a held C2 member, including a house keyspace. That is custodial: the
   operator holds the wrap key, so the consent check is policy in this
   service. `encapsulation_export` is how the owner leaves with the scalar.
   Do not wrap to `managed_key_blob` or to the operational companion X25519.
   Climb refuses while the seal is present and no `encapsulation_export`
   consent-log entry exists. After a logged export, climb nulls the seal
   and does not return the scalar.

   **Friend rewrap.** `POST /account/encapsulation/rewrap` is the production
   open. One `rewrap` consent opens a data key already wrapped to the owner
   and returns a new §7 wrap to a friend's published X25519. The body is
   that wrap. The data key and the scalar stay off the wire. This is not
   proxy recryption. A returned wrap cannot be revoked; stopping that friend
   means a new data key. A friend whose seal is null cannot open the wrap
   through IdentiKey. Begin reports `friend_has_seal` for that case and
   still returns the wrap, because the friend's published key is a valid
   recipient. Rewrap does not write a keyspace op. A house PTK wrap is still
   a §7 wrap, so this consent can put that data key in a non-roster friend's
   hands. That is the same leak a member already has once they can read the PTK.

5. **Device revoke, PUK rotation, and PTK rewrap are three separate steps**, not one. Revoking
   a `credentials` row does not by itself edit the PTK wrap-list. The cascade is: device
   revoke → user rotates PUK → keyspace rewraps the PTK to the latest PUK. There is no
   dedicated rewrap kind; a wrap-list change is `keyspace.epoch-begin` then
   `keyspace.epoch-commit`.

6. **Fade is administering, not remaining wraps.** If the last `admin: true` entry leaves,
   further administering ops (protocol §6.1) stop verifying — the keyspace cannot accept new
   joins or leaves. Ciphertext keyed to the last-committed PTK keeps decrypting until an
   epoch commits; fade is a liveness property of who can change the object, not cryptographic
   death of what already exists.

7. **Eviction is hybrid (protocol §8).** A kick takes effect on the roster/blacklist
   immediately (instant, non-cryptographic). Cryptographic eviction is
   `keyspace.epoch-begin` then `keyspace.epoch-commit`, all-or-none, with the commit's
   parent matching the begin. Concurrent `epoch-begin` ops that are not ancestors of one
   another do not merge and neither applies until an admin nacks one or a later begin
   parents exactly one. identikey-keys implements that consumer rule; it does not invent a
   merge strategy of its own.

8. **Two profiles, no OIDC guilds claim.** Protocol `profile` is `"house"` (configurable
   epoch; a kick MAY begin an epoch) or `"access-node"` (long epoch; join/leave MUST NOT
   rotate the PTK per event, nested after `keyspace.assign-node` then `keyspace.nest`).
   `keyspace.assign-node`'s `node` field is stored as opaque 32 bytes — Lightning Mesh fills
   it with its own node id, identikey-keys does not interpret it as an XID. identikey-oidc
   must not emit a claim named `guilds`; today's tokens stay iss/sub/aud/iat/exp + optional
   nonce, userinfo `{sub}`.

**Rationale.** The protocol repo already answers "what is the wire, what is a genesis id,
what is admin, how do epochs conflict" — restating any of that here would let this crate's
copy drift from identikey-protocol's. The two words matter because Lightning Mesh's product
surface (guild) and the wire-level object (keyspace) have different audiences and different
stability guarantees; collapsing them into one vocabulary would tempt a guild-namespaced kind
that forks the protocol. Refusing Sign+Auth as a wrap-target keeps the C2 privilege split
(ADR-010) intact inside guilds: we may act as the user's Sign+Auth *operator*, but a guild's
content must not be readable through *our* key just because we host the account.
A PTK wrapped to a held user X25519 is readable by the operator who holds the
managed wrap key, under `encapsulation_unwrap` consent. That open is the sealed
encapsulation key, not Sign+Auth.

**Consequences.**

- identikey-keys becomes a **replica and optional cache**, not a source of truth, for guild
  keyspaces. Deleting its Postgres materialization loses convenience, not data — holders'
  own log replicas remain authoritative.
- Implementing `keyspace.*` apply/wrap/rotate against this mapping is `add-keyspace-runtime`,
  not this ADR. Access-node wrap-on-login is `identikey-core-trr.2`. Fleet client SSID and
  Lightning Admin verbs are tracked separately (`client-network-name`,
  `mjolnir-mesh-st1.3`, `add-lightning-admin-guild`) — D1 radio/SSID orthogonality is
  unaffected: SSID is a public network name, association is not keyspace membership.
- Identity (XID + keyspace membership), agency (Biscuit), and data (Recrypt) stay three
  uncollapsed layers; a keyspace op must not double as an agency grant or a data-layer key.

**Actions this decision commits us to:**

1. `add-keyspace-runtime` implements apply of `keyspace.*` ops from holders' replicas,
   optional Postgres materialization of roster/epoch/wraps, and refuses IdentiKey Sign as
   keyspace admin or wrap-target, leaving `authorize_elect` on the member XID path alone.
2. Do not add a dedicated rewrap kind, a guild-namespaced op kind, or a second keyspace
   identifier in any implementation node under this capability.
3. identikey-oidc changes in this area are reviewed against "no `guilds` claim" before merge.

**Amended 2026-11-28.** "Guild" in this ADR means the keyspace that Lightning Mesh
screens label a guild. A governed group (identikey-protocol `identikey-group-v1`),
which the product word guild also names, is a different object. It binds no keyspace
and holds no secret, and this ADR does not describe it. Decided by the user on
2026-11-28: groups and keyspaces had been spoken of as one thing, and are now told
apart.

---

## ADR-013: Keyspace governance is pluggable; settlement, freshness, and consumption are distinct ✅ Decided 2026-09-24

**Status.** Successor to ADR-012. ADR-012 remains the definition of the current
`identikey-keyspace-v1` mapping. This decision records the accepted architecture in
`openspec/changes/add-pluggable-keyspace-governance/design.md` and
`openspec/specs/keyspace-governance/spec.md`, accepted by the independent architecture
review in `openspec/changes/add-pluggable-keyspace-governance/reviews/2026-09-24-re-advise-5.md`.
The **wire owner is `identikey-protocol`**; this repository consumes its versioned keyspace
wire and must not extend it locally.

**Context.** A collective needs an identity that can outlive any one roster or governance
adapter, while governance decisions need deterministic finality and secret release needs a
stronger, consumable freshness boundary. Approval, settlement, activation, and consumption
are therefore separate facts. Treating any one of them as another would let delivery order,
stale state, or a replay decide authority.

**Decision.**

1. **A guild XID is not the keyspace genesis id.** The guild XID is the collective's stable
   identity; ADR-012's genesis-op content hash identifies a particular keyspace lineage.
   Binding and identity-control evidence connect them canonically without collapsing the two
   identifiers. A governance handoff may replace the bound keyspace successor while the guild
   XID remains stable.
   ⚠️ Amended 2026-12-02: the construction behind this decision changed,
   and group v1 binds no keyspace. See the amendment at the end of this ADR.

2. **Version 1 roster-admin remains authoritative until an upstream migration cut.** The
   current `identikey-keyspace-v1` roster-admin rules continue to govern v1 operations. A
   pluggable governance adapter cannot reinterpret old wire or silently supersede those
   rules. Only a versioned migration boundary defined by `identikey-protocol`, with explicit
   old-client rejection and outgoing/incoming evidence domains, can cut authority over to a
   successor. This repository must not mint op kinds, local wire variants, or an implicit
   migration marker.

3. **Approval signatures are not settlement.** A fully signed approval is a candidate
   transition, not proof that it won. With no admissible settlement record, no candidate is
   selected. Exactly one admissible settlement record selects its named successor. Two
   admissible settlement records selecting competing successors freeze the keyspace; arrival
   order cannot choose a winner. Activation and recovery consume the selected outcome only
   after the applicable settlement and handoff gates hold.

4. **Secret release requires both freshness and consumption.** A releaser must validate an
   admissible freshness witness under the selected governance profile and atomically record a
   consume record at the common ordering boundary before releasing secret material. The
   witness establishes that the action is current enough to be admitted; the consume record
   makes that admission single-use and orders it against handoff, recovery, restart, and
   concurrent consumers. A signature, cached approval, maximum-age observation, or settlement
   record alone is not authority to release a secret.

**Consequences.**

- Governance is pluggable at the verification/finality boundary, not by changing the v1 wire.
  `identikey-protocol` owns any new version, migration encoding, or op-kind change.
- Wallets, resolvers, and relying parties verify the guild-XID/keyspace binding and the
  applicable identity-control evidence; a retained key or stale bundle does not redefine the
  collective.
- Implementations fail closed on absent, stale, replayed, contradictory, or wrong-domain
  evidence. Competing settlements freeze rather than resolve by observation order.
- Downstream implementation nodes receive acceptance packets scoped to their existing
  handoffs: governance verifier/adapters, collective identity and binding, holder-key
  lifecycle, threshold signing/release, Registry settlement/deployment, and replica repair.
  Those packets must cite this ADR and the accepted change contract; they do not gain license
  to alter the upstream wire or invent operation kinds.

**Amended 2026-12-02 (`align-governance-with-group-v1`).** identikey-protocol
folded its change `add-governed-groups` on 2026-11-27, which accepted
`docs/standards/identikey-group-v1.md`. It is the first wire for the collective
identity this ADR describes. It keeps the three facts
this ADR separates: approval, settlement, and freshness. Unknown mechanisms
still fail closed, and nothing falls back to a single admin. Five points of
this ADR change or narrow. The rest stands.

1. **Decision 1, the construction.** The decision stands: a guild XID is a
   stable collective identity and is not a keyspace genesis id. The
   construction behind it changes. The accepted design
   (`openspec/changes/archive/2026-09-24-add-pluggable-keyspace-governance/design.md`,
   "Collective identity and binding") derived the XID from a dedicated
   inception key and tied it to a keyspace with a binding proof that key
   signed. A private key cannot be shown to have been destroyed. A founder who
   kept that key could sign a second founding after a handoff, and a verifier
   that held only the XID could not tell the two apart without a checkpoint it
   already trusted. The group XID is now SHA-256 of a domain label and the
   bytes of the founding entry (standard §3, §16.1). Nobody holds an inception
   key, and a second founding entry is a different XID. Decided by the user on
   2026-11-26 (identikey-protocol
   `openspec/changes/archive/2026-11-27-add-governed-groups/steer.md`).

2. **Decision 1, the binding.** Group v1 binds no keyspace. A group is not a
   keyspace, and group membership is not keyspace membership. "Binding and
   identity-control evidence connect them canonically" describes a later
   profile. Until one exists, no keyspace is controlled by a group, and "a
   governance handoff may replace the bound keyspace successor" has no case to
   apply to. ADR-012 is unchanged: a v1 keyspace is governed by its roster
   admins. The XID is stable across roster, rule, key, and witness changes.
   Two things limit what a group can do under it, and they differ. A verified
   conflict freezes the group for good for a verifier that has stored it, and
   nothing new is authorized. A conflict is two settled entries at one sequence
   in one bundle whose chain has that verifier's stored tip, neither of them
   retired evidence (item 5). A
   `policy` rule that can no longer be met is not a freeze: the root cannot be
   recovered, and the last state, live grants, heads, and every rule that can
   still be met carry on under the same XID. In either case the members may
   found a new group, which is a new XID.

3. **Decision 4 and freshness.** Decision 4 is unchanged for secret release,
   and group v1 releases no secret. The standard adds a weaker thing this ADR
   did not have, a grant. A grant holder acts in its own name with its own
   key, and a relying party honors the grant against a head no older than the
   grant declares. That is delegation under bounded staleness. It is not the
   freshness and consume boundary of decision 4. It does not authorize a group
   signature, a group authentication, control of a group document, a secret
   release, or a durable installation. The witness in v1 is one trusted
   operator. It cannot author an entry or take a group over. It can refuse to
   settle, backdate a receipt, hide a later revocation from a verifier on
   first contact, and end a group in one case, by settling two approved
   entries at one sequence. Once the group has replaced that witness, a late
   receipt by it freezes only a verifier that has not verified the replacement
   (standard §9.2, §9.3). The anchor that would let any verifier check what
   is current is a reserved slot (`mech.anchor`, `none` in v1) with nothing
   defined behind it.

4. **Consequences, second bullet.** "Wallets, resolvers, and relying parties
   verify the guild-XID/keyspace binding and the applicable identity-control
   evidence" now reads, for group v1: they verify the group XID, its log from
   the founding entry, and a head. Group v1 has no identity document, no
   binding proof, and no group signing key.

5. **Handoff, and "a retained key … does not redefine the collective".** For
   group v1 that clause holds for every verifier in one sense only. A removed
   member key cannot approve any entry after the state that removed it. Two
   other powers do not move with the roster. The exit key is a whole private
   key, and replacing owners does not replace it: the key the current policy
   names settles a witness-only replacement the current `policy` rule approved,
   whoever holds it. The exit key supplies no approval, and holding it takes
   nothing from a member key. And a replaced key can still sign. An entry at a
   past sequence is checked against the state before it, whenever it is made,
   so a replaced member key, witness key, or exit key can still sign something
   that checks against the sequences where it was good (standard §9.2).

   The standard retires such a key for each verifier separately (standard
   §8.7, §9.2, §13, §14.1, as amended at protocol `9a82bc3`; decided by the
   user on 2026-11-29, identikey-protocol
   `openspec/changes/add-group-verifier/steer.md`). A rival beside a bundle's
   chain, not past the chain's last settled entry, is checked a second time
   against the state at that entry. The key that signed its receipt must still
   be the witness key, or for an exit receipt the exit key, named there, and
   each rule it had to meet must be met by approvals whose members still hold,
   in that state, the key that signed and the rule's role, its proposer must
   still hold the key that proposed it, and each consent it needed must still
   be supplied, by a key it adds to the consenting member or by an old key it
   leaves with that member and that the member still holds, and no key it adds
   may be one the chain has named and that state does not give to the same
   member. Otherwise it is retired evidence and is ignored. And a bundle shows a conflict or an
   established unreadable entry only when its chain has the verifier's stored
   tip among its settled entries. So once a verifier has verified the entry
   that replaces a key, as an entry of its chain, an entry that needs that key
   freezes nothing and stops nothing for that verifier, unless a later entry of
   the chain names the key again, and a chain that leaves its chain before its
   tip is not accepted. A conflict or an unreadable entry the verifier had
   already stored stays.

   A verifier on first contact, or one that is behind the replacement, cannot
   know of it and is still exposed. To it, keys that met an entry's rule at a
   past sequence, with the witness key of that sequence, can still make a
   second settled entry there, which is a conflict when the verifier verifies
   both in one bundle whose chain has its stored tip. A verifier shown the two
   only in separate bundles does not freeze: its stored tip is a hash, not the
   other record, and it keeps to the chain of its tip (standard §9.3, §14.1). With keys that met the `policy`
   rule there they can also make an entry no v1 verifier can read, which stops
   such a verifier, or another chain from there, which it accepts. An old exit
   key is admissible only at a sequence whose predecessor state names it, and
   only for a witness-only replacement. With keys that met the `policy` rule
   there it needs no witness, and the replacement names a witness of the
   signers' choosing, so to such a verifier it can be the second entry of a
   conflict or the start of another chain. Retirement has costs the standard
   states: a real equivocation by a witness can go unseen by a verifier whose
   chain has since replaced that witness or the approving members' keys, and a
   verifier that was led onto another chain while it was behind reads
   retirement from that chain (standard §9.2). So a group v1 handoff is a
   transfer of present roster authorization, and it retires the outgoing keys
   for each verifier that has verified it and for no other. It is not reported
   as an exclusive transfer of all governance powers, and no profile that gives
   one is defined.

Vocabulary. **Guild** stays the product word. In the protocol the governed
actor is a **group** and a shared-key lineage is a **keyspace**. ADR-012's "a
guild is a keyspace" names the shared-key half and still holds for v1
keyspaces. ADR-001's derivation, an XID from an inception key, is unchanged for
a person's XID. A group XID is a second derivation with the same length and the
same text form, and its bytes do not say which kind it is.

Still open, and not decided here: the version cut that brings a keyspace v1 log
under a group; secret release under a governed group; the anchor; the ordered
consume record for a durable binding; and whether an XID document can be
projected for an XID that has no inception key (protocol spike H2, not run).

The living requirements amended with this ADR are "Stable collective XID",
"Full governance handoff", "Collective control evidence", "Handoff phases are
independently abortable", and "Freshness witness for new authority" in
`openspec/specs/keyspace-governance/spec.md`. One requirement is added with
them, "The governed actor may be a group", which says how the rest of that
contract reads when the governed actor is a group and not a keyspace.

---

## ADR-014: identikey-core hosts a group witness; its register is the decision ✅ Decided 2026-12-02

**Status.** Records the architecture of `openspec/changes/archive/2026-12-02-add-group-witness` (capability
`group-witness`), accepted by the independent architecture review in
`openspec/changes/archive/2026-12-02-add-group-witness/reviews/2026-12-02-advise-3.md`. The protocol is
`identikey-protocol` `docs/standards/identikey-group-service-v1.md` section 6; this
repository implements it and does not extend it.

**Context.** A group under `witness-v1` (ADR-013's amendment) needs one party to order its
entries: to say which entry is the one at a sequence, to put a time on it, and to say what
is current. The one thing that party must never do is sign receipts for two entries at one
sequence of one group. Everything else it gets wrong is a failure to serve; that one is a
fork the group cannot repair without its exit key.

**Decision.**

1. **A separate trust role.** With `IDENTIKEY_GROUP_WITNESS=1` identikey-core is an
   ordering authority for the groups whose state names its witness key: a witness set of
   one, trusted for order, clock, and currentness, and for nothing else. It is not the OP
   and not the registrar. It shares no table with the registrar and is mounted beside it
   at `/group-witness`. Off is the default, and off touches no witness table and creates
   no key.
2. **The register row is the decision.** A request to settle writes one row of
   `group_witness_rows` and commits it before any signature exists. The receipt is signed
   from the row afterwards, and again whenever it is asked for; the witness's own receipts
   are never stored. A process that dies between the commit and the answer has decided:
   the next request, read, or head answers from the row.
3. **The store refuses a second row.** One row for a sequence of a group is a primary
   key. A row names the row before it by a foreign key, with a check that closes the SQL
   NULL hole. Rows cannot be updated, deleted, or truncated (triggers). The group's turn
   (an advisory lock, class `0x4947_5701`) orders requests; the constraints hold whatever
   the code does.
4. **The database's durability is a safety property.** Every writing transaction sets
   `synchronous_commit = on`. The mount and the writing commands refuse a database that
   reports `fsync` or `full_page_writes` off. Storage that honours a flush is the
   operator's duty: the software cannot see it.
5. **A restore is a recovery.** A restore from backup, a failover that can lose
   acknowledged commits, or a volume that comes back older than it was may have lost rows
   whose receipts are already out. The software cannot see a missing row. The operator
   runs `identikey-server group-witness start-recovery` before the server serves again.
6. **A register in doubt stops signing.** A key is in recovery when the register has no
   record of it (unless this boot created it), when it is shown a receipt under that key
   that no row explains, or when the operator says so. In recovery the witness signs no
   new receipt and no head, in any group; it still answers from its rows. Every new
   decision and every head takes the key's row `FOR SHARE` as its last check, so a
   recovery that committed first is seen whichever group it started in. Recovery ends only
   by the operator's `end-recovery` with both statements: the register holds every receipt
   the key has signed, and nothing else signs with the key.
7. **Every check is the verifier's.** Entries, receipts, bundles, and the stored record
   are checked by the `identikey-group` crate. The witness adds the gates of profile 6.4
   in the profile's order and nothing of its own.

**Consequences.**

- One witness key per deployment. Changing the key under a register that holds rows the
  old key settled is refused at boot in this version.
- The witness's clock is in every receipt and head. A host whose clock is wrong signs
  wrong times; keeping it right is the operator's duty.
- The count of groups founded by route is capped (1,024) and never frees, because rows
  are permanent. Admission by the operator is not capped.
- While a key is in recovery its groups can leave only by the exit path. That is the cost
  of refusing to guess, and it is why the mount fails closed.
- The custody route reads every custody record with a managed key on each request. It is
  acceptable while the witness is off by default; an index is a later change.
- Whether the witness is turned on for `auth.identikey.me`, and with which key, is not
  decided here. No production witness key exists.

## ADR-015: The OP signs group entries with the managed key, after consent that names the entry ✅ Decided 2026-12-02

**Status.** Records the architecture of `openspec/changes/archive/2026-12-02-add-managed-group-approval`
(capability `managed-custody`), accepted by the independent architecture review in
`openspec/changes/archive/2026-12-02-add-managed-group-approval/reviews/2026-12-02-advise-2.md`. The profile
(`identikey-protocol` `docs/standards/identikey-group-service-v1.md` section 10) leaves this
ceremony to the operator and says only that its output is an ordinary signature.

**Context.** A group's entry takes effect when enough owners' keys have signed it. An owner
with a hosted account has an approval key this server holds, sealed in `managed_key_blob`.
A signature on a group entry is not a login: it can add a member, change who approves, hand
out a grant, or move the group to another witness, and a settled entry cannot be taken back.
So the consent must be for one entry and no other, the person must be shown that entry
first, and the proof must be one the server cannot make from a session it already has.

**Decision.**

1. **The account's existing managed operational key signs.** No second key is made for a
   seat. The ceremony signs only the 32-byte `sign_digest` it computed from an entry it
   decoded with the verifier's decoder, of a kind v1 implements. No route takes a digest or
   bytes to sign, and one function in `identikey_keys::group_approval` calls the signer.
2. **The passkey assertion's challenge is a digest that names the entry.** The WebAuthn
   challenge is the SHA-256 of a fixed-width transcript: the account, the attempt, the group,
   the entry hash, the `sign_digest`, the key, a server nonce made at begin, `iat`, `exp`,
   the proof kind, and the caller's commitment. webauthn-rs has no way to choose a
   challenge, so the digest is written into the serialized authentication state, and a test
   fails if that field moves. Finish recomputes the digest from the row and requires the
   stored digest, the state's challenge, and the challenge in the signed client data to
   equal it. The account cookie is not read by any route.
3. **The person is shown the entry by the server.** The page is rendered from the stored
   attempt: the kind, the sequence, the changes in words as the group client's model
   computes them, the key, and whether it signs as proposer or approver. Begin refuses an
   entry it cannot read and one whose stated result is not the state it computes.
4. **The caller supplies the chain, and the server says so.** The server keeps no verifier
   record between attempts. It verifies the `LogBundle` the caller gives and describes the
   entry against that. The page says that this is not a claim that the chain is current.
5. **The signature is released only after the verifier has checked the entry with it.**
   Finish is one transaction: lock the attempt, the custody row, and the credential row in
   the order `revoke_device` uses; check the proof; open the blob; sign; run the verifier's
   check on the entry with the signature added; write the audit; end the row; commit; and
   only then answer. A result that is neither approved nor open ends the attempt as failed
   with no signature stored. The server hands the signature to the caller that began and
   sends it nowhere.
6. **The server signs as proposer.** A group whose owners all have hosted accounts must be
   able to propose. A bare entry's proposer must be a key already on the roster, and the
   verifier's signature-independent checks run before consent.
7. **A development stand-in, marked from begin to audit.** With `IDENTIKEY_DEV_LOGIN=1` a
   second finish route takes the consent digest in place of a passkey. The proof kind is in
   the transcript, neither finish route can end the other's attempt, and the stand-in writes
   no `consent_log` row.
8. **Off unless enabled.** `IDENTIKEY_GROUP_APPROVAL=1` mounts `/group-approval`; any other
   value fails boot; unset, the path is 404 and the table is not touched.

**What is traded.**

- One key, three payloads, separated by shape. The managed key already signs the
  identikey-auth Challenge payload and the Mjolnir session bind. A group signature is over
  exactly 32 bytes; the other two are CBOR arrays that are never 32 bytes, the responder
  refuses to sign 32 bytes, and tests pin both. There is no domain tag in `sign_digest`:
  the group standard fixes it. This is a property of the encoders, not of the key, and it
  does not license a fourth use.
- The seat's key dies in a climb. C2 to C3 destroys the blob. A group that lists the key
  must replace it by a roster entry before the climb. Nothing here does that.
- The server holds the key (profile 10.1). A consent step its own software enforces does
  not change that. The custody statement goes on listing every managed account key, and a
  managed approval never makes a group independent of this operator.
- The server's signature is not a claim that the entry will settle. An open entry can
  still turn out never to be approvable.
- Storage. Begin is unauthenticated and has no rate limit. Only the number of live
  attempts for an account (8) and the size of one bundle (262,144 bytes) are bounded.
  Expired attempts keep their bundle until the operator runs
  `identikey-server group-approval prune`. Production needs a rate limit or a quota before
  the flag is set there.
- The whole group client crate is a dependency, HTTP client included, for three model
  functions and `merge`. Debt against `ikp-e4t`.

**Rejected.**

- *A second managed key for each account, for groups only.* It would give real key
  separation. It needs a new sealed blob and a new key on every XID document, and the
  campaign decided (DECISION 13) that the existing key with the shape guards is enough.
- *Signing from the account cookie.* A session is not consent to one irrevocable entry.
- *The library's random challenge, bound by a row alone.* The assertion would then not
  name the entry, and the binding would rest on the server's table only.
- *The server posts the signature to the registrar.* It would make the OP a client of
  another role and give it a view of where groups live. The caller posts it.
- *A verifier record kept by the server.* It would let the page say "current", and it
  would make the OP a party that tracks every group its users belong to.
- *An A4 proof (a user-held Elect key).* A seat that has its own key should sign with it;
  that is another change (FACT 19 on the campaign bead).

## Open questions

1. **Pre-rotation.** ~~Open~~ — decided as **ADR-008** (adopt). Whether `bc-xid` implements it
   natively is an implementation question, not an open decision (`identikey-core-zan.5`).
2. **XID document resolution.** ~~Open~~ — decided as **ADR-007**.
3. **Pairwise subject identifiers.** ~~Open~~ — decided as **ADR-009**.
4. **Stewardship structure** — `licensing-and-commons.md` §5 (a)/(b)/(c)/(d). Currently
   materially (b).
5. **C2 consent-record format.** ~~Open~~ — settled at the schema layer 2026-08-16
   (`identikey-core-zan.1`).
   - **Signed/proved by** the *access* credential that authorised the action: a WebAuthn
     assertion at A3, or an `identikey-auth` Response at A4. Not by the managed Sign key —
     a log of our own signatures would make C2 self-certifying theatre.
   - **Stored in** `consent_log` (Postgres): append-only, hash-chained per account. UPDATE
     and DELETE are refused. The hash is computed in-process (`identikey_keys::consent`)
     so the encoding cannot drift from a SQL expression.
   - **Shown from** the row: when, what action, for whom, which credential, outcome. The
     account UI (`ccf.11`) renders it; the table is already shaped for that.
   - We take the hash-chain *pattern* from `identikey-storage-auth` and do **not** depend
     on that crate (AGPL + recrypt; LEARNINGS 2026-07-28). The full capability-envelope
     wire format is still available later if a grant needs to leave the server; the C2
     audit log does not need it.
6. **Is WebCrypto non-extractable a distinct rung (C2.5)?** Stronger than C2, weaker than C3;
   device loss unrecoverable. Deferred.
7. **Does the OP advertise custody rung to relying parties** via `acr`/`amr`? Useful for
   RPs wanting to require C3+, but leaks user posture to every RP. Default: no.
