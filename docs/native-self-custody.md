# Native self-custody and identity history

**Status:** Direction and implementation inventory, 2026-12-02. User decisions
are distinguished below from recommendations and open protocol work. This is
not a new wire specification or a claim that native browser login has shipped.

## Decisions from the native-login discussion

- Start with a **new identity created and controlled by identikey-desktop**.
  Attaching a device to an existing hosted identity is a separate journey.
- Use the existing `identikey-wallet` / recrypt foundation: **Ed25519 is the
  default signing direction; ML-DSA-87 is the PQ signing target**.
- Borrow and extend the existing state-chain work into **one verifiable
  authority history per personal identity**. Do not create independent classical,
  PQ, desktop, and hosted histories that can each decide who controls it.
- First journey: the person visits `auth.identikey.me`, approves the browser's
  login request in the native app, and authenticates with a locally held key.
  The provider verifies that proof; it does not sign it with a managed user key.
- Until assisted recovery exists and is configured, sole self-custody is C4,
  not C3. Copies of an encrypted wallet alone do not establish guardian recovery.

ML-DSA generates signatures ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)).
ML-KEM establishes a shared secret for encryption and other symmetric uses; it
is not a signature algorithm ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)).

## Current sign-in scope — shape reconciliation, 2026-12-03

[The sign-in shape](shapes/sign-in.md), especially its journey matrix in
section 4, supersedes the remote-browser steer recorded below. Duke selected
same-computer app approval (J1); the pairing-code remote-browser journey (J5)
is not offered, including behind an opt-in warning. Codes remain a Direction
for introducing two of our apps (J6), not browser login.

Passkeys as sign-in-only operational keys (J2-J4) are a separate intention,
including RP-ID-scoped admission and any app-as-provider spike. They are the
root of browser sessions, never identity authority or recovery. Hosted migration,
app introduction, and lost-device recovery remain Direction/Open. The current
identity is C4 until a recovery journey exists. Pre-rotation support remains
required before C4 release; its enablement conditions are unchanged.

The orchestrator verified the original user approvals and the later request to
bring them into this campaign in the source discussion. Root DECISION 3 records
why this supersedes the intervening "Leave undecided" dialog. quf.2 needs a
revised same-computer contract and fresh review; quf.1 remains unchanged.

## Earlier steer, 2026-12-03 (remote scope superseded by the shape)

The user included **remote-browser approval in the first release**, alongside
same-computer approval. The browser need not run on the device holding the
native signer. This selects scope, not a transport or an acceptance of active
relay risk. The approval profile must cover the remote journey explicitly;
matching codes and request links alone remain insufficient evidence of the
human's intended browser.

The user **retained ADR-008's pre-rotation support requirement before the first
C4 release**. Support must be implemented; enablement remains off unless a
separately custodied successor and recovery path exist. A reserved field is
not completion. Reconcile the existing `identikey-core-zan.5` work and require
its evidence at release; do not create a competing implementation task.

These decisions are recorded on intention `identikey-core-quf` and its affected
nodes. They do not activate implementation or choose guardian recovery, a
witness network, or an external anchor.

## What exists, and what must be reconciled

Inspected at core `f3b67f8`, protocol `94f7209`, desktop `79e73b2`, and recrypt
`0be9ed9`. These are source observations, not production deployment checks.

- `identikey-wallet/src/basic.rs`: Ed25519 plus optional ML-DSA-87 material.
  `IKEYW` v2 encrypts a Gordian Envelope with Argon2id and XChaCha20-Poly1305;
  it is a wallet container, not an identity-history freshness service.
- `recrypt-core/src/sign/mod.rs`: Ed25519 signatures with optional ML-DSA-87.
  A present PQ signature must verify; policy can require it. This is not a
  PQ-only signature profile.
- `identikey-auth/src/state.rs`: state-chain **v1 requires one ML-DSA-65
  control key, threshold 1**. It rejects other profiles. Ed25519-only control
  and ML-DSA-87 control require an explicit upstream extension and migration
  rules; do not relabel existing v1 bytes or silently weaken its verifier.
- The state verifier already checks predecessor authority, incoming control-key
  signatures, sequence/parent links, migration anchors, and fork state. Its
  compact `Trust` detects siblings of the **current head**, not arbitrary forks
  presented after that head has advanced. It supplies neither durable storage
  nor a network freshness protocol. Full-history evidence retention needs work.
- Core's `pq-state-chain` capability and pending work in `add-pq-session-proof`
  use ML-DSA-65. They do not already implement the chosen wallet profile.
  Session MACs are not transferable evidence of who signed an identity change.
  Its proposed session opening uses the control key; do not adopt that opening
  as ordinary device login and thereby unlock the root on every login. No
  state-chain integration call site was found under core's `crates/`; durable
  record ingestion, storage, and authority resolution are not already wired.
- `identikey-desktop/src-tauri/src/identity.rs` currently prefers P-256 hardware
  signing where available and falls back to an Ed25519 OS-keychain seed. The
  Ed25519 default direction has not yet changed that selection code. Backend
  changes must not silently replace an enrolled identity's key.
- `identikey-oidc` verifies URN responses against an issuer audience and an
  in-memory key-to-XID map. The inspected server registers subjects only in
  tests. Durable, revocation-aware authority lookup and binding to the approved
  browser/client request are still required.
- Hosted signup constructs a split document, discards the Elect private key,
  and stores the account as `c2`. This contradicts ADR-010's user-held-Elect
  criterion. A cookie or recovery email cannot recreate that authority. This
  inventory does not relabel records or authorize a takeover of those XIDs.

The identifiers also differ. Wallet `BasicIdentity.fingerprint` is
`BLAKE3(raw Ed25519 public key)`; an auth fingerprint is
`BLAKE3(dCBOR(algorithm-tagged public key))`; a personal XID is
`SHA-256(canonical inception-key CBOR)`. Reuse wallet storage and keys, but
do not equate these hashes. Pin the inception encoding and stable XID binding
before creating durable native identities. Device rotation must not change XID.

There is also an inception-encoding divergence, verified after the Fable consult:
`bc-components` 0.31.1 `XID::new` hashes `SigningPublicKey::to_cbor_data()`;
Ed25519 is tag 40022 around `[2, key_bytes]`. Auth's `xid_for_control_key`
in `state.rs` hashes the `{alg, key}` map of a **PQ** key. It currently takes
`PqPublicKey`, not Ed25519. Extending that map-based formula to classical keys
would not reproduce bc-xid's Ed25519 XID. Define exact bytes and golden vectors;
"SHA-256 of the inception key" is not sufficient interoperability guidance.

A classical-key-derived XID also leaves a first-contact bootstrap problem after
classical signatures cease to be trusted: a forged inception authorization can
introduce a rival PQ root. Returning verifiers with retained migration anchors
have evidence that a fresh verifier lacks. A genesis-derived XID can commit to
initial policy and PQ keys **if actually included**, but hashing a genesis that
contains only classical authority does not itself make future signatures PQ
secure. The choice between bc-xid-compatible inception, committed genesis, and
PQ inception remains explicit protocol work before persistent identities ship.

## Recommended history model

The owner authors the history; replicas retain its bytes; verifiers independently
check authority and retain accepted checkpoints. Self-custody means control of
signing authority, not responsibility for being the only available copy.

Use the existing state-chain as the starting point for a versioned extension.
Each authority transition commits the identity, predecessor digest, sequence,
and resulting authority/policy. Check it against the preceding accepted state,
including proof of possession for newly added control keys. Keep exact canonical
records and signatures, not just the current key list. The wire owner remains
`identikey-protocol`; core must not invent a local variant.

One authority history does not mean logging every login or document signature.
Authentication proofs stay ephemeral and purpose-bound; action and consent logs
may reference the authority digest without becoming alternate sources of control.
The revised recommendation names the carrier: **the extended state chain is
native identity authority**. XID documents and OIDC key lookups become projections
of accepted history. ADR-007 also gives provenance marks ordering authority;
those cannot remain a second independent way to choose a native identity's head.
Choose a deterministic document projection or a chain commitment to its exact
bytes, and specify the authority cutover and old-client behavior. This is a
proposed native profile, not a change to the existing resolver contract.

Recommend **distinct control and operational keys from the first slice**.
The wallet's Ed25519 control key authorizes changes; the existing device signer
has only operational `auth` authority for login. V1 already has an operational
list, so this builds on an existing distinction. This lets wallet Ed25519
coexist with a hardware P-256 device key without replacing either. Whether to
retain that hardware preference or require Ed25519 for device signing remains
an explicit product choice; the user's Ed25519 default direction is not silently
reinterpreted here. Distinct keys on one machine are not distinct compromise
or recovery domains. Inception/control identity reuse also remains a choice.

A login credential must not gain rotation authority merely because it
authenticated a browser. Once a profile requires PQ authorization, a classical
fallback must not bypass it.
Adding PQ later cannot retrospectively make classical history PQ-secure;
checkpoint acceptance while classical signatures remain trusted still matters.

The owner can commit locally without an online witness under a profile that
allows it. That proves an authorized history, not a globally unique latest head.
Concurrent writers, old backups, or compromised retired keys can create forks.
Start with one authority writer and explicit compare-and-append semantics;
multi-device control needs a defined coordination or settlement rule.

Fable proposes classical-plus-optional-PQ control, predecessor authorization
by both halves once PQ is required, and proof of possession by incoming control
keys. That is a candidate profile, not an automatic registry change. Requiring
both halves changes loss/recovery behavior; future PQ-only migration and recovery
exceptions need explicit authorization rules. Do not freeze today's algorithm
pair into an unchangeable lifetime requirement. A version-changing successor
needs a defined migration envelope, predecessor-authorized transition, and
fail-closed behavior for unsupported readers. Existing v1 does not accept such
an upgrade merely because the previous key signs it.

**Retired control keys:** v1 can permanently mark a verifier forked when a
former control key signs another valid successor beside its current head,
including a successor introducing an attacker-held replacement key. Group §9.2
retires some evidence relative to the verifier's accepted chain. Borrow the
threat analysis, not a blanket "ignore old keys" rule: doing so can conceal a
real earlier equivocation and cement whichever branch a verifier first accepted.
The personal profile needs a precise rival/retirement rule, persistent conflict
state, and tests for both arrival orders, key reintroduction, stale verifiers,
and first contact. Retaining more history alone does not decide this policy.

## Availability, freshness, and recovery are different duties

**Availability:** retain complete history and required signatures on multiple
independent storage targets, for example local disk and encrypted recrypt backup.
A digest or timestamp cannot reconstruct lost records. Secret wallet material
and public verification history have different disclosure requirements; public
key relationships can still expose personal metadata.

**Freshness:** retain the last accepted `(XID, sequence, digest)` at each verifier.
Accept only a verified extension under the chosen profile; do not rewind to a
valid older prefix. A restored verifier's old checkpoint remains a lower bound,
not evidence of today's head. A restored wallet must reconcile current-state
evidence before authoring another transition; if the selected freshness policy
cannot be satisfied, stop the write rather than fork from the backup's tip.
First contact and total loss of checkpoints need an explicit bootstrap/freshness
policy. Asking several replicas improves
availability but does not prove latestness if all can serve the same stale view.

**Checkpoint witnesses:** independent parties can retain observations of heads,
answer fresh challenges, and help expose inconsistent views. Define whether they
merely attest observation or actually settle the unique next entry. A witness
that settles transitions is an ordering trust role, with withholding, clock,
durability, and replacement obligations like the group witness. A quorum needs
explicit fault assumptions and intersecting read/write rules; collecting any
two signatures does not by itself guarantee a unique head. Counts and roles are
not selected here. Existing ADR-007 resolver-diversity requirements remain.

**First-slice limit:** ADR-007 requires at least two declared resolver hosts,
including one outside the operator's domains, for C3/C4. An OP-only resolver
prototype does not satisfy that requirement, even with an export button or a
local backup. Either provide the second independently operated resolution path
for release or explicitly amend the requirement. This consult does not grant
an interim exception. Copies for backup and resolvers available to counterparties
are separate obligations.

**Recovery:** guardians might store full history, encrypted backup fragments,
key-reconstruction shares, checkpoints, or authority to approve a recovery
transition. These are separate powers. Prefer full replication for nonsensitive
verification history; threshold splitting is useful for secret material when
the recovery design calls for it. A guardian policy must be authorized before
loss, not appointed afterwards by whoever can access the account.

Recovery must obtain sufficiently current history as well as usable authority.
Reconstructing an old key does not make it currently authorized. A recovery
transition needs explicit ordering against normal rotations, revocations, and
competing recovery attempts. Share replacement, guardian revocation, loss of
quorum, retained old shares, and recovery of the backup decryption key all need
contracts. Email account recovery does not acquire any of these powers.

## Timestamping and a possible chain anchor

OpenTimestamps proves that committed data existed before a point in time using
Bitcoin anchoring. Pending calendar proofs need completion; the completed proof
and committed data must be retained for independent verification. See its
[overview](https://opentimestamps.org/) and
[client documentation](https://github.com/opentimestamps/opentimestamps-client).

**Recommendation:** consider it as asynchronous evidence for periodic history
checkpoints, not as a synchronous dependency of login. Inference from its proof
semantics: it does not establish that the signer was authorized, that the
checkpoint is latest, that no sibling was stamped, or that the history is
available. Both branches can be timestamped. Choosing the earliest timestamp
as the winner would add a new settlement rule; none is selected here.

**Consultation refinement:** timestamps may help establish that classical-era
migration evidence predates a verifier's chosen cryptographic cutoff. This is
only a candidate bootstrap policy, not an automatic substitute for a trusted
anchor. In particular, the state digest hashes the **unsigned** record: stamping
it does not establish when its authorization signatures existed. Such a policy
would need a commitment to the complete canonical authorization evidence
(including required signatures and relevant authority chain), acceptable time
and anchoring assumptions, and rules for competing pre-cutoff histories. It
cannot establish absence of earlier key compromise, uniqueness, or currentness.
Timestamp evidence is not the only possible externally retained checkpoint.

An EVM deployment could implement a registry that accepts one authorized
successor per identity and exposes a finalized head. That needs a contract and
verifier profile covering authorization, replay domains, finality, reorgs,
availability, upgrades, and operator powers. Storing arbitrary hashes alone
does not supply those properties. A private EVM fork's trust comes from its
own validators and governance, not Ethereum's validator set. Ethereum documents
its own consensus and finality assumptions
[here](https://ethereum.org/en/developers/docs/consensus-mechanisms/pos/).

**Recommendation:** do not introduce a new chain for the first login. Keep
checkpoint evidence separable from identity authorization so timestamping or a
future settlement profile can be added deliberately. No timestamp service,
validator set, witness quorum, or guardian scheme is adopted by this note.

## Browser login acceptance boundary

The website creates a short-lived pending request bound to the initiating
browser. The app displays and signs the verified request context. Bind purpose,
issuer, request identity, and (for OIDC) client and authorization context so a
proof cannot complete another browser's request or be redeemed by another client.
The exact transcript and app-opening transport remain protocol/design work.
The current generic challenge is not sufficient just because it has a nonce.

**Recommended browser path:** native approval completes a first-party pending
login and sets that browser's account session. When the login was started by an
OIDC relying party, it completes `/authorize` and returns the normal PKCE-bound
code. The native app need not redeem `/token` or receive the browser's tokens.
The URN grant remains a distinct direct-token path with its own client-binding
gap; it is not required to carry this browser ceremony.

Fable's proposed binding can reuse the existing Challenge wire: hash a canonical,
domain-separated login transcript into its nonce, with fresh server randomness
inside the transcript. Bind all displayed context, XID, state digest, request,
issuer, purpose, and applicable OIDC fields; distinguish first-party requests
from OIDC ones explicitly. The verifier stores and matches the exact challenge
and transcript; generic signature verification alone is insufficient. The app
fetches the request from an expected/trusted issuer over TLS rather than trusting
fields supplied by a deep link, recomputes the commitment, and signs only after
approval. Account selection, request transport, and exact encoding still need
contracts and vectors. Reusing the Challenge shape does not eliminate the need
for a documented application profile.

**Relayed approval:** an attacker can create a request in their own browser and
send its link to the victim. The request can be authentic and perfectly bound,
yet approval logs the attacker in. Number matching helps accidental confusion,
but an attacker can relay that number too; do not label it phishing-resistant.
The first journey needs a threat model and a concrete mechanism to bind approval
to the user's intended local browser (and a remote-browser policy with explicit guarantees and limitations), with a relayed-request negative test. A browser secret
protects completion from unrelated browsers but does not prove that the requesting
browser belongs to the approving human.

At completion, verify current authentication authority and consume the request
atomically with the decision that creates the browser session. Define ordering
against revocation and restart, plus expiry, cancellation, duplicate submissions,
and recovery after an interrupted response. A valid signature alone does not
insert a key binding. Keep private keys out of browser messages and provider
storage. Provider-signed OIDC tokens remain distinct from user-signed proofs.

A previously issued cookie or token does not disappear when a device is revoked.
Recommend retaining the authenticating key and accepted state digest in the
server's session/refresh record, and rechecking current key authority and fork
state on refresh and sensitive operations. A later head need not invalidate a
session if the key remains authorized; that policy differs from the strict
same-digest follow-up in `add-pq-session-proof` and must be specified. Existing
bearer access tokens checked offline can remain valid until expiry; immediate
revocation needs an online check or another explicit mechanism. Do not expose
XID, key fingerprint, or a globally correlatable state digest in pairwise OIDC
tokens by default. Fable's suggestion to put the digest in tokens is narrowed
to internal provenance so it does not undo ADR-009's privacy boundary.
Subsequent user-signature operations require their own native approval; do not
silently fall back to managed signing after native login.

## Pre-rotation gate discovered during consultation

ADR-008 says pre-rotation is optional and off by default, but its shipping gate
also says it must exist before the first C3/C4 identity. These are different
claims: supporting pre-rotation is not enabling it for a single-device user.
That gate is still in force. A reserved field or a promise of future v2 does
not implement it. The user retained the support gate on 2026-12-03: implement it before release.
Deferring it is not the chosen policy. Preserve the requirement for a distinct
successor custody domain and recovery path whenever it is enabled. Guardian
pre-rotation cannot be called safe merely because the record can encode a hash.

## Minimum slice after the Fable consultation

Recommended dependency order, still requiring a reviewed protocol contract:

1. Pin the inception bytes, authority carrier, control/device roles, and version
   transition policy. Resolve the ADR-007/008 release obligations explicitly.
2. Create and durably save the local wallet, genesis, and operational-key
   authorization; publish only verification evidence. Store complete records,
   signatures, accepted head and conflict state at the verifier. No managed user
   signing key is created. Make export and restore behavior part of acceptance.
3. Verify an operational-key replacement and rejection of the old key in tests
   before relying on the first login, even if the rotation UI comes later.
4. Deliver the browser-bound native approval and authority-aware session path,
   including revocation/restart races, relay handling, and refresh provenance.

This is a sharper first slice than the earlier broad "record changes later"
plan. Guardians, independent settlement, and timestamps can remain later work;
identity continuity and the release obligations above cannot be assumed away.

## Scope of the next protocol decisions

The next contract needs to settle inception encoding and wallet binding, control
versus device roles, the versioned Ed25519/ML-DSA-87 extension, retained fork
evidence, and durable commit/restart behavior. It also needs a declared freshness
policy for first contact and restored devices. Full rotation UI, guardian
ceremonies, and external settlement are follow-on work rather than completed
features implied by the first successful login.

The group implementation is a reference for predecessor authorization,
commit-before-receipt durability, idempotency, and honest first-contact limits.
It is not itself a personal identity profile: group v1 has no group signing key,
and does not authorize personal authentication or secret recovery.

## Consultation disposition

Fable 5.2 supplied a read-only architecture consultation on 2026-12-02; the
parent checked its claims against the sources before incorporating them. This
was not an implementation acceptance or a change to any active wire contract.

Adopted as recommendations: name the state chain as the native authority
carrier; separate wallet control from operational authentication at the first
slice; complete browser authorization rather than send browser tokens through
the app; establish rotation verification before UI; and record the missing
ADR-007/008 release gates. Verified source gaps include the inception encoding,
control-signed PQ session opening, and lack of core state-chain integration.

Qualified rather than adopted wholesale: transcript hashing still needs a
profile; code comparison does not stop active relay; unsigned digest timestamps
do not date signatures; retired-evidence rules trade off equivocation detection;
public state-digest claims can defeat pairwise privacy; an OP-only deployment
is not automatically exempt from the exit requirements. A suggested v2 shape
is not a settled migration or recovery policy.
