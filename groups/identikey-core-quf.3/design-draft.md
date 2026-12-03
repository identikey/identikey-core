# quf.3 initial architecture draft: native custody release policy

- **Author:** Fable 5.2 (`claude-fable-5-2`), design sub-agent for
  `identikey-core-quf.3` (`update-native-custody-release-policy`),
  2026-12-03. Worked alone, no subagents.
- **Status:** draft for the parent orchestrator. Seven bindings are
  decided below. Four forks are returned as options with one
  recommended each (section 9). No review verdict.
- **Not done:** no commit, no bead change, no edit outside this file, no
  runtime code, no test run. Nothing here claims that any verifier,
  wallet, or resolver test has passed.
- **Kind:** release policy. It consumes the accepted authority contract
  (`add-native-identity-authority`, `c7ea352`) and changes none of its
  rules.

## 1. Inputs read

| Source | Used for |
|---|---|
| `docs/shapes/sign-in.md` sections 3, 4, 8 | J1 is the release; J5 not offered; passkeys never recover control; C4 until a recovery journey exists |
| `add-native-identity-authority/design.md` sections 9, 10, 13, 14, 15 | Rule 2 (pre-rotation), handoff refusal, commitment limits, writer duties |
| `reviews/2026-12-03-r2-advise.md` notes C and D | The two questions this node owes an answer to |
| `docs/ARCHITECTURE.md` ADR-007, ADR-008 | Resolver floor; support against enablement; lost successor |
| `adr-amendments.md` of the authority change (staged, not applied) | Where the commitment lives for a native identity |
| Beads `zan.5`, `29v`, `wzr`, `vt4`, `quf.4`, `quf.5`, `quf.6`, `quf.7`, `quf.8`, `quf.9` | Dispositions and evidence owners |
| `vectors/native-identity-v2.json` | Scenario names cited as evidence |

## 2. Terms

- **Native identity:** a XID whose authority is a version 2 state chain
  written by the desktop wallet. Its rung is C4: the person holds the
  only control key and no recovery journey exists (shape section 8,
  item 1).
- **Support:** every verifier enforces `control.next` as the authority
  contract's section 9 rule 2 and section 10 state it.
- **Enablement:** a writer originates a `next`, that is, signs a record
  that carries a `next` its parent did not carry.
- **Carrying:** a writer copies an existing `next` unchanged into an
  operational record. Rule 2 requires this. It is not enablement.
- **Runs:** the software can create and use a native identity.
- **Released:** native mode is offered to people as a finished rung.
  Section 8 lists what must be true first.
- **Operator:** whoever administers the OP at `auth.identikey.me` and
  its store.

## 3. Decisions

Each is DECIDED inside the bindings the parent gave. The rejected
alternative follows each one.

### D1. Support is required before the first native C4 release. Enablement is off.

Support is the verifier rule already accepted in quf.1:

- a parent with `next` accepts only a record that keeps the control keys
  and the same `next`, or a record whose control keys hash to that
  `next`;
- a violation is `commitment-violated`, and an invalid record is not
  evidence of a rival;
- a version handoff is refused with `commitment-violated` while `next`
  is outstanding, even when every current key signs it.

This holds in every build of the shared verifier, for every identity,
with no switch. It is gate G2 of section 8.

Enablement stays off in this release. The released wallet has no
setting, flag, environment variable, or hidden command that originates
`next`. It still carries a `next` it finds on its own chain, because a
record that drops one is invalid.

Enablement opens only when section 4's criteria are demonstrated, and
by its own reviewed change. This campaign demonstrates none of them, so
a normal C4 identity ships with pre-rotation off.

Rejected:

- **Defer support.** The human kept the requirement on 2026-12-03
  (ADR-008 steer decision). Not selected and not offered.
- **Reserve the field and call it support.** A verifier that parses
  `next` and does not enforce it gives the commitment no force. ADR-008
  and the authority contract both say a reserved field is not support.
- **Ship a disabled emit path behind a switch.** A switch is one
  configuration error away from the strictly negative case of ADR-008:
  a single-device successor, no protection, and a permanent way to lose
  rotation. The shape's rule against shipping a risky journey behind a
  switch applies the same way here.
- **Enable at genesis for everyone.** With one device the successor
  sits in the same custody domain as the current key. ADR-008 forbids
  that configuration at every rung.

### D2. zan.5 is satisfied by evidence from quf.4. No second implementation.

`identikey-core-zan.5` stays the one bead that owns the support
obligation, and it keeps blocking quf.9. It closes on evidence, not on
code written under it.

- The work that satisfies it is quf.4's shared verifier in
  `identikey-protocol`. Nothing is built under zan.5.
- zan.5's planned mechanism (an extension assertion on the `bc-xid`
  document, step 2 of its order of work) is not built. For a native
  identity a commitment the authority chain does not enforce has no
  force (authority design, section 16, F3). The `successor_digest`
  column that `29v` left is not written for native identities in this
  release. If a later change writes it or a document assertion, that is
  a copy and never an input to a verifier.
- zan.5 closes when quf.4's evidence (section 5) exists at a named
  commit. Its close reason cites that commit and the scenario names,
  and says the extension-assertion plan was superseded for native
  identities. quf.9 then repeats the check against the integrated
  build.
- The closure covers identities governed by the version 2 chain. It
  claims nothing for a document-governed identity. No hosted identity
  can reach C3 or C4 today (signup discards the Elect key, and J7 is
  Open). A later journey that creates a C3 or C4 identity outside the
  version 2 chain owes ADR-008 gate 1 again under its own node.

Bead edits this needs, for the parent to make (none made here): add
`zan.5` depends on `quf.4`; retitle or annotate `zan.5` so "deferred
from v1" no longer reads as the current policy.

Rejected:

- **Build the extension assertion as well.** Two carriers for one
  commitment means two places that can disagree, and the document's
  copy would be the one no verifier enforces. The parent instruction
  and the root bead both say reconcile, do not duplicate.
- **Close zan.5 now on the design vectors.** The vectors are produced
  by a Python reference with no ML-DSA verification. Support means the
  shipped verifier enforces the rule.
- **Close zan.5 as superseded with no evidence.** That would be an
  implied waiver of ADR-008 gate 1.

### D3. A lost committed successor permanently ends control rotation and version handoff.

This follows from accepted rules and is now stated as policy (r2
note C):

- a commitment cannot be dropped or changed by the current keys;
- a rotation under a commitment needs the current keys and the
  committed keys (F3: the commitment adds a requirement and never a
  second way in);
- a handoff to a later version is refused while a commitment is
  outstanding.

So once a record with `next` is accepted, losing the committed
successor's private material means, for the life of the identity:

| Still possible | No longer possible |
|---|---|
| Adding, replacing, and revoking operational keys | Replacing any control key |
| Changing the committed document, so also the resolver set | Adding ML-DSA-87 to control |
| Signing in | Moving to a later record version |

The mirror case has the same result. If the current control key is
lost and the successor is held, the successor alone can do nothing.

There is no escape in this campaign. Superseding recovery
(`identikey-core-wzr`) and guardians (`identikey-core-vt4`) are not
built and are non-goals of the root bead. The control key in office
when the successor is lost is the last one the identity will ever have.

This sentence is part of the enablement criteria (E4) and of the text
shown to a person before any future enablement.

Rejected:

- **Let the current keys drop a commitment after a waiting period.**
  That is a rule change to quf.1 and gives a thief of the current key
  the same exit.
- **Let the committed keys rotate alone.** That is F3 option (b),
  superseding recovery, which the parent decided against for version 2.
- **Leave the consequence implicit because it follows from the rules.**
  r2 handed it here because a person choosing enablement must be told.

### D4. Late enablement brings a fresh control key into office and commits on that record.

When enablement later opens for an identity that already exists, the
writer does this (r2 note D):

1. Generates a new control key set K′ that has never been in office.
2. Has the separately custodied successor set K″ ready under section 4.
3. Writes one rotation record: control keys K′, `next` = commitment of
   K″, signed by the old keys (authorization) and by K′ (possession).

For an identity enabled from the start, the genesis record is that
record: the inception key is K′ and the genesis carries `next`.

A compliant writer never adds `next` to a record whose control keys
were already in office before that record. Verifiers still accept such
a record (quf.1 section 9: "If P has no `next`, the record may add
one"). The policy binds writers only, and no verifier rule changes.

Why: a key that has been in office may already be exposed. A thief who
holds it can commit their own successor, which cements the thief
instead of evicting them (ADR-008, consequences). A fresh key has no
exposure history on the record that commits.

Limits that stay true after enablement, in the words a person and a
relying party should be given:

- **A commitment protects only a verifier that holds the committing
  record.**
- **First contact.** The inception key can sign a second genesis
  without `next` at any time. A verifier with no record that is shown
  only that genesis accepts it (scenario
  `second-genesis-omits-commitment-first-contact`).
- **Fork before the commitment.** A key that was in office below the
  committing record can sign a branch from there that omits `next`. A
  verifier that never saw the committing record accepts that branch
  (`commitment-added-late-first-contact`). Late enablement therefore
  leaves every earlier control key with this power, and enablement at
  genesis leaves only the inception key with it.
- **Holders report conflict and pick no winner.** A verifier that holds
  the real chain and is shown the other branch ends with no authority
  for the identity, permanently in version 2
  (`commitment-added-late-holder`,
  `second-genesis-omits-commitment-holder`).

Pre-rotation is not a global guarantee against takeover. It is a
guarantee to verifiers that already hold the commitment.

Rejected:

- **Add `next` to the key already in office.** Cheaper by one rotation.
  It commits from a key with an exposure history, which is the one
  hazard ADR-008 names for late adoption.
- **Make verifiers refuse a late `next`.** That changes quf.1 after
  acceptance and voids the r2 accept, for a property a verifier cannot
  check anyway (it cannot tell a fresh key from an exposed one).

### D5. ADR-007 stands for native identities. Independence is a host another party runs.

No native-mode exemption. A released native identity declares N ≥ 2
resolver hosts in the document its head commits to, at least one not
operated by the operator, and a consequential read needs K = 2.

A host counts as independent only when all of these hold:

1. **Its own runnable software and storage.** Another party can start
   it from published instructions on infrastructure the operator does
   not administer. It shares no database, volume, or credential with
   the OP.
2. **Its own publication path.** The wallet publishes records to it
   directly. A host that receives its records from the OP is a replica
   of the operator's store, because the operator can withhold from it.
3. **Its own retrieval path.** A reader reaches it at a declared
   address that does not pass through the OP or the operator's gateway.
4. **It is trusted for nothing but availability.** The reader verifies
   everything it returns with the shared verifier.

These do not count: a second table or schema in the OP database, a
read replica, a database backup, an export file, the wallet's own
backup, a second process behind the same gateway, or a second VM under
the same administrators. Local backup is not a resolver.

Reads:

- The consequential tier is ADR-007 decision 4. In this release the
  consequential read that must be evidenced is the one a restored
  wallet makes before it signs any record (authority design, section
  15, second duty).
- K = 2 means two declared hosts each return a chain that the verifier
  accepts for this XID. One being a prefix of the other is staleness,
  and the reader takes the longer. A reply that does not parse or does
  not verify is not a vote.
- Two valid records at one sequence, from any hosts, is a conflict.
  The reader fails closed, keeps the evidence, and picks no winner.
- Fewer than two valid replies is a refusal. It is never a single-source
  accept and never a fall back to cache.

Ordinary sign-in by J1 stays on ADR-007's cached tier: the OP checks
the head in its own store.

quf.7 pins the wire and quf.9 shows it in the integrated build. The
evidence must show a consequential read reaching the head with the
operator's host withheld, and a fail-closed disagreement. Section 9,
fork R1 covers how the first of those meets K = 2.

Rejected:

- **Exempt the first native release and let the OP be the only
  resolver.** The human kept ADR-007. At C4 the sole resolver is the
  one lever the operator would still hold over a self-custodial
  identity.
- **Count an export or a backup as the second resolver.** A relying
  party cannot read a file on the person's disk. The staged ADR-007
  text already says a second backup is not a second resolver.
- **K = 1 when only one host answers.** Then withholding one host
  turns every consequential read into a single-source read, which is
  the stale-document attack ADR-007 exists to stop.

### D6. The release gate is conjunctive, J1 only, and the control key is never swapped.

Section 8 has the list. The parts that are decisions:

- **J1 only.** Same-computer approval is the one sign-in journey for a
  native identity in this release. J5 is not offered in any form,
  including behind a switch. A request that did not start from the app
  on the same computer is refused.
- **Passkeys are not this release.** A native identity has no passkey
  journey here (J2 to J4 are a separate intention). No passkey, hosted
  session, or OP action can write or authorize a native authority
  record, now or later. Passkey possession never recovers control.
- **C4, said plainly.** The product names the rung and says that no
  recovery journey exists: losing the wallet and its backup loses the
  identity.
- **Two keys, two rules.** The control key is the wallet's Ed25519 key
  (with ML-DSA-87 when the person added it). It is never a hardware or
  OS-keychain device key, and no backend preference changes it. The
  device key is operational, privilege `auth`, chosen once at
  enrollment and listed in a record with its `alg`.
- **No silent substitution.** If the enrolled device key is missing or
  its backend is unavailable (hardware removed, OS change, restore onto
  another machine), the app cannot approve and says so. The key is
  replaced only by a new record that the control keys sign after an
  explicit wallet unlock. The software never signs with a different
  key in place of the enrolled one. quf.5 owns this.

Which backend a new device key prefers is fork B1 in section 9.

Rejected:

- **Gate release on the enablement prerequisites.** ADR-008 makes
  pre-rotation optional at every rung and negative on one device. A
  release that waited for guardians would not be this campaign.
- **Fall back to another device key automatically.** The enrolled key
  is what the authority head lists. A different key is unknown to every
  verifier, and a quiet re-enrollment would need the control key
  without the person asking for it.

### D7. Meeting the criteria authorizes no deployment.

quf.9 prepares evidence and a deployment procedure. It does not deploy.

- No criterion in this document, alone or together, authorizes a change
  to `auth.identikey.me`, a flag on the production guest, a public
  build, a push, or the creation of a production native identity.
- Release is a separate, explicit human action taken after reading the
  quf.9 package. It is gate G13, and it is not something an agent
  satisfies.

Rejected: **treat a passing quf.9 as the release.** The root bead says
production deployment is a separate explicit action and that the
campaign grant covers no production change.

## 4. Enablement criteria (not met by this campaign)

All must hold, per identity, before a writer originates `next`. They
restate ADR-008 gate 2 for the version 2 chain.

| # | Criterion | Demonstrated by |
|---|---|---|
| E1 | The successor key set lives in a custody domain distinct from the current control key: not the same device, not behind the same unlock, not in the same backup. | The successor is generated in that domain and never present in the wallet's process or backup. |
| E2 | The wallet has checked the successor before committing: the revealed public keys hash to the value it will write, the successor proved possession from its own domain, it is not the current key set, and under a hybrid parent it includes ML-DSA-87. | A signed possession proof over a fresh challenge, verified by the wallet. |
| E3 | A recovery path exists for the successor material and for the current control key, and using it does not bring both into one domain. | A rehearsal on a test identity: the primary holder of the successor is discarded, the successor is recovered, and it co-signs a rotation that the shared verifier accepts. |
| E4 | The person has been shown the consequence in D3 and confirmed it: lose the successor and control can never rotate and the identity can never move to a later version. | A confirmation step that cannot be skipped, recorded locally. |
| E5 | `next` goes on the record that brings the control key into office (D4). | A writer test that no other record shape can be produced. |
| E6 | A reviewed change turns enablement on. It names the custody arrangements it accepts for E1 and E3. | Its own OpenSpec change and advise. |

E3 depends on work that does not exist (`vt4`, and `wzr` if recovery of
a lost successor is to be more than a second copy). That is why
enablement is not part of this release.

## 5. What each downstream node owes

Nothing below is a new protocol rule. Each line is evidence of a rule
or duty the accepted contract already states.

### quf.4 (shared verifier, `identikey-protocol`)

The Rust verifier, with real signature verification, reproduces these
scenarios from `native-identity-v2.json` by name, with the same
per-step outcome and final state:

- `pre-rotation-chain`: genesis commits, an operational change carries
  the commitment, the rotation to the committed keys is accepted.
- `commitment-cannot-be-dropped`: the current key alone removes or
  changes `next`; both are `commitment-violated`.
- `uncommitted-successor-is-not-a-rival`: a rotation to keys the
  commitment does not name is `commitment-violated` before and after
  the real rotation, and leaves no evidence.
- `handoff-cannot-bypass-commitment`: a handoff with `next` outstanding
  is `commitment-violated` in both arrival orders.
- `commitment-added-late-first-contact`,
  `commitment-added-late-holder`,
  `second-genesis-omits-commitment-first-contact`,
  `second-genesis-omits-commitment-holder`: the limits in D4.
- `pinned-bad-commitment-is-atomic`: a pinned run with a commitment
  violation admits nothing.

It also adds fixtures for the cases r2 ran by hand, unless the published
set already holds them:

- `next` at genesis, then a handoff at sequence 2 signed by the current
  key: rejected, status stays active, no evidence.
- A rotation to the committed keys that lacks the incoming keys'
  signature: `missing-possession`.
- A genesis that commits to its own key set accepts a successor that
  drops the commitment. This pins why it is a writer duty and not a
  verifier rule.

And it shows there is one implementation: the desktop and the OP both
depend on this crate, and no build feature or runtime option removes
rule 2 or the handoff refusal.

### quf.5 (wallet, `identikey-desktop`)

- Every record the released wallet writes for a chain without `next`
  has no `next`. No reachable code path originates one.
- Given a chain whose head carries `next`, an operational change
  written by the wallet carries the same `next` and verifies. The
  wallet does not try to rotate control or hand off on that chain and
  reports why.
- The control key is the wallet's Ed25519 key. Control signatures need
  an explicit unlock, and the secret is not kept between signatures.
- With the enrolled device key made unavailable, approval fails with a
  stated reason and no other key signs. Replacement is a control-signed
  record.
- The wallet publishes each record to every declared host directly
  (D5, point 2).
- The app shows the rung (C4), where the control key and the device key
  are kept, and that pre-rotation is off.

### quf.7 (resolution)

- A second resolver host that meets D5 points 1 to 4, with instructions
  another party can follow to run it.
- A consequential read (the restored wallet's read before writing) that
  reaches the current head with the operator's host withheld.
- With fewer than two valid replies: refusal, no write, no rewind.
- With two hosts returning valid records that fork: conflict, fail
  closed, evidence kept, no winner.
- With one host stale: the reader takes the longer chain and does not
  rewind a head it already holds.
- A wallet restored from an old backup does not sign from the stale
  tip.
- A local backup or export offered in place of a host is not accepted
  as a reply.

### quf.9 (release evidence)

- The J1 journey recorded on a supported build with a representative
  OIDC client, and a remote-origin request rejected.
- The quf.4, quf.5, and quf.7 evidence above re-run against the
  integrated build, with commits named.
- zan.5 closed with the close reason D2 describes.
- A statement of who operates each declared host for the release, and
  that the operator holds no credential to the independent one. A test
  cannot show this; a person signs it.
- Documentation that separates what shipped from what did not:
  enablement, guardians, superseding recovery, J2 to J8.
- A deployment procedure, not executed.

### zan.5

- No code. A close reason that cites the quf.4 commit and scenario
  names, states that the commitment is the `next` field of the
  authority record, and states that the document extension assertion
  was not built.

## 6. Staged wording for the ADRs (not applied)

For the parent to apply when this change folds. Nothing in
`docs/ARCHITECTURE.md` was edited.

**ADR-008, after the native-identity paragraph staged by quf.1:**

> **Release policy for a native identity
> (`update-native-custody-release-policy`).** Gate 1 is met by the
> shared verifier enforcing `control.next`, including refusal of a
> version handoff while a commitment is outstanding. `zan.5` closes on
> that evidence; no document extension assertion is built. Gate 2 is
> unchanged and unmet: the first native release originates no
> commitment. Once a commitment is accepted, losing the committed
> successor permanently ends control rotation and version handoff for
> the identity; operational keys and the document can still change.
> Version 2 has no recovery from that. A writer that enables
> pre-rotation on an existing identity first rotates to a control key
> that has never been in office and commits on that record. Verifiers
> accept a commitment added to a key already in office; writers do not
> produce one. A commitment protects verifiers that hold the committing
> record and no others.

**ADR-007, after the native-identity paragraph staged by quf.1:**

> **What counts as a second resolver (same change).** A host is
> independent of the operator when another party runs it on
> infrastructure the operator does not administer, the wallet publishes
> to it directly, and readers reach it without passing through the
> operator. A second table, a replica, a backup, or an export of the
> operator's store is not a resolver.

## 7. What this policy does not do

- It changes no rule of the authority contract and adds no verifier
  input.
- It designs no guardian scheme, no superseding recovery, no resolver
  wire format, and no host software.
- It grants no exception to ADR-007 or ADR-008.
- It activates no node and authorizes no deployment.

## 8. Release gate for native C4

Native mode is released only when G1 to G13 are all true.

| # | Criterion | Owner |
|---|---|---|
| G1 | The authority contract is accepted and published as a standard with its vectors. | quf.1 (accepted `c7ea352`), quf.4 |
| G2 | Pre-rotation support: the shared verifier enforces rule 2 and the handoff refusal, with the evidence in section 5. `zan.5` is closed on it. | quf.4, zan.5 |
| G3 | Enablement is off: the wallet originates no `next` and carries one it finds. | quf.5 |
| G4 | The wallet keeps one durable identity across restart and restore. Control signatures need an explicit unlock. | quf.5 |
| G5 | The enrolled device key is never substituted. Its backend and the control key's storage are shown accurately. | quf.5, quf.9 |
| G6 | The OP holds no user signing key on the native path, binds each XID to one authority mode, and answers key lookups from the accepted head. | quf.6 |
| G7 | Resolver independence: N ≥ 2 declared hosts, one independent by D5, K = 2, with the withheld-operator and fail-closed evidence. | quf.7 |
| G8 | Restore freshness: a restored wallet does not write from a stale tip. | quf.7 |
| G9 | J1 works on the same computer, and a remote-origin request is refused. J5 does not exist in the build. | quf.2, quf.8 |
| G10 | No passkey, session, or OP action can write or authorize a native authority record. | quf.6, quf.8 |
| G11 | The product and documents say C4, say there is no recovery journey, and separate shipped behaviour from future work. | quf.9 |
| G12 | The evidence package is assembled and reviewed by a reader who did not write it. | quf.9 |
| G13 | A human decides to release and performs the deployment as a separate action. | Human |

May be false at release, with the product running C4 and enablement
off:

| Item | State at this release |
|---|---|
| E1 to E6, the enablement criteria | Not met. Pre-rotation is off for every native identity. |
| Guardians (`vt4`) and superseding recovery (`wzr`) | Not built. |
| J8, recovery of a lost device | Open. The wallet backup is the only way back. |
| J2 to J4, passkey sign-in for a native identity | Separate intention. |
| J6 second app, J7 leaving the hosted account | Not started. |
| A rotation UI | Non-goal of the root bead. Rotation is verified, not offered as a screen. |
| ML-DSA-87 on a given identity | Optional per identity. If quf.4's interoperability check H1 fails, the wallet must not offer the option; that is quf.4's and quf.5's call, not a gate here. |

May be false while the software merely runs (development and test
builds), and never at release: G7, G8, G11, G12, G13. A build without
G2, G3, G6, G9, or G10 must not create an identity that will be kept.

## 9. Forks returned to the parent

### R1. How a consequential read reaches the head with the operator withheld

The parent binding asks for evidence of a consequential read that still
reaches a head when the operator's host is withheld. At ADR-007's floor
(N = 2, K = 2) that cannot happen: withholding either host leaves one
reply, below K.

- **Option 1 (recommended).** Keep ADR-007's floor for identities.
  Evidence has two runs. With three declared hosts, two of them
  independent, the operator is withheld and the read reaches the head
  at K = 2. With two declared hosts, withholding either gives a
  refusal; the independent host alone still returns the full chain,
  which verifies and is reported as below threshold. The limit is
  stated in the release documents: at the floor the operator can deny
  consequential reads until the person changes the resolver set, and it
  cannot forge or rewind.
- **Option 2.** Raise the floor for native C4 to N ≥ 3 with two
  independent hosts. This makes the property true for every released
  identity. It amends ADR-007, which is the human's to do, and needs a
  second outside party before release.
- **Option 3.** Count the single independent reply as a consequential
  read when the operator is withheld. Not recommended: it is K = 1, and
  D5 rejects it.

Option 1 meets the binding literally without amending ADR-007.

### R2. Who may operate the independent host for the first release

- **Option 1 (recommended).** Independence is by control, as D5 states.
  The host is run by a party whose administrators are not the
  operator's, or by the person who owns the identity on infrastructure
  the operator does not administer and that relying parties can reach.
  A host under another organization name but the same administrators,
  cloud account, DNS account, or Mjolnir host does not count. The
  quf.9 package names the party.
- **Option 2.** Accept a second host run by the same people under a
  separate organization and separate infrastructure for the first
  release, recorded as a time-limited exception. This is an ADR-007
  exception and needs the human.
- **Option 3.** Accept published host software as enough, with no
  second host running. Not recommended: ADR-007 requires a declared
  host that serves, and an identity cannot declare a host that does not
  exist.

Option 1 means a real second party, or the person, must be running a
host before G7 can be true. That is a dependency on someone outside the
campaign, and the parent should surface it early.

### R3. Whether a resolver-set change is part of the gate

ADR-007 says relocation must be self-service or the exit degrades. For
a native identity a relocation is an ordinary record that commits to a
new document.

- **Option 1 (recommended).** quf.7 shows it at the record level, with
  no UI: a control-signed record changes the declared hosts, and a
  reader that follows the new head uses the new set. It is one more
  quf.7 evidence line under G7. Without it the Option 1 limit of R1 has
  no demonstrated remedy.
- **Option 2.** Leave it out of the gate and record it as a known gap
  in the release documents.

### B1. Which backend a new device key prefers

This is the operational key only. The control key is settled in D6.

- **Option 1 (recommended).** Keep the desktop's current order for the
  device key: a non-exportable hardware P-256 key where the platform
  has one, otherwise an Ed25519 seed in the OS keychain. The choice is
  made once at enrollment, recorded in the authority record with its
  `alg`, and shown in the app. quf.1 already carries P-256 operational
  keys. The runtime check H3 (33-byte compressed public key from the
  hardware signer) is owed by quf.5 before the first such key is
  written to a record.
- **Option 2.** Use Ed25519 for every device key. One algorithm on the
  login path and no dependence on H3. It gives up a non-exportable key
  for the signature made most often, and the root bead's "Ed25519
  default" is about the wallet's control key.
- **Option 3.** Let the person choose at enrollment. More surface for a
  choice few people can weigh.

Under every option the D6 rule holds: no substitution after enrollment.

## 10. Risks that remain

- G7 depends on a party outside the campaign running a host (R2).
- At the resolver floor the operator can deny consequential reads (R1).
- Any past control key can freeze a native identity at a verifier it
  reaches, and the inception key can always sign a second genesis.
  These are accepted limits of quf.1, not changed here.
- A native identity at this release has no defence against theft of the
  control key beyond the wallet's lock, because pre-rotation is off.
  That is the price of not shipping the single-device configuration.
- The enablement criteria are written before any custody arrangement
  for a successor exists. E6 requires them to be reviewed again when
  one does.

## Downstream evidence checklist

| Node | Artifact | Pass condition |
|---|---|---|
| quf.4 | Rust verifier run of the nine named pre-rotation scenarios | Per-step outcomes and final states equal `native-identity-v2.json`, with real signature verification |
| quf.4 | Three added fixtures (handoff at sequence 2 under a genesis commitment; committed rotation without incoming signature; self-commitment) | Rejected with no evidence; `missing-possession`; successor that drops the commitment accepted |
| quf.4 | Dependency and feature listing for the verifier crate | Desktop and OP use the same crate; no feature or option disables rule 2 or the handoff refusal |
| quf.5 | Writer test over every record shape the wallet can produce | No record originates `next`; no setting, flag, or command reaches such a path |
| quf.5 | Writer test on a chain whose head carries `next` | Operational change carries the same `next` and verifies; control rotation and handoff are refused with a reason |
| quf.5 | Device-key unavailability test | Approval fails with a stated reason; no other key signs; replacement needs a control-signed record after unlock |
| quf.5 | Custody display check | App shows C4, control-key and device-key storage, and pre-rotation off |
| quf.5 | Publication test | Each record reaches every declared host directly from the wallet |
| quf.6 | Authority-mode and write-path tests | No passkey, session, or OP action writes or authorizes a native record; hosted and native bindings refuse each other |
| quf.7 | Independent host with run instructions | A party other than the operator can start it; no shared store, credential, or gateway with the OP |
| quf.7 | Withheld-operator read (per fork R1) | The restored wallet's read reaches the current head at K = 2 without the operator's host |
| quf.7 | Below-threshold read | Fewer than two valid replies gives a refusal, no write, no rewind |
| quf.7 | Disagreement read | Forked valid replies give a conflict, evidence kept, no winner |
| quf.7 | Stale-backup restore | The wallet does not sign from the stale tip |
| quf.7 | Backup offered as a host | Not accepted as a reply |
| quf.7 | Resolver-set change (if fork R3 option 1) | A control-signed record changes the declared hosts and readers follow it |
| quf.8 | J1 journey and remote-origin request | Same-computer approval succeeds; remote-origin request is refused; no J5 route exists |
| quf.9 | Integrated re-run of the quf.4, quf.5, quf.7 evidence | Same results on the release candidate, commits named |
| quf.9 | Host operator statement | Names who runs each declared host; a person attests the operator holds no credential to the independent one |
| quf.9 | Release documents and deployment procedure | State C4, no recovery journey, pre-rotation off, the R1 limit; procedure written and not executed |
| zan.5 | Close reason | Cites the quf.4 commit and scenario names; states the commitment is the record's `next`; states no extension assertion was built |
