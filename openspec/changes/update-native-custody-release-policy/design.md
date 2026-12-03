# Native custody release policy

Release policy for a native C4 identity. It consumes
`add-native-identity-authority` at `c7ea352` and changes none of its
rules. The Fable 5.2 draft, including rejected alternatives, is
`groups/identikey-core-quf.3/design-draft.md`. This file is the
contract. The builder locked section 9 under the 2026-12-03 orchestrate
grant. The parent may reverse a lock before advise accept.

## 1. Terms

- **Support.** Every verifier enforces `control.next` as authority
  design section 9 rule 2 and section 10.
- **Enablement.** A writer originates a `next`: it signs a record that
  carries a `next` its parent did not carry.
- **Carrying.** A writer copies an existing `next` unchanged. Rule 2
  requires this. It is not enablement.
- **Runs.** The software can create and use a native identity.
- **Released.** Native mode is offered as a finished rung. Section 8.
- **Operator.** Whoever administers `auth.identikey.me` and its store.

A native identity's authority is a version 2 chain written by the
desktop wallet. Its rung is C4: the person holds the only control key,
and no recovery journey exists (`docs/shapes/sign-in.md` section 8).

## 2. Decisions

### D1. Support before the first native C4 release. Enablement off.

Support has no switch. A parent with `next` accepts only a record that
keeps the control keys and the same `next`, or a record whose control
keys hash to that `next`. A violation is `commitment-violated` and is
not rival evidence. A version handoff is `commitment-violated` while
`next` is outstanding, even when every current key signs.

The released wallet has no setting, flag, environment variable, or
hidden command that originates `next`. It still carries a `next` it
finds, because dropping one makes the record invalid.

Enablement opens only when section 4 is demonstrated, by its own
reviewed change. This campaign demonstrates none of it.

Deferral of support is not selected. A reserved field is not support.
A disabled emit path behind a switch is not shipped.

### D2. zan.5 closes on quf.4 evidence. No second implementation.

`identikey-core-zan.5` remains the support obligation and keeps
blocking quf.9. Nothing is built under it.

- The `bc-xid` extension assertion in zan.5's order of work is not
  built. A commitment the authority chain does not enforce has no force.
- The `29v` `successor_digest` column is not written for native
  identities. A later copy, if any, is never a verifier input.
- zan.5 closes when section 5's quf.4 evidence exists at a named
  commit. The close reason cites that commit and the scenario names,
  and says the extension assertion was not built for native identities.
- The closure covers version 2 chains only. A later C3 or C4 identity
  outside that chain owes ADR-008 gate 1 again.

Parent bead edits, not made here: `zan.5` depends on `quf.4`; the title
"deferred from v1" is no longer current policy.

Design vectors do not close zan.5. The Python reference does not verify
ML-DSA signatures.

### D3. A lost committed successor ends control rotation and handoff.

Once a record with `next` is accepted, loss of that successor's private
material means, for the life of the identity:

| Still possible | No longer possible |
|---|---|
| Add, replace, and revoke operational keys | Replace any control key |
| Change the committed document, including the resolver set | Add ML-DSA-87 to control |
| Sign in | Move to a later record version |

If the current control key is lost and the successor is held, the
successor alone can do nothing.

`identikey-core-wzr` and `identikey-core-vt4` are not this campaign.
There is no escape. The control key in office when the successor is
lost is the last one. This sentence is enablement criterion E4 and is
shown to a person before any future enablement.

### D4. Late enablement uses a fresh control key.

When a later change enables pre-rotation on an identity that already
exists, the writer:

1. Generates a control key set K′ that has never been in office.
2. Has the successor set K″ ready under section 4.
3. Writes one rotation: control keys K′, `next` = commitment of K″,
   signed by the old keys and by K′.

Enabled from the start, genesis is that record.

A compliant writer never adds `next` to a record whose control keys
were already in office. Verifiers still accept such a record (quf.1:
if the parent has no `next`, the record may add one). The policy binds
writers. No verifier rule changes.

Limits that remain, and that release documents state:

- A commitment protects only a verifier that holds the committing record.
- **First contact.** The inception key can sign a second genesis
  without `next`. A verifier with no record that is shown only that
  genesis accepts it (`second-genesis-omits-commitment-first-contact`).
- **Fork before the commitment.** A key that was in office below the
  committing record can sign a branch that omits `next`. A verifier
  that never saw the commitment accepts it
  (`commitment-added-late-first-contact`). Enablement at genesis leaves
  only the inception key with this power. Late enablement leaves every
  earlier control key with it.
- **Holders pick no winner.** A verifier that holds the real chain and
  is shown the other branch ends with no authority
  (`commitment-added-late-holder`,
  `second-genesis-omits-commitment-holder`).

Pre-rotation is not a global takeover guarantee.

### D5. ADR-007 stands. Independence is a host someone else runs.

No native exemption. A released identity declares N≥2 hosts in the
document its head commits to, at least one not operated by the
operator, and a consequential read needs K=2.

A host is independent only when all of these hold:

1. Another party can start it from published instructions on
   infrastructure the operator does not administer. No shared database,
   volume, or credential with the OP.
2. The wallet publishes records to it directly. A host fed by the OP
   is a replica, because the operator can withhold from it.
3. A reader reaches it at an address that does not pass through the OP
   or the operator's gateway.
4. The reader verifies every byte with the shared verifier. The host
   is trusted for availability only.

Who may run it is R2 in section 9.

Not independent: a second table, a read replica, a backup, an export,
the wallet backup, a second process on the operator gateway, a second
VM under the same administrators, the same cloud account, the same DNS
account, or the same Mjolnir host.

The consequential read evidenced in this release is the one a restored
wallet makes before it signs (authority design section 15). Two hosts
returning chains the verifier accepts, one a prefix of the other, is
staleness: take the longer chain and do not rewind a head already
held. A reply that does not parse or verify is not a vote. Two valid
records at one sequence is a conflict: fail closed, keep the evidence,
pick no winner. Fewer than two valid replies is a refusal, never a
single-source accept and never a cache fallback.

Ordinary J1 sign-in stays on ADR-007's cached tier: the OP checks the
head in its own store.

A resolver-set change is a key-graph change (ADR-007 decision 4, kept
by the native amendment at `c7ea352`). Before the wallet signs it, a
fresh K=2 read must come from the resolver set the accepted head
already declares. A proposed replacement host is not in that set and
is not a vote. A head the wallet already holds, and a backup, are not
the missing fresh reply. There is no exemption for this write.

### D6. J1 only. The control key is never a device key.

- J1 is the only sign-in journey. J5 does not exist, including behind
  a switch. A request that did not start from the app on the same
  computer is refused.
- J2–J4 are a separate intention. No passkey, hosted session, or OP
  action writes or authorizes a native authority record. Passkey
  possession never recovers control.
- The product says the rung is C4 and that losing the wallet and its
  backup loses the identity.
- The control key is the wallet Ed25519 key, plus ML-DSA-87 when a
  record added it. It is never a hardware or OS-keychain device key.
- The device key is operational. Its backend is B1 in section 9. If
  the enrolled key or its backend is missing, approval fails and says
  so. Replacement is a new record the control keys sign after an
  explicit unlock. The software never signs with a different key in
  place of the enrolled one.

### D7. The gate does not deploy.

No criterion here authorizes a change to `auth.identikey.me`, a
production flag, a public build, a push, or a production native
identity. quf.9 writes a deployment procedure and does not run it.
Release is G13, a separate human action.

## 3. Enablement criteria

All must hold, per identity, before a writer originates `next`.

| # | Criterion |
|---|---|
| E1 | The successor is not on the same device, behind the same unlock, or in the same backup, and it is never present in the wallet process. |
| E2 | The wallet checks that the revealed public keys hash to the value it will write, that the successor proved possession from its own domain over a fresh challenge, that it is not the current key set, and that a hybrid parent’s successor includes ML-DSA-87. |
| E3 | A rehearsal on a test identity recovers the successor after its primary holder is discarded, without bringing both keys into one domain, and the successor co-signs a rotation the shared verifier accepts. The current control key has its own recovery path under the same separation. |
| E4 | The person is shown D3 and confirms it. The step cannot be skipped. |
| E5 | `next` is only on the record that brings that control key into office (D4). A writer test shows no other shape can be produced. |
| E6 | A reviewed change turns enablement on and names the custody arrangements it accepts for E1 and E3. |

E3 needs work this campaign does not contain. That is why enablement
is off.

## 4. Evidence each node owes

### quf.4

Rust verifier, real signature verification, same per-step outcome and
final state as `native-identity-v2.json` for:

`pre-rotation-chain`, `commitment-cannot-be-dropped`,
`uncommitted-successor-is-not-a-rival`,
`handoff-cannot-bypass-commitment`,
`commitment-added-late-first-contact`,
`commitment-added-late-holder`,
`second-genesis-omits-commitment-first-contact`,
`second-genesis-omits-commitment-holder`,
`pinned-bad-commitment-is-atomic`.

Plus fixtures unless the published set already has them:

- `next` at genesis, then a handoff at sequence 2 signed by the current
  key: rejected, status stays active, no evidence.
- Rotation to the committed keys without the incoming signature:
  `missing-possession`.
- A genesis that commits to its own key set accepts a successor that
  drops the commitment. This pins a writer duty, not a verifier rule.

Desktop and OP depend on this crate. No feature or option removes rule
2 or the handoff refusal.

### quf.5

- No record the released wallet writes on a chain without `next`
  originates `next`. No reachable path does.
- On a head that carries `next`, an operational change carries the same
  `next` and verifies. Control rotation and handoff are refused with a
  reason.
- Control signatures need an explicit unlock. The secret is not kept
  between signatures.
- With the enrolled device key unavailable, approval fails and no other
  key signs. Replacement is a control-signed record.
- Before the first hardware P-256 device key is stored, quf.5 checks
  that the platform signer’s public key is the 33-byte compressed form
  the authority record expects. If that check fails, that backend is
  not used and the Ed25519 keychain fallback is the enrollment choice,
  still made once.
- Each record is published to every declared host directly.
- The app shows C4, where the control key and the device key are kept,
  and that pre-rotation is off.

### quf.6

The OP holds no user signing key on the native path. Each XID is bound
to one authority mode. Key lookup uses the accepted head. No passkey,
session, or OP action writes or authorizes a native record. Hosted and
native bindings refuse each other.

### quf.7

- An independent host meeting D5, with instructions another party can
  follow.
- Consequential read per R1.
- Fewer than two valid replies: refusal, no write, no rewind.
- Forked valid replies: conflict, evidence kept, no winner.
- One host stale: take the longer chain; do not rewind a held head.
- A wallet restored from an old backup does not sign from the stale tip.
- A local backup or export is not a reply.
- Resolver-set change, no UI. The fresh K=2 read uses only the set the
  accepted head already declares.
  - N=2, one declared host withholding: the wallet refuses and signs
    no record.
  - Both declared hosts answering: a control-signed record changes the
    set, and a reader that follows the new head uses the new set.
  - Operator withheld and relocation still succeeding: only from an
    already-declared three-host set with two independent hosts
    answering. That run does not apply to an identity that declared
    only two hosts.

### quf.8

J1 on a supported build. A remote-origin request is refused. No J5
route exists in the build.

### quf.9

- The quf.4, quf.5, and quf.7 evidence re-run on the integrated build,
  commits named.
- zan.5 closed as D2 describes.
- A person states who operates each declared host and that the operator
  holds no credential to the independent one. A test cannot show this.
- Documents separate what shipped from enablement, guardians,
  superseding recovery, and J2–J8. They state the R1 floor limit,
  including that operator withholding at N=2 also blocks resolver
  relocation, potentially indefinitely, and that relocation is
  proactive while the current set can still supply K=2.
- A deployment procedure, not executed.
- The package is read by someone who did not write it.

### zan.5

No code. Close reason cites the quf.4 commit and scenario names.

## 5. Release gate

Native mode is released only when every row holds.

| # | Criterion | Owner |
|---|---|---|
| G1 | Authority contract accepted and published with its vectors | quf.1 (`c7ea352`), quf.4 |
| G2 | Support evidence in section 4; zan.5 closed on it | quf.4, zan.5 |
| G3 | Wallet originates no `next` and carries one it finds | quf.5 |
| G4 | One durable identity across restart and restore; control signatures need an explicit unlock | quf.5 |
| G5 | Enrolled device key never substituted; storage shown accurately | quf.5, quf.9 |
| G6 | OP holds no user signing key; one authority mode per XID; lookups from the accepted head | quf.6 |
| G7 | N≥2, one independent host by D5 and R2, K=2, R1 evidence, resolver-set change only after a fresh K=2 read of the current set | quf.7 |
| G8 | Restored wallet does not write from a stale tip | quf.7 |
| G9 | J1 works; remote-origin refused; no J5 | quf.2, quf.8 |
| G10 | No passkey, session, or OP action writes or authorizes a native record | quf.6, quf.8 |
| G11 | Documents say C4, no recovery journey, and what did not ship, including that N=2 withholding blocks relocation | quf.9 |
| G12 | Evidence package reviewed by a reader who did not write it | quf.9 |
| G13 | A human releases, as a separate action | Human |

False at release, with C4 running and enablement off: E1–E6, guardians,
superseding recovery, J2–J8, a rotation UI. ML-DSA-87 stays optional
per identity. If quf.4 interoperability check H1 fails, the wallet must
not offer ML-DSA-87; that is quf.4 and quf.5, not an extra gate here.

False while software merely runs, and never at release: G7, G8, G11,
G12, G13. A build without G2, G3, G6, G9, or G10 must not create an
identity that will be kept.

## 6. Forks locked by the builder

Reversal is a parent edit of this section before accept. Each lock is
the Fable draft's recommended option.

**R1. Withheld-operator read.** ADR-007's floor stays N=2, K=2.
Withholding the operator at the floor leaves one reply, so that read
cannot both withhold the operator and meet K=2. Evidence of a read
that still reaches the head is three declared hosts, two independent,
operator withheld. With two declared hosts, withholding either
refuses; the remaining chain is reported as below threshold even when
it verifies. The operator cannot forge or rewind. The operator can
deny every consequential read, including resolver relocation, for as
long as the withhold lasts. Relocation is not the remedy for that
outage. It is available only while the currently declared set can
still supply a fresh K=2 (section D5). Raising the floor to N≥3 would
amend ADR-007. Counting one reply is K=1 and is rejected. An escape
that lets one host plus a control signature relocate during the
outage would be a new ADR-007 exception and is not taken.

**R2. Who runs the independent host.** A party whose administrators
are not the operator's, or the identity's owner, on infrastructure the
operator does not administer and that relying parties can reach. The
same administrators, cloud account, DNS account, or Mjolnir host do
not count. quf.9 names the party. G7 therefore depends on someone
outside this campaign, or on the owner, running a host. A same-people
exception is an ADR-007 amendment and is not taken. Published software
with no running host is not enough.

**R3. Resolver-set change.** quf.7 shows it at the record level, with
no UI, under the D5 precondition. It is part of G7. It is not an
outage remedy. Evidence is the three runs in section 4: refusal at
N=2 while one declared host withholds and no record is signed;
success while the existing set still supplies a fresh K=2; and, only
for an identity that already declared three hosts, success with the
operator withheld and two independent hosts answering. A reader that
follows the new head uses the new set.

**B1. Device-key backend.** Prefer a non-exportable hardware P-256 key
where the platform has one; otherwise an Ed25519 seed in the OS
keychain. Chosen once at enrollment, recorded with `alg`, shown in the
app. The control key is unaffected. The 33-byte compressed public-key
check is quf.5's, before the first hardware key is written. Ed25519
for every device key, and a person choosing at enrollment, are not
selected.

## 7. What this policy does not do

It adds no verifier input, designs no guardian or resolver wire, grants
no ADR exception, activates no downstream node, and authorizes no
deployment.
