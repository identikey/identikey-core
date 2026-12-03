# add-managed-group-approval

> **ACTIVE BUILD**

Activated 2026-12-02 under the campaign grant on bead identikey-core-rd3
(GRANT 2026-12-02, "run this whole intention"), after preparation. The
orchestrator's brief for node rd3.5 says the grant covers activating
this change. `act` still waits for the reader's accept.

**Rigor:** architecture

**Campaign:** identikey-core-rd3, node identikey-core-rd3.5. The grant
and its bounds are on bead identikey-core-rd3. The forks of this node
were decided by the orchestrator in DECISION 13 (`steer.md`).

**Preparation:** 2026-12-02. Upstream results:

- identikey-protocol `docs/standards/identikey-group-v1.md` ("the
  group standard") and the crates `identikey-group` (the verifier) and
  `identikey-group-client`, at the lock, protocol `25d17a0`.
- identikey-protocol `docs/standards/identikey-group-service-v1.md`
  ("the profile"), same commit. Section 10 leaves this ceremony to the
  operator: "That ceremony is the operator's product and is not
  specified here. Its output is an ordinary signature, added by
  section 5.7 here."
- `add-group-registrar` (node rd3.2, `3d3ac97`) and `add-group-witness`
  (node rd3.3, `649bef6`), landed here: the routes a caller uses to
  post the signature and to settle, and the custody statement that
  already lists every managed account key
  (`crates/identikey-server/src/group_witness.rs`, `ServerCustodian`).
- Campaign facts and decisions used: FACT 8, 9, 13 to 19 and
  DECISION 13 on the root bead.

Anchors in this repository: `openspec/specs/managed-custody/spec.md`
("Managed operational Sign+Auth is Ed25519", "Consent-gated canonical
challenge responder", "Held user X25519 encapsulation private", "The
managed Sign key is not a device record");
`crates/identikey-keys/src/managed_challenge.rs` and
`crates/identikey-keys/src/encapsulation.rs` (the two ceremonies this
one is shaped like); `crates/identikey-keys/src/managed.rs`
(`ManagedKeyring::open`); `docs/ARCHITECTURE.md` ADR-014. Outcome:
amendment of the living capability `managed-custody`. Authority: the
campaign grant covers activating this node once it is prepared; `act`
waits for the reader's accept.

## Why

A group's entry takes effect only when enough of its owners' keys have
signed it. An owner with a hosted account has an approval key that the
OP holds, sealed in `managed_key_blob`. Today nothing lets that owner
use it for a group: the only thing the OP signs with that key is one
identikey-auth Challenge and its session bind. So a group with one
hosted owner cannot reach a rule that needs that owner, and a group
whose owners are all hosted cannot do anything.

A signature on a group entry is not a login. It can add a member,
change who may approve, hand authority to a grant, or move the group to
another witness, and once the entry is settled it cannot be taken back.
So the consent has to be for one entry and no other, the person has to
be shown what that entry does before they give it, and the proof has to
be something the OP cannot produce from a session it already has. This
change adds that ceremony.

## What

Amend `managed-custody` with a group approval ceremony, served under
`/group-approval` only when `IDENTIKEY_GROUP_APPROVAL` is exactly `1`.

- **Begin.** A caller sends the account's XID, the group's XID, the
  entry (a profile `Proposal`, or the bare entry when nobody has signed
  yet), and the group's settled log as a `LogBundle`. The OP verifies
  the log, reads the entry against the state at its end, works out the
  state the entry would make, and refuses anything it cannot read,
  that does not follow the supplied chain, whose stated result is not
  the computed one, that has expired, or that the account's key may not
  sign. It stores one attempt and returns a link to a page.
- **Page.** The OP shows the kind of entry, its sequence, the changes
  it makes in words, the key that will sign and for which member, when
  the entry lapses, that the description is against the chain the
  caller supplied and is not a claim that this chain is current, and
  that a settled entry cannot be withdrawn.
- **Finish.** The person gives a fresh passkey assertion whose WebAuthn
  challenge is the SHA-256 of a transcript that names this attempt,
  this entry, and a server nonce. The OP recomputes that digest from
  the stored row, checks the assertion against it, opens the managed
  blob, signs the entry's `sign_digest` that it computed itself, runs
  the verifier's check on the entry with the signature added, and
  stores the signature. All of it is one transaction. The account
  cookie is neither needed nor enough.
- **Retrieve.** The caller that began the attempt, and nobody else,
  collects the signature: a profile `Signature`, and the `Proposal`
  with it merged. The caller posts it to a registrar or a witness. The
  OP sends it nowhere.
- **Development stand-in.** When `IDENTIKEY_DEV_LOGIN` is exactly `1`,
  a second finish route stands in for the passkey so a script can
  drive the journey locally. Its attempts are marked `dev` from begin
  to audit, and neither finish route can finish the other's attempt.

## Impact

- `managed-custody`: five ADDED requirements. No existing requirement
  changes.
- The managed operational key gains a second use. The design states
  the cost: one key now serves login proofs and group approvals, kept
  apart only by the shape of what is signed.
- New table `group_approval_attempts` (migration `0013`), new module
  `group_approval` in `identikey-keys`, new routes in
  `identikey-server`, new dependency `identikey-group-client`.
- Nothing changes on the production guest: the flag is not set there.
- No change to the registrar, the witness, the protocol repository, or
  any existing route.

## User journey and surfaces

An owner with a hosted account is asked to approve an entry. Their
client (`ikey`, or a script) calls begin and opens the returned link.
The person reads the page on `auth.identikey.me`, touches their
passkey, and sees that the entry is signed. The client retrieves the
signature and posts it to the group's registrar, as profile 5.7.
Surfaces: four JSON routes, one hosted HTML page, one route that gives
an account's managed approval key so a founder can put it on a roster.

## Out of scope

- Posting the signature anywhere, settling, or reading a registrar or a
  witness from the OP. The caller does those.
- A verifier record kept between ceremonies, and therefore any claim by
  the OP that the supplied chain is the group's current one.
- An A4 path (a user-held Elect key as the consent proof). FACT 19: a
  seat needs its self-held key before a climb, and that is another
  change.
- Changing a seat's key when an account climbs to self-custody. The
  climb destroys the blob and with it the seat's managed key; the group
  has to replace that key by an entry of its own, before the climb.
- Schnorr-era accounts. They fail closed, as on the responder.
- Any change to `ikey group`. At `25d17a0` it cannot write an entry
  whose proposer's key is outside the wallet (`steer.md`).
- Turning the flag on in production. That is the human's decision.
