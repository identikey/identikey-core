## MODIFIED Requirements

### Requirement: Stable collective XID
<!-- base: 7164e54db5561b37fb9101b7a0ee6e54a573d039 openspec/specs/keyspace-governance/spec.md -->

A governance-capable guild SHALL have a dedicated XID, distinct from member XIDs
and from the genesis identifier of any keyspace. Membership changes, key rotation
and governance handoff SHALL preserve the guild XID, and SHALL preserve the
keyspace ID of a keyspace bound to it.

Under identikey-protocol `identikey-group-v1` the governed actor is a group, and
the guild XID is the group XID. It SHALL be SHA-256 of the label
`identikey/group/xid/v1`, one zero byte, and the entry bytes of the group's
founding entry (standard §3). It SHALL NOT be derived from a key, and no
inception key SHALL exist for it. A verifier SHALL authenticate a founding entry
by recomputing that hash. A different founding entry SHALL be a different group,
whoever signed it. The founding entry's log content hash SHALL NOT be used as a
public identifier or as a keyspace ID. Roster, role, rule, member-key, exit-key,
and witness changes SHALL NOT move the XID.

Two things limit what a group can do under its XID, and they differ. A verified
conflict freezes the group for good: a verifier that has stored one SHALL
authorize nothing new for that XID, and no grant is live (standard §9.3).
"Collective control evidence" says what a verified conflict is. A `policy` rule
that can no longer be met is not a freeze. Nothing bypasses or lowers that rule,
so the root cannot be recovered, and what only the `policy` rule can change
stays as it is. The last state stands under the same XID, a standing grant runs
to its expiry, a head can still be signed, and an entry under any rule that can
still be met is still valid (standard §8.7). A verifier SHALL NOT treat a group
as frozen, and SHALL NOT reject an entry or a grant, because holders are
believed to have lost keys. In either case the members may found a new group. A
successor group SHALL be a different XID, and this contract SHALL NOT assert
that the successor is the same collective.

A group is not a keyspace, and group membership SHALL NOT be keyspace
membership. `identikey-group-v1` binds no keyspace. Until a profile defines a
binding, verifiers SHALL NOT treat any keyspace as bound to or controlled by a
group, and SHALL NOT infer a binding from a matching roster or key. When a
profile defines one, the binding SHALL be verifiable, its activation SHALL
require authorization of both the keyspace and the identity, and its
construction SHALL avoid circular hash dependencies. How an existing keyspace
comes under a group, including the version cut for a keyspace v1 log, is open
and is not defined here.

#### Scenario: Existing guild gains agency
- GIVEN a profile that defines a keyspace binding, an existing keyspace, and a dedicated collective XID
- WHEN their currently authorized controllers approve and complete the binding
- THEN relying parties can verify which collective identity represents the keyspace.

#### Scenario: Owner and key replacement
- GIVEN a guild undergoing an authorized governance and key transition
- WHEN the transition completes
- THEN its XID, and the keyspace ID of any keyspace bound to it, remain unchanged while current authority changes.

#### Scenario: Founder signs a second founding
- GIVEN a group XID and a founder who signs a second founding entry with a different roster or witness
- WHEN the second entry is presented for that XID
- THEN it does not hash to that XID, and verifiers treat it as a different group.

#### Scenario: Group v1 binds no keyspace
- GIVEN a group under `identikey-group-v1` and a keyspace whose roster lists the same members
- WHEN a relying party is asked whether the group controls that keyspace
- THEN the answer is no, and the keyspace stays under its own rules.

#### Scenario: Frozen group is replaced
- GIVEN a group whose verifiers have each stored a verified conflict, from one bundle that carried two settled entries at one sequence
- WHEN its members found a new group
- THEN the new group has a different XID, and nothing in this contract carries the old XID's standing to the new one.

#### Scenario: Stranded root, other rules still met
- GIVEN a group whose `policy` rule is `2 of owner`, whose owners have lost their keys, and whose `revoke` rule is `1 of admin` with an admin who still holds a key
- WHEN the admin signs a revocation, the witness settles it, and a relying party checks a different standing grant against a fresh head
- THEN the revocation is effective under the same XID, the other grant is still live, and no verifier reports a freeze.

#### Scenario: Stranded root cannot be recovered
- GIVEN that same group
- WHEN an entry that re-keys an owner or lowers the `policy` rule carries admin signatures only, with a witness receipt or an exit receipt
- THEN it is not approved, the `policy` rule stays as it is, and the members who want a working root found a new group under a new XID.

### Requirement: Full governance handoff
<!-- base: 7164e54db5561b37fb9101b7a0ee6e54a573d039 openspec/specs/keyspace-governance/spec.md -->

A replacement policy SHALL be authorized by the effective outgoing policy, with
required incoming-control evidence. A handoff SHALL declare its activation boundary
and required identity/key changes. After activation, outgoing founder powers SHALL
end except roles explicitly granted by the incoming policy. Retained full private
keys SHALL be retired through verifiable key rotation where exclusive control changes.

Under `identikey-group-v1` this requirement is narrowed, and the narrowing
applies to no other profile. A group handoff SHALL NOT be reported as an
exclusive transfer of all governance powers, and the removal of the outgoing
roster holders SHALL NOT be reported as more than a transfer of present roster
authorization. A profile that gives exclusive control SHALL be specified
separately, and none is defined.

Incoming-control evidence under the group profile is what "Handoff phases are
independently abortable" lists and no more: every key a roster entry adds signs
that entry, and a member who gains a role in a roster entry signs it (standard
§8.5). A member key proved possession when it was added. That is not proof that
its holder can act, or consents, when a later policy entry gives its role a
power. A new witness key and a new exit key sign nothing. A group handoff SHALL
NOT be described as showing that the incoming holders, the incoming witness, or
the incoming exit key can act.

A group handoff concerns three powers. They move separately, and a report of a
handoff SHALL say which of them have moved.

- **Present roster authorization.** Once the entry that removes the outgoing
  holders has settled, the keys it removes SHALL NOT count as approvals on any
  entry after that state. They still count on an entry at an earlier sequence,
  as "Historical receipt authority" says. This is the only power that replacing
  owners or roles moves.
- **Current exit settlement authority.** The exit key is a whole private key.
  Replacing owners or roles does not replace it and is not required to. The
  exit key the current policy names settles a witness-only replacement that the
  current `policy` rule approved, whoever holds that key and whether or not
  that person is on the roster (standard §9.4). Possession of the exit key
  alone confers no approval authority, and the exit key SHALL NOT supply a
  member approval. Holding it takes nothing from a member key: a person who
  holds an eligible member key and the exit key approves with the one and
  settles with the other. This authority moves only when a settled policy entry
  names a different exit key, and then only for later entries. The log does not
  show who holds a key.
- **Historical receipt authority.** Replacing a key ends its use going forward.
  It does not end its power over the sequences where it was valid. An entry at
  a past sequence is judged under the roster, the witness key, and the exit key
  of the state before it, whenever it is made, and it still has to pass every
  check the standard makes. Keys that met an entry's rule in that state, with
  the witness key that state names, can still produce a second settled entry at
  that sequence. It freezes the group for a verifier that is given both settled
  entries in one bundle and verifies them in one call (standard §9.3, §14.1). A
  verifier that is shown the second entry only in a bundle of its own does not
  freeze: its stored tip is a hash and is never the other record, so it keeps
  to the chain of its tip and refuses the other. Keys that met the `policy`
  rule in that state, with that witness key, can also produce an established
  entry there that a verifier cannot read, which stops a verifier that is
  given it, or another chain from that sequence with a fresh head, which a
  verifier accepts on first contact or when it has verified nothing past that
  sequence. An exit key is admissible only at a sequence whose predecessor
  state names it. There it can settle only a witness-only replacement that the
  `policy` rule of that state approved. With the keys that met that rule it
  needs no witness to do so, and the replacement names a witness of the
  signers' choosing, so in one bundle beside the group's own entry it is the
  freeze, and it can be the start of another chain.
  An exit receipt cannot establish an entry that a verifier cannot read. The
  keys of a past quorum alone settle nothing. No rotation erases this authority
  (standard §8.7, §9.2).

Under the group profile, "retired through verifiable key rotation" SHALL mean
this and no more: a member key is retired from approving later entries by the
settled entry that removes it, and a witness key or an exit key is retired from
settling later entries by the settled policy entry that replaces it. The
scenario "Founder becomes an ordinary member" holds under the group profile for
present roster authorization only.

#### Scenario: Founder becomes an ordinary member
- GIVEN a founder who previously governed alone
- WHEN a completed handoff installs quorum governance without a founder override
- THEN the founder cannot administer or control the guild identity alone.

#### Scenario: Partial handoff
- GIVEN a handoff whose required identity rotation or finality evidence is missing
- WHEN its approvals are collected
- THEN the system reports it pending rather than claiming exclusive control transferred.

#### Scenario: Owners replaced, exit key kept
- GIVEN a group whose owners were all replaced by settled roster entries, and whose policy still names an exit key that a former owner holds
- WHEN the current owners approve a witness-only replacement and the witness refuses to settle it
- THEN the exit key settles it with an exit receipt and supplies no approval, the former owner's removed roster keys are not approvals on that entry, and the handoff is reported as a transfer of present roster authorization and not of exit authority

#### Scenario: Current owner also holds the exit key
- GIVEN a group under `policy: 1 of owner` whose one owner holds member key M and the distinct exit key X
- WHEN that owner approves a witness-only replacement with M and settles it with X
- THEN the entry is approved and settled, M is the approval and X is the settlement, and holding X disqualifies nothing

#### Scenario: Exit key replaced
- GIVEN a settled policy entry at sequence 12 that names a new exit key
- WHEN the old exit key signs a receipt for a witness-only replacement at sequence 13 or later
- THEN that receipt is not a settlement record, and the old key is still admissible for a witness-only replacement at sequence 12, and at an earlier sequence only where the predecessor state names it

#### Scenario: Past quorum signs at an old sequence
- GIVEN owner keys that met the `policy` rule in the state at sequence 4 and were removed at sequence 9, and the witness key that state names
- WHEN those keys sign, and that witness key settles, a second policy entry whose parent is the entry at sequence 4
- THEN a verifier that is given both entries at sequence 5 in one bundle, one of them as a rival, reports a conflict and freezes at sequence 4, a verifier on first contact that is shown only that chain with a fresh head accepts it, and signatures by those removed keys on an entry after sequence 9 are not approvals

#### Scenario: Past quorum's entry shown in a bundle of its own
- GIVEN that same second entry at sequence 5, and a verifier that verified the group's chain in an earlier bundle and stored its tip at sequence 9
- WHEN the verifier is given a bundle that carries only the chain with the second entry, and not the group's own entry at sequence 5
- THEN it refuses that bundle for the tip, stores no conflict, does not freeze, and keeps to the group's chain, because the stored tip is a hash and is not the other settlement record

#### Scenario: Founder who governed alone, under the group profile
- GIVEN a group founded by one owner who holds the founding exit key, and a later settled handoff to three other owners that drops the founder
- WHEN the founder's founding member key signs a witness-only replacement whose parent is the founding entry, and the founding exit key settles it
- THEN a verifier that is given one bundle carrying the group's entry at sequence 1 and that entry, one of them as a rival, reports a conflict at sequence 1 and freezes at the founding state, a verifier that verified the group's chain earlier and is given that entry only in a bundle of its own refuses it for the tip and stores no conflict, the founder's removed member key is not an approval on any entry after the state that dropped it, and this contract does not report the handoff as exclusive

#### Scenario: Policy gives a role the root without its holders signing
- GIVEN a settled policy entry that makes `auditor` the role of the `policy` rule, signed by none of the auditors
- WHEN the handoff is reported
- THEN the report does not say that the auditors can act or have consented

### Requirement: Collective control evidence
<!-- base: 7164e54db5561b37fb9101b7a0ee6e54a573d039 openspec/specs/keyspace-governance/spec.md -->

Wallets, resolvers, and relying parties SHALL accept guild identity control only
on the evidence the governance profile defines, and only when every part of
that evidence agrees. Where a profile defines an identity document, a binding
proof, and an authorizing keyspace checkpoint, all three SHALL agree. A verifier
that does not implement the governance profile SHALL refuse control operations
on a collective XID, bound or not. A verifier whose checkpoint is older than the
document's governance epoch SHALL refuse them.

`identikey-group-v1` has no identity document, no binding proof, and no keyspace
checkpoint. Under it, control is the acceptance of an entry, a state, or a grant
as the group's, and the evidence SHALL be the group XID, the log from its
founding entry, and a head (standard §14, §10). A verifier SHALL accept a state
as the group's only when the founding entry hashes to the XID and every later
entry, replayed from the founding entry with no gap, is valid, approved under
the policy before it, and settled. A verifier SHALL treat that state as current
for a new action only with a head over the last entry of the longest valid chain
it holds, with no settled rival that extends that chain, signed by the witness
named in the state at that entry, that meets the action's freshness rule. A receipt or a head alone SHALL NOT be control
evidence: a witness key or an exit key by itself SHALL NOT be able to author an
entry, change the roster or the rules, or make an entry effective that lacks
its approvals.

A verifier SHALL keep, for each XID and with the same durability, the highest
head it has accepted, the tip, a verified conflict, and the sequence of an
established unreadable entry. The tip is the sequence and entry hash of the last
settled entry of the longest chain the verifier has verified, as the standard
defines it (§10). A verifier SHALL take a bundle in the order of standard §14.1,
and findings come before rollback:

- It SHALL first verify what the bundle shows and merge the bundle's findings
  into the stored record. A conflict is two settled entries with one parent,
  both carried in that bundle and both verified in that call. An unsupported
  finding is an established unreadable entry, in the chain or as a rival.
- When the record then holds a conflict or an unsupported finding, stored
  earlier or merged now, that finding SHALL be the verdict. Neither the tip nor
  the head SHALL be checked, both SHALL be left as they were, and the verifier
  SHALL authorize nothing new for the group.
- Only when the record holds no finding SHALL the verifier refuse a bundle for
  the tip or the head. It SHALL then refuse a bundle that does not have the tip
  entry at the tip's sequence, either among the settled entries of its chain or
  as the settled rival that extends the chain. When the record holds a head and
  no tip, it SHALL refuse a log that does not extend that head.

A bundle that shows a second settlement record or an established unreadable
entry SHALL NOT be refused for the tip or the head, however far behind the tip
it is. The tip is a hash. It SHALL NOT be treated as one of the two records of a
conflict. A verifier that is shown two settlement records only in separate
bundles has not verified them together: it does not freeze, it keeps to the
chain of its tip, and it refuses the other (§9.3, §14.1).

That evidence shows the state is current only as far as the witness is honest.
The witness, including one the group has since replaced, can sign a fresh head
over an earlier entry. A verifier on first contact, or restored from an older
record, that is shown only that prefix accepts it, and this contract SHALL NOT
claim that such a verifier can detect a later revocation, policy change, or
witness replacement. Keys that were valid at a past sequence keep the power over
that sequence that "Full governance handoff" describes, and it includes another
chain from that sequence which such a verifier accepts. Fetching from more than
one source reduces the exposure and does not remove it. The anchor that would remove it is reserved in the standard
(`mech.anchor` is `none`, §9.5) and is open: no store, trust rule, or bytes are
defined.

One guild XID SHALL bind to at most one controlling keyspace. Sign, Auth, Elect,
Transfer, and Update of the guild document SHALL follow the effective policy at
that checkpoint. `identikey-group-v1` defines no group signing key and no group
identity document, so under it none of those five powers is available to
anyone. A signature by a member, a grant holder, the witness, or the exit key
SHALL NOT be accepted as the group's Sign or Auth. An XID document SHALL NOT be
accepted as evidence of control of a group XID. Whether an XID document can be
projected for an XID that has no inception key is open (spike H2 has not run).
Membership and wrap decryption SHALL NOT grant those powers. Member XIDs SHALL
stay unchanged by guild operations.

#### Scenario: Retained founder key

- GIVEN a completed handoff that does not grant the founder identity control
- WHEN the founder key signs an Elect, Transfer, Update, Sign, or Auth on the guild
- THEN current-state verification rejects it and historical signatures stay historical

#### Scenario: Stale document

- GIVEN a document that was valid under an older checkpoint
- WHEN a verifier whose checkpoint is older than the document's governance epoch is asked to apply it
- THEN the verifier refuses the control operation

#### Scenario: Double binding

- GIVEN a guild XID already bound to one keyspace
- WHEN a second keyspace presents a binding for that same XID
- THEN verifiers reject the second binding and do not replace the first silently

#### Scenario: Dropped founder under the group profile

- GIVEN a group whose founding member was dropped by a settled roster entry
- WHEN that member's key signs a later entry, or its signature is presented as the group's
- THEN the entry is rejected as presented, the signature is not the group's, and entries that member approved before stay effective

#### Scenario: Log behind a stored head

- GIVEN a verifier that has stored a tip and a head at sequence 9 for a group and holds no conflict and no unsupported finding
- WHEN it is given a bundle that ends at sequence 7 with a fresh head by the witness named there, and the bundle shows no conflict and no established unreadable entry
- THEN it refuses the bundle

#### Scenario: Finding behind the tip is not refused

- GIVEN a verifier that has stored a tip and a head at sequence 10 for a group
- WHEN it is given a valid bundle that ends at sequence 5 and carries two settled entries at sequence 5, or an established unreadable entry there
- THEN it stores the finding and reports conflict or unsupported, it does not refuse the bundle for the tip or the head, its tip and head stay as they were, and it authorizes nothing new for the group from then on

#### Scenario: Tip carried as a rival that extends the chain

- GIVEN a verifier whose tip is a settled entry at sequence 10, stored when that entry was the rival that extended a chain ending at sequence 9
- WHEN it is given a bundle whose chain ends at sequence 9 and carries that same entry as a rival
- THEN the bundle is not refused for the tip, the log verifies, and nothing new is authorized on it because a settled rival extends the chain

#### Scenario: Two settlement records in separate bundles

- GIVEN a verifier that has verified a chain with settled entry A at sequence 5 and stored its tip there or later
- WHEN it is later given a bundle whose chain has a different settled entry B at sequence 5 and does not carry A
- THEN it refuses that bundle for the tip, stores no conflict, and does not freeze, and a bundle that carries A and B together, one of them as a rival, is the conflict

#### Scenario: First contact with a withheld suffix

- GIVEN a verifier with no stored record for a group, and a witness that signs a fresh head over an entry that precedes a settled revocation
- WHEN the verifier is shown only that prefix and that head
- THEN it accepts the earlier state, and this contract does not claim it could know otherwise

#### Scenario: Established entry the verifier cannot read

- GIVEN an entry that names a mechanism the verifier does not implement, approved under the prior `policy` rule and settled by the witness in office
- WHEN the verifier meets it
- THEN it stops at the predecessor, authorizes nothing new for that group, and keeps reporting that whatever log it is given later

#### Scenario: Receipt without approvals

- GIVEN an entry that lacks the approvals its rule needs and carries a valid witness receipt
- WHEN it is presented as the group's
- THEN it is rejected, and the receipt is not a settlement record

#### Scenario: Member signature is not the group's

- GIVEN a current owner of a group under `identikey-group-v1`
- WHEN that owner signs a message with its approval key and presents it as the group's signature or authentication
- THEN verifiers refuse it

### Requirement: Handoff phases are independently abortable
<!-- base: 7164e54db5561b37fb9101b7a0ee6e54a573d039 openspec/specs/keyspace-governance/spec.md -->

A handoff SHALL proceed only through prepare, authorize, effect, and activate.
Only the activation checkpoint SHALL make the incoming policy effective. Missing
effect evidence SHALL leave the last activated policy in force. Resume SHALL only
complete the same prepare. Abort SHALL be allowed only before activation, SHALL
NOT undeclare a disclosed key, and SHALL NOT restore founder authority. If the
remaining control set is unsafe after a disclosed key, that power SHALL become
unavailable. Owner replacement and settlement-backend replacement SHALL use this
same machine. No phase SHALL assume one transaction across identity, keys, and settlement.

A profile that has no shared secret and no control key to put into effect MAY
run this machine in a restricted form. `identikey-group-v1` is that profile
(standard §16). Under it each `group.roster` or `group.policy` entry is one
handoff: prepare is the unsigned entry, authorize is its signatures, effect is
empty, and activate is its settlement record. An approved entry with no
settlement record SHALL be pending and SHALL leave the predecessor state in
force. A further signature SHALL count only on the same entry, and an entry
that names a different successor SHALL be a different entry. A change that
takes several entries is several handoffs. Each settled entry is effective by
itself, and a transfer of present roster authorization SHALL NOT be reported
until the entry that removes the outgoing holders has settled. That is all such
an entry moves. Under the group profile no handoff SHALL be reported as an
exclusive transfer of control, for the reasons "Full governance handoff" gives.

In the restricted form, authorize carries this incoming evidence and no more:
every key an entry adds signs that entry, and a member who gains a role in a
roster entry signs it (standard §8.5). A policy entry that changes what a role
may do, or that names a new witness or exit key, carries no evidence that those
holders or keys can act.

The restricted form has no abort entry, and an approval SHALL NOT be treated as
withdrawn. An entry is abandoned before activation by letting it expire, and a
receipt dated after the entry's expiry SHALL NOT be a settlement record. That
protection holds only while the witness is honest about time. This contract
SHALL NOT state that an approved, unsettled entry is dead once its expiry has
passed: a witness that backdates a receipt can settle it while its sequence is
open, and once another entry has settled there the two are a conflict for a
verifier that is given both in one bundle (standard §9.1, §9.3, §9.4). Abandoning an entry SHALL NOT restore founder authority, which the
group profile does not have.

The full machine SHALL apply to any profile that releases a secret or holds a
control key. Secret release under a governed group is open and is not defined
here.

#### Scenario: Rotation disclosed, settlement missing

- GIVEN a handoff whose key-rotation effect has already disclosed a secret
- WHEN settlement evidence is missing
- THEN the handoff stays pending under the last activated policy, the disclosed key stays retired, and abort does not claim the secret was unexposed

#### Scenario: Resume changes the successor

- GIVEN an authorized prepare for one successor
- WHEN a resume names a different successor
- THEN verification rejects the resume

#### Scenario: Abort before activation

- GIVEN a prepared handoff that has not activated
- WHEN the outgoing policy aborts it
- THEN the predecessor policy remains the authority and no exclusive control is claimed

#### Scenario: Restricted handoff is pending until settled

- GIVEN a group entry that carries every signature its rule needs and has no settlement record
- WHEN a verifier replays the log
- THEN the state stays at the predecessor and the outgoing holders still govern

#### Scenario: Abandoned entry and an honest witness

- GIVEN an approved group entry whose expiry has passed, and an honest witness
- WHEN the witness is asked to settle it
- THEN it does not, and a receipt dated after the expiry is not a settlement record

#### Scenario: Abandoned entry and a backdating witness

- GIVEN an approved group entry that was never settled, whose expiry has passed in the world, and no other entry settled at its sequence
- WHEN the witness signs a receipt for it dated before the expiry
- THEN verifiers accept that receipt as a settlement record and the entry becomes effective

#### Scenario: Late receipt on an abandoned sibling

- GIVEN a settled group entry at one sequence and an approved sibling there that was never settled
- WHEN a key admissible for the sibling signs a receipt for it dated before its expiry
- THEN a verifier that is given both settled entries in one bundle and verifies them in one call reports a conflict and freezes at the predecessor, and a verifier that is shown them only in separate bundles does not freeze and keeps to the chain of its tip

#### Scenario: Handoff in two entries

- GIVEN a handoff that adds the incoming owners in one roster entry and drops the outgoing owners in a later one
- WHEN only the first has settled
- THEN both sets of owners hold the role, and no transfer of roster authorization is reported

#### Scenario: New witness that never answers

- GIVEN a settled policy entry that names a new witness key which has signed nothing
- WHEN that witness settles no later entry
- THEN the group stays at its last state, and it can replace the witness only through its exit key, if one is configured and no competing entry is outstanding

### Requirement: Freshness witness for new authority
<!-- base: 7164e54db5561b37fb9101b7a0ee6e54a573d039 openspec/specs/keyspace-governance/spec.md -->

A document, binding, and checkpoint that agree with each other SHALL NOT by
themselves authorize a new Sign, Auth, identity-control operation, or secret
release. A log and a head that agree with each other SHALL NOT either. The
profile SHALL name an admissible freshness witness, either
`registry-head` or `witness-set`, meeting the trust, replay, and ordering rules
in the design. A profile that only names the witness, or that has only
`local-quorum` signatures, SHALL NOT authorize those new actions. Previously
held plaintext SHALL remain usable. A finalized checkpoint or an old attestation
SHALL NOT by itself prove the head is still current. A witness-set attestation
SHALL bind the action. A witness set SHALL persist the checkpoint it attests and
SHALL NOT attest a second sibling of the same predecessor. Equivocation SHALL
freeze new release. A branch the quorum has not recorded SHALL NOT be a final
successor, and a reader with a current non-equivocating attestation of one
recorded successor SHALL NOT be required to refuse it because a withheld
signature exists elsewhere. An outstanding witness SHALL become void once the
head or quorum record moves, and replaying it SHALL fail.

The same rules SHALL cover any action whose effect outlasts the check that
admitted it, including the installation of a durable binding. Such an action
SHALL be authorized only with an action-bound witness and an ordered consume
record. No ordered consume record is defined for a governed group. It is open,
and until one is defined a grant and a head SHALL NOT authorize a durable
binding.

Under `identikey-group-v1` the witness is one operator, and its head binds the
group XID, a sequence, an entry hash, a time, and a nonce (standard §10). The
head binds no action, and no consume record exists. A head SHALL NOT be an
admissible freshness witness for the actions above, and the group profile SHALL
NOT authorize a group Sign, a group Auth, an identity-control operation, a
secret release, or a durable installation. Its `release` mechanism is `none`.
Secret release under a governed group is open.

Use of a grant is delegated use under a declared bound. It is not new authority
in the sense of this requirement, and the consume and ordering rules above do
not apply to it. The holder of a grant acts in its own name with its own key,
and that act SHALL NOT be treated as the group's Sign or Auth. A grant SHALL NOT
be accepted as a wrap or as authority to release a wrapped key. A relying party
MAY honor a grant only when all of these hold (standard §11):

- the grant's digest is standing in the state at the head,
- the presented body is canonical, hashes to that digest, and names the group,
- the current time is inside the grant's window,
- the log verifies, the head is over the last entry of the chain the relying
  party holds, no settled rival extends that chain, and the head's age by the
  relying party's clock is not greater than the grant's `head_age`,
- the relying party has stored no conflict and no unsupported finding for the
  group.

A relying party that has verified a log whose state no longer holds the grant
SHALL refuse it, whether that log came with a head or only moved the relying
party's tip.

This is delegation under bounded staleness, and this contract SHALL NOT describe
it as more. A revocation or policy change that settled after the head a relying
party holds is not visible to that party, and the grant may be honored after it.
The bound in real time is `head_age` plus 60 seconds. It holds only while the
witness is honest about what is current, the witness's clock is right, and the
relying party's clock is within 60 seconds of real time (standard §10.2). When
any of the three fails, this contract gives no bound. A witness can hide a later
revocation from a relying party on first contact, as "Collective control
evidence" states.

#### Scenario: Stale bundle still agrees

- GIVEN a handoff that has activated and a founder key that was current before it
- WHEN a verifier is shown the pre-handoff document, binding, and checkpoint, which still agree
- THEN the founder cannot Sign, authenticate, control the guild document, or release a secret

#### Scenario: Restart from an old snapshot

- GIVEN a verifier restored from a snapshot older than the latest checkpoint
- WHEN its freshness witness is unavailable
- THEN it performs no new Sign, Auth, identity control, or secret release, and it may still use plaintext it already held

#### Scenario: Replayed witness bundle

- GIVEN a genuine pre-handoff attestation that matches the pre-handoff checkpoint
- WHEN that whole bundle is presented after the handoff as authority for a new action
- THEN the action is refused

#### Scenario: Witness has not seen a withheld sibling

- GIVEN a non-equivocating quorum that has recorded successor A and has never been shown sibling B
- WHEN a reader with that current attestation of A is asked to release a secret for A
- THEN the reader may release for A, and B is not final until the quorum records it

#### Scenario: Handoff beats an outstanding action

- GIVEN a read or attestation for an action that was never consumed
- WHEN handoff activation is already in the head
- THEN the first use of that action is refused even if the read is inside its maximum age

#### Scenario: Consume landed first

- GIVEN an action whose consume record is in the head before the handoff entry
- WHEN the work finishes after the handoff is known
- THEN that action stays authorized and a second consumer replaying it is refused

#### Scenario: Partition before consume

- GIVEN a verifier that read the head and then lost the witness
- WHEN it cannot record a consume
- THEN the action is unauthorized and plaintext already held stays usable

#### Scenario: Group head is not a freshness witness

- GIVEN a group under `identikey-group-v1`, a valid log, and a head a few seconds old
- WHEN a party asks for a group signature, a group authentication, control of a group document, or a secret on that evidence
- THEN the request is refused, because the head binds no action and no consume record exists

#### Scenario: Grant inside its declared bound

- GIVEN a live grant and a head over the last entry the relying party holds, no older than the grant's `head_age`
- WHEN the holder acts in its own name with its own key
- THEN the relying party may honor the grant, and the act is not the group's Sign or Auth

#### Scenario: Revocation settles after the head

- GIVEN a relying party that holds a head, and a revocation of the grant that settled after that head
- WHEN the holder presents the grant inside `head_age` and the relying party has not seen the later entry
- THEN the relying party may still honor it, and it refuses the grant once it has verified a log that includes the revocation, with or without a head

#### Scenario: Head behind the chain

- GIVEN a relying party that holds entries 0 to 9 with a revocation at 8, and a fresh head over entry 7 by the witness still in office
- WHEN the grant revoked at 8 is presented
- THEN nothing is authorized

#### Scenario: Durable binding on a grant

- GIVEN a live grant whose scope names an owner binding, and a fresh head
- WHEN the holder asks a service to install that binding
- THEN the service refuses, because the install needs an ordered consume record and none is defined

#### Scenario: Relying party's clock is slow

- GIVEN a relying party whose clock runs an hour slow
- WHEN it is shown a head that is an hour old
- THEN it computes the head as fresh, and this contract claims no bound in real time for that party

## ADDED Requirements

### Requirement: The governed actor may be a group

A governance profile SHALL state what it governs. Under `identikey-group-v1`
the governed actor is a group, not a keyspace. For a group, the requirements of
this capability SHALL be read as this requirement says. For a profile that
governs a keyspace, holds a secret, or holds a control key, they SHALL be read
as written, and nothing here loosens them.

- **Subject.** Where a requirement names a governance-capable keyspace or a
  guild as the thing governed, it SHALL apply to the group: its founding entry,
  its log, and its policy. "Genesis" and "bootstrap" SHALL mean the founding
  entry. "Checkpoint", and "the last activated document and checkpoint", SHALL
  mean the state at the last settled entry. "Settlement descriptor" SHALL mean
  the policy's `settle` mechanism with its witness key and its exit key.
- **Keyspace in an approval.** "Exact transition authorization" requires an
  approval to bind the keyspace. While no keyspace is bound, that term SHALL be
  met by binding the group XID, and no keyspace ID SHALL be required. A founding
  entry binds the XID by derivation, because the XID is the hash of the entry
  the founders sign. The effective policy is bound through the parent entry,
  whose state digest commits it, and a founding entry carries its own policy.
  When a profile binds a keyspace, an approval
  for a transition that affects that keyspace SHALL bind its keyspace ID as
  well.
- **Mechanism classes.** `quorum-v1` SHALL be read as approval of the
  `local-quorum` class. `witness-v1` SHALL be read as settlement of the
  `witness-set` class with one member, whose stated fault assumption is that
  this one operator is honest about order, time, and what is current. That
  reading is for settlement only. "Freshness witness for new authority" says
  what a `witness-v1` head is not. The exit key SHALL be read as the exceptional
  recovery that "Migration finality is the outgoing descriptor" allows, and it
  is admissible only where the standard says (§9.4).
- **Conflict.** Where "Conflict and settlement semantics" and "Finality gates
  secret release" freeze on two settlement records, the two records are, for a
  group, two settled entries with one parent that are carried in one bundle and
  verified in one call (standard §9.3, §14.1). The verifier's stored tip is an
  entry hash and SHALL NOT count as one of them. A verifier that is shown the
  two records only in separate bundles does not freeze: it keeps to the chain
  of its tip and refuses the other. Where those requirements say "in either
  order", the order of entries and rivals inside the bundle SHALL NOT choose.
  Once a conflict is stored it SHALL govern whatever the verifier is given
  later. This reading is for a group only. Every other profile keeps those
  requirements as written.
- **Limits and compatible sets.** Where a mechanism version fixes its evidence
  limits and the combinations it accepts, a founding policy that names that
  mechanism SHALL count as stating the maximum and the compatible set that
  "Adapter evidence is one transition" requires. A founding policy that names
  any other value SHALL be rejected with its group.
- **Discovery.** A group selects no Registry. Its trust anchors are its XID and
  the witness key its policy names. Where a log, a receipt, or a head is served
  SHALL NOT replace them. A deployment SHALL state that the ordering authority
  of `witness-v1` is a single operator.
- **What a group does not have.** A clause about a Registry, a shared secret,
  secret release, a group signing key, an identity document, or a bound
  keyspace is not triggered by a group under `identikey-group-v1`. It SHALL NOT
  be read as met, and it SHALL NOT make that thing available. No party SHALL
  release a secret or sign as the group on group evidence.
- **Version cut.** "Version cut rejects legacy administering" SHALL keep its own
  subject, a keyspace log, and SHALL NOT be read as applying to a group log.
  Founding or changing a group SHALL NOT cut any keyspace over. A v1 keyspace
  SHALL stay under its v1 admin, fade, nest, and epoch rules, whoever its
  members are, until the migration that requirement describes.
- **Membership.** "Membership" SHALL mean a place on the governed actor's
  roster. A seat on a group's roster SHALL NOT confer keyspace membership,
  agency, or an approval under a rule whose role the member does not hold.

#### Scenario: Approval on a group with no keyspace

- GIVEN a group under `identikey-group-v1` with no bound keyspace
- WHEN an approval binds the entry kind, the group XID, the sequence, the parent, the action, and the resulting state
- THEN it satisfies exact transition authorization, and no keyspace ID is required

#### Scenario: Secret release is never triggered

- GIVEN a group under `identikey-group-v1` with a settled entry and a fresh head
- WHEN a party argues that settlement exists, so "Finality gates secret release" is met, and asks for a secret
- THEN the request is refused, because the group's `release` mechanism is `none` and that requirement is not triggered, not met

#### Scenario: Version cut keeps its subject

- GIVEN a v1 keyspace whose admins are also the owners of a group
- WHEN the group is founded, or later settles an entry that drops one of them
- THEN the keyspace's v1 admin set is unchanged, its admins' v1 administering operations stay valid, and no verifier treats the keyspace as cut over

#### Scenario: Limits come from the mechanism

- GIVEN a founding policy that names `quorum-v1` and `witness-v1` and states no maximum of its own
- WHEN a verifier checks the founding entry and later an entry with 65 signatures by old keys
- THEN the founding entry is not rejected for a missing maximum, and the later entry is rejected and not truncated to 64

#### Scenario: Unknown mechanism at founding

- GIVEN a founding policy that names a `settle` value the verifier does not know
- WHEN the verifier checks the founding entry
- THEN it rejects the group and does not fall back to a single admin

#### Scenario: One witness settles as a set of one

- GIVEN two approved sibling entries and one receipt by the witness in office
- WHEN replicas see the two entries in opposite orders
- THEN both treat the entry with the receipt as effective and reject the other, and a second receipt for the other sibling would freeze the group at the predecessor for a verifier that is given both settled entries in one bundle

#### Scenario: Group conflict needs both entries in one bundle

- GIVEN a group with two settled entries at one sequence, and a verifier that has verified one of them and stored its tip
- WHEN the verifier is given the other in a bundle that does not carry the first
- THEN it does not freeze and keeps to the chain of its tip, and it freezes only on a bundle that carries both, whichever of the two is in the chain and whichever is the rival

#### Scenario: Where a head is served is not authority

- GIVEN a group whose policy names one witness key
- WHEN a mirror serves the group's log with a head signed by another key
- THEN the bundle is rejected for its head, and the mirror's name or address counts for nothing

#### Scenario: Group seat is not keyspace membership

- GIVEN a member on a group's roster who is not on a keyspace's roster
- WHEN that member, or the holder of a grant from the group, asks a keyspace replica for a wrapped key
- THEN the replica refuses

#### Scenario: A keyspace profile is not loosened

- GIVEN a profile that governs a keyspace
- WHEN an approval omits the keyspace ID
- THEN verification rejects it as before, and this requirement gives it no excuse
