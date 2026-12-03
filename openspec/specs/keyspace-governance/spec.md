# keyspace-governance

Living truth for pluggable governance of a collective. Folded from
`add-pluggable-keyspace-governance` (2026-09-24) and
`align-governance-with-group-v1` (2026-12-02). ADR-013 records the
decision and its amendment. This does not change the v1 guild-keyspaces
wire.

These requirements apply to an explicitly versioned governance profile.
The governed actor is a keyspace under a governance-capable keyspace
protocol, or a group under identikey-protocol
`docs/standards/identikey-group-v1.md`. "The governed actor may be a
group" says how each requirement reads for a group. They do not alter
the accepted v1 keyspace wire.

Five things are open and are named in the requirement where each arises:
the version cut that brings a keyspace v1 log under a group, secret
release under a governed group, the anchor, the ordered consume record
for a durable binding, and an XID document for a group XID.

### Requirement: Explicit selectable governance

A governance-capable keyspace SHALL declare versioned authorization, settlement,
and secret-release mechanisms with their configuration and compatibility rules.
Verifiers SHALL reject unsupported mechanisms rather than fall back to single-admin
authorization. A signed bootstrap SHALL establish the initial policy, which MAY
be single-admin. No implicit superadmin SHALL exist outside that policy.

#### Scenario: Founder bootstrap
- GIVEN a new keyspace with a founder-selected single-key policy
- WHEN valid bootstrap evidence is verified
- THEN that explicit policy governs subsequent transitions.

#### Scenario: Unsupported governance
- GIVEN a consumer that cannot verify the selected mechanism
- WHEN it receives an administering operation
- THEN it refuses to accept the transition even if an actor signature is valid.

### Requirement: Exact transition authorization

Approvals SHALL bind the protocol domain, keyspace, prior accepted state, effective
policy, sequence, proposed action and resulting state, and established guild XID.
Quorum evaluation SHALL count distinct eligible principals under the prior policy.
Duplicate operations SHALL be idempotent; stale-state approvals SHALL NOT authorize
a different successor. Membership SHALL NOT itself confer governing authority.

#### Scenario: Repeated signer
- GIVEN a three-owner approval requirement
- WHEN one owner's approval is repeated or supplied through multiple device keys
- THEN it does not satisfy three distinct-owner approvals.

#### Scenario: Substituted transition
- GIVEN approvals for one policy and predecessor
- WHEN an attacker changes the recipient, action, guild, or predecessor
- THEN verification rejects the substituted transition.

### Requirement: Full governance handoff

A replacement policy SHALL be authorized by the effective outgoing policy, with
required incoming-control evidence. A handoff SHALL declare its activation boundary
and required identity/key changes. After activation, outgoing founder powers SHALL
end except roles explicitly granted by the incoming policy. Retained full private
keys SHALL be retired through verifiable key rotation where exclusive control changes.

Under `identikey-group-v1` this requirement is narrowed, and the narrowing
applies to no other profile. A group handoff SHALL NOT be reported as an
exclusive transfer of all governance powers, and the removal of the outgoing
roster holders SHALL NOT be reported as more than a transfer of present roster
authorization, with the removed keys retired for each verifier that has
verified the removal and for no other verifier. A profile that gives exclusive
control SHALL be specified separately, and none is defined.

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
  entry after that state. On an entry at an earlier sequence they are judged as
  "Historical receipt authority" says. This is the only power that replacing
  owners or roles moves for every verifier at once.
- **Current exit settlement authority.** The exit key is a whole private key.
  Replacing owners or roles does not replace it and is not required to. The
  exit key the current policy names settles a witness-only replacement that the
  current `policy` rule approved, whoever holds that key and whether or not
  that person is on the roster (standard §9.4). Possession of the exit key
  alone confers no approval authority, and the exit key SHALL NOT supply a
  member approval. Holding it takes nothing from a member key: a person who
  holds an eligible member key and the exit key approves with the one and
  settles with the other. This authority moves only when a settled policy entry
  names a different exit key. For later entries it moves at once. At that
  entry's sequence and at earlier ones, the old exit key is judged as
  "Historical receipt authority" says. The log does not show who holds a key.
- **Historical receipt authority.** Replacing a key ends its use on later
  entries at once. It does not stop the key from signing. An entry at a past
  sequence is first judged under the roster, the witness key, and the exit key
  of the state before it, whenever it is made, and it still has to pass every
  check the standard makes. So a replaced member key, witness key, or exit key
  can still sign something that checks against the sequences where it was good
  (standard §9.2). What that is worth depends on the verifier.

  To a verifier that has verified the entry that replaces the key, as an entry
  of its chain, it is worth nothing new (standard §8.7, §9.1, §9.2, §9.4). Two
  rules of "Collective control evidence" give this. A rival below the end of a
  bundle's chain is checked a second time, against the state at the chain's
  last settled entry. It is retired evidence, and is ignored, when the key that
  signed its receipt is not the witness key, or for an exit receipt the exit
  key, that that state names, or when a rule it had to meet is not met by
  approvals that are still live in that state, or when its proposer no longer
  holds the key that proposed it, or when a consent it needed can no longer be
  supplied, or when it adds a key that the chain has named and that state does
  not give to the member the rival gives it to, each by the test "Collective
  control evidence" gives. And a bundle shows
  a finding
  only when its chain has the verifier's stored tip among its settled entries,
  so a bundle whose chain ends before the replacement, or is another chain,
  shows that verifier no finding. To that verifier, then, an entry beside its
  chain that needs such a key, for its receipt, to meet a rule, as its
  proposer's key, for a consent, or as a key it adds, is not a second settlement record and freezes nothing, and one that the verifier
  cannot read is not established and stops nothing. A chain that leaves the
  verifier's chain before its tip is not accepted, and a head by a replaced
  witness key is never current. An exit key that is still in office does not
  keep such an entry alive: when enough of the members whose keys approved it
  have since been dropped or re-keyed, it is retired evidence for want of live
  approvals. The key's signatures on the entries of the verifier's own chain
  still count. For the receipt key, the approvals, the proposer and the
  consents, the second check reads that one state and nothing between, so a
  key that the chain later names again is in office in a state that names it.
  For the keys a rival adds it also reads the set of keys the chain has named
  in any state up to that one, which the verifier builds for each bundle as it
  walks the chain and does not store, and which holds keys only and not when or
  for whom each was named.

  A verifier that has not verified the replacement cannot know of it. That is
  every verifier on first contact and every verifier that is behind, and a
  bundle whose chain ends before the replacement shows it the key still in
  office (standard §9.1, §9.2). To such a verifier, keys that met an entry's
  rule in a past state, with the witness key that state names, can still
  produce a second settled entry at that sequence, and the verifier stores a
  conflict when it verifies both entries in one bundle as "Collective control
  evidence" says (standard §9.3, §14.1). Keys that met the `policy` rule in
  that state, with that witness key, can also produce an established entry
  there that the verifier cannot read, which stops it, or another chain from
  that sequence with a fresh head, which it accepts and after which it refuses
  the group's own log. An exit key is admissible only at a sequence whose
  predecessor state names it. There it can settle only a witness-only
  replacement that the `policy` rule of that state approved. With the keys
  that met that rule it needs no witness to do so, and the replacement names a
  witness of the signers' choosing, so to such a verifier it can be the second
  settled entry of a conflict or the start of another chain (standard §9.4).
  An exit receipt cannot establish an entry that a verifier cannot read
  (standard §15). The keys of a past quorum alone settle nothing.

  Retirement works forward for each verifier. A conflict or an unsupported
  finding that a verifier stored before it verified a replacement is not
  lifted by that replacement (standard §9.2, §9.3, §15).

Under the group profile, "retired through verifiable key rotation" SHALL mean
this and no more. A member key is retired from approving later entries by the
settled entry that removes it, and a witness key or an exit key is retired from
settling later entries by the settled policy entry that replaces it. For the
sequences where the key was good, it is retired for each verifier once that
verifier has verified that entry as an entry of its chain and its stored tip is
at that entry or past it. From then on nothing the key signs makes a finding
for that verifier, moves it to another chain, or authorizes anything new, at
any sequence, unless a later entry of its chain names the key again. The key is
not retired for a verifier on first contact or for a verifier that is behind
that entry (standard §8.7, §9.2). The scenario "Founder becomes an ordinary
member" holds under the group profile for present roster authorization, and for
the sequences before the handoff only to a verifier that has verified the
handoff.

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
- GIVEN a settled policy entry at sequence 12 that names a new exit key, and no later entry that names the old one again
- WHEN the old exit key signs a receipt for a witness-only replacement
- THEN at sequence 13 or later that receipt is not a settlement record for any verifier; at sequence 12, or at an earlier sequence whose predecessor state names the old key, it settles nothing that counts for a verifier that has verified the entry at sequence 12, to which the replacement as a rival is retired evidence and is ignored; and for a verifier on first contact, or one that has not verified the entry at sequence 12, that is shown a chain that ends before sequence 12, the old exit key is still in office at the end of that chain, so the replacement as a rival counts there when it also passes the rest of the second check, and is retired evidence when that chain has left too few of its approvals live or has left its proposer without the key that proposed it

#### Scenario: Past quorum signs at an old sequence
- GIVEN owner keys that met the `policy` rule in the state at sequence 4 and were removed at sequence 9, and the witness key that state names
- WHEN those keys sign, and that witness key settles, a second policy entry whose parent is the entry at sequence 4
- THEN a verifier with no stored record that is given the log to sequence 4, with the group's own entry at sequence 5 and that entry both as rivals, reports a conflict at sequence 5 and freezes at sequence 4, a verifier on first contact that is shown only the chain with that entry and a fresh head accepts it and from then on refuses the group's own log, and signatures by those removed keys on an entry after sequence 9 are not approvals for any verifier

#### Scenario: Past quorum's entry, to a verifier that has verified the removal
- GIVEN that same second entry at sequence 5, and a verifier that verified the group's chain in an earlier bundle, stored its tip at sequence 9, and holds no finding
- WHEN the verifier is given the group's log to sequence 9 with the second entry as a rival, or a bundle whose chain has the second entry at sequence 5
- THEN in the first case the second entry is retired evidence, because the approvals on it are no longer live in the state at sequence 9, and it is ignored, the bundle is judged without it, and nothing is stored for it; in the second case the bundle's chain does not have the stored tip, so it shows no finding, with the group's own entry at sequence 5 as a rival or without it, and is refused for the tip; and in both cases the verifier stores no conflict, does not freeze, and keeps to the group's chain

#### Scenario: Founder who governed alone, under the group profile
- GIVEN a group founded by one owner who holds the founding exit key, and a later settled handoff to three other owners that drops the founder
- WHEN the founder's founding member key signs a witness-only replacement whose parent is the founding entry, and the founding exit key settles it
- THEN to a verifier that has verified the entry that dropped the founder, that replacement as a rival beside the group's log is retired evidence, because the founder's approval is no longer live, whether or not the founding exit key is still in office, and a chain built on it is not accepted; a verifier with no stored record that is given the founding entry, with the group's own entry at sequence 1 and that replacement both as rivals, reports a conflict at sequence 1 and freezes at the founding state, and one that is shown only the chain built on that replacement, with a fresh head by the witness it names, accepts it; the founder's removed member key is not an approval on any entry after the state that dropped it; and this contract does not report the handoff as exclusive

#### Scenario: Policy gives a role the root without its holders signing
- GIVEN a settled policy entry that makes `auditor` the role of the `policy` rule, signed by none of the auditors
- WHEN the handoff is reported
- THEN the report does not say that the auditors can act or have consented

### Requirement: Optional predeclared recovery

A guild MAY configure a separate recovery policy. Installing or changing it SHALL
require current governance authorization. Recovery SHALL use the previously effective
policy and SHALL NOT grant implicit founder, service-operator, or Registry-operator
authority. Without a usable authorized recovery path, loss of authority SHALL leave
governance unavailable.

#### Scenario: Host attempts emergency takeover
- GIVEN lost governing keys and no policy granting the host recovery authority
- WHEN the host proposes replacement owners
- THEN the transition is rejected.

### Requirement: Conflict and settlement semantics

Approval of two successors SHALL NOT by itself freeze an already settled
successor, and SHALL NOT make either successor effective. With zero settlement
records, governance SHALL stay at the predecessor, new identity and secret-release
actions SHALL NOT treat either approval as effective, and replicas SHALL NOT
pick by arrival order. With one settlement record, that successor SHALL be
effective and the other approval SHALL be rejected, in either delivery order.
With two settlement records, governance SHALL freeze at the predecessor.
Unavailable settlement SHALL NOT cause an authorization downgrade. An
approval-only profile SHALL NOT make a successor effective.

#### Scenario: Delivery order differs
- GIVEN two approved successors and no settlement record
- WHEN replicas observe the approvals in opposite orders
- THEN both stay at the predecessor and neither approval becomes effective

#### Scenario: One settlement record, either order
- GIVEN approvals A and B and one settlement record for A
- WHEN one replica sees B first and another sees A first
- THEN both treat A as effective and reject B

#### Scenario: Registry is offline
- GIVEN governance requiring Registry finality
- WHEN settlement evidence cannot be obtained
- THEN the transition remains pending without reverting to founder authorization.

### Requirement: Stable collective XID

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

### Requirement: Governed collective action and identity control

Guild signing, authentication, delegation and identity-document control SHALL be
authorized according to the effective policy and enforced by the declared signing
and identity-verification mechanisms. Reading a shared secret SHALL NOT grant these
powers. Membership SHALL NOT grant agency capabilities or modify a member XID.
The mechanism SHALL disclose whether enforcement relies on an operator holding a
whole secret or on cryptographic threshold cooperation. Delegations SHALL have
explicit scope, validity, revocation rules and handoff treatment.

#### Scenario: Reader impersonates guild
- GIVEN a member who can decrypt but lacks collective signing authority
- WHEN the member attempts to authenticate or delegate as the guild
- THEN the attempt fails despite valid membership.

#### Scenario: Removed controller uses an old key
- GIVEN a completed handoff retiring a former controller's guild key
- WHEN that controller signs a new identity rewrite or guild action
- THEN current-state verification rejects it without invalidating historical signatures.

### Requirement: Registry authority is independent of discovery

A selected Registry SHALL have pinned chain and contract identity, verification
rules, finality assumptions and applicable upgrade authority. Service discovery
SHALL NOT replace those trust anchors. A deployment SHALL state whether its ordering
authority is a single operator or independent consensus participants.

#### Scenario: Discovery redirects to another chain
- GIVEN a guild pinned to its community Registry
- WHEN Lightning discovers an endpoint serving a different chain or contract
- THEN its governance evidence is rejected even if the endpoint name matches.

#### Scenario: Registry host moves
- GIVEN unchanged Registry authority and verifiable state continuity
- WHEN its endpoint moves to another local machine
- THEN discovery updates do not constitute a governance handoff.

### Requirement: Version cut rejects legacy administering

A governance-capable keyspace SHALL be recognized by a genesis governance profile.
A v1 keyspace SHALL remain on v1 admin, fade, nest, and epoch rules until one
upstream migration transition, authorized by its current v1 admin set, commits a
profile. identikey-core SHALL NOT mint a local op kind or field for that cut.
After the cut, governance-aware verifiers SHALL reject v1-shaped administering
operations, including those a stale v1 replica still accepts. A v1 parser SHALL
reject post-cut administering bytes rather than treat them as a current admin
operation. Stripped governance evidence SHALL be a rejection, not a fallback to
roster-admin. Outer and inner keyspaces SHALL migrate independently. Cross-version
nesting SHALL require both sides' current authorization and SHALL NOT copy policy.

#### Scenario: Old admin continues after the cut

- GIVEN a keyspace whose migration cut has committed
- WHEN a pre-migration admin submits a v1-shaped administering operation
- THEN governance-aware verifiers reject it even if a v1 replica accepts it

#### Scenario: Stripped governance evidence

- GIVEN a transition that requires governance evidence
- WHEN that evidence is removed and only an actor signature remains
- THEN verifiers reject the transition and do not apply roster-admin rules

#### Scenario: Client never learns the migration

- GIVEN a v1 replica that has not fetched the migration cut
- WHEN it is asked to treat a post-cut operation as v1 admin authority
- THEN it does not gain a new administering path, and governance-aware consumers do not adopt its acceptance as settlement

#### Scenario: Governed nesting

- GIVEN a governed keyspace and a v1 keyspace
- WHEN one is nested under the other without both sides' current authorization
- THEN the nest is rejected and neither policy replaces the other

### Requirement: Collective control evidence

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
defines it (§10). A conflict and an unsupported finding are findings. A verifier
SHALL take a bundle in the order of standard §14.1. A finding already stored
governs first, and a bundle shows a new finding only when its chain has the
stored tip:

- It SHALL first verify the bundle's chain and its rivals, and then decide
  which of that evidence counts (standard §9.2, §14.1). A bundle shows a
  finding only when its chain reaches the stored record: the stored tip entry
  is one of the chain's settled entries, at the tip's sequence. A tip that the
  bundle carries only as a rival is not reached. When the record holds a head
  and no tip, the entry of the stored head takes the tip's place, and a record
  that holds neither is reached by every chain. From a bundle whose chain does
  not reach the record, the verifier SHALL take no conflict and no unsupported
  finding, whatever its rivals hold and whatever unreadable entry its chain
  holds.
- In a bundle whose chain reaches the record, the verifier SHALL check each
  rival below the end of the chain a second time, against the state at the
  chain's last settled entry (standard §9.2). A rival is below the end when its
  sequence is not past that entry. The key that signed the rival's receipt
  SHALL be the witness key that state names, or for an exit receipt the exit
  key it names. Every rule the rival had to meet SHALL be met again when only
  live approvals are counted. An approval is live for a rule when, in that
  state, its member is a member, holds the key that signed, and holds the
  rule's role. Each rule's role and the number of members it needs are still
  those of the state before the rival. The other signatures the rival needed SHALL still be
  supplied in that state. The key of the member that proposed it SHALL still be
  a key of that member, and no role is asked of the proposer. Where the rival
  is a roster entry that gives a member a role, the consent of each such member
  SHALL be given again, counting two kinds of signature and no other: one by a
  key the rival adds to that member, and one by an old key that the rival
  leaves with that member and that the member still holds in that state. The
  rival is retired for want of a consent only when no signature of either kind
  supplies it. The consent test does not ask that an added key be held in that
  state. The member need not still hold the role it gained. Each key the rival
  adds SHALL be tested on its own: an added key that the chain names in any
  state, from the founding entry to that state, as a member's key, the witness
  key, or the exit key, SHALL be in that state a key of the member the rival
  gives it to, whether or not the chain ever replaced it. An added key that
  the chain names in no state is not tested. The verifier builds the set of
  named keys for each bundle as it walks the bundle's chain, and does not store
  it. This test does not apply to a rival the verifier cannot read. A signature
  the rival did not need, by an old key that is no longer held, does not retire
  it. A rival that fails
  any of the four parts is retired evidence and SHALL be ignored: it is not a second settlement record,
  it does not establish an unreadable entry, the bundle is not rejected for it,
  and nothing is stored for it. A rival whose parent is the chain's last settled entry
  gets no second check, and neither do the entries of the chain.
- It SHALL then merge the bundle's findings into the stored record. A conflict
  is two settled entries with one parent, both carried in that bundle and both
  verified in that call: the chain's settled entry and a settled rival, or two
  settled rivals. An unsupported finding is an established unreadable entry, in
  the chain or as a rival.
- When the record then holds a conflict or an unsupported finding, stored
  earlier or merged now, that finding SHALL be the verdict. The bundle SHALL
  NOT be refused for the tip, its head SHALL NOT be checked, the stored tip and
  head SHALL be left as they were, and the verifier SHALL authorize nothing new
  for the group. A finding stored earlier governs in this way whatever the
  verifier is given, a bundle whose chain lacks the stored tip included.
- Only when the record holds no finding SHALL the verifier refuse a bundle for
  the tip or the head. It SHALL then refuse a bundle that does not have the tip
  entry at the tip's sequence, either among the settled entries of its chain or
  as the settled rival that extends the chain. When the record holds a head and
  no tip, it SHALL refuse a log that does not extend that head.

So a bundle whose chain stops short of the stored tip, or is another chain,
shows no second settlement record and no established unreadable entry, however
its rivals are signed. The bundle that shows a verifier a conflict is built on
the chain of that verifier's tip and carries the other entry as a rival. The
tip is a hash. It SHALL NOT be treated as one of the two records of a conflict.
A verifier that is shown two settlement records only in separate bundles has
not verified them together: it does not freeze, it keeps to the chain of its
tip, and it refuses the other (§9.3, §14.1).

That evidence shows the state is current only as far as the witness is honest.
The witness, including one the group has since replaced, can sign a fresh head
over an earlier entry. A verifier on first contact, or restored from an older
record, that is shown only that prefix accepts it, and this contract SHALL NOT
claim that such a verifier can detect a later revocation, policy change, or
witness replacement. Against such a verifier, keys that were valid at a past
sequence and that the group has since replaced can still do what "Full
governance handoff" describes, and it includes another chain from that sequence
which such a verifier accepts. Retiring replaced keys has costs, which the
standard states (§9.2). A real equivocation can go unseen: a
verifier that first verifies a chain on which the witness that settled two
entries at one sequence has been replaced, or on which the approving members
were since dropped or re-keyed, ignores the other entry when it is shown it
afterwards, so two verifiers can stand differently, one frozen and one
following a chain, and the group profile has no way to tell them. And
retirement serves whichever chain a verifier is on: a verifier that was led
onto another chain while it was behind reads the end state from that chain, so
when that chain drops the group's members or replaces its witness, the group's
own entry where the two part is retired evidence to that verifier and does not
freeze it, and it refuses the group's own log for the tip. A finding stored
before a replacement stays, as "Full governance handoff" says. Fetching from
more than one source reduces the exposure and does not remove it. A starting
tip does the same: a caller that has learned a sequence and an entry hash of the
group from a source it trusts MAY start a verifier with a record that holds
that tip and nothing else. The verifier then refuses every chain that lacks
that entry and takes findings only from chains that have it. How the caller
learns the tip is not defined (standard §9.2). The anchor that would remove the
exposure is reserved in the standard (`mech.anchor` is `none`, §9.5) and is
open: no store, trust rule, or bytes are defined.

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
- WHEN it is given a bundle that ends at sequence 7 with a fresh head by the witness named there
- THEN it refuses the bundle for the tip, whatever rivals the bundle carries, and takes no finding from it

#### Scenario: Finding needs the stored tip

- GIVEN a verifier that has stored a tip and a head at sequence 10 for a group and holds no conflict and no unsupported finding
- WHEN it is given a valid bundle that ends at sequence 5 and carries two settled entries at sequence 5, or an unreadable entry there that passes the four checks of standard §15
- THEN the bundle shows no finding, because its chain does not have the stored tip, the verifier refuses it for the tip, and its record stays as it was; and when it is given instead its own chain to sequence 10 with the second entry, or the unreadable entry, as a rival at sequence 5 that is not retired evidence, it stores the finding and reports conflict or unsupported, the bundle's head is not checked, its tip and head stay as they were, and it authorizes nothing new for the group from then on

#### Scenario: Tip carried as a rival that extends the chain

- GIVEN a verifier whose tip is a settled entry at sequence 10, stored when that entry was the rival that extended a chain ending at sequence 9
- WHEN it is given a bundle whose chain ends at sequence 9 and carries that same entry as a rival
- THEN the bundle is not refused for the tip, the log verifies, and nothing new is authorized on it because a settled rival extends the chain

#### Scenario: Two settlement records in separate bundles

- GIVEN a verifier that has verified a chain with settled entry A at sequence 5 and stored its tip there or later
- WHEN it is later given a bundle whose chain has a different settled entry B at sequence 5
- THEN it refuses that bundle for the tip, stores no conflict, and does not freeze, with A as a rival in that bundle or without it, and the bundle that is the conflict has the verifier's own chain, with its stored tip, and carries B as a rival that is not retired evidence

#### Scenario: First contact with a withheld suffix

- GIVEN a verifier with no stored record for a group, and a witness that signs a fresh head over an entry that precedes a settled revocation
- WHEN the verifier is shown only that prefix and that head
- THEN it accepts the earlier state, and this contract does not claim it could know otherwise

#### Scenario: Established entry the verifier cannot read

- GIVEN an entry that names a mechanism the verifier does not implement, approved under the prior `policy` rule and settled by the witness in office
- WHEN the verifier meets it in a bundle whose chain reaches its stored record, in the chain or as a rival that is not retired evidence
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
until the entry that removes the outgoing holders has settled. For every
verifier at once, that is all such an entry moves. It retires the removed keys
at earlier sequences only for a verifier that has verified it, as "Full
governance handoff" says. Under the group profile no handoff SHALL be reported as an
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
verifier that is given both in one bundle whose chain reaches its stored
record, as "Collective control evidence" says, unless one of them, carried as a
rival, is retired evidence to that verifier (standard §9.1, §9.2, §9.3, §9.4). Abandoning an entry SHALL NOT restore founder authority, which the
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
- THEN a verifier that is given both settled entries in one bundle whose chain reaches its stored record, and verifies them in one call, reports a conflict and freezes at the predecessor, unless one of them, carried as a rival, is retired evidence to it under the second check of "Collective control evidence", and a verifier that is shown them only in separate bundles does not freeze and keeps to the chain of its tip

#### Scenario: Handoff in two entries

- GIVEN a handoff that adds the incoming owners in one roster entry and drops the outgoing owners in a later one
- WHEN only the first has settled
- THEN both sets of owners hold the role, and no transfer of roster authorization is reported

#### Scenario: New witness that never answers

- GIVEN a settled policy entry that names a new witness key which has signed nothing
- WHEN that witness settles no later entry
- THEN the group stays at its last state, and it can replace the witness only through its exit key, if one is configured and no competing entry is outstanding

### Requirement: Finality gates secret release

Approval signatures SHALL NOT by themselves be settlement. `local-quorum`
signatures SHALL be the approval certificate. When the profile settles by
`registry-head` or `witness-set`, exactly one settlement record SHALL select the
effective successor, and another approved sibling that settlement refuses SHALL
be rejected without freezing the recorded one. Two settlement records for
different successors of one predecessor SHALL freeze at that predecessor.
Arrival order SHALL NOT choose. A new secret SHALL be released only after
settlement and a consume record for that same action. A late second settlement
record after a release SHALL leave released plaintext released and SHALL freeze
further release. A replica without the settlement record SHALL stay pending and
SHALL NOT adopt a different approval.

#### Scenario: Late fork after release

- GIVEN a secret already released under one final successor
- WHEN a conflicting final successor of the same predecessor appears
- THEN the released plaintext stays released and further secret release stops

#### Scenario: Recovery races a handoff

- GIVEN one predecessor, a fully approved handoff, and a fully approved recovery
- WHEN settlement has recorded exactly one of them
- THEN that one is effective, the other is rejected, and replicas that see the approvals in either order agree once they have that same settlement record

#### Scenario: Withheld sibling is revealed

- GIVEN settlement has recorded successor A and a secret was released for A
- WHEN a fully approved sibling B is revealed and settlement refuses to record B
- THEN A stays effective, B is rejected, and the released plaintext stays released

#### Scenario: Settlement equivocates

- GIVEN a quorum or Registry head that records two different successors of one predecessor
- WHEN a replica sees those two settlement records in either order
- THEN it freezes at the predecessor and releases nothing further

#### Scenario: Contradictory finalized checkpoints

- GIVEN two finalized Registry checkpoints naming different successors of one predecessor
- WHEN a later checkpoint builds on only one of them
- THEN verifiers still freeze unless the predecessor policy already named that later checkpoint as the resolution procedure

### Requirement: Adapter evidence is one transition

An adapter SHALL take the predecessor, the canonical transition, approval,
settlement, and release evidence, and the pinned context, and SHALL return
accept, pending, conflict, or reject. Every evidence blob SHALL commit to that
same transition and pin. Evidence from another transition or domain SHALL be
rejected. Evidence beyond the descriptor's stated maximum SHALL be rejected and
SHALL NOT be truncated. A profile that states no maximum, or names a mechanism
combination outside the declared compatible-with sets, SHALL be rejected at
genesis. Same-address code outside the pinned upgrade authority SHALL be an
unauthorized upgrade. An authorized upgrade or a move to a new chain or contract
SHALL be a governance transition under the outgoing policy, not a discovery update.

#### Scenario: Mixed evidence

- GIVEN approval evidence for one transition
- WHEN it is presented with settlement evidence for another
- THEN the adapter rejects the composition

#### Scenario: Oversized evidence

- GIVEN a descriptor whose maximum evidence size is stated
- WHEN a blob exceeds that size
- THEN the adapter rejects it and does not truncate it into acceptance

#### Scenario: Unauthorized same-address upgrade

- GIVEN a Registry pin whose upgrade authority does not cover a code change
- WHEN that code changes at the same address
- THEN governance evidence under the new code is rejected

#### Scenario: Registry migration

- GIVEN a guild pinned to one chain and contract
- WHEN operators move it to another chain without an outgoing-policy handoff of the settlement descriptor
- THEN verifiers reject the new Registry as authority

### Requirement: Freshness witness for new authority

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

### Requirement: Pre-activation effects are not current

Before activation, a handoff MAY stage a successor document and MAY distribute
an inactive successor key with a possession proof. It SHALL NOT distribute an
existing shared secret or the current whole control secret before final
settlement evidence and activation. The collective-control verifier SHALL keep
using the last activated document and checkpoint. A staged document SHALL NOT
become current because it was published. Abort before activation SHALL discard
the staged document and the inactive key, SHALL leave the predecessor policy in
force, and SHALL NOT grant successor control. If an existing secret was
distributed early, that power SHALL become unavailable, activation SHALL be
refused, and abort SHALL record the disclosure without recalling it.

#### Scenario: Registry settlement missing after a staged document

- GIVEN a Registry-backed handoff whose successor document is staged and whose finality evidence is missing
- WHEN a verifier is asked who may act
- THEN the last activated policy is current and the staged document grants no control

#### Scenario: New key distributed before finality

- GIVEN an inactive successor key that was distributed with a possession proof
- WHEN Registry finality has not arrived
- THEN the new key cannot Sign, authenticate, or control the guild, and no existing secret has been released

#### Scenario: Abort after those effects

- GIVEN either of those pending states
- WHEN the outgoing policy aborts
- THEN the staged document and inactive key are discarded, the predecessor policy remains, and successor control has not started

### Requirement: Migration finality is the outgoing descriptor

The transition that replaces a settlement descriptor SHALL be finalized only by
the outgoing descriptor. Incoming readiness evidence SHALL NOT be that finality.
After activation, later transitions SHALL use the incoming descriptor. Old-side
and new-side evidence SHALL be accepted in one migration only when each blob is
labeled `outgoing-finality` or `incoming-readiness` and both commit to the same
migration. Any other mixed domain SHALL be rejected. New-only finality SHALL NOT
activate the migration. Loss or reorg of required old-side evidence before
activation SHALL return the migration to pending or abort it. An exceptional
recovery SHALL be valid only when the predecessor policy already authorized it.

#### Scenario: Old-only finality

- GIVEN outgoing finality for a migration and no incoming readiness evidence
- WHEN the profile requires that readiness
- THEN the migration stays pending and does not activate

#### Scenario: New-only finality

- GIVEN finality evidence only from the incoming Registry
- WHEN the outgoing descriptor has not finalized the migration
- THEN verifiers reject activation

#### Scenario: Completed migration

- GIVEN outgoing finality, labeled incoming readiness, and an activation checkpoint for the same migration
- WHEN a later transition is proposed
- THEN it is settled under the incoming descriptor

#### Scenario: Old-side evidence reorgs before activation

- GIVEN a migration that is not yet activated
- WHEN the required old-side finality evidence is reorged away
- THEN the migration does not activate, and recovery is possible only along a path the predecessor policy already named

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
  verified in one call, in a bundle whose chain reaches the verifier's stored
  record as "Collective control evidence" says (standard §9.3, §14.1). A rival
  that is retired evidence to the verifier SHALL NOT count as one of them, and
  that includes the second record of a real equivocation once the verifier's
  chain has replaced the witness that settled it, left too few of its
  approvals live, or re-keyed or dropped its proposer (standard §9.2, §9.3). The verifier's stored tip is an entry
  hash and SHALL NOT count as one of them. A verifier that is shown the two records only in
  separate bundles does not freeze: it keeps to the chain of its tip and
  refuses the other. Where those requirements say "in either order", the order
  of the rivals inside the bundle SHALL NOT choose which pair a conflict
  records (standard §14.1). Which of two settled entries a verifier verified
  first can decide what the other is to it, a second settlement record or
  retired evidence, because the second check reads the state at the end of the
  verifier's own chain (standard §9.2, §9.4). Once a conflict is stored it
  SHALL govern whatever the verifier is given later. This reading is for a
  group only. Every other profile keeps those requirements as written.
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
- THEN both treat the entry with the receipt as effective and reject the other, and a second receipt for the other sibling would freeze the group at the predecessor for a verifier that is given both settled entries in one bundle whose chain reaches its stored record, unless one of them, carried as a rival, is retired evidence to it

#### Scenario: Group conflict needs both entries in one bundle

- GIVEN a group with two settled entries at one sequence, and a verifier that has verified one of them and stored its tip
- WHEN the verifier is given the other in a bundle whose chain has that other entry, with the first as a rival or without it
- THEN it does not freeze and keeps to the chain of its tip, and it freezes only on a bundle whose chain has its stored tip and carries the other entry as a rival that is not retired evidence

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
