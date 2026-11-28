# Design: align the governance contract with identikey-group-v1

## Status and boundaries

Proposed contract text. Nothing here is living until the user has read it,
an architecture reader has accepted it, and it is folded.

The source is identikey-protocol `docs/standards/identikey-group-v1.md` as
last changed by protocol commit `086a0e0` (2026-11-27). Its §16 maps each
of the sixteen requirements in
`openspec/specs/keyspace-governance/spec.md` to what the standard does,
and names four that need a core amendment. This change amends those four
and proposes the matching amendment to ADR-013. It also adds one
requirement, "The governed actor may be a group". That addition is the
author's proposal for decision D1. The user has not confirmed it. It
changes no wire, no code, and no other living spec.

The user's decisions behind the standard are in identikey-protocol
`openspec/changes/archive/2026-11-27-add-governed-groups/steer.md`. The
ones this change carries into core:

- The group XID is derived from the founding entry (2026-11-26). This
  departs from the construction behind ADR-013 decision 1.
- R1: a grant is delegation under bounded staleness and nothing more.
- R2: the `policy` rule is the root.
- R6: the witness in v1 is trusted and said to be trusted. The stronger
  level, an anchor, is a reserved slot.

Section numbers below are sections of the standard.

## Terms

- **Guild** is the product word and the word the living spec uses for the
  collective.
- **Group** is the protocol's governed actor: an XID, a log, a roster, and
  a policy.
- **Keyspace** is a shared-key lineage. A group is not a keyspace.
- **Group profile** means governance under `identikey-group-v1` with the
  only mechanisms v1 accepts: `quorum-v1`, `witness-v1`, anchor `none`,
  release `none`.

## Stable collective XID

Before. A guild has a dedicated XID, distinct from member XIDs and from
its keyspace genesis id, "with a verifiable binding between the two". The
binding needs authorization from both sides and avoids circular hashes.
The accepted design behind it derived the XID from a dedicated inception
key.

Now. The first clause stays. Under the group profile the XID is SHA-256 of
a label, a zero byte, and the founding entry's bytes (§3). No inception
key exists, and a second founding entry is a different XID (§16.1). The
group profile binds no keyspace, so a guild can exist with none. The
binding clauses stay as rules for a later profile.

What the new text gives up. The old text required a binding. The new text
allows a group with no keyspace, because that is all the standard defines.

Limits the new text states:

- The XID does not survive a freeze (§9.3) or a `policy` rule that can no
  longer be met (§8.7). The old sentence "governance handoff SHALL preserve
  the guild XID" still holds for every change that settles. It never
  covered a group that cannot change again, and the new text says so.
- No keyspace is treated as controlled by a group, and a matching roster
  is not a binding.
- How a keyspace v1 log comes under a group, and its version cut, is open.

## Collective control evidence

Before. Control of a guild identity is accepted only when the current
identity document, the binding proof, and the authorizing keyspace
checkpoint agree. A verifier without the profile refuses. A verifier
whose checkpoint is older than the document's governance epoch refuses.
Sign, Auth, Elect, Transfer, and Update follow the effective policy.

Now. The rule becomes "the evidence the profile defines, all of it in
agreement". The three-part form stays for a profile that has a document
and a binding. Under the group profile the evidence is the XID, the log
replayed from the founding entry, and a head (§14, §10). "Older than the
governance epoch" becomes "does not extend the highest head already
accepted". A verifier also keeps a verified conflict (§9.3) and an
established unreadable entry (§15), and authorizes nothing new under
either.

The group profile has no group signing key and no group document. The
five powers are therefore available to nobody. The new text refuses a
member's, a holder's, the witness's, or the exit key's signature as the
group's.

Limits the new text states:

- Currentness rests on the witness. A witness, or a witness the group has
  replaced, can sign a fresh head over an old prefix (§9.1, §9.2). A
  verifier on first contact, or restored from an old record, accepts it.
  The text forbids the contract from claiming otherwise.
- The anchor is reserved and undefined (§9.5). It is named as open.
- An XID document is not evidence of control of a group XID. Whether one
  can be projected at all is open. This change does not depend on the
  answer and does not run protocol spike H2.

## Handoff phases are independently abortable

Before. Every handoff runs prepare, authorize, effect, activate. Abort is
allowed before activation, does not undeclare a disclosed key, and does
not restore founder authority.

Now. The first paragraph is unchanged and is still the rule for any
profile with a secret or a control key. A profile with neither may run a
restricted form: prepare is the unsigned entry, authorize is its
signatures, effect is empty, activate is the settlement record (§16, row
"Handoff phases"). Resume is a further signature on the same entry.

Three limits that the standard's map does not state in that row, and the
new text does:

- **No abort.** The core scenario "Abort before activation" has the
  outgoing policy abort a prepared handoff. The standard has no abort
  entry, and "an approval cannot be withdrawn" (§8.6). The map says an
  entry is abandoned "by letting it expire". Expiry is checked against a
  receipt time that is the witness's word. A witness that backdates can
  settle an expired entry while its sequence is open, and can freeze the
  group once another entry has settled there (§9.1 "Backdate" and
  "Freeze", §9.4). The new text forbids the contract from saying an
  approved, unsettled entry is dead.
- **Several entries are several handoffs.** Replacing owners can take a
  roster entry that adds and a later one that drops. Each is effective
  when it settles. The new text forbids reporting exclusive control until
  the entry that removes the outgoing holders has settled.
- **Incoming evidence is narrow.** Added keys sign, and a member who gains
  a role in a roster entry signs (§8.5). A policy entry that makes a role
  governing asks its holders for nothing, and a new witness key or exit
  key signs nothing. The map notes this for the witness only, in its last
  row.

## Freshness witness for new authority

Before. A document, binding, and checkpoint that agree do not authorize a
new Sign, Auth, identity-control operation, or secret release. Those need
an admissible witness, `registry-head` or `witness-set`, with an
action-bound attestation and a consume record ordered against handoff.

Now. All of that stays, word for word, and "a log and a head that agree"
is added beside "a document, binding, and checkpoint". Three things are
added:

- **Durable actions join the list.** The standard gives no authority for
  an action whose effect outlasts the check, and names installing a
  durable binding (§10.1). The new text puts such actions under the same
  witness-and-consume rule. This tightens the core text. It is what the
  standard says, and the old list did not name it.
- **A group head is not that witness.** `witness-v1` is one operator. Its
  head binds an XID, a sequence, an entry hash, a time, and a nonce. It
  binds no action, and no consume record exists. So the group profile
  authorizes none of the listed actions. Read against the old text alone,
  `witness-v1` could be taken for a `witness-set` of one. The new text
  closes that reading.
- **Grant use is carved out.** A holder acts in its own name, and a
  relying party honors a live grant against a head no older than the
  grant's `head_age` (§11). The new text says this is not new authority
  and that the consume and ordering rules do not apply to it.

The carve-out is a real change in what core promises, and it is the one
to read most closely. The living scenario "Handoff beats an outstanding
action" refuses a first use after a handoff "even if the read is inside
its maximum age". A grant is honored in exactly that case. A policy
change that voids a grant, or a revocation, can settle, and a relying
party that has not seen it honors the grant until its head is older than
`head_age`. The scenario stays as written for the listed actions. It does
not cover grant use.

Limits the new text states, taken from §10.1 and §10.2:

- The bound in real time is `head_age` plus 60 seconds.
- It holds only while the witness is honest about what is current, the
  witness's clock is right, and the relying party's clock is within 60
  seconds of real time.
- When one of the three fails there is no bound. A slow relying-party
  clock reads an old head as fresh. A witness can hide a revocation on
  first contact.
- The ordered consume record for a durable binding is open.
- Secret release under a governed group is open.

## ADR-013

The exact proposed text is in `adr-013-amendment.md`. It adds one pointer
sentence to decision 1 and one dated block after "Consequences". It
removes nothing.

ADR-013 decision 1 does not itself mention an inception key. It says the
guild XID is not the keyspace genesis id and that "binding and
identity-control evidence connect them canonically". The key-derived XID
and the signed binding proof are in the accepted design that ADR-013's
Status paragraph records by reference. The amendment therefore keeps the
decision and replaces the construction. That matches the standard's own
wording in §16.1: "The core decision that a guild XID is a stable identity
distinct from a keyspace lineage is kept."

Decision 4 is about secret release and needs no change for that. The
amendment adds that a grant is a separate and weaker thing. The second
"Consequences" bullet assumes a binding and gets a reading for group v1.

## The standard's reading of each core requirement, checked

Each row of the §16 map was read against the living requirement text.
"Holds" means the map's verdict is right as far as the text goes.

| Core requirement | Map says | Checked |
|---|---|---|
| Explicit selectable governance | Implemented | Holds, if "a governance-capable keyspace" is read as the group. See F1. |
| Exact transition authorization | Implemented | Holds except for "keyspace", which a group signature cannot bind because there is none. See F1. The protocol domain is bound by the `kind` inside the signed content, not by a label on the member signature. |
| Full governance handoff | Implemented for roster and policy | Generous. See F2. |
| Optional predeclared recovery | Restricted | Holds. |
| Conflict and settlement semantics | Implemented | Holds. The standard's freeze is permanent, which the core text allows. |
| Stable collective XID | Core amendment | Holds. The map does not say that a freeze or a stranded root ends the XID. Stated in the amended text. |
| Governed collective action and identity control | Restricted to delegation | Holds. See F5 on handoff treatment of grants. |
| Registry authority is independent of discovery | No Registry | Holds. |
| Version cut rejects legacy administering | Deferred | Holds. Stays open. |
| Collective control evidence | Core amendment | Holds. |
| Handoff phases are independently abortable | Restricted, core amendment | Holds, with the abort limit missing from the row. See F3. |
| Finality gates secret release | Settlement half implemented | Holds. |
| Adapter evidence is one transition | Implemented | Holds. Maxima are fixed by the mechanism version (§5.4), not stated in the founding policy. The core text says "the descriptor's stated maximum". Read as the mechanism's, this is met. |
| Freshness witness for new authority | Restricted, core amendment | Holds, and it is a larger change than "outside new authority" suggests. See F4. |
| Pre-activation effects are not current | Nothing is staged | Holds. |
| Migration finality is the outgoing descriptor | Outgoing witness settles | Holds. |

## Findings

**F1. The contract's subject is a keyspace, and the standard's is not.**
The living spec opens with "These requirements apply to an explicitly
versioned governance-capable keyspace protocol." "Explicit selectable
governance" begins "A governance-capable keyspace SHALL declare". "Exact
transition authorization" requires approvals to bind "keyspace" along
with the guild XID. "Version cut rejects legacy administering" says a
governance-capable keyspace is recognized by a genesis governance profile.
The standard says a group is not a keyspace and binds none. The §16 map
marks the first two "Implemented" without saying that this depends on
reading "keyspace" as "group". After the four amendments, a core
component that relies on the standard still cannot satisfy "Approvals
SHALL bind … keyspace" as written.

This is the one place where the map misses text the standard contradicts.

**Proposed by the author, awaiting the user's word (D1).** The delta now
carries one added requirement, "The governed actor may be a group", under
`## ADDED Requirements`. It was added on the coordinator's instruction so
that the reviewer reads the whole contract in one pass. If the user says
no, the requirement and the replacement opening paragraph below come out,
and the subject problem goes to a follow-up change.

The draft that stood here said the unamended requirements "apply to the
group's log and policy". That sentence was reread against each of the
twelve. It is wrong for one, not enough for three, and it does nothing for
one. The added requirement is written from this table.

| Unamended requirement | Read with the group as subject | What the added requirement says |
|---|---|---|
| Explicit selectable governance | Works. The founding policy declares the mechanisms, and `release` is declared as `none`. | "Subject": genesis and bootstrap mean the founding entry. |
| Exact transition authorization | Not enough. "Keyspace" has no referent, and a founding entry does not carry its own XID. | "Keyspace in an approval": met by the group XID while no keyspace is bound. Founding binds the XID by derivation. The policy is bound through the parent. A later bound keyspace is bound again. |
| Full governance handoff | The subject is already the guild. The subject fix does nothing for it. See F2. | Nothing. Not resolved here. |
| Optional predeclared recovery | Works as written. The subject is the guild. | Nothing needed. The exit key is named under "Mechanism classes". |
| Conflict and settlement semantics | Works as written. | Nothing needed. |
| Governed collective action and identity control | Works, with most of it not triggered: no signing or identity mechanism is declared. "Membership" is ambiguous once a group and a keyspace each have a roster. | "What a group does not have" and "Membership". |
| Registry authority is independent of discovery | The Registry clauses are not triggered. The discovery and single-operator clauses apply. | "Discovery": the anchors are the XID and the witness key, and the deployment says the ordering authority is one operator. |
| Version cut rejects legacy administering | Wrong. Its subject is a keyspace log and its v1 rules. Read for a group it would say a group is recognized by a keyspace genesis profile, and it would put fade, nest, and epoch rules on a group log. | "Version cut": keeps its own subject. Founding a group cuts no keyspace over. |
| Finality gates secret release | Not enough. It names the classes `local-quorum`, `registry-head`, and `witness-set`. The standard's mechanisms are `quorum-v1` and `witness-v1`. Its release half is never triggered. | "Mechanism classes" maps the two. "What a group does not have" says not triggered is not met. |
| Adapter evidence is one transition | Not enough. "A profile that states no maximum … SHALL be rejected at genesis." A founding policy states none. The limits are fixed by the mechanism version (§5.4). Read strictly, every v1 group would be rejected at founding. | "Limits and compatible sets": naming the mechanism counts as stating its maximum and its compatible set. |
| Pre-activation effects are not current | Works once "the last activated document and checkpoint" has a meaning for a group. | "Subject": it means the state at the last settled entry. |
| Migration finality is the outgoing descriptor | Works once "settlement descriptor" has a meaning. The labeled-mix clause is not triggered, because no incoming readiness evidence exists. | "Subject" defines the descriptor. "Mechanism classes" places the exit key as the exceptional recovery. |

Three readings in the added requirement go past a plain change of subject.
The reviewer should rule on each.

- `witness-v1` is read as the `witness-set` class with one member, for
  settlement only. The standard does not say this in those words. Its map
  says "Conflict and settlement semantics" is "Implemented by
  `witness-v1`". The reading puts `witness-v1` under more of the contract,
  not less, and the amended "Freshness witness" requirement already
  refuses its head as a freshness witness.
- Naming a mechanism version counts as stating its maximum. Without this
  reading "Adapter evidence is one transition" rejects every v1 group at
  founding.
- A clause that a group never triggers is "not triggered", and is not
  "met". This keeps a vacuous requirement from being cited as permission.

Where the subject fix does not work cleanly:

- **Full governance handoff.** Its subject was never the keyspace, so the
  fix does not reach it. F2 stands, and so does the exit-key point added
  to F2 below. The added requirement is silent on both by design.
- **Version cut rejects legacy administering.** It cannot be made true for
  a group by reading its subject as the group. The added requirement
  excludes it. How a keyspace comes under a group stays open.
- **Adapter evidence is one transition** and **Finality gates secret
  release.** Each is true for a group only with one of the readings above.
  If the reviewer rejects a reading, that requirement needs its own
  amendment.

### Replacement for the living spec's opening paragraph

Part of the same proposal, awaiting D1. Fold applies requirement blocks
and does not touch the text above the first requirement. The folder
replaces everything from the title down to the line before "### Requirement:
Explicit selectable governance" with this text, and fills in `<fold date>`:

```markdown
# keyspace-governance

Living truth for pluggable governance of a collective. Folded from
`add-pluggable-keyspace-governance` (2026-09-24) and
`align-governance-with-group-v1` (<fold date>). ADR-013 records the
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
```

The capability keeps its name, `keyspace-governance`. Renaming it is not
proposed.

**F2. "Full governance handoff" asks for incoming-control evidence, and a
policy entry carries none.** The requirement says a replacement policy is
authorized "with required incoming-control evidence", and the accepted
design says "incoming authority demonstrates usable control". Under the
standard, keys prove possession when they are added (§8.5). A
`group.policy` entry that hands the root to another role asks nothing of
that role's holders at the time, and a new witness key or exit key never
signs. The map says "Implemented for roster and policy". It is
implemented with a restriction. The amended "Handoff phases" text states
the restriction. "Full governance handoff" itself is not amended here.
See D4.

A second point for the same ruling, found while rereading the twelve. The
requirement ends "Retained full private keys SHALL be retired through
verifiable key rotation where exclusive control changes." The map answers
"No group key exists, so no key is retired." The exit key is a whole
private key held by the owners (§9.4). When the owners change, the
standard does not require a new exit key. It says a person who has left
and still holds it "can settle only a witness replacement that the
`policy` rule approved". That is a narrow power, and with F6 it includes
a freeze. Whether the exit key is a "retained full private key" in the
sense of this requirement is for the reviewer. If it is, the standard
does not meet the sentence, and reading the subject as the group does not
help.

**F3. No abort.** Covered under "Handoff phases" above. The standard's map
omits that expiry does not bind a dishonest witness, though §9.1 says it.

**F4. The freshness carve-out contradicts a living scenario for grant
use.** Covered under "Freshness witness" above. The user decided R1 in
the protocol steer. The same decision now lands in core's contract.

**F5. Grants survive a handoff made by roster entries.** The accepted
design said a delegation "dies at handoff unless the incoming policy
restates it". The living requirement only asks for explicit "handoff
treatment", and the standard has one: a policy change voids grants unless
it lists them in `keep`, and a roster change voids none (§6, §11). New
owners who arrive by roster entries inherit standing grants. The log
holds only each grant's digest, so they may not know what a grant covers.
They can revoke by digest or void all with a policy entry. No core text
is contradicted. It is a difference from the accepted design that a
reader should know.

**F6. A replaced witness or exit key keeps a power over old sequences.**
This is my reading of §9 with §13 and is not stated in §9.2. The
admissible key for an entry is the witness key of the policy before that
entry, and a rival is checked "against the state at that sequence's
predecessor". So a key that was admissible at an old sequence can still
sign a receipt for an approved sibling that was never settled there. A
verifier that sees it reports a conflict at that old sequence and freezes
there. §9.2 says a retired witness "keeps one power", the stale head. If
this reading is right, it keeps a second. It matches core "Conflict and
settlement semantics", which freezes on two records, so no core
requirement is contradicted. It is reported for the protocol's attention.
The amended scenario "Late receipt on an abandoned sibling" is written to
be true under either reading.

## Other living specs and code

- `openspec/specs/guild-keyspaces/spec.md`. No requirement is
  contradicted. Its header says "product word **guild**, protocol word
  **keyspace**". After group v1 the product word also names a group. That
  is header prose, not a requirement. Not amended here. The ADR-013
  amendment records the vocabulary. "It SHALL NOT invent … a `guild.*`
  kind" is not breached: the `group.*` kinds are defined by
  identikey-protocol, on a separate log, and a keyspace replica still
  refuses any kind outside the seven.
- `openspec/specs/pq-state-chain/spec.md`, "State record commits the XID
  and its control key": "The XID SHALL remain SHA-256 of the inception
  public key's CBOR." Also "A new identity may use a post-quantum
  inception key". Both assume an inception key. A group XID has none, so
  that capability cannot describe a group XID as written. It is a
  different commitment (ADR-001, a person's XID), not this one restated.
  Not amended.
- `openspec/specs/xid-resolution/spec.md`. The well-known resolver serves
  stored XID documents. A group XID has no stored document, so by that
  spec the route answers 404 for it (read from the spec, not run). Nothing
  is contradicted. Projection is open.
- `docs/ARCHITECTURE.md` ADR-001 says an XID is derived from an inception
  key. That stays true for a person's XID. ADR-012's title says guilds are
  keyspaces. Both are addressed by the vocabulary paragraph of the
  ADR-013 amendment, and neither ADR is amended.
- `crates/identikey-keys/src/forgejo_binding.rs` is the experimental
  `forgejo-ci-owner-v1` verifier. Its `Binding` carries `keyspace_id` and
  `guild_xid` together and takes the current authority as a trusted input.
  No living requirement covers it. It follows the old construction and is
  reworked after the protocol reissues that profile as a grant scope.
  Not touched here.
- No other living spec mentions a guild or collective XID, a binding
  proof, or a freshness witness. Checked by search across
  `openspec/specs/`.

## Open, and named as open in the amended text

| Open item | Named in |
|---|---|
| The version cut for bringing a keyspace v1 log under a group | "Stable collective XID" |
| Secret release under a governed group | "Handoff phases", "Freshness witness" |
| The anchor: store, trust rule, bytes | "Collective control evidence" |
| The ordered consume record for a durable binding | "Freshness witness" |
| Whether an XID document can be projected for an XID with no inception key (protocol spike H2, not run) | "Collective control evidence" |

This change rests on none of them. It lists no unverified hypothesis of
its own.

## Decisions for the user

**D1. The subject of the twelve requirements this change leaves alone.**
Add one requirement that says how they read for a group, reword each
requirement that says "keyspace", or leave it for a follow-up change?
Recommended: add the one requirement, and replace the spec's opening
paragraph at fold. Without it the living spec contradicts itself after
fold. Status: carried out as the author's proposal on 2026-11-28, on the
coordinator's instruction. The requirement is in the delta and the
paragraph is under F1. The user has not confirmed it. Three readings in
it go past a change of subject and are listed under F1.

**D2. Grant use after a handoff.** Core's contract will say a grant can be
honored after the revocation or policy change that ends it, for up to
`head_age` plus 60 seconds under three assumptions, and with no bound
when one fails. Accept? Recommended: accept. It is R1 and R6 from the
protocol steer, stated with their limits.

**D3. No abort.** Core's contract will say the group profile has no abort
and that expiry binds only an honest witness. Accept, or send the
standard back for an abort entry? Recommended: accept for v1. Settling
any other entry at that sequence already makes an honest witness refuse
the abandoned one, and no abort entry would bind a dishonest witness
either.

**D4. Incoming-control evidence.** Leave "Full governance handoff"
unamended and rely on the limit stated in "Handoff phases", or amend it
too? Recommended: leave it, and ask the reader to confirm that "required
incoming-control evidence" can mean what the profile requires. If the
reader says no, it becomes a fifth amended requirement.

**D5. Durable actions in the freshness list.** The amended text adds "any
action whose effect outlasts the check" to the actions that need an
action-bound witness and a consume record. Keep? Recommended: keep. The
standard says it (§10.1), and installing a Forgejo owner binding is the
first durable action that waits on it (§16, Forgejo paragraph).

**D6. Form of the ADR amendment.** One dated block and a pointer on
decision 1, or a new ADR-014? Recommended: the block. The decision
stands and the construction changes, which is how ADR-001 and ADR-009
were amended.
