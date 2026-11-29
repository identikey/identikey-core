# Design: align the governance contract with identikey-group-v1

## Status and boundaries

Proposed contract text. Nothing here is living until the user has read it,
an architecture reader has accepted it, and it is folded.

The source is identikey-protocol `docs/standards/identikey-group-v1.md`.
This change was first written against protocol commit `086a0e0`
(2026-11-27). The standard was then amended on 2026-11-28 at `f2e361f`,
and again at `b3f8892`, `12dbfef`, `eaff0e7`, `657c5ae`, and `1dec1d3`.
Section numbers and quotations below are of the standard as it stands at
`1dec1d3`, the revision this change adopts. Its §16 maps each
of the sixteen requirements in
`openspec/specs/keyspace-governance/spec.md` to what the standard does,
and names four that need a core amendment. This change amends those four
and proposes the matching amendment to ADR-013. It also adds one
requirement, "The governed actor may be a group", and amends a fifth,
"Full governance handoff". Both are the author's proposals, for decisions
D1 and D4. The user has confirmed neither. It changes no wire, no code,
and no other living spec.

The architecture review of 2026-11-28 (`reviews/2026-11-28-advise.md`,
reader `astra-arch-review`) sent this change back with two required
changes. G1: "Full governance handoff" cannot stand unamended. G2: a
`policy` rule that cannot be met is not a freeze. Both are carried out
below. The second review (`reviews/2026-11-28-advise-2.md`, same reader)
resolved G2, partly resolved G1, and sent back one item. H1: authority
belongs to a credential, not to the person who holds it. That is carried
out too. The third review (`reviews/2026-11-28-advise-3.md`, same reader)
resolved H1 and sent back two items, both from the standard gaining §14.1
"Order for a bundle" after this text was written. M1: findings come
before rollback. M2: a conflict is two settled entries in one bundle,
verified in one call. Both are carried out, and a fresh advise is owed.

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

- Two things limit what a group can do under its XID, and the text keeps
  them apart (G2). A verified conflict is a permanent freeze: nothing new
  is authorized and no grant is live (§9.3). A `policy` rule that can no
  longer be met is not a freeze. The root cannot be recovered, because
  nothing bypasses a rule. The last state, standing grants, heads, and
  every rule that can still be met carry on under the same XID (§8.7).
  The first draft of this change said such a group "cannot be governed
  again under that XID". That went past §8.7 and is removed.
- The text adds no verifier rule for a stranded root. A verifier cannot
  see a lost key, and it rejects nothing the standard accepts.
- In either case the members may found a new group, which is a new XID.
  The contract asserts no continuity between the two.
- No keyspace is treated as controlled by a group, and a matching roster
  is not a binding.
- How a keyspace v1 log comes under a group, and its version cut, is open.

## Full governance handoff

Amended on the reviewer's recommendation (G1). It is the author's
proposal for decision D4, and the user has not confirmed it.

Before. A replacement policy is authorized by the outgoing policy "with
required incoming-control evidence". After activation, outgoing founder
powers end. "Retained full private keys SHALL be retired through
verifiable key rotation where exclusive control changes."

Now. That paragraph and both scenarios stay whole, and they are still the
rule for every other profile. For the group profile the requirement is
narrowed in three ways.

- **The promise.** A group handoff is not reported as an exclusive
  transfer of all governance powers. Removing the outgoing roster holders
  is reported as a transfer of present roster authorization and no more.
  No profile that gives exclusive control is defined.
- **Incoming evidence.** It is what the phase requirement lists: added
  keys sign, and a member who gains a role in a roster entry signs (§8.5).
  A key proved possession when it was added, which is not proof that its
  holder can act when a later policy entry gives its role a power. A new
  witness key or exit key signs nothing. The reviewer accepted that
  "required" can mean what the profile requires, so this half is stated
  and not strengthened.
- **Three powers.** Present roster authorization moves when the removing
  entry settles. Current exit settlement authority does not move with the
  roster: the exit key is a whole private key, the standard does not
  require a new one when owners change, and the key the current policy
  names settles a witness-only replacement that the current `policy` rule
  approved, whoever holds it (§9.4). Historical receipt authority never
  moves. Replacing a key ends its use going forward and leaves its power
  over the sequences where it was valid (§8.7, §9.2).
- **Keys, not people (H1).** Each of the three is stated of a key. The
  exit key supplies no approval, and possession of it alone confers no
  approval authority. Holding it takes nothing from a member key: a
  current owner who holds member key M and exit key X under
  `policy: 1 of owner` approves a witness-only replacement with M and
  settles it with X. A removed member key is no approval on a later
  entry and is still one at the sequences where it was on the roster.
  The text adds no rule that disqualifies a person for holding an exit
  key. An earlier draft said the exit holder "cannot approve anything"
  and that a former owner or a dropped founder "can approve nothing".
  Those were statements about people and were wrong.

"Retired through verifiable key rotation" is given its group meaning: a
member key is retired from approving later entries, and a witness key or
exit key from settling later entries. The scenario "Founder becomes an
ordinary member" is kept as written, and the text says it holds under the
group profile for present roster authorization only. The new scenario
"Founder who governed alone, under the group profile" shows why: a sole
founder's founding member key can still approve a witness-only
replacement on top of the founding entry, and the founding exit key can
still settle it.

One sentence in the amended text was first written as my own reading of
§9.4: an old exit key, with the keys that met the `policy` rule of that
state, "needs no witness" to settle a witness-only replacement there. The
standard now says it. §9.2, "A's and B's old keys with X": "They need no
witness." The replacement "names a witness of their choosing, and that
witness settles the rest of another chain, which is the fork". §9.4 says
the same of a person who has left and still holds the exit key. The
second review confirmed the sentence and said to retain it.

An old exit key is admissible only at a sequence whose predecessor state
names it. That is not every sequence before the entry that replaced it:
an exit key first named at sequence 7 and replaced at 12 is admissible
for a witness-only replacement at 8 to 12, and not at 1 to 7. The
requirement text and the scenario "Exit key replaced" say so.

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
governance epoch" becomes the standard's stored record: the highest head,
the tip, a verified conflict (§9.3), and an established unreadable entry
(§15). The verifier authorizes nothing new under either finding.

The order is the standard's §14.1, and the text states it (M1). A bundle's
findings are verified and merged into the record first. A finding, stored
or new, is the verdict, and then neither the tip nor the head is checked
or changed. Only with no finding may a bundle be refused for the tip or
the head. The tip test is the standard's: the bundle has the tip entry at
the tip's sequence, in its chain or as the settled rival that extends the
chain. The draft before this one said a verifier "SHALL refuse a log that
does not extend them", with no condition. Under that sentence a verifier
with a tip at 10 would refuse a bundle ending at 5 that carries two
settled entries at 5, throw the conflict away, and go on authorizing.

Four more sentences were made exact in the same pass, beyond the places
the review named. "Current for a new action" and the grant conditions now
exclude a chain that a settled rival extends (§10, §13). A relying party
refuses a grant once it has verified a log without it, with or without a
head, because the tip moves either way (§10.1). And a head signed by the
wrong key rejects the bundle, where the earlier text said the head was
refused (§10).

A conflict is defined here once and used everywhere else (M2): two
settled entries with one parent, both carried in one bundle and both
verified in one call. The stored tip is a hash and is never one of the
two. A verifier shown the two records only in separate bundles does not
freeze. It keeps to the chain of its tip and refuses the other (§9.3).

The group profile has no group signing key and no group document. The
five powers are therefore available to nobody. The new text refuses a
member's, a holder's, the witness's, or the exit key's signature as the
group's.

Limits the new text states:

- Currentness rests on the witness. A witness, or a witness the group has
  replaced, can sign a fresh head over an old prefix (§9.1, §9.2). A
  verifier on first contact, or restored from an old record, accepts it.
  The text forbids the contract from claiming otherwise.
- Keys that were valid at a past sequence keep their power there, and the
  text points at "Full governance handoff" for it.
- A witness key or an exit key "by itself" cannot author an entry or make
  one effective without its approvals. The words "by itself" follow §9.1,
  which says this is a statement about a witness key alone.
- The verifier keeps the tip of the longest chain it has verified beside
  its highest head (§10, §14). The standard added the tip at `f2e361f`.
  The sentence was added with H1 and rewritten for M1.
- A group does not freeze for a verifier that never gets both entries in
  one bundle. That is less than the inherited conflict requirements say
  for other profiles, where two records freeze in either order. The
  added requirement says so under "Conflict".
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
  settle an expired entry while its sequence is open. Once another entry
  has settled there the two are a conflict, for a verifier that is given
  both in one bundle (§9.1 "Backdate" and "Freeze", §9.3, §9.4). The new text forbids the contract from saying an
  approved, unsettled entry is dead.
- **Several entries are several handoffs.** Replacing owners can take a
  roster entry that adds and a later one that drops. Each is effective
  when it settles. The new text forbids reporting a transfer of present
  roster authorization until the entry that removes the outgoing holders
  has settled, and says that is all such an entry moves. An earlier draft
  said "exclusive control" here. Under the group profile no handoff is
  reported as exclusive (G1).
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
| Full governance handoff | Implemented for roster and policy, for the entries after the handoff. The outgoing keys keep their power over the sequences before it (§9.2). | The row read "Implemented for roster and policy" at `086a0e0` and was widened at `f2e361f`. It still says "No group key exists, so no key is retired", which does not answer for the exit key. Amended as a fifth requirement. See F2 and F6. |
| Optional predeclared recovery | Restricted | Holds. |
| Conflict and settlement semantics | Implemented | Holds, with one group reading. The standard's freeze is permanent, which the core text allows. A group conflict is two settled entries in one bundle, verified in one call (§9.3, §14.1). Shown in separate bundles they do not freeze. The core text says two records freeze, so the added requirement gives the group reading. |
| Stable collective XID | Core amendment | Holds. The amended text keeps a permanent freeze (§9.3) apart from a root that cannot be recovered (§8.7). |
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
twelve requirements outside the standard's four. One of the twelve,
"Full governance handoff", has since been amended in its own right (G1). It is wrong for one, not enough for four, and it does nothing for
one. The fourth, "Conflict and settlement semantics", was found at the
third review. The added requirement is written from this table.

| Unamended requirement | Read with the group as subject | What the added requirement says |
|---|---|---|
| Explicit selectable governance | Works. The founding policy declares the mechanisms, and `release` is declared as `none`. | "Subject": genesis and bootstrap mean the founding entry. |
| Exact transition authorization | Not enough. "Keyspace" has no referent, and a founding entry does not carry its own XID. | "Keyspace in an approval": met by the group XID while no keyspace is bound. Founding binds the XID by derivation. The policy is bound through the parent. A later bound keyspace is bound again. |
| Full governance handoff | The subject is already the guild. The subject fix does nothing for it. See F2. | Nothing. It is amended as its own requirement (G1), so eleven requirements are left unamended. |
| Optional predeclared recovery | Works as written. The subject is the guild. | Nothing needed. The exit key is named under "Mechanism classes". |
| Conflict and settlement semantics | Not enough (found at the third review, M2). "With two settlement records, governance SHALL freeze" is true for a group only when both settled entries are in one bundle. | "Conflict": the two records are two settled entries with one parent in one bundle and one call. The tip is never one of them. Separate bundles do not freeze. |
| Governed collective action and identity control | Works, with most of it not triggered: no signing or identity mechanism is declared. "Membership" is ambiguous once a group and a keyspace each have a roster. | "What a group does not have" and "Membership". |
| Registry authority is independent of discovery | The Registry clauses are not triggered. The discovery and single-operator clauses apply. | "Discovery": the anchors are the XID and the witness key, and the deployment says the ordering authority is one operator. |
| Version cut rejects legacy administering | Wrong. Its subject is a keyspace log and its v1 rules. Read for a group it would say a group is recognized by a keyspace genesis profile, and it would put fade, nest, and epoch rules on a group log. | "Version cut": keeps its own subject. Founding a group cuts no keyspace over. |
| Finality gates secret release | Not enough. It names the classes `local-quorum`, `registry-head`, and `witness-set`. The standard's mechanisms are `quorum-v1` and `witness-v1`. Its release half is never triggered. Its scenario "Settlement equivocates" freezes when a replica sees two records "in either order", which for a group is true only inside one bundle. | "Mechanism classes" maps the two. "What a group does not have" says not triggered is not met. "Conflict" gives the one-bundle reading. |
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
  fix does not reach it. The reviewer ruled that it cannot stand
  unamended (G1). It is now a fifth modified requirement, and the added
  requirement stays silent on it.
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

**F2. "Full governance handoff" does not hold for a group as an unqualified
whole.** Settled by the review as G1, and amended.

Two points. First, the requirement says a replacement policy is
authorized "with required incoming-control evidence", and the accepted
design says "incoming authority demonstrates usable control". Under the
standard, keys prove possession when they are added (§8.5). A
`group.policy` entry that hands the root to another role asks nothing of
that role's holders at the time, and a new witness key or exit key never
signs. The reviewer accepted that "required" can mean what the profile
requires. The amended text states the limit.

Second, the requirement ends "Retained full private keys SHALL be retired
through verifiable key rotation where exclusive control changes." The map
answers "No group key exists, so no key is retired." The exit key is a
whole private key held by the owners (§9.4). When the owners change, the
standard does not require a new exit key. The reviewer ruled that the
exit key is a full private key with an operative settlement power, that
"no group key exists" does not discharge the sentence, and that a note
elsewhere is not enough. The amended requirement narrows the group
handoff promise and separates three powers. See "Full governance handoff"
above.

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

**F6. Replacing a key ends its use going forward, not its power over the
sequences where it was valid.** Found while writing this change,
confirmed by both reviews and by a separate code review of the protocol's
verifier, and now stated by the standard itself. The standard was amended
for it at `f2e361f`: §8.7 ("Re-keying takes a key out of the group's
future. It does not take it out of the group's past."), §9.1, §9.2, now
titled "Replaced keys", §9.3, §9.4, and the "Full governance handoff" row
of §16. The earlier §9.2 said a retired witness kept one power. That
sentence is gone.

What §9.2 now says, in brief. A receipt is checked under the witness key
of the policy before its entry, and a rule against the roster before its
entry. Both go by sequence, and neither asks when a signature was made.
So, for the sequences where each was good:

- **A replaced witness key alone** can sign a head over an old state and
  a receipt on an approved entry that was left unsettled. It cannot make
  an approval.
- **Old member keys alone** can approve a new entry at an old sequence.
  They settle nothing.
- **Old member keys that met the rule, with the witness key of that
  sequence,** can freeze (a second settled entry, for a verifier that is
  given it beside the group's own entry in one bundle), stop (an
  established entry no v1 verifier reads, which needs the `policy` rule), or fork
  (a policy entry that names a witness of their own, then another chain
  with a fresh head, accepted by a verifier on first contact or one that
  has verified nothing past that sequence).
- **Old member keys that met the `policy` rule, with the exit key of
  that sequence,** need no witness. They approve a witness-only
  replacement and settle it with an exit receipt. Beside the group's own
  entry at that sequence, in one bundle, it is the freeze. It also names a witness of
  their choosing, which settles the rest of another chain, and that is
  the fork. It is not the stop: an exit receipt does not establish an
  unreadable entry (§15).

An exit key is admissible only at a sequence whose predecessor state
names it. Expiry limits none of this, because the `exp` of such an entry
and the time on its receipt are whatever the signers write.

What limits it, from §9.2: an honest witness never signs a second receipt
at a sequence, a past quorum's keys alone settle nothing, and a verifier
that has verified the real log past the fork point refuses the fork. It
does not refuse the freeze or the stop. A second settlement record or an
established unreadable entry counts at any sequence, and it is merged
into the record before the tip is checked, so the tip cannot refuse the
bundle that shows it (§14.1).

What a freeze needs, from §9.3 and §14.1: both settled entries in one
bundle, verified in one call. The bundle that stores the conflict carries,
as a rival, the other chain's entry at the sequence where the two part. A
verifier that already stored the group's tip and is given the second
entry only in a bundle of its own refuses that bundle for the tip, stores
no conflict, and keeps to the group's chain. The tip is a hash, and a
hash cannot be checked for a parent or a receipt. So the holders of old
keys freeze a verifier only by getting both entries to it together, and
the fork reaches only a verifier that has verified nothing past the point
where the chains part.

No core requirement is contradicted for other profiles. For a group,
"Conflict and settlement semantics" and "Finality gates secret release"
are read through the "Conflict" bullet of the added requirement. The
consequence for core is also in what a
handoff may be called. "Full governance handoff" names this historical
receipt authority, states it of keys, and says no rotation erases it.
"Collective control evidence" points at it. The scenario "Late receipt on
an abandoned sibling" in "Handoff phases" stays, as the narrow case.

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

**D1. The subject of the requirements outside the standard's four.**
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

**D4. "Full governance handoff".** Leave it unamended and rely on the
limit stated in "Handoff phases", or amend it too? The first draft
recommended leaving it and asking the reader. The reader ruled that it
cannot stand unamended and recommended amending it (G1). Recommended now:
amend, narrowing the group handoff to a transfer of present roster
authorization. The alternative the reader named is to specify a stronger
profile before any exclusive transfer is claimed. Status: carried out as
the author's proposal on 2026-11-28, on the reader's recommendation and
the coordinator's instruction. The requirement is in the delta as a fifth
MODIFIED block. The user has not confirmed it.

**D5. Durable actions in the freshness list.** The amended text adds "any
action whose effect outlasts the check" to the actions that need an
action-bound witness and a consume record. Keep? Recommended: keep. The
standard says it (§10.1), and installing a Forgejo owner binding is the
first durable action that waits on it (§16, Forgejo paragraph).

**D6. Form of the ADR amendment.** One dated block and a pointer on
decision 1, or a new ADR-014? Recommended: the block. The decision
stands and the construction changes, which is how ADR-001 and ADR-009
were amended.
