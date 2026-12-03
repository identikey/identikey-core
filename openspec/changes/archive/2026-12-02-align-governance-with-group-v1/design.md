# Design: align the governance contract with identikey-group-v1

## Status and boundaries

Proposed contract text. Nothing here is living until the user has read it,
an architecture reader has accepted it, and it is folded.

The source is identikey-protocol `docs/standards/identikey-group-v1.md`.
This change was first written against protocol commit `086a0e0`
(2026-11-27). The standard was then amended on 2026-11-28 at `f2e361f`,
and again at `b3f8892`, `12dbfef`, `eaff0e7`, `657c5ae`, and `1dec1d3`.
It was amended once more on 2026-11-29 at `9a82bc3`, for key retirement
(§9.2) and the roles limit (§5.4), and its wording was tightened the
same day at `f069aac`. That second commit changes no rule. It defines
"has verified" by the stored tip, names the extending-rival exception to
"refused for the tip", says which approvals can be live, makes the §9.2
example concrete, restores "they need no witness" and the sentence that
an exit receipt does not establish an unreadable entry, and says in the
§16 row that a roster handoff does not replace the exit key. Each point
came from this change's revision or from the verifier's. A third commit,
`0e3e662`, is wording again, from the independent checker: the second
check reads the chain of the bundle in hand, so a verifier with no record
that is given the whole log also ignores an old key's rival; an unreadable
entry is never a settled entry of the chain; several rivals may extend a
chain. A fourth, `1d94d23` with wording at `9ffc89e` and `9259729`,
came from the review of the standard itself, and it does change a rule:
the second check gains a third part, so that a replaced key can no longer
supply a rival's proposer signature or a consent, and the summaries of
§9 and §9.4 are made conditional on evidence that counts. A fifth,
`8865878` with wording at `2f89c00`, came from the second review of the
standard and adds a fourth part: a key the chain added and then replaced
can no longer sign, as an added key, a rival that others approved.
Section numbers and quotations below are of the standard as it stands at
`2f89c00`, the revision this change adopts, except where a passage says it records an earlier revision. Its
§16 maps each of the sixteen requirements in
`openspec/specs/keyspace-governance/spec.md` to what the standard does,
and names four that need a core amendment. This change amends those four
and proposes the matching amendment to ADR-013. It also adds one
requirement, "The governed actor may be a group", and amends a fifth,
"Full governance handoff". Both began as the author's proposals, for
decisions D1 and D4. `steer.md` records where each stands. It changes no
wire, no code, and no other living spec.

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
verified in one call. Both were carried out, and the fourth review
(`reviews/2026-11-28-advise-4.md`, same reader) accepted the change at
core `fd6c750`, against the standard at `1dec1d3`.

**Revised 2026-11-29, for key retirement.** That accept does not cover
the text as it now stands. The user did not accept that a replaced key
keeps its power over the sequences where it was valid, and decided on
2026-11-29 that the standard gets a key-retirement rule ("yeah write the
retirement rule", identikey-protocol
`openspec/changes/add-group-verifier/steer.md`, ruling R1 in that
change's `design.md`). The standard has it at `9a82bc3`. Three things
changed in this change's text because of it:

- A replaced member key, witness key, or exit key is retired for each
  verifier once that verifier has verified the entry that replaces it.
  A verifier on first contact, or behind the replacement, is still
  exposed. "Full governance handoff" says so, where it said that no
  rotation erases historical receipt authority.
- M1 is reversed for new findings. A bundle shows a conflict or an
  unsupported finding only when its chain has the verifier's stored tip.
  A finding already stored still governs first. "Collective control
  evidence" states the new order.
- M2 stands and gains two conditions. A conflict is still two settled
  entries with one parent in one bundle, verified in one call. The
  bundle's chain must also have the stored tip, and a rival that is
  retired evidence does not count.

The record of G1, G2, H1, M1, and M2 above is left as it was written.
F6 below has the detail. The revised text was accepted on 2026-11-29
(`reviews/2026-11-29-advise-8.md`) and the user activated the change on
2026-12-02.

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

Amended on the reviewer's recommendation (G1), as the author's proposal
for decision D4. Revised on 2026-11-29 for the standard's key-retirement
rule, which the user decided. The user has not separately read the
revised text (`steer.md`).

Before. A replacement policy is authorized by the outgoing policy "with
required incoming-control evidence". After activation, outgoing founder
powers end. "Retained full private keys SHALL be retired through
verifiable key rotation where exclusive control changes."

Now. That paragraph and both scenarios stay whole, and they are still the
rule for every other profile. For the group profile the requirement is
narrowed in three ways.

- **The promise.** A group handoff is not reported as an exclusive
  transfer of all governance powers. Removing the outgoing roster holders
  is reported as a transfer of present roster authorization, with the
  removed keys retired for each verifier that has verified the removal,
  and no more. No profile that gives exclusive control is defined.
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
  approved, whoever holds it (§9.4). Historical receipt authority moves
  for one verifier at a time. Replacing a key ends its use on later
  entries at once. The key can still sign something that checks against
  the sequences where it was good, and that is worth nothing to a
  verifier that has verified the replacement and still counts for one
  that has not (§8.7, §9.2). Before 2026-11-29 this bullet said the
  authority never moved.
- **Keys, not people (H1).** Each of the three is stated of a key. The
  exit key supplies no approval, and possession of it alone confers no
  approval authority. Holding it takes nothing from a member key: a
  current owner who holds member key M and exit key X under
  `policy: 1 of owner` approves a witness-only replacement with M and
  settles it with X. A removed member key is no approval on a later
  entry. At the sequences where it was on the roster its signature still
  passes the first check, and its approval is live only for a verifier
  that has not verified its removal (§8.7, §9.2).
  The text adds no rule that disqualifies a person for holding an exit
  key. An earlier draft said the exit holder "cannot approve anything"
  and that a former owner or a dropped founder "can approve nothing".
  Those were statements about people and were wrong.

"Retired through verifiable key rotation" is given its group meaning. A
member key is retired from approving later entries, and a witness key or
exit key from settling later entries, by the settled entry that replaces
it. For the sequences where the key was good, it is retired for each
verifier once that verifier has verified that entry as an entry of its
chain, and it is not retired for a verifier on first contact or behind
(§9.2). The requirement adds "and its stored tip is at that entry or past
it". That is how the standard's two rules work: the second check reads
the end state of a chain that has the stored tip, and the tip is stored
only under a verdict of accept or pending (§10, §14.1). It also adds
"unless a later entry of its chain names the key again", from §9.2: "A
key that the group replaced and later named again is in office in an end
state that names it."

The scenario "Founder becomes an ordinary member" is kept as written, and
the text says it holds under the group profile for present roster
authorization, and for the sequences before the handoff only to a
verifier that has verified the handoff. The scenario "Founder who
governed alone, under the group profile" shows both sides. A sole
founder's founding member key can still sign a witness-only replacement
on top of the founding entry, and the founding exit key can still sign
its receipt. To a verifier that has verified the entry that dropped the
founder it is retired evidence, because the founder's approval is no
longer live, even where the founding exit key is still in office (§9.2,
"A's and B's old keys with X"). A verifier with no record still stores a
conflict from it or accepts a chain built on it.

One sentence in the amended text was first written as my own reading of
§9.4: an old exit key, with the keys that met the `policy` rule of that
state, "needs no witness" to settle a witness-only replacement there. The
standard at `1dec1d3` said it in so many words, in the example of §9.2,
and the second review confirmed the sentence and said to retain it. At
`9a82bc3` that example was rewritten and those words were gone, and at
`f069aac` they are back in §9.2 ("With X they need no witness"). The
sentence also rests on §9.4: an exit receipt is the settlement record of a
witness-only replacement that the `policy` rule approved, and, of a
verifier that has not verified the relevant changes, "the holder of the
exit key and those keys can freeze the group or start another chain
under a witness of their choosing". The requirement keeps the sentence
and scopes it to such a verifier.

An old exit key is admissible only at a sequence whose predecessor state
names it. That is not every sequence before the entry that replaced it:
an exit key first named at sequence 7 and replaced at 12 is admissible
for a witness-only replacement at 8 to 12, and not at 1 to 7. To a
verifier that has verified the entry at 12 it settles nothing that counts
at 8 to 12 either (§9.4, Note). The requirement text and the scenario
"Exit key replaced" say so.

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

The order is the standard's §14.1, and the text states it. At `9a82bc3`
the order has nine steps, and the text follows them:

- The chain and the rivals are verified, without the stored record
  (step 2).
- Which evidence counts is decided (step 3, §9.2). A bundle shows a
  finding only when its chain reaches the record: the stored tip entry is
  one of its settled entries. A tip carried only as a rival is not
  reached. For a record with a head and no tip the entry of the stored
  head takes its place, and a record with neither is reached by every
  chain. In a bundle that reaches the record, each rival below the end of
  the chain gets the second check against the end state, and one that is
  retired evidence is ignored.
- The findings that are left are merged (step 4).
- A finding, stored earlier or merged now, is the verdict. The bundle is
  not refused for the tip, its head is not checked, and the stored tip
  and head stay (step 5). This holds for every input, so a finding stored
  earlier governs a bundle that lacks the tip too.
- Only with no finding may a bundle be refused for the tip or the head
  (steps 7 and 8). The tip test is the standard's: the bundle has the tip
  entry at the tip's sequence, in its chain or as the settled rival that
  extends the chain.

M1, at the third review, had the text merge a bundle's findings before
the tip could refuse the bundle, as §14.1 did at `1dec1d3`. The scenario
then was a verifier with a tip at 10 that is given a bundle ending at 5
with two settled entries at 5. Under M1 it stored the conflict. At
`9a82bc3` it takes no finding from that bundle and refuses it for the
tip, and the conflict is stored from a bundle built on the verifier's own
chain with the second entry as a rival. The reason is in §9.2, "The tip
comes first": the second check is only as good as the chain that gives
the end state, and a chain that ends before a key was replaced shows that
key still in office. The scenario "Finding behind the tip is not refused"
is therefore replaced by "Finding needs the stored tip".

Two bundles are still not refused for the tip though their chains do not
reach it, and the text keeps both. One carries the tip as the settled
rival that extends its chain: it shows no finding and the verdict is
accept, with a head that is not current (§14.1, the third example). The
other meets a record that already holds a finding, which is the verdict.
So the text does not say that every bundle whose chain lacks the tip is
refused. It says such a bundle shows no finding.

Four more sentences were made exact in the same pass, beyond the places
the review named. "Current for a new action" and the grant conditions now
exclude a chain that a settled rival extends (§10, §13). A relying party
refuses a grant once it has verified a log without it, with or without a
head, because the tip moves either way (§10.1). And a head signed by the
wrong key rejects the bundle, where the earlier text said the head was
refused (§10).

A conflict is defined here once and used everywhere else (M2): two
settled entries with one parent, both carried in one bundle and both
verified in one call. Since `9a82bc3` the bundle's chain must also reach
the record, and a rival that is retired evidence is not a settled rival
(§13), so it is not one of the two. The stored tip is a hash and is never
one of the two. A verifier shown the two records only in separate bundles
does not freeze. It keeps to the chain of its tip and refuses the other
(§9.3). The bundle that stores a conflict is built on the chain of the
verifier's tip and carries the other entry as a rival (§14.1).

The group profile has no group signing key and no group document. The
five powers are therefore available to nobody. The new text refuses a
member's, a holder's, the witness's, or the exit key's signature as the
group's.

Limits the new text states:

- Currentness rests on the witness. A witness, or a witness the group has
  replaced, can sign a fresh head over an old prefix (§9.1, §9.2). A
  verifier on first contact, or restored from an old record, accepts it.
  The text forbids the contract from claiming otherwise.
- Against a verifier on first contact or behind, keys that were valid at
  a past sequence and have since been replaced can still do what "Full
  governance handoff" describes, and the text points there for it.
- Retiring replaced keys has costs, and the text states them from §9.2,
  "What the rule costs". A real equivocation can go unseen by a verifier
  whose chain has since replaced the witness or the approving members'
  keys, so two verifiers can stand differently. A verifier that was led
  onto another chain while it was behind reads the end state from that
  chain, so the group's own entry where the two part can be retired
  evidence to it. And a finding stored before a replacement stays.
- A caller may start a verifier with a record that holds only a tip it
  learned from a source it trusts (§9.2). The text allows it and says
  that how the caller learns the tip is not defined.
- A witness key or an exit key "by itself" cannot author an entry or make
  one effective without its approvals. The words "by itself" follow §9.1,
  which says this is a statement about a witness key alone.
- The verifier keeps the tip of the longest chain it has verified beside
  its highest head (§10, §14). The standard added the tip at `f2e361f`.
  The sentence was added with H1 and rewritten for M1.
- A group does not freeze for a verifier that never gets both entries in
  one bundle whose chain has its stored tip, or to which the second entry
  is retired evidence. That is less than the inherited conflict
  requirements say for other profiles, where two records freeze in either
  order. The added requirement says so under "Conflict".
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
  both in one bundle whose chain has its stored tip, unless one of them,
  carried as a rival, is retired evidence to that verifier (§9.1
  "Backdate" and "Freeze", §9.2, §9.3, §9.4). Once the group has replaced
  that witness, its late receipt freezes only a verifier that has not
  verified the replacement (§9.3). The new text forbids the contract from saying an
  approved, unsettled entry is dead.
- **Several entries are several handoffs.** Replacing owners can take a
  roster entry that adds and a later one that drops. Each is effective
  when it settles. The new text forbids reporting a transfer of present
  roster authorization until the entry that removes the outgoing holders
  has settled, and says that is all such an entry moves for every
  verifier at once. It retires the removed keys at earlier sequences only
  for a verifier that has verified it (§9.2). An earlier draft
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
| Full governance handoff | Implemented for roster and policy, for the entries after the handoff. The outgoing keys are retired for each verifier when it verifies the handoff, and a verifier on first contact, or one that has not verified the handoff, is still exposed to them (§9.2). | The row read "Implemented for roster and policy" at `086a0e0`, was widened at `f2e361f` to say the outgoing keys keep their power over the earlier sequences, and was rewritten at `9a82bc3` for key retirement. It says "No group key exists, so no key has to be destroyed", and since `f069aac` it also says that a roster handoff does not replace the exit key and that ending the outgoing holders' exit path takes a `group.policy` entry naming another. Amended as a fifth requirement. See F2 and F6. |
| Optional predeclared recovery | Restricted | Holds. |
| Conflict and settlement semantics | Implemented | Holds, with one group reading. The standard's freeze is permanent for a verifier that has stored it, which the core text allows. A group conflict is two settled entries in one bundle whose chain has the verifier's stored tip, verified in one call, and a rival that is retired evidence is not one of them (§9.2, §9.3, §14.1). Shown in separate bundles they do not freeze. The core text says two records freeze, so the added requirement gives the group reading. |
| Stable collective XID | Core amendment | Holds. The amended text keeps a permanent freeze (§9.3) apart from a root that cannot be recovered (§8.7). |
| Governed collective action and identity control | Restricted to delegation | Holds. See F5 on handoff treatment of grants. The row's disclosure now says a replaced operator's key is still trusted by a verifier that has not verified its replacement, and by no other (§9.2). |
| Registry authority is independent of discovery | No Registry | Holds. The row now says a verifier that has verified the replacement of the witness key no longer takes its word beside the chain (§9.2). The core sentence, that the ordering authority is a single operator, is unchanged. |
| Version cut rejects legacy administering | Deferred | Holds. Stays open. |
| Collective control evidence | Core amendment | Holds. |
| Handoff phases are independently abortable | Restricted, core amendment | Holds, with the abort limit missing from the row. See F3. |
| Finality gates secret release | Settlement half implemented | Holds. |
| Adapter evidence is one transition | Implemented | Holds. Maxima are fixed by the mechanism version (§5.4), not stated in the founding policy. The core text says "the descriptor's stated maximum". Read as the mechanism's, this is met. |
| Freshness witness for new authority | Restricted, core amendment | Holds, and it is a larger change than "outside new authority" suggests. See F4. |
| Pre-activation effects are not current | Nothing is staged | Holds. |
| Migration finality is the outgoing descriptor | Outgoing witness settles | Holds. The row now ends: the outgoing witness key is retired for a verifier once it has verified the replacement (§9.2). |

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
| Conflict and settlement semantics | Not enough (found at the third review, M2). "With two settlement records, governance SHALL freeze" is true for a group only when both settled entries are in one bundle whose chain has the verifier's stored tip, and the one carried as a rival is not retired evidence. | "Conflict": the two records are two settled entries with one parent in one bundle and one call, in a bundle whose chain has the stored tip. A rival that is retired evidence is not one of them. The tip is never one of them. Separate bundles do not freeze. |
| Governed collective action and identity control | Works, with most of it not triggered: no signing or identity mechanism is declared. "Membership" is ambiguous once a group and a keyspace each have a roster. | "What a group does not have" and "Membership". |
| Registry authority is independent of discovery | The Registry clauses are not triggered. The discovery and single-operator clauses apply. | "Discovery": the anchors are the XID and the witness key, and the deployment says the ordering authority is one operator. |
| Version cut rejects legacy administering | Wrong. Its subject is a keyspace log and its v1 rules. Read for a group it would say a group is recognized by a keyspace genesis profile, and it would put fade, nest, and epoch rules on a group log. | "Version cut": keeps its own subject. Founding a group cuts no keyspace over. |
| Finality gates secret release | Not enough. It names the classes `local-quorum`, `registry-head`, and `witness-set`. The standard's mechanisms are `quorum-v1` and `witness-v1`. Its release half is never triggered. Its scenario "Settlement equivocates" freezes when a replica sees two records "in either order", which for a group is true only inside one bundle whose chain has the verifier's stored tip, and not for a record that is retired evidence to it. Which of the two a verifier verified first can decide (§9.2, §9.4). | "Mechanism classes" maps the two. "What a group does not have" says not triggered is not met. "Conflict" gives the one-bundle reading, with the tip and retired evidence. |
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
answered "No group key exists, so no key is retired", and since
`9a82bc3` answers "No group key exists, so no key has to be destroyed."
Since `f069aac` the row adds: "A roster handoff does not replace the exit
key. A handoff that is to end the outgoing holders' exit path names
another exit key in a `group.policy` entry." That is the point this
finding makes, now in the standard's own map.
The exit key is a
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
verifier, and then stated by the standard itself. The standard was amended
for it at `f2e361f`: §8.7 (which then read "Re-keying takes a key out of
the group's future. It does not take it out of the group's past."), §9.1,
§9.2, retitled "Replaced keys", §9.3, §9.4, and the "Full governance
handoff" row of §16. The §9.2 before that said a retired witness kept one
power. That sentence went at `f2e361f`.

**Revised 2026-11-29.** The finding stands as a statement of what a
replaced key can still sign. The user did not accept it as the last word
on what a verifier then does: "If a key is leaked or lost, we need the
ability to lock a key out and change a group's control. This is really
important." (identikey-protocol
`openspec/changes/add-group-verifier/steer.md`). On 2026-11-29 the user
decided that the standard gets a key-retirement rule, and §8.7, §9 to
§9.5, §10, §13, §14.1, §15, §16, and §16.1 were amended for it at
`9a82bc3`. The summary that stood here was of §9.2 at `1dec1d3`, the text
the fourth review read. It said that old keys with the witness key of
their sequence could freeze or stop any verifier that was given their
entry, that a finding was merged before the tip was checked, and that no
rotation erased this. None of the three holds at `9a82bc3`. The summary
below replaces it.

What §9.2 says at `9a82bc3`, in brief. A receipt is checked under the
witness key of the policy before its entry, and a rule against the roster
before its entry. Both go by sequence, and neither asks when a signature
was made. So a replaced member key, witness key, or exit key can still
sign, at any later time, something that checks against the sequences
where it was good. To a verifier that has verified the key's replacement
that signature is worth nothing. A verifier that has not verified the
replacement cannot know of it, and is still exposed. Two rules give this.

- **The second check.** A rival is below the end of the chain when its
  sequence is not past the chain's last settled entry. It is checked
  against the state at its parent, like any entry, and then against the
  end state, the state at the chain's last settled entry. The key that
  signed its receipt must be the witness key in the end state, or for an
  exit receipt the exit key. Every rule it had to meet must be met again
  when only live approvals are counted: the member is a member in the end
  state, holds the key that signed, and holds the rule's role. The rule's
  role and the number it needs still come from the state before the
  rival. Since `1d94d23` there is a third part, from the standard's own
  review: the proposer's key must still be a key of the same member in
  the end state, and each consent to a role gained in a roster entry must
  be given again, counting only a key the rival adds to that member and
  an old key that the rival leaves with the member and that the member
  still holds in the end state. The rival is retired for want of a
  consent only when neither kind supplies it, and the member need not
  still hold the role. Since `8865878` there is a fourth part, from the
  second review of the standard: a key the rival adds that the chain has
  named in any state, as a member's key, the witness key, or the exit
  key, must be in the end state a key of the member the rival gives it
  to, and a key the chain never named is not tested. The verifier builds
  the set of named keys per bundle and does not store it. The four parts
  cover every signature the first check required. A rival that fails any part is retired evidence. It is
  ignored, it is not a second settlement record, it does not establish an
  unreadable entry, and nothing is stored for it. A rival whose parent is
  the chain's last settled entry gets no second check, and neither do the
  entries of the chain. A key that was replaced and later named again is
  in office in an end state that names it.
- **The tip comes first.** The second check is only as good as the chain
  that gives the end state, and a chain that ends before a key was
  replaced shows that key still in office. So a bundle shows a finding
  only when its chain has the verifier's stored tip among its settled
  entries. A bundle whose chain stops short of the tip, or is another
  chain, shows no conflict and no unsupported sequence, whatever its
  rivals hold.

The standard's example. Owners A, B, and C found a group with every rule
`2 of owner`, witness W, and exit key X. W is replaced at 2, D and E join
at 3, A and B are dropped at 4, and the log runs to 5.

For a verifier whose stored tip is at 5:

- **W alone** can sign a head over the state at 0 or 1, which is never
  current for this verifier, and a receipt on an approved entry that was
  left unsettled at 1 or 2. That receipt makes a rival, and the rival is
  retired evidence, because W is not the witness in the end state.
- **A's and B's old keys with W** can sign and settle a second entry at 1
  or 2, readable or not. Beside the group's log it is retired evidence
  twice over. Their own chain from sequence 1 lacks the tip and is
  refused.
- **A's and B's old keys with X.** X is still the exit key at 5, so the
  first part of the second check holds for a witness-only replacement
  they settle with an exit receipt. The second part fails, because
  neither A nor B is a member at 5. The rival is retired evidence.
- **Any of these in a shorter bundle** shows no finding, because the
  chain lacks the tip, and the bundle is refused for the tip.

For a verifier whose stored tip is at 1, or one with no record, the same
keys are in office:

- **Freeze.** Given the log to 1 with the second entry as a rival beside
  the entry at 1, it stores a conflict.
- **Stop.** Given an established entry of a kind no v1 verifier
  implements, made the same way, it stores unsupported. That takes the
  `policy` rule and a witness receipt. An exit receipt does not establish
  an unreadable entry (§15).
- **Fork.** Given their own chain from sequence 1, with a fresh head by a
  witness of their choosing, it accepts. It stores their head and their
  tip, and from then on it refuses the group's real log.
- **Hide.** Given the log to 1 with a fresh head by W, it accepts, and
  sees none of what came after.

Expiry limits none of this, because the `exp` of such an entry and the
time on its receipt are whatever the signers write.

What the rule costs, from §9.2:

- A real equivocation can go unseen. A witness that settles two entries
  at one sequence does it with a key in office. A verifier shown both
  before that witness is replaced stores the conflict. A verifier that
  first verifies a chain on which the witness has been replaced, or on
  which the approving members were since dropped or re-keyed, ignores the
  other entry when it is shown it afterwards. Two verifiers can then
  stand differently, and v1 has no way to tell them.
- The rule serves whichever chain a verifier is on. A verifier that was
  led onto another chain while it was behind reads the end state from
  that chain. When that chain drops the group's real members or replaces
  its witness, the group's real entry where the two part is retired
  evidence to that verifier and does not freeze it. It refuses the
  group's real log for the tip.
- A stored finding stays. A conflict or an unsupported sequence that a
  verifier stored before it verified a replacement is not lifted by the
  replacement.

What limits the rest, from §9.2: an honest witness never signs a second
receipt at a sequence, a past quorum's keys alone settle nothing, a
verifier keeps its highest head and its tip and never goes back, a caller
may start a verifier with a record that holds only a tip it learned from
a source it trusts, and a verifier meeting a group for the first time
should fetch from more than one place. These reduce the exposure of a
verifier that is behind or on first contact. They do not remove it.
Removing it needs the anchor (§9.5).

What a freeze needs now, from §9.3 and §14.1: both settled entries in one
bundle, verified in one call, in a bundle whose chain has the verifier's
stored tip, with the rival passing the second check. The bundle that
stores a conflict is built on the chain of the verifier's tip and
carries, as a rival, the other chain's entry at the sequence where the
two part. A verifier that is given the other chain, with its own entry as
a rival or without it, takes no finding from that bundle and refuses it
for the tip. The tip is a hash, and a hash cannot be checked for a parent
or a receipt. So the holders of replaced keys freeze or stop only a
verifier that has not verified the replacement, and the fork reaches
only a verifier that has verified nothing past the point where the
chains part.

§9.4 changed with it. When a dishonest witness settles an earlier
approved entry while the exit key settles that witness's replacement,
which of the two a verifier follows depends on which it verifies first. A
verifier that verifies the exit entry first follows it, and the
witness's receipt on the other entry is retired evidence. A verifier that
is given the witness's entry first follows that one and refuses the
group's log for the tip. Shown the exit entry as a rival on its own
chain, it freezes when the exit entry passes the second check there: the
exit key is still in office, enough approvals are live, and the proposer
still holds its key. When that chain has since changed one of these, the
exit entry is retired evidence and the verifier carries on (§9.4, as
reworded at `1d94d23`). Two exits at one sequence do not themselves
retire each other, because an exit leaves the exit key and the roster as
they were. So a verifier given both in one bundle whose chain reaches its
record freezes, unless entries that follow one of them on that chain have
retired the other: naming another exit key, leaving too few approvals
live, or re-keying the proposer is each enough (§9.4). The "Conflict" bullet of
the added requirement carries this: which of two settled entries a
verifier verified first can decide what the other is to it.

No core requirement is contradicted for other profiles. For a group,
"Conflict and settlement semantics" and "Finality gates secret release"
are read through the "Conflict" bullet of the added requirement. The
consequence for core is also in what a handoff may be called. "Full
governance handoff" names this historical receipt authority, states it
of keys, says it ends for each verifier that has verified the
replacement, and says what is left for a verifier that has not.
"Collective control evidence" states the order, the second check, and
the costs. The scenario "Late receipt on an abandoned sibling" in
"Handoff phases" stays, as the narrow case.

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
paragraph is under F1. The user answered yes on 2026-11-28 (`steer.md`),
on the distinction between a group and a keyspace. Three readings in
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
MODIFIED block. On 2026-11-28 the user left D4 undecided, with the
group-only limit on conflict, because both rested on what replaced keys
could still do (`steer.md`).

Revised 2026-11-29. The user decided that the standard gets the
key-retirement rule, and the standard has it at `9a82bc3`. D4 is
therefore carried out as "amend": the group handoff is still narrowed to
a transfer of present roster authorization and is still not reported as
exclusive, and "retired through verifiable key rotation" now means
retired for each verifier that has verified the replacement. A verifier
on first contact, or one that is behind, is still exposed, and the text
says so. The group-only limit on conflict follows the standard: two
settled entries with one parent in one bundle, verified in one call, in a
bundle whose chain has the verifier's stored tip, a rival that is retired
evidence not counting. Both follow from the user's decision on the
standard. The user has not separately read the revised core text.

**D5. Durable actions in the freshness list.** The amended text adds "any
action whose effect outlasts the check" to the actions that need an
action-bound witness and a consume record. Keep? Recommended: keep. The
standard says it (§10.1), and installing a Forgejo owner binding is the
first durable action that waits on it (§16, Forgejo paragraph).

**D6. Form of the ADR amendment.** One dated block and a pointer on
decision 1, or a new ADR-014? Recommended: the block. The decision
stands and the construction changes, which is how ADR-001 and ADR-009
were amended.
