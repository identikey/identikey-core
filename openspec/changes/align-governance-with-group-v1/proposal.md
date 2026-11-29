# align-governance-with-group-v1

> **PENDING**

**Rigor:** architecture

**Preparation:** 2026-11-28. Upstream is identikey-protocol
`docs/standards/identikey-group-v1.md`, folded there on 2026-11-27 with
its change `add-governed-groups` (`086a0e0`) and amended on 2026-11-28
(`f2e361f`, `b3f8892`, `12dbfef`, `eaff0e7`, `657c5ae`, `1dec1d3`).
This change adopts it as it stands at `1dec1d3`. Anchors: that standard's §16 and §16.1; the
archived protocol design, sections "Identifier" and "Map to the core
governance contract"; `openspec/specs/keyspace-governance/spec.md` (blob
`7164e54`); `docs/ARCHITECTURE.md` ADR-013. Outcome: revision of an
accepted contract. Revised 2026-11-28 after the advise send-back
`reviews/2026-11-28-advise.md` (G1, G2) and again after
`reviews/2026-11-28-advise-2.md` (H1) and
`reviews/2026-11-28-advise-3.md` (M1, M2), so a fresh advise is owed.
Authority: none. The user's decisions are in the
protocol change's `steer.md`. They decided the standard. They did not
activate this change. It alters living commitments, so it stays PENDING
until the user has read it.

## Why

identikey-protocol now specifies a governed group: an XID whose controller
is a policy instead of a person. Its header says identikey-core does not
yet rely on it, because four requirements of the core governance contract
say something the standard does not do. The contract expects a guild XID
derived from a key and bound to a keyspace by a signed proof, an identity
document, a four-phase handoff with an abort, and an action-bound
freshness witness with a consume record. The standard derives the XID
from the founding entry, binds no keyspace, has no group document or
group key, settles through one trusted witness, and delegates through
grants that are honored under a declared staleness bound. Until the core
text agrees with the wire, nothing in core can cite the standard without
breaching its own contract.

## What

- Capability `keyspace-governance`. Five requirements are modified. The
  fifth, "Full governance handoff", is the author's proposal on the
  reviewer's recommendation, awaiting the user's word (decision D4 in
  `design.md`). One requirement is added, also as the author's proposal
  awaiting the user's word (D1). None is removed.
- "Stable collective XID". Under the group profile the XID is the hash of
  the founding entry and no inception key exists. Group v1 binds no
  keyspace. The binding rules stay for a later profile. A verified
  conflict freezes a group for good. A `policy` rule that can no longer be
  met is not a freeze: the root cannot be recovered, and the last state,
  live grants, heads, and every rule that can still be met carry on under
  the same XID.
- **Proposed by the author on the reviewer's recommendation, not yet
  confirmed by the user (D4).** "Full governance handoff". The living
  block stays whole for every other profile. Under the group profile a
  handoff is a transfer of present roster authorization and is not
  reported as an exclusive transfer of all governance powers. Replacing
  owners does not replace the exit key. Replacing a key ends its use going
  forward and leaves its power over the sequences where it was valid. Each
  power is stated of a key and not of the person who holds it. The
  incoming-evidence limits are stated.
- "Collective control evidence". Under the group profile the evidence is
  the XID, the log from the founding entry, and a head. The group has no
  signing key and no document, so nobody holds Sign, Auth, Elect,
  Transfer, or Update for it. A verifier takes a bundle in the standard's
  order: findings are merged before the tip or the head can refuse it. A
  conflict is two settled entries in one bundle, verified in one call. A witness can hide a later entry from a
  verifier on first contact, and the text says so.
- "Handoff phases are independently abortable". A profile with no secret
  and no control key may run the four phases in a restricted form, one
  entry per handoff. That form has no abort, and expiry holds only
  against an honest witness. It reports no exclusive transfer of control. The full machine stays for any profile with
  a secret or a control key.
- "Freshness witness for new authority". The existing rule stays in full.
  Durable actions join it. A group head is not an admissible freshness
  witness. Use of a grant is delegated use under a declared bound, outside
  that rule, with the bound and its three assumptions stated.
- **Proposed by the author, not yet confirmed by the user (D1).** A new
  requirement, "The governed actor may be a group". It is added because
  the living spec governs "a governance-capable keyspace" and the standard
  governs a group that is not a keyspace. The standard's map does not name
  this. Without it, the eleven requirements that this change leaves alone
  cannot all be met by a group as written: "Exact transition authorization"
  asks an approval to bind a keyspace that does not exist, and "Adapter
  evidence is one transition" would reject every v1 group at founding for
  stating no maximum. Rewording each of them was the alternative.
  One requirement that says how they read for a group is smaller and
  erases nothing. It also says "Version cut rejects legacy administering"
  keeps its own subject, and that a clause a group never triggers is not
  thereby met. The replacement for the spec's opening paragraph is in
  `design.md` for the folder to apply. If the user says no, both come out.
- Five things the standard leaves open are named as open in the amended
  text: the version cut for a keyspace v1 log, secret release under a
  governed group, the anchor, the ordered consume record for a durable
  binding, and whether an XID document can be projected for an XID with
  no inception key.
- The exact proposed amendment to ADR-013 is in `adr-013-amendment.md`.
  It adds a pointer to decision 1 and one dated block. It removes nothing.
- `design.md` records, for each amended requirement, what the old text
  committed to and what the new text commits to. It also records a check
  of the standard's reading of all sixteen core requirements, a reading
  of the requirements outside the standard's four with a group as their
  subject, and six decisions for the user.

## Impact

- Capabilities: MODIFIED `keyspace-governance` ("Stable collective XID",
  "Full governance handoff", "Collective control evidence", "Handoff
  phases are independently abortable", "Freshness witness for new
  authority"). "Full governance handoff" is the author's proposal for
  decision D4. ADDED "The governed actor may be a group", the author's
  proposal for decision D1. The user has confirmed neither. Nothing is
  REMOVED. The spec's opening paragraph is replaced at fold, under D1.
- ADRs: will amend `docs/ARCHITECTURE.md` ADR-013, by addition. The
  decision in its item 1 stands. The construction behind it changes.
- No wire, code, route, schema, or dependency changes. `guild-keyspaces`
  and the v1 keyspace wire are untouched.
- What core promises less of after this change: a guild no longer has to
  be bound to a keyspace, the group profile has no abort, a group handoff
  is not an exclusive transfer of control, a group freezes only for a
  verifier that is given both settled entries in one bundle, and a grant
  can be honored for a bounded time after the entry that ends it.

## User journey & surfaces

No new UI because this change edits contract text only, and its outcome reaches readers through `openspec/specs/keyspace-governance/spec.md` and ADR-013 in `docs/ARCHITECTURE.md`, with no route, CLI, or page changed.

## Out of scope

- Rewording each of the eleven requirements this change does not amend.
  The added requirement says how they read for a group instead. If the
  user declines it (D1), the subject problem goes to a follow-up change,
  which no bead tracks yet.
- A group profile that gives an exclusive transfer of control. None is
  defined. It would need its own protocol work.
- Renaming the capability `keyspace-governance`.
- A group verifier in core, a registrar, HTTP routes, the `ikey group`
  CLI, and the approval ceremony. Listed as out of scope in the protocol
  change `add-governed-groups`, `tasks.md`.
- Reworking `crates/identikey-keys/src/forgejo_binding.rs`. It waits for
  the protocol's reissue of `forgejo-ci-owner-v1` as a grant scope, which
  also defines the ordered consume record.
- The anchor, secret release and key epochs on a group log, and migration
  of a keyspace v1 log. Each is a later protocol change.
- Projecting an XID document for a group XID, and protocol spike H2.
  They belong to the core change that adds the projection.
- Amending ADR-001, ADR-012, `guild-keyspaces`, `pq-state-chain`, or
  `xid-resolution`. `design.md` lists what each says and why it is left.
- Correcting the two stale paths in ADR-013's Status paragraph. A direct
  fix under `openspec/AGENTS.md`.
- Any change to identikey-protocol. Finding F6 in `design.md` was taken
  up there, in that repo's own amendment at `f2e361f`.
