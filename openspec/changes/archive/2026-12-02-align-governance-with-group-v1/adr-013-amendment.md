# Proposed amendment to ADR-013

Target: `docs/ARCHITECTURE.md`, "ADR-013: Keyspace governance is pluggable;
settlement, freshness, and consumption are distinct".

This file holds the exact text. Nothing in `docs/ARCHITECTURE.md` is edited
by writing this change. The text is applied after activation, as an owed
task in `tasks.md`, and fold step 7 confirms it.

Convention followed. `docs/ARCHITECTURE.md` says ADRs are "amended rather
than deleted". ADR-001 and ADR-009 each end with a dated paragraph that
starts `**Amended <date>`, and ADR-001 marks the bullet it corrects with a
`⚠️` sentence that points at the correction. This amendment does both. No
existing sentence of ADR-013 is removed or reworded.

`<date applied>` is the day the text goes into `docs/ARCHITECTURE.md`. It
is the only placeholder.

## Edit 1: a pointer at the end of decision 1

Decision 1 keeps its four sentences. One sentence is added after "A
governance handoff may replace the bound keyspace successor while the guild
XID remains stable.":

```markdown
   ⚠️ Amended <date applied>: the construction behind this decision changed,
   and group v1 binds no keyspace. See the amendment at the end of this ADR.
```

## Edit 2: a block after "Consequences", before the closing rule

```markdown
**Amended <date applied> (`align-governance-with-group-v1`).** identikey-protocol
folded its change `add-governed-groups` on 2026-11-27, which accepted
`docs/standards/identikey-group-v1.md`. It is the first wire for the collective
identity this ADR describes. It keeps the three facts
this ADR separates: approval, settlement, and freshness. Unknown mechanisms
still fail closed, and nothing falls back to a single admin. Five points of
this ADR change or narrow. The rest stands.

1. **Decision 1, the construction.** The decision stands: a guild XID is a
   stable collective identity and is not a keyspace genesis id. The
   construction behind it changes. The accepted design
   (`openspec/changes/archive/2026-09-24-add-pluggable-keyspace-governance/design.md`,
   "Collective identity and binding") derived the XID from a dedicated
   inception key and tied it to a keyspace with a binding proof that key
   signed. A private key cannot be shown to have been destroyed. A founder who
   kept that key could sign a second founding after a handoff, and a verifier
   that held only the XID could not tell the two apart without a checkpoint it
   already trusted. The group XID is now SHA-256 of a domain label and the
   bytes of the founding entry (standard §3, §16.1). Nobody holds an inception
   key, and a second founding entry is a different XID. Decided by the user on
   2026-11-26 (identikey-protocol
   `openspec/changes/archive/2026-11-27-add-governed-groups/steer.md`).

2. **Decision 1, the binding.** Group v1 binds no keyspace. A group is not a
   keyspace, and group membership is not keyspace membership. "Binding and
   identity-control evidence connect them canonically" describes a later
   profile. Until one exists, no keyspace is controlled by a group, and "a
   governance handoff may replace the bound keyspace successor" has no case to
   apply to. ADR-012 is unchanged: a v1 keyspace is governed by its roster
   admins. The XID is stable across roster, rule, key, and witness changes.
   Two things limit what a group can do under it, and they differ. A verified
   conflict freezes the group for good for a verifier that has stored it, and
   nothing new is authorized. A conflict is two settled entries at one sequence
   in one bundle whose chain has that verifier's stored tip, neither of them
   retired evidence (item 5). A
   `policy` rule that can no longer be met is not a freeze: the root cannot be
   recovered, and the last state, live grants, heads, and every rule that can
   still be met carry on under the same XID. In either case the members may
   found a new group, which is a new XID.

3. **Decision 4 and freshness.** Decision 4 is unchanged for secret release,
   and group v1 releases no secret. The standard adds a weaker thing this ADR
   did not have, a grant. A grant holder acts in its own name with its own
   key, and a relying party honors the grant against a head no older than the
   grant declares. That is delegation under bounded staleness. It is not the
   freshness and consume boundary of decision 4. It does not authorize a group
   signature, a group authentication, control of a group document, a secret
   release, or a durable installation. The witness in v1 is one trusted
   operator. It cannot author an entry or take a group over. It can refuse to
   settle, backdate a receipt, hide a later revocation from a verifier on
   first contact, and end a group in one case, by settling two approved
   entries at one sequence. Once the group has replaced that witness, a late
   receipt by it freezes only a verifier that has not verified the replacement
   (standard §9.2, §9.3). The anchor that would let any verifier check what
   is current is a reserved slot (`mech.anchor`, `none` in v1) with nothing
   defined behind it.

4. **Consequences, second bullet.** "Wallets, resolvers, and relying parties
   verify the guild-XID/keyspace binding and the applicable identity-control
   evidence" now reads, for group v1: they verify the group XID, its log from
   the founding entry, and a head. Group v1 has no identity document, no
   binding proof, and no group signing key.

5. **Handoff, and "a retained key … does not redefine the collective".** For
   group v1 that clause holds for every verifier in one sense only. A removed
   member key cannot approve any entry after the state that removed it. Two
   other powers do not move with the roster. The exit key is a whole private
   key, and replacing owners does not replace it: the key the current policy
   names settles a witness-only replacement the current `policy` rule approved,
   whoever holds it. The exit key supplies no approval, and holding it takes
   nothing from a member key. And a replaced key can still sign. An entry at a
   past sequence is checked against the state before it, whenever it is made,
   so a replaced member key, witness key, or exit key can still sign something
   that checks against the sequences where it was good (standard §9.2).

   The standard retires such a key for each verifier separately (standard
   §8.7, §9.2, §13, §14.1, as amended at protocol `9a82bc3`; decided by the
   user on 2026-11-29, identikey-protocol
   `openspec/changes/add-group-verifier/steer.md`). A rival beside a bundle's
   chain, not past the chain's last settled entry, is checked a second time
   against the state at that entry. The key that signed its receipt must still
   be the witness key, or for an exit receipt the exit key, named there, and
   each rule it had to meet must be met by approvals whose members still hold,
   in that state, the key that signed and the rule's role, its proposer must
   still hold the key that proposed it, and each consent it needed must still
   be supplied, by a key it adds to the consenting member or by an old key it
   leaves with that member and that the member still holds, and no key it adds
   may be one the chain has named and that state does not give to the same
   member. Otherwise it is retired evidence and is ignored. And a bundle shows a conflict or an
   established unreadable entry only when its chain has the verifier's stored
   tip among its settled entries. So once a verifier has verified the entry
   that replaces a key, as an entry of its chain, an entry that needs that key
   freezes nothing and stops nothing for that verifier, unless a later entry of
   the chain names the key again, and a chain that leaves its chain before its
   tip is not accepted. A conflict or an unreadable entry the verifier had
   already stored stays.

   A verifier on first contact, or one that is behind the replacement, cannot
   know of it and is still exposed. To it, keys that met an entry's rule at a
   past sequence, with the witness key of that sequence, can still make a
   second settled entry there, which is a conflict when the verifier verifies
   both in one bundle whose chain has its stored tip. A verifier shown the two
   only in separate bundles does not freeze: its stored tip is a hash, not the
   other record, and it keeps to the chain of its tip (standard §9.3, §14.1). With keys that met the `policy`
   rule there they can also make an entry no v1 verifier can read, which stops
   such a verifier, or another chain from there, which it accepts. An old exit
   key is admissible only at a sequence whose predecessor state names it, and
   only for a witness-only replacement. With keys that met the `policy` rule
   there it needs no witness, and the replacement names a witness of the
   signers' choosing, so to such a verifier it can be the second entry of a
   conflict or the start of another chain. Retirement has costs the standard
   states: a real equivocation by a witness can go unseen by a verifier whose
   chain has since replaced that witness or the approving members' keys, and a
   verifier that was led onto another chain while it was behind reads
   retirement from that chain (standard §9.2). So a group v1 handoff is a
   transfer of present roster authorization, and it retires the outgoing keys
   for each verifier that has verified it and for no other. It is not reported
   as an exclusive transfer of all governance powers, and no profile that gives
   one is defined.

Vocabulary. **Guild** stays the product word. In the protocol the governed
actor is a **group** and a shared-key lineage is a **keyspace**. ADR-012's "a
guild is a keyspace" names the shared-key half and still holds for v1
keyspaces. ADR-001's derivation, an XID from an inception key, is unchanged for
a person's XID. A group XID is a second derivation with the same length and the
same text form, and its bytes do not say which kind it is.

Still open, and not decided here: the version cut that brings a keyspace v1 log
under a group; secret release under a governed group; the anchor; the ordered
consume record for a durable binding; and whether an XID document can be
projected for an XID that has no inception key (protocol spike H2, not run).

The living requirements amended with this ADR are "Stable collective XID",
"Full governance handoff", "Collective control evidence", "Handoff phases are
independently abortable", and "Freshness witness for new authority" in
`openspec/specs/keyspace-governance/spec.md`.
```

## One sentence that depends on decision D1

The delta also adds a requirement, "The governed actor may be a group", as
the author's proposal. The user answered yes to D1 on 2026-11-28
(`steer.md`), so this sentence is appended to the last paragraph of the block above:

```markdown
One requirement is added with them, "The governed actor may be a group",
which says how the rest of that contract reads when the governed actor is a
group and not a keyspace.
```

If the user declines D1, the block is applied without it.

## Not part of this amendment

- ADR-013's Status paragraph cites `openspec/changes/add-pluggable-keyspace-governance/design.md`
  and a review under the same directory. Both moved to
  `openspec/changes/archive/2026-09-24-add-pluggable-keyspace-governance/`
  when that change was folded. Correcting the two paths is a pin, a direct
  fix under `openspec/AGENTS.md`, and it is not owed by this change.
- ADR-012 is not amended. Its title says guilds are keyspaces. The vocabulary
  paragraph above records how that reads now.
