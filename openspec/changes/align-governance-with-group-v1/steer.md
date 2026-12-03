# steer align-governance-with-group-v1

**When.** 2026-11-28, 2026-11-29 for D4 and the conflict limit, and 2026-11-30 for the confirmation of D4
**Depth.** standard

The decisions D1 to D6 are set out in `design.md`, "Decisions for the
user". This file records the answers.

## Decided

- D1, user: yes. "I'd been talking about groups and keyspaces
  interchangeably; now we have a finer distinction, so you may update
  all our docs to that effect." The added requirement stands, and the
  docs in both repositories are to be brought into line with the
  distinction: a group (product word guild) is a governed identity, and
  a keyspace is a shared-key lineage.
- D2, user: yes. A grant that briefly outlives its revocation is
  acceptable. A short list for instant revocation of sensitive
  operations is wanted later.
- D3, user: yes for now. No abort in group v1. A later change may add
  one that works like a delayed send: the witness holds its receipt for
  a time, or a revocation window in which the signers who approved an
  entry can withdraw it.
- D5, left to the author by the user: keep durable actions in the
  freshness and consume list.
- D6, left to the author by the user: the dated amendment block on
  ADR-013, with the pointer on decision 1. No new ADR.
- Key retirement, user, 2026-11-29: "yeah write the retirement rule."
  The user decided that the standard gets the key-retirement rule
  (identikey-protocol `openspec/changes/add-group-verifier/steer.md`,
  ruling R1 in that change's `design.md`). The standard has it at
  protocol `9a82bc3`: once a verifier has verified the entry that
  replaces a key, that key proves nothing new to it at any sequence, and
  a verifier on first contact or behind the replacement is still
  exposed. This decision was about the standard. Two things in this
  change follow from it.
  - D4 is carried out as "amend". The group handoff is still a transfer
    of present roster authorization and is still not reported as an
    exclusive transfer. "Retired through verifiable key rotation" now
    means retired for each verifier that has verified the replacement,
    and not retired for a verifier that has not.
  - The group-only limit on conflict follows the standard. A conflict
    is two settled entries with one parent in one bundle, verified in
    one call, where the bundle's chain has the verifier's stored tip. A
    rival that is retired evidence does not count.

  Both follow from the user's decision on the standard. The reader's
  accept at `fd6c750` was of the text before this revision; the text
  with the four-part second check was accepted at `cffad7b`
  (`reviews/2026-11-29-advise-8.md`).
- D4 and the stored tip, user, 2026-11-30: "yes, confirming all those
  recs." Asked whether to rule on D4 separately or let it stand as
  following from the retirement decision, the user confirmed it as
  carried out ("amend"). In the same answer the user confirmed the
  stored tip on the standard (ruling A2 in identikey-protocol's
  `add-group-verifier`, folded there at `884c600`).
- Activation, user, 2026-12-02: "I finished reading. Excellent work.
  Let's activate." The user has read the change as accepted at
  `cffad7b`. The banner is ACTIVE BUILD from this date.

## Not decided

- Nothing is left here from 2026-11-28. D4 and the group-only limit on
  conflict stood here until 2026-11-29. The user did not accept that a
  replaced key kept its power over the sequences where it was valid,
  and asked whether rotation can remove an old key's authority over the
  past. The answer is the key-retirement rule above.
