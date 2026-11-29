# steer align-governance-with-group-v1

**When.** 2026-11-28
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

## Not decided

- D4 and the group-only limit on conflict. Both rest on what replaced
  keys can still do. The user does not accept that as it stands and has
  asked whether rotation can remove an old key's authority over the
  past (see `identikey-protocol`
  `openspec/changes/add-group-verifier/steer.md`). If the standard
  changes there, "Full governance handoff" and the historical receipt
  authority text here change with it, and the reader's accept at
  `fd6c750` no longer covers them. The change stays PENDING.
