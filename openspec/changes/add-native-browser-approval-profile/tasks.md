# Tasks

This node is architecture only. It owes a reviewed contract, not code.

- [x] D1 resolved as option D (same-computer only). Remote pairing,
      check value, and remote opt-in are out of the spec. `mode` is
      `local`; other values are rejected. Passkeys are not this
      change. H1 and the leakage tests stay for quf.8.
- [x] Fresh independent review of the same-computer contract. Astra
      round 4 accepts (`reviews/2026-12-03-astra-advise-r4.md`).
      Rounds 1–3 do not. No remaining architecture defect. Runtime
      and fold stay with quf.8 and the parent.
- [x] Orchestrator ruled on O1 to O6 (`steer.md`, root DECISION 2).
      Applied in `decision.md`. D1 is not part of that ruling.
- [x] Independent architecture review by Astra, rounds 1 and 2
      (`reviews/2026-12-03-astra-advise.md`,
      `reviews/2026-12-03-astra-advise-r2.md`). R1–R5 are fixed.
      Those rounds do not accept the same-computer cut. Round 3 is a
      send-back (R3-1 to R3-3). Acceptance waits on a fresh read
      after those corrections, not on another human answer.
- [x] Section 4 reconciled to accepted quf.1 (`c7ea352`): one
      operational entry signs; control, including `control.pq`, does
      not. Round-2 authority review is closed with that node.

Handoffs, not owed here:

- `identikey-core-quf.8` writes the protocol standard
  `identikey-browser-approval-v1.md`, the `browser-approval` purpose
  tag in `identikey-auth`, and the transcript vectors.
- `identikey-core-quf.8` spikes hypotheses H1 to H5 before its act, and
  builds the oracle of `design.md` section 7.5, including the LIMIT
  tests.
- `identikey-core-quf.8` builds the routes, tables, hosted pages, the
  desktop ticket and approval screens, the wake link, and the prune
  command.
- `identikey-core-quf.6` supplies `authority(xid)` with the lock
  described in `design.md` section 4.
- `identikey-core-quf.3` and `.9` hold the production flag behind the
  ADR-007 and ADR-008 evidence.
- The orchestrator applies `adr-amendment.md` to
  `docs/ARCHITECTURE.md` at fold.
- The desktop `challenge_sign` command stays as it is. BIND-3 checks
  that it cannot produce an approval.
