# Tasks

This node is architecture only. It owes a reviewed contract, not code.

- [ ] ASK: D1 stays open. On 2026-12-03 the human left the remote
      relay policy undecided. That does not accept RELAY-6 and does
      not drop remote from the draft. Revise nothing in the remote
      requirement until a later answer picks a policy.
- [ ] Revise the remote requirement, `design.md` sections 6 to 7, and
      `adr-amendment.md` to match the D1 answer, and remove the PENDING
      mark from the requirement heading.
- [x] Orchestrator ruled on O1 to O6 (`steer.md`, root DECISION 2).
      Applied in `decision.md`. D1 is not part of that ruling.
- [x] Independent architecture review by Astra, rounds 1 and 2
      (`reviews/2026-12-03-astra-advise.md`,
      `reviews/2026-12-03-astra-advise-r2.md`). R1–R5 are fixed.
      Round 2 is still send-back because D1 is unanswered. Acceptance
      waits on that human answer and a fresh read after it is applied.
- [x] Section 4 reconciled to the quf.1 draft's control and
      operational split (separate operational entries; control,
      including `control.pq`, does not sign a login). quf.1 is still
      a draft. Re-check after it is accepted.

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
