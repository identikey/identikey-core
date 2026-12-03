# steer add-group-registrar

**When.** 2026-12-02
**Depth.** one fork

## Decided

- F1 (orchestrator), DECISION 6 on bead identikey-core-rd3: option (a).
  identikey-protocol's `identikey-group` crate gains one public function
  that says whether an entry is unreadable by §15 and why, wrapping what
  the crate already does before step 2 of the check. It is additive and
  changes no rule. Not (b), which re-implements a verifier check. Not
  (c), which departs from the accepted profile (5.5 step 4). This lane
  wrote it: `identikey_group::why_unreadable(entry: &Entry) -> Option<Unreadable>`,
  identikey-protocol `84d0f51` (signed off; pushed by the orchestrator to
  origin main). The delta needed no change.
- Drop time (orchestrator), DECISION 8 on bead identikey-core-rd3, after
  the second advise sent back on it (`reviews/2026-12-02-advise-2.md`,
  required change 1): option (B), the drop is a deletion. Not (A). An
  unsettled founding proposal is fully held (readable, mergeable,
  counted toward the pool) until a request deletes its row. Only a
  request that holds that group's lock deletes it: a request for that
  group, or a founding submission that holds the pool lock and takes the
  group's lock by try-lock. The clock decides only when a row may be
  deleted: stored at least 30 days earlier, by the clock read after the
  lock is held. A clock that goes backwards, or differs between
  processes, can only delay a deletion; it never brings a row back and
  never changes an answer about a row that still exists. The count rises
  only under the pool lock and falls only under a group lock, so the cap
  holds with no assumption about time. The cost, stated in the delta: a
  stale founding proposal can stay live and counted until something
  deletes it, which the profile's "may drop" allows. A dropped founding
  proposal submitted again is fresh, with a fresh stored time, and old
  signatures are not merged into it. The pool gets its own advisory-lock
  class, and the key-element note says "preserves step precedence".
- The other forks of `design.md` (crate, base path behind
  `IDENTIKEY_GROUP_REGISTRAR=1` and off by default, tables, limits,
  replay per write) were agreed by the orchestrator and recorded as FACT 9
  and FACT 10 on the root bead. Turning the registrar on in production
  stays with the human. The orchestrator asked that `design.md` say what
  would be cached if a chain grows long; it does, under "State at a
  parent".
- Drop path (orchestrator), DECISION 9 on bead identikey-core-rd3, after
  the third advise sent back (`reviews/2026-12-02-advise-3.md`: a
  request that deletes its own target cannot both refuse and keep the
  drop; the sweep's clock). It narrows DECISION 8 and keeps its rule that
  a drop is a deletion. Not this lane's recommendation (a drop run as its
  own transaction before a write), because a refused request could still
  change the group. No request ever deletes a stale founding proposal,
  inside its transaction or beside it; the sweep is removed. A founding
  proposal that exists is held, readable, mergeable, and counted,
  whatever its age, and no request path reads the clock to judge its age
  (the `exp` expiry reading is separate and unchanged). Stale founding
  proposals are removed only by an operator's maintenance subcommand of
  `identikey-server`, wired like `check-clients`
  (`group-registrar prune-founding`), not an HTTP route and not
  triggered by traffic: per candidate group one transaction, try-lock
  and skip if busy, clock read after the lock, row re-read, delete if
  still unsettled and stored at least 30 days earlier, commit; a scan
  before the lock is only a candidate list; it reports deleted and
  skipped. The count rises only under the pool lock at admission and
  falls only under a group lock (a settlement or the maintenance
  deletion). When the pool is full a new founding proposal is refused
  `limit` and stays refused until the operator prunes or proposals
  settle. The one deletion inside a request is a settled founding
  delivery removing its own proposal rows. Why: the profile only says a
  registrar "may drop" one after a time its operator states; the 30 days
  are garbage collection, not abuse protection (a party filling the pool
  on purpose refills it at once; the answer is the operator's limits,
  profile section 9); with no clock and no deletion on a request path a
  refusal has nothing to roll back, a held proposal's answer never
  depends on a clock, and neither counterexample has a path. The
  `Service` map has no retention field, so `GET R/service` states
  nothing about it.
- Fourth send-back (orchestrator), DECISION 10 on bead identikey-core-rd3,
  after the fourth advise (`reviews/2026-12-02-advise-4.md`) accepted
  DECISION 9 and ruled every mechanism sound: fourth send-back was two
  authoring errors, neither a repeat; correct both, take the two notes,
  re-check every scenario against the profile, fifth read by the same
  reader limited to the diff. The two errors: a scenario whose
  resubmission lacked the proposer's signature, and a sentence calling
  the `Service` map closed when profile 2.1 says response maps are open.
  Why: nothing is contested any more, and stopping for the human would
  hold three downstream nodes for a fixture and a sentence. The result
  of the re-check is in `design.md`, "After the fourth advise".
