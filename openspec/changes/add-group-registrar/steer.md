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
