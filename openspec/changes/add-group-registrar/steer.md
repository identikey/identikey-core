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
  identikey-protocol `84d0f51` (signed off; the orchestrator pushes it).
  The delta needed no change.
- The other forks of `design.md` (crate, base path behind
  `IDENTIKEY_GROUP_REGISTRAR=1` and off by default, tables, limits,
  replay per write) were agreed by the orchestrator and recorded as FACT 9
  and FACT 10 on the root bead. Turning the registrar on in production
  stays with the human. The orchestrator asked that `design.md` say what
  would be cached if a chain grows long; it does, under "State at a
  parent".
