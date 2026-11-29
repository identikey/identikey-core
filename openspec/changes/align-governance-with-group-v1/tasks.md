# Tasks

- [ ] ASK: the user reads `proposal.md`, the delta, `design.md`, and `adr-013-amendment.md`. The banner stays PENDING until then.
- [ ] ASK: the user answers D1 to D6 in `design.md`, "Decisions for the user". Record each answer in a `steer.md` in this directory.
- [x] Carried out D1 as "add", as the author's proposal pending the user's confirmation (2026-11-28, on the coordinator's instruction). "The governed actor may be a group" is in the delta under `## ADDED Requirements`, `proposal.md` says why, and the replacement for the living spec's opening paragraph is in `design.md` under F1. The ASK box above stays open. If the user says no, remove the requirement and the paragraph and record where the follow-up is tracked.
- [ ] At fold, the folder replaces the living spec's opening paragraph with the text in `design.md` under F1 and fills in `<fold date>`. Owed only if the user confirms D1. Stays open until fold.
- [ ] Carry out the answer to D4. If it is "amend", paste "Full governance handoff" whole into the delta, state the incoming-evidence restriction in it, and stamp again with `fold_base.py stamp`. If it is not, record that here.
- [ ] Advise on this change by `astra-arch-review` before it is activated. The reader checks each amended requirement against the standard section it cites, checks that no clause of the four living blocks was lost in the paste, and rules on findings F1, F2, and F6. On F1 the reader rules on the added requirement and on its three readings that go past a change of subject: `witness-v1` as a `witness-set` of one, a mechanism version as the stated maximum, and "not triggered" as distinct from "met".
- [ ] Apply `adr-013-amendment.md` to `docs/ARCHITECTURE.md` after activation: the pointer sentence on decision 1 and the dated block after "Consequences". Fill in `<date applied>`. Remove no existing sentence.


- [ ] G1 (advise 2026-11-28, contract/security semantics): Amend Full governance handoff explicitly for group-v1 incoming evidence and retained exit-key authority; reconcile exclusive-control claims and the proposal/design/ADR inventory. See reviews/2026-11-28-advise.md.
- [ ] G2 (advise 2026-11-28, standards fidelity): Distinguish stranded root policy from permanent freeze in Stable collective XID and matching proposal/design/ADR text; preserve valid non-root operations, heads and grants under the existing XID. See reviews/2026-11-28-advise.md.

Out of scope, not owed here:

- A group verifier, a registrar, routes, a CLI, and the approval ceremony in core.
- Reworking `crates/identikey-keys/src/forgejo_binding.rs` after the protocol reissues `forgejo-ci-owner-v1` as a grant scope.
- The anchor, secret release on a group log, and migration of a keyspace v1 log. Later protocol changes.
- Protocol spike H2 and any projection of an XID document for a group XID.
- Amending ADR-001, ADR-012, `guild-keyspaces`, `pq-state-chain`, or `xid-resolution`.
- The two stale paths in ADR-013's Status paragraph. A direct fix.
- Reporting finding F6 to identikey-protocol. A note for that repo, not a task of this change.
