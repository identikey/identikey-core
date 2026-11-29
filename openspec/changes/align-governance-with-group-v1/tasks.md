# Tasks

- [ ] ASK: the user reads `proposal.md`, the delta, `design.md`, and `adr-013-amendment.md`. The banner stays PENDING until then.
- [ ] ASK: the user answers D1 to D6 in `design.md`, "Decisions for the user". Record each answer in a `steer.md` in this directory.
- [x] Carried out D1 as "add", as the author's proposal pending the user's confirmation (2026-11-28, on the coordinator's instruction). "The governed actor may be a group" is in the delta under `## ADDED Requirements`, `proposal.md` says why, and the replacement for the living spec's opening paragraph is in `design.md` under F1. The ASK box above stays open. If the user says no, remove the requirement and the paragraph and record where the follow-up is tracked.
- [ ] At fold, the folder replaces the living spec's opening paragraph with the text in `design.md` under F1 and fills in `<fold date>`. Owed only if the user confirms D1. Stays open until fold.
- [x] Carried out D4 as "amend", as the author's proposal pending the user's confirmation (2026-11-28, on the reader's recommendation in `reviews/2026-11-28-advise.md` and the coordinator's instruction). "Full governance handoff" is pasted whole into the delta as a fifth MODIFIED requirement, narrowed for the group profile, and stamped. The ASK box above stays open. If the user says no, the alternative the reader named is a separately specified stronger profile before any exclusive transfer is claimed.
- [ ] Advise on this change by `astra-arch-review` before it is activated. The reader checks each amended requirement against the standard section it cites, checks that no clause of the four living blocks was lost in the paste, and rules on findings F1, F2, and F6. On F1 the reader rules on the added requirement and on its three readings that go past a change of subject: `witness-v1` as a `witness-set` of one, a mechanism version as the stated maximum, and "not triggered" as distinct from "met".
- [ ] Apply `adr-013-amendment.md` to `docs/ARCHITECTURE.md` after activation: the pointer sentence on decision 1 and the dated block after "Consequences". Fill in `<date applied>`. Remove no existing sentence.
- [x] G1 (advise 2026-11-28, contract/security semantics): Amend Full governance handoff explicitly for group-v1 incoming evidence and retained exit-key authority; reconcile exclusive-control claims and the proposal/design/ADR inventory. See reviews/2026-11-28-advise.md. Done 2026-11-28: fifth MODIFIED block in the delta with three powers named; the "exclusive control" sentence and scenario in "Handoff phases" reworded; `proposal.md`, `design.md` ("Full governance handoff", F2, F6, D4), and `adr-013-amendment.md` (item 5 and the inventory) updated.
- [x] G2 (advise 2026-11-28, standards fidelity): Distinguish stranded root policy from permanent freeze in Stable collective XID and matching proposal/design/ADR text; preserve valid non-root operations, heads and grants under the existing XID. See reviews/2026-11-28-advise.md. Done 2026-11-28: the paragraph in "Stable collective XID" rewritten, two scenarios added, no verifier rule added; `proposal.md`, `design.md`, and `adr-013-amendment.md` item 2 updated.
- [ ] Fresh advise after preparation

- [x] H1 (fresh advise 2026-11-28, contract/security semantics): In Full governance handoff, scope the exit-holder approval prohibition and the retained-exit scenario to the exit credential, preserving separate eligible member-key and historical approvals. See `reviews/2026-11-28-advise-2.md`. Done 2026-11-28: "Current exit settlement authority" and the scenario "Owners replaced, exit key kept" are stated of the exit key; the scenario "Current owner also holds the exit key" is added; the same scoping is applied to "Present roster authorization", "Historical receipt authority", three other scenarios, `design.md`, and `adr-013-amendment.md` item 5. No rule disqualifies a person for holding an exit key, and no historical approval is denied. The two non-blocking notes are done in the same commit.

Out of scope, not owed here:

- A group verifier, a registrar, routes, a CLI, and the approval ceremony in core.
- Reworking `crates/identikey-keys/src/forgejo_binding.rs` after the protocol reissues `forgejo-ci-owner-v1` as a grant scope.
- The anchor, secret release on a group log, and migration of a keyspace v1 log. Later protocol changes.
- Protocol spike H2 and any projection of an XID document for a group XID.
- Amending ADR-001, ADR-012, `guild-keyspaces`, `pq-state-chain`, or `xid-resolution`.
- The two stale paths in ADR-013's Status paragraph. A direct fix.
- The protocol standard's own amendment for finding F6. Done in identikey-protocol at `f2e361f`, not here.
- A group profile that gives an exclusive transfer of control. None is defined.
