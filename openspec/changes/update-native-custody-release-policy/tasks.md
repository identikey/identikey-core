# Tasks

- [x] Adopt the Fable 5.2 draft (`groups/identikey-core-quf.3/design-draft.md`) into this change and lock forks R1, R2, R3, and B1 to the recommended options.
- [x] ASK/architecture R1: Reconcile D5, R1, R3 and G7 with ADR-007 decision 4: name the currently accepted resolver set as the source of the fresh K=2 read required before a resolver-set change; do not count a proposed replacement host or cached head to bypass that requirement.
- [x] ASK/architecture R1: State that at N=2 operator withholding blocks resolver relocation as well as other consequential operations; remove the promise of relocation as an available outage remedy, and describe proactive relocation while the existing threshold is available. Carry that limit into the spec delta, staged ADR text and quf.9 release-document obligation. Any different escape must be an explicit reviewed ADR change.
- [x] ASK/architecture R1: Extend quf.7/G7 evidence with an N=2 relocation attempt while one declared host withholds (refusal, no record signed), and successful relocation with a fresh threshold from the existing set. If claiming relocation with the operator withheld, demonstrate it from an already-declared three-host set with two available independent hosts.
- [x] Fresh advise after preparation (astra-arch-review, reviews/2026-12-03-r2-advise.md, accept)

## Handoffs (not this change's checkboxes)

- quf.4: shared verifier evidence in design section 5, including the three extra fixtures.
- quf.5: writer tests, device-key unavailability, hardware P-256 public-key format check before the first such key is stored, publication to every declared host.
- quf.6: no passkey, session, or OP action writes or authorizes a native record.
- quf.7: independent host, three-host withheld-operator read, floor refusal, disagreement, stale restore, backup-is-not-a-host, record-level resolver-set change.
- quf.8: J1 succeeds; a remote-origin request is refused; no J5 route.
- quf.9: integrated re-run, host-operator statement, documents, deployment procedure not executed.
- zan.5: close on the named quf.4 commit. Parent adds the dependency and retires the "deferred from v1" title. This change does not edit beads.
- Fold: apply `adr-amendments.md`. Do not fold from this node.
