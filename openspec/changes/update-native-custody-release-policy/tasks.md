# Tasks

- [x] Adopt the Fable 5.2 draft (`groups/identikey-core-quf.3/design-draft.md`) into this change and lock forks R1, R2, R3, and B1 to the recommended options.
- [ ] Fresh advise after preparation

## Handoffs (not this change's checkboxes)

- quf.4: shared verifier evidence in design section 5, including the three extra fixtures.
- quf.5: writer tests, device-key unavailability, hardware P-256 public-key format check before the first such key is stored, publication to every declared host.
- quf.6: no passkey, session, or OP action writes or authorizes a native record.
- quf.7: independent host, three-host withheld-operator read, floor refusal, disagreement, stale restore, backup-is-not-a-host, record-level resolver-set change.
- quf.8: J1 succeeds; a remote-origin request is refused; no J5 route.
- quf.9: integrated re-run, host-operator statement, documents, deployment procedure not executed.
- zan.5: close on the named quf.4 commit. Parent adds the dependency and retires the "deferred from v1" title. This change does not edit beads.
- Fold: apply `adr-amendments.md`. Do not fold from this node.
