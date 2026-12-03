# Tasks

- [x] F1 decided by the campaign's orchestrator (`design.md`, "F1, unreadable first"): option (a), (b), or (c). Record it in `steer.md`, and under (c) narrow the delta as `design.md` says. Done 2026-12-02: (a), DECISION 6, recorded in `steer.md`; the protocol function is `why_unreadable` at identikey-protocol `84d0f51`. The delta needed no change.
- [ ] Advise on this change by `astra-arch-review` before `act`.
- [x] Required changes 1 to 4 of the first advise (`reviews/2026-12-02-advise.md`, send-back at `d7ede97`): unreadable at 5.5 step 4; the founding pool's turn (its drop rule replaced after the second advise); key elements deferred to the check; the candidate probe at 5.7 step 6. Done 2026-12-02 in `design.md` (see "After the first advise") and the delta. The non-blocking notes are taken too.
- [x] Required change 1 of the second advise (`reviews/2026-12-02-advise-2.md`, send-back at `57966cd`): a drop-time contract. Done 2026-12-02 by DECISION 8 (orchestrator, `steer.md`): the drop is a deletion under the group's turn, decided by the clock read after the lock; the pool's lock is a class of its own; the key-element note says it preserves step precedence. See `design.md`, "After the second advise", and the delta.
- [ ] Add `identikey-group` to `[workspace.dependencies]` (git, branch `main`), move the lock for the protocol source to identikey-protocol origin main at the time (`25d17a0` or later; the verifier source is unchanged since `84d0f51`), and run the workspace tests after the bump. Record any behaviour change as a decision, not a fix.
- [ ] Migration `0011_group_registrar.sql` (or the next number free in both the directory and `identikey_keys::MIGRATOR`, whose inline version 10 has no file) in `crates/identikey-keys/migrations`: the two tables and indexes of `design.md`.
- [ ] Crate `crates/identikey-groups`: module `wire` (shapes, `Error` and status table, path forms, body limit, closed-map reader, `Settled` reader) and module `registrar` (store, route logic, router, flag).
- [ ] Mount in `crates/identikey-server/src/main.rs`: read `IDENTIKEY_GROUP_REGISTRAR`, fail boot on any value but `1`, merge the router when on, 404 under the base path when off.
- [ ] One test per registrar case of profile section 11, under its name, against real Postgres, plus the scenarios of the delta that are not cases: flag, body limit, proposal limit, two deliveries at once, unreadable at step 4, earlier steps win over unreadable, bad key element waits for the check, candidate before size, founding pool at its edge (races across XIDs), founding proposal past 30 days not yet deleted, submitted again after deletion, and with an injected clock: a signature request delayed across the deadline with a cleanup run before it and with none, a clock that goes backwards at the cap (1,024 held, no deletion, `limit`, nothing resurrected), and both serialized orders of a deletion against a signature merge and against a settled founding delivery.
- [ ] Regenerate `.sqlx/` with `cargo sqlx prepare --workspace -- --all-targets` against `identikey-core-sqlx` with the migration applied, and commit it.
- [ ] `cargo clippy` and `cargo test` for the workspace green against real Postgres; format only the files this change wrote.
- [ ] Add a note on the one new flag `IDENTIKEY_GROUP_REGISTRAR` to the repository `CLAUDE.md` (the flag, the base path, how to run the registrar tests).

Out of scope, not owed here:

- The witness (node rd3.3), the managed approval ceremony (rd3.5), the `ikey group` client (rd3.4).
- Enabling the registrar on production, deploying, founding a real group.
- Caller authentication, per-caller rate limits, a configurable limit set.
- The second check of group standard §9.2 at the registrar, forgetting proposals, attaching a head, settling for a client.
