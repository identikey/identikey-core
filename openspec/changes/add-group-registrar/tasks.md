# Tasks

- [x] F1 decided by the campaign's orchestrator (`design.md`, "F1, unreadable first"): option (a), (b), or (c). Record it in `steer.md`, and under (c) narrow the delta as `design.md` says. Done 2026-12-02: (a), DECISION 6, recorded in `steer.md`; the protocol function is `why_unreadable` at identikey-protocol `84d0f51`. The delta needed no change.
- [ ] Advise on this change by `astra-arch-review` before `act`.
- [ ] Add `identikey-group` to `[workspace.dependencies]` (git, branch `main`), move the lock for the protocol source to `84d0f51` or later once the orchestrator has pushed it, and run the workspace tests after the bump. Record any behaviour change as a decision, not a fix.
- [ ] Migration `0010_group_registrar.sql` (or the next free number) in `crates/identikey-keys/migrations`: the two tables and indexes of `design.md`.
- [ ] Crate `crates/identikey-groups`: module `wire` (shapes, `Error` and status table, path forms, body limit, closed-map reader, `Settled` reader) and module `registrar` (store, route logic, router, flag).
- [ ] Mount in `crates/identikey-server/src/main.rs`: read `IDENTIKEY_GROUP_REGISTRAR`, fail boot on any value but `1`, merge the router when on, 404 under the base path when off.
- [ ] One test per registrar case of profile section 11, under its name, against real Postgres, plus the scenarios of the delta that are not cases (flag, body limit, proposal limit, two deliveries at once).
- [ ] Regenerate `.sqlx/` with `cargo sqlx prepare --workspace -- --all-targets` against `identikey-core-sqlx` with the migration applied, and commit it.
- [ ] `cargo clippy` and `cargo test` for the workspace green against real Postgres; format only the files this change wrote.
- [ ] Add the two env variables' notes to the repository `CLAUDE.md` (flag, base path, how to run the registrar tests).

Out of scope, not owed here:

- The witness (node rd3.3), the managed approval ceremony (rd3.5), the `ikey group` client (rd3.4).
- Enabling the registrar on production, deploying, founding a real group.
- Caller authentication, per-caller rate limits, a configurable limit set.
- The second check of group standard §9.2 at the registrar, forgetting proposals, attaching a head, settling for a client.
