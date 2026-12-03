# Tasks

- [x] Advise on this change by `astra-arch-review` before `act` (rigor architecture, blast durability). Accepted at `1b86837` on the third read (`reviews/2026-12-02-advise-3.md`), no required changes.
- [x] Required changes 1 to 6 of the first advise (`reviews/2026-12-02-advise.md`, send-back at `2274276`). Done 2026-12-02 in `design.md` ("After the first advise") and the delta. Admission no longer refuses a tip that does not name the key, on the orchestrator's note.
- [x] Required change 1 of the second advise (`reviews/2026-12-02-advise-2.md`, send-back at `23634cf`): a valid chain for the second `witness-admission` fixture. Done 2026-12-02 by DECISION 12 (orchestrator, `steer.md`), with both successor chains walked in `design.md`.
- [x] Migration `0012_group_witness.sql` (or the next number free in both `crates/identikey-keys/migrations` and `identikey_keys::MIGRATOR`, whose inline version 10 has no file; check both just before commit): the four tables, constraints, index, and two triggers of `design.md`.
- [x] Crate-private module `check` in `crates/identikey-groups`: move `check`, `read_keys`, `wants_signatures`, `rejected`, `established`, and the chain replay out of `registrar/mod.rs` unchanged. The registrar's tests pass untouched.
- [x] `wire`: readers for the head request, the custody request, and the `LogBundle` container; writers for the head map and the custody answer.
- [x] Module `witness`: config and key (load, create, enrol, the boot checks), the store, the settle, head, delivery, read, service, and custody routes, inspection, recovery, the `Custodian` trait, the probe and the signature counter, and `admit`, `start_recovery`, `end_recovery`, `status`.
- [x] Server: `with_group_witness` beside `with_group_registrar` in `crates/identikey-server/src/main.rs`, the flag (`IDENTIKEY_GROUP_WITNESS` exactly `1` or boot fails), the subcommands `group-witness admit | start-recovery | end-recovery | status` dispatched like `group-registrar`, and the server's `Custodian` (OP signing keys, managed account keys).
- [x] One test per witness case of profile section 11, under its name, over HTTP against real Postgres, plus the scenarios of the delta that are not cases: mount and flag, wire conventions, key and enrolment, the three store-level scenarios, unsafe database settings, founding entry with no key at its place, the two successor fixtures, unreadable entry with a tempting sequence, admission with a head and behind the naming entry, founding limit, earlier gates win over unreadable, delivered founding entry of another group, admission with a chain that ends elsewhere, operator starts recovery, custodian fails.
- [x] Regenerate `.sqlx/` with `cargo sqlx prepare --workspace -- --all-targets` against `identikey-core-sqlx` with the migration applied, and commit it.
- [x] `cargo clippy` and `cargo test` for `identikey-groups` and `identikey-server` green against real Postgres; format only the files this change wrote or changed.
- [x] ADR-014 in `docs/ARCHITECTURE.md`, as `design.md` says.
- [x] A note in the repository `CLAUDE.md`: the flag and base path, the key variable and file, the tables, the subcommands, recovery and what a restore means, the clock duty, how to run the witness tests.

By eye (the human's, not owed by `act`):

- [ ] Read ADR-014 and decide whether the witness is turned on for `auth.identikey.me`, and with which key.

Out of scope, not owed here:

- The managed approval ceremony (rd3.5), the `ikey group` client (rd3.4), any change to the registrar's routes, tables, or answers.
- A production witness key, enabling the witness on production, deploying, founding a real group.
- More than one witness key, a key change under a register, the registrar's `witnesses` hint, an index of managed keys for custody.
