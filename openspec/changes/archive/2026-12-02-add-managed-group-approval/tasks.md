# Tasks

- [x] Advise on this change by `astra-arch-review` before `act` (rigor architecture, blast custody). Accepted at `ddc85e6` on the second read (`reviews/2026-12-02-advise-2.md`), no required changes.
- [x] Required changes 1 to 3 of the first advise (`reviews/2026-12-02-advise.md`, send-back at `2626253`), and its notes. Done 2026-12-02 in `design.md` (B9, "What has and has not been checked", F5, F9, Retrieve, "Rows that never finish") and the delta.
- [x] Spike: the WebAuthn challenge can be the consent digest. `identikey_keys::authentication_state_with_challenge` and the test `group_approval_assertion_signs_the_derived_challenge` in `crates/identikey-server/src/ceremonies.rs`, passing 2026-12-02.
- [x] Dependency `identikey-group-client` at the protocol lock (and `identikey-group` for `identikey-keys`); `cargo deny check`: bans, licenses, and sources pass; advisories fails on a yanked `pin-project-lite`, which was in `Cargo.lock` before this change (the lockfile diff is additions only).
- [x] Migration `0013_group_approval.sql` (or the next number free in both `crates/identikey-keys/migrations` and `identikey_keys::MIGRATOR`, whose inline version 10 has no file; check both just before commit): the table, its constraints, the index, the update trigger, the truncate trigger of `design.md`.
- [x] `crates/identikey-keys/src/group_approval.rs`: begin steps B1 to B10, the transcript and its vector, the page's data, finish steps F1 to F12 for `a3` and `dev`, retrieve, the key lookup, prune.
- [x] The 32-byte guard in the responder's signing path, and the two unit tests beside `bind_signing_bytes` and the call to `signing_payload`.
- [x] `crates/identikey-server/src/group_approval.rs`: the flag (`IDENTIKEY_GROUP_APPROVAL` exactly `1` or boot fails), the mount outside `spa_cors`, the six routes, `finish/dev` only with `IDENTIKEY_DEV_LOGIN` exactly `1`, the hosted page, the subcommand `group-approval prune`.
- [x] One test per scenario of the delta, under its name, against real Postgres. The node's acceptance tests are "Approver signs after a bound assertion", "Assertion for another entry", "Stale assertion", and "Cookie alone". Each fixture chain is checked by the verifier inside the test before it is used.
- [x] Regenerate `.sqlx/` with `cargo sqlx prepare --workspace -- --all-targets` against `identikey-core-sqlx` with the migration applied, and commit it if it changed. `cargo sqlx prepare --workspace --check` passes with `.sqlx/` unchanged: the ceremony's queries are runtime `sqlx::query`.
- [x] `cargo clippy` and `cargo test` for `identikey-keys` and `identikey-server` green against real Postgres; format only the files this change wrote or changed.
- [x] ADR-015 in `docs/ARCHITECTURE.md`, as `design.md` says.
- [x] A note in the repository `CLAUDE.md`: the flag and base path, which key signs, how the assertion is bound, how a script drives the ceremony locally with `finish/dev`, the table, the prune command and what is and is not bounded about storage, how to run the tests.

By eye (the human's, not owed by `act`):

- [ ] Read ADR-015 and the page, and decide whether `IDENTIKEY_GROUP_APPROVAL` is turned on for `auth.identikey.me`. Begin is unauthenticated and has no rate limit: only the number of live attempts for an account (8) and the size of one bundle (262,144 bytes) are bounded, a row can be about 340 KB, and expired rows pile up until the operator prunes. Production needs a rate limit or a quota first.

Out of scope, not owed here:

- Posting a signature to a registrar or a witness, settling, any change to the registrar or the witness.
- An A4 proof, replacing a seat's key before a climb (FACT 19), Schnorr-era accounts.
- A way for `ikey group` to write an entry whose proposer's key is managed (`steer.md`).
- Deploying, or setting the flag on the production guest.
