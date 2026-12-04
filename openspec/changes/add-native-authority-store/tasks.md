# Tasks

## Architecture (this draft is the contract)

- [x] Read the accepted inputs: authority contract sections 11 and 12,
      release policy quf.6 obligations, verifier source at protocol
      `1da223a`, browser profile sections 4, 8 and 9, FACT14.
- [x] Schema: four tables, one on-disk migration `0014`, clear of
      inline migration 10 (`design.md` section 2).
- [x] Enrollment: one mode per XID by primary key, trigger on
      `accounts`, both collision directions, rollback of a rejected
      genesis (section 3).
- [x] Ingest transaction, outcome table, durability (section 4).
- [x] Rebuild by replay, and why replay passes `classical_sound = true`
      (section 5).
- [x] Pins and pinned runs; a store holding a prefix cannot take a pin
      (section 6).
- [x] Idempotency key rules (section 7).
- [x] Authority lookup, lock mode, order against revocation, caller
      rules (section 8).
- [x] DECISION 1 on operational entries (`steer.md`, section 9).
- [x] Public history, status, limits (section 10).
- [x] What cannot author a native record (section 11).
- [x] Open forks named for the reader (section 14).

## Before implementation

- [x] Fresh independent architecture review of this change.
      The reader is not the author's vendor. Schema contract accepted
      by Astra r2 (`reviews/2026-12-03-astra-advise-r2.md`). That
      accept is the schema, not the implementation.
- [x] Activation. The campaign grant set the banner to ACTIVE BUILD.

## Implementation (builder, after acceptance)

- [x] Move `identikey-auth` in `Cargo.lock` to protocol
      `1da223aaea47bb40494d1a5f902a0e959a033b4a`. The rev is local to
      this machine until the protocol repository is published. Existing
      workspace tests were not re-run as a separate step before the
      store landed; the store tests below are the check that ran.
- [x] `crates/identikey-keys/migrations/0014_native_authority.sql`:
      tables, checks, triggers, the `accounts` trigger, the backfill.
- [x] `crates/identikey-keys/src/native_authority.rs`: the surface of
      `design.md` section 13. No `dcbor::CBOR` held across an `.await`.
      `authority_for_update` takes `&mut sqlx::Transaction<'_, Postgres>`.
      A connection outside a transaction cannot call it. `NoTransaction`
      is gone.
- [x] Map SQLSTATE `IKA01` to a typed `StoreError` in `KeysStore`.
- [x] `.sqlx/` checked with `cargo sqlx prepare --check` against
      `identikey-core-sqlx` after `MIGRATOR` applied versions 10, 13,
      and 14. No cache diff.
- [x] Replay of 1,000 ML-DSA-87 records, measured around `replay` after
      the rows were loaded: 74,627 ms (`hybrid_policy_keeps_authority_and_replay_1000`).
      That figure is ingest work under the head lock. Lookup does not
      replay. quf.7 must admit or cheaply reject a candidate before
      `ingest_candidate`. The store does not truncate or skip
      verification to hide the cost.

### Postgres tests

Real Postgres through `#[sqlx::test]` and the existing `MIGRATOR`.
Records are signed in the test with real Ed25519 and ML-DSA-87 keys and
go through `NativeState`. A test that only loads fixture bytes does not
count for any item below. No test resets or drops a shared database.

Evidence is `cargo test -p identikey-keys --lib native_authority` on
2026-12-03. The hybrid replay case finished in 167s and is named below.
Checked items are the assertions that ran, not a claim that six older
tests covered this list.

- [x] **restart**: ingest genesis and two successors; a new
      `NativeAuthority` over the same database gives the same status,
      head, pin, and authority, and accepts the next successor.
- [x] **restart, each state**: status, head, pin, and authority survive
      a new store for a superseded XID, a conflicted XID, and a pending
      pin. A valid rival after `superseded` is retained, the head
      becomes `conflict`, the handoff stays, and authority stays
      absent. `superseded` cannot be updated back to `active`.
- [x] **concurrent siblings**: two valid different successors at one
      sequence, submitted from two tasks at once, many rounds. Always
      exactly one `chain` row at that sequence, one `evidence` row,
      status `conflict`, no authority. The same end state in both
      arrival orders.
- [x] **concurrent genesis**: two valid different genesis records for
      one XID at once. One enrollment, status `conflict`.
- [x] **concurrent same record**: the same successor from two tasks.
      One `accepted`, one `duplicate`, one row.
- [x] **idempotency**: same key and same bytes returns the first
      outcome with no new row; same key and other bytes is
      `IdempotencyKeyReuse` with the head unchanged; a rejected
      candidate stores no key; no key and same bytes is `duplicate`.
- [x] **revoked auth after revocation wins**: a successor drops an
      operational key. With the ingest committed first,
      `authority_for_update` does not permit that key. With a lookup
      holding the lock first, the ingest waits, then commits, and the
      next lookup does not permit it. The same for an entry that keeps
      the key and drops `auth`, and for `not_after` passing.
- [x] **lookup waits for ingest**: a lookup started while an ingest
      holds the lock returns the new head, never the old one.
- [x] **conflict persistence**: after a rival, no later record or
      handoff is accepted (`frozen`), the status never leaves
      `conflict`, and this holds after a restart. A second rival is
      `retained`.
- [x] **wrong pin, atomic refusal**: a pinned run with a wrong final
      digest, and runs with a bad signature, a bad link, and a broken
      commitment in the middle. Each leaves zero record rows, the head
      at zero, and no authority. An ordinary ingest while the pin is
      pending is `pin-required` and stores nothing.
- [x] **pin on a non-empty store**: `install_pin` for a XID holding any
      record is refused and changes nothing; a second different pin is
      `pin-immutable`.
- [x] **authority-mode collision, hosted first**: a valid v2 genesis
      for a XID with an `accounts` row is refused, with no native row
      of any kind.
- [x] **authority-mode collision, native first**: an `accounts` insert
      for a native XID fails with the typed error, through `KeysStore`
      and through plain SQL.
- [x] **authority-mode collision, xid update**: with triggers enabled,
      `UPDATE accounts SET xid` onto a native XID fails, and a
      `custody_records` insert for that XID then fails.
- [x] **authority-mode collision, concurrent**: a genesis and an
      account insert for one XID at once, many rounds. Exactly one
      mode, and the loser left nothing.
- [x] **rejected genesis reserves nothing**: a genesis with a bad
      signature leaves no enrollment; a hosted signup for that XID then
      succeeds.
- [x] **failed write publishes no head**: force the commit to fail
      (a trigger in the test database, or a dropped connection). The
      call returns an error, the head row is as before, and
      `public_history` shows no new record.
- [x] **policy flip keeps history**: ingest a classical chain under
      `true`; under `false` the lookup gives no authority, every row is
      still there, a classical successor is `classical-unsound` and
      stores nothing; under `true` again authority returns. A hybrid
      head keeps authority under `false`.
- [x] **no private material**: the four tables have exactly the columns
      of `design.md` section 2; a native XID has no `accounts`,
      `credentials`, or `custody_records` row and cannot be given one.
- [x] **immutability**: `UPDATE` and `DELETE` on records and
      enrollments fail; the head row cannot move back or leave
      `conflict`.
- [x] **every rival kept**: after 32 retained rivals at a late
      sequence, a valid rival at an earlier sequence is stored, lowers
      `fork_seq`, and is present in `public_history` after a restart.
- [x] **corrupt register**: a hand-inserted row the verifier does not
      accept makes ingest fail as `Corrupt` with no write.
- [x] **public history**: byte-exact unsigned records and signatures in
      order; a second verifier fed that history reaches the same
      summary; no idempotency key or hosted field in the value.
- [x] **table names stay in the module**: a source scan of workspace
      Rust and SQL finds the four table names only in
      `native_authority.rs`, `0014_native_authority.sql`, and
      `0015_native_authority_superseded_conflict.sql`.

### Not this node

- Routes, rate limits, publication, the login-ready gate: quf.7.
- `authority_for_update` callers, sessions, provenance: quf.8.
- Operator note on restores (`design.md` section 11): quf.9.
- Protocol accessor for operational entries: follow-up in
  `identikey-protocol`.
- Fold and living specs: the orchestrator.

## Parent reconciliation after implementation round 2

- [x] Replace cluster-wide lock-wait predicates with exact backend PID and
  `pg_blocking_pids` assertions for each lookup/ingest pair. Each ingest uses
  a dedicated single-connection test pool; the fresh-transaction case remains.
- [x] Re-run the targeted lock-order test and the concurrent non-hybrid native
  authority suite: 1 and 14 passed respectively. The unchanged 1,000-record
  hybrid benchmark is not rerun for this test-only correction.
- [x] Fresh implementation round-3 recheck accepted against `2b856a2`;
  `reviews/2026-12-03-astra-impl-r3.md` independently verifies exact backend
  blocking and reruns the targeted PostgreSQL test (1 passed).
