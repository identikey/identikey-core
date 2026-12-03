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

- [ ] Fresh independent architecture review of this change. Not done.
      The reader is not the author's vendor.
- [ ] Activation. Needs the human or the campaign grant; the banner in
      `proposal.md` stays PENDING until then.

## Implementation (builder, after acceptance)

- [ ] Move `identikey-auth` in `Cargo.lock` to protocol
      `1da223aaea47bb40494d1a5f902a0e959a033b4a`. Run the existing
      workspace tests before adding anything.
- [ ] `crates/identikey-keys/migrations/0014_native_authority.sql`:
      tables, checks, triggers, the `accounts` trigger, the backfill.
- [ ] `crates/identikey-keys/src/native_authority.rs`: the surface of
      `design.md` section 13. No `dcbor::CBOR` held across an `.await`.
- [ ] Map SQLSTATE `IKA01` to a typed `StoreError` in `KeysStore`.
- [ ] Regenerate `.sqlx/` against `identikey-core-sqlx` and commit it.
- [ ] Measure replay at 1,000 records with ML-DSA-87 control and record
      the figure in the result.

### Postgres tests

Real Postgres through `#[sqlx::test]` and the existing `MIGRATOR`.
Records are signed in the test with real Ed25519 and ML-DSA-87 keys and
go through `NativeState`. A test that only loads fixture bytes does not
count for any item below. No test resets or drops a shared database.

- [ ] **restart**: ingest genesis and two successors; a new
      `NativeAuthority` over the same database gives the same status,
      head, pin, and authority, and accepts the next successor.
- [ ] **restart, each state**: the same for a superseded XID, a
      conflicted XID, and a XID with a pending pin.
- [ ] **concurrent siblings**: two valid different successors at one
      sequence, submitted from two tasks at once, many rounds. Always
      exactly one `chain` row at that sequence, one `evidence` row,
      status `conflict`, no authority. The same end state in both
      arrival orders.
- [ ] **concurrent genesis**: two valid different genesis records for
      one XID at once. One enrollment, status `conflict`.
- [ ] **concurrent same record**: the same successor from two tasks.
      One `accepted`, one `duplicate`, one row.
- [ ] **idempotency**: same key and same bytes returns the first
      outcome with no new row; same key and other bytes is
      `IdempotencyKeyReuse` with the head unchanged; a rejected
      candidate stores no key; no key and same bytes is `duplicate`.
- [ ] **revoked auth after revocation wins**: a successor drops an
      operational key. With the ingest committed first,
      `authority_for_update` does not permit that key. With a lookup
      holding the lock first, the ingest waits, then commits, and the
      next lookup does not permit it. The same for an entry that keeps
      the key and drops `auth`, and for `not_after` passing.
- [ ] **lookup waits for ingest**: a lookup started while an ingest
      holds the lock returns the new head, never the old one.
- [ ] **conflict persistence**: after a rival, no later record or
      handoff is accepted (`frozen`), the status never leaves
      `conflict`, and this holds after a restart. A second rival is
      `retained`.
- [ ] **wrong pin, atomic refusal**: a pinned run with a wrong final
      digest, and runs with a bad signature, a bad link, and a broken
      commitment in the middle. Each leaves zero record rows, the head
      at zero, and no authority. An ordinary ingest while the pin is
      pending is `pin-required` and stores nothing.
- [ ] **pin on a non-empty store**: `install_pin` for a XID holding any
      record is refused and changes nothing; a second different pin is
      `pin-immutable`.
- [ ] **authority-mode collision, hosted first**: a valid v2 genesis
      for a XID with an `accounts` row is refused, with no native row
      of any kind.
- [ ] **authority-mode collision, native first**: an `accounts` insert
      for a native XID fails with the typed error, through `KeysStore`
      and through plain SQL.
- [ ] **authority-mode collision, xid update**: with triggers enabled,
      `UPDATE accounts SET xid` onto a native XID fails, and a
      `custody_records` insert for that XID then fails.
- [ ] **authority-mode collision, concurrent**: a genesis and an
      account insert for one XID at once, many rounds. Exactly one
      mode, and the loser left nothing.
- [ ] **rejected genesis reserves nothing**: a genesis with a bad
      signature leaves no enrollment; a hosted signup for that XID then
      succeeds.
- [ ] **failed write publishes no head**: force the commit to fail
      (a trigger in the test database, or a dropped connection). The
      call returns an error, the head row is as before, and
      `public_history` shows no new record.
- [ ] **policy flip keeps history**: ingest a classical chain under
      `true`; under `false` the lookup gives no authority, every row is
      still there, a classical successor is `classical-unsound` and
      stores nothing; under `true` again authority returns. A hybrid
      head keeps authority under `false`.
- [ ] **no private material**: the four tables have exactly the columns
      of `design.md` section 2; a native XID has no `accounts`,
      `credentials`, or `custody_records` row and cannot be given one.
- [ ] **immutability**: `UPDATE` and `DELETE` on records and
      enrollments fail; the head row cannot move back or leave
      `conflict`.
- [ ] **every rival kept**: after 32 retained rivals at a late
      sequence, a valid rival at an earlier sequence is stored, lowers
      `fork_seq`, and is present in `public_history` after a restart.
- [ ] **corrupt register**: a hand-inserted row the verifier does not
      accept makes ingest fail as `Corrupt` with no write.
- [ ] **public history**: byte-exact unsigned records and signatures in
      order; a second verifier fed that history reaches the same
      summary; no idempotency key or hosted field in the value.
- [ ] **table names stay in the module**: a source scan finds the four
      table names only in `native_authority.rs`, the migration, and
      tests.

### Not this node

- Routes, rate limits, publication, the login-ready gate: quf.7.
- `authority_for_update` callers, sessions, provenance: quf.8.
- Operator note on restores (`design.md` section 11): quf.9.
- Protocol accessor for operational entries: follow-up in
  `identikey-protocol`.
- Fold and living specs: the orchestrator.
