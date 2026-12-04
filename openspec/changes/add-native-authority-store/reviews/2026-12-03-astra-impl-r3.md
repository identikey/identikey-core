> **ADVISE:** accept
> **READER:** astra-arch-review

Independent implementation recheck for `identikey-core-quf.6`, 2026-12-03. Reviewed HEAD `2b856a2c406905624e26c4c9910d49862f56e9c8` against its parent `21df300`, after reading both implementation reviews (`2026-12-03-astra-impl.md` and `2026-12-03-astra-impl-r2.md`). The current module matches HEAD. Production implementation attribution remains Grok; this narrow test correction is root's. I worked independently, without children. This verdict closes r2's sole outstanding synchronization proof gap; it does not reopen the settled contract review or certify production readiness.

No blocking defect found. Parent may check the fresh impl-r3 task.

## Synchronization proof

Source anchors below refer to `crates/identikey-keys/src/native_authority.rs` at the reviewed HEAD.

- **Actual ingest participants (1707–1719):** each ingest gets a separate pool with `max_connections(1)`, using the test database's connection options. Its backend PID is queried from that pool before moving the store into the task. No other test shares that pool. The ensuing transaction uses its sole connection; a connection replacement would make the recorded PID stale and fail the wait assertion, rather than permit an unrelated test's waiter to satisfy it.
- **Exact dependency (1722–1741):** the predicate requires an ungranted lock for the specified waiter PID and the specified blocker in `pg_blocking_pids(waiter)`. A different test's tuple/transaction-ID waiter cannot satisfy it. Merely observing the ingest's advisory wait also cannot satisfy the later lookup predicate. The participants remain held until the corresponding predicate succeeds; a deadline fails the test instead of advancing it.
- **Lookup first, key removal (1764–1796):** the lookup transaction acquires authority before its own PID is read. The test establishes `revoke_pid` blocked by `hold_pid`, observes sequence 1 while that lookup transaction remains open, and only then commits it. Ingest must return Accepted; a subsequent lookup must deny auth and return Active sequence 2. The dependency and outcome are both asserted.
- **Lookup first, privilege removal (1813–1848):** the same construction binds `narrow_pid` to `hold_priv_pid`. Sequence 1 remains visible before releasing the lookup transaction; ingest must return Accepted, and the next lookup denies auth while retaining sign for the same key. The prior assertions are preserved.
- **Ingest first (1865–1919):** the trigger stops the head UPDATE at advisory lock 740740. The holder PID is read through the held connection, and the first predicate establishes the known ingest backend blocked by that holder. Ingest has already acquired the head lock (`apply`, 3007; head write at 3062). The lookup PID is then read through the actual transaction subsequently moved into the lookup task. The second predicate requires this lookup backend to be blocked by that ingest backend before the advisory lock is released. The lookup's head read uses FOR UPDATE (787–798). Ingest must return Accepted, and the waiting lookup must return Active sequence 2 with auth denied. This excludes r2's counterexample where the lookup begins only after ingest commits.

The fresh-BEGIN case remains separate and intact (1755–1760): `authority_for_update` is called immediately after `pool.begin()`, without a preparatory PID query or transaction-ID probe. The later participant PID queries do not weaken that assertion. Expiry assertions at 1929–1935 also remain intact.

## Scope and execution provenance

The Rust diff changes test helpers and synchronization inside the existing lock-order test, and removes only a `#[cfg(test)]` clone helper. It changes no production behavior, migrations, or `.sqlx` cache. Existing result/privilege assertions and the restart tests remain unchanged; r2's already-closed findings remain closed. The other changed file is the parent's task reconciliation; I did not edit it.

I independently executed against real local PostgreSQL, using sqlx-created test databases and no shared-database reset:

```sh
DATABASE_URL="postgres://$USER@localhost:5432/identikey-core-sqlx" PGUSER="$USER" cargo test -p identikey-keys --lib fresh_transaction_lock_both_orders --offline
```

Result: exit 0; **1 passed, 0 failed, 152 filtered out**, test execution 0.38s. This execution supports the source-based dependency proof above; a green result alone was not the acceptance criterion.

Parent separately reports the targeted test passing and `cargo test -p identikey-keys --lib native_authority --offline -- --skip hybrid_policy_keeps_authority_and_replay_1000` passing **14 tests concurrently**. That broader run is parent-reported, not my rerun. I did not rerun the unchanged 1,000-record hybrid benchmark, sqlx prepare, or clippy.

Only this review report was written by me; no code, tasks, beads, commit, or push changes were made. Unrelated dirty workspace files were excluded.

## Retained obligations

Acceptance closes the outstanding `.6` implementation-review proof gap only. `.7` must bound aggregate and per-XID expensive ingest/replay work before calling this internal API; `.8` must provide caller transaction `lock_timeout` for bounded lookup waits/Busy. Runtime integration, CI reproducibility of the local-only protocol pin `1da223aaea47bb40494d1a5f902a0e959a033b4a`, and release deployment remain outstanding. The prior 74,627 ms measurement concerns ingest replay under the head lock, including replay's row load, not login verification. Lookup does not replay but can wait behind ingest. This is not a claim that the system is ready for production.
