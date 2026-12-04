verdict: send-back

Independent implementation review, 2026-12-03, identikey-core-quf.6.
Reviewed commit `60aa5d3b76f64640b37f6bb6b000e227df631c35` against parent `7778416d322813fe712cb6b3497a69d1654064f6`, including the previous send-back and the implementation paths exercised by the amended tests. HEAD matches the requested commit. This is a source/assertion review; I did not execute Cargo, PostgreSQL tests, the hybrid benchmark, or sqlx prepare. Unrelated dirty files were excluded. Only this new review file was written; the prior review was not changed.

## Remaining proof hole

**P2 — the ingest-first test still does not establish that the lookup is waiting.** At `crates/identikey-keys/src/native_authority.rs:1919–1929`, the transaction `look` is moved into a task without recording its backend PID. The new predicate is:

```sql
WHERE NOT granted AND pid <> $1 AND locktype IN ('tuple', 'transactionid')
```

Here `$1` is the ingest PID. This fixes the original self-match against the ingest's advisory wait, but identifies any other waiting backend, not the lookup. `pg_locks` includes locks from other databases in the PostgreSQL cluster. Separate sqlx test databases do not isolate this query. The concurrent sibling/genesis/enrollment tests in this same test module can supply precisely these transaction-ID waits when tests run concurrently; the supplied test command does not request serial execution.

A passing counterexample remains possible: another test has an ungranted transaction-ID lock; the spawned lookup has not reached its head query; `wait_bound` returns on the other test; the advisory lock is released and ingest commits; only then does the lookup read sequence 2 and deny auth. Every assertion passes without exercising the claimed wait. This is the outstanding requirement from owed fix 3, not a style objection or an assertion that the production FOR UPDATE is incorrect.

The narrow repair is to read `pg_backend_pid()` through `look` before moving it into the task, and require an ungranted tuple/transaction-ID lock for that exact PID before unlocking the ingest. Checking that the ingest PID is in `pg_blocking_pids(lookup_pid)` would make the dependency explicit. Merely excluding the ingest PID, or filtering only by database, is weaker than identifying the lookup. The lookup-first branches also use an unrestricted `pg_locks` count; use participant-specific synchronization there as part of the same proof repair. Preserve the exact new-head and privilege assertions.

Under the stated review rule this second send-back stops the node. I have not changed node state or started implementation.

## Mapping of every prior Partial or Fails item

All source references below are to `crates/identikey-keys/src/native_authority.rs` at the reviewed commit. “Closed” means the new assertions, read with the existing implementation/schema, close the stated gap; it does not mean I independently executed them.

| Prior checked item | r2 assessment |
| --- | --- |
| restart — Partial | **Closed.** `restart_superseded_conflict_and_pending_pin` saves the complete `HeadStatus` and `Authority` after three records, compares both through a new store, then requires the fourth successor to be Accepted with head sequence 4. `HeadStatus` equality includes status, sequence, digest, handoff, fork, evidence count and the complete pin tuple. |
| restart, each state — Partial | **Closed for the owed head/pin and replay gaps.** The superseded head is saved and compared in full across a new store, explicitly including no pin. The pending pin compares `(2, [7; 32])` and the full head across reconstruction. Conflict retains both distinct rivals and the handoff through a new store, has fork sequence 2, and denies authority. Public combined history is fed through NativeState in chain/handoff/evidence order; a later distinct rival through the new store returns Retained, exercising internal replay of the combined state. There is no new direct before/after Authority equality assertion while still superseded; terminal authority absence is also supported by the unchanged schema constraint and lookup implementation, rather than claiming such an assertion exists. |
| concurrent siblings — Partial | **Closed.** `concurrent_siblings_conflict_and_restart` now explicitly runs A-then-B and B-then-A, asserting one sequence-2 chain row, one evidence row, conflict and no authority. The existing repeated concurrent-pair tests remain. |
| idempotency — Partial | **Closed.** `idempotent_retry_and_key_reuse` compares the full head after retry and after IdempotencyKeyReuse. Total record counts before/after retry are equal and equal one; the supplied key has one attempt row; final chain length remains one. |
| revoked auth after revocation wins — Partial | **New privilege-removal case present; synchronization caveat above.** The lookup holds auth, a successor narrows the same key to sign-only, sequence remains 1 while the lookup transaction is held, then ingest returns Accepted and the next lookup denies auth and allows sign. The wait predicate is not tied to that ingest backend, so concurrent unrelated waits can weaken this ordering proof too. Expiry's existing 4/5 boundary remains sufficient. |
| lookup waits for ingest — Partial | **Still open, sole blocking finding above.** The advisory waiter PID is captured and excluded; exact Active sequence 2 and denied auth are asserted. An ungranted lock belonging to an arbitrary different backend does not prove the lookup waited. |
| conflict persistence — Partial | **Closed.** A signed sequence-3 handoff uses the accepted sequence-2 record's digest as prev, returns Rejected(frozen), leaves chain/evidence lengths and head digest unchanged, leaves no handoff, and a new store returns the same complete conflicted head. Existing immutable-record triggers support the unchanged stored history. |
| wrong pin, atomic refusal — Partial | **Closed.** `pins_nonempty_immutable_and_bad_runs` constructs three-record runs with a valid prefix and a bad middle signature, bad middle prev, or middle next commitment incompatible with the final record. Each installed sequence-3 pin is the actual digest of its intended final record, so a separate incorrect final pin no longer masks the defect. Every case asserts zero records of any kind, zero head sequence and no authority. |
| pin on non-empty store — Partial | **Closed.** Refusal compares full HeadStatus, chain length, the sole unsigned record, its signature algorithm and bytes, plus absence of handoff/evidence. This fixture has one signature, so the byte comparisons cover its entire stored history. |
| collision, hosted first — Partial | **Closed for no-native-remnants.** Direct counts now require zero heads, records and attempts, and the hosted account remains under its original XID. The account assertion reads XID, not every account column; unchanged account contents also follow from the inspected collision path, which rolls back without updating accounts. It should not be described as a full account-row byte comparison. |
| collision, concurrent — Partial | **Closed.** Both winner branches check heads and attempts. Hosted winner has zero native records/heads/attempts and one account; native winner has one record, one head, zero accounts and zero attempts. Existing enrollment-count and winner/loser outcome assertions remain. |
| failed write publishes no head — Partial | **Closed.** `rejected_genesis_reserves_nothing_and_failed_commit` uses AFTER INSERT, DEFERRABLE INITIALLY DEFERRED. There is no SET CONSTRAINTS forcing early evaluation. On this valid successor path, apply inserts the record, writes the head and attempt, then commits. The test requires StoreError::Sql, head sequence 1, genesis-only history with original bytes, and no attempt for the supplied key. The deliberate trigger failure is now at COMMIT. |
| public history — Partial | **Closed.** `public_history_and_classical_policy` compares both records' unsigned bytes, signature counts, algorithms and bytes; both fixtures have one signature. The second verifier's status, sequence and hex head digest match. The restart test separately feeds combined chain, handoff and evidence through NativeState and checks outcomes, status and head digest; later ingest exercises the store's stricter replay summary checks. |
| table names stay in module — Fails | **Closed.** The scan starts two directories above the crate manifest, visits workspace Rust/SQL, skips target/node_modules/dot directories and other extensions, and permits the module plus migrations 0014 and 0015. Migration 0014 has no diff against the parent. The allowlist remains basename-based, as before; this is not a new send-back. |

The prior xid-update item was already Covered, with an optional rollback assertion. The new assertions now require the original account to remain and no account at the native XID. The previously accepted amendment remains correct: superseded-to-conflict is permitted, superseded-to-active is prohibited, conflict stays terminal, and handoff/evidence coexist.

Owed fixes 1 and 2 are closed. Owed fix 3 is partly closed (correct failure exclusion, exact result and new privilege case), but the participant-specific wait proof remains open. Owed fix 4's other assertion additions are sufficient as mapped above; no style or coverage expansion is requested.

## Execution provenance and retained obligations

The author reports clippy with warnings denied and 14 native-authority tests passing offline with hybrid_policy skipped. These are reported execution results, not reviewer reruns and not a substitute for the missing synchronization assertion. The 1,000-record hybrid test is unchanged and was not rerun; sqlx prepare was not rerun, migration 0015 was already applied, and this amendment adds no query macros.

No new .6 history bound is required. quf.7 must provide admission control before this internal ingest API, bounding aggregate and per-XID expensive replay work; quf.8 must set caller transaction lock_timeout for bounded lookup waits/Busy. The prior 74,627 ms measurement is ingest replay under the head lock (including the row load inside replay), not login verification. Lookup does not replay but can wait behind it.

Protocol revision `1da223aaea47bb40494d1a5f902a0e959a033b4a` remains pinned and local-only. Publication/reproducibility remains disclosed; no push was requested or performed.
