SEND-BACK

Third-round independent review, 2026-12-10. Reviewed core HEAD cbe93d5 and protocol HEAD 55ff7c3. Read both earlier reports and the relevant r5 contract, with D1–D7 option 1 and the conductor's amendments. Only this report was edited. Paths are relative to core unless prefixed protocol/.

Required items

D-1. Finish C5's heavy-ingest evidence.
`crates/identikey-server/src/native_history_tests.rs:3174`, especially 3198 and 3236; `crates/identikey-server/src/native_history.rs:2714` and 1961.
The route test occupies trial permits by hand, then occupies the heavy trial slot by hand. The two pool tests also hold permits without running a replay or store operation. These establish queue capacity, timeout, release, and semaphore scheduling. They do not establish the heavy-ingest fairness that round two explicitly kept required. The older test at native_history_tests.rs:1140 has the same limitation. None of these would fail if the stage-5 ingest call stopped using its heavy classification while trial admission remained correct.
Close with a route test that runs a heavy ingest, observes that it has entered the store while retaining its worker, queues another heavy request, and completes a different light identity before releasing the first. Exercise ingest queue exhaustion and wait expiry too. A bounded test-only barrier inside the real ingest path is sufficient; a 1,000-record hybrid benchmark is not required. Assert actual route outcomes and stored rows. Show that bypassing heavy admission breaks the check. This evidence needs another look; it is the only reason for SEND-BACK.

Follow-ups

- `crates/identikey-server/src/native_history.rs:1198,1315,1406,2434`: describe the counters as proof calls and record-verifier attempts, not exact cryptographic signature counts. A wrong secret increments proofs without verifying a signature. Replay precharges the full history even if replay stops early. Store replay is expressly excluded. The tested no-work branches are useful evidence, but this is not an end-to-end crypto counter.
- `crates/identikey-server/src/native_history.rs:1070,1195`: the delay, record-cap override, log capture, and accessor methods are test-only. The proof/record/ingest counters and Pace.took/spacing fields are compiled and written in production. Production does not read the new counters or these two pace fields to decide admission. Either gate diagnostic-only fields/increments or document their intentional overhead. The journey build warns that took and spacing are never read. No production delay/cap override was found.
- `crates/identikey-keys/src/native_authority.rs:578`: qualify the blanket claim that a failed commit leaves nothing behind. The inline comment at 643, standard, and operator document correctly distinguish a lost acknowledgement. Make the API comment equally precise.

C1–C6 status

| Item | Status | Evidence |
|---|---|---|
| C1 | Closed | Head read at native_authority.rs:646 precedes commit. Only construction of Ok follows it. Both boundary tests pass. |
| C2 | Closed, with operating-range advice below | LIMIT_RANGES, literal digits, duplicate-name refusal, checked arithmetic, cross-field checks and semaphore boot errors are present. |
| C3 | Closed under narrowed ruling | Request/source/load-only admission; one 409 body without Retry-After after proof starts; record cap after spending. Code, standard and test agree. |
| C4 | Closed | Written-port validation and numerical comparison agree with the standard. Nine added literal rows cover the reported grammar gaps. |
| C5 | Partial; D-1 | Locked-table and pacing checks are substantive. Counters establish the narrower work claims above. Queue tests still substitute permits for running heavy ingest. |
| C6 | Closed | Second resolver round added; conflict shape E retained; withheld-document explanation corrected; old signed bytes unchanged. |

Evidence and remaining contract checks

C1: `a_committed_chain_run_needs_nothing_after_the_commit` uses a one-connection pool and a queued connection thief. Reintroducing a pool-backed status read after commit can time out and fail the accepted/head assertion. Its ordering uses sleeps, so it is less deterministic than an explicit acquisition barrier. `a_chain_run_whose_commit_fails_stores_nothing` installs a deferred constraint trigger, makes COMMIT fail, checks no enrollment/head/records remain, removes the trigger, and proves the same run succeeds. These are meaningful tests, not assertions of prearranged return values. They do not simulate a lost COMMIT acknowledgement; that uncertainty is documented in standard section 7 and native-history-host.md:220.

C2: `native_history.rs:743–929` rejects non-digits, empty values, repeated names and out-of-range values. Conversion, cache multiplication, combined body budget and pacing multiplication are checked. The 10 ms floor, seed >= post body, <= 8 GiB combined body budget, burst <= rate, and identity evidence rate <= host rate are enforced. Pacing caps at one hour; queue wait caps at 60 seconds; minimum rate settings give waits no longer than one hour. Boot checks semaphore counts before construction at 1431. Tests cover boundaries, overflow, combinations and impossible semaphore counts.

C3: `native_history.rs:2388–2509` admits by socket source and global in-flight count, then bounds the body. It does not consult identity or ticket existence for those transport answers. Parsing/bearer failures also use not-synced. Successful proof spends the ticket before record count, key/chain checks, worker wait and authority reads. The new test verifies 413, 429, 503, their headers, uniform post-proof worker refusal, and ticket reuse after over-count. The 413 is empty and has no Retry-After; 429/503 carry it, as standard section 7 specifies. Varying ticket or XID cannot select a transport class at a fixed admission state. Combining those classes does not introduce a direct existence oracle. This is not a constant-time guarantee or a measurement of shared-load timing channels.

C4: `native_history.rs:144–168` checks the written port for 1–5 ASCII digits and <= 65535, accepts leading zeros, and compares numerically. Standard section 3 says the same. The nine new rows cover empty port (also with a path), six/seven digits, plus/space, padded default/nondefault ports and one digit. Existing rows cover 65535/65536. Port 0 remains allowed by this contract; it is not a usable listener destination. No new requirement to reject it is inferred.

C5: `nothing_before_step_seven_reads_the_authority_store` locks all six relevant authority/history tables against reads. Step-2–6 failures finish; the positive control blocks at step 7 and writes after unlock. This establishes the invariant for the exercised cases, reinforced by code order. `signature_work_is_counted_where_it_happens` establishes no host verifier attempt on malformed, unserved, duplicate and undeclared paths, and exposes genesis/repeated-proof costs, subject to the counter limitations above. Both pool tests establish bounded waiting and heavy/light permit separation. The route queue test establishes trial saturation, timeout, release and light progress past a waiting heavy trial. Neither establishes running heavy-ingest fairness. `pacing_follows_the_observed_store_duration` delays the timed store path, compares the measured duration to spacing, checks Retry-After and no extra ingest, then succeeds after the wait for POST/PUT/sync. That is substantive pacing evidence.

C6: inspected `git diff 4dc4c9e 55ff7c3`. Existing signed-byte fields are not changed. The vector changes add URI rows and second-round replies and edit explanatory/expected metadata. `held-against-agreed` now has then_the_new_set, two votes, rounds: 2 and shape E. Supplying a withheld document alone is no longer said to suffice.

Pin: native_history_tests.rs:3001 builds an active pinned prefix, extends it through sync, preserves the pin and approves the ticket. A pending pin with no records is not an active prefix and is not an empty store: it holds pin/head state. Refusing that case agrees with r5 4.6 step 7 and the prohibition on installing pinned runs through this route. No amendment is needed.

Migration: only 0019_native_history_documents.sql remains for these additions. It creates documents and base-bound served markers with their immutable-row triggers. The dead declared table and its trigger are gone. Store document/declare/declared functions use those tables and filter markers by base. The server-test exemption at native_authority.rs:3691 is one exact canonical path, not a basename wildcard. Fresh migration tests pass. No deployed migration was rewritten by this reviewer.

Recommendations

R2: Accept the ranges as explicit operator ceilings, not as safe settings for every machine. No upper endpoint is intrinsically an overflow or an unbounded allocation setting after validation, but 8 GiB of bodies, a 16 GiB estimated cache, 64 workers and 256 MiB seeds can exhaust a small host; decoding and clones add memory beyond the body product. A 1 KiB body minimum cannot accommodate ML-DSA-87 signatures, and seed_records=1 cannot onboard an evolved identity. Those are restrictive configurations, not privacy leaks. Keep the defaults, document these consequences and offer capacity-based deployment guidance. Do not enlarge limits automatically based on a user's identity. No range change is required to close this review.

R3: Keep one not-synced answer after proof. A reason tied to whether the provider holds an identity would undo the privacy choice. Prevent a person being trapped in repeated sign-ins by giving the wallet general recovery guidance and retaining its local history, without claiming a specific server reason. A future public, provider-wide capability document could advertise fixed byte/record caps identically to everyone; the wallet could compare its local chain before spending a ticket. That needs a separately agreed contract, not an identity-specific diagnostic endpoint or an automatic retry loop in this stage.

Post-commit reads: accept the older ingest_candidate/install_pin behavior for now, with a maintenance follow-up. native_authority.rs:333–334 and 3846–3847 can still return an error after storage. Unlike sync's promised atomic failure boundary, POST already permits a committed record followed by document/response failure. It reaches these functions only for a served identity or after a verified seed declaration, so the 500 does not introduce an unproved membership oracle. It can delay publication and leave a receipt unresolved; a publisher must not mark success from that error. A later resend/read-back can establish duplicate and repair the document. Do not promise that every publisher automatically retries every 500. Move these head reads inside their transactions when their owning lanes can take the change; install_pin is not a history HTTP route.

Regression walk

Re-walked description GET, bundle GET, record POST, seed PUT and issuer-sync, including admission, marker gating, recursive duplicate-key refusal, evidence charging, pacing, document repair and sync store entry. No changed-for-the-worse behavior was found beyond the incomplete C5 evidence and diagnostic overhead noted above. PUT duplicate is judged under the accepted amendment. Desktop publisher handling is outside this source review. No demand is made for the three agreed deferred tests or B9 loader removal.

Observed tests

- `cargo test -p identikey-server --bin identikey-server -- native_history`: PASS. 41 passed, 0 failed, 213 filtered; 8.04 seconds.
- `cargo test -p identikey-keys --lib -- native_authority --skip hybrid_policy_keeps_authority_and_replay_1000`: PASS. 23 passed, 0 failed, 1 ignored, 139 filtered; 3.97 seconds. The ignored test is the release replay measurement.
- Committed HEAD stage-1 journey: PASS, all 9 checks, including 12 invalid-boot cases. Read with git show and ran through bash stdin, replacing only ROOT with the repository's absolute path. LANG, LANGUAGE and every LC_* variable were removed from its environment. Did not execute the working-tree script's concurrent desktop additions. Journey used generated databases and ephemeral ports and completed its cleanup.

Not checked

No release benchmark rerun, exhaustive crypto-call instrumentation, mutation run, real heavy-ingest load experiment, timing-channel measurement, external access-log audit, decoder fuzzing, desktop source review, production rollout, or independent-operator deployment. The statement-log comparison, populated-database upgrade and provider HTTP journey remain agreed deferrals. No manual access to identikey-local or port 8070. Rust tests used sqlx test databases from the configured test setup. No stash, reset, checkout, clean or source edits. The other agent's modified journey script is excluded from this report commit.
