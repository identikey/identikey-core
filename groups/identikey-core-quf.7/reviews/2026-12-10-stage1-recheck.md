SEND-BACK

Independent second-round review, 2026-12-10. Core HEAD 964fa780aaffce7c2a10e760c67482c21cf82605; protocol HEAD 4dc4c9e0b0c3aa9ece572ed955e444b386b9c0c9. Contract: r5, D1–D7 option 1, the owner's added privacy rule, and the conductor's rulings in the review request. Read the first-round report first. Only this report is changed by this reviewer. Paths are relative to core; `protocol/` means the sibling protocol repository.

Required items

C1. Do not report a committed sync as a failed, non-writing sync.
`crates/identikey-keys/src/native_authority.rs:642` commits, then line 643 calls `self.status(xid).await?`. A connection or pool error at that read returns an error after all records are durable. `crates/identikey-server/src/native_history.rs:2334` turns it into 409 not-synced. This breaks the promised failure/no-write relationship. The new transaction does correctly roll back a second-insert failure; that test does not cover this branch. Close by deriving the returned head within the transaction, avoiding fallible work after successful commit, and testing a fault at this boundary. State the separate uncertainty of a lost COMMIT acknowledgement honestly; a database transaction alone cannot promise that every observed commit error means no commit happened.

C2. Validate limits as a safe configuration, including their combinations.
`crates/identikey-server/src/native_history.rs:732–795`. `spacing_min_ms=0,spacing_factor=0` removes pacing altogether. Counts, rates, body sizes and waits accept values up to u64/usize maximum; cache multiplication saturates. Huge worker counts reach `Semaphore::new` at lines 1310–1313 and can panic instead of producing a configuration error. Huge body/record caps or rates make the corresponding protection practically absent. Negative values and unknown names correctly fail. Zero evidence/native/cache caps fail closed or disable caching; they are not equivalent to removing a safety cap. Close with documented finite operating ranges, checked arithmetic, and cross-field validation that retains nonzero pacing. Test zero, maximum, overflow and combinations. These remain operator settings, not new wire constants.

C3. Apply the conductor's uniform sync-failure ruling everywhere, and preserve step-4 spending.
`crates/identikey-server/src/native_history.rs:2215–2237,2307–2312`; `protocol/docs/standards/identikey-native-history-service-v1.md:369–373`. Admission and body failures still return 413/429/503, and seed-worker exhaustion returns 503 after the proof spent the ticket. They do not all return the same 409 not-synced body. The older design elsewhere permits transport exceptions, but the conductor explicitly resolved this round as every failure answering not-synced identically. Align code and standard with that ruling. Also, the record-count check at 2233 precedes proof: an otherwise well-formed over-count chain does not spend the ticket, although r5 places that check at step 5 after spending at step 4. Keep bounded envelope parsing before proof, but test a proved over-count request followed by reuse of the ticket. Store errors, XID contention and a spawned-task panic now map to the uniform body. Add tests of actual admission/queue failures and their headers, not only ordinary chain refusals.

C4. Enforce the stated port grammar instead of accepting URL-parser repairs.
`crates/identikey-server/src/native_history.rs:126–153`; `protocol/docs/standards/identikey-native-history-service-v1.md:103`. The standard requires a present port to contain 1–5 digits. The implementation checks neither length nor nonemptiness. `https://example.com:` and `https://example.com:000443` pass the written-host comparison and normalize to the no-port form. A standalone probe against this checkout's compiled url dependency confirmed both parse successfully. Close with explicit port validation and independent URI rows for empty and six-digit zero-padded ports. The existing hand-derived boundary tests are useful but miss these cases.

C5. Supply the remaining admission evidence that protects the host boundary.
`groups/identikey-core-quf.7/build-questions.md:217` (entry 22); `crates/identikey-server/src/native_history.rs:867,1662,2179,2260`. Missing instruments are a reason to add small test hooks, not evidence that these invariants hold. Before marking host admission complete, supply authority-read tracing before sync step 7, signature-work counters, actual queue saturation/wait expiry with heavy/light fairness, and pacing assertions tied to observed store duration. The seven-test table below distinguishes these from acceptable deferrals. Close with executable checks and accurate completion claims. No requirement to rerun the expensive 1,000-record hybrid benchmark in every unit suite.

C6. Correct the reader fixture that skips the required resolver round.
`protocol/docs/standards/vectors/native-history-service-v1/native-history-service-v1.json` (`held-against-agreed`, line 2236; new case at 2271); standard sections 9.1 and 9.2. `held-against-agreed` has exactly the same first-round replies as `relocation-followed`, but lacks its `then_the_new_set` and expects conflict. The agreed document changes the resolver set. The new set must produce its own two votes before the held-chain comparison. With the supplied answers that result is unavailable, not conflict. The concurrent desktop notes called attention to this; I independently compared the JSON cases and the standard's order. Close by adding the required second-round replies, or correcting the expected result. Correct the new withheld-document case's explanatory claim that merely supplying the document makes this fixture conflict. Its own document-missing result is correct. Preserve existing signed bytes; fixture metadata or additional replies can repair this.

Optional remarks and judgments

- B1 is fixed. `declare(xid, base)` and `declared(base)` use native_history_served. Boot loads only that base. Tests cover A to C, reseeding B, restoring A, and retaining service after document removal. The old native_history_declared table is still created by 0019. Repository search found no runtime reader or writer. SQL users with existing database privileges can still SELECT or INSERT it; its trigger only prevents UPDATE/DELETE. Since nothing was deployed, fold these two unreleased migrations into the final document/base-marker schema and remove the dead table and trigger. This is cleanup, not a privacy blocker. Do not rewrite any already-deployed migration or touch identikey-local to do it.
- B2 is fixed for the five history routes. bring classifies occupied chain sequences and head+1 handoff occupancy before ingest. It charges held count and both evidence rates, then stops after that rival. POST charges its conflict/retained trial result. Sync's transaction accepts only chain appends. The document path inserts documents/markers, not evidence. No additional uncharged evidence path was found within these routes. This is not a proof against arbitrary out-of-band authority writers; the development loader remains another lane's responsibility under B9.
- B3 is fixed. Every recursive map read checks uniqueness. POST, bundle and sync envelopes use Value::canonical, as do embedded record fields; nested signature maps pass through the same recursion. Approval transcript and XID-document bytes use their own established codecs, not this wire map decoder. No new duplicate-key bypass was found there in this review.
- Pin wording is wrong, not the rule in r5. Section 4.6 explicitly permits a compatible pin on an active prefix. bring checks compatibility at lines 2040–2047. The two new pin tests at native_history_tests.rs:2522 cover pending, unpopulated pins, not an already active pinned prefix. Their refusal does not prove that every pinned identity is refused. Correct build question 18's blanket claim and add an active compatible-pin case when completing the sync matrix. Do not invent a prohibition on compatible pins or force this route to install pins.
- For parsed, within-cap requests, the ticket is spent immediately after successful proof, before key membership, chain verification or store reads. That matches r5 step 4. Repeated tickets still incur proof signature verification before the used-ticket lookup. The count-limit exception is C3.
- A long sync holds one identity's database lock for replay and all new-record verification/insertion. The 10-second queue wait is an admission wait, not a transaction deadline. At the reported loaded-machine figures (4.6 s verification, 5.8 s replay, 7.7 s append), legitimate approval/lookups for that identity can wait or return Busy. A key holder can exploit this for that identity. Holders of their own identities can occupy the shared seed worker and database/CPU resources, delaying other users. An unproved stranger cannot lock an arbitrary identity through sync. The caps and pace reduce frequency; they do not remove this denial-of-service lever. This cost was accepted in r5; the missing fairness/pacing evidence and unsafe settings remain actionable. I did not independently repeat the release benchmark.

B1–B8 status

| Item | Status | Evidence or remainder |
|---|---|---|
| B1 | Closed | Base-bound rows and boot filter; dead schema cleanup recommended. |
| B2 | Closed within history routes | Handoff and occupied-sequence charges; passing cap/rate tests. |
| B3 | Closed | Recursive uniqueness; passing duplicate-map tests. |
| B4 | Partial | Substantially transcribed; C2, C3, C4, C6 remain. |
| B5 | Partial | One lock and one transaction; rollback tests pass; C1 and C3 remain. |
| B6 | Closed for literal flag/base presence | Exact 1; empty/padded settings rejected. URI grammar gap is C4. |
| B7 | Closed for committed stage-1 script | Binary comparison and locale-free run; results below. |
| B8 | Partial | Vector hard failure, hand bytes, account route fixed; C5 and C6 remain. |

B9 is excluded by instruction. No desktop-loader removal is demanded of this builder.

Each first-round standard/design difference

| # | Status | Finding |
|---|---|---|
| 1 | Closed | Stricter canonical rules retained; duplicate maps rejected. |
| 2 | Open contract amendment | PUT duplicate for already-held evidence remains; ruling below. |
| 3 | Closed | Refusal words described as current examples; POST/seed document context restored. |
| 4 | Closed | Request-only and load exceptions to unserved POST wording restored. |
| 5 | Closed | Proved PUT distinguished from unproved requests. |
| 6 | Partial | Expiry, both attached states, exact key/window/auth, final active authority, no evidence/handoff, pin, order, one-use spending, no approval/document writes, atomic store all stated. Uniform-answer exception and count-check order remain C3. |
| 7 | Partial | Sync caps stated; all admission numbers are operator defaults. Unsafe settings remain C2. |
| 8 | Closed in prose | Durable local write, done/exact bytes, publication gate, failure receipts, five retries and 60-second ceiling restored. |
| 9 | Closed in prose | Set order, skip-held, unsigned prefix, fork order, occupancy, receipts and no import restored. |
| 10 | Prose closed; fixture open | Parallel reads, timeouts, reply cap and one vote/host restored. Changed document/rounds precede held-chain comparison. C6 fixture contradicts that order. |
| 11 | Closed by explicit scope | Port and outer outcomes separated; wallet persistence/signing/relocation rules explicitly remain in r5. |
| 12 | Partial | DNS grammar and normalization stated and tested; port boundary remains C4. |
| 13 | Closed | Added owner/permission restriction remains stated; no extra membership endpoint added. |

Seven omitted tests

| Test | Ruling now | Why |
|---|---|---|
| Statement-log comparison, 1 versus 500 records | Accept deferral | Closed used-pool test plus early marker branch gives direct no-read evidence. Keep the literal section-10 log comparison marked unperformed. |
| Sync authority-query trace before step 7 | Still required, C5 | Nonmutation does not establish no reads or absence of an oracle. A small read hook or statement trace is feasible. |
| Signature-check counters | Still required, C5 | Needed to distinguish no signature work from merely no writes and expose genesis/repeated-ticket costs. |
| Real saturation and heavy-ingest fairness | Still required, C5 | Holding a permit is narrower than a running replay, full queues and wait expiry. Long transactions make this material. |
| Populated database upgrade | Accept deferral before deployment | Migrations are additive and no deployment exists. Prefer folding unreleased migrations; test upgrade on a disposable populated fixture before any actual deployed upgrade claim. |
| Spacing versus measured replay | Still required, C5 | Assert next-admission timing follows measured store duration, with tolerance or an injected clock. Static formula and benchmark prose do not exercise the behavior. |
| Fourth-process provider HTTP journey | Accept stage-2 deferral | Real in-process stale-state/sync/approve and cookie/CSP route tests cover stage 1. Final integrated journey still owes the HTTP run. |

Three open choices

| Choice | Ruling |
|---|---|
| Build question 7: duplicate for already-held evidence | Technically reasonable, but still an explicit contract amendment. No new record was stored; do not claim a fresh conflict/retained write. Keeping the host unserved is correct. The caller already proved a signed chain naming this host, so this does not create an unproved membership oracle. The assertion that no outcome was added is misleading: PUT's accepted outcome set was expanded. Record acceptance and test publisher failure handling; the reviewer does not impersonate the owner. |
| Genesis POST verification before trial pool | Accept for now as r5 stage 3, with documented accounting. It verifies one bounded record and is limited by writes in flight, not two trial workers. It can consume shared CPU; counters/load evidence remain C5. Do not describe all signature work as trial-pool bounded. |
| Table-name guard test exemption | Accept. Test SQL counts rows and injects faults. The basename whitelist is broader than an exact path; tighten it optionally. It is a source-architecture tripwire, not a security boundary. |

Regression walk

Service description names only the configured base. Bundle GET checks the in-memory marker before any identity store query. POST stages 0–1 bound and parse the request; stage 2 refuses unserved identities uniformly; stage 3 checks duplicate/linkage; stage 4 verifies outside the head lock; stage 5 charges evidence, pace and workers before ingest. Document repair follows verified/duplicate handling. PUT proves commitment, XID document and host declaration, then verifies the whole chain before store access. Sync proves ticket/transcript/key and verifies the chain before authority reads. Its admission-answer and atomicity exceptions are C1/C3.

The privacy comparison is held-but-unserved versus unknown. Served identities intentionally return public history and cannot be indistinguishable from unknown identities. No new unproved membership oracle was found by answer, header, status or service-owned log on the unserved branches. No timing experiment or external access-log audit was performed. Accepted seeds reveal only after the required signed declaration proof. No evidence path examined advances a head onto a fork. Alone mode dispatches before OP key setup; it needs TLS private material only when TLS is requested. Provider mounting is off unless the flag is exactly 1; the explicit standalone command intentionally mounts without that flag.

Vector checks now fail if the sibling checkout/file is missing. Write mode writes and then panics, so cannot count as a passing comparison. I inspected those branches; did not run write mode or modify vectors. URI expectations are literal expected values; answer tests assemble CBOR bytes directly rather than calling the host encoder. They are independently expressed, though not exhaustive (C4). The account test completes approval, receives the cookie, calls /account, checks escaped hostile text and CSP, and confirms anonymous access is unauthorized.

Observed tests

- Server: `cargo test -p identikey-server --bin identikey-server -- native_history`: PASS, 31 passed, 0 failed, 213 filtered, 6.77 s.
- Keys: `cargo test -p identikey-keys --lib -- native_authority --skip hybrid_policy_keeps_authority_and_replay_1000`: PASS, 21 passed, 0 failed, 1 ignored, 139 filtered, 4.96 s. The requested slow hybrid test was explicitly skipped. The ignored test was not enabled.
- Committed HEAD journey: PASS, 9 checks, including 12 process boot cases, with all LANG/LC_* variables removed. Executed the HEAD script via bash stdin, changing only ROOT to the absolute repository path. The original live-script invocation picked up concurrent desktop additions; its stage-1 checks also passed. Its additional desktop result is recorded below separately.
- Concurrent live-script extension: not a completed pass. It reached the desktop journey tests and reported `journey_former_host_that_never_stored_the_document` FAILED. I then terminated only my extra desktop test child; the journey exited 1 and ran cleanup. The other agent's run was untouched. This partial observation is not a stage-1 finding or an independent desktop diagnosis.
- URL dependency probe: empty and six-digit zero-padded ports both accepted by url::Url; static host validation admits them too.

Not checked

No production rollout, real independent operators, release benchmark rerun, controlled timing study, full external logging audit, desktop source review, exhaustive decoder fuzzing, real queue load experiment, or post-commit fault injection. No populated-database upgrade. No manual access to identikey-local or the service on port 8070. Requested Rust tests used sqlx test databases; journey runs used their own generated databases and ephemeral ports. No stash, reset, checkout, clean or source edits. Concurrent changes to the journey and build questions belong to the desktop agent and are not included in this commit.
