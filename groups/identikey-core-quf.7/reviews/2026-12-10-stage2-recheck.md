SEND-BACK

Reviewed desktop HEAD 5bf677cb2697d796fcf42af08d2e2bf846b912d8, core cd735d1a038779ed7f370311ec1461c42ab50b2e, design r5, and protocol 7192ae7. Read the first review and S20–S33. File references are relative to identikey-desktop unless marked core. Only this report was edited.

Required items

F1. The sync expiry boundary is not closed.

src-tauri/src/browser_approval.rs:1004 accepts Synced when now() == exp, and :911 permits the automatic approval resend at that same time. The new expiry test at :2571 advances to exp + 1 only. native_resolution.rs:1035 derives a Duration from whole Unix seconds; a request started partway through the last second can run past exp. The request-side check correctly refuses a new sync at exp, but the claimed end-to-end deadline is stronger than the implementation. A late transport error drops the session but reports sync-unreachable instead of expiry.

Close: enforce the requested exclusive expiry boundary for this sync/resend flow, with a precise remaining-time budget and a post-call expiry check for every outcome. Test Synced exactly at exp, an error after expiry, and a real response crossing the remaining lifetime. Assert no resend and an idle session. Preserve the approval wire's existing rules where they differ; the new client's stricter no-send-at-exp rule is the one under review.

F2. The person cannot cancel or deny while syncing.

src-tauri/src/browser_approval.rs:737, :838, :995; src/routes/+page.svelte:747. Approve holds the session mutex across issuer-sync, its requests and Retry-After sleeps, and the automatic resend. Cancel, deny, reset and poll need that mutex. The syncing screen renders only text. A cancellation queued during sync cannot seal the session before the resend; it may run only after approval. A 300-second lifetime is not a substitute for cancellation, and the mutex's full hold includes the older approval transport after sync, so S30's absolute lifetime bound is not established either. The approval standard permits deny from non-terminal states.

Close: make cancellation able to seal this session while sync waits, expose it on the syncing screen, and recheck the seal/generation before any resend. Do not simply unlock around a borrowed secret. Add a concurrent test that cancels during a blocked sync and proves no later approve or signature. This needs another look because session ownership and secret lifetime change.

F3. Browser approval still has a conflict-to-sign race.

src-tauri/src/browser_approval.rs:1696–1730, :760–782, :1867; src-tauri/src/native_history.rs:909. run_approve checks current_head, releases that function's directory lock, then opens the enrolled signer. approve checks the head again, but again releases the directory lock before sign_approval. A concurrent native_check can durably write a conflict in either gap. The first gap opens the key after conflict; the second signs after conflict. The new device command gates correctly hold the lock through signing, but the browser path does not. This is a remaining E3 gap, not a newly deleted check in the stage 2 diff.

Close: protect the final conflict/head check, key opening and signature as one directory-locked operation, without holding the directory lock over issuer-sync (which reads that directory). Add a deterministic interleaving test for conflict persistence before key opening/signing. Assert zero signature after conflict and no deadlock with sync.

F4. The live-provider assertions do not establish all the reported claims.

src-tauri/src/native_resolution.rs:3412, :3517–3543, :3259. The refusal loop accepts any error with no sync in its else branch, and finally requires only two refusal bodies. Frozen can stop reaching issuer-sync and the test still passes; the other two cases are not individually required to be the two that synced. Counting signer opens does not count sign calls. All inputs use the correct issuer; rewire's own prefix assertion is a second guard and cannot prove the engine's pin guard ran. Removing engine issuer pinning can leave this journey green.

Close: require not-synced, one sync, and the exact common refusal body separately for ahead, diverged and frozen; require all three checks against their own hosts. Count actual signatures. Add a wrong-issuer/wrong-ticket-issuer case that asserts refusal before the transport is called, without relying on rewire to reject it. Then run the provider journey. The scenario setup is real HTTP, but these assertions need re-review before S28/S32 can claim full closure.

Follow-ups

- Correct the WebClient timeout explanation. The per-request .timeout(budget) survives blocking Request::into_async and sets reqwest 0.13.5's total timeout, which is carried into the response body. That is what closes the stalled-read gap; the manual loop alone would not. The present drip tests allow 4 s for 1.2 s and 6 s for 1.5 s. Tighten them and add delayed headers followed by a stalled body. I traced the installed dependency and do not retain the suspected per-read-timeout finding.
- S31 should say device_enroll opens an existing private-key-backed signer to obtain its public identity. It does not merely read a saved public key. create=false and the enrollment check prevent creation/replacement; with no enrollment it returns not-enrolled. Its “Create the device key on first call” comment is obsolete. This is not a signing bypass.
- Read-only key-opening paths remain: wallet_unlock, wallet_xid/adopt_in and adopt_history. They decrypt for identity/public-key checks without the conflict signing gate. They do not sign. If the intended rule bans all key opening, including these operations and device_enroll, that needs an explicit owner ruling; it is broader than a signing prohibition.
- The panic-based Attempted test manually clears mutex poison. It proves the state was stored before the callback, not that production recovers a panicking worker. Ordinary sync transport errors terminate the session instead.

E1–E4 status

| Item | Status | Evidence and remaining limit |
|---|---|---|
| E1 | Fixed | Session owns NotTried/Attempted/Synced. Attempted is written before sync. Transport/5xx/busy retries preserve it. A subsequent stale-state drops the session with stale-after-sync. Retry uses stored bytes and never opens a signer. Both named tests can detect a reset-to-NotTried regression. The first checks one signature, identical posts, termination and no later post. The panic test detects moving the state write after the callback. |
| E2 | Partial: F1, F2 | Every WebClient send reaches send_within and per-request total timeout, capped at 20 s. Connect is capped at 5 s. Reader joins all declared hosts, as design 8.2 requires before evidence scanning. Sync checks before sends and rejects Retry-After reaching exp. Exact expiry, cancellation and the claimed full mutex bound remain open. |
| E3 | Partial: F3 | create_genesis and begin_genesis gate under the directory lock before key work. create_genesis validates passphrase length first but does not decrypt. Both device signing commands gate under the lock before opening. setup_in/change_hosts_in preflight before network. commit_document/replace_device retain their gates. Genesis-loss and both-device-command tests assert refusal, no signer opening and unchanged files. Browser approval still has the lock gap. |
| E4 | Partial: F4; live run not repeated | Provider adapters and address rewriting are inside cfg(test). The OP is a fifth process on a disposable database/unused port; 8070 is only its issuer name. Browser calls carry Origin and binding cookie. Behind, same-head, same-head-at-sync, ahead, diverged and frozen are constructed against the actual OP. Snapshot and no-provider-history-GET assertions are real, but the refusal and signature assertions are weaker than claimed. Both former-list tests are meaningful; restart starts two separate executables and checks their PIDs and markers. |

The sixteen-entry test clears six entries while ten receive seed-rate refusal, then clears the remaining ten on the next publish. The same-key overlap test nests a second publish at the first's read-back gap; each reaches a different former host and neither resurrects the other's removed entry. These are fake-host tests, not a measurement of a real rate limiter.

Rulings and regression checks

S21 is implemented: Resolver::replies sorts compared forms as bytes (:832). The shape-A test reverses written versus compared order and swaps branches while requiring host a's supporting chain. The not-synced text now says the server did not confirm that it has the history (:160). The unavailable reader-vector branch asserts unchanged history bytes and no conflict file (:2468).

Inspected the complete diff from 3479b68^ to HEAD for browser_approval.rs. Issuer pinning, candidate_may_begin, showable-text checks, CALL_DEADLINE, BUSY_LIMIT, review/head checks, Zeroizing app secret and same-bytes resend remain. No check was deleted or bypassed by a new production transport seam. Terminal sync outcomes use drop_session; taking Session drops its Zeroizing secret. Existing HTTP/header copies are not proven wiped. The stored transcript/signature are replay material, not a new private key. The new sync has its own retry timing outside the old BUSY_LIMIT. F1/F2 address the resulting limits; F3 addresses an existing race exposed by this audit.

S29–S33 judgments

| Entry | Judgment | Reason |
|---|---|---|
| S29 | Right | Transport retry of the same stored approval does not spend another sync or signature. The session state enforces that distinction. |
| S30 | Partly right; wrong as a closed item | Waiting for all declared hosts follows 8.2. Per-request total timeout is present. Exclusive expiry and cancellation are incomplete; F1/F2. A person cannot currently cancel or deny during sync. |
| S31 | Right for the two repaired signing commands; wording needs correction | Both hold the directory lock through key opening and signing. device_enroll cannot create/replace a key, but opens an existing signer. The broader gate claim still has F3. |
| S32 | Not established as written | The live test uses the real engine and OP, but does not require all three sync refusals or count signatures. Pinning-negative coverage is absent from this journey. F4. This review did not repeat the live run. |
| S33 | Right to leave open | Type checking and Rust check_in cannot establish that the Svelte effect runs in the app. Hands-on evidence is still owed. |

Hands-on checklist

- In a disposable app profile, provoke each not-synced refusal. Confirm the syncing notice, corrected error text, and exactly one automatic native_check for that approval epoch.
- Confirm that check sends only GETs to the identity's declared hosts, with no ticket, proof, issuer or provider history request.
- Exercise fresh, unavailable, stale-device and conflict results. Confirm the screen updates, conflict overrides Published, and signing stays blocked where required.
- Repeat after another native action was busy, after Retry/start-over and on a second sign-in. Check no missed effect, duplicate check or stale view overwrites the new session.
- After F2, cancel and deny during a delayed sync. Confirm prompt feedback, no automatic resend and no browser sign-in.

Observed test results

- `cargo test --lib native_`: PASS, 53 passed, 0 failed, 18 ignored, 39 filtered out (138.62 s). This includes the named deadline, conflict, former-list and subprocess tests.
- `cargo test --lib browser_approval`: PASS, 30 passed, 0 failed, 1 ignored, 79 filtered out (0.77 s). This includes the named one-sync and expiry tests.
- `bun run check`: PASS, 0 errors, 0 warnings.

Not checked

The many-minute native-history-journey.sh was inspected, not run. No new debug server build or live-provider pass is claimed. No app launch, UI interaction, release build, hardware prompt or packet capture. No mutation test or concurrency reproducer was added; findings F1–F4 are source/test-inspection findings. The named tests were inspected for assertions, not treated as evidence of branches they do not exercise. No stage 1 re-audit. No access to the installed app data, identikey-local or port 8070. No stash, reset, checkout or clean. No source changes.
