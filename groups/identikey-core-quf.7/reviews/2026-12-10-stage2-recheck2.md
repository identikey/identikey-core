SEND-BACK

Reviewed desktop HEAD f5233db6e62b06e8ad7715d013015efb61b69cd3, core d0c1a2dea0f440cf2634babdd7cff761e544ea88, the two earlier reviews, design r5, and both wire standards. D1–D7 option 1 and the less-disclosing interpretation govern this review. Inspected f5233db and the whole stage 2 approval-engine diff from 3479b68^.

References are desktop files at that HEAD unless marked core. The workspace already had unrelated emoji changes in +page.svelte and an untracked emoji-rgi.ts. They were left alone. UI references below use HEAD line numbers; bun check necessarily checked the working tree. Only this report was edited.

Required items

G1. The new signing sequence can sign after expiry.

src-tauri/src/browser_approval.rs:850–881; src-tauri/src/native_history.rs:918, :1816. The clock is checked before head() waits for the directory and before open_signer(). Neither return is followed by another clock check before sign_approval. Start just before exp, let the lock wait or key opening cross exp, then return a matching head and signer: a signature is made. post_stored subsequently refuses to send it, but the approval standard section 4 separately requires the app to refuse to sign when its clock is past exp.

This is a regression in the key-opening sequence. Previously run_approve opened the key before entering approve and its expiry check. The conflict hold is correct, but moving key opening inside it moved that work past the last expiry check. The new five-second directory wait widens the gap too.

Close: recheck expiry after the directory wait, before key opening, and again immediately before signing after potentially blocking key work. Keep the directory hold and the wire's inclusive rule. Add deterministic clock-advancing head and key-opener tests. Require zero signatures and zero approval posts when either crosses expiry, an expired view, and a cleared session. This needs another look because it changes the signing boundary.

G2. Cancellation and sync dispatch have no shared ordering point.

src-tauri/src/browser_approval.rs:1133–1136; src-tauri/src/native_resolution.rs:1048–1055, :362–373. live() locks the session, reads Open, and releases the lock. issuer_sync then reads left and calls send_within. The HTTP implementation builds headers and copies the body before request.send(). Cancel can seal the session and return in either gap. The worker then sends the history and approval after the person has been told that nothing more is sent except denial. A retry after a busy answer has the same gap. Generation checks prevent a later approval resend, but do not prevent this disclosure.

This is not a request already dispatched when cancellation arrives. A deterministic reproducer can pause the worker after its successful live check but before entering send_within, cancel and await its returned view, then release the worker. The existing stopped test changes live only when live is called; it cannot catch that ordering.

Close: give cancellation and transport dispatch an explicit shared admission/cancellation mechanism. Requests already admitted must be described as in flight; a cancellation that wins admission must prevent the request. Do not restore a session-lock hold across the network wait. Add barriers around initial dispatch and retry dispatch, exercise cancel, deny and replacement, and assert no newly admitted send after the seal. Apply the remaining-time check at that boundary as well. Re-review the implementation and its precise in-flight definition; the current absolute claim and screen text are stronger than the mechanism.

Follow-ups

- Correct S35's denial timing claim. browser_approval.rs:1152–1176 sends deny for a removed or sealed session before checking expiry. tell_sealed at :964 has no exp or remaining budget. Cancel just before a sync times out at exp therefore starts deny at/after exp; it can take the ordinary 15-second call deadline. Reacquiring the session mutex can also wait behind work on a replacement session. “20 s at most, and never past exp” is false. A deferred denial is reasonable: the stale-state request was not approved, and no approval resend follows a successful seal. Either document terminal/best-effort denial after expiry accurately, or enforce the claimed bound and test cancel/reset/replacement at expiry. Do not claim all cancellation work finishes within the sync budget.
- Narrow S34's “nothing is accepted” statement to the sync answer. The resend's 200 at browser_approval.rs:1059 is processed without a post-response expiry check. A response arriving after exp can describe an approval accepted earlier. That is not itself proof of an invalid sign-in. Likewise, remaining duration is sampled before request construction, not an atomic wall-clock guarantee about when bytes leave the socket. Preserve that distinction in completion claims and tests.
- Panic recovery is limited. Lent restores the same-generation secret and clears syncing if the sync callback unwinds with the session lock free. The panic test now proves that without manually clearing poison. If reset/replacement removed the session and then the callback panics, Lent wipes the secret but sends no denial. That ticket expires remotely. A panic while another path holds the session mutex still poisons it; ordinary entry points use expect("session") and remain unusable until restart. Lent's poisoned.into_inner() does not clear poison. No ordinary Result error was found to strand syncing or leak the owned secret. State the panic limitation rather than claiming general recovery.
- S36's five-second refusal is fail-closed and acceptable, but it is an availability tradeoff. native_history.rs:1125 holds the directory lock through read_declared at :1144. One slow declared host can therefore keep native_check in the lock for its 20-second reply budget, longer than approve's wait. With a concurrent local check, that host can make sign-in fail even if two other hosts answer. It cannot independently start the local check. Prefer a clear “history is busy; start again” explanation and test this contention. Do not bypass the conflict hold to improve availability.
- Keep S33's hands-on checklist open. The new syncing Cancel is not disabled by approvalBusy; only stoppingSync disables it, and next=none hides it after a seal. The control still depends on receipt of browser-approval-view. That event has no epoch/generation and the listener accepts any event while a non-idle view exists (HEAD +page.svelte:228). A delayed old notice can overwrite a later view. Locking the wallet also hides the identity/sign-in UI while the pending approval is not cancelled (HEAD :313). Exercise event/result order, lock during sync, and a replacement sign-in. stopSync's phase check avoids overwriting an already finished view but does not identify the session.
- The not-synced effect deduplicates by issuer, identity and approval epoch, defers while nativeBusy is set, and retries evaluation when that state clears. This is sensible by inspection. Native results have no generation check against a later lock/unlock. The label Published comes from loginReady and is overridden by conflict; it is a cached publication result, not freshness. I found no new branch that invents successful sign-in or publication from sync success alone. Delayed events/results and stale displayed native state still need the app test.

F1–F4 status

| Item | Status | Evidence and limit |
|---|---|---|
| F1 | Core boundary repaired; dispatch limit in G2; signing regression G1 | Fine-clock left is saturating. Zero prevents the sync call to HTTP. After each HTTP answer/error issuer_sync rereads left; after sync the engine rereads it for an open session. Attempted/Synced use exclusive expiry on every resend-loop entry, including busy and user retries. Tests cover exact exp, exp+1 ms, errors and a real late response. Sealed/replaced paths deliberately precede that check and send denial. |
| F2 | Main ownership fix works; G2 needs review | One AppSecret owner moves into Lent; session holds zeros. Generation plus syncing controls restoration. Cancel/deny seal under the session lock; returning sync checks seal before resend. Reset/new begin remove the old session; returning sync denies with the old secret and cannot install it in the new one. The live-check/dispatch gap remains. |
| F3 | Conflict race repaired; G1 is a new timing regression | accepted_head_held checks conflict and active authority under the same lock retained through key opening and sign_approval. The production approval signature has no alternate path outside that hold. The hold is dropped before post_stored and real issuer_sync. Tests exercise conflict before the hold, checks during key opening/signing, and sync after release. |
| F4 | Assertions repaired; execution result below | Each ahead/diverged/frozen case requires not-synced, one sync, HTTP 409 and the exact common body. Each then checks its own hosts with GET only. Counts are at sign_classical. Pin tests use transports that record and send stray URLs, not guards that reject them. Removing both engine require_pinned calls would reach the live unpinned address and fail quiet(). Mutation was inspected, not repeated. |

The two expiry rules are compatible with the wire. The server may accept during the exp second; the client may stop earlier after trying sync. SyncState is session-scoped and cannot return to NotTried through Retry, poll or a second approve. I found no state-machine escape from the stricter rule. This does not remove G1 or make check-then-dispatch atomic.

Touched existing checks

| Check/change | Pre-existing guarantee at HEAD |
|---|---|
| approve signature and refusal conditions | Same review/session/issuer/ticket/mode/head checks; syncing and stored reject a second signer. Conflict hold improved. Expiry after key opening weakened: G1. |
| run_approve pre-check removed | No conflict/head predicate lost: held_head calls the same accepted_head_in. Head error still refuses, drops session and attempts deny. The error now retains issuer/identity context instead of empty context; it still exposes the refusal reason and start-over action. Timing relative to key opening changed: G1. |
| post_stored owns guard; stale-state rewritten | Same stored bytes and session generation; sync attempt recorded before callback, once per ticket. Restores guard before seal decision/resend. Dispatch cancellation gap: G2. |
| seal_and_tell split / tell_sealed | Seal and deletion of stored approval precede notification. Failed deny retains a sealed retryable session when it still exists. During sync notification is deferred, with the timing limits above. |
| poll early return | Sends no request with the zero placeholder secret. Shows stopped/syncing; cannot reopen review. |
| view_without_signing early return | Suppresses key opening while syncing, including a second approve. Recheck under the lock covers a race after this view check. |
| resend early return | No signing, no second sync, no use of placeholder secret. Uses the original transcript and signature. |
| refuse_in skips deny during sync | Ordinary non-sync refusal still attempts deny. Removed syncing session is denied by the returning worker; panic after removal is the stated exception. |
| finish_previous skips deny during sync | Reset/replacement drops old session; worker keeps old ticket/issuer/secret and generation prevents writing the new session. One best-effort denial on normal return; failed denial is not retained after replacement. |
| syncing_view next=cancel | Enables the separate UI cancellation path while approve is pending. Sealed view next=none hides repeat action until worker returns. Event ordering remains untested. |
| Issuer pinning | Retained at begin and pinned_call, plus issuer_sync; mismatched status issuer refused before review/signature. |
| candidate_may_begin | Retained. No new production issuer candidate exception. |
| Showable-text checks | review_block, parsing, transcript codec and unchanged-detail check retained. No unescaped host markup introduced. |
| CALL_DEADLINE / BUSY_LIMIT | Constants and old approval transport/backoff behavior retained. Not a whole-operation cancellation or expiry budget; deferred deny uses this transport too. |
| Review-id check | Retained both before opening and under lock. Cleared on signature/seal. |
| Same-bytes resend | Stored zeroizing transcript/signature are cloned as bytes, never reconstructed or re-signed. Provider journey compares posts. |

S34–S40 judgments

| Entry | Judgment | Reason |
|---|---|---|
| S34 | Right rule; overstates mechanics | Exclusive sync/resend policy is compatible with inclusive wire. No post-response expiry check on approval resend; dispatch is check-then-send. G1/G2 and wording follow-up apply. |
| S35 | Wrong as an absolute guarantee | Single ownership and seal-before-resend hold. No-send-after-seal has G2. Deferred denial can start after exp and take additional time. Panic after replacement can omit deny. |
| S36 | Right conflict design; incomplete regression account | One directory hold closes F3, and refusal on contention is conservative. Moving the opener loses the later expiry check: G1. A slow host can sustain contention during native_check. |
| S37 | Right under the recorded ruling | Non-signing key opens remain allowed. Not reopened. |
| S38 | Right | Transcript issuer equality prevents accidental proof disclosure to a different pinned issuer. It adds a local refusal and no network oracle. Defense in depth is justified. |
| S39 | Right with stated panic limit | Attempted precedes callback; normal failure ends session. The revised panic test also proves secret restoration without clearing poison. It does not prove recovery from all panics. |
| S40 | Right test description | Per-case refusals, actual signature counts, real-address pin negatives and status-issuer negatives are asserted. The mutation would fail the transport log assertion. |

No new owner choice is needed to close G1 or to preserve S37/S38. If cancellation is intended to permit dispatch after it returns, that is an owner-visible weakening of S35, not a silent implementation interpretation; the less-disclosing default is to prevent it.

Untested interleavings and boundaries

- Head wait or key opening crosses exp before signing (G1).
- Cancel/deny/reset/replacement after live=true but before first or retry dispatch (G2), or expiry during request construction.
- Cancellation/reset/replacement as a real HTTP timeout reaches exp, including denial failure and waiting behind the new session's HTTP call.
- Old sync returning while the replacement session is itself syncing. Generation reasoning prevents secret crossover, but the replacement test checks only a new waiting session and the mock does not establish distinct real ticket/secret pairs.
- Panic after reset/replacement, panic in a session-lock holder while sync is away, or a callback that hangs without unwinding. Drop guards run on unwind, not on a hung call.
- Ordering of the sync notice, Cancel result and approve result in the actual app; delayed old notice; lock/unlock while sync or automatic native_check is pending.

Covered interleavings are meaningful: while a barrier holds sync, poll, resend and second approve return without sending; cancel and deny seal for Synced/Stopped/NotSynced outcomes; a failed deferred deny is retried with the restored bearer; reset and replacement cause old-ticket denial and no resend. The stored attempt survives a callback panic. These tests do not cover the gaps above. I found no normal-return route to two simultaneous AppSecret owners, a second signature for the same stored approval, a second sync attempt, or an approval resend after a seal has been observed under the session lock.

Round-two follow-ups

The timeout explanation now credits reqwest's per-request total timeout. every_part_of_a_reply_is_inside_one_deadline covers dripping/stalled bodies, delayed headers followed by both, missing headers, a tighter caller budget and an in-budget answer. Its 900 ms scheduling slack is explicit. S31 and device_enroll's comment now correctly describe opening an existing key-backed signer without creating or replacing it. S37 records the non-signing-key-open ruling. an_ordinary_sync_failure_ends_the_sign_in_with_the_state_already_written asserts Attempted and syncing inside the callback, then idle, one signature and no resend on Unreachable.

Observed test results

- `cargo test --lib browser_approval`: PASS. 34 passed, 0 failed, 1 ignored, 83 filtered out; 0.75 s.
- `cargo test --lib native_`: PASS. 57 passed, 0 failed, 18 ignored, 43 filtered out; 145.11 s. This includes the named lifetime, cancellation, conflict-hold, real-response and deadline tests.
- `bun run check`: PASS. 0 errors, 0 warnings. Working tree included the unrelated emoji edits noted above.
- `NHJ_ONLY=journey_provider bash scripts/native-history-journey.sh`: PASS, exit 0. Debug server build succeeded; 11 script checks passed, including wallet: provider. The script also ran its host/vector setup checks. Provider listened on ephemeral port 57454 with a disposable database. Cleanup completed. No other ignored wallet journey was selected.
- No mutation test was repeated.

Not checked

No source mutations or added repro tests; required findings are source-derived schedules, not claimed executed failures. No app launch, UI automation, hardware prompt, release build, production profile or packet capture. No full stage 1 re-audit. No installed app-data access, identikey-local access or request to port 8070. The journey uses 8070 only as its issuer name and rewrites traffic to an ephemeral listener. No pull, stash, reset, checkout or clean. No source file was edited by this review.
