SEND-BACK

Fourth-round review of stage 2. Reviewed desktop e8bdc0c0a3deb54ca27f8d7aec3b86b9f20b7823 at HEAD and core 8868accb220c263d0dd3670ec736b287c39105bc. Read rounds one to three, the approval wire, design r5's relevant rules, and the corrected decisions. References below are desktop HEAD paths and lines unless stated otherwise. The unrelated working-tree emoji edits were excluded. Only this report was edited.

G1 and the central G2 ordering repair work. Stage 2 still needs another look for H1 and H2. S33/S46's missing app run and the deliberately open S45 are not themselves findings.

Required items

H1. Not every denial after a sync has the expiry bound.

src-tauri/src/browser_approval.rs:1580 (especially :1596), :1560, :1141, :2161. Sequence: sync succeeds; the automatic approval resend loses its response; the session remains with sync=Synced, syncing=false and stored bytes. At exp, reset or replacement enters finish_previous and calls ordinary pinned_call for deny. It neither checks exp nor supplies a remaining budget. The same escape exists after a failed deferred denial, or after a sync panic restores an Attempted session. The new denial test covers reset/replacement while sync is away, and Cancel again after failure, but not reset/replacement after the sync returned. This violates the explicit ruling and S42.

There is a second boundary to close in that fix. A bounded denial samples left before LazyHttp::execute_within acquires its HTTP mutex. A concurrent begin can hold that mutex for a mint request outside the session lock. The denial can wait past exp, then dispatch with the old positive duration. Reqwest's timeout begins later; it does not include that mutex wait. Merely converting finish_previous to the current duration-taking helper does not close this interleaving.

Close: apply the post-sync expiry policy to every denial site, including removal of an already-returned session. Carry an absolute deadline or re-read time after transport serialization and request preparation, just before admission. Preserve pin/path checks and unchanged no-sync behavior. Test reset/replacement after a lost resend and failed denial, both just before exp and at exp. Add a barrier for a denial waiting behind another issuer call until expiry. Assert no late dispatch and the actual remaining budget. Include the expired/no-notification explanation for removed sessions too: :1359 currently returns “replaced; nothing more was sent” whether denial was sent or skipped. Re-review the unified boundary.

H2. Lock misses a sign-in whose Begin result has not arrived.

src/routes/+page.svelte:326, :426; src-tauri/src/browser_approval.rs:805, :855. On the first sign-in, startBrowserSignIn sets approvalBusy while approval is still null. Lock is enabled. lock() tests only approval, so it neither bumps approvalEpoch nor calls reset. The outstanding Begin can then install a session, open the browser and return a waiting view after the wallet has locked. The page accepts that result. The pending sign-in has not been cancelled through the engine as required. This is a source-derived schedule, not a claimed app reproduction.

Calling reset unconditionally is necessary but not sufficient alone: begin releases the session mutex while minting, and installs its session later. Reset during that gap can see no session and finish before Begin installs one.

Close: invalidate outstanding Begin work when locking, both in the page and at the engine's session-install boundary. Ensure a minted ticket from an invalidated Begin is ended appropriately and cannot open an active sign-in after Lock. Test a barrier during mint, then lock/reset, then release the mint. Require no surviving session, no later approval, and no stale page result after unlock. Keep reset for a review and an active sync. Re-review that ordering.

Follow-ups

- Stamp views with the generation that produced them, not the global current generation after returning. stamp() at browser_approval.rs:745 can label an old result with a replacement's number. The notice itself captures the correct generation. The page's operation epoch protects most ordinary command results, but the public generation claim is stronger than this implementation.
- The event listener rejects other generations, but accepts a late same-generation syncing notice after a terminal view or a stopped view. stopSync also checks phase only, not the operation/session it started for. Add terminal-state and operation guards. Exercise both during the required hands-on pass.
- Native result values/errors are epoch-guarded. The finally blocks in runNative/checkHosts clear nativeBusy without an epoch check. An old operation can clear a newer operation's busy indicator after unlock. Guard cleanup too.
- A sync transport panic skips request.settled(), but Lent unwinding clears syncing and removes the session's gate, or wipes the secret if the session is gone. Thus the engine does not retain an in-flight gate forever. A page whose Cancel already hid controls can still retain its last syncing view when the approve command rejects. Test that error presentation. A settlement drop guard would make the transport contract exact, rather than relying on outer session cleanup.
- Remove S35's surviving “sends nothing after [the seal]” sentence; S41 correctly permits an already admitted request. S42's absolute “ends by exp” wording must reflect H1 and ordinary scheduler/socket precision. Replace the test-only drop(Copy) warning with let _ = ... .

G1/G2 status

| Item | Status | Evidence and limits |
|---|---|---|
| G1 | Closed for the requested signing boundary | approve checks now > exp at :1028 after head/hold and at :1046 immediately before sign_approval. Key opening, public-key extraction, assembly and initial serialization precede the second check. No alternate engine signing route bypasses it. The four-case test rejects head/key crossing, requires zero signatures/posts and idle, and still signs at exp. |
| G2 | Admission ordering closed | A fresh gate is installed for each sync. Stop and admission serialize on its own mutex. Stops under the session lock and Session::drop stop that gate. Worker callbacks take only the gate, so no gate-to-session lock cycle exists. Attempted prevents starting another sync on the same ticket; a stopped gate never admits again. |

G1 does not promise that cryptographic work completes before a wall-clock tick. sign_approval itself compares the public key, encodes and hashes before sign_classical; a thread can also be descheduled. The requested last pre-call check is present. No additional potentially blocking head/key-opening operation remains between that check and sign_approval. This is closure under the conductor's specified boundary, not an impossible atomic clock-and-sign guarantee.

For G2, WebClient prepares method, headers and the body before asking admission. After Go it calculates the budget/deadline, sets timeout and invokes reqwest send. Reqwest 0.13.5 then converts the request, creates a channel and queues it to its async worker before socket activity. There is a real interval before bytes leave. It is safe under the stated ruling because the gate already records in_flight; a stop in that interval cannot claim it prevented admission. The 16-case test deliberately exercises that ordering. A stop that acquired the gate first returns Stopped and no request follows. The real-client negative test proves refusal opens no connection; it does not prove atomic socket dispatch or precisely when construction finished.

Ordinary errors and timeouts return through settled before outcome handling. Unwind is handled indirectly by Lent as noted above. A hung custom callback is not recoverable through Drop. Gate locks never span requests. Approval posts, including the resend and busy loop, still hold the session mutex. Waiting cancellation is acceptable under the explicit S41 scope ruling, but it is not prompt cancellation: CALL_DEADLINE is 30 seconds for a secondary body-loop check, the real issuer timeout is 15 seconds per exchange, and BUSY_LIMIT permits five minutes of cumulative sleeps. Multiple posts can therefore hold the mutex longer than a single deadline. Do not describe CALL_DEADLINE as a whole-operation cancellation bound.

Touched checks

| Check/change | Guarantee at HEAD |
|---|---|
| approve and run_approve | Review, issuer, ticket, mode, head and signer checks remain. Conflict hold spans key opening/signature. New clock checks repair G1. |
| post_stored and secret lending | One sync attempt per ticket, recorded before callback. Secret ownership remains singular. Generation prevents old-secret restoration into a replacement. Stored bytes are resent without signing. |
| seal_and_tell / tell_sealed | Seal and stored-approval deletion precede notification. Active-sync gate is stopped. Cancel/deny after sync use the expiry budget. Removal paths still miss it: H1. |
| poll / view_without_signing / resend | Syncing early returns prevent zero-placeholder bearer use, second signing and second sync. |
| refuse_in / finish_previous | Deferred denial while syncing remains. Session drop stops the gate. Ordinary removal after a sync bypasses the new deadline policy: H1. |
| Session drop / poisoned lock helper | Removed state is discarded, not trusted. Secret and stored approval zeroize on drop. No denial is sent by recovery itself. An away worker may later deny with its own secret. |
| pinned_call / pinned_call_within / execute_within | Exact issuer pin and path-segment checks were moved unchanged into the shared helper. Both bounded and unbounded engine calls reach them. LazyHttp forwards the bounded method. No new engine bypass found. Raw transport methods are not themselves pin guards; direct test calls intentionally use arbitrary endpoints. |
| require_pinned at begin / candidate_may_begin | Unchanged. No candidate exception added. Sync separately checks issuer and transcript issuer equality. |
| Showable-text checks | Parsing, review/assembly checks and unchanged-details checks retained. |
| CALL_DEADLINE / BUSY_LIMIT | Unchanged constants and approval/backoff checks. Limits described above. |
| Review-id check | Retained before opening and under the lock; cleared after signing or sealing. |
| Same-bytes resend | Retained zeroizing stored transcript/signature, no new signature. |
| Conflict hold | Retained through signature and released before HTTP/sync. Five-second busy refusal remains and now has clear text. |
| Exclusive expiry after sync | Retained for sync admission, sync answers and approval resend loop entry. A late approval 200 can still describe earlier acceptance. Denial policy remains incomplete: H1. |

The poison helper is safe for session state: it takes the entire possibly half-written Option before clearing poison. No later command can trust that discarded state. Lent's generation check prevents restoration into a new session. This is not general recovery of every mutex: LazyHttp, syncer and notice locks still have their own poison behavior. The requested session-poison test exercises a displayed review, a fresh begin and an away sync.

S judgments

| Entry | Judgment | Reason |
|---|---|---|
| S34 corrected | Right with a precision qualification | Correctly distinguishes sync answers from late approval answers. Admission is a logical boundary, not socket time. Sealed/replaced outcomes take their own paths before ordinary expiry reporting. |
| S35 corrected | Wrong literal wording; follow-up | Ownership and session-lock description hold. Its old absolute no-send-after-seal sentence conflicts with S41; H1 also limits denial timing. |
| S41 | Right | Gate orders stops and admission. Reqwest work after admission does not reverse the winner. Approval-post waiting is explicitly excluded. |
| S42 | Wrong as implemented | H1: not every denial is bounded, and waiting on LazyHttp can outlive a sampled budget. Removed-session text does not always report skipped expiry notification. |
| S43 | Right | Both requested inclusive clock checks exist and the test covers each. |
| S44 | Right for session recovery | Discards unknown session state and clears poison; normal returning worker and unwind exceptions are accurately separated. Other locks/hung callbacks are not covered. |
| S45 | Needs owner later; no finding | Deliberately open by ruling. Preserve the conflict hold now. Recommendation below. |
| S46 | Partly right; H2 | Correct notice generation and native result guards, and reset works for an already visible review/sync. Pending Begin is missed. Missing app execution remains acknowledged, not a finding itself. |

For the later S45 fix, snapshot the declared set and authority under the directory lock, perform network reads outside it, then reacquire and validate that the relevant history/document state still matches before applying results. If it changed, discard or recompute the comparison. Verified conflict evidence must not be lost or overwritten. Keep final conflict/head validation and signing under one hold. Test a concurrent host change, history advance, conflict write and a slow host; optimizing availability must not permit signing after a committed conflict.

Interleavings and mutation reasoning

- Head/key work crossing exp: now covered by an_approval_is_not_signed_when_the_wait_or_the_key_work_crosses_exp. Removing the first check fails the head-case zero-opens assertion even with the final check retained. Removing the final check lets the key case sign and fails zero-signatures. Mutation reasoned, not executed.
- Cancel/deny/reset/replacement at first and retry admission, both winners: now covered by a_stop_that_comes_before_admission_prevents_the_request (16 cases). Removing gate stopping or ignoring Stopped permits a send in the stop-first cases and fails counts. Removing in_flight reporting fails admitted-first message checks. Mutation reasoned, not executed.
- Live true but admission refused, including retry: covered by added issuer_sync_sends_nothing_once_the_sign_in_is_stopped cases. Settlement counts cover normal returned requests.
- Expiry between preliminary read and admission, admission budgets and late answers/errors: covered by issuer_sync_is_bounded_by_the_approvals_lifetime; a_real_sync_answer_that_crosses_exp_ends_as_expiry covers real late transport.
- Old sync returning while replacement sync is away: now covered by an_old_sync_returns_while_the_replacement_is_itself_syncing. Tickets are [1;16] and [2;16], secrets [101;32] and [102;32]. Mock validates minted ticket/bearer pairs. Old ticket alone is denied; new ticket alone resends; two signatures total.
- Denial at exp after an away sync and failed-denial Cancel again: now covered by a_denial_after_a_sync_has_the_time_left_and_is_not_sent_at_exp. H1's returned-sync reset/replacement and HTTP-lock delay remain uncovered.
- Session-lock poison during review and away sync: now covered. Panic after admission, panic after reset/replacement, and a hung callback remain untested. No permanent engine gate was found on unwind by inspection.
- Reset of a visible review: covered by a_reset_with_a_review_on_screen_denies_and_nothing_signs_after. Reset during Begin mint and Lock before the first view remain uncovered: H2.
- Real timeout coinciding with cancel/reset/replacement and a new session's issuer call is not covered as a combined schedule. App event/result ordering remains untested.

Hands-on checklist (S33/S46 remain open)

- On a disposable permitted app profile, exercise each provider refusal. See syncing, then not-synced, then exactly one automatic native_check, including when another native operation was busy.
- Verify that check uses only GETs to declared hosts and carries no ticket, proof or provider identity. Check fresh, unavailable, stale-device and conflict display; conflict overrides Published.
- Cancel and deny during first sync and retry. Verify prompt stopped/in-flight text, no approval resend, eventual denial or explicit expired/no-notification text, and no browser sign-in.
- Lock during Begin, review, sync, resend and deferred denial. Unlock and start another sign-in. No old result or event may revive it; verify server notification according to the expiry rule.
- Delay an old-generation notice, a same-generation notice until after completion, and a Cancel result until a replacement sync. Verify no stale overwrite or endless syncing screen.
- Lock/unlock during native status/check/publish. Old values, errors and busy cleanup must not alter the new operation.
- Hold a slow host check beyond five seconds. Verify clear busy refusal, zero signing and a successful later restart, without weakening the conflict hold.

Observed test results

- `cargo test --lib browser_approval`: PASS; 40 passed, 0 failed, 1 ignored, 86 filtered out; 0.74 s. Includes G1, denial timing, poison recovery and replacement-sync tests.
- `cargo test --lib native_`: PASS; 60 passed, 0 failed, 18 ignored, 49 filtered out; 136.60 s. Includes the 16 admission cases, real-client refusal, lifetime, conflict and directory-busy tests.
- Both Rust runs emitted one test-only `dropping_copy_types` warning at native_resolution.rs:2917.
- `bun run check`: PASS; 0 errors, 0 warnings. Includes the unrelated working-tree emoji changes.
- `NHJ_ONLY=journey_provider bash scripts/native-history-journey.sh`: PASS, exit 0; 11 checks, including wallet: provider. Debug server build succeeded. Provider used ephemeral port 59905 and a disposable database; cleanup completed. The script also ran its host/vector setup checks. Other ignored wallet journeys were not selected.
- No mutation check was executed. Sensitivity reasoning is above.
- Desktop HEAD remained e8bdc0c. Final status still showed only the pre-existing modified +page.svelte and untracked emoji-rgi.ts. Core had only this new report before commit.

Not checked

No source edits, mutation execution or added repro tests. H1/H2 are source-derived schedules. No app launch, browser automation, UI tests, hardware prompt, release build or packet capture. No full stage 1 re-audit. No installed app-data access, identikey-local access or traffic to port 8070. The provider journey uses that string only as issuer identity and sends to an ephemeral listener. No pull, stash, reset, checkout or clean. The emoji changes were not reviewed or edited; bun check necessarily includes the working tree.
