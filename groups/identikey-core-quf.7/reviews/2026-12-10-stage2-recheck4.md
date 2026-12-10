SEND BACK

Fifth review of identikey-core-quf.7 stage 2. Scope A: desktop 9444ec4..1c38284, against core 315244a, the previous recheck, relevant design r5 and S41–S52 decisions, and both wire standards. Scope B: Linux opener introduced by 451bd44, as present at 1c38284. References are desktop paths; Svelte line numbers refer to committed 1c38284, excluding the unrelated emoji edits. Only this report was changed. Findings are source-derived schedules, not app reproductions.

Scope A verdict: SEND BACK

J1. Medium — post-sync requests still bypass the dispatch-time expiry boundary.

src-tauri/src/browser_approval.rs:1380, :1392, :1598, :1012.

The unified denial fix works, but post_stored checks the clock before ordinary pinned_call, not at transport admission. An older invalidated begin can be sending its denial outside the session lock and holding LazyHttp while the current session's sync completes. The current resend passes its pre-call check just before exp, waits behind that denial, then dispatches its signed approval after exp. This is a blocking-lock gap, not unavoidable clock/socket precision, and does not require changing S51's cancellation scope.

There are also unconditional status requests: a resend dispatched before exp can receive 200 after exp and note_approved immediately GETs the ticket. It first clears shown, losing the stored approval expiry. A subsequent poll likewise has no post-sync expiry guard. A lost resend followed by poll at exp also sends. The existing denial matrix's refuse case itself polls at exp; its assertions count denials and approval posts, not all requests.

Smallest fix: carry the post-sync absolute expiry independently of shown and apply admission-time checks to the resend and post-sync status GETs as well as denials. Preserve the distinction between a late answer reporting earlier acceptance and permission to send another request. Test a resend held behind an older invalidated begin's denial until exp, a late successful resend answer, and a status poll at exp; assert the complete request log.

J2. High — Lock leaves a window in which a new begin survives the lock.

src/routes/+page.svelte:340, :351, :437, :811; src-tauri/src/wallet.rs:255; src-tauri/src/browser_approval.rs:2472.

lock() bumps the epoch, clears approvalBusy and sets approval=null, but leaves screen=home until both reset and walletLock return. The start button is consequently visible and enabled. While reset waits for an existing session's denial, press Sign in again. This newer begin carries an order above the reset floor. When reset releases the session lock, the begin can proceed; walletLock only clears WalletState and does not invalidate the engine. The begin installs and opens a browser after locking, and its result has the current page epoch. It leaves a live ticket hidden behind the locked screen. This is a new begin during the lock transition, so the mint-in-flight invalidation test does not cover it.

Smallest fix: synchronously enter a locking/locked UI state before awaiting reset, and reject startBrowserSignIn while that state holds. Keep it through walletLock completion. Test a deliberately delayed reset, an attempted second begin during that delay, and zero surviving sessions/browser opens after lock. If backend lock is intended to guarantee cancellation independently of the page, enforce the same state transition there too.

J3. Medium — a reset from another page erases the first page's cancellation floor.

src-tauri/src/browser_approval.rs:1747–1757, :2480; src/routes/+page.svelte:59.

The floor stores only one (page, order). Sequence: page A sends begin(A,5), which is delayed before entering the engine, then reset(A,6) records its cancellation. Reload the page; page B sends reset(B,1), overwriting A's floor. The delayed begin(A,5) now reaches end_current, sees a different page, mints, installs and opens the browser. The begins counter cannot help because this begin reads it only after both resets. Reload does not cancel a Rust command already queued or waiting for the wallet directory.

Smallest fix: retain cancellation information for every page with outstanding commands, or use a backend-issued page lifecycle token that retired pages cannot reuse. Avoid an eviction policy that resurrects still-running work. Add A-reset/B-reset/late-A-begin to the ordering test, including a directory-wait boundary. The current test proves a new page can start at a low number; it does not test an old page returning after the floor changes.

Recheck results and non-blocking follow-ups

- H1's denial-specific repair is sound by inspection: all deny calls converge on send_deny; Session::deny_not_after supplies the post-sync deadline; LazyHttp holds its lock before forwarding admission; ReqwestIssuer asks after header/body preparation. At exp the denial is refused. Reset, replacement, returned-sync, failed-denial and panic-restored-session cases are covered. J1 concerns the other request paths.
- H2's mint-in-flight counter repair works for reset, cancel, deny and a newer begin after the first begin has entered the engine. The install and browser open occur under the session lock. The ordered reset closes the single-page delayed-entry case. J2/J3 prevent full closure.
- No new session/directory/transport lock-order cycle was found in the production callbacks. Begin releases the directory hold before entering the engine. The mint releases the HTTP lock before taking the session lock. Denial admission reads the clock, not the session. Opening under the session lock does extend cancellation latency through the platform opener; it does not itself introduce a reverse acquisition of the wallet-directory lock. S45 and S51 remain open as instructed.
- Generation stamping is still not atomic with the operation it labels (browser_approval.rs:791). stamped reads session A, releases the mutex, and may then run poll/cancel against session B while stamping B's result with A. Capture generation under the same session hold that produces each view. The generation test constructs a synthetic old result after starting a newer session; it does not exercise a real command acquiring a different session between those two holds.
- stopSync now guards its result by epoch, generation and phase, and the listener rejects late terminal-state notices. Native busy cleanup is epoch-guarded. stopSync's finally still clears stoppingSync without an epoch/operation guard; an old completion can clear a newer cancel's flag. Add that guard during the UI ordering pass.
- Removed-session failure wording is too certain (browser_approval.rs:1507): Denial::Failed includes loss of the response after the issuer received the request, but says the notice “did not reach the server.” Say delivery could not be confirmed. The new test injects a generic transport error and cannot distinguish delivery from response loss.
- Settle is created before transport entry, records successful admission, and settles on ordinary return or unwind. Its new test genuinely checks panic both before and after admission. The remaining panic/poison limits in S44 are unchanged.
- The denial-lock test uses a 300 ms sleep, not a barrier proving the denial reached the locked transport. It can pass when the worker first samples time only after the clock advance. Replace that sleep with an observable pre-lock arrival barrier. The real-client test proves refused admission opens no connection, not atomic socket dispatch or request-build completion.
- page/order are optional and zip silently treats a missing half as unordered. This preserves legacy calls but supplies no delayed-entry cancellation guarantee for them. A caller controlling these IPC arguments already controls begin/reset; the floor is not an authorization boundary. A fresh page UUID avoids permanent refusal from a previous load's large counter; no normal same-page counter-exhaustion issue was found. Reject partial pairs and document or eliminate the unordered command mode.

Linux opener — verdict: SEND BACK

J4. Medium — the redirect file has no 150-second lifetime bound and survives app quit.

src-tauri/src/linux_open.rs:113–116, :75.

Cleanup first blocks in child.wait(), then sleeps for 150 seconds. If xdg-open or its selected launcher remains running, the secret-bearing file remains for that entire time plus 150 seconds. If the desktop app quits before cleanup, its detached thread disappears and the file stays until another open sweeps it or the runtime directory is removed. No exit cleanup is registered. Even a failed child exit retains the file for the full sleep.

Smallest fix: schedule deletion from file creation independently of child reaping; track owned files for normal app-exit cleanup and remove immediately on a known launch failure. Sweep expired leftovers at startup, not just the next sign-in. Document crash cleanup separately. Test a non-exiting child, nonzero exit and ordinary app quit on Linux. The 150-second retention policy is conservative relative to the 120-second mint/attach window: it does not extend server validity, but retains a secret after it is useful. It must be an actual lifetime bound, not a delay after launcher exit.

J5. Medium — asynchronous launcher failure is reported as a successful browser open.

src-tauri/src/linux_open.rs:100–118; src-tauri/src/browser_approval.rs:980.

Only spawn failure returns Err. A successfully spawned xdg-open that immediately exits nonzero has its result discarded; begin keeps the session and displays Waiting. For example, a sandboxed default browser unable to read the runtime path can fail after spawn, leaving no attach page and a live ticket until expiry. The error branch in begin that denies the ticket is never reached for this known launch failure.

Smallest fix: observe launcher failure and propagate it to the matching session, clean up the file and end that ticket. Use a bounded strategy so a launcher that remains alive does not hold the session mutex indefinitely. For sandboxed browsers, either use an explicitly supported file/portal handoff that preserves secret privacy or present a clear unsupported-browser error. Never fall back to passing the attach URL on a command line. Test nonzero launcher exit and a sandbox without access to the path.

Linux security observations and non-blocking follow-ups

- The filename contains 128 random bits. create_new(true) provides exclusive creation and rejects a pre-existing final-component symlink; the absence of an explicit O_NOFOLLOW flag is not by itself a final-file overwrite vulnerability. Files are requested as 0600 and the directory as 0700. symlink_metadata rejects a pre-existing symlink at the application-directory leaf.
- The code does not validate the base directory's owner/mode/symlink status or the application directory's UID, and checks the directory by path before later path-based creation. This relies on XDG_RUNTIME_DIR already satisfying its private, user-owned contract. Harden by checking effective-UID ownership and private permissions on both directories, opening a verified directory without following symlinks and creating relative to that descriptor. I did not establish cross-user secret theft under a correctly provisioned private runtime directory; missing checks alone are not such a proof.
- All five HTML-sensitive characters are escaped in the quoted meta-refresh attribute. The caller restricts the URL to the pinned attach shape. The referrer meta precedes navigation. The xdg-open argument is the random file path, not the URL; stdout/stderr are discarded, and these functions do not log the secret. The file path itself reveals use of IdentiKey, so the module's claim that it reveals “nothing” is too broad.
- The file URL contains no attach secret, but its contents do. The destination still receives the secret in its fragment until its own page removes it, as required by the standard. This implementation cannot establish that every browser's history, cache or session-restore machinery avoids retaining that transient destination or redirect content. No browser persistence guarantee should be claimed from HTML escaping or no-referrer alone. Inspect actual supported browsers and crash/session restore on Linux; none was run here.
- Flatpak/Snap file access and portal behavior remain unverified, not universally unsupported. No chmod relaxation or copying into a shared readable directory is acceptable as a compatibility fix.
- The next-open sweep removes every attach-prefixed entry, not only expired files; multiple app processes could delete each other's still-needed redirect pages. Scope cleanup to owned/expired artifacts. A cancellation does not currently remove its page immediately either.

Validation and limits

- cargo test --lib browser_approval: PASS, 46 passed, 0 failed, 1 ignored; 0.67 s.
- cargo test --lib a_transport_panic_still_settles_the_admitted_request: PASS, 1 passed; 15.11 s.
- The Linux module is cfg-excluded on this macOS host, including its escaping test. Neither run validates the Linux opener.
- No source edits, mutation runs, app builds/launches/signing, browser automation, hardware prompts, live service calls, database access or installed app-data access. Port 8070 was not contacted. No stash/reset/checkout/clean. Desktop diff remains only the pre-existing 27-line emoji change, with emoji-rgi.ts untracked. No full stage 1 or native-resolution regression suite was rerun. The findings above need focused regression cases and the previously outstanding UI ordering pass.
