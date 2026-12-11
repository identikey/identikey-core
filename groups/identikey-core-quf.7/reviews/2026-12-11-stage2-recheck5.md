SEND BACK

Sixth review of identikey-core-quf.7 stage 2. Reviewed desktop 1c38284..627026f against core 8023ffc, the preceding recheck (J1–J5), design r5, S41–S58, and the browser-approval and native-history-service standards. References below are desktop paths; page references mean committed 627026f, not the unrelated emoji edits. Findings are source-derived schedules, not app reproductions.

Engine/page verdict: SEND BACK

K1. High — unlock/create can reopen the approval engine after the wallet was locked.

src-tauri/src/wallet.rs:237–238, :251–252, :261–265; src-tauri/src/browser_approval.rs:932, :1902–1927, :2729–2741.

Concrete schedule: an unlock finishes password verification and writes Some(info) at wallet.rs:251. Suspend it before open_up. A wallet_lock now closes the engine, writes None, runs lock_down and returns successfully. Resume the unlock: open_up unconditionally writes closed=false. WalletState is now None while the engine is open. A begin with the current page/order/lifecycle passes: its command reads the accepted head from disk, not WalletState. It can mint and install a live sign-in after the successful lock. A pending begin command that first samples lifecycle after lock_down also passes. The backend no longer enforces the conductor's wallet-lock ruling, regardless of the page's locking flag. Creation has the identical split publication.

There is also an inverse ordering: an old lock's delayed lock_down can set closed=true after a newer unlock has published Some(info) and called open_up. That leaves an apparently unlocked wallet refusing every begin until another lock/unlock. This second outcome is availability-only, but illustrates why moving one atomic store is insufficient.

Smallest fix: give wallet lock/unlock/create a shared transition epoch and serialize their commit of wallet state and engine admission state. Lock must invalidate older unlock/create completions before waiting; a completion may publish/open only if its epoch is still current. A delayed lock_down must still retire the old session but must not overwrite a newer authorized transition's admission state. Keep the immediate close and avoid holding the transition guard across network denial. Add barrier tests at both publication gaps, including creation, asserting WalletState and engine admission agree and no begin survives the lock without a newer successful unlock.

The new the_wallets_lock_ends_the_sign_in_and_lets_no_begin_in test correctly delays a denial and checks refusal, but calls lock_down/open_up directly and sequentially. It does not exercise either wallet command's split state publication.

Linux opener verdict: ACCEPT under the specified blocking threshold, with K2/K3 non-blocking corrections below. This is a source review, not a Linux compile/runtime certification.

Non-blocking findings

K2. Medium — cleanup of an older result can delete the current sign-in's redirect page.

src-tauri/src/browser_approval.rs:1311–1317, :1969–1985; src-tauri/src/linux_open.rs:90–94.

Schedule: session A is syncing; reset/replacement removes it and B begins, writes its redirect page and returns waiting. A's sync then returns, observes A is gone, sends its denial and returns an error view. marked invokes redirect_done on that old view, which discards every owned page, including B's. This is not merely a tiny scheduling window: a sync may remain away for seconds while B opens. Ordinary poll/reset results also release the session mutex before their cleanup and can race a newer begin. The generation stamped on the view is correct but cleanup ignores it.

Smallest fix: associate redirect ownership with a session generation (or exact page handle) and remove only that session's page; reserve discard-all for process exit. Test old-sync completion after a newer page has been written. Existing new-open and timer tests use exact paths and do not exercise the engine callback.

Not blocking under the supplied rule: B remains visible as waiting in the app and can be cancelled/restarted. This can prevent attachment, but does not establish secret disclosure or a live session hidden from the user.

K3. Low — new_page ends waiting without removing its redirect page.

src-tauri/src/browser_approval.rs:909–913, :1888–1948; src-tauri/src/linux_open.rs:131–138.

Schedule: A is waiting with a redirect file; a page reload calls new_page. end_current removes/denies A, but new_page returns its number without invoking redirect_done. If the new page does not begin another sign-in, A's file remains until its timer fires. The claim that every exit from waiting cleans the file immediately is therefore false. Poison recovery also removes a session without a cleanup tied directly to that removal.

Smallest fix: perform generation-specific cleanup at session retirement, including NewPage and poison recovery, rather than deriving lifetime from returned view phases. Test reload while waiting and inspect the old path without starting another sign-in. This is non-blocking: the independent timer remains, the file is private, and the ordinary successful denial kills the ticket. This does not reopen S58's decision that reload cancels sign-in.

Recheck results

- J1: the engine's mint is the only self.call site. Poll, approval posts/resends, post-approval status and all denials converge on session_call. Issuer-sync retains its separate SyncGate admission path. Session::not_after is set when sync becomes Attempted and survives shown being cleared. LazyHttp takes its transport mutex before forwarding admission; the real client prepares its request before asking admission. The late-200 path records Approved and admission refuses the follow-up GET at exp; the view reports acceptance without claiming browser completion. A lost post-sync resend sets in_doubt and expiry reports an unknown outcome. No new bypass found.
- J2: production BrowserApproval starts closed (the generic test engine starts open); successful create/unlock opens it. wallet_lock closes before its first mutex/await, and begin checks closed under the session hold. The committed page sets locking before its first await and guards start/decide/stopSync. These repair the original single-page button window, but K1 prevents acceptance of the backend guarantee.
- J3: page/order are required. NewPage retires the prior page; a retired begin is refused before mint. The within-page floor and first-step lifecycle sample reject delayed begins after reset or a later lifecycle transition. Ordinary poll and notices do not advance that count. The generation is read in the same session hold that produces each view; the unsigned fast path likewise keeps its hold. S56's mutation-test limitation remains, but the source structure supports the claim.
- A retired page can call browser_approval_page again, and retired reset still cancels the current session. These are ordering controls, not authorization; no caller/window binding was added. In the shipped single-window page, the page request is made once on mount. Mount failure leaves pageId null and start refused. Counter overflow/JavaScript integer precision has no credible normal-use schedule here; no blocking finding on these grounds.
- stoppingSync cleanup now checks stopOp, and lock advances that counter. Removed-session wording no longer claims a denial failed to reach the server. Minor wording follow-up: Sent::Failed can also mean no dispatch, so “was sent, and no answer came” remains more certain than “delivery could not be confirmed.”
- The denial transport test now waits for a pre-lock arrival notification before advancing the clock. The resend test likewise establishes arrival behind the held older denial and checks the complete request log at exp. The late-answer and unknown-outcome tests assert their claimed distinctions. These are meaningful improvements, not sleep-only evidence.
- No new session/directory/transport lock-order cycle found: begin releases the directory hold before engine entry; mint releases transport before session installation; admission does not acquire the session. The Linux launcher wait extends the session hold by its bounded observation interval; no reverse acquisition found. S45/S51/S57 remain as recorded.
- Linux J4/J5: timer and reaper are independent; early nonzero/signal exit returns Err, removes the page and reaches begin's denial path. New opens discard old owned paths, and RunEvent::Exit discards owned pages. Startup sweeping retains unexpired files. The cfg-linux helper references and libc dependency appear type-correct by inspection; no missing stamped reference remains. K2/K3 qualify the lifecycle coverage claim.
- Directory checks use fstat on the descriptors actually opened with O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC; owner/mode checks precede relative creation. openat uses O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC and 0600. Successful raw descriptors immediately acquire RAII ownership; failure paths close them. mkdirat's errno is checked immediately, and write failure unlinks relative to the verified app descriptor. No fd leak or cross-user theft path established. Timers remove their exact tracked path, so an old timer does not delete a differently named newer page. Path-based cleanup/enumeration still assumes the private runtime tree is stable; descriptor-based ownership through deletion would strengthen this, but no new cross-user exploit was established.
- The 120-second timer starts after create_page writes/syncs and the new thread runs: it is a scheduled cleanup bound, not a hard real-time guarantee from file creation. Crash/scheduling limits do not extend server secret validity. Linux unit tests use shortened lifetimes and sleep margins; the committed journeys assert failed-launch cleanup, cancelled tickets and normal-exit removal, but do not test K2/K3 or K1's wallet interleavings. None of those journeys was run in this review.

Browser retention recommendation (non-blocking)

Keep the recorded Chromium limitation explicit. Single-use and the 120-second window bound capability theft; they do not erase evidence that IdentiKey and a particular issuer were used. Under the owner's less-disclosure rule, prefer a future handoff that does not navigate with the attach secret, subject to wire-owner design and browser testing. Do not claim fragment stripping erases browser history, and do not relax file permissions for compatibility.

Validation and limits

- cargo test --lib browser_approval: PASS, 51 passed, 0 failed, 1 ignored; final run 0.61 s. The focused suite was run twice; no mutations were performed.
- Linux is cfg-excluded on this macOS host. No Linux compilation, UI journeys, app build/launch/signing, hardware prompts, browser automation, live-service calls, database access or installed app-data access occurred. Port 8070 was not contacted. No stash/reset/checkout/clean.
- Desktop source was not modified; git diff --stat remains the pre-existing 27-line emoji change to src/routes/+page.svelte, with src/lib/emoji-rgi.ts untracked. Only this report is added to core. Full native-resolution/stage-1 regressions were not rerun.
