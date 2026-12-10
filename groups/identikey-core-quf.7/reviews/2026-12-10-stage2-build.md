SEND-BACK

Reviewed desktop main at 117103e, including the seven requested commits, core eb1ac11, design r5 and the stage 2 questions. File references below are relative to identikey-desktop unless prefixed core. Findings are from source inspection; I did not modify source to reproduce them. Only this report is changed.

Required items

E1. The one-sync limit is per call, not per ticket.

src-tauri/src/browser_approval.rs:881, :948, and :775. `synced` starts false inside `post_stored`. Sequence: approve gets stale-state; sync succeeds; the resend loses its response or gets a retryable error; the session and stored approval remain. The person presses Retry. `post_stored` starts again with false. Another stale-state calls issuer-sync again on the same ticket. The second call can turn an ambiguous successful sync into not-synced and drops the sign-in. This breaks D1's one sync per ticket. The existing tests cover two stale answers within one call only. No second signature was found, but that does not satisfy the sync limit.

Close: keep the sync-attempt/resend state on Session, set it before the call, and preserve it through transport, 5xx and busy retries. Test stale -> synced -> lost response -> user Retry -> stale. Assert one sync, one signature, identical approval bytes and clean termination. Specify how the existing safe transport retry fits the one automatic resend rule.

E2. The new HTTP/sync path loses bounded waiting and expiry checks.

src-tauri/src/native_resolution.rs:277 and :343-349 use `timeout(20s)` followed by `Read::read_to_end`. In the installed reqwest blocking implementation, the timeout is applied to each body read (blocking/response.rs:439-440). A host can drip bytes inside each timeout and keep the reader waiting far beyond 20 seconds, up to the size cap. The reader joins every host worker, so one such host stalls the entire read even when two honest hosts replied. The old approval transport explicitly has a body deadline at browser_approval.rs:388; issuer-sync uses the new transport instead.

Also native_resolution.rs:976-987 retries issuer-sync after sleeps up to 60 seconds, five times, with no ticket/transcript deadline check. browser_approval.rs:888 checks expiry before approve and after sync returns, but not while sync is running. An expiring ticket can continue sending its proof after expiry while holding the session mutex. The old busy limit does not bound these waits.

Close: enforce a total reply deadline, including body consumption, and pass the approval's remaining lifetime into sync. Check it before each send and cap every sleep/request to the remaining budget. On expiry, drop the session and its secret. Test a slow-drip response and expiry during Retry-After with no later request. Test the error path and no approval resend after expiry.

E3. The conflict signing gate does not cover every signing path.

src-tauri/src/native_history.rs:1037-1083 (`begin_genesis`) does not call the conflict gate. A wallet whose history file is lost but whose conflict file remains can run setup against new hosts that answer 404 and sign a new genesis. `create_genesis` at :968-1012 also has no conflict check before its signing branch. A readable, truncated or unreadable conflict file must block before passphrase use, even with no history file.

The still-exposed commands src-tauri/src/identity.rs:289 (`device_authenticate`) and :335 (`challenge_sign`) call `device_signer` and `respond` without consulting the conflict file. `device_signer` at :210 checks only enrollment. They remain on the command allowlist. Thus an identity with a conflict file can still produce device signatures. These commands predate this change, but the new absolute signing rule includes them.

Close: apply the conflict refusal to genesis and all exposed signing commands, before key/passphrase use. Keep the check and signing operation protected against a concurrent conflict write. Add tests for readable and truncated conflict files with history absent, and for both device commands. Assert zero signer calls, zero network requests for blocked signing commands, and no changed files. Keep the existing commit_document, replace_device and approval checks.

E4. Required integration and durability evidence is still missing.

core/scripts/native-history-journey.sh:35 explicitly omits the provider journey required by design section 10. S28 substitutes separately mocked client tests and in-process server tests. Those do not run this engine's signed proof through the real provider and back to the resend. This is precisely where E1/E2 sit. The sixteen real-host wallet scenarios do not include the provider.

src-tauri/src/native_resolution.rs:2469 tests a full former-host list with every entry failing. It does not test the required sixteen entries clearing over two publishes under the seed allowance. :2534 tests a publish overlapped by a new record; it does not test two publishes of the same key independently clearing different former entries without resurrecting either. The scenario restart checks reopen files in the same test process; they do not establish the section 8.6 requirement that conflict blocking survives a new process.

Close: add the live provider journey (behind, same head, ahead, diverged and frozen; one signature, unchanged wallet, no provider history GET, automatic native_check on not-synced). Add the two specified former-list tests and a subprocess conflict/restart test. Run the complete harness on disposable databases and unused ports. The owner's hands-on sign-in is useful but does not replace these assertions.

Optional remarks and checks that held

- The approval diff retains issuer pinning, candidate_may_begin, review identity checks, showable-text checks, the existing busy limit and the stored-approval signing separation. Sync rechecks require_pinned and uses the issuer from the session. Redirects are disabled and the issuer client disables proxies. Not-synced/error drops the session through the old drop function; the app secret remains Zeroizing. I found no new route exposing the proof to the UI or an unpinned host. Existing HTTP header/buffer copies are not guaranteed wiped; the added token string is wiped as in the old transport.
- The reader asks the held document's declared hosts concurrently, rejects invalid bundles/XIDs, scans evidence before counting, requires two replies, fetches committed documents and repeats resolver sets before held-chain comparison. It retains the longer chain across rounds. No backup, former host or issuer supplies a vote. The 14 vector cases actually call check_in through Resolver with canned HTTP responses and compare result/head/evidence sets. They are not parse-only and have no case-name override. The unavailable branch should also assert unchanged disk bytes.
- Evidence sets are independently replayed and must contain genuine conflicting/superseding signatures; duplicates are excluded. The conflict file is persistent, bounded, append-only in this implementation and has no deletion command. Corrupt reads fail closed in the paths that consult it. Existing history `other` evidence blocks the normal signing gate. E3 limits the overall claim.
- Publication follows durable history writes, uses PUT on 404, stops chain publication below F and sends no seed when F is known. Evidence publication checks occupied sequences and reports an unexpected accepted result. Exact active read-back from every declared entry is needed for the mark; a changed publication key prevents an overlapping publish marking the new history. PUT duplicate has a meaningful negative test. A 500 is not interpreted as a stored success. The five retries and Retry-After ceiling are present.
- The requested shorthand that a former entry leaves only on read-back is narrower than design 7.5. The design explicitly also permits `delivered` and reconciliation. The code implements those exceptions; they are not findings because the design wins.
- Declared URI grammar matches the host implementation, including ASCII, DNS-only names, localhost/IP refusal and ports parsed from the written text. Cargo selects rustls with platform native roots. Extra roots and DNS mappings are cfg(test). There is no production option here to disable verification. Redirects are disabled. Byte caps are present; elapsed-time bounds have E2.
- History requests include the XID in the URL and reveal source address/timing to the host. No application identity header or custom User-Agent is set; no cookie store is enabled. A Resolver's client can reuse a connection for the same origin; it is not an anonymity boundary between identities sharing that client. Ordinary commands construct a fresh Resolver. Hosts use reqwest's default proxy handling; issuer-sync disables proxies. I did not measure wire-level pooling, TLS fingerprinting or environment proxy behavior.
- NHJ_TRACE is inside the cfg(test) module, not merely debug_assertions. A setting cannot enable it in the shipped app, including a normal debug app. It prints method, URL, status/outcome, retry delay and elapsed time, not bearer, transcript, signature or body. It does print public XIDs in test URLs. Do not describe it as anonymous logging.
- Setup with an existing wallet uses that wallet's key behind the passphrase. It does not replace the key. Adoption decodes/replays a bundle and checks its XID against the wallet key, with history absent; it writes no publication mark. Picking the longest candidate is not a freshness claim. Host changes check added hosts' descriptions, then use the fresh-read/sign/durable-write/publication path.
- The page prioritizes the conflict state over Published and uses the native loginReady result. Host text is rendered as escaped Svelte text. I found no raw HTML insertion in this flow. The `not-synced` message says the server “did not take” the history, although the contract now means “not known to be synced” after an ambiguous commit. Prefer “The server did not confirm that it has this history.”

Stage 2 decisions

| Entry | Judgment | Reason |
|---|---|---|
| S20 | Right | The corrected vector supplies the second round. All 14 now drive the reader without special handling. |
| S21 | Needs owner | Lexical URI order is deterministic and does not disclose more, but it replaces the design's “named earlier in the document.” A set has no insertion order; canonical assertion order and lexical URI order can differ. Confirm one interpretation in the design/standard and add a case where those orders differ. Neither ordering makes a branch authoritative. |
| S22 | Right | Keeping authority unchanged while a permanent conflict exists is the conservative reading. More verified evidence may still be kept. |
| S23 | Right | An unreadable conflict cannot supply F safely. Send nothing and continue blocking signatures. |
| S24 | Right | Refusing a second genesis and adopting only a verified same-XID candidate matches section 9. Publication must still establish readiness. |
| S25 | Right | Fewer than two valid hosts cannot yield two votes. No migration bypass is authorized; development loopback remains the explicit exception for candidates. Recovery needs a later decision. |
| S26 | Right | Section 7.6 explicitly requires native_check after not-synced. It does disclose the check's time/source to declared hosts, but sends neither issuer nor ticket/proof. The screen deduplicates the check per approval epoch. Integration behavior remains untested. |
| S27 | Right | A separate host-change command implements the existing section 7.5 obligation, not a new recovery mechanism. |
| S28 | Wrong as completion | Separate client/server tests do not meet the specified live provider journey. E4. |

Test coverage and limits

The sixteen shared fake/real-host scenarios cover setup/publication, base mismatch, one host down, below threshold, withheld/stale hosts and backup reads, disagreement, equal-chain evidence, publication observing a rival, evidence against a behind host, not pushing the wallet's fork, occupied-sequence rules, withheld documents, resolver changes, former-host outage, never-stored former documents and delivered/wrong-bundle cases. Several scenarios also cover no seed in conflict, failed rival delivery and conflict rediscovery. Separate tests cover vectors, bad evidence, file growth/truncation, full former lists, seed duplicate, changed-history publication overlap and issuer-sync request construction/refusal. Existing native_history tests cover local crash points and restore checks.

The fake host shares the client's verifier, CBOR helpers and bundle assumptions. Both sides can agree on a wrong service outcome or document/seed rule. The real-host versions reduce that risk for normal seed/append/read-back, evidence order and former-host delivery. They do not validate the provider proof path, production root configuration, adversarial TLS/body timing, a UI native_check event, or true process restart. The network wrapper also injects faults and removes paced 429/503 attempts from its scenario log; its request counts are logical attempts, not raw network counts. Keep that distinction in evidence claims.

No wholly vacuous test was identified. Passing selected filters does not run the sixteen ignored journeys. Missing evidence includes E1-E4's cases, S21's order distinction, and an end-to-end conflict gate check across the older device commands. I did not re-audit stage 1 admission/oracle/upgrade tests or independently rerun release replay measurements. Those remain the accepted stage 1 evidence, not new evidence from this review.

Observed results

- `cargo test --lib native_`: PASS, 44 passed, 0 failed, 16 ignored, 36 filtered out; 77.90 s.
- `cargo test --lib browser_approval`: PASS, 27 passed, 0 failed, 1 ignored, 68 filtered out; 0.73 s.
- `bun run check`: PASS, 0 errors, 0 warnings.
- The real-host journey script was inspected but not run. Its expected long duration was not spent in this review. No claim is made that its sixteen runs passed here.

Not checked

No app launch, browser interaction, hardware prompt, production/release build, packet capture or independent host operator test. No app data was read or written. No access to identikey-local or port 8070. No stash, reset, checkout or clean. The two older desktop reviews supplied regression context; I did not treat their historical send-back verdicts as new stage 2 findings. Source was left unchanged.
