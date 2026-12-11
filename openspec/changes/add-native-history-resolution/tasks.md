# Tasks

Stage 1 (wire and host). Keep this list current: a successor picks up
from it.

- [x] Change files (this directory).
- [x] Migration `0019_native_history_documents.sql` (documents and the
      served marker); store additions in
      `native_authority.rs` (`record_digests`, `chain_record`,
      `put_document`, `document`, `declare`, `declared`, `native_count`).
- [x] `native_history.rs`: codec, flag, base, service description, GET.
- [x] POST one record: stages 0 to 5, document path.
- [x] PUT seed.
- [x] Issuer-sync, wired to `native_approval::sync_proof` (quf.8
      `9defa49`) through `approval_proof`.
- [x] Alone mode `identikey-server native-history serve`, with optional
      built-in TLS; flag, base and mount in `main.rs`.
- [x] Server tests of design section 10
      (`native_history_tests.rs`, 39 tests, two pool tests in
      `native_history.rs`, and the vector check).
- [x] Wire standard and vectors in identikey-protocol (`f35de93`,
      corrected to design r5 in `aa596db`, vectors `4dc4c9e`):
      `docs/standards/identikey-native-history-service-v1.md` and
      `docs/standards/vectors/native-history-service-v1/`. The vectors
      are checked by `native_history_vectors.rs`. The check fails when
      the identikey-protocol checkout is not beside this one.
      `NATIVE_HISTORY_VECTORS_WRITE=1` rewrites the file and then
      fails, so a write run is never a pass. The `reader` cases were
      written from the rules and no reader has run them.
- [x] `crates/identikey-server/docs/native-history-host.md`.
- [x] `scripts/native-history-journey.sh` (host part: three alone hosts
      over TLS started with an empty environment, the vectors
      replayed, the service description compared byte for byte, 12
      boot refusals; 9 checks). The wallet runs and the provider run
      over HTTP wait for stage 2 and are listed at the top of the
      script.
- [x] The account page test of design 4.5
      (`hostile_record_text_does_not_reach_the_account_page`): a real
      sync and approval, then the real `/account` route with the
      session cookie and its policy header.
- [x] Release replay figures for Ed25519 and Ed25519 with ML-DSA-87
      chains (`replay_figures` in `native_authority.rs`, ignored by
      default). Under heavy load, 1,000
      records: Ed25519 about 0.5 ms a record, hybrid about 5.8 ms a
      record. Full figures in the host document. The heavy class keeps
      the design's 250 ms and 32 records.

Review of `69e57eb` (`groups/identikey-core-quf.7/reviews/2026-12-10-stage1-build.md`).

- [x] B1 marker bound to the base: table `native_history_served`,
      `declare(xid, base)`, `declared(base)` (`2e39100`; the table is
      made by 0019 since `f854969`).
- [x] B2 a seed's rival at a handoff is charged as evidence before the
      store (`2e39100`).
- [x] B3 no repeated map key at any depth (`2e39100`).
- [x] B4 the standard brought to design r5 (protocol `aa596db`); limits
      settable through `IDENTIKEY_NATIVE_HISTORY_LIMITS` (`2e39100`).
- [x] B5 issuer-sync stores all or none in one transaction
      (`ingest_chain_run`); every failure is `not-synced` (`2e39100`).
- [x] B6 the flag is exactly `1`; a set and bad flag or base stops the
      boot (`2e39100`, journey `3768aa4`).
- [x] B7 the journey compares bytes and passes with no locale set
      (`3768aa4`).
- [x] B8. Added: the tests named above, hand-written expectations
      (`declared_uri_boundaries_by_hand`,
      `answers_match_bytes_written_by_hand`, hand-encoded CBOR in
      `a_repeated_map_key_is_refused_before_any_work`), the strict
      vector check (`ab9b7f7`), the replay figures, the real account
      route; and, after the recheck, the four admission tests under C5
      below.
- [ ] Not performed, accepted as deferred by the second review: the
      statement-log comparison of 1 and 500 records for a XID that is
      not served; an upgrade of a populated database (before any
      deployed upgrade is claimed); the provider journey as a fourth
      process over HTTP (stage 2).
- [ ] B9 delete `native-approval load-history` (design 4.4). **Not this
      lane's.** The quf.8 lane removes it after the over-HTTP sync
      journey passes with the desktop client. Until then the command
      stays.

Recheck of `964fa78`
(`groups/identikey-core-quf.7/reviews/2026-12-10-stage1-recheck.md`).

- [x] C1 the head is read inside the chain-run transaction; nothing
      fallible after the commit (`f854969`;
      `a_committed_chain_run_needs_nothing_after_the_commit`,
      `a_chain_run_whose_commit_fails_stores_nothing`). The lost
      commit acknowledgement is stated in the standard and the host
      document.
- [x] C2 a range for every limit, checked arithmetic, rules across
      limits (`2c7f539`;
      `limits_have_finite_ranges_and_safe_combinations`,
      `the_highest_limits_boot_and_an_impossible_count_is_an_error`).
- [x] C3 sync: transport answers only before the ticket; the record
      cap at step 5; one answer after (`2c7f539`, standard `f8ac77e`;
      `sync_has_transport_answers_before_the_ticket_and_one_answer_after`).
- [x] C4 the port read from the written text (`949b1cc`, vectors
      `55ff7c3`; `declared_uri_boundaries_by_hand`).
- [x] C5 `nothing_before_step_seven_reads_the_authority_store`,
      `proof_calls_and_verifier_attempts_are_counted_where_they_happen`,
      `pool_tests` and
      `queues_fill_wait_and_run_out_on_the_routes`,
      `pacing_follows_the_observed_store_duration` (`2c7f539`).
- [x] C6 `held-against-agreed` has its second round; the
      withheld-document explanation is corrected (`949b1cc`, vectors
      `55ff7c3`).
- [x] Pins: a compatible pin on an active prefix is synced
      (`a_compatible_pin_on_an_active_prefix_is_synced`); build
      question 18 and the standard corrected.
- [x] PUT `duplicate` recorded as an amendment (standard 4.5 and
      section 5, build question 7). The publisher's handling of it is
      a desktop test this lane cannot add.
- [x] Migrations folded into `0019_native_history_documents.sql`
      (`f854969`); the table-name guard exempts one exact path.

Third review of `cbe93d5`
(`groups/identikey-core-quf.7/reviews/2026-12-10-stage1-recheck2.md`).

- [x] D-1 a real heavy ingest, stopped inside the store call with its
      worker: a second heavy request waits, a third is refused at
      once, a light identity is written meanwhile, the waiting one's
      wait runs out
      (`a_running_heavy_ingest_leaves_a_worker_for_a_light_identity`).
      The same scene with stage 5 ignoring the heavy class is run in
      the test and must fail those checks.
- [x] Counters named proof calls and record-verifier attempts, with
      their limits stated; counters and `Pace.took`/`spacing` compiled
      into tests only; the `ingest_chain_run` comment qualified.
- [x] Host document: the ranges as ceilings with what the extremes
      cost and sizing guidance; a POST can answer 500 after storing.
      The same note for publishers is in the standard, 8.1.
- [ ] Maintenance, for the owning lanes (not this one; do not change
      here): `ingest_candidate` (through `apply`) and `install_pin` in
      `native_authority.rs` read the head after their commit, so they
      can return an error after storing. Move those reads inside the
      transaction, as `ingest_chain_run` does. Until then a POST can
      answer 500 after a stored record; a resend gives `duplicate`.

Stage 2 (desktop; identikey-desktop `main`). Keep current.

- [x] `native_resolution.rs`: URI rules, resolver document, HTTPS client
      (reqwest, already a dependency; no `ureq` in the lock), both
      ports, `issuer_sync`, `setup_in`, `adopt_in`, `change_hosts_in`,
      `check_in`, commands `native_status|setup|adopt|publish|check`
      (desktop `3479b68`).
- [x] `native_history.rs`: evidence sets, conflict file, signing gate,
      `accepted_head` rules, mark, former-host list and reconcile,
      publication job and receipt, `publish`, `adopt_history` (`3479b68`).
- [x] `browser_approval.rs`: one sync and one resend after `stale-state`
      (D1 option 1), "syncing" view, three engine tests (`3479b68`).
- [x] Tests in `native_resolution.rs`: protocol vectors (`declared_uris`,
      `order`, `evidence_sets`, all 14 `reader` cases, the document
      bytes), an in-memory host, the scenarios of design 7.5, 8.6 and
      section 10, issuer-sync sent and not sent. 78 pass in the crate.
- [x] UI: `src/lib/identity.ts`, `src/routes/+page.svelte` (setup,
      adopt, change hosts, publish state, check, conflict, former
      hosts, the syncing view, text after a sync). Not yet seen in a
      running app: the bundle was not to be rebuilt.
- [x] Journey: 16 ignored tests `journey_*` in `native_resolution.rs`,
      run by `scripts/native-history-journey.sh` against four hosts
      over TLS (26 checks pass).
- [x] The provider run over HTTP: the OP as a fifth process, desktop
      test `journey_provider` (behind, same head, ahead, diverged,
      frozen). Questions S28, S32.
- [x] Stage 2 review (`reviews/2026-12-10-stage2-build.md`): E1 one
      sync for a ticket (state on the session); E2 one deadline for a
      whole reply, issuer-sync bounded by the approval's `exp`; E3 the
      conflict gate before genesis, setup, host change and both
      device-key commands; E4 the provider run, the two former-list
      tests, the gate in a new process. Shape A order by compared URI.
- [x] Stage 2 recheck (`reviews/2026-12-10-stage2-recheck.md`): F1
      the sync and its resend end at `exp` exclusive, with the time
      left to the clock's precision; F2 cancel and deny seal the
      session during the sync, the app secret is moved and not copied,
      the syncing view has Cancel; F3 the approval's conflict and head
      check, key opening and signature are one hold of the directory
      lock; F4 the provider journey requires each refusal by itself,
      counts signatures and has issuer pin cases. Questions S34 to S39.
- [x] Second recheck (`reviews/2026-12-10-stage2-recheck2.md`): G1 no
      signature after expiry; G2 one admission point for sync requests;
      denial bounded by `exp`; poisoned session lock; busy-directory
      text; view generation, lock and native-result guards in the page.
      Questions S41 to S46. Open point S45.
- [x] Third recheck (`reviews/2026-12-10-stage2-recheck3.md`): H1 one
      denial function with the deadline read at dispatch; H2 a begin
      that was invalidated installs nothing and opens no browser;
      view stamping, page guards, settlement guard. Questions S47 to
      S52. Open points S45 and S51.
- [x] Fourth recheck (`reviews/2026-12-10-stage2-recheck4.md`): J1
      every request after a sync is admitted at the transport and none
      goes at or after `exp`; J2 the wallet's lock closes the engine;
      J3 the engine numbers page loads and refuses a retired one.
      Questions S53 to S58. Open points S45, S51, S57, S58. J4 and J5
      (Linux opener) are with the Linux agent.
- [x] Fifth recheck (`reviews/2026-12-11-stage2-recheck5.md`): K1 the
      wallet's state and the engine's admission are one door, published
      in one step. Questions S59 and S60. K2 and K3 (redirect page
      cleanup) are with the Linux agent.
- [x] Sixth recheck (`reviews/2026-12-11-stage2-recheck6.md`): L1 a
      sign-in is bound to the wallet transition that admitted it and
      asks the door before every key open and at every request's
      admission; L2 unlock and create read the door's number when the
      command arrives. Questions S61 to S64; S57 corrected.
- [ ] The page's own `native_check` after `not-synced`, and the new
      Cancel on the syncing view, have not been run in the app (S33).
- [x] Stage 2 questions S20 to S28 in
      `groups/identikey-core-quf.7/build-questions.md`.
- [x] Bead note.
