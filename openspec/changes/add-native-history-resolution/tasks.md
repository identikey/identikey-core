# Tasks

Stage 1 (wire and host). Keep this list current: a successor picks up
from it.

- [x] Change files (this directory).
- [x] Migration `0019_native_history_documents.sql`; store additions in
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
      (`native_history_tests.rs`, 30 tests, and the vector check).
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

- [x] B1 marker bound to the base: migration
      `0020_native_history_served.sql`, `declare(xid, base)`,
      `declared(base)` (`2e39100`).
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
- [x] B8, in part. Added: the tests named above, hand-written
      expectations (`declared_uri_boundaries_by_hand`,
      `answers_match_bytes_written_by_hand`, hand-encoded CBOR in
      `a_repeated_map_key_is_refused_before_any_work`), the strict
      vector check (`ab9b7f7`), the replay figures, the real account
      route.
- [ ] B8, not added (reasons in build-questions.md, entry 22): the
      statement-log comparison of 1 and 500 records; a trace of
      issuer-sync's authority queries before step 7; counters of
      signature checks; real queue saturation and heavy-ingest
      fairness; an upgrade of a populated database; spacing asserted
      against measured replay; the provider journey as a fourth
      process over HTTP (stage 2).
- [ ] B9 delete `native-approval load-history` (design 4.4). **Not this
      lane's.** The quf.8 lane removes it after the over-HTTP sync
      journey passes with the desktop client. Until then the command
      stays.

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
- [ ] Tests in `native_resolution.rs`: protocol vectors (`declared_uris`,
      `order`, `evidence_sets`, `reader`), an in-memory host, the
      scenarios of design 7.5, 8.6 and section 10.
- [ ] UI: `src/lib/identity.ts`, `src/routes/+page.svelte` (setup,
      publish state, check, conflict, former hosts, text after a sync).
- [ ] Journey: ignored tests `journey_*` in `native_resolution.rs` and
      the wallet part of `scripts/native-history-journey.sh`.
- [ ] Stage 2 questions in `groups/identikey-core-quf.7/build-questions.md`.
- [ ] Bead note (`bd update identikey-core-quf.7 --append-notes`).
