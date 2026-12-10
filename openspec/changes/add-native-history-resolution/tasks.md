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
      (`native_history_tests.rs`, 21 tests).
- [x] Wire standard and vectors in identikey-protocol (`f35de93`):
      `docs/standards/identikey-native-history-service-v1.md` and
      `docs/standards/vectors/native-history-service-v1/`. The vectors
      are generated and checked by `native_history_vectors.rs`
      (`NATIVE_HISTORY_VECTORS_WRITE=1` rewrites them). The `reader`
      cases were written from the rules and no reader has run them.
- [x] `crates/identikey-server/docs/native-history-host.md`.
- [x] `scripts/native-history-journey.sh` (host part: three alone hosts
      over TLS, the vectors replayed, 8 checks). The wallet runs and
      the provider run over HTTP wait for stage 2 and are listed at the
      top of the script.
- [x] The account page test of design 4.5
      (`hostile_record_text_does_not_reach_the_account_page`). It reads
      the page through `native_account_html` after a real sync and
      approval, not through the `/account` route with a session cookie.
- [ ] Release replay figures for Ed25519 and ML-DSA-87 chains. Not
      measured. The heavy class uses the design's 250 ms and 32 records
      unchanged.
- [ ] Delete `native-approval load-history` (design 4.4). **quf.8's
      lane, after the sync journey passes.**

Stage 2 (desktop; the desktop conductor's):

- [ ] `native_resolution.rs`: client, both ports, `issuer_sync`,
      commands (design sections 7 to 9).
- [ ] `native_history.rs`: evidence sets, conflict file, signing gate,
      `accepted_head` rules, mark, former-host list.
- [ ] `browser_approval.rs`: sync and one resend after `stale-state` (D1).
- [ ] The desktop runs of the journey script.
