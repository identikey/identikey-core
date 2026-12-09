# Tasks

Stage 1 (wire and host). Keep this list current: a successor picks up
from it.

- [x] Change files (this directory).
- [ ] Migration `0019_native_history_documents.sql`; store additions in
      `native_authority.rs` (`record_digests`, `chain_record`,
      `put_document`, `document`, `declare`, `declared`, `native_count`).
- [ ] `native_history.rs`: codec, flag, base, service description, GET.
- [ ] POST one record: stages 0 to 5, document path.
- [ ] PUT seed.
- [ ] Issuer-sync behind the `TicketProof` seam.
- [ ] Alone mode `identikey-server native-history serve`, with optional
      built-in TLS; flag, base and mount in `main.rs`.
- [ ] Server tests of design section 10.
- [ ] Wire standard and vectors in identikey-protocol.
- [ ] `crates/identikey-server/docs/native-history-host.md`.
- [ ] `scripts/native-history-journey.sh` (host part).
- [ ] Wire `native_approval::sync_proof` when the quf.8 lane exports
      it; un-ignore the ticket-proof tests. **Waits for quf.8.**
- [ ] Delete `native-approval load-history` (design 4.4). **quf.8's
      lane, after the sync journey passes.**

Stage 2 (desktop; the desktop conductor's):

- [ ] `native_resolution.rs`: client, both ports, `issuer_sync`,
      commands (design sections 7 to 9).
- [ ] `native_history.rs`: evidence sets, conflict file, signing gate,
      `accepted_head` rules, mark, former-host list.
- [ ] `browser_approval.rs`: sync and one resend after `stale-state` (D1).
- [ ] The desktop runs of the journey script.
