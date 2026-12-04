# Tasks

- [x] Fresh advise after preparation (`reviews/2026-12-03-r2-advise.md`, contract `0edbf97`). Contract review only. Not implementation acceptance.
- [x] Spike `native-wallet-history-commit`: crash between wallet and history, and two concurrent creators. Kill at `after-wallet-link` leaves one wallet, no history, and `needs-genesis`. Finish is `begin_genesis` with a projected XID document. Desktop `cargo test --offline --locked --lib native_history` (11 passed, including that kill).
- [x] History writes, explicit unlock, device enrollment, export/restore, replacement proof. Same run: real XID document commit, FreshChain D0 to a later document, N=2 withhold with unchanged files and no new signature, replacement accepted by `NativeState` with `next` carried, export/restore wrong passphrase, wrong XID, and a short chain, replacement crash cuts, compressed P-256 selection with no keychain substitution.
- [x] `cargo test --offline --locked --lib native_history` for the desktop crate. UI sources were not changed in this pass.
- [x] Independent implementation-mapping review of this amendment and the desktop code. Schema review r2 does not check this box. Accepted in `reviews/2026-12-03-impl-r3-advise.md` against desktop `f03c11b6efcb756dd8a924ec858b0f9bfd8c1f80`. r1 and r2 sent the mapping back; r3 accepts the slot, lock, document, and restore bindings, including wallet A with document-less chain B relabeled only at the outer XID.

## Handoffs

- quf.6 ingests `identikey-native-history/1` chain bytes and replays them. It does not read `wallet.ikeyw` or `device.json`.
- quf.7 implements `PublicationPort` and `FreshnessPort`, returns document bytes on an extension whose digest changed, and calls `commit_document` for a resolver-set change. A quf.5 adapter is not its network evidence.
