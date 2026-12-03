# Tasks

- [ ] Fresh advise after preparation
- [ ] Spike `native-wallet-history-commit`: crash between wallet and history, and two concurrent creators
- [ ] History writes, explicit unlock, device enrollment, export/restore, replacement proof
- [ ] `cargo test` for the touched src-tauri crate, and a check of the touched TS/Svelte only

## Handoffs

- quf.6 ingests `identikey-native-history/1` chain bytes and replays them. It does not read `wallet.ikeyw` or `device.json`.
- quf.7 implements `PublicationPort` and `FreshnessPort`, returns document bytes on an extension whose digest changed, and calls `commit_document` for a resolver-set change. A quf.5 adapter is not its network evidence.
