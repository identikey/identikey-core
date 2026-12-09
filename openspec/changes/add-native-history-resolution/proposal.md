# add-native-history-resolution

Bead `identikey-core-quf.7`. Capability `native-history-resolution`
(new). The contract is `groups/identikey-core-quf.7/design-draft.md` at
r5, accepted by `groups/identikey-core-quf.7/reviews/2026-12-08-r5-advise.md`.
The owner settled D1 to D7 on 2026-12-09, option 1 of each (bead notes).

## Why

A native identity's history lives in one wallet file. Nothing serves it,
so a restored wallet cannot learn the current head, a provider cannot be
brought up to date after `stale-state`, and no second party can check
the chain. Public ingest also needs admission in front of the store,
because one `ingest_candidate` replays a whole history under the head
lock (quf.6 FACT18).

## What

Built in two stages. Stage 1 is the wire and the host. Stage 2 is the
desktop client and belongs to the desktop conductor.

Stage 1:

- Wire standard `identikey-native-history-service-v1` and its vectors
  in identikey-protocol (design section 3).
- The host in `identikey-server` (`native_history.rs`): the service
  description, GET bundle, POST one record, PUT seed, and issuer-sync.
  Mounted at `/native-history` only when `IDENTIKEY_NATIVE_HISTORY` is
  exactly `1`. Unset is 404 for the tree. Any other value fails boot.
- The host's own base, `IDENTIKEY_NATIVE_HISTORY_BASE`. A host serves a
  XID only when that XID's signed document names the base (D5).
- Admission in front of `ingest_candidate`: transport limits, parse,
  served check, link check, trial outside the head lock, then ingest
  under budgets (design section 5).
- The alone mode, `identikey-server native-history serve`, which needs
  only `DATABASE_URL` and mounts no other route.
- Document bytes and the served marker in Postgres (migration `0019`),
  with `put_document`, `document`, `record_digests`, and the marker
  functions in `native_authority.rs`.
- Operator page `crates/identikey-server/docs/native-history-host.md`.
- `scripts/native-history-journey.sh`, as far as it runs without the
  desktop client.

Stage 2 (not in this stage): `native_resolution.rs` and the changes to
`native_history.rs`, `browser_approval.rs`, and the page in
identikey-desktop (design sections 7 to 9).

## Privacy rule

No route, log line, metric, or answer says whether this server holds an
identity, beyond what D5 option 1 serves. Anything more is for a later
authenticated call whose role permits it, by default the owner of that
information. This stage builds no such call.

## Out of scope

- Fork recovery (D3), a threshold mark (D2), CRDT-style ledgers, and
  syncing an elided history (D4). Recorded as directions on the bead.
- Any edit to `native_approval.rs`, `native_approval_http.rs`, or
  `identikey-browser-approval-v1.md`. Issuer-sync's ticket proof is one
  function requested from the quf.8 lane (D7).
- Deployment. The flag is not set on the production guest.
- A trusted-proxy source for the per-source limits.
