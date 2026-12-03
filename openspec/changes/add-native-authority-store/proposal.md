# add-native-authority-store

> **ACTIVE BUILD**

Bead `identikey-core-quf.6`. Architecture rigor. Initial architecture by
Fable 5.2 (`claude-fable-5-2`), 2026-12-03. Accepted by astra-arch-review
round 2 (`reviews/2026-12-03-astra-advise-r2.md`) after one send-back.
Activated under the recorded orchestrate grant on the root bead. Runtime
is this node's implementation.

**Preparation (2026-12-03).** Inputs read:

- authority contract `add-native-identity-authority/design.md`
  (`c7ea352`, `a6247c2`), sections 5, 6, 9, 10, 11 and 12;
- release policy `update-native-custody-release-policy` (`e4166f0`),
  the quf.6 obligations and gates G6 and G10;
- the runtime verifier, protocol `1da223aaea47bb40494d1a5f902a0e959a033b4a`,
  `crates/identikey-auth/src/native_state.rs`;
- browser profile `add-native-browser-approval-profile/design.md`
  (`d7a6d08`, `23d0bf2`), sections 4, 8 and 9;
- FACT14 from the wallet lane (proposed; treated as a consumer
  requirement);
- `crates/identikey-keys/migrations/` and the inline migration 10 in
  `crates/identikey-keys/src/lib.rs`.

## Why

The authority contract says what a verifier keeps and when a record is
accepted. The runtime verifier (`NativeState`) does the checking in
memory. Nothing yet keeps that state in the OP's database, binds a XID
to one authority mode, or gives the browser path a lookup it can order
against a revocation. The authority contract hands all three to this
node (section 12, and its tasks' handoff list).

## What changes

- **One migration, `0014_native_authority.sql`.** Four tables:
  `authority_enrollments`, `native_authority_heads`,
  `native_authority_records`, `native_authority_attempts`. Records and
  enrollments cannot be updated or deleted. No table has a column for
  private key material.
- **One authority mode per XID, decided by one primary key.** A trigger
  on `accounts` insert and on `accounts.xid` update enrolls the new XID
  as `hosted`, and the migration backfills the existing accounts. A
  first native genesis enrolls `native-v2` in the transaction that
  stores it. Whichever commits first wins, and the other is refused. A
  valid genesis never migrates a hosted identity, and renaming an
  account onto a native XID fails the same way.
- **Ingest through the verifier.** The store rebuilds `NativeState` from
  the stored bytes under a row lock, calls `observe` or
  `observe_pinned_run`, and writes only what the verifier's outcome
  says changed, in the same transaction. A failed or refused candidate
  leaves nothing, including no enrollment.
- **A lookup the browser path can order.** `authority_for_update` runs
  inside the caller's transaction and takes the same row lock an ingest
  takes, so a revocation and an approval for one XID have one order.
- **Public history.** The exact unsigned records and their signatures,
  the head digest, and the status, for the wallet and resolver lanes.
- **A new module in `identikey-keys`**, `native_authority.rs`. No HTTP
  route, no server flag, no desktop or protocol change.

## What does not change

- The verifier's rules. The store adds no acceptance rule and removes
  none, including the duty to keep every valid rival and its signatures.
- Hosted accounts, signup, passkeys, managed keys, tokens. The one
  effect on them is that a signup for a XID already enrolled native
  fails.
- Freshness. A stored head is the newest record this OP was shown. The
  consequential read stays with ADR-007 and quf.7.

## Not in this change

- Routes, rate limits, and publication (`identikey-core-quf.7`).
- Browser approval tables, sessions, and provenance
  (`identikey-core-quf.8`).
- Document resolution for a native identity (`quf.7`).
- Any release flag (`quf.3`, `quf.9`).

## Impact

- New capability `native-authority-store`.
- `Cargo.lock` moves `identikey-auth` from `25d17a0` to `1da223a`. That
  is the builder's step and the reader should expect it in the build
  diff.
- `.sqlx/` is regenerated.

## Forks

Settled in this draft and recorded in `steer.md`: the store reads the
head's operational entries from the accepted bytes itself, because the
verifier at `1da223a` exposes none.

Not settled, for the reader and the orchestrator (design section 14):

1. Whether a native identity may ever have an `accounts` row. This
   draft says no. Insert and `xid` update are both closed; a later
   need for a native account row is a reviewed change to the trigger.
2. Replay cost on a long chain, and whether to ask the protocol for a
   restore constructor.
