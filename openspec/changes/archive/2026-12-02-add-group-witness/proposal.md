# add-group-witness

> **ACTIVE BUILD**

Activated 2026-12-02 under the campaign grant on bead identikey-core-rd3
(GRANT 2026-12-02, "run this whole intention"), after preparation. The
orchestrator's brief for node rd3.3 says the grant covers activating
this change. `act` still waits for the reader's accept.

**Rigor:** architecture

**Campaign:** identikey-core-rd3, node identikey-core-rd3.3. The grant
and its bounds are on bead identikey-core-rd3 (GRANT 2026-12-02, "run
this whole intention", forks decided by the orchestrator inside the
goal and non-goals written there).

**Preparation:** 2026-12-02. Upstream results:

- identikey-protocol `docs/standards/identikey-group-service-v1.md`
  ("the profile"), landed at protocol `a221f36` (node rd3.1). This
  change builds its witness role: sections 2, 3, 4, 6, 7, 9, 10.2, and
  the witness cases of section 11.
- identikey-protocol `docs/standards/identikey-group-v1.md` ("the
  group standard") and the crate `identikey-group`, at the lock,
  protocol `25d17a0`. Every check of an entry, a receipt, a bundle, and
  a record is that crate's.
- `add-group-registrar` (node rd3.2), landed here at `3d3ac97`: crate
  `crates/identikey-groups` with modules `wire` and `registrar`,
  migration `0011_group_registrar.sql`, the mount
  `with_group_registrar` in `crates/identikey-server/src/main.rs`, and
  the subcommand dispatch at the top of `main()`.
- Campaign facts and decisions used: FACT 4, 5, 6, 7, 9, 13, 14, 15,
  16 and DECISION 4 on the root bead.

Anchors in this repository: `openspec/specs/keyspace-governance/spec.md`
("The governed actor may be a group", "Freshness witness for new
authority"); `docs/ARCHITECTURE.md` ADR-006 and ADR-013 with its
2026-12-02 amendment; `crates/identikey-groups/src/wire.rs`;
`crates/identikey-groups/src/registrar/`. Outcome: new contract.
Authority: the campaign grant covers activating this node once it is
prepared; `act` waits for the reader's accept.

## Why

A group's policy names one witness key, and an entry of the group
takes effect only when that key has signed a receipt for it. The
witness is trusted for order, for its clock, and for what is current
(group standard §9.1). The one thing it must never do is sign receipts
for two entries at one sequence of one group: that freezes the group
for every verifier shown both, for good. Nothing in identikey-core
signs a receipt or a head today, so `ikey group` cannot settle an
entry against this server and the managed approval ceremony (node
rd3.5) has nothing to settle with. This change makes identikey-core a
witness. What it has to get right is that the decision to settle is a
row written durably before any signature exists, that no two rows can
exist at one sequence whatever the processes do, and that a register
it cannot vouch for stops signing instead of guessing.

## What

- New capability `group-witness`: the witness routes of profile
  section 4 at the base path `/group-witness` on the server's origin,
  mounted only when `IDENTIKEY_GROUP_WITNESS=1`.
- Module `witness` in `crates/identikey-groups`, beside `registrar`,
  sharing `wire`. Every check is the `identikey-group` verifier's.
- Migration `0012_group_witness.sql` in
  `crates/identikey-keys/migrations`: the register
  (`group_witness_rows`, one row for a sequence of a group, never
  changed and never removed), the groups it serves with the verifier's
  stored record (`group_witness_groups`), its keys and whether each is
  in recovery (`group_witness_keys`), and the evidence that started or
  ended a recovery (`group_witness_recovery_events`).
- One witness key per deployment, an Ed25519 seed from
  `IDENTIKEY_GROUP_WITNESS_KEY` or from a file under
  `IDENTIKEY_DATA_DIR` that the server creates on first boot. A key the
  register has never seen, other than one this boot created, starts in
  recovery.
- Receipt inspection (profile 6.4 rule 11) and recovery (profile 6.10).
- Operator subcommands of `identikey-server`, wired like
  `group-registrar prune-founding`: `group-witness admit` (profile 6.3),
  `group-witness start-recovery`, `group-witness end-recovery`, and
  `group-witness status`. None is an HTTP route.
- `POST W/custody` (profile 10.2), answered from the witness key, the
  OP's signing key, and the managed keys of hosted accounts, through a
  seam the server fills.
- The few functions of `registrar` that say what the verifier's check
  means (approved, open, refused; key elements read at the check) move
  to a crate-private module both roles use. The registrar's behaviour
  does not change.
- A mount in `crates/identikey-server/src/main.rs` beside the
  registrar's: read the flag, load and enrol the key, merge the router.

## Impact

- Capabilities: ADDED `group-witness`.
- ADRs: will amend `docs/ARCHITECTURE.md` with ADR-014, "identikey-core
  hosts a group witness; its register is the decision". `design.md`
  says what it records.
- Schema: one migration, four tables, no change to an existing table.
- Dependencies: none added. The crate gains `ed25519-dalek` only
  through `identikey-group`'s `build::Signer`, which it already has.
- Operators: a deployment that turns the witness on takes on a
  durability duty for its database (design.md, "Durability").

## User journey & surfaces

No new UI because the witness is an HTTP API whose bodies are
deterministic CBOR, and its client is the `ikey group` command of node
rd3.4, which already speaks these routes to the in-memory witness of
its tests. A person reaches it through that command: `ikey group
settle` asks this witness for a receipt, `ikey group verify` asks it
for a head. With the flag unset, every path under `/group-witness`
answers 404 and the rest of the server is as it was. When the witness
refuses, the client gets a CBOR `Error` map naming why (profile section
7). An operator reaches admission and recovery through the
`identikey-server group-witness` subcommands on the host, which print
what they did.

## Out of scope

- The managed approval ceremony (node rd3.5) and any change to the
  registrar's routes, tables, or answers (node rd3.2, landed).
- Turning the witness on for `auth.identikey.me`, creating a production
  witness key, deploying, and founding a real group. Those are the
  human's (campaign non-goals).
- More than one witness key in a deployment, and changing the key
  while the register holds rows under it. Tracked in ADR-014's
  consequences.
- Caller authentication and rate limits by caller (profile section 12).
- Filling the registrar's `witnesses` hint (profile 2.3) when both
  roles are mounted. The journey node (rd3.6) can do it.
- An index of managed keys for the custody route. It reads the custody
  records on each request (design.md, "Custody").
- The anchor, quorum exit, halt and recover (campaign non-goals).
