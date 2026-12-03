# add-group-registrar

> **ACTIVE BUILD**

Activated 2026-12-02 under the campaign grant on bead identikey-core-rd3
(GRANT 2026-12-02, "run this whole intention"), after preparation and
after the orchestrator decided F1 (DECISION 6). The orchestrator told
this lane to activate. `act` still waits for the reader's accept.

**Rigor:** architecture

**Campaign:** identikey-core-rd3, node identikey-core-rd3.2. The grant
and its bounds are on bead identikey-core-rd3 (GRANT 2026-12-02,
"run this whole intention", decided by the orchestrator inside its
goal and non-goals).

**Preparation:** 2026-12-02. Upstream is identikey-protocol
`docs/standards/identikey-group-service-v1.md` ("the profile"), written
into the protocol's standards at `a221f36` (pushed to origin main) from
the draft its reader of record accepted on the fourth read
(`openspec/changes/add-group-service-profile/reviews/2026-12-02-advise-astra-4.md`
in that repository, at `5fee313`). The payloads are those of
`docs/standards/identikey-group-v1.md` ("the group standard"), and the
verifier is the crate `identikey-group` at the same commit. Anchors in
this repository: `openspec/specs/keyspace-governance/spec.md`, "The
governed actor may be a group" (folded 2026-12-02); `docs/ARCHITECTURE.md`
ADR-006, ADR-012, and ADR-013 with its 2026-12-02 amendment;
`crates/identikey-keys/src/keyspace.rs`; and
`crates/identikey-server/src/main.rs` `router_with_keyring`. Campaign
facts used: FACT 3 (other sessions in this checkout), FACT 5 (the
routes), and the decision that the witness, node rd3.3, comes next and
shares the server. Outcome: new contract.

## Why

A governed group needs somewhere to keep its log and to collect
signatures on what its members propose. The profile names that party a
registrar and says how a client talks to it over HTTP. identikey-core
is to host one, so that `ikey group` (node rd3.4) can found a group,
propose, sign, and read it back, and so that the witness (node rd3.3)
and the managed approval ceremony (node rd3.5) have a log to work
against. Nothing in core stores a group today. The registrar is a
convenience and is trusted for nothing a verifier checks (profile 5.2),
so what this change has to get right is that it never stores or serves
something the verifier would reject, never drops evidence it was given,
and never lets its chain go backwards.

## What

- New capability `group-registrar`. It covers the registrar routes of
  the profile, section 4, with base path `/group-registrar` on the
  server's origin, mounted only when `IDENTIKEY_GROUP_REGISTRAR=1`.
- Every entry the registrar keeps is checked first with the
  `identikey-group` verifier, against the state at its parent. Nothing
  here re-implements a rule of the group standard.
- Postgres tables `group_registrar_entries` (the served chain and its
  rivals, settled entries and checked unreadable entries) and
  `group_registrar_proposals` (proposals, the founding proposal
  included), in a new migration of `crates/identikey-keys/migrations`
  (ADR-006).
- A new crate `crates/identikey-groups`. Its module `wire` holds what
  both service roles share (the CBOR shapes of profile 2.3, the `Error`
  map of section 7, path forms, body limits). Its module `registrar`
  holds the store and the routes. The witness of node rd3.3 adds a
  module `witness` beside it, with its own tables.
- A small mount in `crates/identikey-server/src/main.rs`: read the flag,
  and merge the registrar's router.
- The workspace takes `identikey-group` from identikey-protocol by git,
  on branch `main` like `identikey-auth` and `identikey-log`. The lock
  moves all three from `e4fe668` to protocol `84d0f51` or later, which is
  `a221f36` plus `identikey_group::why_unreadable`, the public §15
  classification this change needs (`design.md`, F1).
- Operator limits of profile section 9 and rule 7 of 5.2, stated in the
  capability: what is limited, the default, and that no rival is turned
  away for a limit.

## Impact

- Capabilities: ADDED `group-registrar`.
- ADRs: none. ADR-012 and ADR-013 already say the group profile is the
  governed-actor contract here, and ADR-006 already says Postgres via
  sqlx. `design.md` says why no ADR is owed.
- Dependencies: `identikey-group` added. `identikey-auth` has no change
  between `e4fe668` and `84d0f51`. `identikey-log` has one: an actor
  that is not a curve point is now an `InvalidKey` error where it was a
  panic (protocol `4ded8b7`).
- Schema: one migration, two tables, no change to an existing table.

## User journey & surfaces

No new UI because the registrar is an HTTP API whose bodies are
deterministic CBOR, and its client is the `ikey group` command of node
rd3.4. A person reaches it through that command: they found a group,
propose an entry, sign it, and read the log back, and their own
verifier decides what the log says. With the flag unset, every path
under `/group-registrar` answers 404 and the rest of the server is as
it was. When the registrar refuses, the client gets a CBOR `Error` map
naming why (profile section 7) and nothing on the server changes.

## Out of scope

- The witness: settle, head, its register, recovery, custody, admission
  (node rd3.3, change `add-group-witness`).
- The managed approval ceremony that signs for a member whose key the
  operator holds (node rd3.5).
- The `ikey group` client (node rd3.4, in identikey-protocol).
- Enabling the registrar on `auth.identikey.me`. Deploying, and
  founding a real group, are the human's (campaign non-goals).
- Caller authentication and rate limits by caller (profile section 12).
- The second check of the group standard §9.2 at the registrar. Rule 4
  of profile 5.2 allows a registrar to refuse retired evidence; this one
  stores every rival.
- Forgetting superseded or expired proposals, attaching a head to a
  bundle, and settling on a client's behalf (profile 5.6, 5.4, 8.4 allow
  each; none is done here).
