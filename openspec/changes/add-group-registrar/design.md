# Design: add-group-registrar

## Status and boundaries

Proposed contract. Nothing here is living until an architecture reader
has accepted it and it is folded.

The source is identikey-protocol
`docs/standards/identikey-group-service-v1.md` at `a221f36` ("the
profile"): sections 2, 3, 4, 5, 7, 8.1, 9, and the registrar cases of
section 11. Its payloads are those of
`docs/standards/identikey-group-v1.md` ("the group standard"), and the
checks are those of the crate `identikey-group` at the same commit. This
change builds the registrar role only. The witness role is node rd3.3,
change `add-group-witness`, and shares the server and the crate this
change adds.

The contract adds no rule to either standard. Where the profile leaves
a choice to the registrar or its operator, this design makes it and the
delta states it: the base path, the flag, the limits, and four things
the profile allows and this registrar does not do (refuse retired
evidence, forget proposals, attach a head, settle for a client).

## Where it lives

A new library crate, `crates/identikey-groups`.

| Module | Holds | Used by |
|---|---|---|
| `wire` | The CBOR shapes of profile 2.3 (`Tip`, `Proposal`, `Signature`, `Placed`, `Service`), the `Error` map and the status table of section 7, path forms of 2.2, reading a request body under the 131,072-byte limit, writing a `no-store` CBOR response, the closed-map reader for requests, and reading a `Settled` (group standard §13) from a request. | registrar now, witness next |
| `registrar` | The route logic of profile 5.3 to 5.8, the store (sqlx), and an axum `Router` for the base path. | the server |

The witness adds `witness` beside `registrar`, with its own tables and
its own router, and mounts at its own base path. Nothing in `registrar`
moves when it does. The crate depends on `identikey-group`, `sqlx`,
`axum`, `dcbor`, and `bs58`. It does not depend on `identikey-keys`.

Why not `identikey-keys`: that crate is managed custody (C2), and
ADR-012 already keeps it a replica for keyspaces. A group log is not
custody, and the witness will hold a signing key whose duties have
nothing to do with accounts. Why not inside `identikey-server`: its
`main.rs` is 6,000 lines and other sessions edit it; the registrar would
add another thousand. The server's part is a flag and one `merge`.

The migration does live in `crates/identikey-keys/migrations`, because
that directory is the one migrator the server runs at boot
(`KeysStore::migrate`) and the one `#[sqlx::test]` applies. A second
migrations directory would share the `_sqlx_migrations` table and
collide on version numbers. Tests in `identikey-groups` name that
directory with `#[sqlx::test(migrations = "../identikey-keys/migrations")]`.

## Mount

- Base path `/group-registrar`, fixed. `R` is the server's origin
  followed by it. The witness's base path is the witness's choice; this
  design suggests `/group-witness`, which keeps the two different as the
  profile requires (2.1). `/register` (OIDC dynamic registration) is
  unrelated, and the longer name keeps the two apart.
- `IDENTIKEY_GROUP_REGISTRAR` must be exactly `1` to mount it. Any other
  value fails boot, the same rule as `IDENTIKEY_LOCAL_REGISTER`. Unset,
  `/group-registrar` and everything under it answer 404, so the static
  site fallback does not turn a POST into 405 (the same treatment as
  `/register` and `/authorize/dev` in `router_with_keyring`).
- Off by default because founding a group takes nothing but its own keys
  (profile section 9): an open registrar is storage anyone can fill to
  its limits. Turning it on for `auth.identikey.me` is the human's.
- The registrar's router is merged after `spa_cors`, so it gets no CORS
  headers. Its client is a CLI. Inside the base path, an unknown path or
  method answers `malformed`, so nothing under it reaches the site
  fallback.
- `server` touch: `main()` reads the flag, builds the registrar from
  `store.pool().clone()`, and merges its router into the app that
  `router_with_keyring` returns. `router_with_keyring` and the test
  helper `router()` keep their signatures.
- The scheme is the deployment's. The server does not terminate TLS.
  Plain `http` is for loopback only (profile 2.1); a deployment that
  enables the registrar puts it behind TLS as it does the OP.

## Tables

```sql
CREATE TABLE group_registrar_entries (
    xid         bytea NOT NULL CHECK (octet_length(xid) = 32),
    entry_hash  bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
    seq         bigint NOT NULL CHECK (seq >= 0),
    parent      bytea CHECK (parent IS NULL OR octet_length(parent) = 32),
    in_chain    boolean NOT NULL,
    unreadable  boolean NOT NULL,
    settled     bytea NOT NULL,          -- the Settled, as dCBOR
    received_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, entry_hash),
    CHECK (NOT (in_chain AND unreadable)),
    CHECK ((seq = 0) = (parent IS NULL))
);
CREATE UNIQUE INDEX group_registrar_chain_seq
    ON group_registrar_entries (xid, seq) WHERE in_chain;

CREATE TABLE group_registrar_proposals (
    xid         bytea NOT NULL CHECK (octet_length(xid) = 32),
    entry_hash  bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
    seq         bigint NOT NULL CHECK (seq >= 0),
    parent      bytea CHECK (parent IS NULL OR octet_length(parent) = 32),
    op          bytea NOT NULL,          -- the signed entry as it stands
    keys        bytea NOT NULL,          -- dCBOR array of Key, wire order
    approved    boolean NOT NULL,        -- check against the tip at store time
    exp         bigint,                  -- NULL for founding; saturated at i64::MAX
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, entry_hash),
    CHECK ((seq = 0) = (parent IS NULL)),
    CHECK ((seq = 0) = (exp IS NULL))
);
CREATE INDEX group_registrar_proposals_parent
    ON group_registrar_proposals (xid, parent);
CREATE INDEX group_registrar_proposals_founding
    ON group_registrar_proposals (created_at) WHERE parent IS NULL;
```

- One row per settled entry or checked unreadable entry. `in_chain`
  marks the served chain; the partial unique index makes two chain rows
  at one sequence impossible. A rival is a row with `in_chain` false.
- The `Settled` is stored whole as dCBOR, re-encoded from what was
  parsed, so the bundle is rebuilt from rows with no other source, and a
  receipt time beyond `i64` needs no column.
- `exp` is a `u64` in the entry. The column saturates at `i64::MAX` and
  is used only to filter and count in SQL. No clock reaches it, so the
  comparison `exp < now` is the same. The `exp` a `ProposalView` carries
  is read from the entry, not from the column.
- There is no groups table. The registrar "holds something" for an XID
  when it has a row in either table. A refused request writes no row, so
  it does not make a group known.
- No column holds a status. `settled`, `superseded`, and `expired` are
  computed from the entries table, the tip, and the clock, in the order
  of profile 5.6, so the step "the proposals at the old tip become
  `superseded`" is part of the same write that moves the tip, with no
  second row to update. `approved` is the stored result of the check at
  store time, which stays true while the parent is the tip because the
  check reads no clock.
- Migration `0010_group_registrar.sql`. Another session may take 0010
  first; the number is checked again before commit.

## One at a time

Every request that can write takes `pg_advisory_xact_lock(class, id)`
for its XID inside its transaction, before it reads anything, where
`class` is a constant for the registrar and `id` is the first four bytes
of the XID. Two groups whose ids collide wait for each other and nothing
else. The witness takes the same lock with its own `class`, so the two
roles never wait on each other. Reads run in one `REPEATABLE READ, READ
ONLY` transaction, so a bundle, a list, or a view is one state of the
group.

## State at a parent

The verifier exposes no decoder for `State`, and should not be trusted
to agree with a cached one across versions anyway. Each write replays
the served chain from the founding entry with `identikey_group::replay`,
which gives the state and entry hash at every sequence. That costs one
pass of signature checks over the chain per write. It is the simplest
thing that is right, and a group log is short.

What to cache when a chain grows long: the replay itself, in process, per
group, keyed by the entry hash of the tip it was made at. It holds the
state and entry hash at every sequence, because a rival can name any
entry of the chain as its parent. A write first takes the group's lock,
then reads the tip; if the cached replay is at that tip it is used, and
if the chain has grown by entries the cache lacks, those entries alone
are checked onto it with `check_entry` (the chain only grows, so a cached
prefix is never wrong). A miss replays from the founding entry, as now.
The cache is bounded by a number of groups (least recently used goes),
and it is dropped whole when the verifier version changes, since it is
the verifier's answer that is cached. Nothing about it is stored in
Postgres: the verifier has no `State` decoder, and a stored state would
be a second source of truth. A chain that does not replay
(a later verifier stricter than the one that stored it) makes writes for
that group answer `unavailable` and logs the group; reads still serve
it, since every client verifies for itself.

## Profile steps and the verifier calls

| Step | Call |
|---|---|
| Decode a signed entry (§14 step 1) | `Entry::decode` |
| Unreadable first (5.5 step 4) | `why_unreadable(&entry)` (F1) |
| Founding XID (5.5 and 5.8 step 1) | `entry::xid(&entry.entry_bytes)` against the path |
| Check a founding entry | `check_founding(xid, op, keys)` |
| Check an entry after it | `check_entry(xid, &state, &parent_hash, op, keys)` |
| Open, approved, refused (section 3) | `Ok(Applied)` is approved; `Err` with one of the four reasons is open; any other `Err` is refused |
| Settlement record (§9) | `settle::settles(xid, prior, &applied, &receipt)` |
| §15 check 4 | `receipt.by == Witness && settle::receipt_verifies(&prior.policy.witness, xid, seq, &hash, &receipt)`, the verifier's own test |
| Signature over `sign_digest` (5.7 step 6) | `key.v1()` and `key::verify_strict(&vk, &entry.sign_digest, &sig)` |
| Candidate key (5.7 step 6) | the check of the entry with the signature added reports `signature-unattributable` |
| Wire order of a merged entry | sort by `entry::assertion_digest`, then `entry::signed_entry_bytes` |
| Bundle bytes | `Bundle { entries, rival, head: None }.to_bytes()` |

Two things the verifier does not hand back are read by the registrar
itself, and neither is a check. `exp` of an open entry: the verifier
returns `exp` only on an approved entry, and an open entry has passed
the shape rules of step 3, so the registrar reads the unsigned integer
at key `exp` of the body. And a `Settled` in a request: the verifier
reads `Settled` only inside a bundle, crate-private, so `wire` reads the
five-key closed map itself, and hands `op`, the keys, and the receipt to
the verifier.

A `keys` element, or a `Signature`'s `key`, that `Key::from_cbor`
refuses is refused `entry-rejected` with the verifier's key reason. The
map around it is the right shape, and the group standard treats a key
that is not a `Key` as a fault of the entry that carries it (§13). An
empty `keys` array is `malformed` (the shapes say `[+ Key]`).

## F1, unreadable first: one gap in the verifier's public surface

Profile 5.5 step 4: "Whether an entry is unreadable is decided first,
from its kind and its mechanisms as §15 says, and an unreadable entry is
answered `unreadable` whatever else is wrong with it."

The verifier makes that decision, but only part of it is public.

- An unknown kind: `Entry::known_kind()` is `None`. Public, exact.
- A `group.policy` entry whose `mech` or `visibility` is not the v1
  value: decided by `body::classify_body`, which is `pub(crate)`.
  `check_entry` returns `Checked::Unreadable` for such an entry only
  when it also passes §15 checks 1 to 3. When it fails one of them, the
  `Err` it returns cannot be told from a readable entry's.
- A founding entry: `check_founding` reports `founding-unreadable` or
  `mechanism-unknown`, and the group standard rejects the group
  (§15, last sentence before "The body of an unreadable entry"). The
  registrar answers those two `unreadable` on the proposal route.

Options.

- (a) identikey-protocol adds one public function to `identikey-group`,
  for example `check::unreadable(entry: &Entry) -> Result<Option<Unreadable>, Reason>`,
  wrapping what `successor` already does before step 2. Additive; no
  rule changes; the lock moves to that commit. The registrar then calls
  it first and is exact.
- (b) The registrar repeats the three lookups of §15 itself. Refused: it
  would be a second implementation of a verifier rule.
- (c) The registrar uses only what is public. An unreadable policy entry
  that also fails §15 checks 1 to 3 is answered `entry-rejected` and not
  `unreadable`. Both are 422, both store nothing, and neither can be
  repaired by retrying. It is still a departure from 5.5 step 4.

**Decided: (a)** by the campaign's orchestrator, 2026-12-02 (DECISION 6
on bead identikey-core-rd3; `steer.md`). identikey-protocol `84d0f51`
adds `identikey_group::why_unreadable(entry: &Entry) -> Option<Unreadable>`
(module `check`, re-exported at the crate root). It makes the kind test
and, for a `group.policy` or founding body, exactly the three lookups of
§15, and nothing else. `None` means only "not unreadable": a malformed
body is `None` and is left to the full check. The protocol's tests show
it agrees with every unreadable slot of the group standard's vectors and
says unreadable for an unreadable entry that the full check rejects for
§15 check 3. The registrar calls it right after decode, before the parent
and before the check:

- after the founding entry: `Some(_)` is `unreadable` on the proposal
  route (5.5 step 4). On the delivery route it is not an answer by
  itself: the entry goes to `check_entry`, which returns
  `Checked::Unreadable` or the §15 check that fails (5.8 step 4).
- the founding entry: `Some(_)` is `unreadable` on the proposal route.
  On the delivery route, `check_founding` reports `mechanism-unknown`
  and the answer is `entry-rejected` with it, since a founding entry is
  never a checked unreadable entry.

On the settled-delivery route the question does not arise: an
unreadable entry that fails a §15 check there is `entry-rejected` with
that reason (5.8 step 4), which is what `check_entry` returns.

## Limits

| Limit | Default | Why |
|---|---|---|
| Request body | 131,072 bytes | The profile's floor (2.1): the largest signed entry with its keys. A longer body is `limit` before it is decoded. |
| Live proposals at a tip | 64 | Bounds the list, which has no paging (5.6). A merge into a held proposal is not limited, so a limit never stops a signature. |
| Unsettled founding proposals, all groups | 1,024 | Founding takes nothing but its own keys (section 9). |
| Keep an unsettled founding proposal | at least 30 days | 5.5 lets an operator drop it after a stated time. Dropped lazily: a founding submission first deletes founding proposals older than that, in its own transaction. |

No limit on settled entries or rivals beyond the body size: a rival
turned away for a limit hides a finding (5.2 rule 7). The limits are
constants in v1. Making them configuration is a later change if an
operator asks.

These do not stop a caller who keeps the founding pool full. Section 9
leaves caller authentication to the operator, and this registrar is off
by default for that reason.

## Clock

Unix seconds from the system clock, read once per request and used for
every expiry decision in it. Tests inject a clock.

## Dependency

`identikey-group = { git = "https://github.com/identikey/identikey-protocol.git", branch = "main", version = "0.1.0" }`
in `[workspace.dependencies]`, beside `identikey-auth` and
`identikey-log`. Adding it moves the one git source for all three to the
same revision: protocol `84d0f51` or later, the first commit with
`why_unreadable` (F1). Between `a221f36` and `84d0f51` nothing changed in
`identikey-auth` or `identikey-log`.

- `identikey-auth`: no change between `e4fe668` and `a221f36`.
- `identikey-log`: one change, protocol `4ded8b7`: `sign::actor_key`
  returns `InvalidKey` for an actor that is not a curve point, where
  `bc-crypto` used to panic. Only a panic becomes an error, so no code
  in this repository that worked before behaves differently. The
  workspace tests are run after the bump to show it.
- `identikey-group` builds from git with crates.io `dcbor` 0.25.2, the
  version this lock already has. The protocol's vendored forks of
  `dcbor` and `bc-shamir` exist for wasm32 and are not needed here
  (built in a scratch crate at `a221f36`, 2026-12-02).
- Tests take `identikey-group` with its `scenarios` feature as a
  dev-dependency, for the fixed-seed builders of the group standard's
  vectors.

## Conformance

Each registrar case of profile section 11 is a test of the same name
in `crates/identikey-groups`, run against real Postgres through
`#[sqlx::test]`, over HTTP to the router. Two notes:

- `path-forms`: the registrar has no route with `{seq}`; the sequence
  part is tested on the shared path parser the witness will use.
- `log-head-over-tip-only`: this registrar is never given a head and
  never attaches one, so the test asserts that no bundle carries a
  head.

## Why no ADR

ADR-013's 2026-12-02 amendment already makes the group profile the
governed-actor contract and says a group selects no Registry. ADR-006
already says Postgres via sqlx with the offline cache. ADR-012 already
says core is a replica and not the home of a collective's log, and the
registrar is exactly that: a group moves to another registrar by
delivering its entries there (profile 5.2). The crate boundary is a
module layout decision recorded here.

## What the witness inherits

- `identikey_groups::wire`, unchanged.
- The mount pattern: its own flag, its own base path, its own router
  merged in `main()`.
- The advisory-lock helper with its own class.
- `registrar::Config::witnesses`, the `Service` hint list, empty here.
  When the witness is mounted on the same server, it can fill it.
- Migration numbering: the next free number after this one.
