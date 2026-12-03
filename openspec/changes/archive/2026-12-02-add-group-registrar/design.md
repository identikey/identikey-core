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
`axum`, `dcbor`, and `bs58`. It does not depend on `identikey-keys`,
except as a dev-dependency, for the migrator its tests use.

Why not `identikey-keys`: that crate is managed custody (C2), and
ADR-012 already keeps it a replica for keyspaces. A group log is not
custody, and the witness will hold a signing key whose duties have
nothing to do with accounts. Why not inside `identikey-server`: its
`main.rs` is 6,000 lines and other sessions edit it; the registrar would
add another thousand. The server's part is a flag and one `merge`.

The migration does live in `crates/identikey-keys/migrations`, because
that directory feeds the one migrator the server runs at boot,
`identikey_keys::MIGRATOR` (through `KeysStore::migrate`). A second
migrations directory would share the `_sqlx_migrations` table and
collide on version numbers. `MIGRATOR` is that directory plus one
inline migration, version 10 (the password credential), so the
directory listing is not the whole history. Tests in `identikey-groups`
use `#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]`, as the
server's tests do, so they run exactly what production runs.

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
    stored_at   bigint NOT NULL,         -- registrar clock, Unix seconds, first stored
    PRIMARY KEY (xid, entry_hash),
    CHECK ((seq = 0) = (parent IS NULL)),
    CHECK ((seq = 0) = (exp IS NULL))
);
CREATE INDEX group_registrar_proposals_parent
    ON group_registrar_proposals (xid, parent);
CREATE INDEX group_registrar_proposals_founding
    ON group_registrar_proposals (stored_at) WHERE parent IS NULL;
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
- `stored_at` is the registrar's own clock at admission, not `now()` of
  the database, so the prune judges age by the same kind of clock and a
  test can move it. No request path reads it ("One at a time").
- Migration `0011_group_registrar.sql`. Version 10 is the inline
  password migration of `MIGRATOR` (above), so 0010 is taken although no
  file has that number. Another session may take 0011 first; the number
  is checked against both the directory and `MIGRATOR` before commit.

## One at a time

**The group's turn.** Every request that can write opens a `READ
COMMITTED` transaction and takes `pg_advisory_xact_lock(GROUP, id)` for
its XID before it reads anything, where `GROUP` is a lock class constant
of the registrar and `id` is the first four bytes of the XID. Every
statement after the lock sees what the previous holder committed. Two
groups whose ids collide wait for each other and nothing else. The
witness takes the same kind of lock with its own class, so the two roles
never wait on each other.

**The founding pool's turn.** A request that is about to store a *new*
founding proposal (not a merge into one it holds) also takes
`pg_advisory_xact_lock(POOL, 0)`, where `POOL` is a lock class of its
own, distinct from `GROUP` and from the witness's class, so no group's
`id` can ever be the pool. It takes it after it holds its group's turn.
Under it, it counts the founding proposals held and not settled, and
stores or refuses `limit`. Lock order is always group, then pool.
Nothing that holds the pool's turn waits for or tries a group's turn,
so the order cannot cycle.

**The count, and why the cap holds.** The count is the number of rows
in `group_registrar_proposals` with `parent IS NULL`. A settled founding
delivery deletes its XID's founding proposal rows in the same write that
stores the entry, so every founding row is unsettled and the count needs
no join. The count rises only by an insert under the pool's turn. It
falls only by a deletion under some group's turn: a settled founding
delivery, or the prune below. So two founding submissions of different
XIDs cannot both see room for one, and a concurrent fall can make a
submission refuse when it need not have, never admit past the limit.
None of this reads a clock.

**No request drops a founding proposal** (DECISION 9, narrowing
DECISION 8). No request deletes an unsettled founding proposal, inside
its transaction or beside it, and no request path reads a clock to judge
one's age. A founding proposal that exists is held, read, merged into,
and counted, whatever its age. The only deletion on a request path is a
settled founding delivery removing its XID's founding rows as part of
that successful write. So a refused request has nothing of a drop to
roll back, and no answer about a held proposal depends on a clock: the
reader's counterexamples of the second and third advise have no path.
The 30 days are garbage collection, not abuse protection: a party
filling the pool on purpose refills it at once, and the answer to that
is the operator's limits and caller authentication (profile section 9).

**The prune.** `identikey-server group-registrar prune-founding` is an
operator's maintenance subcommand, wired like `check-clients` (an
argument checked at the top of `main()`, before the server starts). It
connects with `DATABASE_URL`, needs no flag (rows can outlive turning
the registrar off), calls `identikey_groups::registrar::prune_founding`,
prints a report, and exits non-zero on a database error. It is not an
HTTP route and nothing triggers it but the operator.

1. Scan candidates with no lock: founding rows (`parent IS NULL`) whose
   `stored_at` is at least 30 days before a first clock reading, oldest
   first, by the partial index. The list decides nothing.
2. For each candidate XID, one transaction of its own:
   `pg_try_advisory_xact_lock(GROUP, id)`; if busy, roll back and report
   `busy`. Read the clock now, under the turn. Re-read the founding row
   by XID. Report `gone` if there is none, `settled` if a settled entry
   is held for it (a row left beside it is deleted then, under the
   turn), `too-new` if `stored_at + 30 days > now`. Otherwise delete it
   and report `deleted`. Commit.
3. It holds one group's turn at a time and never the pool's turn, so it
   cannot be part of a wait cycle, and it never waits on a busy group.

A clock that goes backwards between the scan and the lock, or reads
differently in another process, only makes a candidate `too-new` this
time; a deleted row never comes back, and only a fresh submission makes
a new one, with a fresh `stored_at` and only its own signatures.

**Races with the prune**, each serialized by the group's turn. Prune
first: a later signature request is `unknown-proposal`, and stays so
until a valid submission stores the proposal again or a settled founding
delivery makes the settled view; a later
resubmission stores a fresh proposal; a later settled founding delivery
is placed as for a registrar that held nothing for the XID. Request
first: a merge commits and the prune, re-reading under the turn, deletes
the row with the merged signature; a settled founding delivery deletes
the row itself and stores the entry, and the prune reports `settled` or
`gone`. The settled view is served from `group_registrar_entries`, which
the prune never touches.

The cost. When the pool is full, a new founding proposal is refused
`limit` and the pool stays full until the operator prunes or proposals
settle. No request triggers a cleanup of stale founding proposals; a
settled founding delivery frees room only by settling its own.

**Retention in the service document.** Profile 2.1 makes response
maps, `Service` among them, open: a client ignores keys it does not
know. Profile 2.3 defines no retention field, and this registrar sends
no retention extension, so `GET R/service` says nothing about it. The
operator states it ("no sooner
than 30 days, by the operator's maintenance") in this capability's
limits table and in the operator notes (`CLAUDE.md`).

**Reads.** A read runs in one `REPEATABLE READ, READ ONLY` transaction,
so a bundle, a list, or a view is one state of the group. A writer never
reads inside such a snapshot.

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
| Unreadable, at 5.5 step 4 before the rest of the check | `why_unreadable(&entry)` (F1) |
| A key element, when the check is reached | `Key::from_cbor`; see "Key elements" below |
| Founding XID (5.5 and 5.8 step 1) | `entry::xid(&entry.entry_bytes)` against the path |
| Check a founding entry | `check_founding(xid, op, keys)` |
| Check an entry after it | `check_entry(xid, &state, &parent_hash, op, keys)` |
| Open, approved, refused (section 3) | `Ok(Applied)` is approved; `Err` with one of the four reasons is open; any other `Err` is refused |
| Settlement record (§9) | `settle::settles(xid, prior, &applied, &receipt)` |
| §15 check 4 | `receipt.by == Witness && settle::receipt_verifies(&prior.policy.witness, xid, seq, &hash, &receipt)`, the verifier's own test |
| Signature over `sign_digest` (5.7 step 6) | `key.v1()` and `key::verify_strict(&vk, &entry.sign_digest, &sig)` |
| Candidate key (5.7 step 6) | the candidate probe below: the check of the stored content with only the new signature attached |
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

### Key elements

`wire` reads a `Proposal` and a `Settled` as the verifier reads a
bundle's `Settled` (§13, `bundle.rs` `RawSettled`): `keys` must be a
non-empty array, or the request is `malformed`, and its elements are kept
as raw CBOR. A `Signature`'s `key` is kept raw the same way. No element
is read as a `Key` until the route reaches the step that checks the
entry (5.5 step 4 after `why_unreadable`, 5.8 step 4) or the signature
(5.7 steps 5 and 6). So a bad element changes no answer of decode, the
settled lookup, a held entry, the parent, or expiry.

When the check is reached and an element is not a `Key`, the registrar
follows the verifier's bundle path (`verify.rs` `key_fault`), with public
calls only, and preserves step precedence (the step a fault belongs to
is the bundle verifier's; within that step a different reason may be
chosen): it runs `check_founding` or `check_entry` on the entry
with no keys. If that fails with anything but `signature-key-count`, the
entry has a fault of steps 1 to 3 (or a limit of step 4 that comes
before the signatures), and that reason is the answer. Otherwise the
answer is the element's own `Key::from_cbor` reason. Both are
`entry-rejected`.

On the signature route, step 5 compares the raw `key` with the stored
keys by encoding: a stored key is a valid `Key` in its one encoding, so
an element that is not a valid `Key` matches none. Step 6 then reads it
with `Key::from_cbor` and refuses with that reason before verifying.

### The candidate probe (5.7 step 6)

Step 6 must say `signature-unattributable` for a key that is not a
candidate key of the entry, before step 7 checks the entry with every
signature. Checking the augmented entry instead would let a later fault
answer first: an open proposal near 65,536 signed bytes, given one more
signature, fails `Entry::decode` with `entry-too-large` whatever the key.

So step 6, after it has verified `sig` under `key` over `sign_digest`
itself, builds a probe: the stored entry's bytes with only the new
signature attached (`entry::signed_entry_bytes(&entry_bytes, &[sig])`),
and `[key]` as its keys. It is never longer than the stored entry, which
has at least the proposer's signature. It runs `check_founding` or
`check_entry` on the probe against the state at the tip. The stored
content has already passed steps 1 to 3 and the limits of step 4 that
come before the signatures, and one signature cannot break a count
limit, so the first fault the verifier can find in the probe is in its
signature rules (§4.4, `check.rs` `signatures`), where a key that is
neither old nor added is `signature-unattributable`. That answer, and
only that one, is step 6's refusal. Any other result, including the
probe's `actor-not-signer` (the new key is not the proposer's), means
the key is a candidate, and step 7 checks the real merged entry.

This asks the verifier, with the entry's own content, which keys it
accepts. It repeats no candidate-key rule. It does depend on the
verifier testing attribution before it tests that the proposer signed;
`check.rs` does, in both `founding` and `successor`, and the test
"Candidate before size" would fail if that changed. A public helper in
`identikey-group` (say, the candidate keys of an entry against a state)
would remove the dependence; it is not needed now and is not owed here.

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
§15 check 3.

Where it is called (after the first advise, required change 1). On the
proposal route it is called at step 4 of 5.5 and not before: decode and
the founding XID check (step 1), the settled lookup (step 2), and the
parent (step 3) answer first, whatever the entry's kind. At step 4 it is
the first thing done, before any key element is read and before the
check, so `Some(_)` is `unreadable` whatever else is wrong with the
entry. That holds for the founding entry too, whose unreadable body the
group standard rejects with its group.

On the delivery route it is not called. 5.8 keeps its order: decode, a
held entry, the parent, the check. In the check, `check_entry` returns
`Checked::Unreadable` for an entry that passes §15 checks 1 to 3, which
then needs check 4, or the §15 check that fails. An unreadable founding
entry is `entry-rejected` with `founding-unreadable` (an unknown kind)
or `mechanism-unknown` from `check_founding`, since a founding entry is never a checked unreadable
entry.

On the settled-delivery route the question does not arise: an
unreadable entry that fails a §15 check there is `entry-rejected` with
that reason (5.8 step 4), which is what `check_entry` returns.

## Limits

| Limit | Default | Why |
|---|---|---|
| Request body | 131,072 bytes | The profile's floor (2.1): the largest signed entry with its keys. A longer body is `limit` before it is decoded. |
| Live proposals at a tip | 64 | Bounds the list, which has no paging (5.6). A merge into a held proposal is not limited, so a limit never stops a signature. |
| Unsettled founding proposals, all groups | 1,024 | Founding takes nothing but its own keys (section 9). Counted and admitted under the pool's turn ("One at a time"). A settled founding entry deletes its proposal row, and a pruned one is a deleted row, so neither is counted. Full stays full until a prune or a settlement. |
| Keep an unsettled founding proposal | Held whatever its age; the operator's prune deletes it no sooner than 30 days after it was stored | 5.5 lets an operator drop it after a stated time. Dropping is deletion (DECISION 8) and only by maintenance (DECISION 9). |

No limit on settled entries or rivals beyond the body size: a rival
turned away for a limit hides a finding (5.2 rule 7). The limits are
constants in v1. Making them configuration is a later change if an
operator asks.

These do not stop a caller who keeps the founding pool full. Section 9
leaves caller authentication to the operator, and this registrar is off
by default for that reason.

## Clock

Unix seconds from the system clock. A request reads it once, for the
`exp` of 5.5 step 5, 5.6, and 5.7 step 4, and for `stored_at` when it
admits a founding proposal; it never reads it to judge a founding
proposal's age. The prune reads it once for its candidate scan and again
after each target group's turn is held, and only the second reading
decides a deletion. Nothing assumes the clock is monotonic or the same
across processes. Tests inject a clock, which is how the edge,
backward-clock, and race tests of the prune are made deterministic.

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

ADR-013's 2026-12-02 amendment, and the living requirement "The
governed actor may be a group" folded with it, already make the group
profile the governed-actor contract here and say a group selects no
Registry; that is the justification. ADR-006
already says Postgres via sqlx with the offline cache. ADR-012 is about
keyspaces and is not stretched to cover groups here; it is named only
because its stance for a keyspace log, that core holds a replica and not
the home, has the same shape as what the profile says of a registrar (a
group moves by delivering its entries elsewhere, 5.2). The crate boundary
is a module layout decision recorded here.

## After the first advise

`reviews/2026-12-02-advise.md` (astra-arch-review, send-back at
`d7ede97`) asked for four changes. Each is carried out above and in the
delta.

| # | Asked | Where it is answered |
|---|---|---|
| 1 | Unreadable is decided at 5.5 step 4, not before steps 1 to 3 | F1, "Where it is called"; delta "The registrar checks before it stores" and scenarios "Unreadable decided at step 4", "Earlier steps win over unreadable" |
| 2 | The global founding limit and cleanup across groups need their own synchronization | "One at a time": the pool's turn, lock order, cleanup of other groups (that round's drop rule was replaced by DECISION 8, then DECISION 9, below); delta "Each request is all or nothing" and scenario "Founding pool at its edge" |
| 3 | Key elements are faults of the entry, deferred past the earlier gates | "Key elements"; delta "Registrar wire conventions" and scenario "Bad key element waits for the check" |
| 4 | Candidate membership at 5.7 step 6, before the merged-entry check | "The candidate probe"; delta "Signature addition" and scenario "Candidate before size" |

The non-blocking notes: the migration is 0011, since version 10 is the
inline migration of `MIGRATOR`, and tests use that migrator; writers read
in `READ COMMITTED` after their lock; the off mount covers the base and
every path under it; the last task names one flag.

## After the second advise

`reviews/2026-12-02-advise-2.md` (astra-arch-review, send-back at
`57966cd`) asked for one change: a drop-time contract that is coherent
and does not resurrect. The orchestrator decided it, DECISION 8 on bead
identikey-core-rd3 (`steer.md`): the drop is a deletion, option (B), not
(A).

| Asked | Where it is answered |
|---|---|
| One drop-time contract: a delayed request across the deadline gives one answer with cleanup present or absent | "No request drops a founding proposal" (as narrowed after the third advise): answers come from the rows that exist and no request deletes one or reads its age; delta "Each request is all or nothing" |
| A backward clock must not resurrect a row or let the pool pass 1,024 | "The count, and why the cap holds"; the clock text, now under "The prune" |
| The race of a deletion with a merge and with a settled founding delivery, by serialized order | "Races with the prune" (the racing party is now the prune, after the third advise); delta scenarios "Prune and a signature merge race", "Prune and a settled founding delivery race" |
| A founding proposal submitted again after its drop | Fresh row, fresh `stored_at`, no old signatures; delta "Pruning founding proposals" and scenario "Prune and a resubmission race" |
| Non-blocking: the pool's lock as its own class | `pg_advisory_xact_lock(POOL, 0)`, a class of its own |
| Non-blocking: "identical reasons" overstated the key-fault composition | "Key elements" now says it preserves step precedence |

The cost is in the delta and above: a stale founding proposal can stay
held and counted until something deletes it.

## After the third advise

`reviews/2026-12-02-advise-3.md` (astra-arch-review, send-back at
`2928162`) asked for two changes. The orchestrator answered with
DECISION 9 on bead identikey-core-rd3 (`steer.md`), which keeps
DECISION 8's rule that a drop is a deletion and takes the drop off every
request path.

| # | Asked | Where it is answered |
|---|---|---|
| 1 | A request that deletes its own target cannot both refuse and keep the drop; a held proposal's answer must not depend on a clock | "No request drops a founding proposal": no request deletes or judges age; delta "Each request is all or nothing" and scenario "Old founding proposal on the request path" |
| 2 | The sweep's clock must be read after each target's lock | The sweep is gone. "The prune": one transaction per target, clock read after its try-lock, row re-read; delta "Pruning founding proposals" and scenario "Clock moved backwards between scan and lock" |
| non-blocking | "frees room on the next founding submission" was too strong | Gone with the sweep; the cost said no traffic frees room (reworded after the fourth advise) |
| non-blocking | Key elements: same-step reason codes may differ | "Key elements" promises step precedence only |

## After the fourth advise

`reviews/2026-12-02-advise-4.md` (astra-arch-review, send-back at
`84428c0`) ruled every mechanism sound and every earlier ruling
standing, and asked for two corrections with two wording notes. The
orchestrator's answer is DECISION 10 on bead identikey-core-rd3
(`steer.md`): correct both, take both notes, and check every scenario of
the delta against the profile once before the fifth read. No mechanism
changed.

| # | Asked | Where it is answered |
|---|---|---|
| 1 | The resubmission race must use a submission the profile allows | Delta scenario "Prune and a resubmission race": A (the proposer) and B are held; the submission carries A's signature as held and C's. Prune first stores a fresh A and C proposal; submission first merges to A, B, and C |
| 2 | `Service` is an open map; do not call it closed | "Retention in the service document": profile 2.1 makes it open, 2.3 names no retention field, this registrar sends no extension |
| note | "every later one" and "durably" in the signature race | Both now end at a valid resubmission or a settled founding delivery (delta scenario "Prune and a signature merge race"; "Races with the prune") |
| note | "No traffic frees room" | Replaced here and in the delta: no request triggers a cleanup of stale founding proposals; a settled founding delivery frees room only by settling its own |

**The scenario check.** Every scenario of the delta was read against
profile sections 2, 3, 5, 7, and 9, and against `check.rs` at protocol
`25d17a0`, for three things: the request is one the profile allows as
written; the answer is the one the ordered steps give for that request
in that state; and each statement about a shape matches section 2.

One reading rule covers the terse scenarios, most of which carry the
wording of a case of profile section 11. Unless a scenario says
otherwise, a submitted entry is valid as submitted: the group is
founded and the entry's parent is the tip (or it is a founding entry
under its own XID), its proposer has signed it, `keys` has one key per
signature in wire order, and it is within the limits of group standard
§5.4. A "valid signature" on the signature route is one that verifies,
by a candidate key that has not signed. A test builds its fixture that
way, so the step the scenario names is the first that can answer.

What the check found and corrected:

- "founding-proposal" said "signed by one of its three roster keys".
  `check.rs` `founding` requires the proposer's signature
  (`actor_signed`), so one roster key that is not the proposer's is
  `actor-not-signer`, not `open`. It now says the one signer is the
  proposer. The same kind of error as required change 1.
- "Prune and a resubmission race": A's signature in the submission is
  the one held (a different signature by A would be `key-signed` at
  5.5 step 6), and C is a key of the founding roster (otherwise
  `signature-unattributable`).
- This design said an unreadable founding entry on the delivery route is
  refused `mechanism-unknown`. `check_founding` gives
  `founding-unreadable` for an unknown kind and `mechanism-unknown` for a
  mechanism; both are named now. The delta did not carry the error.

What the check confirmed, by group:

- Requests. Every proposal submission that expects 201 or a merge
  carries its proposer's signature ("proposal-open", "proposal-twice",
  "proposal-merge", "proposal-merge-atomic", "proposal-two-at-sequence",
  "founding-proposal", "Founding pool at its edge", "Pool full until
  pruned", the resubmission race). The scenarios that leave it out
  expect the refusal for it ("proposal-without-proposer",
  "proposal-not-member") or are answered by an earlier step ("Unreadable
  decided at step 4", "Earlier steps win over unreadable", "Bad key
  element waits for the check"). "Candidate before size" needs an open
  proposal near 65,536 signed bytes with a candidate key still unsigned;
  §5.4 allows it and the first advise showed it reachable.
- Answers. Each expected answer is the first step of 5.5, 5.7, or 5.8
  that can answer, with the status of section 7's table: 5.5 steps 1 to
  6 for the proposal scenarios, 5.7 steps 1 to 7 for the signature
  scenarios (after a prune, step 2, `unknown-proposal`), 5.8 steps 1 to
  5 for deliveries. `parent-not-tip` and `parent-unknown` carry `tip` as
  the table says, and `parent-unknown` carries none where there is no
  chain ("group-unknown").
- Limits. The two count limits answer `limit` at the store step, for a
  submission that has passed every step before it; the scenarios that
  expect `limit` submit valid new entries, so the answer is the same
  wherever an operator's rule is applied. Profile section 9 applies
  rules about the caller before the request is read; a limit on new
  proposals cannot be judged before the entry is known to be new, and
  5.2 rule 7 and 5.6 allow it. This is the mechanism the reviews ruled
  on and is unchanged.
- Shapes. Requests (`Proposal`, `Signature`) are closed and an unknown
  key is `malformed` (2.1). `Settled` and `LogBundle` are closed by the
  group standard (§13); `Settled` has five keys. `Service`, `Error`,
  `Placed`, the tip map of 5.3, the list of 5.6, and `ProposalView` are
  response maps and open; this registrar sends only the keys the profile
  names. `keys` is `[+ Key]`, so an empty array is a fault of the
  container. `exp` is absent from a founding `ProposalView`. A bundle
  from this registrar has no `head`.

## What the witness inherits

- `identikey_groups::wire`, unchanged.
- The mount pattern: its own flag, its own base path, its own router
  merged in `main()`.
- The advisory-lock helper with its own class.
- `registrar::Config::witnesses`, the `Service` hint list, empty here.
  When the witness is mounted on the same server, it can fill it.
- Migration numbering: the next free number after this one.
