# Design: add-group-witness

## Status and boundaries

Proposed contract. Nothing here is living until an architecture reader
has accepted it and it is folded.

The source is identikey-protocol
`docs/standards/identikey-group-service-v1.md` ("the profile"):
sections 2, 3, 4, 6, 7, 8.1, 9, 10.2, and the witness cases of section
11. Its payloads are those of `docs/standards/identikey-group-v1.md`
("the group standard"), and the checks are those of the crate
`identikey-group` at the lock, protocol `25d17a0`. "Rule n" below is a
rule of profile 6.4, and "G0" to "G12" are its gates.

The contract adds no rule to either standard. Where the profile leaves
a choice to the witness or its operator, this design makes it and the
delta states it: the base path and flag, one key and how it is loaded
and enrolled, the tables, the two operator limits, how an operator
starts and ends recovery, the admission command, what "entry bytes can
be read" means for rule 11, and what the custody route counts as held.
"Forks decided here" at the end lists them.

## Where it lives

`crates/identikey-groups` gains a module `witness` beside `registrar`.

| Module | Holds |
|---|---|
| `wire` | Unchanged, plus a reader for the head request (`{ ? "nonce" }`), the custody request, the `LogBundle` container, and a writer for the head map. |
| `check` (new, crate-private) | What both roles make of the verifier's check: `check`, `read_keys`, `wants_signatures`, `rejected`, `established`, and replaying a chain of stored `(op, keys)`. Moved out of `registrar/mod.rs` unchanged. The registrar imports them. |
| `witness` | The witness: config and key, the store, the routes of profile 6.5 to 6.8 and 10.2, inspection, recovery, and admission. |

The registrar's routes, tables, and answers do not change. Its tests
are the proof that the move changed nothing.

The crate still does not depend on `identikey-keys` (dev-dependency
only, for the migrator). Custody over hosted accounts comes through a
trait the server implements ("Custody").

The migration is `0012_group_witness.sql` in
`crates/identikey-keys/migrations`. Version 10 is the inline migration
of `identikey_keys::MIGRATOR` and 11 is the registrar's, so 12 is the
next free number in both the directory and the migrator; it is checked
against both again before commit. Tests use
`#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]`.

## Mount

- Base path `/group-witness`, fixed. `W` is the server's origin
  followed by it. It differs from the registrar's base, as profile 2.1
  requires of one operator running both.
- `IDENTIKEY_GROUP_WITNESS` must be exactly `1` to mount it. Any other
  value fails boot. Unset, `/group-witness` and everything under it
  answer 404, no witness table is read or written, and no key is
  loaded or created.
- Merged outside `spa_cors`, like the registrar. One handler parses the
  path by hand, so an unknown path or method under the base answers
  `malformed` and nothing under it reaches the site fallback.
- `main()` reads the flag before it opens the store, then, when the
  flag is on: checks the database's durability settings, loads or
  creates the key, enrols it, checks the register against it
  ("The key"), and merges the router. `with_group_registrar` is
  unchanged; a `with_group_witness(app, Option<Witness>)` wraps its
  result.
- Off by default. Founding a group at a witness takes nothing but the
  group's own keys (profile section 9), and every row a witness writes
  is kept for as long as it holds the key. Turning it on for
  `auth.identikey.me` is the human's.

## The key

One witness key per deployment in this version. The profile allows
several; the tables carry the key on every row so a later change can
add them.

- The key is an Ed25519 seed. `IDENTIKEY_GROUP_WITNESS_KEY` gives it as
  64 hex digits (an operator secret, like the pairwise salt). Without
  that variable the server reads `group-witness.key` under
  `IDENTIKEY_DATA_DIR`, and creates it there, mode 0600, when it does
  not exist. A value that is not 64 hex digits fails boot. The seed is
  never logged.
- `GET W/service` lists the one key in `keys`.

**Enrolment.** `group_witness_keys` has one row for each key this
register has been run with, with a flag `recovering`.

| At boot the key is | Row exists | Then |
|---|---|---|
| created by this boot | no | The row is inserted with `recovering` false and committed, and only then is the key file written. A key that has never left this process has signed nothing. |
| loaded | yes | Nothing. The flag stands as it is. |
| loaded | no | The row is inserted with `recovering` true, with a `started` event of cause `unknown-key`. |

The third line is the first bullet of profile 6.10. A key that exists
and that this register has no record of is a store started empty, a
restore, or a lost volume, and the witness cannot tell which receipts
that key has signed. It makes no settlement decision and signs no head
until the operator ends recovery. The file is written after the row,
so a crash between the two leaves a row for a key nobody has, which
is harmless; a second process that loses the race to create the file
loads the winner's key, whose row is already there.

**The register must be under the configured key.** At boot, when the
flag is on, a row of `group_witness_rows` with `own` true whose
`signer` is not the configured key fails boot. Such a row is a decision
whose receipt this process could not produce, and rule 1 holds "for as
long as it has the key": changing the key under a register is not
supported in this version. An operator who really has destroyed the
old key starts a new database.

The subcommands load the key the same way but never create one: with
no variable and no file they fail.

## Tables

```sql
CREATE TABLE group_witness_keys (
    key         bytea PRIMARY KEY,           -- a Key (§2.2), encoded
    recovering  boolean NOT NULL,
    enrolled_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE group_witness_groups (
    xid     bytea PRIMARY KEY CHECK (octet_length(xid) = 32),
    record  bytea NOT NULL,                  -- the stored record of §14, canonical bytes
    origin  text NOT NULL CHECK (origin IN ('founded', 'admitted')),
    since   timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE group_witness_rows (
    xid         bytea NOT NULL REFERENCES group_witness_groups (xid),
    seq         bigint NOT NULL CHECK (seq >= 0),
    entry_hash  bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
    prev_seq    bigint,
    parent      bytea CHECK (parent IS NULL OR octet_length(parent) = 32),
    time        bytea NOT NULL CHECK (octet_length(time) = 8),   -- u64, big-endian
    signer      bytea NOT NULL,              -- the Key that settled it, encoded
    label       text NOT NULL CHECK (label IN ('witness', 'exit')),
    own         boolean NOT NULL,            -- signer is this witness's key
    receipt     bytea CHECK (receipt IS NULL OR octet_length(receipt) = 64),
    op          bytea NOT NULL,              -- the signed entry
    keys        bytea NOT NULL,              -- dCBOR array of Key, wire order
    written_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (xid, seq),
    UNIQUE (xid, entry_hash),
    UNIQUE (xid, seq, entry_hash),
    CHECK ((seq = 0 AND prev_seq IS NULL AND parent IS NULL)
        OR (seq > 0 AND prev_seq IS NOT NULL AND prev_seq = seq - 1
            AND parent IS NOT NULL)),
    CHECK (own = (receipt IS NULL)),
    CHECK (NOT own OR label = 'witness'),
    FOREIGN KEY (xid, prev_seq, parent)
        REFERENCES group_witness_rows (xid, seq, entry_hash)
);

CREATE TABLE group_witness_recovery_events (
    id           bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    key          bytea NOT NULL REFERENCES group_witness_keys (key),
    kind         text NOT NULL CHECK (kind IN ('started', 'ended')),
    cause        text NOT NULL CHECK (cause IN ('unexplained-receipt', 'unknown-key', 'operator')),
    xid          bytea,
    seq          bytea,                      -- u64, big-endian
    entry_hash   bytea,
    receipt_time bytea,                      -- u64, big-endian
    label        text,
    receipt      bytea,
    note         text,
    seen         bigint NOT NULL DEFAULT 1,
    at           timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX group_witness_recovery_evidence
    ON group_witness_recovery_events (key, xid, seq, entry_hash, receipt_time, label)
    WHERE cause = 'unexplained-receipt';
```

Plus two triggers: one refuses every `UPDATE`, `DELETE`, and `TRUNCATE`
of `group_witness_rows`, and one refuses `DELETE` and `TRUNCATE` of
`group_witness_groups`.

What the schema itself guarantees, whatever the code above it does:

- **One row for a sequence.** The primary key is `(xid, seq)`. Two
  transactions that insert at one sequence cannot both commit, with or
  without the lock described below. This is rule 1 as a constraint.
- **A chain with no gap.** A row after sequence 0 must name the row
  before it by sequence and entry hash (the composite foreign key with
  `prev_seq = seq - 1`). `prev_seq IS NOT NULL` is spelled out for
  every sequence past 0: a null there would make the check evaluate to
  null, which passes, and would exempt the row from the foreign key
  (`MATCH SIMPLE`). So the rows of a group are always the chain of
  profile 6.2, from sequence 0, and the tip is the row with the highest
  sequence. No column holds a tip.
- **A row is never changed and never removed** (profile 6.2). The
  trigger refuses it for every role that connects, the server included.
  The consent log already works this way (`docs/ARCHITECTURE.md`, open
  question 5).
- **A decision has no receipt column to lose.** `own` is true exactly
  when `receipt` is null. A row under the witness's own key stores no
  signature: the receipt is signed from `(xid, seq, entry_hash, time)`
  whenever it is asked for, and Ed25519 as `ed25519-dalek` signs it
  gives the same bytes each time (profile 6.2). A row for another key's
  settlement stores that receipt.

Other points.

- `time` and the `seq` of an event are 8 big-endian bytes because a
  `u64` does not fit a `bigint`: the receipt time of a founding entry
  that another key settled may be any `u64` (§9), and a sequence read
  from a body for inspection is whatever the signer wrote. A row's own
  `seq` is a position in a chain built from 0 and fits.
- `signer` is the admissible key that settled the entry: the witness
  key of the state before it (or the one a founding entry names) for
  label `witness`, and that state's exit key for label `exit`.
- A row written by a request to settle has `own` true and is a **new
  settlement decision**. A row written by a delivery or at admission is
  an **imported row**. An imported row whose receipt is under the
  witness's own key also has `own` true and no stored receipt (profile
  6.7 step 8: "the row records that key").
- `record` is `identikey_group::Stored::encode()`. It always holds a
  tip. It holds a head only when the bundle at admission carried one
  that the verifier accepted; no route gives the witness a head to
  verify.
- There is no state column. The state at an entry comes from replaying
  the rows ("State at the tip").
- `group_witness_recovery_events` is the operator's evidence: what
  started each recovery and what the operator stated when ending it.
  One row for one piece of evidence; the same receipt shown again
  raises `seen`. Nothing reads it to decide an answer.

## Durability

A row is the decision, so a lost row is the failure the witness exists
to prevent (profile 6.10). Three things are done here, and one is left
to the operator.

- Every transaction that writes a row, a record, or the `recovering`
  flag runs `SET LOCAL synchronous_commit = on` first, so its commit
  returns only after the write-ahead log is flushed, whatever the
  database or role default is.
- The witness reads `fsync` and `full_page_writes` (`SHOW`). Either
  one `off` is refused: with `fsync` off a commit does not survive a
  crash of the machine, and with `full_page_writes` off a torn page
  can corrupt what the log cannot repair. The check runs at mount,
  where it fails boot, and at the start of `admit`, `start-recovery`,
  and `end-recovery`, which then change nothing and exit non-zero.
  `status` only reads and is not held to it. There is no override in
  this version: a store that is safe with full-page writes off is a
  later change with its own proof.
- These settings are necessary and not the whole guarantee. The
  storage under the database must honour a flush (no volatile write
  cache that acknowledges early). The software cannot see that, so it
  is an operator's duty, written into `CLAUDE.md` and ADR-014.
- The receipt is signed after the commit returns and never before.
- Left to the operator, and written into `CLAUDE.md` and ADR-014: a
  restore from backup, a failover that can lose acknowledged commits,
  or a volume that comes back older than it was, is the first bullet
  of profile 6.10. The operator runs `group-witness start-recovery`
  before the server serves again. The software cannot see that a row
  is missing; it can only refuse a key it has no row for.

FACT 4 of the campaign: while a key is in recovery its groups can
leave only by the exit path. That is why the mount fails closed on
`fsync`, and why enrolment starts an unknown key in recovery instead of
trusting an empty register.

## One at a time

Profile 6.1 names two things handled one at a time.

**The group's turn.** Settle, head, a delivery's placing, and admission
each open a `READ COMMITTED` transaction and take
`pg_advisory_xact_lock(WITNESS_GROUP, id)` before they read anything of
the group, where `WITNESS_GROUP` is a lock class constant of the
witness (`0x4947_5701`), distinct from the registrar's two classes, and
`id` is the first four bytes of the XID. Two groups whose ids collide
wait for each other and nothing else. The read route takes no turn: it
reads one row, and a row never changes.

**The key's turn.** The start and the end of recovery are an `UPDATE`
of the key's row in `group_witness_keys`, which takes that row's
exclusive lock. Everything that is about to make a new settlement
decision or sign a head runs `SELECT recovering … FOR SHARE` on that
row as the last thing before it writes or signs, inside its
transaction, and keeps the lock to the end of the transaction. So:

- a recovery that committed first is seen by that read, in whatever
  group it started, and the request is refused `witness-recovering`
  with no row written and no head signed;
- a recovery that starts while a request holds the shared lock waits
  for that request's transaction to end, so the row or the head is
  before the recovery in the one order both agree on.

A head is signed while its transaction still holds both the group's
turn and the key's shared lock. A receipt is not signed under the key's
turn, and need not be: the row was the decision, and a receipt for a
row that exists may be produced at any time, during recovery included
(profile 6.2, 6.5 step 4).

**The founding count's turn.** A request to settle a founding entry
that reaches G9 takes `pg_advisory_xact_lock(WITNESS_FOUNDING, 0)`
(`0x4947_5702`) to count the groups served ("Limits").

Lock order is always group, then founding count, then key. Nothing
that holds a later one asks for an earlier one, so the order cannot
cycle. A recovery start that waits for the key's row holds at most one
group's turn (a delivery's inspection holds none), and what it waits
for never waits for a group's turn.

**The uniqueness constraint is not the lock's backup only.** If an
insert meets a row at its sequence all the same, the transaction is
rolled back and the request starts again at G5 in a new transaction,
as step 11 of profile 6.5 says. It then answers from the row, or
`sequence-settled`. Twice in a row is `unavailable`.

## State at the tip

The verifier exposes no decoder for `State`. Like the registrar, each
request that needs a state replays the group's rows from sequence 0
with `identikey_group::replay`, which gives the state and entry hash at
every sequence. A chain that does not replay (a later verifier stricter
than the one that stored it) answers `unavailable` on settle, head, and
delivery, and is logged; the read route still answers. The cache the
registrar's design describes applies here unchanged if a chain grows
long, and is not built now.

Profile 6.2 says the witness "keeps the state at the tip", and rule 2
that the row, the tip, and the state change in one write. Here the tip
is the highest row and the state is a function of the rows, so the
insert of the row is that one write and nothing can disagree with it.
The record is the one other thing written, in the same transaction.

## The record

`group_witness_groups.record` is the verifier's stored record for the
group (§14, profile 6.2).

- When the founding entry is settled it is `{ tip }` at the witness's
  tip. When the group is admitted it is the admitted tip and, when the
  bundle carried a head the verifier accepted, that head ("Admission").
- A later update changes the tip or the findings and nothing else. A
  head the record holds stays as it is.
- When a row is written and the record holds no finding, its tip moves
  to the new row in the same transaction. When it holds a finding, the
  row is still written and the record is left as it is (§14.1, profile
  6.7 step 8).
- A finding enters it only through `identikey_group::verify` on a
  delivered rival ("Deliveries", step 9).
- Every update is a compare-and-set on the bytes read under the turn.
  A miss is handled like a row met at the sequence: start again.

The **governing finding** of a record, for `group-conflict` and
`group-unsupported`, is the one §14.1 step 5 names: the only one, or
the one at the lower sequence, or the unsupported one when both are at
one sequence. The error carries its `seq`.

## Verifier calls

| Need | Call |
|---|---|
| Decode a signed entry (§14 step 1) | `Entry::decode` |
| Unreadable, at G10 on the settle route | `why_unreadable(&entry)` |
| Check an entry | `check_founding`, `check_entry`, through the shared `check` |
| Open, approved, refused (profile section 3) | as the registrar: `Ok(Applied)` is approved, one of the four reasons is open, any other `Err` is refused |
| A settlement record (§9) | `settle::settles(xid, prior, &applied, &receipt)` |
| §15 check 4 | `established`, as the registrar |
| A receipt under a key (rule 11) | `settle::receipt_verifies(key, xid, seq, &hash, &Receipt { by, time, sig })`, for each label |
| The receipt of an own row | `build::receipt(&signer, By::Witness, xid, seq, &hash, time)` |
| A head | `build::head(&signer, xid, seq, &hash, time, nonce)` |
| Judging a delivered rival, and admission | `verify(&Input { .. })` |
| The record | `Stored::encode`, `Stored::decode` |

Four things the verifier does not hand back are read here, and none of
them is a check of an entry.

- **A `Settled` in a request**, by `wire::RawSettled`, as the registrar
  reads it (accepted there): the five-key closed map, `keys` a
  non-empty array whose elements stay raw until the check.
- **A `LogBundle` at admission**, by a new `wire::RawBundle`: the
  closed map `v`, `entries`, `rival`, `head`, with each `Settled` read
  by `RawSettled`. It is used only to list the bundle's `Settled`
  items for inspection and to take the chain's `(op, keys)` for the
  rows. Whether the bundle is well-formed is the verifier's answer and
  not this reader's ("Admission").
- **The key a founding entry names**, for G6 and G9 on the settle
  route, which come before the check. The witness looks up `policy` in
  the body map, `witness` in the `policy` map, and `key` in the
  `witness` map, each by its text key (the group standard's `Policy`
  has `"witness": { "key": Key }`), and reads that value with
  `Key::from_cbor`. A body in which any of the three is missing, or is
  not a map where a map is needed, or whose `key` is not a `Key`, gives
  none. A founding entry from
  which no key can be read that way names no key the witness holds. At
  G10 the verifier checks the whole body; this lookup never passes an
  entry.
- **What rule 11 needs from an `op`**, in the next section.

## Inspection (rule 11)

Inspection applies to every `Settled` of a well-formed container: a
delivered body, and each `Settled` in `entries` and `rival` of a bundle
at admission. A delivered body is well-formed when the path decodes,
the body is within 131,072 bytes, and `wire::RawSettled::from_bytes`
reads it (one item of deterministic CBOR, the five keys and no other,
`keys` not empty, `by` one of the two texts, `receipt` 64 bytes).

**Entry bytes.** The profile says the receipt is not tested when no
entry bytes can be read from `op`, and it says an `op` that fails step
1 of §14 is still inspected when they can. It does not say when they
can. Here: entry bytes can be read from `op` when `op` is one item of
deterministic CBOR, nesting at most 16 deep, that is tag 200 around an
array whose first element is tag 200 around tag 201 around a map. The
entry bytes are `D8 C8 D8 C9` followed by the encoding of that map
(§4.2). Every `op` that passes `Entry::decode` satisfies this and gives
the same entry bytes, so one reader serves both cases. An `op` that fails step 1 for
another cause (what stands beside that first element, or the entry
size limit) is still read. The entry hash is `entry::entry_hash` of those
bytes.

**Sequences.** Each of these that exists, read from that map:

- 0, for a founding entry: its `kind` is `group.found` and its
  `parent-hashes` is an empty array. An empty `parent-hashes` under
  another kind gives no sequence;
- the unsigned integer under the text key `seq` of the body, when the
  entry is one the verifier reads and `body` is a byte string that is
  canonical dCBOR and a map. Step 2 of §14 is what gives that field
  its meaning, and it reads it by its text key, alone, whatever else
  the map holds. Whether the verifier reads the entry is its own
  answer, `why_unreadable`, asked with the `kind` and `body` of the
  map; the witness keeps no list of kinds. `why_unreadable` takes an
  `Entry` and reads only its `kind` and `body`, so inspection has one
  private adapter that builds an `Entry` holding those two and nothing
  real in its other fields, calls the classifier, and drops it. That
  value is never a decoded entry: it is not checked, replayed, or
  stored. `None` from the classifier means "not unreadable", not
  "valid". An entry that is unreadable
  by §15 has no body the witness may interpret, so a `seq` in it is
  not a sequence, and a map with no text `kind` or no byte-string
  `body` gives none either;
- one more than the sequence of the row whose entry hash is the parent,
  when `parent-hashes` is an array of exactly one 32-byte string and
  the register has that row for the XID in the path.

**The test.** For each sequence, and for each of the two labels
whatever `by` says, the witness asks `settle::receipt_verifies` under
its key over the XID in the path, that sequence, the entry hash, and
the receipt's time. If none verifies, nothing happens: a claim is not
evidence. If one verifies, the key signed it. It is **explained** when
the label is that of §9 and the register has a row for that XID at that
sequence with that entry hash, that key as `signer`, and that time.
Otherwise the key goes into recovery.

An unreadable entry whose parent is not a row therefore has no
sequence, and its receipt is not tested: the fourth exclusion of
rule 11.

**The write.** Starting recovery sets `SET LOCAL synchronous_commit =
on`, runs `UPDATE group_witness_keys SET recovering = true` for the
key (unconditionally, so it takes the key's turn; an operator's end
that comes later in that order still ends it), and inserts or bumps
the evidence row. Which transaction that is depends on the container.
At admission it is the admission's own transaction, so recovery
commits with the rows, or alone when the admission is refused
("Admission"). On a delivery it is a transaction of its own that
commits before step 3 of profile 6.7 runs, so recovery
stands whatever the rest of the request answers, an error of the
database later in the request included. Inspection reads committed
rows without the group's turn. That is safe because a row never
changes, and a receipt this witness made exists only after its row was
committed, so a committed read never calls an explained receipt
unexplained.

**Shown again.** A receipt that started a recovery and that no row can
ever explain (one on an entry that fails its check, or beside another
entry of the chain) starts recovery again each time it is shown, also
after the operator has ended recovery. That is the profile's rule as
written, and it is the profile's point: an operator cannot truthfully
end a recovery whose evidence the register cannot hold (6.10).

What is not inspected is what rule 11 lists: a body over the limit, a
container that is not well-formed, an `op` that yields no entry bytes,
and an unreadable entry with no sequence the witness can name.

## Routes

A fixture rule for the delta, as in the registrar's: unless a scenario
says otherwise, the witness holds key K, is not in recovery, and serves
group G because it settled G's founding entry, which names K and an
exit key X; an "approved entry" is valid, has the tip as its parent,
carries its proposer's signature and one key per signature in wire
order, and meets its rule; and the witness's clock is earlier than the
entry's `exp`.

### `GET W/service`

`Service` with `roles` `["witness"]` and `keys` `[K]`. No gate but the
path.

### `POST W/groups/{xid}/settle` (profile 6.5)

| Step | Gate | Here |
|---|---|---|
| 0 | G0 | A body over 131,072 bytes is `limit` and is not decoded. |
| 1 | G1 | `wire::RawProposal::from_bytes`, or `malformed`. `Entry::decode(op)`, or `entry-rejected` with its reason. Key elements stay raw until step 9. |
| 2 | G3 | Begin, take the group's turn. The group has a row in `group_witness_groups`, or the entry is a founding entry (no parent), or `unknown-group`. |
| 3 | G4 | A founding entry is at sequence 0. Otherwise the parent is a row of the group, and the sequence is one more; or `parent-unknown` with the tip. |
| 4 | G5 | A row with this entry hash: `own` answers with that row's `Settled` (the transaction ends, then the receipt is signed from the row); not `own` is `sequence-settled` with the row's `seq` and `entry`. |
| 5 | G6 | Replay the rows (not for a founding entry of a group not served). The key that would sign is the witness key of the state at the tip, or the key the founding entry names. If it is K and K's row says `recovering`: `witness-recovering`. |
| 6 | G7 | The group's record, if it has one, holds a finding: `group-conflict` or `group-unsupported` with the governing sequence. |
| 7 | G8 | The parent is the tip, or `sequence-settled` with the sequence after the parent and the entry hash of the row there. A founding entry goes on. |
| 8 | G9 | The key of step 5 is K, or `not-witness`. For a founding entry: take the founding count's turn, and with 1,024 groups served already, `unauthorized`. |
| 9 | G10 | `why_unreadable` is `Some`: `unreadable`. Then the keys are read and the entry checked: approved goes on; open is `not-approved` with its reason; `Checked::Unreadable` is `unreadable`; anything else is `entry-rejected` with its reason. |
| 10 | G11 | Read the clock, once. `exp` earlier than it: `expired`. This reading is the row's time. |
| 11 | G12 | `SET LOCAL synchronous_commit = on`. `SELECT recovering … FOR SHARE` on K: true is `witness-recovering`. For a founding entry insert the group with record `{ tip }`; otherwise compare-and-set the record's tip. Insert the row (`own`, label `witness`, no receipt). Commit. |
| 12 | | Sign the receipt from the row and answer 200 with the `Settled`: the entry and keys as presented. |

Notes on the order.

- Step 5 is a plain read and step 11 reads again under the lock. The
  first gives the gate its place before G7; the second is what makes
  it part of the one write.
- The group's turn is held from step 2 to the commit, so between G7
  and G12 no other request can write a row or a finding for this
  group. The compare-and-set and the primary key still check it.
- A founding entry under the XID of a group that is served, and that
  is not that group's founding entry, takes the gates as written and
  is refused at step 9 (`entry-rejected`, `xid-mismatch`) unless an
  earlier gate refuses it first. One that is the group's own founding
  entry is answered at step 4.
- `unreadable` is decided first at G10, whatever else is wrong with
  the entry there, because it is a statement about the entry's kind or
  mechanism (profile section 7) and not about its signatures.
- No signature exists before the commit of step 11.

### `POST W/groups/{xid}/head` (profile 6.6)

| Step | Gate | Here |
|---|---|---|
| 0 | G0 | Body over the limit: `limit`. |
| 1 | G1 | One item of deterministic CBOR that is a map with no key but `nonce`, and `nonce`, when present, is a byte string of 32 bytes. Otherwise `malformed`. An absent nonce is 32 zero bytes. |
| 2 | G3 | Begin, take the group's turn. Served, or `unknown-group`. |
| 3 | G6 | Replay. The witness key of the state at the tip is K and K is `recovering`: `witness-recovering`. |
| 4 | G7 | A finding: `group-conflict` or `group-unsupported`. |
| 5 | G9 | That key is K, or `not-witness`. |
| 6 | | `SELECT recovering … FOR SHARE` on K: true is `witness-recovering`. Read the clock. Sign the head over the tip row's sequence and entry hash with that time and the nonce. End the transaction. Answer 200 with the head map of §13. |

Nothing is written. The record cannot change between step 4 and the
signature, because the group's turn is held.

### `POST W/groups/{xid}/entries` (profile 6.7)

| Step | Gate | Here |
|---|---|---|
| 0 | G0 | Body over the limit: `limit`, not read, not inspected. |
| 1 | G1, container | `wire::RawSettled::from_bytes`, or `malformed`, not inspected. |
| 2 | G2 | Inspection, as above. An unexplained receipt under K commits the start of recovery now. |
| 3 | G1, entry | `Entry::decode(op)`, or `entry-rejected` with its reason. |
| 4 | G3 | Begin, take the group's turn. Served, or `unknown-group`. |
| 5 | G4 | A founding entry is the row at sequence 0, or `entry-rejected`, `xid-mismatch`. Otherwise the parent is a row, or `parent-unknown` with the tip. |
| 6 | G5 | A row with this entry hash: 200, `known`, with the tip. |
| 7 | G10 | Replay. The check against the state at the parent, as step 4 of profile 5.8: `entry-rejected`; `not-settled` with the pending cause; or, for an unreadable entry, §15 checks 1 to 4. |
| 8 | G12 | A settled entry whose parent is the tip: insert an imported row. `own` is true when the label is `witness` and `signer` is K; otherwise the receipt is stored. The record's tip moves when it holds no finding. 201, `chain`, the new tip. |
| 9 | G12 | Anything else is a rival, judged by the verifier (below). |

No clock is read, no key gate is taken, and nothing is signed for the
answer.

**Step 9, the rival.** The witness builds a bundle on its own chain:
`entries` is every row as a `Settled` (the stored receipt, or the own
receipt signed from the row), `rival` is the delivered `Settled`, and
there is no head. It asks `identikey_group::verify` twice, with no cap,
no nonce, and no grant.

1. With a record that holds the stored record's tip and nothing else.
   If the record that comes back holds no finding, the rival shows
   nothing: it failed a check or is retired evidence. 200, `ignored`.
2. Otherwise, with the stored record. The record that comes back is
   the stored one with this bundle's findings merged as §14.1 step 4
   says. If its bytes differ, it is written (compare-and-set): 201,
   `rival`. If they do not, 200, `rival`.

The witness repeats no rule of §9.2, §13, or §14.1; both answers are
the verifier's. The first call exists only to tell "shows nothing"
from "shows a finding the record already governs", which the stored
record alone cannot. `tip` in every `Placed` is the highest row after
the request.

Signing own receipts to build that bundle is producing receipts of
rows that exist, which recovery does not stop.

### `GET W/groups/{xid}/entries/{seq}` (profile 6.8)

The path decodes or `malformed`. The group is served or
`unknown-group`. The row at `seq`, or `unknown-sequence` with the tip.
The answer is the row's `Settled`: `op`, `keys`, the label, the time,
and the stored receipt or the own receipt signed from the row. The same
under a finding and during recovery, and the same bytes each time.

### `POST W/custody` (profile 10.2)

G0 and G1 only. The body is `{ "keys": [+ Key] }`, closed, each
element a `Key`, at most 2,049 of them; otherwise `malformed`. The
answer is `{ "held", "time" }`, 200, with `time` the witness's clock.
See "Custody".

## Recovery

`recovering` on the key's row is the whole state. Three things set it.

- Enrolment of a key the register has no row for ("The key").
- An unexplained receipt (rule 11).
- The operator: `identikey-server group-witness start-recovery`, for
  the first bullet of profile 6.10.

One thing clears it: `identikey-server group-witness end-recovery
--register-complete --sole-signer`. Each flag is the operator's
statement of one of the two things profile 6.10 says it must have
established, and without both the command changes nothing and prints
what each means. It updates the key's row under the key's turn and
records an `ended` event with the statements. No request, no delivery,
and no import clears the flag (`recovery-not-left-by-import`).

During recovery, exactly as profile 6.10 lists: settle and head are
`witness-recovering` at G6 (and at the write, for one that had passed
G6); deliveries are taken and imported rows written; the read route and
a repeated request to settle answer from rows; custody answers.

`group-witness status` prints the key in base58btc of its 32 bytes,
whether it is in recovery, the number of groups served, and the
recovery events. It changes nothing.

## Admission (profile 6.3)

`identikey-server group-witness admit --xid <base58> --bundle <file>
--tip-seq <n> --tip-entry <base58> [--max-bytes <n>]`. It needs
`DATABASE_URL` and the key, and does not need the flag. The library
function is `witness::admit`, which the tests call.

One transaction under the group's turn, with
`SET LOCAL synchronous_commit = on`:

1. **The container.** `verify` is run on the bundle with a record that
   holds the given tip and nothing else, the witness's clock, no
   nonce, and the cap (`--max-bytes`, default 8 MiB). If it rejects with
   `bundle-too-large`, `bundle-encoding`, or `bundle-shape`, the bundle
   is not a well-formed container: not admitted, nothing read out of
   it, nothing written. This is step 1 of §14.1, decided by the
   verifier, so the witness's own reader cannot disagree with it about
   what is well-formed. Nothing is acted on yet.
2. **Inspection.** `wire::RawBundle` lists every `Settled` of `entries`
   and `rival`, and each is inspected as above against the register as
   it is. For a group not served there are no rows, so every receipt
   that verifies under K is unexplained. If the reader fails on a
   bundle the verifier called well-formed, the command fails and
   writes nothing; that would be a defect here, and it is logged.
3. **Served already.** The group has a row in `group_witness_groups`:
   refused. Its register is unchanged.
4. **The verdict.** It is accept, and the last entry of the chain is
   the given tip, by sequence and entry hash. Otherwise refused. A
   bundle whose head does not verify is rejected by the verifier and
   so refused here, after step 2 has inspected its receipts.
5. **The write.** The group with origin `admitted`, its record, and
   one imported row for every entry of the chain, with `signer` and
   `own` as for a delivery. The record is the one the verifier
   returned, with its tip set to the admitted tip: it keeps the head
   the verifier accepted, when the bundle carried one, as a verifier's
   record does (profile 6.2).

Steps 1 to 4 write nothing but the recovery of step 2. A refusal at 3
or 4 commits that recovery and nothing else. An admission at 5 commits
the recovery and the rows together (profile 6.3: "in the same write").

A group whose state at the admitted tip does not name K is admitted
all the same, and the command says so on its output. A witness may be
admitted behind the entry that names it (profile 6.3 allows a tip that
is behind and says what it exposes), and it is then not in office
until that entry is delivered. An earlier draft refused such a group;
that would have shut out exactly this.

When the bundle carries a settled entry past the given tip as a rival,
the verifier's own record would move its tip to that rival. The
witness's record does not (which is why step 5 sets the tip): profile 6.2 makes the record's tip the
witness's tip, and the witness's chain ends at the admitted tip. The
command says so, and the entry arrives by delivery.

## Custody

Profile 10.2: every requested key that the operator holds, in any of
its services, is in `held`. The witness crate knows one such key, its
own. The rest come through a trait:

```rust
pub trait Custodian: Send + Sync {
    /// Those of `keys` the operator holds outside the witness.
    fn held<'a>(&'a self, keys: &'a [Key]) -> BoxFuture<'a, Result<Vec<Key>, CustodyError>>;
}
```

The server's implementation reports:

- the OP's signing keys, as its JWKS publishes them;
- for every custody record with a managed key blob (rungs C1 and C2):
  at C2 the operational key of its XID document
  (`identikey_keys::operational_ed25519_public`), and for a document
  that is not C2 every Ed25519 signing key in it.

It errs toward reporting. A key in `held` that the operator does not
in fact hold only makes a group look more dependent (profile 10.3); a
key left out would be the failure. An error from the custodian is
`unavailable`.

It reads the custody records on each request, because the public half
of a managed key lives in the XID document and has no column. That is
a full read of a small table and is acceptable while the witness is
off by default; an operator who opens the route to the public limits
it (profile section 9). An index is a later change.

Node rd3.5 (managed approval) signs with a key of a hosted account. If
it signs with any key this list does not cover, it adds that key to
the server's custodian.

## Limits

| Limit | Value | Answer | Why |
|---|---|---|---|
| Request body | 131,072 bytes | `limit` (G0), not decoded, not inspected | The profile's floor (2.1). |
| Groups served, for founding by route | 1,024 | `unauthorized` at G9 | Founding takes nothing but its own keys (section 9), and a witness's rows are permanent. Profile 6.5 step 8 gives this refusal its place and its name. Admission is the operator's act and is not limited by it, but admitted groups count. |
| Keys in a custody request | 2,049 | `malformed` | Profile 10.2. |
| Admission bundle | 8 MiB unless `--max-bytes` | not admitted | §13 lets a verifier be given a cap; decoding costs memory. |

The count limit never frees by itself, because a group is never
removed. It is a constant of the server in this version (a test builds a
witness with a lower one); an operator who reaches it raises it in a
later change. It is not a choice between entries (rule
6): it applies to every founding entry alike.

No limit turns a delivery away. A delivery that is not well-formed is
refused; any other is inspected and judged.

## Clock

Unix seconds from the system clock, injected in tests. It is read:
once for a settlement, after the check and before the write (rule 5);
once for a head, at signing (rule 8); once for a custody answer; and
once at admission, as the verifier's `now`. A delivery reads none. The
`at` of an event is the database's `now()` and decides nothing. Rule 9
(keep the clock right) is the operator's and is written into
`CLAUDE.md`.

## Stops, for tests

The conformance cases that stop the witness mid-request
(`settle-row-before-receipt`, `settle-resume-by-read`,
`settle-resume-by-head`, `settle-row-is-one-write`,
`settle-then-finding`, `settle-clock-once`, `recovery-race`,
`head-recovery-race`) need a seam. `Witness::with_probe` installs a
function called at four named points: `SettleGatesPassed` (after G11,
before the transaction's first write statement), `SettleRowInserted`
(after the insert, before the commit), `SettleCommitted` (after the
commit, before the receipt is signed), and `HeadGatesPassed` (after
G9, before step 6). The probe may run test code and may return `Stop`.
A stop drops whatever transaction is open and answers `unavailable`
without doing anything further, which is what a process that died
there leaves behind. A **restart** in a test is a new `Witness` over
the same database and key: the process holds no state but its key, its
clock, and its configuration.

The witness also counts the signatures it makes, so a test can assert
that a refusal made none. Neither seam is reachable from a route.

## Conformance

Each witness case of profile section 11 is a test of the same name in
`crates/identikey-groups/tests`, over HTTP to the router against real
Postgres, with the group standard's fixed-seed builders
(`identikey_group::scenarios`, whose `WITNESS` seed is K and `EXIT`
seed is X). The admission cases call `witness::admit`. Two more tests
go under the routes: two inserts at one `(xid, seq)` straight into the
table, where the second fails, and an `UPDATE` and a `DELETE` of a
row, which fail.

## Two places where a case needs the operator

Two conformance cases cannot end as their one-line text reads without
an operator's act, by the profile's own rules, and the delta says so
in each scenario.

- `settle-parent-unknown`: "after the missing entries are delivered,
  it is settled". Two fixtures, both in the delta. In the first the
  witness was in office all along, so the entry it lacks was settled
  by its own key; that receipt is unexplained, the delivery starts
  recovery (rule 11), and the next entry is settled after the operator
  ends it. In the second (the orchestrator's) the witness is a
  successor admitted on a tip that is behind: the entry it lacks is
  the one that names it, settled by its predecessor, so the delivery
  is an imported row under another key, nothing is unexplained, and
  the next entry is settled with no operator's act. The case as
  written holds in the second.
- `witness-admission`: "the witness goes on serving". In the §9.2
  example the witness key changes at sequence 2, so the receipts at 3
  to 5 are by the new witness's key and by no other (§9). The only
  witness in office at 5 is therefore one whose receipts the admitted
  log holds, and they are unexplained at admission (profile 6.3). The
  delta's scenario of that name uses the example as it stands: the
  delivered rival is `ignored`, makes no finding, and the witness
  settles again after the operator ends recovery. A second scenario
  (DECISION 12, the reader's chain) keeps the example's people and its
  retirement and puts the replacement of the witness last, so the
  admitted successor K has signed nothing: 0 founding (A, B, C, every
  rule `2 of owner`, witness W, exit X); 1 a first grant delegated; 2
  a second grant delegated; 3 D and E added; 4 A and B dropped; 5 a
  policy entry replacing W with K and keeping both grants; every entry
  settled by W; the bundle admitted with no head at the tip 5. There
  the case holds as written, with no recovery. The line's "goes on serving" is loose
  for the example itself, which is a note for the profile's authors
  and changes no rule.

The operator's end of recovery in the cases `finding-with-own-receipt`
and `entries-unreadable` shows what the command does and that the
finding outlasts it. It is not a claim that an operator could
truthfully make both statements there: one row cannot explain two
entries at a sequence ("Shown again").

## After the first advise

`reviews/2026-12-02-advise.md` sent back at `2274276` with six required
changes and no change of architecture. Each is taken as asked.

| # | Change | Where |
|---|---|---|
| 1 | `prev_seq IS NOT NULL` past sequence 0, and the store scenario tries the null bypass | "Tables"; delta, "The register" |
| 2 | The founding key is read at `policy.witness.key` | "Verifier calls"; delta, "Settling an entry" |
| 3 | The body's `seq` is a candidate only for an entry the verifier reads; 0 only for `group.found` | "Inspection"; delta, "Receipt inspection" |
| 4 | The admitted record keeps an accepted head; the recovery write is in the admission's transaction, and in its own on a delivery | "Tables", "The record", "Inspection", "Admission"; delta |
| 5 | `full_page_writes` checked with `fsync`, at mount and by the writing commands; storage that honours a flush stated as a duty | "Durability"; delta, "The register" |
| 6 | `recovery-not-left-by-import` has the withheld receipt at the next sequence and ends in recovery | delta, "Recovery" |

### The two successor chains, walked

Each entry of both chains was checked against the group standard (§6,
§8) and the verifier (`state.rs`, `check.rs`, and the builders the
`replaced-keys` vector uses for the §9.2 example).

`witness-admission`, the successor (K under test):

| Seq | Entry | Approved by the state before it | Not a no-op because |
|---|---|---|---|
| 0 | Founding: owners A, B, C; every rule `2 of owner`; witness W; exit X | signed by A, B, C, as `three_owners(2)` | founding |
| 1 | Delegate grant 1, proposer A | A and B, two owners of three | the grant is not standing (`apply_delegate`) |
| 2 | Delegate grant 2, proposer A | A and B | a different grant, not standing |
| 3 | Roster: set D and E as owners, proposer A | A and B for the rule; D and E sign as added keys (§8.5) | two members added |
| 4 | Roster: drop A and B, proposer C | C and D, two of the five owners; three owners remain, so `2 of owner` can still be met | two members dropped |
| 5 | Policy: witness W to K, `keep` both grants, the rest as it was, proposer C | C and D, two of three owners | the witness key changes; both kept grants are standing (`apply_policy`) |

Each receipt is by W, the witness key of the policy before its entry
(§9), the one at 5 included. The entries at 3 and 4 are the example's
own, signed as the vector signs them. The rival (a delegation of a
third grant at sequence 1, by A and B, settled by W) passes the first
check against the state at 0 and fails the second against the state
at 5 three ways: W is not `policy.witness.key`, A's and B's approvals
are not live, and the proposer A is not a member. `holds_at` reads the
end state alone, so replacing W at 5 and not at 2 changes nothing in
that. The entry at 6 (a delegation by C, signed by C and D) is
approved by the state at 5 and settled by K.

`settle-parent-unknown`, the successor (K under test, predecessor W1):

| Seq | Entry | Approved by the state before it | Not a no-op because |
|---|---|---|---|
| 0 | Founding: owners A, B, C; every rule `2 of owner`; witness W1; exit X | A, B, C | founding |
| 1 | Delegate grant 1, proposer A | A and B | the grant is not standing |
| 2 | E2, policy: witness W1 to K, `keep` grant 1, proposer A | A and B | the witness key changes |
| 3 | E3, delegate grant 2, proposer A | A and B, against the state at 2 | a different grant |

The receipts at 0 to 2 are by W1. Admission with the entries at 0 and
1 and the tip at 1: the verifier accepts a chain that ends at the
given tip with no head, and no receipt in it is under K. E3 before E2:
its parent is no row, `parent-unknown` at G4 with the tip at 1. E2
delivered: decoded, parent is the tip, no row, settled against the
state at 1 by W1's receipt, so an imported row with `own` false, and
inspection found nothing under K. E3 again: the state at the tip
names K (G6, G9), no finding, parent is the tip, approved, not
expired; settled at 3.

Also changed, on the orchestrator's note after that review: admission
no longer refuses a group whose tip does not name K (above), which the
second `settle-parent-unknown` fixture needs. The reader had ruled the
refusal allowed, not required. The reader's non-blocking notes on
fixtures are in the delta's opening paragraph.

## ADR-014

`docs/ARCHITECTURE.md` gains ADR-014, "identikey-core hosts a group
witness; its register is the decision". It records:

- identikey-core is now an ordering authority for the groups that
  name its key, in the sense ADR-013's amendment gives `witness-v1`: a
  witness set of one, trusted for order, clock, and currentness, and
  for nothing else. It is a different trust role from the OP and from
  the registrar, and it shares nothing with the registrar's tables.
- The register row is the decision and is written before any
  signature. One row for a sequence is a database constraint, not only
  a lock. Rows are immutable by trigger.
- The database's durability is now a safety property of the witness.
  A restore is a recovery. The mount and the writing commands refuse
  `fsync` or `full_page_writes` off, and storage that honours a flush
  is the operator's duty.
- A key the register does not know starts in recovery. Recovery ends
  only by an operator's stated act.
- Consequences: one key per deployment and no key change under a
  register in this version; the count of groups founded by route is
  capped and never frees; custody reads every custody record.

## Forks decided here

| Fork | Decided | Why |
|---|---|---|
| Flag and base path | `IDENTIKEY_GROUP_WITNESS=1`, `/group-witness` | FACT 9. |
| How many keys | One | Enough for the campaign's goal; every table carries the key. |
| Key source | `IDENTIKEY_GROUP_WITNESS_KEY` (64 hex) or `group-witness.key` under `IDENTIKEY_DATA_DIR`, created on first boot | Like the pairwise salt and the signing JWK. |
| A key the register has no row for | In recovery, unless this boot created it | Profile 6.10, first bullet; FACT 4 and 7. |
| One row for a sequence | Primary key `(xid, seq)`, a foreign key to the row before, immutability triggers, and the lock | A bug in the lock cannot make two rows or a gap. |
| Own receipts | Never stored; signed from the row | Profile 6.2. |
| Where the tip and the state live | Derived from the rows | Nothing to keep in step with the row. |
| Recovery state | A flag on the key's row, with an evidence table | One durable write for the key (6.10). |
| What ends recovery | `end-recovery` with both statements | 6.10: only the operator, after both. |
| Recovery start vs. the request | On a delivery, its own committed transaction at G2; at admission, the admission's transaction | Stands whatever the request answers; 6.3 asks for one write at admission. |
| "Entry bytes can be read" | The envelope's first element, as defined under "Inspection" | The profile leaves it open; one reader for a valid and an invalid `op`. |
| Rival judging | Two calls of `verify` on a bundle built on the witness's chain | No rule of §9.2 or §14.1 is repeated here. |
| Admission inputs | XID, bundle file, tip sequence, tip entry hash; a tip that does not name K is admitted with a notice | Profile 6.3, which allows a tip that is behind. |
| Founding limit | 1,024 groups, `unauthorized` at G9 | Profile 6.5 step 8. |
| Custody sources | Witness key, OP signing keys, managed account keys, through a trait | Profile 10.2 says "any of its services". |
| Durability | `synchronous_commit = on` per write; `fsync` or `full_page_writes` off is refused at mount and by the writing commands | Rule 2. |
| Shared check helpers | Moved from `registrar` to a crate-private `check` | One copy of the key-element rule the registrar's reviews settled. |

## After the second advise

`reviews/2026-12-02-advise-2.md` ruled the six changes resolved and
sent back at `23634cf` on one new point: the second `witness-admission`
fixture named no valid chain. By DECISION 12 (orchestrator, `steer.md`)
the reader's chain is written out in the scenario and above, and both
successor chains are walked entry by entry. Its notes are taken: the
classification adapter is stated under "Inspection"; "Admission with a
head" carries the head through an extension and both rival outcomes
and keeps the head's summary, not a signed head; the summary row on
the recovery start names both transactions; the successor bundle has
no head. From its rulings: "Unsafe database settings" lists
`end-recovery`; the deliveries of `recovery-not-left-by-import` are in
another group; and sequence 0 for a founding entry does not depend on
its body. No mechanism changed.
