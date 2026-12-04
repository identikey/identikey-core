# Design: native authority store

Bead `identikey-core-quf.6`. This is the durable half of the verifier
in `add-native-identity-authority` section 11, plus the authority-mode
binding of its section 12. Where this text and that contract disagree,
that contract wins.

Words used here:

- **Verifier**: `identikey_auth::native_state::NativeState` at protocol
  `1da223aaea47bb40494d1a5f902a0e959a033b4a`.
- **Store**: the module this change adds,
  `crates/identikey-keys/src/native_authority.rs`.
- **Candidate**: an unsigned record or handoff with its detached
  signatures, as given to `observe`.
- **Head row**: the one row of `native_authority_heads` for a XID.

## 1. What the store is

The store is a persistence layer around the verifier. It has three
jobs:

1. Keep the bytes the verifier accepted, and nothing the verifier did
   not accept.
2. Decide, once and durably, whether a XID is native or hosted.
3. Answer "who may authenticate as this XID now" under a lock that
   orders the answer against a change of head.

The store makes no acceptance decision. Every decision about a record
is the verifier's outcome string. The store adds refusals of its own
(mode collision, limits, a reused idempotency key, a busy lock, a
corrupt register). A store refusal never changes state, and it never
turns a record the verifier rejected into one that is kept.

## 2. Schema

One migration file, `crates/identikey-keys/migrations/0014_native_authority.sql`.

On disk today are `0001` to `0009` and `0011` to `0013`. Version 10 is
the inline password migration that `MIGRATOR` appends in `lib.rs`. This
change adds an on-disk file and does not add to the inline list.
Because the inline migration sits at the end of the list, a new
database can run it after `0014`. So `0014` touches neither
`credentials` nor anything migration 10 creates, and it reads `accounts`
only by `xid`.

All identifiers and digests are `bytea`. Hex appears nowhere in the
schema.

### 2.1 `authority_enrollments`

    xid          bytea PRIMARY KEY, 32 bytes
    mode         text NOT NULL, 'hosted' or 'native-v2'
    enrolled_at  timestamptz NOT NULL DEFAULT now()

One row per XID that this OP has given any authority to. The primary
key is the only arbiter between the two modes. `hosted` covers every
existing account, whatever its custody rung, including the
document-governed ones.

A trigger refuses `UPDATE` and `DELETE` on this table. A XID's mode is
permanent at this OP. Truncation is not guarded; like the witness
tables, the tables are not to be edited by hand.

### 2.2 `native_authority_heads`

    xid                   bytea PRIMARY KEY REFERENCES authority_enrollments
    status                text NOT NULL, 'active' | 'superseded' | 'conflict'
    head_seq              bigint NOT NULL, 0 or more
    head_digest           bytea, 32 bytes; NULL exactly when head_seq = 0
    handoff_digest        bytea, 32 bytes; set exactly when a handoff is stored
    fork_seq              bigint; set exactly when status = 'conflict'
    evidence_count        integer NOT NULL
    pin_seq               bigint
    pin_digest            bytea, 32 bytes; set exactly when pin_seq is
    authority_if_sound    bytea
    authority_if_unsound  bytea
    updated_at            timestamptz NOT NULL

One row per native XID, created with the enrollment. It is the
verifier's `Summary` in columns, and the row every operation locks.

`status` holds the verifier's own status. The verifier's summary says
`empty` for a state with no record; here that is `status = 'active'`
with `head_seq = 0`, which only a pinned XID that has not yet been
given its run can have.

`authority_if_sound` and `authority_if_unsound` are
`summary(true).authority` and `summary(false).authority`, computed by
the verifier at the moment of the write. Each is NULL or equal to
`head_digest`. Reading authority is then a column pick. The store never
restates the rule for a pending pin or for a head without `control.pq`.

Checks in the table:

- `status <> 'active'` implies both authority columns are NULL;
- `authority_if_unsound` set implies `authority_if_sound` set;
- `pin_seq` set implies `head_seq = 0 OR head_seq >= pin_seq`;
- `status = 'superseded'` implies `handoff_digest` set;
- a foreign key from `(xid, head_digest)` to the records table.

The row is updated only by the ingest and pin transactions of section
4. A trigger refuses `DELETE`, a lower `head_seq`, and a change to a
set `pin_seq` or `pin_digest`. `conflict` cannot leave `conflict`.
`superseded` can become `conflict` when the verifier retains a rival,
and cannot become `active`. Migration `0015` replaces the `0014`
function in place so the applied checksum of `0014` stays valid.

There is no policy column. `classical_sound` is never stored.

### 2.3 `native_authority_records`

    xid       bytea NOT NULL REFERENCES authority_enrollments
    digest    bytea NOT NULL, 32 bytes, SHA-256 of `unsigned`
    kind      text NOT NULL, 'chain' | 'handoff' | 'evidence'
    seq       bigint NOT NULL, 1 or more
    unsigned  bytea NOT NULL, 1 to 65,536 bytes
    sigs      bytea NOT NULL
    ordinal   bigint GENERATED ALWAYS AS IDENTITY
    stored_at timestamptz NOT NULL DEFAULT now()
    PRIMARY KEY (xid, digest)

- `UNIQUE (xid, seq) WHERE kind = 'chain'`. This is the
  compare-and-append: one accepted record per sequence, enforced by the
  database as well as by the lock.
- `UNIQUE (xid) WHERE kind = 'handoff'`.
- A trigger refuses `UPDATE` and `DELETE`. A row never changes kind. A
  rival is a new `evidence` row; the record it rivals stays `chain`.

`unsigned` is the exact byte string given to the verifier. `seq` is
read from those bytes after the verifier accepted them; it is an index,
not an input to any check.

`sigs` is the `sigs` member of the signed record in authority section
6: canonical CBOR of `[ * { "alg": tstr, "sig": bstr } ]`, the entries
as presented, at most four. This is not a new format. A signed record
is rebuilt as `{ "record": unsigned, "sigs": <decoded sigs> }`. The
store keeps the first signature set it accepted for a digest. A later
presentation of the same record with other signatures is `duplicate`
and replaces nothing.

`ordinal` gives evidence a stable replay order.

### 2.4 `native_authority_attempts`

    xid             bytea NOT NULL REFERENCES authority_enrollments
    idem_key        bytea NOT NULL, 16 to 64 bytes
    request_digest  bytea NOT NULL, 32 bytes
    outcome         text NOT NULL
    created_at      timestamptz NOT NULL DEFAULT now()
    PRIMARY KEY (xid, idem_key)

Written only by a call that changed state (section 7). So there is at
most one row per stored record or pinned run, and an unauthenticated
caller cannot grow this table.

### 2.5 No private key material

No column in these four tables holds, or is shaped to hold, a private
key, a seed, a wrapped key, or a passkey. The managed signing blob
lives in `custody_records`, which references `accounts`. Section 3
makes an `accounts` row and a `native-v2` enrollment exclusive, so no
`custody_records` row, and so no `managed_key_blob`, can exist for a
native XID. That is the structural form of "the OP holds no user
signing key on the native path" (release policy G6).

## 3. Enrollment

**Rule.** A XID has at most one mode. The first committed writer of its
`authority_enrollments` row sets it. Nothing changes it afterwards.

**Hosted side.** A `BEFORE INSERT OR UPDATE OF xid` trigger on
`accounts` runs:

    INSERT INTO authority_enrollments (xid, mode)
    VALUES (NEW.xid, 'hosted') ON CONFLICT (xid) DO NOTHING;

then reads the row's mode and raises SQLSTATE `IKA01`
(`authority-mode-collision`) if it is not `hosted`. On `UPDATE`, when
`OLD.xid` is distinct from `NEW.xid`, the same function runs for
`NEW.xid` before the row is rewritten. `accounts.xid` is the primary
key today and is mutable; this trigger is what stops a hosted account
with no referencing rows from being renamed onto a native XID.
`KeysStore` maps `IKA01` to a typed error. A regression runs as plain
SQL with every trigger enabled: update `accounts.xid` to a native XID
and the statement fails, and a following `custody_records` insert for
that XID fails because no account row holds it.

The migration takes `LOCK TABLE accounts IN SHARE ROW EXCLUSIVE MODE`,
creates the trigger, then backfills `hosted` for every existing
account, all in its one transaction.

**Native side.** The ingest transaction, for a XID with no enrollment
row, runs:

    INSERT INTO authority_enrollments (xid, mode)
    VALUES ($1, 'native-v2') ON CONFLICT (xid) DO NOTHING;

then reads the mode. `hosted` is the refusal
`refused:authority-mode-hosted`. Otherwise it creates the head row if
absent and continues. If the verifier then does not accept the
candidate, the transaction rolls back and the enrollment goes with it.
A rejected genesis reserves nothing.

**The race.** Both sides insert into the same primary key. The second
inserter waits on the first's uncommitted row. If the first commits,
the second's insert does nothing, it reads the other mode, and it
refuses. If the first rolls back, the second proceeds. Ingest runs at
`READ COMMITTED`, so the read after the wait sees the committed row.
At a stricter level `ON CONFLICT DO NOTHING` would raise a
serialization failure in place of the refusal.

**What this gives.**

- A v2 genesis for a XID that has an account is refused before the
  verifier is asked. Self-certifying signatures do not matter.
- A signup, an account insert, or an `accounts.xid` update onto a XID
  enrolled native fails.
- A native XID never has an `accounts` row, a `credentials` row, a
  `custody_records` row, or a managed key. See fork 1 in section 14.
- The two XID constructions cannot collide without a SHA-256 collision
  (authority section 12). The binding does not rest on that.

**Enrollment by pin.** `install_pin` (section 6) is the other way a
native enrollment is created. A wrong pin is permanent, so a pin from a
stranger would let them disable a XID at this OP before its owner
arrives. `install_pin` is therefore an operator action. quf.7 must not
reach it from an unauthenticated route.

## 4. Ingest

`ingest_candidate` owns its transaction. It takes a pool, not a
caller's transaction, so no caller lock is ever held around it.

Before any database work:

1. Refuse an unsigned byte string over 65,536 bytes, more than four
   signatures, or a signature longer than 4,627 bytes, as
   `rejected:malformed`.
2. Read the `xid` field from the candidate's top-level map, to choose
   the row. If it cannot be read, `rejected:malformed`. This value is
   trusted for nothing: the verifier checks a genesis against its own
   key and a successor against the chain.
3. Drop every `dcbor::CBOR` value. None is held across an `.await`
   (`CBOR` is not `Send`).

Then, in one transaction at `READ COMMITTED` with
`SET LOCAL synchronous_commit = on` and a `lock_timeout`:

4. Resolve the mode as in section 3.
5. `SELECT ... FROM native_authority_heads WHERE xid = $1 FOR UPDATE`.
6. If an idempotency key was given, apply section 7. A hit returns here.
7. Load the XID's records and rebuild the verifier (section 5).
8. Call `observe(unsigned, sigs, classical_sound)`.
9. Act on the outcome:

| Outcome | Rows written | Head row |
|---|---|---|
| `accepted` | one `chain` row at `head_seq + 1` | from the summary |
| `superseded` | one `handoff` row | from the summary |
| `conflict`, `retained` | one `evidence` row | from the summary |
| `duplicate` | none | unchanged |
| `unlinked`, `rejected:*` | none; **roll back** | unchanged |

A valid rival after `superseded` is the verifier's `conflict` or
`retained` outcome. The store keeps the handoff row, inserts the
evidence row, and moves the head to `conflict` with `fork_seq` set.
Both authority columns stay NULL. Replay of those rows reaches the
same summary. The store does not rewrite that outcome as `frozen`.

10. For the three writing rows, take `summary(true)` and
    `summary(false)` from the changed verifier and write the head row
    from them. Insert the attempt row if a key was given. Commit.
11. Return the outcome only after the commit has returned success.

Step 9 is the whole of "persist only if the outcome changes state".
`duplicate` is success with nothing written. The roll back in the last
row matters for a first genesis: it removes the enrollment and the head
row that step 4 created.

If the commit fails, the call returns an error and the caller must not
report acceptance. The head row and the record are in one transaction,
so no reader can see a head whose record is missing or a record whose
head has not moved. An accepted head is never visible after a failure.

`unlinked` is returned as it is. It means the store lacks an ancestor,
and the sender should publish the earlier records first.

The unique index on `(xid, seq)` for `chain` rows cannot fire under
the lock. If it does, the transaction fails and nothing is stored. It
is a second guard.

Replay cost is the ingest's, not the lookup's. `authority_for_update`
and `authority_snapshot` read the stored authority columns. They do
not rebuild `NativeState`. One measurement, debug build, 1,000
successive ML-DSA-87 records already in the table: `replay` took
74,627 ms while the head row lock was held. A lookup does not pay
that, so a login is not a 75 second replay.

The cost is still a store fact. `ingest_candidate` is
unauthenticated. A candidate for a XID that already has a long hybrid
history forces that replay under `FOR UPDATE`. Concurrent lookups
wait until the replay commits or until their own `lock_timeout`.
Ingest's `lock_timeout` is one second and only bounds how long the
ingest waits to acquire the lock. It does not bound how long the
holder keeps it, and it does not bound the verifier's work.

This store does not truncate history and does not skip verification
to make that cheaper. Bounding admission is a quf.7 requirement:
do not expose an unauthenticated ingest of an arbitrary candidate for
a known XID until a rate limit, a quota, or a cheap rejection stands
in front of `ingest_candidate`. quf.8 should set a `lock_timeout` on
the caller's transaction so a lookup becomes `Busy` instead of waiting
out a replay.

**Durability.** The verifier contract says: store and flush, then
answer. The commit with `synchronous_commit = on` is that flush, set in
the transaction so a database or role default of `off` cannot weaken
it. `fsync` off at the server, a restore from backup, or a failover
that loses acknowledged commits is the operator's to prevent or to
notice. After one, the store's head is a lower bound (authority
section 11, Durability). See section 11 for what that means for a
revoked key.

## 5. Rebuilding the verifier

`NativeState` has no constructor from stored state. The store replays:

1. `NativeState::new()`, or `with_pin(pin_seq, pin_digest)` when the
   head row has a pin.
2. With a pin and `head_seq >= pin_seq`: one
   `observe_pinned_run` over chain rows 1 to `pin_seq`, which must
   return `accepted`. Then `observe` for each later chain row.
   Without a pin: `observe` for each chain row in `seq` order. Each
   must return `accepted`.
3. The handoff row, if any, which must return `superseded`.
4. Each evidence row in `ordinal` order, which must return `conflict`
   or `retained`.

Replay passes `classical_sound = true`, whatever the caller's value.
Replay restores what was already accepted; it does not decide again.
The contract says records already in the chain stay when the policy
turns false, and a replay under `false` would refuse them. The caller's
`classical_sound` applies to the new candidate in step 8 only, and to
which authority column a reader picks.

This order always reproduces the state. A chain record or a handoff is
never accepted after a conflict (`frozen`), so every chain and handoff
row was accepted before any evidence row. A rival is checked against
its ancestors only, so a longer chain at replay does not change its
result.

After replay the store compares the verifier's summary with the head
row: status, head sequence, head digest, handoff digest, fork sequence,
evidence count. Any unexpected replay outcome or any difference is
`StoreError::Corrupt`. The transaction rolls back, nothing is written,
and the store logs the XID. It does not repair.

A new process, or a new `NativeAuthority` over the same database, is a
restart. Nothing is cached between calls.

## 6. Pins and pinned runs

`install_pin(xid, seq, digest)` owns its transaction. It resolves the
mode as section 3 does (creating a native enrollment and head row if
there is none), locks the head row, rebuilds the verifier, and calls
`NativeState::install_pin`. It writes the pin columns only on
`pin-installed`. `duplicate` writes nothing and is success. Any other
outcome rolls back.

Stated for the authority contract's review note: a store that holds
any record, handoff, or evidence for a XID cannot take a pin for it.
The verifier answers `rejected:pin-install-nonempty`, and the store
keeps what it has.

`ingest_pinned_run(xid, run, classical_sound, key)` is section 4 with
these differences. Every record's `xid` field must equal the argument.
The XID must already be enrolled native with a pin; otherwise
`rejected:pin-missing` and nothing is created. Step 8 is
`observe_pinned_run`. On `accepted` the store inserts every record of
the run as `chain` rows and writes the head row, in the one
transaction. On any other outcome it rolls back. The verifier's trial
state and the single transaction together give "the whole run or none
of it": a bad signature, link, commitment, or final digest leaves every
row as it was, and the head stays at zero with no authority.

A run is at most 256 records and 8 MiB by default. The caller may pass
a higher limit; the operator who installed a deep pin is the one who
would.

## 7. Idempotency

A caller may give an idempotency key of 16 to 64 bytes with an ingest.
The key is scoped to the XID.

`request_digest` is SHA-256 of the canonical CBOR of
`[ kind, [ * [ unsigned, sigs ] ] ]`, where `kind` is `"candidate"` or
`"pinned-run"` and `sigs` is the stored form of section 2.3. The policy
input is not part of it: `classical_sound` is the OP's, not the
sender's.

Under the head row lock:

- no row for the key: continue. If the call changes state, store the
  key, digest and outcome in the same transaction;
- a row with the same digest: return its outcome. Nothing is observed
  and nothing is written;
- a row with another digest: return
  `StoreError::IdempotencyKeyReuse`. Nothing is observed and the head
  is unchanged.

A call that does not change state (`duplicate`, `unlinked`, any
rejection, any refusal) stores no key. The same key may be used again
for it. A retry of a rejected candidate is checked again and gets the
answer the current state gives.

A retry of an accepted candidate with its key returns `accepted`. The
same retry without the key returns `duplicate`. Both mean the record is
stored.

Without a key, the digest is already an idempotency key: the same bytes
twice give `duplicate` the second time.

## 8. Authority lookup

```rust
authority_for_update(tx: &mut Transaction<'_, Postgres>, xid, now, classical_sound)
    -> Result<Authority, StoreError>

enum Authority {
    Unknown,                 // no enrollment
    NotNative,               // enrolled hosted
    None { status, reason }, // native, no authority now
    Active {
        xid:         [u8; 32],
        state:       [u8; 32],             // head digest
        head_seq:    u64,
        operational: Vec<Operational>,     // every entry of the head
    },
}

struct Operational {
    alg: String, key: Vec<u8>, privileges: Vec<String>,
    not_before: Option<u64>, not_after: Option<u64>,
}
```

It borrows the caller's `sqlx::Transaction`, so a fresh `BEGIN` is
enough and a connection outside a transaction cannot call it. It does:

1. `SELECT mode` from the enrollment. Absent is `Unknown`; `hosted` is
   `NotNative`.
2. `SELECT ... FROM native_authority_heads WHERE xid = $1 FOR UPDATE`.
3. Pick `authority_if_sound` or `authority_if_unsound` by the argument.
   NULL is `None`, with the status and a reason for logs: `conflict`,
   `superseded`, `pin-pending`, or `classical-unsound`.
4. Otherwise read the head record's `unsigned` bytes and decode its
   `operational` array (section 9). Return `Active`.

`Active::permits(alg, key, privilege, now)` is true when one entry has
exactly that `alg` and exactly those key bytes, lists the privilege,
and `not_before <= now < not_after` for each bound that is present.
`now` is seconds since the Unix epoch on the caller's clock. A control
key is not in the list and cannot satisfy it.

This maps onto the browser profile's interface: `Unknown` and
`NotNative` are its `Unknown`; `None` with status `conflict` is its
`conflicted`; `state` is its `state`. A caller must not tell an
unauthenticated party which of `Unknown`, `NotNative`, or `None` it
got.

**It does not replay.** A lookup happens on every approval, completion,
and refresh. It reads two rows and verifies no signature. It is sound
because the rows it reads are written only by section 4 after the
verifier accepted, in one transaction with the head, and the record
rows cannot be changed afterwards.

**The lock is `FOR UPDATE`, not `FOR SHARE`.** Both conflict with an
ingest. With `FOR SHARE`, lookups for one XID do not conflict with each
other, and in Postgres a stream of share lockers can keep a waiting
writer waiting. Someone holding a stolen operational key could then
delay the record that revokes it by sending approvals. With
`FOR UPDATE` every operation on one XID queues behind the same row
lock, and a waiting revocation gets its turn. The cost is that
approvals for one XID run one at a time, which is fine: they are short.

**Order against revocation.** A successor that drops an operational
key, or drops `auth` from it, is an ordinary `accepted` ingest. It and
any lookup for that XID take the same lock, so one is first:

- ingest first: the lookup, when it gets the lock, reads the new head
  at `READ COMMITTED` and the key is not in it. `permits` is false. The
  approval or completion is refused;
- lookup first: the caller's transaction commits with the old head. The
  revocation then lands. The next lookup (the completion after an
  approval, the recheck on refresh) refuses. This is the gap browser
  section 8 already names.

A conflict is the same: an ingest that stores a rival clears both
authority columns before any later lookup can read them.

**Rules for callers.**

- Keep the transaction short. No network call while it holds the lock.
- Never call an ingest for a XID from a task whose transaction holds
  that XID's lock. Ingest uses its own connection and would wait on the
  caller forever; `lock_timeout` turns that into `StoreError::Busy`.
- Lock the caller's own rows first, then call the lookup. The store
  takes no lock but the head row, so no cycle is possible.
- A caller that needs two XIDs in one transaction takes them in
  ascending byte order.

A read-only `authority_snapshot(pool, xid, now, classical_sound)` gives
the same answer without a lock, for display. It must not gate an
approval, a completion, or a refresh.

## 9. Reading operational entries

`NativeState` at `1da223a` exposes no operational entry. Its summary
gives only digests. The lookup needs the entries.

**Settled here** (`steer.md`): the store decodes the `operational`
array from the head record's stored bytes with `dcbor`, in one private
function. The bytes were accepted by the verifier before they were
stored, so they are canonical and satisfy shape rules 5 and 6 of
authority section 5. The decoder still fails closed: bytes it cannot
read as that shape give `StoreError::Corrupt`, not an empty list. It
reads `alg`, `key`, `privileges`, `not_before`, `not_after`, and
carries an unknown `alg` or privilege through unchanged.

This is the only place the store interprets the inside of a record,
other than the `xid` and `seq` it reads for indexing. It defines no
format; it reads the one in the authority contract.

The better home is the verifier. A follow-up for the protocol repo:
`NativeState` returns the head's operational entries, and then this
decoder is deleted. Not blocking.

## 10. Public history and status

```rust
public_history(pool, xid) -> Result<Option<PublicHistory>, StoreError>

struct PublicHistory {
    xid:         [u8; 32],
    status:      Status,                   // active | superseded | conflict
    head_seq:    u64,
    head_digest: Option<[u8; 32]>,
    chain:       Vec<StoredRecord>,        // seq 1 to head, in order
    handoff:     Option<StoredRecord>,
    evidence:    Vec<StoredRecord>,
    fork_seq:    Option<u64>,
    pin:         Option<(u64, [u8; 32])>,
    head_operational: Vec<Operational>,    // content of the head, not authority
}

struct StoredRecord { seq, digest, unsigned: Vec<u8>, sigs: Vec<RawSig> }
```

`None` for a XID that is not enrolled native. One read-only
`REPEATABLE READ` transaction, no lock, so the head and the records
agree.

Everything in it is public: the records and signatures are what any
resolver would serve. It carries no idempotency key, no timestamp of
arrival, and nothing from any hosted table. This is the durable source
for FACT14's bundle. The bundle's wire form is quf.7's and uses the
signed record of authority section 6; the store adds no format.

`head_operational` is what the head record lists. It is not a statement
that those keys may authenticate. In `conflict` and `superseded` it is
still filled and there is no authority.

Three things a consumer must not read into it:

- A stored head is the newest record this OP was shown. It is not
  proof that nothing newer exists.
- A valid signed record is not fresh because it is valid.
- A wallet's local genesis that was never ingested is not here, and the
  XID is `Unknown` to the lookup. Whether such an identity may log in
  is quf.7's gate; this store gives it nothing to log in with.

`status(pool, xid)` returns the head row alone: status, head sequence
and digest, handoff digest, fork sequence, evidence count, pin. It is
the checkpoint (`xid`, `seq`, `digest`) of authority section 6.
`conflicts(pool, xid)` returns the evidence records. All three answer
from the tables after a restart.

`authority_mode(pool, xid)` returns `Option<Mode>`.

**Limits the store adds.**

- No cap on evidence. Every valid rival is stored with its signatures,
  in arrival order, and `fork_seq` is the lowest sequence among them.
  A later rival at an earlier sequence lowers `fork_seq`. Two stores
  shown the same rivals agree on the evidence set and on `fork_seq`.
  A key that was ever in control can sign many large rivals; that cost
  is the accepted authority contract, not a local refusal.
- No cap on chain length. Section 12 and fork 2.

## 11. What cannot write a native record

The store's writing surface is `ingest_candidate`,
`ingest_pinned_run`, and `install_pin`. The first two store bytes only
on a verifier outcome that required control signatures. The third
stores a checkpoint and no record.

- No function takes a record without signatures.
- No function builds, signs, or completes a record. The crate has no
  native signing key to do it with (section 2.5).
- No function takes a session, a cookie, a passkey assertion, a token,
  or an account as its authority to write.

So a passkey, a session cookie, an OP token mint, and a managed
challenge cannot author a native record: none of them can produce a
control signature, and nothing else moves the head. `KeysStore`'s
managed paths (`create_managed`, the managed challenge, group approval)
work on `accounts` and `custody_records`, which a native XID cannot
have. This is release policy G10 for this node.

The four table names appear in SQL only inside `native_authority.rs`
and migrations `0014_native_authority.sql` and
`0015_native_authority_superseded_conflict.sql`. A test scans the
workspace Rust and SQL sources for them.

What the store cannot stop: a role with direct SQL access. The triggers
stop update and delete of records; they do not stop an insert by hand.
An inserted row that the verifier would not accept makes the next
ingest fail as `Corrupt`. A hand-edited head row can change what the
lookup answers until then. Database access is the operator's to guard,
as it is for the witness.

**After a restore.** A database restored from an older copy can hold a
head from before a revocation. The lookup then authorizes the revoked
key until the newer record is ingested again. Nothing in the store can
see this. The duty is the operator's, and quf.7's wallets publish their
history to the OP when they find it behind. quf.9 should carry it into
the operator notes.

## 12. Cost

An ingest replays the whole chain, verifying every signature, under the
row lock. That is linear in chain length for each ingest. For a chain
of tens of records it is milliseconds. A control-key holder can make
their own chain long, which slows only operations on their own XID.
The lookup does not replay. It still waits on the head lock while an
ingest for that XID is replaying.

This draft sets no chain cap, because a cap would stop a revocation at
the limit. quf.7 owns the rate at which one XID may append. The builder
measures replay at 1,000 records with ML-DSA-87 control and reports
the number.

## 13. Rust surface

In `identikey-keys`, module `native_authority`, no HTTP:

```rust
pub struct NativeAuthority { /* PgPool */ }

authority_mode(xid) -> Option<Mode>                    // Hosted | NativeV2
ingest_candidate(unsigned, sigs, classical_sound, key) -> Ingested
ingest_pinned_run(xid, run, classical_sound, key, limits) -> Ingested
install_pin(xid, seq, digest) -> PinOutcome
authority_for_update(tx, xid, now, classical_sound) -> Authority
authority_snapshot(xid, now, classical_sound) -> Authority
public_history(xid) -> Option<PublicHistory>
status(xid) -> Option<HeadStatus>
conflicts(xid) -> Vec<StoredRecord>
```

`Ingested` holds the outcome and the head after the call. The outcome
is an enum: `Accepted`, `Duplicate`, `Superseded`, `Conflict`,
`Retained`, `Unlinked`, `Rejected(String)` carrying the verifier's
reason unchanged, and `Refused(reason)` for the store's own
`authority-mode-hosted`. A verifier outcome string
the store does not know is `StoreError::Corrupt` and rolls back.

Hosted enrollment has no Rust entry point. The trigger does it.

`classical_sound` is an argument on every call that uses it. The store
keeps no default.

## 14. Forks not settled here

1. **A native identity with an `accounts` row.** This draft forbids it:
   the trigger treats every account insert and every `accounts.xid`
   change as a hosted enrollment.
   That is the strongest form of the collision rule and it makes "no
   managed key for a native XID" structural. If quf.8 finds it needs
   account-scoped rows for a native identity (profile fields, the
   `/account` page), that is a reviewed change to the trigger and to
   `custody_records`, not a workaround. The alternative, allowing an
   account row with a native enrollment and a check that it has no
   custody row, is weaker and was not chosen.
2. **Replay cost** (section 12). A constructor in the protocol that
   restores `NativeState` from accepted records without verifying
   signatures again would remove it, at the price of trusting the
   database for acceptance. Not requested yet.

## 15. Alternatives considered

- **Mode decided by `NOT EXISTS (SELECT FROM accounts ...)` at
  genesis.** Two transactions, one inserting an account and one a
  genesis, do not see each other. Rejected for the race.
- **Mode check in Rust in `KeysStore`.** Covers the paths that exist
  today and misses the next one. The trigger covers all of them.
- **Handoff bytes in the head row.** A second place for record bytes
  with its own immutability rule. One records table with a `kind` is
  simpler.
- **Replay on every lookup.** Exactly the verifier's answer with no
  stored summary, but signature verification on every login and
  refresh, under the lock. The two authority columns give the
  verifier's answer without it.
- **Operational entries in their own table.** A projection that has to
  be replaced on every head change, and so rows that are deleted. The
  record bytes are already the source.
- **`FOR SHARE` for the lookup.** Section 8.
- **Recording every attempt under an idempotency key.** Lets anyone
  fill a table with rejected candidates. Only state-changing calls
  store a key.
