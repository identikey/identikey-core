# native-authority-store

Delta, 2026-12-03. Draft, not reviewed. The verifier's rules are
`add-native-identity-authority`; this capability stores its state and
answers from it.

## ADDED Requirements

### Requirement: A XID has one authority mode

The store SHALL bind each XID to at most one authority mode, `hosted`
or `native-v2`, in one durable row, and SHALL never change or delete
that row. Every account SHALL be enrolled `hosted` in the transaction
that creates it, and in the transaction that changes `accounts.xid`
onto that XID. A XID SHALL be enrolled `native-v2` only in the
transaction that stores its first accepted record or installs its pin.

#### Scenario: A genesis does not migrate a hosted identity

- GIVEN a XID that has an account
- WHEN a valid version 2 genesis for that XID is ingested
- THEN it is refused, no native row exists for the XID, and the
  account is unchanged

#### Scenario: A hosted account cannot take a native XID

- GIVEN a XID enrolled `native-v2`
- WHEN an account is inserted for that XID by any path
- THEN the insert fails and no account, credential, or custody row
  exists for the XID

#### Scenario: Renaming an account onto a native XID fails

- GIVEN a hosted account and a different XID enrolled `native-v2`
- WHEN `accounts.xid` is updated to the native XID, with triggers
  enabled
- THEN the update fails, the account keeps its old XID, and no
  custody row can be inserted for the native XID

#### Scenario: A genesis and a signup at the same moment

- GIVEN a XID with no enrollment
- WHEN a valid genesis and an account insert for it run concurrently
- THEN exactly one commits, the XID has that one's mode, and the other
  left no row

#### Scenario: A rejected genesis reserves nothing

- GIVEN a XID with no enrollment
- WHEN a genesis with a failing signature is ingested
- THEN no enrollment exists for the XID

### Requirement: The store holds no native signing key

No table of this capability SHALL have a column for private key
material, and a XID enrolled `native-v2` SHALL have no managed key
blob.

#### Scenario: A native identity has no custody row

- GIVEN a XID enrolled `native-v2`
- WHEN a custody record with a managed key blob is inserted for it
- THEN the insert fails

### Requirement: Only the verifier's outcome writes a record

The store SHALL write a record, a handoff, or evidence only when the
verifier, rebuilt from the stored bytes for that XID, returns
`accepted`, `superseded`, `conflict`, or `retained` for the candidate.
It SHALL write the record and the head in one transaction, under a row
lock on the XID's head, and SHALL report the outcome only after that
transaction has committed. Any other outcome SHALL leave every row as
it was.

#### Scenario: An accepted successor

- GIVEN a native XID whose head is at sequence 2
- WHEN a valid successor at sequence 3 is ingested
- THEN the outcome is `accepted`, one chain row exists at sequence 3,
  and the head names it

#### Scenario: A repeat is success and writes nothing

- GIVEN a record already stored
- WHEN the same bytes are ingested again
- THEN the outcome is `duplicate` and no row is added or changed

#### Scenario: A failed commit publishes no head

- GIVEN a valid successor
- WHEN the transaction that stores it fails to commit
- THEN the call returns an error, the head is as before, and the
  record is not in the public history

#### Scenario: A record whose parent is missing

- GIVEN a native XID whose head is at sequence 2
- WHEN a valid record at sequence 4 is ingested
- THEN the outcome is `unlinked` and nothing is stored

### Requirement: State survives a restart

The store SHALL answer status, head, handoff, evidence, fork sequence,
pin, and authority from its tables alone. A new process over the same
database SHALL give the same answers and SHALL accept the same next
record.

#### Scenario: Restart between two records

- GIVEN a chain of three records ingested by one process
- WHEN a second process over the same database ingests a valid fourth
- THEN the outcome is `accepted`

#### Scenario: The register disagrees with the verifier

- GIVEN a stored row the verifier does not accept on replay
- WHEN any candidate for that XID is ingested
- THEN the call fails as corrupt and nothing is written

### Requirement: Two valid records at one sequence are a conflict

When two different valid records for one sequence of one XID are
ingested, in either order or concurrently, the store SHALL hold one as
the chain record and the other as evidence, SHALL set the status to
`conflict`, and SHALL name no authority for that XID from then on.
Every later valid rival SHALL be stored with its signatures. `fork_seq`
SHALL be the lowest sequence among the stored rivals.

#### Scenario: Siblings arrive together

- GIVEN a native XID whose head is at sequence 2
- WHEN two different valid successors at sequence 3 are ingested
  concurrently
- THEN one chain row and one evidence row exist at sequence 3, the
  status is `conflict`, and the lookup names no authority

#### Scenario: An earlier rival after many later ones

- GIVEN 32 evidence rows at a late sequence
- WHEN a valid rival at an earlier sequence is ingested
- THEN it is stored with its signatures, `fork_seq` is that earlier
  sequence, and a restarted `public_history` still contains it

#### Scenario: A conflict does not end

- GIVEN a XID in `conflict`
- WHEN a valid successor of its head is ingested, before or after a
  restart
- THEN it is rejected as `frozen` and the status is `conflict`

### Requirement: A pinned run is stored whole or not at all

For a XID with a pending pin the store SHALL store nothing from an
ordinary ingest, and SHALL store a pinned run only when the verifier
accepts every record of it and its last digest equals the pin. A store
that holds any record for a XID SHALL NOT take a pin for it.

#### Scenario: The run ends on the wrong digest

- GIVEN a XID with a pin at sequence 3
- WHEN a run of three valid records whose last digest is not the pin is
  ingested
- THEN no record row exists, the head is at zero, and there is no
  authority

#### Scenario: A bad signature in the middle

- GIVEN a XID with a pin at sequence 3
- WHEN a run whose second record has a failing signature is ingested
- THEN no record row exists

#### Scenario: A pin for a XID with history

- GIVEN a XID with a stored genesis
- WHEN a pin is installed for it
- THEN the pin is refused and the stored state is unchanged

### Requirement: Authority is read under the lock an ingest takes

The store SHALL offer an authority lookup that runs inside the caller's
transaction and takes a row lock that conflicts with every ingest for
that XID and is queued in the same order as one. It SHALL name an
authority only for a `native-v2` XID whose status is `active` and whose
head the verifier named as its authority under the caller's
`classical_sound`. An operational key SHALL be permitted only when the
head lists exactly that algorithm and key, with the privilege asked
for, and the caller's time is inside the entry's window.

#### Scenario: Revocation commits first

- GIVEN a head listing operational key K with `auth`
- WHEN a successor that omits K is ingested and commits, and then a
  lookup runs
- THEN the lookup does not permit K

#### Scenario: A lookup holds the lock when the revocation arrives

- GIVEN a transaction that has looked up the XID and not committed
- WHEN a successor that omits K is ingested
- THEN the ingest waits, is accepted after the transaction ends, and
  the next lookup does not permit K

#### Scenario: A control key is not an operational key

- GIVEN an active head
- WHEN the lookup is asked whether the head's control key may
  authenticate
- THEN it is not permitted

#### Scenario: Outside the window

- GIVEN an entry with `not_after` equal to T
- WHEN the lookup is asked at time T
- THEN the key is not permitted

#### Scenario: Unknown and hosted XIDs

- GIVEN a XID with no enrollment, and a XID enrolled `hosted`
- WHEN the lookup runs for each
- THEN neither names an authority

### Requirement: Policy is an argument and never deletes history

`classical_sound` SHALL be supplied by the caller on each call and
SHALL NOT be stored. No value of it SHALL cause the store to delete or
alter a stored record.

#### Scenario: The policy turns false and back

- GIVEN a chain with no post-quantum control key, ingested under
  `classical_sound` true
- WHEN the lookup runs with `classical_sound` false
- THEN it names no authority and every record is still stored
- AND WHEN it runs again with `classical_sound` true
- THEN it names the head

### Requirement: An idempotency key is bound to its bytes

When an ingest that changes state carries an idempotency key, the store
SHALL record the key with a digest of the request and the outcome, in
the same transaction. A later ingest with that key and the same bytes
SHALL return the recorded outcome and write nothing. One with that key
and other bytes SHALL be an error and SHALL leave the head unchanged.
An ingest that changes no state SHALL record no key.

#### Scenario: A transport retry

- GIVEN a successor accepted under key K
- WHEN the same bytes are ingested again under K
- THEN the outcome is `accepted` and no row is added

#### Scenario: The key is reused for other bytes

- GIVEN a successor accepted under key K
- WHEN a different valid record is ingested under K
- THEN the call is an error, nothing is stored, and the head is
  unchanged

### Requirement: Public history is the stored bytes

The store SHALL return, for a native XID, its status, head sequence and
digest, and the exact unsigned bytes and signatures of every chain
record in order, of the handoff, and of the evidence. The value SHALL
contain nothing secret and nothing from a hosted table.

#### Scenario: A second verifier agrees

- GIVEN the public history of a native XID
- WHEN its records are given to a new verifier
- THEN that verifier's summary equals the store's status

### Requirement: Nothing but a control-signed record moves the head

The store SHALL have no operation that stores or builds a native record
on the authority of a passkey, a session, a token, an account, or a
managed key.

#### Scenario: The store's writing surface

- GIVEN the public functions of the store
- WHEN each one that can write is examined
- THEN each takes candidate bytes with signatures and stores on the
  verifier's outcome, or installs a checkpoint and stores no record
