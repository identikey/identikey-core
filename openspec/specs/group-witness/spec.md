# group-witness

Living truth for the witness role of identikey-protocol
`docs/standards/identikey-group-service-v1.md` section 6, hosted by
identikey-core at `/group-witness` behind `IDENTIKEY_GROUP_WITNESS`.
Folded from `add-group-witness` (2026-12-02). ADR-014 records the
decision.

Fixture for every scenario below, unless it says otherwise. The witness
is mounted, holds one key K, and K is not in recovery. It serves group
G because it settled G's founding entry, which names K as witness key
and X as exit key, with three owners and every rule `2 of owner`. An
"approved entry" is valid, has the witness's tip as its parent, carries
its proposer's signature and one key per signature in wire order, and
meets its rule. The witness's clock is earlier than the entry's `exp`.
"The operator ends recovery" means
`identikey-server group-witness end-recovery --register-complete --sole-signer`.
A rival that a scenario says is answered `rival` is built so that it
counts: the key that settled it, its approvers, and its proposer are
still in office and members at the end of the witness's chain.
A scenario whose name is in code form is the conformance case of that
name in profile section 11.

### Requirement: Witness mount and service description

identikey-core SHALL serve the witness role of identikey-protocol
`docs/standards/identikey-group-service-v1.md` ("the profile") at the
base path `/group-witness` on the server's origin, so that its base URL
`W` is the origin followed by `/group-witness`. It SHALL serve it only
when the environment variable `IDENTIKEY_GROUP_WITNESS` is exactly `1`.
Boot SHALL fail when the variable is set to any other value. When it is
unset, every path under `/group-witness` SHALL answer 404, no witness
table SHALL be read or written, and no witness key SHALL be loaded or
created. The witness routes SHALL be those of profile section 4 and no
others, and the registrar role SHALL NOT be served under this base
path.

`GET W/service` SHALL return the `Service` map of profile 2.3 with
`profile` `identikey-group-service-v1`, `roles` `["witness"]`, and
`keys` holding the witness key.

A deployment that mounts the witness SHALL state that it is the
ordering authority of the groups whose state names its key, a single
operator trusted for order, its clock, and what is current (group
standard §9.1), and for nothing else.

#### Scenario: Witness off by default
- GIVEN the server started without `IDENTIKEY_GROUP_WITNESS`
- WHEN a client sends `GET /group-witness/service`
- THEN the answer is 404, no witness table is touched, and no key file is created

#### Scenario: Flag with another value
- GIVEN `IDENTIKEY_GROUP_WITNESS=true`
- WHEN the server boots
- THEN boot fails before it binds a port

#### Scenario: Service map
- WHEN a client sends `GET /group-witness/service`
- THEN the body is a CBOR `Service` map with `roles` `["witness"]` and `keys` `[K]`, marked `Cache-Control: no-store`

### Requirement: Witness wire conventions

The witness SHALL follow profile 2.1, 2.2, and section 7.

- Every request body it reads and every response body it writes,
  errors included, SHALL be one item of deterministic CBOR, with
  response media type `application/cbor` and `Cache-Control: no-store`.
- A request body over 131,072 bytes SHALL be refused `limit` (429) at
  gate G0. It SHALL NOT be decoded and SHALL NOT be inspected.
- A request map is closed. A body that is not deterministic CBOR, is
  not the shape the route takes, or carries a key the profile does not
  name SHALL be refused `malformed` (400). The body of the head route
  is a map with no key but `nonce`, whose value is a byte string of 32
  bytes.
- A path value SHALL decode to exactly the 32 bytes (base58) or the
  integer (decimal digits, no leading zero except `0`) it stands for,
  or the request SHALL be refused `malformed`. A path or method under
  the base path that the profile does not name SHALL be refused
  `malformed`.
- The outer container and the keys inside it are separate, as on the
  registrar: each element of `keys` in a `Proposal` or a `Settled`
  SHALL stay raw CBOR until the route's check (G10), where an element
  that is not a `Key` is a fault of the entry.
- An error SHALL carry the status the profile fixes for its name and
  the fields the profile's table lists for it.

#### Scenario: Path forms
- WHEN a client sends `GET W/groups/{xid}/entries/01`, and a request whose `{xid}` is base58 of 31 bytes
- THEN each is refused `malformed`

#### Scenario: Head request is closed
- WHEN a client sends `POST W/groups/{G}/head` with `{ "nonce": h'…32 bytes…', "x": 1 }`, with a nonce of 31 bytes, and with a body that is a CBOR array
- THEN each is refused `malformed` and no head is signed

#### Scenario: Body over the limit
- WHEN a client sends a body of 131,073 bytes to the settle route and to the delivery route
- THEN each is refused `limit`, and the witness's recovery state is as it was

#### Scenario: Unknown path under the base
- WHEN a client sends `GET W/groups/{G}` and `DELETE W/groups/{G}/entries/0`
- THEN each is refused `malformed` with a CBOR `Error` map

### Requirement: Witness key and enrolment

The witness SHALL hold one Ed25519 key per deployment. Its seed SHALL
come from `IDENTIKEY_GROUP_WITNESS_KEY` (64 hex digits) or, without
that variable, from the file `group-witness.key` under
`IDENTIKEY_DATA_DIR`, which the server SHALL create with mode 0600 when
it does not exist. A value that is not 64 hex digits SHALL fail boot.
The seed SHALL NOT be logged or returned by any route or command.

The register SHALL record every key it has been run with. At boot with
the flag on:

- a key this boot created SHALL be recorded as not in recovery, and its
  record SHALL be committed before the key file is written;
- a key that was loaded and that the register already records SHALL
  keep its recovery state;
- a key that was loaded and that the register does not record SHALL be
  recorded as in recovery (profile 6.10, a store started empty);
- boot SHALL fail when the register holds a row that the witness's own
  key settled and that key is not the configured key.

The operator subcommands SHALL load the key the same way and SHALL NOT
create one.

#### Scenario: First boot creates the key
- GIVEN an empty register, no `IDENTIKEY_GROUP_WITNESS_KEY`, and no key file
- WHEN the server boots with the flag on
- THEN `group-witness.key` exists with mode 0600, the key is recorded as not in recovery, and a founding entry that names it is settled

#### Scenario: A key the register does not know starts in recovery
- GIVEN an empty register and a key supplied by `IDENTIKEY_GROUP_WITNESS_KEY`
- WHEN the server boots with the flag on, and is asked to settle a founding entry that names that key
- THEN the key is recorded as in recovery with cause `unknown-key`, and the answer is `witness-recovering`

#### Scenario: A known key keeps its state across a restart
- GIVEN a witness that has settled entries, restarted with the same key and register
- WHEN it is asked to settle the next approved entry
- THEN it is settled, and the key was not put into recovery by the restart

#### Scenario: Another key under an existing register
- GIVEN a register with a row that key K settled
- WHEN the server boots with the flag on and another key configured
- THEN boot fails

### Requirement: The register

The witness SHALL keep, in its own tables and in no table of the
registrar, one register for each group it serves (profile 6.2): one row
for a sequence, holding the sequence, the entry hash, the parent's
entry hash, the receipt's time, the key that settled the entry and
whether it is the witness's own, the signed entry, and its keys. A row
for another key's settlement SHALL hold that receipt. A row for the
witness's own key SHALL hold no receipt: the witness SHALL sign the
receipt from the row each time one is returned, and the bytes SHALL be
the same each time.

The store itself SHALL guarantee, whatever a request handler does:

- at most one row exists for a sequence of a group (a uniqueness
  constraint on the group and the sequence, in addition to any lock);
- a row after sequence 0 exists only with the row before it, whose
  entry hash is its parent, so the rows of a group are its chain from
  sequence 0 with no gap and the tip is the row at the highest
  sequence. A row past sequence 0 with no predecessor named (a null
  in its predecessor columns) SHALL be refused like one that names a
  missing predecessor;
- a row is never changed and never removed, and a served group is
  never removed.

The row, the tip, and the state at the tip SHALL change in one durable
write or not at all (rule 2). The witness SHALL derive the tip and the
state at the tip from the rows, and SHALL write the group's stored
record (group standard §14) in the same transaction as the row: its
tip moves to the new row when the record holds no finding and stays
when it holds one. Each such transaction SHALL commit with
`synchronous_commit` on. The witness SHALL refuse to mount on a
database whose `fsync` or `full_page_writes` setting is off, and the
`admit`, `start-recovery`, and `end-recovery` commands SHALL refuse to
run against one and SHALL change nothing. A deployment SHALL state
that the storage under the database must honour a flush and that a
restore or a failover that can lose a commit is a recovery (profile
6.10); neither is something the software can check. No signature for a new
settlement decision SHALL be made before the row's transaction has
committed.

Requests for one group that settle, deliver, ask for a head, or admit
SHALL be handled one at a time (profile 6.1), across every process
that shares the database.

#### Scenario: Two rows at one sequence are refused by the store
- GIVEN a row for G at sequence 1
- WHEN a second row for G at sequence 1 with another entry hash is inserted directly into the table
- THEN the insert fails, with no witness code involved

#### Scenario: A row cannot be changed or removed
- WHEN an `UPDATE` of a row's `time` and a `DELETE` of a row are run directly against the table
- THEN each fails and the row is as it was

#### Scenario: A row with no row before it is refused by the store
- GIVEN G has rows at 0 and 1
- WHEN a row for G at sequence 3 is inserted directly into the table, once naming sequence 2 as its predecessor and once with a null predecessor sequence and a 32-byte parent
- THEN each insert fails

#### Scenario: Unsafe database settings
- GIVEN a database that reports `fsync` as `off`, and one that reports `full_page_writes` as `off`
- WHEN the witness is mounted on each, and `start-recovery`, `end-recovery` with both statements, and `admit` are run against each
- THEN mounting fails, each command exits non-zero, and no witness table is changed

#### Scenario: `settle-row-is-one-write`
- GIVEN an approved entry, and the witness stopped, in turn, just before its write, after the row is inserted and before the commit, and after the commit and before the receipt is signed
- WHEN the witness is restarted after each stop
- THEN either no row exists at that sequence and the tip is the parent, or the row exists and the tip, the state at the tip, and the record's tip are all at it

#### Scenario: `witness-no-partial-chain`
- GIVEN a group H the witness does not serve, whose founding entry it did not settle and its operator did not admit
- WHEN any sequence of requests is sent to the settle route with entries after the founding one, the head route, the delivery route with H's settled entries in order from the founding one, and the read route
- THEN the witness holds no group and no row for H afterwards

### Requirement: Settling an entry

`POST W/groups/{xid}/settle` SHALL take the gates of profile 6.4 in the
order of profile 6.5, and SHALL answer 200 with a `Settled` whose `by`
is `witness`.

1. G1: the body is a `Proposal` or `malformed`; its entry decodes
   (§14 step 1) or `entry-rejected` with the verifier's reason.
2. G3: the witness serves the group, or the entry is a founding entry,
   or `unknown-group`.
3. G4: a founding entry is at sequence 0; otherwise the parent is a row
   of the group, or `parent-unknown` with the witness's tip.
4. G5: a row with this entry hash that the witness's own key settled
   answers with that row's `Settled`, under a finding and during
   recovery too; one that another key settled is refused
   `sequence-settled` with the row's sequence and entry hash.
5. G6: when the key that would sign (the witness key of the state at
   the tip, or the one a founding entry names) is the witness's key and
   it is in recovery, `witness-recovering`. The key a founding entry
   names is read from its body at `policy`, then `witness`, then `key`
   (group standard, `Policy`), without checking the rest of the body;
   a body that has no `Key` there names none.
6. G7: a finding in the group's record refuses with `group-conflict` or
   `group-unsupported` and the governing sequence (§14.1: the lower
   sequence governs, and at one sequence the unsupported one).
7. G8: the parent is the tip, or `sequence-settled` with the sequence
   after the parent and the entry hash of the row there.
8. G9: that key is the witness's key, or `not-witness`. For a founding
   entry, when the witness already serves its limit of groups (1,024),
   `unauthorized`.
9. G10: an entry the witness cannot read (§15) is `unreadable`,
   decided before anything else at this step. Then the check against
   the state at the tip: an open entry is `not-approved` with its
   reason, and any other failure is `entry-rejected` with its reason.
10. G11: the witness reads its clock once. An entry whose `exp` is
    earlier is `expired`. This reading is the row's time.
11. G12: in one transaction that still holds the group's turn, the
    witness confirms under the key's lock that the key is not in
    recovery (`witness-recovering` otherwise), writes the row with its
    own key, the time of step 10, and the entry and keys as presented,
    and for a founding entry begins to serve the group. A request that
    finds another row at its sequence starts again at step 4.
12. The answer is the row's `Settled`, signed from the row after the
    commit.

The witness SHALL NOT prefer one approved entry to another (rule 6),
and SHALL make no signature on any refusal.

#### Scenario: `settle-approved`
- GIVEN an approved entry at the tip
- WHEN it is sent to the settle route
- THEN the answer is 200 with a `Settled` that is a settlement record under K (group standard §9), and the tip is that entry

#### Scenario: `settle-twice`
- GIVEN an entry the witness has settled
- WHEN the same request is sent again, after the clock has moved
- THEN the answer has the same time and the same receipt bytes, and no second row exists

#### Scenario: `settle-second-entry`
- GIVEN the witness has settled entry E at sequence 1
- WHEN another approved entry whose parent is the founding entry is sent to the settle route
- THEN it is refused `sequence-settled` with `seq` 1 and E's entry hash, and the witness made no signature

#### Scenario: `settle-race`
- GIVEN two different approved entries with the same parent
- WHEN both are sent to the settle route at once, through two witness instances over one database, repeated for many fresh sequences
- THEN each time exactly one gets a `Settled`, the other gets `sequence-settled` naming the first, and one row exists at the sequence

#### Scenario: `settle-row-before-receipt`
- GIVEN the witness was stopped after the row for entry E was committed and before it answered
- WHEN it is restarted and E is sent again, and then another approved entry at that sequence
- THEN E is answered with a `Settled` whose time is the row's, and the other is refused `sequence-settled`

#### Scenario: `settle-resume-by-read`
- GIVEN the witness was stopped the same way and restarted
- WHEN, with no further request to settle, a client reads that sequence by the read route
- THEN the answer is the `Settled` of the row, and its receipt is a settlement record

#### Scenario: `settle-resume-by-head`
- GIVEN the witness was stopped the same way and restarted
- WHEN a client asks for a head, and reads the sequence the head names
- THEN the head is over the row's entry, and the read route returns that entry

#### Scenario: `settle-then-finding`
- GIVEN the row for entry E at sequence 1 was committed and the witness stopped before any answer, and after a restart a witness-only replacement at sequence 1, approved by two owners and carrying an exit receipt under X, is delivered
- WHEN E's sequence is read, E is sent to the settle route again, and an approved entry whose parent is E is sent to the settle route
- THEN the delivery answered `rival` and the record holds a conflict at 1; the read and the repeated request return the row's `Settled`; the next entry is refused `group-conflict` with `seq` 1

#### Scenario: `settle-open`
- GIVEN an entry at the tip signed by its proposer alone, where the rule needs two owners
- WHEN it is sent to the settle route
- THEN it is refused `not-approved` with reason `rule-not-met`, and no row is written

#### Scenario: `settle-expired`
- GIVEN an approved entry whose `exp` is earlier than the witness's clock
- WHEN it is sent to the settle route
- THEN it is refused `expired`, and no row is written

#### Scenario: `settle-time-is-clock`
- GIVEN the witness's clock reads T
- WHEN an approved entry is settled
- THEN the receipt's time is T, and the `Proposal` shape has no field by which a caller could give another

#### Scenario: `settle-clock-once`
- GIVEN an approved entry with `exp` T, a clock that reads T at the expiry gate, and that is moved past T before the write
- WHEN the entry is settled
- THEN the row's time is T, the clock was read once, and the receipt is a settlement record

#### Scenario: `settle-parent-unknown`
- GIVEN the witness's tip is at sequence 1, an approved entry E2 at sequence 2 with a receipt under K that the register has no row for, and an approved entry E3 whose parent is E2
- WHEN E3 is sent to the settle route, then E2 is delivered, then the operator ends recovery, then E3 is sent again
- THEN the first answer is `parent-unknown` with the tip at 1, the delivery is 201 `chain` and starts recovery (the missing entry's receipt is under K, the only key that could have settled it and left K in office), and the last answer is a `Settled` at sequence 3

#### Scenario: `settle-unreadable`
- GIVEN an entry at the tip of a kind the witness does not implement, signed by two owners
- WHEN it is sent to the settle route
- THEN it is refused `unreadable`, and no row is written

#### Scenario: `settle-founding`
- GIVEN a founding entry that names K as its witness key, and another that names a key the witness does not hold
- WHEN each is sent to the settle route under its own XID
- THEN the first is settled at sequence 0 and the witness serves its group; the second is refused `not-witness` and nothing is stored for its XID

#### Scenario: `settle-after-replacement`
- GIVEN the witness settled, at sequence 1, a policy entry that names another witness key
- WHEN an approved entry whose parent is that entry is sent to the settle route, and then an approved entry whose parent is the founding entry
- THEN the first is refused `not-witness` and the second `sequence-settled` with `seq` 1

#### Scenario: `settle-after-exit-delivered`
- GIVEN a witness-only replacement at sequence 1, settled with an exit receipt under X, was delivered and answered `chain`
- WHEN another approved entry whose parent is the founding entry is sent to the settle route
- THEN it is refused `sequence-settled` with `seq` 1 and the replacement's entry hash

#### Scenario: `settle-under-finding`
- GIVEN the witness settled an entry at sequence 1, and a witness-only replacement at sequence 1 with an exit receipt under X was delivered and answered `rival`
- WHEN an approved entry at the tip is sent to the settle route, and a head is asked for
- THEN each is refused `group-conflict` with `seq` 1

#### Scenario: Founding entry with no key at its place
- GIVEN a founding entry whose body has K directly under `policy.witness` and not under `policy.witness.key`, and one whose `policy` has no `witness`
- WHEN each is sent to the settle route, with K in recovery and with K not in recovery
- THEN each is refused `not-witness` both times, and nothing is stored

#### Scenario: `settle-parent-unknown`, a successor admitted behind
- GIVEN a witness holding K, and this chain, every entry of it settled by W1: at 0, owners A, B, and C found a group with every rule `2 of owner`, witness W1, and exit key X; at 1, A delegates a grant, signed by A and B; at 2, E2, A proposes a policy entry that replaces W1 with K, keeps the grant, and changes nothing else, signed by A and B. The operator admitted the group with the entries at 0 and 1, no head, and the tip at 1. E3 is a delegation of a second grant whose parent is E2, proposed by A and signed by A and B
- WHEN E3 is sent to the settle route, then E2 is delivered with W1's receipt, then E3 is sent again
- THEN the first answer is `parent-unknown` with the tip at 1; the delivery is 201 `chain`, an imported row under W1, and K is not in recovery; and the last answer is a `Settled` at sequence 3 under K, with no operator's act

#### Scenario: Founding limit
- GIVEN a witness built with a limit of 2 groups that serves 2
- WHEN a founding entry that names K is sent to the settle route
- THEN it is refused `unauthorized`, nothing is stored for its XID, and a request to settle in a served group is answered as before

#### Scenario: Earlier gates win over unreadable
- GIVEN an unreadable entry whose parent is not in the witness's chain
- WHEN it is sent to the settle route
- THEN it is refused `parent-unknown`, not `unreadable`

### Requirement: Signing a head

`POST W/groups/{xid}/head` SHALL take, in order: G1 (the body is
`{ ? "nonce": bstr }` with a 32-byte nonce, or `malformed`); G3
(`unknown-group`); G6 (`witness-recovering` when the witness key of the
state at the tip is the witness's key and it is in recovery); G7
(`group-conflict`, `group-unsupported`); G9 (`not-witness`). It SHALL
then sign the head of group standard §10 over the witness's tip, with
its clock at signing and the nonce given, or 32 zero bytes when none
is given, and answer 200 with the head map of §13. It SHALL store
nothing.

The head SHALL be signed only while the request holds the group's turn
and, under the key's lock, the key is still not in recovery. A recovery
committed for the key in any group before that point SHALL be seen, and
the answer is then `witness-recovering` with no head signed. The
witness SHALL never sign a head over an entry other than its tip.

#### Scenario: `head-tip`
- GIVEN the witness's tip is at sequence 2
- WHEN a head is asked for with a nonce
- THEN the head names sequence 2 and the tip's entry hash, carries the nonce, and verifies under K as §10 says

#### Scenario: `head-no-nonce`
- WHEN a head is asked for with the body `{}`
- THEN the head's nonce is 32 zero bytes

#### Scenario: `head-never-earlier`
- GIVEN a group that has taken settlements, deliveries that extended its chain, a delivered rival that was ignored, and refused requests
- WHEN a head is asked for after each of them
- THEN each head that is returned names the row at the highest sequence at that moment

#### Scenario: `head-after-replacement`
- GIVEN the state at the witness's tip names a witness key it does not hold
- WHEN a head is asked for
- THEN it is refused `not-witness`

#### Scenario: `head-recovery-race`
- GIVEN the witness serves groups A and B under K, and a head request in B has passed G9 and not yet signed
- WHEN K enters recovery through a delivery in A, and the head request goes on
- THEN it answers `witness-recovering`, and the witness signed no head

### Requirement: Deliveries

`POST W/groups/{xid}/entries` SHALL take the gates in the order of
profile 6.7 and answer with a `Placed` whose `tip` is the witness's tip
after the request. It SHALL read no clock, take no gate of G6 to G9 or
G11, and sign nothing for a new decision.

1. G1, the container: the path decodes and the body is a `Settled` by
   the closed shape of §13, or `malformed`. A request refused here
   SHALL NOT be inspected.
2. G2: receipt inspection (the next requirement).
3. G1, the entry: `op` decodes (§14 step 1), or `entry-rejected`.
4. G3: the witness serves the group, or `unknown-group`, and nothing
   is stored for the group.
5. G4: a founding entry is the chain's first entry, or
   `entry-rejected` with `xid-mismatch`; any other entry's parent is a
   row, or `parent-unknown` with the tip.
6. G5: an entry that has a row answers 200 `known`. The row is not
   changed.
7. G10: the check against the state at the parent, with the errors of
   profile 5.8 step 4 (`entry-rejected`, `not-settled`).
8. G12: a settled entry whose parent is the tip is written as an
   imported row with the key that settled it; 201 `chain`. Under a
   finding the row is still written and the record's tip stays.
9. G12: anything else is a rival and SHALL be judged by
   `identikey_group::verify` on a bundle built on the witness's chain
   with the delivered entry as its rival, against the witness's record.
   A rival that shows nothing is 200 `ignored`. A rival that shows a
   finding is `rival`: 201 when the merged record differs from the
   stored one, which is then written, and 200 when it does not. The
   witness SHALL NOT re-implement the second check, the conflict rule,
   or the merge.

A delivery SHALL be taken during recovery and under a finding.

#### Scenario: `entries-statuses`
- GIVEN an exit-settled witness-only replacement E2 that extends the tip at sequence 1, and R1, another witness-only replacement whose parent is the founding entry, approved by two owners with an exit receipt under X
- WHEN E2 is delivered twice, then R1 twice
- THEN the answers are 201 `chain`, 200 `known`, 201 `rival`, and 200 `rival`, and each `tip` is sequence 1 with E2's entry hash

#### Scenario: `entries-other-key-receipt`
- GIVEN a witness-only replacement that extends the tip, with an exit receipt under X
- WHEN it is delivered
- THEN the answer is 201 `chain`, the row holds that receipt and X as the key that settled it, and K is not in recovery

#### Scenario: `entries-own-receipt-unknown`
- GIVEN an approved entry E that extends G's tip, with a receipt under K that the register has no row for, and a second group G2 the witness serves under K
- WHEN E is delivered, then another approved entry at E's sequence is sent to the settle route, then settle and head are asked in G2
- THEN the delivery is 201 `chain` and the row records K with the receipt's time; every request after it answers `witness-recovering`; and once the operator ends recovery the other entry at E's sequence is refused `sequence-settled`

#### Scenario: `entries-lower-finding`
- GIVEN a chain to sequence 4 and a stored conflict at 4 from a delivered rival with an exit receipt
- WHEN a witness-only replacement beside the entry at sequence 2, approved by two owners with an exit receipt under X, is delivered
- THEN the answer is 201 `rival` and the record's conflict is at 2

#### Scenario: `entries-unreadable`
- GIVEN an unreadable entry whose parent is the tip, signed by two owners, with a receipt under K, which passes the four checks of §15
- WHEN it is delivered, and then settle and head are asked, before and after the operator ends recovery
- THEN the answer is 201 `rival`, no row is written, the tip does not move, and the record holds the unsupported sequence; K is in recovery; settle and head answer `witness-recovering` before the operator's act and `group-unsupported` after it

#### Scenario: `entries-rival-retired`
- GIVEN a chain in which sequence 2 replaced the exit key, and a witness-only replacement beside the entry at sequence 1 with an exit receipt under the old exit key
- WHEN it is delivered, and then an approved entry at the tip is sent to the settle route
- THEN the delivery answers 200 `ignored`, the record holds no finding, and the entry is settled

#### Scenario: `finding-with-own-receipt`
- GIVEN the witness settled an entry at sequence 1, and another approved entry at sequence 1 carries a receipt under K
- WHEN that entry is delivered, and then settle and head are asked, before and after the operator ends recovery
- THEN the delivery answers 201 `rival`, the record holds a conflict at 1, and K is in recovery; settle and head answer `witness-recovering` before the operator's act and `group-conflict` after it

#### Scenario: `witness-not-serving`
- GIVEN a group H the witness does not serve
- WHEN a client sends an entry after H's founding entry to the settle route, a head request, a settled entry of H to the delivery route, and a read of sequence 0
- THEN each is refused `unknown-group`, and the witness holds no group and no row for H

#### Scenario: Delivered founding entry of another group
- GIVEN a settled founding entry whose XID is not G
- WHEN it is delivered under G
- THEN it is refused `entry-rejected` with reason `xid-mismatch`

### Requirement: Receipt inspection

The witness SHALL inspect the receipt of every `Settled` it is shown in
a well-formed container (rule 11): a delivered body that passed step 1
of the delivery route, and every `Settled` in `entries` and `rival` of
a bundle at admission that passed step 1 of §14.1. It SHALL inspect
before it asks whether it serves the group. It SHALL read no receipt
out of a container that is not well-formed, and out of a body over the
size limit.

- Entry bytes can be read from `op` when `op` is one item of
  deterministic CBOR that is tag 200 around an array whose first
  element is tag 200 around tag 201 around a map. They are the bytes
  `D8 C8 D8 C9` followed by the encoding of that map, and the entry
  hash is theirs (group standard §4.2). An `op` that gives none is not
  tested.
- The sequences tested are each of these that exists: 0 for a founding
  entry (kind `group.found` with empty `parent-hashes`); the unsigned
  integer under the text key `seq` of its body, read as §14 step 2
  reads it, for an entry the verifier reads; and the sequence after
  its parent, when the parent is a row of the group in the path. An
  entry that is unreadable by group standard §15
  (`identikey_group::why_unreadable`) has no body the witness
  interprets: a `seq` in it is not tested, so such an entry whose
  parent is not a row has no sequence and its receipt is not tested.
  That is about entries after the founding one: sequence 0 for a
  founding entry does not depend on its body.
- For each sequence the witness SHALL test the receipt under its key
  against the transcript of §9 and that of §9.4, whatever `by` says,
  over the XID in the path, the sequence, the entry hash, and the
  receipt's time.
- A receipt that verifies is explained when the label is that of §9
  and the register has a row for that group at that sequence with that
  entry hash, the witness's key as the key that settled it, and that
  time. A receipt that verifies and is not explained SHALL put the key
  into recovery. On a delivery that is a transaction of its own, which
  commits before the request goes on, so that recovery stands whatever
  the request then answers. At admission it is the admission's one
  transaction, which commits the recovery with the rows, or the
  recovery alone when the group is not admitted.
- A receipt that does not verify under the witness's key SHALL change
  nothing.

#### Scenario: `own-receipt-unserved-group`
- GIVEN a founding entry of a group H the witness does not serve, with a receipt under K
- WHEN it is delivered under H
- THEN the answer is `unknown-group`, nothing is stored for H, and K is in recovery

#### Scenario: `own-receipt-wrong-label`
- GIVEN an approved entry that extends the tip and that the register has no row for, with a receipt signed by K over the transcript of §9, in a `Settled` whose `by` is `exit`
- WHEN it is delivered
- THEN it is refused `not-settled` with the verifier's pending cause, no row is written, and K is in recovery

#### Scenario: `own-receipt-parent-unknown`
- GIVEN a readable entry whose parent the witness lacks, with a receipt under K at the sequence its body names
- WHEN it is delivered
- THEN it is refused `parent-unknown` with the tip, and K is in recovery

#### Scenario: `own-receipt-on-known-entry`
- GIVEN the register holds a witness-only replacement E as settled by X, and a second group G2 the witness serves under K
- WHEN E is delivered with a valid receipt under K, and then settle and head are asked in G2
- THEN the delivery answers 200 `known`, the row for E still records X with its exit receipt, K is in recovery, and the requests in G2 answer `witness-recovering`

#### Scenario: `own-receipt-other-time`
- GIVEN an entry the witness settled at time T
- WHEN it is delivered with a receipt under K at another time
- THEN the answer is 200 `known`, the read route still returns time T, and K is in recovery

#### Scenario: `own-receipt-malformed-container`
- GIVEN an entry and a receipt under K that the register does not explain
- WHEN it is delivered in a `Settled` with one more outer key, in a `Settled` whose `keys` is an empty array, and in a body that is not deterministic CBOR
- THEN each is refused `malformed`, no row is written, K is not in recovery, and a request to settle and a head request under K answer as before

#### Scenario: `own-receipt-well-formed`
- GIVEN the same `op` and receipt in a well-formed `Settled`, and a second `Settled` whose `op` fails step 1 of §14 while its entry bytes can be read, with a receipt under K over its entry hash at the sequence its body names
- WHEN each is delivered to a witness not in recovery
- THEN K is in recovery after the first whatever its answer, and the second is refused `entry-rejected` with K in recovery

#### Scenario: `own-receipt-forged-well-formed`
- GIVEN a well-formed `Settled` with `by` `witness` whose receipt verifies under no key the witness holds
- WHEN it is delivered
- THEN K is not in recovery

#### Scenario: `own-receipt-claimed`
- GIVEN a receipt that does not verify under K
- WHEN it is delivered with `by` `witness` on an entry of the chain, and on a new approved entry at the tip
- THEN the first answers `known` and the second `not-settled`, and K is not in recovery

#### Scenario: Unreadable entry with a tempting sequence
- GIVEN an entry of a kind the witness does not implement, whose parent is not in the witness's chain and whose body is a map with `seq` 7, with a receipt signed by K over the transcript of §9 at sequence 7
- WHEN it is delivered
- THEN it is refused `parent-unknown`, and K is not in recovery

#### Scenario: `own-receipt-on-refused-entry`
- GIVEN an entry whose parent is in the chain and that fails its check because it is signed only by a key that is no member's, with a receipt under K
- WHEN it is delivered
- THEN it is refused `entry-rejected`, no row is written, and K is in recovery

### Requirement: Recovery

A key's recovery state SHALL be one durable flag for the key. It SHALL
be set by enrolment of a key the register does not record, by an
unexplained receipt, and by the operator's
`identikey-server group-witness start-recovery`. Setting it SHALL be
serialized with every new settlement decision and every head under
that key in every group: from the commit that sets it, no request
passes G6 for the key, a settlement that has not yet written its row
does not write it, and a head not yet signed is not signed.

In recovery the witness SHALL answer `witness-recovering` to a request
that would make a new settlement decision or sign a head with that
key, a founding entry that names the key included. It SHALL still take
deliveries and write imported rows, return rows by the read route,
answer again for an entry it has a row for, and answer the custody
route.

Recovery SHALL end only by
`identikey-server group-witness end-recovery --register-complete --sole-signer`.
Without both statements the command SHALL change nothing. No request,
delivery, or admission SHALL end it. The witness SHALL keep what
started each recovery and what the operator stated when ending it, and
`identikey-server group-witness status` SHALL print the key, its
recovery state, the number of groups served, and those events.

#### Scenario: `recovery-founding`
- GIVEN K is in recovery because of an unexplained receipt delivered in group A
- WHEN an otherwise valid founding entry for a new group B that names K is sent to the settle route
- THEN it is refused `witness-recovering`, no row is written, and the witness does not serve B

#### Scenario: `recovery-race`
- GIVEN the witness serves groups A and B under K, and a settlement in B has passed G11 and not yet written its row
- WHEN K enters recovery through a delivery in A, and the settlement goes on
- THEN it answers `witness-recovering`, no row is written in B, and the witness made no signature

#### Scenario: `recovery-exit-only`
- GIVEN K is in recovery, and an approved policy entry at G's tip that replaces the witness key
- WHEN it is sent to the settle route, and then delivered as a witness-only replacement with an exit receipt under X
- THEN the first is refused `witness-recovering` and the second answers 201 `chain`

#### Scenario: `recovery-not-left-by-import`
- GIVEN K signed, outside this register, a receipt on an approved entry E2 that extends the tip and a receipt on an approved entry E3 whose parent is E2; E2 was delivered with its receipt, which started recovery and is now a row; E3's receipt has been shown to nobody
- WHEN another approved entry whose parent is E2 is sent to the settle route, head requests and reads are sent, deliveries that write imported rows are made in another group the witness serves, and `end-recovery` is run with one of its two statements
- THEN the request to settle and every head request answer `witness-recovering`, no row is written at E3's sequence, the witness made no signature for a new decision or a head, and K is still in recovery at the end

#### Scenario: `recovery-still-reads`
- GIVEN K is in recovery and the witness has a row for entry E that it settled
- WHEN E's sequence is read and E is sent to the settle route again
- THEN both return the `Settled` of the row, with the receipt bytes it had before recovery

#### Scenario: Operator starts recovery
- GIVEN a witness not in recovery
- WHEN the operator runs `identikey-server group-witness start-recovery`, and a request to settle an approved entry follows
- THEN the request is refused `witness-recovering`

### Requirement: Reading a settled entry

`GET W/groups/{xid}/entries/{seq}` SHALL take G1 (the path), G3, and G5
and no other gate, and SHALL return the `Settled` of the row at that
sequence: the entry and keys the row holds, with the receipt the row
holds or the witness's own receipt signed from the row. It SHALL answer
the same under a finding and during recovery. With no row at that
sequence it SHALL answer `unknown-sequence` with the witness's tip.

#### Scenario: `entry-by-sequence`
- GIVEN the witness settled the entry at sequence 1 and imported an exit-settled entry at sequence 2
- WHEN sequences 1, 2, and 3 are read
- THEN 1 returns the `Settled` the settle route returned, 2 returns the delivered `Settled` byte for byte, and 3 is refused `unknown-sequence` with the tip at 2

### Requirement: Admission

A group the witness does not serve SHALL be admitted only by its
operator, through `identikey-server group-witness admit` with the XID,
a `LogBundle` file, and a tip (a sequence and an entry hash), and by no
route (profile 6.3). In one transaction under the group's turn:

- The bundle SHALL be verified by `identikey_group::verify` from a
  record that holds the given tip and nothing else, with a size cap. A
  bundle rejected as `bundle-too-large`, `bundle-encoding`, or
  `bundle-shape` is not a well-formed container: the group SHALL NOT be
  admitted, no receipt SHALL be read out of it, and nothing SHALL be
  written.
- Every `Settled` of a well-formed bundle, of its chain and of its
  rivals, SHALL be inspected before the verdict is acted on.
- A group the witness already serves SHALL be refused, and its register
  SHALL be unchanged.
- The group SHALL be admitted only when the verdict is accept and the
  last entry of the bundle's chain is the given tip. A group whose
  state at that tip does not name the witness's key SHALL be admitted
  too, and the command SHALL say so.
- On admission the witness SHALL write the group, its record, an
  imported row for every entry of the chain, and any recovery that
  inspection started, in that one transaction. The record SHALL hold
  the admitted tip and, when the bundle carried a head the verifier
  accepted, that head, which later updates of the record SHALL keep. A refusal SHALL
  still commit a recovery that inspection started, and nothing else.

Admission SHALL NOT end recovery.

#### Scenario: `witness-admission`
- GIVEN the log of group standard §9.2's example to sequence 5, and a witness whose key is the witness key that log names from sequence 2
- WHEN the operator admits the group with that bundle and the tip at 5, then the second entry at sequence 1 made with the replaced keys is delivered, and the operator ends recovery
- THEN the group is admitted with rows 0 to 5; the delivery answers 200 `ignored` and the record holds no finding; the witness's key is in recovery from the admission, because the log holds its receipts at 3 to 5; and after the operator's act an approved entry at the tip is settled

#### Scenario: `witness-admission`, a successor that has signed nothing
- GIVEN a witness holding K, and this chain, every entry of it settled by W: at 0, owners A, B, and C found a group with every rule `2 of owner`, witness W, and exit key X; at 1, A delegates a first grant, signed by A and B; at 2, A delegates a second, different grant, signed by A and B; at 3, A adds D and E as owners, signed by A, B, D, and E; at 4, C drops A and B, signed by C and D; at 5, C proposes a policy entry that replaces W with K, keeps both grants, and changes nothing else, signed by C and D. The bundle is that chain with no rival and no head. The rival is a delegation of a third grant whose parent is the founding entry, proposed by A, signed by A and B, with a receipt by W at sequence 1
- WHEN the operator admits the group with the bundle and the tip at 5, then the rival is delivered, then a delegation whose parent is the entry at 5, proposed by C and signed by C and D, is sent to the settle route
- THEN the group is admitted with rows 0 to 5 and K is not in recovery, because no receipt in the bundle is under K; the delivery answers 200 `ignored` and the record holds no finding, because at sequence 5 W is not the witness and A and B are not members; and the delegation is settled at sequence 6 under K, with no operator's act

#### Scenario: Admission with a head
- GIVEN a group H the witness does not serve, a bundle of H's whole log with a head by H's witness key over its tip, and the same bundle with that head's signature altered and a receipt under K in its chain
- WHEN the operator admits H with the first, and, on a fresh register, with the second
- THEN with the first H is admitted and its record holds that head's sequence, entry hash, and time, and still holds them after a later settled entry is delivered, after a rival that is ignored, and after a rival that makes a finding; with the second H is not admitted, no group and no row is written, and K is in recovery

#### Scenario: Admission behind the entry that names the witness
- GIVEN a group whose state at sequence 1 names witness key W1 and not K
- WHEN the operator admits it with the log to 1 and the tip at 1, and a head is asked for
- THEN it is admitted, the command reports that the tip does not name the witness's key, and the head request is refused `not-witness`

#### Scenario: Admission with a chain that ends elsewhere
- GIVEN the same log cut at sequence 4
- WHEN the operator admits the group with that bundle and the tip at 5
- THEN the group is not admitted and no group and no row is written

#### Scenario: `admission-served-group`
- GIVEN the witness serves G
- WHEN the operator runs admission for G with a valid bundle of G's log and its tip
- THEN it is refused, and G's rows and record are byte for byte as they were

#### Scenario: `admission-malformed-bundle`
- GIVEN a group H the witness does not serve, a bundle of H's log in which one `Settled` has an unknown key and another holds a receipt under K, and a second bundle that is well-formed, holds that receipt, and whose chain does not end at the tip given
- WHEN the operator runs admission with the first, and then with the second
- THEN after the first H is not admitted, nothing is written, and K is not in recovery; after the second H is not admitted, no group and no row is written, and K is in recovery

#### Scenario: `admission-own-receipt`
- GIVEN a group H the witness does not serve, whose log names K and holds receipts under K
- WHEN the operator admits H with the whole log and its tip
- THEN H's rows are written, each row K settled is recorded as K's own with its receipt's time, and K is in recovery

### Requirement: Custody statement

`POST W/custody` SHALL take G0 and G1 only. The body is the closed map
`{ "keys": [+ Key] }` with at most 2,049 keys; a body with more, with
an element that is not a `Key`, with no key, or with another map key
SHALL be refused `malformed`. The answer SHALL be 200 with `held`, the
requested keys the operator holds, and `time`, the witness's clock. It
SHALL be the same during recovery. `held` SHALL contain only keys of
the request.

The witness SHALL report its own key, and every key the server's
custodian reports: the OP's signing keys and the managed keys of
hosted accounts. Where it cannot tell whether the operator holds a
requested key of a hosted account, it SHALL report the key as held. A
custodian that fails SHALL make the answer `unavailable`.

#### Scenario: `custody-subset`
- GIVEN a request naming K, a managed key of a hosted account, and two keys the operator does not hold
- WHEN it is sent, before and during recovery, and then a request with 2,050 keys
- THEN the first two answers hold K and the managed key in `held` and nothing else, and the third is refused `malformed`

#### Scenario: Custodian fails
- GIVEN a custodian that returns an error
- WHEN a custody request is sent
- THEN the answer is `unavailable`
