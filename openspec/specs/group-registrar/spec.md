# group-registrar

Living truth for the registrar role of identikey-protocol
`docs/standards/identikey-group-service-v1.md`, hosted by identikey-core
at `/group-registrar` behind `IDENTIKEY_GROUP_REGISTRAR`. Folded from
`add-group-registrar` (2026-12-02). No ADR: ADR-006, ADR-012, and ADR-013
already cover it.

### Requirement: Registrar mount and service description

identikey-core SHALL serve the registrar role of identikey-protocol
`docs/standards/identikey-group-service-v1.md` ("the profile") at the
base path `/group-registrar` on the server's origin, so that its base
URL `R` is the origin followed by `/group-registrar`. It SHALL serve it
only when the environment variable `IDENTIKEY_GROUP_REGISTRAR` is
exactly `1`. Boot SHALL fail when the variable is set to any other
value. When it is unset, every path under `/group-registrar` SHALL
answer 404 and no registrar table SHALL be read or written. The
registrar routes SHALL be those of profile section 4 and no others. The
witness role SHALL NOT be served under this base path.

`GET R/service` SHALL return the `Service` map of profile 2.3 with
`profile` `identikey-group-service-v1` and `roles` `["registrar"]`. It
SHALL carry `witnesses` only for witness keys whose base URL the
operator has configured. A hint is not authority (profile 2.3), and no
configured hint SHALL change what the registrar stores or serves.

A deployment SHALL state that the ordering authority of a group it
serves is the group's witness, a single operator, and that this
registrar is not that authority. The registrar is not a Registry in the
sense of "Registry authority is independent of discovery": a group
selects no Registry, and where a log is served SHALL NOT replace its
XID and its witness key ("The governed actor may be a group").

#### Scenario: Registrar off by default
- GIVEN the server started without `IDENTIKEY_GROUP_REGISTRAR`
- WHEN a client sends `GET /group-registrar/service`
- THEN the answer is 404 and no registrar table is touched

#### Scenario: Flag with another value
- GIVEN `IDENTIKEY_GROUP_REGISTRAR=true`
- WHEN the server boots
- THEN boot fails before it binds a port

#### Scenario: Service map
- GIVEN the registrar is mounted
- WHEN a client sends `GET /group-registrar/service`
- THEN the body is a CBOR `Service` map with `roles` `["registrar"]`, marked `Cache-Control: no-store`

### Requirement: Registrar wire conventions

The registrar SHALL follow profile 2.1, 2.2, and section 7.

- Every request body it reads and every response body it writes,
  errors included, SHALL be one item of deterministic CBOR, with
  response media type `application/cbor` and `Cache-Control: no-store`.
- A request map is closed. A request body that is not deterministic
  CBOR, is not the shape the route takes, or carries a key the profile
  does not name SHALL be refused `malformed` (400).
- The outer container and the keys inside it are separate. A `keys`
  value that is not an array, or is an empty array, and a `Signature`
  with no `key`, are faults of the container and are `malformed`. Each
  element of `keys`, and the `key` of a `Signature`, SHALL be kept as
  raw CBOR until the route's step that checks the entry or the
  signature is reached. Only then SHALL it be read as a `Key`, and an
  element that is not one SHALL be a fault of the entry (group standard
  §13): the request is refused `entry-rejected` with the reason the
  verifier gives, or with an earlier fault of the same entry where the
  verifier finds one before it reads the supplied keys. A bad key element
  SHALL NOT change the answer of any step before that one.
- A path value SHALL decode to exactly the bytes or the integer it
  stands for: an XID or an entry hash is base58btc of exactly 32 bytes
  and is the one text of those bytes; a sequence is decimal digits with
  no leading zero except `0`. Anything else SHALL be refused
  `malformed`. A path or method that is not a registrar route SHALL be
  answered `malformed`.
- The registrar SHALL accept a request body of up to 131,072 bytes on
  every route. A longer body SHALL be refused `limit` (429) without
  being decoded.
- A refusal SHALL be an `Error` map whose `error` is a name of the table
  of profile section 7 with that table's HTTP status, and SHALL carry
  what that row says it carries. `reason`, where given, SHALL be the
  name the `identikey-group` verifier gives the failing rule.

#### Scenario: path-forms
- GIVEN the registrar is mounted
- WHEN a client names an XID or an entry hash that is not base58 of 32 bytes, or a base58 text that is not the canonical text of its bytes
- THEN the answer is 400 `malformed`, and the shared path parser refuses a sequence with a leading zero the same way

#### Scenario: request-closed
- GIVEN the registrar is mounted
- WHEN a client submits a `Proposal` map with one key the profile does not name
- THEN the answer is 400 `malformed` and nothing is stored

#### Scenario: Body over the limit
- WHEN a client posts a body of 131,073 bytes to any registrar route
- THEN the answer is 429 `limit` and nothing is stored

### Requirement: The registrar checks before it stores

The registrar SHALL decide what an entry is with the `identikey-group`
verifier, against the state at the entry's parent, or with no state for
a founding entry, and SHALL NOT re-implement a rule the verifier
applies. It SHALL use the three names of profile section 3.

- **Approved**: the verifier's check of the entry passes (group
  standard §14 steps 1 to 7).
- **Open**: the check fails only with `rule-not-met`, `guard-not-met`,
  `acceptance-member-unsigned`, or `acceptance-key-unsigned`.
- **Refused**: anything else.

An entry is **settled** when it is approved and its receipt is a
settlement record by the verifier's settlement test (group standard
§9). An entry the registrar cannot read is a **checked unreadable
entry** when it passes the four checks of group standard §15 against
the state at its parent, the fourth being a receipt by the witness of
that state.

On the proposal route, whether an entry is unreadable SHALL be decided
at step 4 of profile 5.5, after decode and the founding XID check (step
1), the settled lookup (step 2), and the parent (step 3), and before
anything else of step 4, by the verifier's §15 classification
(`identikey_group::why_unreadable`). An entry it classifies as unreadable
SHALL be answered `unreadable` whatever else is wrong with it at step 4,
its signatures and its key elements included. The classification SHALL
NOT change the answer of steps 1 to 3. On the delivery route the order
of profile 5.8 stands unchanged: decode, a held entry, the parent, then
the check, in which an unreadable entry is a checked unreadable entry or
is refused with the §15 check it fails.

The state at a parent SHALL come from replaying the registrar's served
chain with the verifier from the founding entry. If the stored chain
does not replay, the registrar SHALL refuse every request that would
store something for that group with `unavailable` and SHALL log it.

#### Scenario: proposal-not-member
- GIVEN a founded group at its tip
- WHEN a client submits an entry signed only by a key that is no member's
- THEN the answer is 422 `entry-rejected` with the verifier's reason and nothing is stored

#### Scenario: Unreadable decided at step 4
- GIVEN a founded group at its tip
- WHEN a client submits, with its parent the tip, an entry of a kind the verifier does not implement whose signatures are also wrong, and the same with a key element that is not a `Key`
- THEN each answer is 422 `unreadable` and nothing is stored

#### Scenario: Earlier steps win over unreadable
- GIVEN an entry of a kind the verifier does not implement
- WHEN it is submitted under an XID the registrar holds nothing for, under an XID with only a founding proposal, and with a parent that is not the tip
- THEN the answers are `unknown-group`, `not-founded`, and `parent-not-tip` with the tip, and an unreadable founding entry under another XID is `entry-rejected`, `xid-mismatch`

#### Scenario: Bad key element waits for the check
- GIVEN a settled entry the registrar holds
- WHEN it is delivered again, and submitted as a proposal, with one element of `keys` that is not a `Key`
- THEN the delivery answers 200 `known` and the proposal 200 `settled`, and a readable entry with such an element and a stale parent answers `parent-not-tip`

### Requirement: Served chain and rivals

For each group the registrar SHALL hold what profile 5.1 lists: a
served chain of settled entries from sequence 0, each the child of the
one before, whose last entry is the tip; rivals; and proposals.

- The served chain SHALL only grow. No request SHALL remove or replace
  an entry of the served chain.
- A rival SHALL be stored and served in every bundle from then on, and
  no stored rival SHALL be removed. A rival is a settled entry that is
  not in the served chain and whose parent is, or a checked unreadable
  entry whose parent is in the served chain, the tip included.
- A checked unreadable entry SHALL never be an entry of the served
  chain and never the tip.
- The registrar SHALL NOT run the second check of group standard §9.2,
  SHALL store every rival that passes its check, and SHALL NOT answer
  `retired`.
- `GET R/groups/{xid}/log` SHALL return the `LogBundle` of group
  standard §13 as profile 5.4 says: `entries` the served chain, `rival`
  every stored rival ordered by sequence and then by entry hash and
  absent when there is none. It SHALL carry no `head`, and SHALL carry
  no unsettled proposal.
- `GET R/groups/{xid}` SHALL return `{xid, tip?, proposals}` as profile
  5.3 says.
- For an XID the registrar holds nothing for, both routes SHALL answer
  `unknown-group`. For a group with a founding proposal and no settled
  founding entry, the log route SHALL answer `not-founded`.

#### Scenario: log-chain-and-rivals
- GIVEN a group with a settled rival beside its chain
- WHEN a client fetches the log
- THEN the bundle carries the chain in `entries` and the rival in `rival`, and the verifier with no record gives conflict

#### Scenario: log-no-proposals
- GIVEN a group with an approved, unsettled proposal at its tip
- WHEN a client fetches the log
- THEN the bundle does not carry it

#### Scenario: log-head-over-tip-only
- GIVEN any group
- WHEN a client fetches the log
- THEN the bundle has no `head`, so it never carries a head over an earlier entry

#### Scenario: chain-grows-only
- GIVEN any sequence of requests to the registrar routes
- WHEN a client fetches bundles over time
- THEN every bundle has every entry that an earlier bundle had in `entries`

#### Scenario: rival-retired
- GIVEN a group whose chain has replaced the keys that settled a rival
- WHEN the rival is delivered
- THEN it is stored as a rival, and the answer is never `retired`

### Requirement: Proposal submission

`POST R/groups/{xid}/proposals` SHALL take a `Proposal` and take the
steps of profile 5.5 in that order, for every submission, a founding
entry included: decode (with the founding XID check), an entry that is
already settled, the parent, the check, expiry, and store or merge. In
particular:

- An entry the registrar holds as a settled readable entry, in the
  chain or as a rival, SHALL be answered 200 with its `settled` view
  before the parent and before expiry, and nothing SHALL be merged.
- An entry after the founding one SHALL be refused `unknown-group`
  when the registrar holds nothing for the XID, `not-founded` when it
  holds only a founding proposal, and `parent-not-tip` with the tip when
  its parent is not the tip.
- The entry as the request carries it SHALL be open or approved, so the
  proposer's signature is on every submission.
- A new entry SHALL be stored with status 201. For an entry already
  held as a proposal, the request's signatures whose keys the stored
  proposal lacks SHALL be merged, a key the stored proposal has with a
  different signature SHALL refuse the request `key-signed`, the merged
  entry SHALL be checked again, and the answer is 200. A refused merge
  SHALL leave the stored proposal as it was.
- A merged entry SHALL carry its signatures in wire order, ascending
  assertion digest (group standard §4.3), with one key per signature in
  the same order.

#### Scenario: proposal-open
- GIVEN a founded group whose `roster` rule needs two owners
- WHEN the proposer submits an entry with only its own signature
- THEN it is stored with status 201 and `open`

#### Scenario: proposal-stale-parent
- WHEN a client submits an entry whose parent is not the tip
- THEN the answer is 409 `parent-not-tip` with the tip

#### Scenario: proposal-twice
- WHEN the same proposal is submitted twice
- THEN there is one proposal, answered 201 then 200

#### Scenario: proposal-merge
- GIVEN the proposer submitted an entry with its signature
- WHEN a second member submits the same entry with the proposer's signature and its own
- THEN there is one proposal with both signatures

#### Scenario: proposal-without-proposer
- WHEN the same entry is submitted with the second member's signature alone
- THEN the answer is 422 `entry-rejected`, `actor-not-signer`, and the stored proposal is unchanged

#### Scenario: proposal-merge-atomic
- GIVEN a stored proposal with the proposer's signature and a third key's signature
- WHEN a submission carries the proposer's signature as stored, one new valid signature, and a different valid signature by the third key
- THEN the answer is 409 `key-signed` and nothing is merged

#### Scenario: proposal-repeat-after-settle
- GIVEN a proposal, not a founding one, that has since settled
- WHEN it is submitted again, right away, after the chain has grown by three more entries, and after its `exp` has passed, and the same by the signature route
- THEN each answer is 200 with status `settled`, and nothing is added

#### Scenario: proposal-settled-never-held
- GIVEN an entry delivered as settled that the registrar never held as a proposal
- WHEN it is submitted as a proposal and read by the single route
- THEN both answer 200 with status `settled`

#### Scenario: proposal-other-at-settled-sequence
- GIVEN another entry settled at the sequence after the old tip
- WHEN a different entry whose parent is the old tip is submitted
- THEN the answer is 409 `parent-not-tip`

#### Scenario: proposal-two-at-sequence
- WHEN two different entries with one parent are submitted
- THEN both are stored and both are listed

#### Scenario: proposal-expired
- WHEN an entry whose `exp` is earlier than the registrar's clock is submitted
- THEN the answer is 422 `expired` and nothing is stored

#### Scenario: proposal-unreadable
- WHEN an entry of a kind the registrar does not implement is submitted
- THEN the answer is 422 `unreadable` and nothing is stored

#### Scenario: founding-proposal
- WHEN a founding entry signed only by its proposer, one of its three roster keys, is submitted under its XID
- THEN it is stored, `open`, and the log route answers 404 `not-founded`

#### Scenario: founding-wrong-xid
- WHEN a founding entry is submitted under another XID
- THEN the answer is 422 `entry-rejected`, `xid-mismatch`

### Requirement: Proposal reads and status

`GET R/groups/{xid}/proposals` SHALL return `{tip?, proposals}` with
every proposal whose parent is the tip and whose status is `open` or
`approved`, ordered by entry hash, and, for a group with no settled
founding entry, its founding proposal. It SHALL answer `unknown-group`
for an XID the registrar holds nothing for.

`GET R/groups/{xid}/proposals/{entry}` SHALL return one `ProposalView`
whatever its status, and `unknown-proposal` when the registrar holds no
proposal and no settled readable entry with that entry hash under that
XID. For a settled readable entry it SHALL answer with the `settled`
view made from that entry, whether or not it ever held a proposal.

The status SHALL be the first of these that fits: `settled` (held as a
settled readable entry), `superseded` (an entry after the founding one
whose parent is no longer the tip), `expired` (`exp` earlier than the
registrar's clock), then `approved` or `open` as the check against the
state at the tip found it. The registrar SHALL NOT forget a superseded
or expired proposal. A founding proposal it still holds SHALL be
answered as held, whatever its age; it is dropped only by deletion, by
the operator's maintenance ("Pruning founding proposals").

#### Scenario: proposal-status-order
- GIVEN a proposal whose parent is no longer the tip and whose `exp` has passed
- WHEN a client reads it by the single route
- THEN its status is `superseded`

#### Scenario: group-unknown
- GIVEN an XID the registrar holds nothing for
- WHEN a client asks the tip route, the log route, and the list, submits a proposal that is not a founding entry, asks the single proposal route and the signature route, and delivers an entry after the founding one
- THEN the first four answer `unknown-group`, the next two `unknown-proposal`, and the delivery `parent-unknown` with no `tip`

### Requirement: Signature addition

`POST R/groups/{xid}/proposals/{entry}/signatures` SHALL take a
`Signature` and take the steps of profile 5.7 in that order: an entry
that is already settled (200, the `settled` view, nothing added), the
proposal (`unknown-proposal`), the parent (`parent-not-tip` for a
superseded proposal), expiry (`expired`), a signature it already has
(the same bytes answer 200 and change nothing; a different signature by
that key is `key-signed`), the signature (it verifies under `key` over
the entry's `sign_digest`, or `signature-invalid`; `key` is a candidate
key of the entry, or `signature-unattributable`), the check of the
entry with the signature added, and store. Whether `key` is a candidate
key SHALL be decided at step 6 by the verifier, on the stored entry's
content with only the new signature attached, so that no fault of the
entry with every signature (its size, a limit, a wrong state digest)
can answer for it. That fault is found at step 7. A refused request SHALL
leave the proposal as it was. The registrar SHALL NOT ask who the
caller is.

#### Scenario: signature-added
- GIVEN an open proposal that needs one more owner
- WHEN the second owner's signature is added
- THEN the answer is 200 and the proposal is `approved`

#### Scenario: signature-twice
- WHEN the same signature is added again
- THEN the answer is 200 and nothing is added

#### Scenario: signature-other-by-key
- WHEN a different valid signature by a key that has already signed is added
- THEN the answer is 409 `key-signed`

#### Scenario: signature-invalid
- WHEN a signature that does not verify is added
- THEN the answer is 422 `entry-rejected`, `signature-invalid`

#### Scenario: signature-stranger
- WHEN a valid signature by a key that is not a candidate key of the entry is added
- THEN the answer is 422 `entry-rejected`, `signature-unattributable`

#### Scenario: Candidate before size
- GIVEN an open proposal whose signed entry is so close to 65,536 bytes that one more signature would pass it
- WHEN a valid signature by a key that is not a candidate key is added, and then a valid signature by a candidate key
- THEN the first answers `entry-rejected`, `signature-unattributable`, and the second `entry-rejected`, `entry-too-large`, and the proposal is unchanged by both

#### Scenario: signature-reveals-fault
- GIVEN an open proposal whose state digest is wrong
- WHEN the last signature it lacked is added
- THEN the answer is 422 `entry-rejected`, `state-digest-mismatch`, and the proposal is unchanged

### Requirement: Settled delivery

`POST R/groups/{xid}/entries` SHALL take a `Settled` (group standard
§13) and take the steps of profile 5.8 in that order: decode (with the
founding XID check), an entry it already holds in the chain or as a
rival (200, `known`, nothing checked or merged), the parent
(`parent-unknown`, with the tip, or with no `tip` when it holds no
chain), the check, and place. The check SHALL accept a settled entry or
a checked unreadable entry. An approved entry whose receipt is not a
settlement record SHALL be refused `not-settled` with the verifier's
settlement fault. Place SHALL be one of: a settled founding entry
becomes the chain at sequence 0; a settled entry whose parent is the tip
extends the chain and is the new tip, and the proposals at the old tip
become `superseded`; anything else is a rival and the tip does not
move. A stored entry SHALL be answered 201 and a `Placed` whose `tip` is
the tip after the request. The registrar SHALL compare a receipt's time
with the entry's `exp` only, as the verifier does, and SHALL NOT compare
it with its own clock. A delivery SHALL need no caller authentication.

#### Scenario: founding-delivered
- GIVEN a registrar that holds nothing for an XID, and one that holds that XID's founding proposal
- WHEN the settled founding entry is delivered to each
- THEN each answers 201 `chain` with the tip at sequence 0, and the held founding proposal is `settled`

#### Scenario: entry-extends
- GIVEN two proposals at the tip
- WHEN one of them is delivered settled
- THEN the answer is 201 `chain`, the tip moves to it, and the other proposal is `superseded`

#### Scenario: entry-twice
- WHEN the same settled entry is delivered again
- THEN the answer is 200 `known`

#### Scenario: entry-rival
- WHEN a second settled entry at a sequence the chain already has is delivered
- THEN the answer is 201 `rival` and every later bundle carries it

#### Scenario: entry-exit
- WHEN a witness-only replacement with an exit receipt is delivered at the tip
- THEN the answer is 201 `chain`

#### Scenario: entry-not-settled
- WHEN an approved entry whose receipt is by another key is delivered
- THEN the answer is 422 `not-settled`, `receipt-invalid`

#### Scenario: entry-parent-unknown
- WHEN a settled entry whose parent is not in the chain is delivered
- THEN the answer is 409 `parent-unknown` with the tip

#### Scenario: entry-unreadable-rival
- WHEN a checked unreadable entry whose parent is the tip is delivered
- THEN the answer is 201 `rival`, the tip does not move, every later bundle carries it in `rival`, and the verifier with no record gives unsupported at its sequence

#### Scenario: entry-after-unreadable
- GIVEN that unreadable rival is stored
- WHEN a settled entry that extends the tip and then a second settled entry beside an earlier entry of the chain are delivered
- THEN the first is `chain` and the second `rival`, and the verifier with no record stores both findings and the lower governs

#### Scenario: entry-unreadable-successor
- WHEN an entry whose parent is the unreadable entry is delivered
- THEN the answer is 409 `parent-unknown`

#### Scenario: entries-out-of-order
- GIVEN a registrar at sequence 2
- WHEN the entry at 5 is delivered, and then 3, 4, and 5 in order
- THEN the first is `parent-unknown` with the tip at 2, and each of the next three is `chain`

### Requirement: Each request is all or nothing

What one request changes SHALL be changed in one database transaction:
an entry added to the chain together with the tip and the status of the
proposals it supersedes, a new proposal, or a merge of signatures. A
refused request, or one that fails part way, SHALL leave the chain, the
rivals, and every proposal as they were. Two requests that change one
group SHALL be handled one at a time. A writer SHALL read the group only
after it holds the group's turn, and SHALL see what the previous holder
committed. A read SHALL see one consistent state of the group.

The limit on founding proposals is over all groups, so admitting a new
founding proposal SHALL also be one at a time over all groups: a request
that would store a new founding proposal SHALL hold a registrar-wide
turn for the founding pool while it counts and stores, taken after its
own group's turn and never before it. No request that holds the
founding-pool turn SHALL wait for another group's turn. The count SHALL
be of the founding proposals the registrar holds that are not settled.

No request SHALL delete a founding proposal that has not settled, inside
its transaction or beside it, and no request SHALL read a clock to judge
a founding proposal's age (DECISION 9 on bead identikey-core-rd3, which
narrows DECISION 8). A founding proposal the registrar still holds SHALL
be fully held, whatever its age: it is read, merged into, and counted
toward the limit like any other. The one deletion a request makes is a
settled founding delivery removing its XID's founding proposal, as part
of that successful write. The count rises only under the founding-pool
turn, when a founding proposal is admitted, and falls only under a
group's turn, when a founding entry is settled or the maintenance of
"Pruning founding proposals" deletes one, so the limit holds with no
assumption about time.

The cost is stated plainly: when the founding pool is full, a new
founding proposal is refused 429 `limit`, and the pool stays full until
the operator prunes or proposals settle. No request triggers a cleanup
of stale founding proposals; a settled founding delivery frees room only
by settling its own.

#### Scenario: refusal-changes-nothing
- GIVEN any group
- WHEN any request to it is refused
- THEN the bundle, the list of proposals, and each proposal are as they were before it

#### Scenario: Two deliveries at once
- GIVEN two settled entries with one parent, the tip
- WHEN both are delivered at the same time
- THEN one extends the chain and the other is a rival

#### Scenario: Founding pool at its edge
- GIVEN 1,023 founding proposals held and not settled
- WHEN founding entries of two different XIDs are submitted at the same time, many times over
- THEN exactly one is stored each time and the other is refused `limit`, and the pool never holds more than 1,024

#### Scenario: Old founding proposal on the request path
- GIVEN a founding proposal first stored more than 30 days ago, not settled, and no maintenance run since
- WHEN a client adds a valid signature to it, and then reads it and counts the founding pool
- THEN the signature is merged, the read shows it with the status the check gives, and it counts toward the limit

#### Scenario: Pool full until pruned
- GIVEN 1,024 held founding proposals not settled, some stored more than 30 days ago
- WHEN a founding entry of a new XID is submitted, then the operator prunes, then it is submitted again
- THEN the first submission is refused 429 `limit` and changes nothing, and the second is stored if the prune deleted at least one

### Requirement: Pruning founding proposals

The registrar SHALL drop a founding proposal that has not settled only
by an operator's maintenance operation, never by a request and never
because of traffic: the subcommand `identikey-server group-registrar
prune-founding`, which is not an HTTP route. It SHALL handle each
candidate group in one transaction of its own: take that group's turn by
a try that does not wait, and skip the group if the turn is busy; read
the clock after it holds the turn; re-read the founding proposal row;
delete it if it is still a founding proposal that has not settled and
was first stored at least 30 days before that reading; commit. A list of
candidates made before a group's turn is held SHALL decide nothing. It
SHALL report, by XID, what it deleted and what it skipped and why
(busy, settled, gone, or too new). It SHALL NOT hold more than one
group's turn at a time and SHALL NOT take the founding-pool turn.

A clock that goes backwards, or that reads differently in another
process, can only delay a deletion; it SHALL NOT bring a deleted
proposal back, and no answer about a proposal still held depends on it.
Deleting a founding proposal SHALL NOT remove or hide a settled entry
the registrar holds for that XID. A founding entry submitted after its
proposal was deleted SHALL be stored as a new proposal, first stored at
that request, and SHALL NOT be merged with the signatures the deleted
one carried.

#### Scenario: Age at the edge
- GIVEN two unsettled founding proposals, one first stored 30 days less one second before the maintenance clock and one 30 days and one second before it
- WHEN the operator prunes
- THEN the older is deleted and reported deleted, and the newer is held and reported too new

#### Scenario: Clock moved backwards between scan and lock
- GIVEN an unsettled founding proposal that is more than 30 days old by the clock of the candidate scan
- WHEN the clock read after its group's turn is held puts it under 30 days
- THEN it is not deleted, it is reported too new, and every answer about it is as before

#### Scenario: Busy group skipped
- GIVEN an old unsettled founding proposal whose group's turn another request holds
- WHEN the operator prunes
- THEN it is not deleted and is reported busy, and the prune does not wait for that turn

#### Scenario: Prune and a signature merge race
- GIVEN an old unsettled founding proposal
- WHEN the prune of its group and a request adding a valid signature to it run at the same time
- THEN if the prune commits first, the signature request is answered 404 `unknown-proposal`, and so is every later one until a valid submission stores the proposal again or a settled founding delivery makes the settled view
- AND if the merge commits first, the signature is merged and answered, and the prune, re-reading the row under the turn, deletes it with the merged signature

#### Scenario: Prune and a settled founding delivery race
- GIVEN an old unsettled founding proposal
- WHEN the prune of its group and the delivery of a settled founding entry for that XID run at the same time
- THEN if the prune commits first, the delivery is placed as for a registrar that held nothing for the XID, and the settled view is served from then on
- AND if the delivery commits first, the founding entry is settled and its proposal row deleted with it, the prune finds no unsettled founding proposal and reports it settled or gone, and the settled view is served from then on

#### Scenario: Prune and a resubmission race
- GIVEN an old unsettled founding proposal that carries the signatures of A, its proposer, and B
- WHEN the prune of its group and a submission of the same founding entry, carrying A's signature as held and the signature of C, another key of its roster, run at the same time, with the pool below its limit
- THEN if the prune commits first, the submission stores a fresh proposal signed by A and C, first stored at that request, without B, which the prune, having committed, does not touch
- AND if the submission commits first, C's signature is merged into the held proposal (A, B, and C, `stored_at` unchanged), and the prune, re-reading it under the group's turn, deletes it

#### Scenario: Pool at the cap before and after a prune
- GIVEN 1,024 held unsettled founding proposals, three of them older than 30 days and one of those three in a busy group
- WHEN the operator prunes
- THEN two are deleted, one is reported busy, the count is 1,022, and two new founding proposals can be admitted before the next is refused `limit`

### Requirement: Registrar operator limits

The registrar SHALL apply these limits, and no others, and SHALL answer
a request turned away for one with 429 `limit` and change nothing.

| Limit | Default |
|---|---|
| Request body | 131,072 bytes |
| Proposals at a group's tip with status `open` or `approved` | 64. A new proposal past it is refused; a merge into a held one is not. |
| Founding proposals not settled, over all groups | 1,024 |
| How long an unsettled founding proposal is kept | Held, whatever its age, until the operator's maintenance deletes it, no sooner than 30 days after it was stored ("Pruning founding proposals") |

The registrar SHALL NOT turn away a settled entry or a rival for a
limit other than the body size, so no finding is hidden from its
readers by a limit of its own (profile 5.2 rule 7). It SHALL NOT require
a caller to authenticate.

#### Scenario: Too many proposals at the tip
- GIVEN 64 open proposals at a group's tip
- WHEN a 65th different entry is submitted
- THEN the answer is 429 `limit`, and a merge into one of the 64 still succeeds

#### Scenario: Rival never limited
- GIVEN a group at its proposal limit
- WHEN a rival is delivered
- THEN it is stored
