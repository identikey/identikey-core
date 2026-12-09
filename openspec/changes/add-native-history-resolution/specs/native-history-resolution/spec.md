# native-history-resolution

Delta for the host half of native history resolution. The wire rules
are `identikey-native-history-service-v1` in identikey-protocol. This
delta states the server behaviour the change adds.

## ADDED Requirements

### Requirement: The service is off unless the flag is exactly 1

The server SHALL mount `/native-history` only when
`IDENTIKEY_NATIVE_HISTORY` is exactly `1`. Unset, every path under
`/native-history` SHALL answer 404. Any other value SHALL fail boot. A
set `IDENTIKEY_NATIVE_HISTORY_BASE` that breaks the declared-endpoint
rules SHALL fail boot.

#### Scenario: Flag unset

- GIVEN `IDENTIKEY_NATIVE_HISTORY` is unset
- WHEN any method is sent to any path under `/native-history`
- THEN the answer is 404

#### Scenario: Wrong flag value

- GIVEN `IDENTIKEY_NATIVE_HISTORY=true`
- WHEN the server boots
- THEN boot fails before a port is bound

### Requirement: A host serves only identities that named it

The host SHALL serve a XID only when it holds document bytes that a
stored chain record of that XID commits to and whose
`resolution_methods` contain the host's own base. For any other XID,
GET SHALL answer 404 with an empty body and POST of one record SHALL
answer `refused:not-linked`, with the same status, headers, and body as
for a XID the host has never seen, and SHALL read no table for that
XID.

#### Scenario: Held but not served

- GIVEN a host that holds a native XID's whole chain and no marker
- WHEN anyone sends GET or POST for that XID
- THEN the answer is byte-equal to the answer for an unknown XID

#### Scenario: No base configured

- GIVEN a host with no base
- WHEN any GET, POST, or PUT names a XID
- THEN the XID is not served and nothing is stored

#### Scenario: A removed host keeps serving

- GIVEN a served XID whose newer document no longer names the host
- WHEN a reader sends GET
- THEN the host answers 200 with the whole bundle

### Requirement: A seed proves the declaration before any stored state is read

A PUT SHALL be answered from the request bytes, the host's own base,
and host-wide load until the bundle has shown that every record names
the path XID, the sequences run 1 to n, `head` is the digest of the
last record, the document is the one the last record commits to, the
document names this host, and the chain verifies from an empty state.
Only then SHALL the host read or write its store for that XID.

#### Scenario: Document names another host

- GIVEN a bundle whose document does not name this host
- WHEN it is sent as a seed
- THEN the answer is `refused:not-declared` and no signature was verified

#### Scenario: Hosted XID

- GIVEN a hosted XID
- WHEN a seed's record names it and does not verify
- THEN the store is not called
- AND `refused:authority-mode-hosted` is given only to a seed whose genesis verifies

#### Scenario: Accepted seed

- GIVEN a verified chain whose document names this host
- WHEN it is sent as a seed
- THEN the outcome is `seeded` and GET answers 200 with the same record, signature, and document bytes

### Requirement: Cheap refusal before the head lock

For a served XID the host SHALL answer `duplicate`,
`refused:not-linked`, and every `rejected:*` without calling
`ingest_candidate` and without taking the head lock. A signature list
that fails the verifier's shape rule SHALL be `rejected:malformed` for
every XID, from the request alone. Only a candidate that a trial
against verified state classed as state-changing SHALL reach ingest.

#### Scenario: Junk candidate while the head is locked

- GIVEN a served XID whose head row is locked by another transaction
- WHEN a record with a non-verifying signature is posted
- THEN the host answers `rejected:*` without waiting for the lock

#### Scenario: Duplicate while the head is locked

- GIVEN the same lock
- WHEN a stored record is posted again
- THEN the host answers `duplicate`

### Requirement: Bounded work and storage

The host SHALL apply the limits of the design's section 5: body caps,
per-source rates keyed on the socket peer only, in-flight caps, one
trial or ingest at a time for a XID, spacing between state-changing
ingests of a XID, the evidence rate, the evidence cap of 64 for a XID,
and the new-XID allowance. Over a limit it SHALL answer 413, 429, or
503 and SHALL store nothing and cut no bundle short. No header SHALL
change the source of a request.

#### Scenario: Evidence cap

- GIVEN a served XID that holds 64 evidence records
- WHEN a sixty-fifth verified rival is posted
- THEN the answer is `refused:evidence-full` and the 64 are still served

#### Scenario: Forwarded header

- GIVEN two requests from one socket peer with different `X-Forwarded-For`
- THEN they share one allowance

### Requirement: Document bytes are stored only under a committing record

The host SHALL store document bytes only when they are at most 8,192
bytes, their SHA-256 equals the `document` field of a stored chain
record (the head for a POST, the bundle's last record for a seed), and
`document_projection` accepts them.

#### Scenario: Repair after a lost document

- GIVEN a record that was stored and a document that was not
- WHEN the same record and document are posted again
- THEN the record result is `duplicate`, the document result is `stored`, and GET returns the document

### Requirement: Issuer-sync has two answers

Issuer-sync SHALL exist only on a provider that runs the browser
approval routes with `IDENTIKEY_NATIVE_HISTORY` set. It SHALL store a
chain only when the ticket proof, the chain shape, the chain
verification, and the prefix rule of the design's 4.6 all hold. Its
answers SHALL be `synced` and `not-synced`, with no reason and no
`have`. It SHALL read nothing held for the XID before step 7, store no
document, create no marker, never store evidence, and change no
approval row.

#### Scenario: Another identity's public chain

- GIVEN a caller with a ticket and key of their own and another identity's public chain
- WHEN they call issuer-sync
- THEN the answer is `not-synced` and no row is stored and no lock is taken

#### Scenario: Removed key, empty provider (named limit)

- GIVEN a key the current head has removed, and a provider that holds nothing for the XID
- WHEN the key's holder syncs the older chain under which the key is authorized
- THEN the answer is `synced`
- AND this is the limit recorded in the design's section 14, not a guarantee

### Requirement: The alone mode holds no account material

`identikey-server native-history serve` SHALL boot with `DATABASE_URL`
alone, SHALL read no wrap key, signing key, pairwise salt, WebAuthn
setting, or client registration, and SHALL mount no route outside
`/native-history`.

#### Scenario: Alone boot

- GIVEN only `DATABASE_URL`
- WHEN the alone mode starts
- THEN `/native-history/v1` answers 200 and `/health`, `/authorize`, and `/.well-known/openid-configuration` answer 404

### Requirement: Logs do not pair a source with an identity

The service's own code SHALL write no log line that holds both a source
address and a XID, and none that holds text taken from a record or a
document. For `refused:not-linked` on a XID it does not serve,
`refused:not-declared`, and `not-synced`, it SHALL log the outcome and
no XID.

#### Scenario: Hostile record text

- GIVEN a record whose operational `alg` holds a newline and angle brackets
- WHEN it is published
- THEN no log line of the service contains that text
