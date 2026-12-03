# Design: add-managed-group-approval

Terms. "The group standard" is identikey-protocol
`docs/standards/identikey-group-v1.md`; `§n` is a section of it. "The
profile" is `docs/standards/identikey-group-service-v1.md`. "The
verifier" is the crate `identikey-group`, and "the client crate" is
`identikey-group-client`, both at protocol `25d17a0`. "K" is the
account's managed operational key: the Ed25519 public key on the
account's current XID document whose seed is sealed in
`managed_key_blob`. "Approved", "open", and "refused" are the three
results of profile section 3.

## What the OP signs, and what that costs

The OP signs one thing in this ceremony: the 32-byte `sign_digest`
(§4.2, SHA-256 of the SHA-256 of the entry's core map) of an entry it
decoded itself with the verifier's decoder, whose kind is one of the
five kinds of v1. It computes the digest from the entry bytes it
stored. No route takes a digest, and no route takes bytes to sign.

It signs with K. That is DECISION 13, and it has a cost that is stated
here in plain words.

- **One key now serves login proofs and group approvals.** K already
  signs the identikey-auth Challenge payload and the Mjolnir session
  bind. The three are kept apart only by the shape of what is signed:
  a group signature is over exactly 32 bytes, and the other two
  payloads are CBOR arrays that are never 32 bytes long. There is no
  domain tag inside `sign_digest` that says "group", because the group
  standard fixes that digest. So the separation is a property of two
  encoders in this repository and of the group standard, and it is
  pinned by tests, not by the key. See "Keeping the three payloads
  apart".
- **A climb to self-custody destroys the seat's key.** The C2 to C3
  exit destroys `managed_key_blob`. K is then gone, and a group whose
  roster lists K has lost that seat's key. The group has to replace it
  by a roster entry of its own before the climb. Nothing here does
  that, and FACT 19 on the campaign bead says why it is another
  change.
- **The OP holds K.** By profile 10.1 a consent step that the
  operator's software enforces does not change that. The custody
  statement already lists every managed account key
  (`ServerCustodian`, `KeysStore::managed_ed25519_publics`), so a
  group whose `policy` rule needs K is reported as dependent on this
  operator. This ceremony changes nothing in that statement and never
  makes a group independent of the operator.

## Mount and flag

`IDENTIKEY_GROUP_APPROVAL` exactly `1` mounts the routes. Any other
value fails boot before a port is bound. Unset, every path under
`/group-approval` answers 404, the table is not read or written, and
no blob is opened. The mount is outside `spa_cors`, beside
`with_group_registrar` and `with_group_witness` in
`crates/identikey-server/src/main.rs`: no browser origin other than the
OP's own calls these routes. The flag is not set on the production
guest.

Routes:

| Route | Body | Who calls |
|---|---|---|
| `POST /group-approval/begin` | JSON | the member's client |
| `GET /group-approval/{request_id}` | none | the person's browser |
| `POST /group-approval/finish/a3` | JSON | the hosted page |
| `POST /group-approval/finish/dev` | JSON | a script, only with `IDENTIKEY_DEV_LOGIN=1` |
| `POST /group-approval/retrieve` | JSON | the client that began |
| `GET /group-approval/key/{xid}` | none | anyone |

Bytes in JSON are unpadded base64url, except XIDs, entry hashes, and
keys shown to a person or named in a path, which are base58btc
(`docs/standards/encoding-conventions.md`). A refusal is
`{"error": "<name>"}`, with `"reason"` beside it when the verifier
gave one. Statuses: 400 for a refused request (begin's `account-not-managed`
included, whatever the reason), 404 for an attempt that is not there
and for the key route's unknown account, 409 for an attempt that has already ended,
413 for a body over 524,288 bytes.

## Begin

Request, a closed JSON object (an unknown member is `malformed`):

```
{ "xid": <account XID, base58btc>,
  "group": <group XID, base58btc>,
  "proposal": <profile Proposal CBOR>   |  "entry": <entry bytes, §4.1>,
  "bundle": <LogBundle CBOR, §13>,       ; absent for a founding entry
  "verifier_commitment": <32 bytes>,     ; SHA-256 of a verifier the caller keeps
  "proof": "a3" | "dev" }
```

Exactly one of `proposal` and `entry` is present. `proposal` is for an
entry that already carries at least one signature. `entry` is for an
entry nobody has signed: the entry bytes of §4.1 (`D8 C8 D8 C9`
followed by the core map), which is what a signed entry wraps. A
profile `Proposal` cannot carry it, because a signed entry has at
least one signature (§4.3).

The OP reads its clock once, as `now`, before step B1, and uses that
value throughout. It takes these steps in order, and the first that
fails is the answer.

- **B1. Shape.** The body is that object, `xid` and `group` decode to
  32 bytes and re-encode to the same text, `verifier_commitment` is 32
  bytes, and exactly one of `proposal` and `entry` is present
  (`malformed`).
- **B2. Proof kind.** `proof` `dev` is refused unless
  `IDENTIKEY_DEV_LOGIN` is exactly `1` (`proof-unavailable`).
- **B3. Account.** The account has a custody row at C2 whose current
  XID document names an Ed25519 operational key K, and
  `managed_key_blob` is present (`account-not-managed`). That one
  answer covers an unknown XID, an account that has climbed, and a
  Schnorr-era account. For `a3`, the account has at least one passkey
  that is not revoked (`no-passkey`). The blob is not opened here.
- **B4. Decode.** For `proposal`: the bytes are a `Proposal` map with
  `op` and `keys` and nothing else, each key a `Key` (`malformed`),
  and `Entry::decode(op)` succeeds (`entry-rejected`, with the
  decoder's reason). For `entry`: the OP forms
  `signed_entry_bytes(entry, [Z])` where `Z` is 64 zero bytes, and
  `Entry::decode` of that succeeds (`entry-rejected`, with the
  decoder's reason). `Z` is a reading device: the verifier's decoder
  reads only signed entries, and its last check is that the bytes are
  exactly the encoding of what it read, so the decoded `entry_bytes`
  equal the bytes supplied. `Z` is not a signature, is never checked
  as one, is never stored, and is never returned; the decoded entry is
  kept with an empty signature list. Then: the kind is one v1
  implements, and `why_unreadable` is `None` (`entry-unreadable`). The
  OP signs nothing it cannot read.
- **B5. Chain.** For kind `group.found`: `bundle` is absent
  (`bundle-unexpected`) and the XID of the entry bytes is `group`
  (`entry-rejected`, `xid-mismatch`). There is no prior state.
  Otherwise: `bundle` is present (`bundle-required`) and at most
  262,144 bytes (`bundle-too-large`); the verifier's `verify` on it,
  for `group`, with no stored record, `now`, no nonce, no grant, and
  that cap, gives verdict `accept` (`chain-rejected`, with the verdict
  name and the reason of a reject); and the entry's parent is the
  accepted chain's last entry hash (`parent-not-chain-end`). The prior
  state `P` is the accepted state.
- **B6. Body.** The client crate's `read_body` reads the body
  (`body-unread`); for an entry after the founding one its
  `group` is `group` and its `seq` is `P.seq + 1` (`entry-rejected`,
  `group-mismatch` or `seq-mismatch`); `next_state(P, body)` gives a
  state `N`; and `N.digest()` equals the body's `state`
  (`state-mismatch`). So what the page says the entry does is computed
  by the OP from the supplied chain and is the state the entry itself
  commits to.
- **B7. Expiry.** An entry with an `exp` at or before `now` is refused
  (`expired`). A founding entry has none.
- **B8. Seat.** "Old keys" are the keys of `P`'s roster, and "added
  keys" are the keys of `N`'s roster that are not old (for a founding
  entry every key is added). K is an old key or an added key
  (`key-not-candidate`). The member that holds K, in `P` when K is old
  and in `N` when it is added, has the account's XID as its member XID
  (`seat-not-account`): the OP signs for the person whose account it
  is and for no other name on a roster. K is not among the proposal's
  keys (`already-signed`).
- **B9. The check as presented.**
  - `proposal`: the verifier's check of `op` with `keys`
    (`check_founding`, or `check_entry` against `P` and the chain's
    last entry hash) is open, or is `actor-not-signer` while the
    entry's `actor` is K. An approved entry is refused
    (`already-approved`): it needs no signature. Any other result is
    refused (`entry-rejected`, with the verifier's reason).
  - `entry`, three tests in this order. The entry's `actor` is K
    (`actor-not-key`): an entry with no signature can only be signed
    first by its proposer (§4.4). K is an old key, or for a founding
    entry a key of the founding roster (`actor-not-member`): B8 lets K
    be an added key because an added key signs its own acceptance, and
    an added key cannot propose. Then the verifier's check
    (`check_founding`, or `check_entry` against `P`) of the entry
    wrapped with `Z` as in B4 and **no keys** answers
    `signature-key-count`; any other answer is refused
    (`entry-rejected`, with the verifier's reason). That is how the
    registrar already asks the verifier for an entry's own faults
    before its signatures are looked at
    (`crates/identikey-groups/src/check.rs`, `read_keys`). The count
    of keys against signatures is the first thing the verifier's
    signature step tests, so `Z` is never verified as a signature, and
    every check the verifier makes before it has run.
- **B10. Limit and store.** In one transaction that locks the
  account's custody row: the account has fewer than 8 attempts that
  are unfinished and whose `exp` is after `now`
  (`too-many-attempts`); then one row is inserted. `iat` is `now`,
  `exp` is the earlier of `now + 300` and the entry's `exp`, `nonce`
  is 32 bytes from the operating system's generator, and
  `consent_digest` is the transcript digest below. For `a3` the row
  holds the WebAuthn authentication state with its challenge set to
  `consent_digest`, and the request options.

Answer, 200: `request_id`, `proof`, `consent_digest`, `page`
(`/group-approval/{request_id}`), `exp`, `entry` (the entry hash,
base58btc), `sign_digest`, `key` (K, base58btc), `role`
(`proposer` when the entry's `actor` is K, else `approver`), and for
`a3` `options`, the stored WebAuthn request options, whose challenge
is `consent_digest`. The page embeds the same stored options; they
are never made twice.

### What has and has not been checked when the OP signs as proposer

DECISION 13 asks for this from the verifier's source
(`crates/identikey-group/src/check.rs`, `successor` and `founding`).

When the verifier answers `actor-not-signer`, it has run step 1
(decode), the unreadable classification, step 2 (parent, group, and
sequence), step 3 (body shape), and all of step 4 but its last line:
the member-key and added-key limits, one key per signature, each key a
valid v1 key and a candidate key, no key twice, the old-signature
limit, every signature verifying under its key over `sign_digest`, and
the actor being an old key (a founding member, for a founding entry).
The last line of step 4, that the actor has signed, is what failed.
It has not run step 5 (the transition and the roster rules), step 6
(the rule, the guard, the lockout, acceptance), or step 7 (the state
digest).

The two proposer branches are not equally checked, and are described
apart.

**A `Proposal` that someone else signed first.** Everything in the
paragraph above has run, in the verifier, on the entry as it will be
signed. Step 3 (the body's shape) and the limits of step 4 are the
verifier's own.

**Bare entry bytes.** No signature exists, so the verifier cannot
finish step 4. Before consent the OP has run:

- B4, the verifier's decoder (step 1) and its unreadable
  classification;
- B5, the parent (part of step 2), against a chain the verifier
  accepted;
- B6, the client crate's `read_body`. This is a reader that checks the
  body round-trips to the same bytes. It is **not** the verifier's
  step 3 and does not apply the verifier's shape rules or limits;
- B8 and the first two tests of B9: the seat, and that the actor K is
  an old key (a founding-roster key for a founding entry), which is
  the actor test of step 4;
- the third test of B9: the verifier's own check with no keys, which
  runs step 1, step 2, step 3, and the limits at the head of step 4
  (member keys and roles, members and founding keys for a founding
  entry, added keys for a roster entry), and stops at the count of
  keys against signatures. So a body the verifier would refuse for its
  shape or a limit, such as a founding roster with nine keys on one
  member (`limit-member-keys`), is refused at begin and not after the
  key is used.

What step 4 still holds for a bare entry is only about signatures that
do not exist yet.

In both branches B6 has also computed the next state with the client
crate and compared its digest with the body's `state`. That is the
comparison of step 7, made with the client crate's transition and not
the verifier's.

So before consent, in both branches, what the verifier has not run is
step 5 (its own transition and the roster rules), all of step 6, and
its own step 7. Finish closes part of that: step F9 runs the
verifier's whole check on the entry with the new signature, and the
signature is released only if the result is approved or open. An open
result means steps 1 to 5 passed and step 6 stopped for want of
signatures. What is then still unrun depends on where it stopped. For
an entry after the founding one the order is the rule, the guard, the
lockout, acceptance: `rule-not-met` leaves the guard, the lockout, and
acceptance unrun; `guard-not-met` leaves the lockout and acceptance;
an acceptance reason leaves nothing of step 6. For a founding entry
the order is acceptance, the lockout, the rule. Step 7 is unrun by the
verifier on every open result. An entry the OP signed can therefore
still turn out never to be approvable.

**The OP's signature is not a claim that the entry will settle.** It
says that the account's owner consented to this entry, and nothing
about the other signatures, the rule, the witness, or the chain being
current.

## The consent transcript

```
"identikey-group-approval-consent-v1\n"   36 bytes
account XID                               32
request id (UUID bytes)                   16
group XID                                 32
entry_hash                                32
sign_digest                               32
K (Ed25519 public)                        32
nonce                                     32
iat, u64 big-endian                        8
exp, u64 big-endian                        8
proof: 0x01 a3, 0x02 dev                   1
verifier_commitment                       32
```

Every field has a fixed width, so there are no length prefixes and no
two inputs give the same bytes. `consent_digest` is the SHA-256 of
those 293 bytes. Fixed vector: account `11`×32, request `22`×16, group
`33`×32, entry hash `44`×32, sign digest `55`×32, key `66`×32, nonce
`77`×32, iat 1700000000, exp 1700000300, proof a3, commitment `88`×32
gives
`cf1ade0648a105ffd2c0ae7466bae84d27607a33af2d3d5916f540e22b843156`;
the same with proof dev gives
`b580c7d10ea8eb95e6391cffa871b3163d96861a4f0b9d567c106f04ce6f520a`.
Both were computed with Python's `hashlib`, outside this repository's
code, and a test pins them.

The domain tag differs from the responder's
(`identikey-managed-consent-v1\n`), so an assertion made for one
ceremony is over a different challenge than any the other can make.
The nonce is the server's and is made at begin, so two attempts for
the same entry by the same account have different challenges, and an
assertion captured from one cannot finish another.

### The WebAuthn challenge is the transcript digest

The existing ceremonies let the library pick a random challenge and
bind it to the attempt by storing it in the row. Here the challenge
the authenticator signs is `consent_digest` itself, so the signed
`clientDataJSON` names the entry, and anyone holding the assertion and
the row can check which entry was consented to.

webauthn-rs has no API to choose a challenge. Its serialized
`PasskeyAuthentication` (feature `danger-allow-state-serialisation`,
already on) holds it at the JSON pointer `/ast/challenge`.
`identikey_keys::authentication_state_with_challenge` writes
`consent_digest` there and fails if the field is missing, is not a
string, or does not read back as the bytes written. The request
options sent to the browser carry the same bytes. The spike test
`group_approval_assertion_signs_the_derived_challenge`
(`crates/identikey-server/src/ceremonies.rs`) registers a software
passkey, binds a state to a derived digest, and shows that the
assertion's `clientDataJSON` carries that digest, that the bound state
accepts it, and that the library's own state rejects it. It fails
loudly if a later webauthn-rs moves the field.

Finish does not rely on that field alone. It recomputes the transcript
digest from the row's columns and requires three things to equal it:
the stored `consent_digest`, the challenge inside the stored state,
and the challenge in the assertion's `clientDataJSON`. Then the
library verifies the assertion against the stored state.

## The page

`GET /group-approval/{request_id}` renders from the row and from
nothing the browser sends. It reads its clock once. An unknown id is
404. It shows:

- the group's XID and the entry hash, base58btc;
- the kind and the sequence;
- the changes, as the client crate's `changes(P, N, body)` gives them,
  computed again from the stored entry and bundle. For a
  `group.delegate` or `group.revoke` entry that function's line names
  the grant digest (`delegate grant …`, `revoke grant …`);
- the key that will sign (K, base58btc), the account, and whether it
  signs as proposer or approver;
- when the entry lapses, and when this request does;
- this sentence: "This describes the entry against the group history
  that the requester supplied. IdentiKey has not checked that this is
  the group's current history.";
- that IdentiKey holds this key for the account, and that once the
  entry is settled the approval cannot be withdrawn;
- for a `dev` attempt, that it is a development attempt and has no
  passkey step.

An attempt that is ended or past its `exp` renders its state and no
button. The state is decided first: an ended attempt has no bundle,
so its page shows the group, the entry hash, the kind, the sequence,
the key, and the outcome, and does not recompute the changes. The page sets `Cache-Control: no-store`, a
`Content-Security-Policy` that allows only its own script, and
`X-Frame-Options: DENY`. The account cookie is not read.

## Finish

`POST /group-approval/finish/a3` takes `request_id` and the browser's
assertion. `POST /group-approval/finish/dev` takes `request_id` and
`consent_digest`; it is registered only when `IDENTIKEY_DEV_LOGIN` is
exactly `1` and is otherwise 404.

The OP reads its clock once, as `now`, then does everything below in
one database transaction. The first step that fails rolls the
transaction back and is the answer, except F9.

- **F1.** Lock the attempt row `FOR UPDATE` (`unknown-attempt`, 404).
- **F2.** Its `state` is null (`attempt-finished`, 409).
- **F3.** Its `proof` is this route's: `a3` on `finish/a3`, `dev` on
  `finish/dev` (`wrong-proof`). So neither route can finish the
  other's row, and with the dev route unregistered a `dev` row cannot
  be finished at all.
- **F4.** `now` is before the row's `exp` (`expired`).
- **F5.** Decode the stored entry again (through the `Z` wrapper of B4
  when `op_signed` is false, with `Z` dropped as there), and recompute its entry hash,
  its `sign_digest`, and the transcript digest from the row. Each
  equals the stored value (`attempt-corrupt`, 500). The kind is one v1
  implements.
- **F6.** Lock the account's custody row `FOR UPDATE`. It is at C2,
  `managed_key_blob` is present, and the current document's
  operational key is the row's K (`account-not-managed`). The C2 to C3
  exit and key replacement take the same lock, so one of the two wins.
- **F7. Proof.** For `a3`: the assertion names a passkey of this
  account; lock that credential row `FOR UPDATE`; it is not revoked
  (`passkey-refused`). `revoke_device` takes the same two locks in the
  same order. The challenge in the stored state and the challenge in
  the assertion's `clientDataJSON` both equal the digest of F5
  (`passkey-refused`). The library verifies the assertion against the
  stored state, with user verification required (`passkey-refused`),
  and the credential's counter is updated. For `dev`: the presented
  `consent_digest` equals the digest of F5 (`wrong-digest`).
- **F8. Sign.** `ManagedKeyring::open` opens the blob for this account
  and K. A legacy, malformed, swapped-account, or wrong-key envelope
  fails closed (`key-unavailable`). The signer signs the 32 bytes of
  F5's `sign_digest`. The signature verifies under K over that digest
  with `verify_strict`, or the step fails (`key-unavailable`).
- **F9. Check with the signature.** The OP forms the signed entry and
  its keys. When `op_signed` is false there is nothing to merge into:
  the signed entry is `signed_entry_bytes(entry_bytes, [sig])` from the
  stored bare bytes and the new signature, and the keys are `[K]`. `Z`
  has no part in it. When `op_signed` is true, the client crate's
  `merge` adds the signature and K to the stored `Proposal` in wire
  order (§4.3). Then the verifier checks the result. For a founding
  entry: the XID of the entry bytes is the row's group, and
  `check_founding` runs with no bundle and no prior state. For any
  other entry: the stored bundle is verified again with the row's
  `iat` as the clock, so that the result is the one begin saw, and
  `check_entry` runs against the accepted state and last entry hash.
  If the result is approved or open, go on. Otherwise the row is ended
  as `failed` with the verifier's reason and with `bundle` and
  `webauthn_state` set to null, the audit of F10 is written as a
  refusal, the transaction commits, and the answer is `entry-rejected`
  with that reason. No signature is stored or returned, and none is
  written to a log. The person's consent is spent: a new attempt needs
  a new assertion.
- **F10. Audit.** For `a3`: one `consent_log` row (access level `a3`,
  proof kind `webauthn_assertion`, action `group_approval`, result
  `signed`, or `refused` when F9 failed, audience the group's XID in base58btc,
  purpose the entry hash in base58btc) and one `custody_events` row
  (`c2` to `c2`, ceremony `group_approval`, with that consent id). For
  `dev`: one `custody_events` row, ceremony `group_approval_dev`
  (`group_approval_dev_refused` when F9 failed), with no consent id, and no `consent_log` row, because a development
  stand-in is not a consent proof and `consent_log` admits none
  (its `proof_kind` check has no such value, and this change does not
  add one).
- **F11.** Update the row: `state` `signed`, `signature`, the time,
  and `bundle` and `webauthn_state` set to null.
- **F12.** Commit. Only then answer 200 with `state` `signed`.

There is no `indeterminate` state as the responder has. Nothing leaves
the process before the commit, and an Ed25519 signature is a function
of the key and the message alone, so a crash before the commit leaves
an unused attempt and a second try makes the same signature.

## Retrieve

`POST /group-approval/retrieve` takes `request_id` and `verifier`. The
SHA-256 of `verifier` equals the row's `verifier_commitment`, or the
answer is `unknown-attempt`, the same as for an id that is not there.
It reads its clock once. The answer is `state`: `pending` (unfinished,
before `exp`), `expired` (unfinished, at or after `exp`), `failed`
with the reason, or `signed`. For `signed` it also gives `key`
(K, 32 bytes), `sig` (64 bytes), `signature` (the profile `Signature`
map, CBOR), and `proposal` (the profile `Proposal` with the signature
merged in wire order, CBOR), all built from the row by the
construction of F9: one signature and the key K for an attempt whose
`op_signed` is false, `merge` otherwise. Retrieve can be
repeated and always gives the same bytes. It writes nothing.

The signature is not a secret: it will be public once posted. The
commitment is there so that the caller who began is the one who learns
that the person consented, and so a guessed request id shows nothing.

## Key route

`GET /group-approval/key/{xid}` answers `{"xid", "key"}` with K in
base58btc, for an account at C2 with an Ed25519 operational key, and
404 otherwise. A founder needs K to put a hosted member on a roster.
It reveals nothing new: K is on the account's public XID document.

## Table

Migration `0013_group_approval.sql` (the next number free in both
`crates/identikey-keys/migrations` and `identikey_keys::MIGRATOR`,
checked just before commit).

```sql
CREATE TABLE group_approval_attempts (
    request_id          uuid PRIMARY KEY,
    xid                 bytea NOT NULL REFERENCES accounts (xid),
    group_xid           bytea NOT NULL CHECK (octet_length(group_xid) = 32),
    entry_hash          bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
    sign_digest         bytea NOT NULL CHECK (octet_length(sign_digest) = 32),
    signing_key         bytea NOT NULL CHECK (octet_length(signing_key) = 32),
    kind                text  NOT NULL CHECK (kind IN ('group.found',
                            'group.roster', 'group.policy',
                            'group.delegate', 'group.revoke')),
    seq                 bigint NOT NULL CHECK (seq >= 0),
    op                  bytea NOT NULL CHECK (octet_length(op) BETWEEN 1 AND 65536),
    op_signed           boolean NOT NULL,   -- false: `op` is bare entry bytes
    keys                bytea NOT NULL,     -- CBOR array of Key, empty when unsigned
    bundle              bytea CHECK (bundle IS NULL OR octet_length(bundle) <= 262144),
    nonce               bytea NOT NULL CHECK (octet_length(nonce) = 32),
    iat                 bigint NOT NULL CHECK (iat >= 0),
    exp                 bigint NOT NULL,
    proof               text  NOT NULL CHECK (proof IN ('a3', 'dev')),
    verifier_commitment bytea NOT NULL CHECK (octet_length(verifier_commitment) = 32),
    consent_digest      bytea NOT NULL CHECK (octet_length(consent_digest) = 32),
    webauthn_state      jsonb,
    webauthn_options    jsonb,
    state               text CHECK (state IS NULL OR state IN ('signed', 'failed')),
    signature           bytea CHECK (signature IS NULL OR octet_length(signature) = 64),
    reason              text,
    ended_at            bigint,
    CONSTRAINT group_approval_exp_after_iat CHECK (exp > iat AND exp <= iat + 300),
    -- Written with IS NOT DISTINCT FROM and explicit IS NULL tests: a
    -- comparison with a null is null, and a CHECK passes a null.
    CONSTRAINT group_approval_signed_has_signature CHECK (
        (state IS NOT DISTINCT FROM 'signed') = (signature IS NOT NULL)),
    CONSTRAINT group_approval_failed_has_reason CHECK (
        (state IS NOT DISTINCT FROM 'failed') = (reason IS NOT NULL)),
    CONSTRAINT group_approval_ended_has_time CHECK (
        (state IS NULL) = (ended_at IS NULL)),
    CONSTRAINT group_approval_dev_has_no_webauthn CHECK (
        proof <> 'dev' OR (webauthn_state IS NULL AND webauthn_options IS NULL)),
    CONSTRAINT group_approval_open_a3_has_webauthn CHECK (
        proof <> 'a3' OR state IS NOT NULL
        OR (webauthn_state IS NOT NULL AND webauthn_options IS NOT NULL)),
    CONSTRAINT group_approval_ended_drops_bundle CHECK (
        state IS NULL OR (bundle IS NULL AND webauthn_state IS NULL))
);
CREATE INDEX group_approval_attempts_live ON group_approval_attempts (xid, exp)
    WHERE state IS NULL;
```

`proof`, `kind`, and every column a comparison reads are `NOT NULL`,
so no row can skip a check by holding a null. A founding attempt has a
null `bundle` from the start; begin, not the table, decides that.

A trigger `BEFORE UPDATE` refuses any update of a row whose old
`state` is not null, any update whose new `state` is null, and any
update that changes a column other than `state`, `signature`,
`reason`, `ended_at`, `bundle`, `webauthn_state`. So the only update a
row ever takes is the one that ends it. So an attempt is bound to its account, entry, key,
proof kind, nonce, and commitment for its whole life, and ends once.
`TRUNCATE` is refused. `DELETE` is not refused by the table; the prune
command below is the only code that issues one.

### Rows that never finish

No request deletes a row, and no request handler cleans up. An attempt
that is never finished keeps what it stored until the operator runs

    identikey-server group-approval prune

which needs `DATABASE_URL`, is not a route, reads its clock once, and
deletes attempts whose `exp` is at least 86,400 seconds past, ended or
not, printing the count.

What is bounded, and what is not:

- **Bounded:** the number of attempts for one account that are
  unfinished and unexpired at one moment (8, by B10), and the size of
  one bundle (262,144 bytes).
- **Not bounded: the rate.** `exp` is the earlier of `iat + 300` and
  the entry's `exp`, so an entry that lapses a second from now gives
  an attempt that stops counting a second from now and keeps its
  bundle. A finished attempt stops counting at once. Begin is not
  authenticated: an account's XID is public, and anyone who holds a
  key of the group, or of any group they found with K on its roster,
  can make valid entries for it without the person doing anything. So
  unfinished rows can pile up at the rate begin admits requests, until
  prune.
- **Not bounded by the bundle cap: the row.** A row also holds `op`
  (up to 65,536 bytes), the keys, the WebAuthn state and options, and
  its other columns. An unfinished row can be about 340 KB.

This change adds no rate limit and no quota. That is accepted for a
route that is off unless a flag is set, and it is the reason the
CLAUDE.md note and the by-eye task say that production needs one
before the flag is turned on there.

## Keeping the three payloads apart

K signs three kinds of message after this change.

| Message | Builder | Length |
|---|---|---|
| identikey-auth signing payload | `identikey_auth::signing_payload` | a CBOR array holding a domain text and the Challenge bytes |
| Mjolnir session bind | `managed_challenge::bind_signing_bytes` | a CBOR array of seven items starting with the text `identikey-mjolnir/v1` |
| group `sign_digest` | `identikey_group::entry::sign_digest` | exactly 32 bytes |

Two guards, each with a test:

- In `managed_challenge.rs`, beside the code that signs the Response
  and the bind (`sign_managed_result`), the signing path refuses to
  sign a payload of exactly 32 bytes and fails the attempt. A unit
  test beside `bind_signing_bytes` shows its output is longer than 32
  bytes for the smallest bind this repository admits, and a unit test
  beside the call to `signing_payload` shows the same for the smallest
  Challenge the responder admits. `signing_payload` lives in the
  protocol crate, so its test sits at its one call site here.
- In `group_approval.rs`, the only function that calls the managed
  signer takes a decoded `Entry` and nothing else to sign, and signs
  `entry.sign_digest`, a `[u8; 32]`. No function of the module takes
  bytes or a digest to sign from a caller.

## Where the code goes

- `crates/identikey-keys/src/group_approval.rs`: the inspection (B4 to
  B9), the transcript, the store, finish, retrieve, prune. It uses the
  blob, the custody and credential rows, `consent_log`, and
  `custody_events`, which are this crate's. Queries are runtime
  `sqlx::query`, as the encapsulation ceremony's are.
- `crates/identikey-server/src/group_approval.rs`: the routes, the
  page, the flag, the mount, the `group-approval prune` subcommand.
- `crates/identikey-groups` (registrar and witness) is not touched.
- `dcbor::CBOR` is not `Send`. The module decodes, decides, and keeps
  bytes and plain structs; nothing CBOR is held across an `.await`.

## Forks decided here

- **`identikey-keys` holds the ceremony, not `identikey-groups`.** It
  is a use of the managed key under the custody row's lock, and that
  crate owns both. `identikey-groups` serves the two protocol roles
  and holds no account data.
- **The attempt keeps the bundle, and release waits for the verifier's
  check with the signature** (`steer.md`). It is the only way the
  verifier's own check runs before a proposer's signature leaves the
  OP.
- **An unsigned entry travels as bare entry bytes**, not as a
  `Proposal`, because the profile's `Proposal` holds a signed entry
  and a signed entry has a signature.
- **An approved entry is refused.** Adding a signature it does not
  need would change `op` and help nobody.
- **The member's roster XID must be the account's XID.** Otherwise the
  page would say "you sign as member M" for a name the account does
  not own.
- **Eight live attempts for an account, and an operator's prune.**
  Stated above with its limit.
- **No `indeterminate` state.** Stated under Finish.
- **The dev stand-in writes no `consent_log` row.** Stated at F10.
- **JSON for the ceremony's own routes, CBOR inside it.** The caller
  is a client or a page, as for the responder; the profile's shapes
  (`Proposal`, `Signature`, `LogBundle`) cross as the bytes they are.
- **The whole client crate is a dependency.** It has no feature that
  leaves out its HTTP client (`ureq`, `rustls`). The OP calls only
  `model::{read_body, next_state, changes}` and `flow::merge`, and
  makes no request with it. That is debt against `ikp-e4t`; the
  protocol repository is not changed here. `cargo deny check` is run
  after adding it.

## Limits, stated

- The OP checks the entry against the chain the caller supplied. A
  caller can supply a chain that verifies and is not the group's
  current one, for example one that stops before a settled entry. The
  OP then signs an entry that will be refused as `parent-not-tip` when
  posted. The signature is on the entry, which names its parent, so it
  cannot be moved to another place in the chain.
- A caller can show the person a real, valid entry that the person
  would not want. The page is the defence: it is rendered by the OP
  from the entry, in words, before the passkey is asked for.
- The OP does not check that the witness named by the group will
  settle the entry, nor that the registrar the caller uses is honest.
- Anyone who knows an account's XID can begin an attempt for it and
  cause the person to be shown a page, if they can get the person to
  open the link. They cannot finish it.

## ADR-015

`docs/ARCHITECTURE.md` gains ADR-015: the hosted OP signs group entries
with the account's managed operational key after a passkey assertion
whose challenge is a digest naming the entry; what is traded (one key,
three payloads, separated by shape; the seat's key dies in a climb;
the OP is the holder by profile 10.1); and what was rejected (a second
managed key for each account, signing from the account cookie, an OP
that posts the signature itself, a verifier record kept by the OP).

## Tests

Real Postgres, `#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]`,
software passkeys from `webauthn_authenticator_rs`. Group fixtures are
built with the verifier's `build` module and the client crate, and
each chain is checked by the verifier inside the test before it is
used. One test for each scenario of the delta, under its name. The
acceptance tests of the node are the scenarios "Approver signs after a
bound assertion", "Assertion for another entry", "Stale assertion",
and "Cookie alone".
