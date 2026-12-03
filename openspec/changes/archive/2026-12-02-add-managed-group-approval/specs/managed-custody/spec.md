## ADDED Requirements

Terms for every requirement below. "The group standard" is
identikey-protocol `docs/standards/identikey-group-v1.md`, and `§n` is
a section of it. "The profile" is
`docs/standards/identikey-group-service-v1.md`. "The verifier" is the
crate `identikey-group`. "Approved", "open", and "refused" are the
results of profile section 3. "K" is an account's managed operational
key: the Ed25519 key on its current XID document whose seed is sealed
in `managed_key_blob`. The step names B1 to B10 and F1 to F12 are
those of this change's `design.md`.

Fixture for every scenario below, unless it says otherwise. The server
runs with `IDENTIKEY_GROUP_APPROVAL=1` and without
`IDENTIKEY_DEV_LOGIN`. Account A is at C2 with an Ed25519 operational
key Ka and one passkey. Kb is a key no account holds. W is a witness
key and X an exit key. Group G was founded by entry E0, whose `actor`
is Kb, whose roster has two members with role `owner`, one with member
XID equal to A's account XID and the key Ka and one with another XID
and the key Kb, and whose policy names W and X and sets every rule to
`2 of owner`. E0 carries the signatures of Ka and Kb and is settled by
a receipt of W, so by §8.1 it is approved: every founding key signed,
and both owners approve. "G's log" is a `LogBundle` holding E0 with its
keys and that receipt, which the verifier accepts. E1 is a
`group.delegate` entry for grant digest D1, with parent E0, sequence 1,
`actor` Kb, an `exp` one hour after the test's clock, and a `state`
that is the digest of G's state with D1 added. E1 signed by Kb alone
is open: the delegate rule `2 of owner` is not met (`rule-not-met`).
E1' is the same as E1 but for grant digest D2 and its own `state`. A
"valid assertion for an attempt" is a WebAuthn assertion by A's
passkey, with user verification, over the request options that begin
returned for that attempt.

### Requirement: Managed group approval is off unless enabled

identikey-core SHALL serve the group approval ceremony under the base
path `/group-approval` only when the environment variable
`IDENTIKEY_GROUP_APPROVAL` is exactly `1`. Boot SHALL fail when the
variable is set to any other value. When it is unset, every path under
`/group-approval` SHALL answer 404, the table
`group_approval_attempts` SHALL NOT be read or written, and no managed
blob SHALL be opened for a group. The routes SHALL be
`POST /group-approval/begin`, `GET /group-approval/{request_id}`,
`POST /group-approval/finish/a3`, `POST /group-approval/finish/dev`,
`POST /group-approval/retrieve`, and `GET /group-approval/key/{xid}`,
and no others. `POST /group-approval/finish/dev` SHALL be registered
only when `IDENTIKEY_DEV_LOGIN` is exactly `1`, and SHALL otherwise
answer 404. The routes SHALL NOT be covered by the cross-origin policy
of the hosted application's routes.

`GET /group-approval/key/{xid}` SHALL answer the account's XID and K,
both base58btc, for an account at C2 with an Ed25519 operational key,
and 404 for any other XID.

#### Scenario: Off by default
- GIVEN the server started without `IDENTIKEY_GROUP_APPROVAL`
- WHEN a client sends `POST /group-approval/begin` with a well-formed body for A and E1
- THEN the answer is 404 and `group_approval_attempts` has no row

#### Scenario: Flag with another value
- GIVEN `IDENTIKEY_GROUP_APPROVAL=true`
- WHEN the server boots
- THEN boot fails before it binds a port

#### Scenario: Key of a managed account
- WHEN a client sends `GET /group-approval/key/{A's XID}`
- THEN the answer is 200 with `key` the base58btc of Ka

#### Scenario: Key of an unknown account
- WHEN a client sends `GET /group-approval/key/{xid}` for an XID with no account
- THEN the answer is 404

### Requirement: The OP signs a group entry only as the entry it read

The OP SHALL sign, in this ceremony, only the 32-byte `sign_digest`
(§4.2) that it computed itself from an entry it decoded with the
verifier's decoder, and only when that entry's kind is one of
`group.found`, `group.roster`, `group.policy`, `group.delegate`, and
`group.revoke`. No route SHALL accept a digest to sign or bytes to
sign. The OP SHALL refuse an entry it cannot read: a kind v1 does not
implement, and a policy or founding body that §15 calls unreadable.

`POST /group-approval/begin` SHALL take the account's XID, the group's
XID, exactly one of a profile `Proposal` and the bare entry bytes of
§4.1, the group's `LogBundle` for any entry but a founding one, a
32-byte verifier commitment, and a proof kind `a3` or `dev`. The OP
SHALL read its clock once for the request and SHALL take steps B1 to
B10 in order, answering with the first that fails:

1. **B1.** The body has that shape (`malformed`).
2. **B2.** Proof kind `dev` is refused unless `IDENTIKEY_DEV_LOGIN` is
   exactly `1` (`proof-unavailable`).
3. **B3.** The account is at C2 with an Ed25519 operational key K and
   a managed blob (`account-not-managed`), and for `a3` has a passkey
   that is not revoked (`no-passkey`). A Schnorr-era account SHALL be
   refused here.
4. **B4.** The entry decodes (`entry-rejected`, with the decoder's
   reason) and is readable (`entry-unreadable`).
5. **B5.** A founding entry comes with no bundle (`bundle-unexpected`)
   and its XID is the group's (`entry-rejected`, `xid-mismatch`). Any
   other entry comes with a bundle (`bundle-required`) of at most
   262,144 bytes (`bundle-too-large`) that the verifier accepts for
   that group with no stored record (`chain-rejected`), and the
   entry's parent is that chain's last entry (`parent-not-chain-end`).
6. **B6.** The body is read (`body-unread`), names the group and the
   next sequence (`entry-rejected`, `group-mismatch` or
   `seq-mismatch`), and the state the OP computes from the chain's
   last state and the body has the digest the body states
   (`state-mismatch`).
7. **B7.** The entry's `exp`, when it has one, is after the clock
   (`expired`).
8. **B8.** K is a key of the roster before the entry or a key the
   entry adds (`key-not-candidate`); the member holding K has the
   account's XID as its member XID (`seat-not-account`); and K has not
   already signed (`already-signed`).
9. **B9.** For a `Proposal`: the verifier's check of it as presented is
   open, or fails as `actor-not-signer` while the entry's `actor` is
   K. An approved entry is refused (`already-approved`), and any other
   result is refused (`entry-rejected`, with the verifier's reason).
   For bare entry bytes, in this order: the entry's `actor` is K
   (`actor-not-key`); K is a key of the roster before the entry, or
   of the founding roster for a founding entry (`actor-not-member`);
   and the verifier's check of the entry with no keys stops at the
   count of keys against signatures and at nothing earlier
   (`entry-rejected`, with the verifier's reason).
10. **B10.** The account has fewer than 8 unfinished attempts whose
    expiry is after the clock (`too-many-attempts`), and one attempt
    row is stored.

The attempt SHALL bind, for its whole life, the account, the group,
the entry bytes, the entry hash, the `sign_digest`, K, the proof kind,
a 32-byte nonce made by the server at begin, the verifier commitment,
`iat`, and `exp`, where `exp` is the earlier of 300 seconds after
`iat` and the entry's `exp`. The table SHALL refuse an update that
changes any of them, any update of an attempt that has ended, and any
update that does not end the attempt.

No request SHALL delete an attempt. The limit of 8 is on attempts that
are unfinished and unexpired at one moment; this change SHALL NOT be
described as limiting the rate at which attempts are stored.

The OP SHALL sign as proposer: an entry whose `actor` is K and that K
has not signed SHALL be admitted by the rules above, and only when K
is a key of the roster before the entry (of the founding roster, for a
founding entry). Before consent the verifier SHALL have run, on a
`Proposal`, steps 1 to 3 of §14 and all of step 4 but the test that
the actor has signed, and on bare entry bytes steps 1 to 3 and the
limits of step 4 that do not depend on a signature. In neither case
has the verifier run steps 5, 6, or 7 before consent; the OP's own
comparison at B6 stands in for step 7. The OP's signature SHALL NOT be presented,
on the page or in any answer, as a claim that the entry will be
approved or will settle.

The OP SHALL keep no verifier record between attempts. It SHALL check
the entry against the chain the caller supplied and SHALL NOT claim
that this chain is the group's current one.

#### Scenario: Begin for an approver
- WHEN a client begins with A's XID, G, the `Proposal` of E1 signed by Kb, G's log, and proof `a3`
- THEN the answer is 200 with `role` `approver`, `key` Ka, `entry` the entry hash of E1, `sign_digest` the `sign_digest` of E1, and a `consent_digest`
- AND one attempt row exists for A with proof `a3` and no state

#### Scenario: A digest is not an entry
- WHEN a client begins with `entry` set to the 32 bytes of E1's `sign_digest`
- THEN the answer is `entry-rejected` and no row is stored

#### Scenario: Unknown member in the request
- WHEN a client begins with a body that has an extra member `digest`
- THEN the answer is `malformed` and no row is stored

#### Scenario: Unreadable kind
- GIVEN an entry with parent E0 and kind `group.future`, signed by Kb
- WHEN a client begins with it for A
- THEN the answer is `entry-unreadable` and no row is stored

#### Scenario: Chain that does not verify
- GIVEN G's log with E0's receipt replaced by one that does not verify under W
- WHEN a client begins with E1 signed by Kb and that bundle
- THEN the answer is `chain-rejected` and no row is stored

#### Scenario: Entry that does not follow the supplied chain
- GIVEN E2, a `group.delegate` entry whose parent is the entry hash of E1 and whose sequence is 2, signed by Kb
- WHEN a client begins with E2 and G's log, which ends at E0
- THEN the answer is `parent-not-chain-end` and no row is stored

#### Scenario: Stated result is not the computed one
- GIVEN E1 with its `state` replaced by 32 zero bytes, signed by Kb
- WHEN a client begins with it for A
- THEN the answer is `state-mismatch` and no row is stored

#### Scenario: Expired entry
- GIVEN E1 built with an `exp` one second before the test's clock, signed by Kb
- WHEN a client begins with it for A
- THEN the answer is `expired` and no row is stored

#### Scenario: Key that has no seat
- GIVEN account C at C2 with a passkey and operational key Kc, which is on no roster of G
- WHEN a client begins with C's XID and E1 signed by Kb
- THEN the answer is `key-not-candidate` and no row is stored

#### Scenario: Seat under another name
- GIVEN group H, founded like G except that the member holding Ka has a member XID that is not A's account XID, and H's log
- AND a `group.delegate` entry of H with parent H's founding entry, signed by Kb
- WHEN a client begins with A's XID and that entry
- THEN the answer is `seat-not-account` and no row is stored

#### Scenario: Schnorr-era account
- GIVEN account S at C2 whose operational key is Schnorr
- WHEN a client begins with S's XID and E1 signed by Kb
- THEN the answer is `account-not-managed` and no row is stored

#### Scenario: Entry refused for another reason
- GIVEN E1 carrying a signature under Kb that does not verify
- WHEN a client begins with it for A
- THEN the answer is `entry-rejected` with reason `signature-invalid` and no row is stored

#### Scenario: Too many attempts
- GIVEN eight unfinished, unexpired attempts for A
- WHEN a client begins a ninth for A
- THEN the answer is `too-many-attempts` and A has eight rows

#### Scenario: Attempt cannot be rebound
- GIVEN an unfinished attempt for A and E1
- WHEN a statement updates that row's `sign_digest`, `signing_key`, `proof`, or `xid`
- THEN the database refuses the update

#### Scenario: Proposer with no signature yet
- GIVEN E1p, the same as E1 but with `actor` Ka, as bare entry bytes
- WHEN a client begins with A's XID, G, `entry` E1p, G's log, and proof `a3`
- THEN the answer is 200 with `role` `proposer`

#### Scenario: Proposer after another owner signed
- GIVEN the `Proposal` of E1p carrying the signature of Kb only, which the verifier refuses as `actor-not-signer`
- WHEN a client begins with it for A
- THEN the answer is 200 with `role` `proposer`

#### Scenario: Bare entry proposed by someone else
- WHEN a client begins with A's XID and `entry` the bare entry bytes of E1, whose `actor` is Kb
- THEN the answer is `actor-not-key` and no row is stored

#### Scenario: Bare entry proposed by a key the entry adds
- GIVEN account C at C2 with a passkey and operational key Kc, and Rc, a `group.roster` entry of G with parent E0, sequence 1, `set` adding a member with member XID C's account XID, role `owner`, and key Kc, `actor` Kc, an `exp` one hour after the test's clock, and `state` the digest of the resulting state, as bare entry bytes
- WHEN a client begins with C's XID, G, `entry` Rc, G's log, and proof `a3`
- THEN the answer is `actor-not-member` and no row is stored

#### Scenario: Bare founding entry over a limit
- GIVEN F9k, a founding entry like F0 of the next scenario but whose one member holds nine keys, Ka among them, with `state` the digest of that roster and policy, as bare entry bytes, and its XID as group
- WHEN a client begins with A's XID, that group, `entry` F9k, no bundle, and proof `a3`
- THEN the answer is `entry-rejected` with reason `limit-member-keys`, no row is stored, and the blob was not opened

#### Scenario: Expired attempts do not hold a place
- GIVEN eight unfinished attempts for A whose `exp` has passed
- WHEN a client begins a ninth for A and E1 signed by Kb
- THEN the answer is 200 and A has nine rows, eight of them still holding their bundles

#### Scenario: Founding entry of a sole managed owner
- GIVEN F0, a founding entry whose roster is one owner with member XID A's account XID and key Ka, whose policy names W and X and sets every rule to `1 of owner`, whose `actor` is Ka, as bare entry bytes, and GF its XID
- WHEN a client begins with A's XID, group GF, `entry` F0, no bundle, and proof `a3`
- THEN the answer is 200 with `role` `proposer`

#### Scenario: Founding entry with a bundle
- WHEN a client begins with F0 and G's log as `bundle`
- THEN the answer is `bundle-unexpected` and no row is stored

### Requirement: The person is shown the entry before consent

`GET /group-approval/{request_id}` SHALL render a hosted page from the
stored attempt and from nothing the browser sends. The page SHALL show
the group's XID, the entry hash, the entry's kind and sequence, the
changes the entry makes as computed by the OP from the stored chain
and entry (for a `group.delegate` or `group.revoke` entry, the grant
digest), the key that will sign and the account it belongs to,
whether it signs as proposer or approver, when the entry and the
request lapse, that IdentiKey holds this key for the account, and that
a settled entry cannot be withdrawn. It SHALL say that the description
is against the group history the requester supplied and that IdentiKey
has not checked that this is the group's current history. It SHALL NOT
say or imply that the entry will be approved or will settle. A `dev`
attempt SHALL be marked as a development attempt. An attempt that has
ended or lapsed SHALL render its state and no control to approve. The
page SHALL NOT read the account cookie, SHALL be marked
`Cache-Control: no-store`, and SHALL refuse framing. An unknown
request id SHALL answer 404.

#### Scenario: Page for a delegate entry
- GIVEN an unfinished `a3` attempt for A and E1
- WHEN a browser with no cookie sends `GET /group-approval/{request_id}`
- THEN the page is 200 and shows G's XID, E1's entry hash, `group.delegate`, sequence 1, the grant digest D1, Ka, and "approver"
- AND it contains the sentence that IdentiKey has not checked that the supplied history is the group's current history

#### Scenario: Page for an ended attempt
- GIVEN an attempt for A and E1 that is signed
- WHEN a browser sends `GET /group-approval/{request_id}`
- THEN the page says the entry was signed and has no control to approve

#### Scenario: Unknown request
- WHEN a browser sends `GET /group-approval/{a random UUID}`
- THEN the answer is 404

### Requirement: Fresh consent bound to one entry gates the managed signature

The OP SHALL sign a group entry with K only after a proof of consent
bound to that one attempt. An account session cookie SHALL NOT
authorize it and SHALL NOT be read by any route of the ceremony.

The consent transcript SHALL be the domain tag
`identikey-group-approval-consent-v1\n` followed by the account XID
(32 bytes), the request id (16), the group XID (32), the entry hash
(32), the `sign_digest` (32), K (32), the attempt's nonce (32), `iat`
and `exp` as 8-byte big-endian integers, one byte for the proof kind
(`0x01` a3, `0x02` dev), and the verifier commitment (32). The consent
digest SHALL be the SHA-256 of those 293 bytes. For account `11`×32,
request `22`×16, group `33`×32, entry hash `44`×32, sign digest
`55`×32, key `66`×32, nonce `77`×32, `iat` 1700000000, `exp`
1700000300, proof a3, and commitment `88`×32, the digest SHALL be
`cf1ade0648a105ffd2c0ae7466bae84d27607a33af2d3d5916f540e22b843156`.

For proof kind `a3`, the WebAuthn challenge of the attempt SHALL be
the consent digest: begin SHALL store an authentication state whose
challenge is that digest and SHALL return request options carrying it.
A test SHALL fail if the serialized authentication state has no
challenge at the place the OP writes it.

`POST /group-approval/finish/a3` SHALL read its clock once and SHALL
take steps F1 to F12 in one database transaction: lock the attempt
(`unknown-attempt`); it has not ended (`attempt-finished`); its proof
kind is `a3` (`wrong-proof`); the clock is before its `exp`
(`expired`); the entry hash, `sign_digest`, and consent digest
recomputed from the stored entry and row equal the stored ones; under
the custody row's lock the account is still at C2 with operational key
K (`account-not-managed`); under the credential row's lock the passkey
is the account's and not revoked, the challenge in the stored state
and the challenge in the assertion's client data both equal the
recomputed consent digest, and the assertion verifies with user
verification (`passkey-refused`); the blob opens for this account and
K (`key-unavailable`); the OP signs the recomputed `sign_digest` and
the signature verifies under K; the verifier's check of the entry with
that signature added, is approved or open (for a founding entry
`check_founding` with no bundle, for any other entry `check_entry`
against the stored chain verified again at the attempt's `iat`; for an
attempt begun with bare entry bytes the signed entry is those bytes
with this one signature and the one key K, and otherwise the stored
`Proposal` with the signature merged in wire order);
the audit is written; the row is ended as `signed` with the signature;
and the transaction commits before any answer. Revocation of the
passkey, a climb out of C2, or a change of the operational key that
commits first SHALL prevent the signature.

When the check of the merged entry is neither approved nor open, the
OP SHALL end the attempt as `failed` with the verifier's reason, SHALL
store and return no signature, SHALL answer `entry-rejected`, and
SHALL write the same audit rows with result `refused`.

A legacy, malformed, swapped-account, or wrong-key blob SHALL fail
closed, and the attempt SHALL stay unfinished.

A completed `a3` attempt SHALL write one `consent_log` row at access
level `a3` with proof kind `webauthn_assertion`, action
`group_approval`, result `signed`, the group's XID as audience and the
entry hash as purpose, and one `custody_events` row with ceremony `group_approval`
that names it.

The OP SHALL send the signature nowhere. `POST /group-approval/retrieve`
SHALL return it only to a caller that presents a verifier whose
SHA-256 is the attempt's verifier commitment, and SHALL answer
`unknown-attempt` for a wrong verifier exactly as for an unknown
request. For a signed attempt it SHALL return K, the 64-byte
signature, the profile `Signature`, and the profile `Proposal` with
the signature merged in wire order (§4.3), built from the stored row,
the same bytes each time. Otherwise it SHALL return the state
`pending`, `expired`, or `failed` and no signature.

#### Scenario: Approver signs after a bound assertion
- GIVEN an unfinished `a3` attempt for A and E1 signed by Kb, and a valid assertion for it
- WHEN the page posts that assertion to `finish/a3`
- THEN the answer is 200 with state `signed`
- AND retrieve with the right verifier returns a signature that verifies under Ka over E1's `sign_digest`, and a `Proposal` of E1 with the keys Ka and Kb that the verifier's check finds approved
- AND `consent_log` has one row for A with action `group_approval`, audience G, and purpose the entry hash of E1

#### Scenario: Assertion for another entry
- GIVEN unfinished `a3` attempts T1 for A and E1 and T2 for A and E1', and a valid assertion for T2
- WHEN a caller posts that assertion to `finish/a3` with T1's request id
- THEN the answer is `passkey-refused`, T1 has no state and no signature, and retrieve for T1 answers `pending`

#### Scenario: Assertion for an earlier attempt at the same entry
- GIVEN unfinished `a3` attempts T1 and T3, both for A and E1, and a valid assertion for T3
- WHEN a caller posts that assertion to `finish/a3` with T1's request id
- THEN the answer is `passkey-refused` and T1 has no signature

#### Scenario: Stale assertion
- GIVEN an `a3` attempt for A and E1 whose `exp` has passed, and a valid assertion for it made before `exp`
- WHEN a caller posts that assertion to `finish/a3`
- THEN the answer is `expired` and the attempt has no signature

#### Scenario: Cookie alone
- GIVEN an unfinished `a3` attempt for A and E1, and a request carrying A's valid `identikey_account` cookie
- WHEN that request posts to `finish/a3` with the request id and no assertion
- THEN the answer is a refusal, the attempt has no signature, and the blob was not opened
- AND the same request to `retrieve` with the right verifier answers `pending`

#### Scenario: Assertion used twice
- GIVEN an `a3` attempt that was finished with a valid assertion
- WHEN a caller posts the same assertion to `finish/a3` again
- THEN the answer is `attempt-finished` and the stored signature is unchanged

#### Scenario: Passkey of another account
- GIVEN an unfinished `a3` attempt for A and E1, and account C with its own passkey
- WHEN a caller posts an assertion by C's passkey over that attempt's options
- THEN the answer is `passkey-refused` and the attempt has no signature

#### Scenario: Passkey revoked before finish
- GIVEN an unfinished `a3` attempt for A and E1, a valid assertion for it, and A's passkey then revoked
- WHEN a caller posts the assertion to `finish/a3`
- THEN the answer is `passkey-refused` and the attempt has no signature

#### Scenario: Blob that does not open
- GIVEN an unfinished `a3` attempt for A and E1, and A's `managed_key_blob` replaced by the blob of another account
- WHEN a caller posts a valid assertion to `finish/a3`
- THEN the answer is `key-unavailable` and the attempt has no state

#### Scenario: Signature completes an entry the verifier refuses
- GIVEN R, a `group.roster` entry of G with parent E0, sequence 1, `actor` Kb, `drop` naming the member that holds Kb, an `exp` one hour after the test's clock, and `state` the digest of the resulting state, which has one owner
- AND R signed by Kb alone is open, because the roster rule `2 of owner` is not met (`rule-not-met`), so begin admits it for A
- AND R signed by Ka and Kb meets the rule and the guard of §8.3 and then fails the lockout guard of §8.4, because every rule still needs 2 of the 1 owner left (`lockout-k-above-holders`)
- WHEN A's attempt for R is finished with a valid assertion
- THEN the answer is `entry-rejected` with reason `lockout-k-above-holders`, the attempt is `failed`, and retrieve returns state `failed` and no signature
- AND `consent_log` has one row for A with action `group_approval` and result `refused`

#### Scenario: Proposer's first signature
- GIVEN an unfinished `a3` attempt for A and the bare entry E1p of the scenario "Proposer with no signature yet"
- WHEN it is finished with a valid assertion
- THEN the answer is 200 with state `signed`
- AND retrieve returns a `Proposal` of E1p with the one key Ka, whose signature verifies under Ka over E1p's `sign_digest`, and which `check_entry` against G's state refuses as `rule-not-met`, so it is open

#### Scenario: Wrong verifier at retrieve
- GIVEN a signed attempt for A and E1
- WHEN a caller sends `retrieve` with its request id and another verifier
- THEN the answer is `unknown-attempt`

#### Scenario: Sole managed owner founds a group
- GIVEN an unfinished `a3` attempt for A and the founding entry F0 of the scenario "Founding entry of a sole managed owner"
- WHEN it is finished with a valid assertion
- THEN the answer is 200 with state `signed`, and no bundle was read
- AND retrieve returns a `Proposal` of F0 with the one key Ka that `check_founding` finds approved for GF

#### Scenario: Consent digest vector
- WHEN the consent digest is computed for the fixed inputs above
- THEN it is `cf1ade0648a105ffd2c0ae7466bae84d27607a33af2d3d5916f540e22b843156`

### Requirement: The development stand-in is marked and cannot cross

When `IDENTIKEY_DEV_LOGIN` is exactly `1`, an attempt begun with proof
kind `dev` SHALL be finished by `POST /group-approval/finish/dev`,
which takes the request id and the consent digest that begin returned
and takes the steps of `finish/a3` with one difference: in place of
the passkey steps, the presented digest equals the consent digest
recomputed from the row (`wrong-digest`). The proof kind SHALL be
fixed at begin and SHALL be part of the consent transcript.
`finish/a3` SHALL refuse a `dev` attempt and `finish/dev` SHALL refuse
an `a3` attempt (`wrong-proof`). A `dev` attempt SHALL hold no
WebAuthn state. A completed `dev` attempt SHALL write one
`custody_events` row with ceremony `group_approval_dev` and SHALL
write no `consent_log` row. The page and the stored row SHALL mark it
`dev`.

#### Scenario: Dev begin without the flag
- WHEN a client begins with proof `dev`
- THEN the answer is `proof-unavailable` and no row is stored

#### Scenario: Dev finish without the flag
- WHEN a client sends `POST /group-approval/finish/dev` with any body
- THEN the answer is 404

#### Scenario: Dev row left behind
- GIVEN a `dev` attempt for A and E1 stored while `IDENTIKEY_DEV_LOGIN` was `1`, and the server then started without it
- WHEN a caller posts to `finish/dev` with its request id and consent digest
- THEN the answer is 404
- AND WHEN a caller posts a valid assertion by A's passkey to `finish/a3` with that request id
- THEN the answer is `wrong-proof` and the attempt has no signature

#### Scenario: Dev attempt signs
- GIVEN `IDENTIKEY_DEV_LOGIN=1` and an unfinished `dev` attempt for A and E1 signed by Kb
- WHEN a script posts the request id and the returned consent digest to `finish/dev`
- THEN the answer is 200, retrieve returns a signature that verifies under Ka over E1's `sign_digest`
- AND `custody_events` has one row for A with ceremony `group_approval_dev` and `consent_log` has no row for this attempt

#### Scenario: Dev route given an a3 attempt
- GIVEN `IDENTIKEY_DEV_LOGIN=1` and an unfinished `a3` attempt for A and E1
- WHEN a caller posts its request id and consent digest to `finish/dev`
- THEN the answer is `wrong-proof` and the attempt has no signature

#### Scenario: Dev finish with another attempt's digest
- GIVEN `IDENTIKEY_DEV_LOGIN=1` and unfinished `dev` attempts T1 for E1 and T2 for E1'
- WHEN a caller posts T1's request id with T2's consent digest to `finish/dev`
- THEN the answer is `wrong-digest` and T1 has no signature

### Requirement: One managed key, three payloads, kept apart by shape

The managed operational key SHALL sign exactly three kinds of message:
the identikey-auth signing payload, the Mjolnir session bind, and, in
the group approval ceremony, a group entry's `sign_digest`. The first
two SHALL never be 32 bytes long. The responder's signing path SHALL
refuse to sign a payload of exactly 32 bytes. A unit test beside the
bind's builder SHALL show that the smallest bind the responder admits
is longer than 32 bytes, and a unit test at the one call to the
identikey-auth payload's builder SHALL show the same for the smallest
Challenge the responder admits. The group approval module SHALL have
one function that calls the managed signer, and it SHALL take a
decoded entry and sign that entry's `sign_digest`.

The custody statement of the group witness SHALL go on listing every
managed account key as held (profile 10.1). This ceremony SHALL NOT
remove a key from it and SHALL NOT be described as making a group
independent of the operator.

#### Scenario: Bind bytes are never a digest
- WHEN `bind_signing_bytes` is given the smallest bind the responder admits
- THEN its output is longer than 32 bytes

#### Scenario: Challenge payload is never a digest
- WHEN the identikey-auth signing payload is built for the smallest Challenge the responder admits
- THEN its output is longer than 32 bytes

#### Scenario: Responder refuses a 32-byte payload
- WHEN the responder's signing path is given a payload of exactly 32 bytes
- THEN it signs nothing and returns an error

#### Scenario: Managed key still reported as held
- GIVEN a signed attempt for A and E1
- WHEN the witness's custodian is asked about Ka
- THEN Ka is in `held`
