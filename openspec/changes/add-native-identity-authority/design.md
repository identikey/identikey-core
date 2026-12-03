# add-native-identity-authority

Initial architecture: Fable 5.2; reconciliation: Sol, 2026-12-03. Fresh independent review owed.
Parent DECISION 1 and `steer.md` settle F1–F5; section 16 retains the alternatives as decision rationale, not open questions.

This file is the contract for the authority history of a personal
identity that `identikey-desktop` creates and controls. It fixes bytes
and rules. It builds nothing: the verifier is `identikey-core-quf.4`
(`add-personal-state-chain-profile`, in `identikey-protocol`), and the
wallet, store, and login work come after that.

Three kinds of statement appear below, and each is marked.

- **Inherited.** Decided before this change. Kept, with the bytes made
  exact.
- **Chosen here.** A profile choice this draft makes and a reviewer may
  change. It can be changed until the first identity is saved.
- **Fork.** A choice this draft does not make alone. Section 16 lists
  each one with the sources and the options. The text above it is
  written under the recommended option so the contract is complete.

## 1. Sources

Read for this draft, at core `f3b67f8`, protocol `94f7209`, desktop
`42d8fd7`, recrypt `0be9ed9`.

- `identikey-protocol/crates/identikey-auth/src/state.rs`, `key.rs`,
  `cbor.rs`, `algorithm.rs`, `signer.rs`, `tests/pq_state.rs`: state
  chain version 1.
- `identikey-protocol/crates/identikey-wallet/src/basic.rs`: the wallet
  identity (Ed25519, optional ML-DSA-87, BLAKE3 fingerprint).
- `identikey-desktop/src-tauri/src/wallet.rs` and `identity.rs`: the
  local control wallet and the separate device key.
- `bc-components` 0.31.1 `src/id/xid.rs`,
  `src/signing/signing_public_key.rs`, `src/mldsa/`, and `bc-tags`
  0.12.0: how a XID is computed from a key.
- `identikey-protocol/docs/standards/identikey-group-v1.md` sections
  2.1, 9.2, 16.1: the strict Ed25519 profile, replaced keys, and why a
  group XID is not a key.
- Core `docs/ARCHITECTURE.md` ADR-001, ADR-007, ADR-008,
  `docs/native-self-custody.md`, `openspec/specs/pq-state-chain/spec.md`,
  `openspec/specs/xid-resolution/spec.md`, beads `identikey-core-quf`,
  `-pgz`, `-zan.5`, `-29v`.

## 2. What this defines

**State chain version 2**: one chain of records per XID. The chain is
the only thing that says who controls a native identity and which keys
may authenticate as it. A XID document, a provenance mark, and a key
lookup at the OP are read from the chain's accepted head. None of them
can move it.

Version 1 (`pq-state-chain`, ML-DSA-65, domain `identikey-pq-state/v1`)
is unchanged. Version 2 does not rename it, extend it, or accept its
records. Section 12 says how the two stay apart.

## 3. Identity

**Inherited** (ADR-001, `identikey-core-pgz`): the XID is SHA-256 of the
CBOR encoding of the inception public signing key, and it never changes.
This draft does not substitute a hash of the genesis record.

**Exact bytes.** For a native identity the inception key is the Ed25519
control key of the genesis record. The XID is

    SHA-256( d9 9c 56 82 02 58 20 || K )

where `K` is the 32-byte Ed25519 public key. The seven bytes are the
dCBOR head of `40022([2, bstr(32)])`: tag 40022 (`signing-public-key`),
an array of two, the discriminator 2 for Ed25519, and a 32-byte string.
This is what `bc-components` 0.31.1 `XID::new` hashes
(`SigningPublicKey::to_cbor_data`), so a `bc-xid` document built on the
same key has the same XID. The preimage is always 39 bytes.

For the RFC 8032 section 7.1 test 1 key
`d75a9801…f707511a`, the XID is
`8ea1d461d8324061bfb28d9da1f7b7036821b11f62c5fb2cf56b8fa510370742`.
`vectors/crosscheck` printed that value from `bc-components` itself, and
`vectors/gen_vectors.py` recomputes it.

**Four hashes that are not each other.** All four exist in the code
today, over the same key. Only the first is the identity.

| Name | Bytes hashed | Hash | Value for the test key |
|---|---|---|---|
| XID | `d99c5682025820 ‖ K` | SHA-256 | `8ea1d461…10370742` |
| Wallet fingerprint (`BasicIdentity.fingerprint`) | `K` | BLAKE3 | `6c310412…fd0f0062` |
| Auth fingerprint (`ClassicalPublicKey::fingerprint`) | dCBOR `{"alg":"ed25519","key":K}` | BLAKE3 | `02346c00…60a43b4f` |
| Version 1 XID formula applied to this key | dCBOR `{"alg":"ed25519","key":K}` | SHA-256 | `ee2a9566…5e103643` |

The last row is what `xid_for_control_key` would give if it were widened
from `PqPublicKey` to a classical key. It is not a XID of anything, and
version 2 never computes it. The wallet fingerprint stays a display
value of the wallet. Nothing in a record or a proof carries it in place
of the XID.

**Chosen here:** the inception key and the first control key are the
same key. The wallet has one Ed25519 key, and a separate inception key
that is used once could not be shown to have been destroyed.

What follows from an Ed25519-derived XID is stated in section 14. It is
the largest limit of this contract and it cannot be changed for an
identity once the identity exists (fork F1).

## 4. Encoding

Every byte string this contract hashes or signs is canonical CBOR in the
subset `identikey-auth/src/cbor.rs` already implements: unsigned
integers, byte strings, text strings, definite-length arrays, and maps
with text keys. Integers are in the shortest form. Map keys are sorted
by their encoded bytes and do not repeat. There are no tags, floats,
negative integers, or indefinite lengths. A decoder rejects anything
else, rejects trailing bytes, and requires that re-encoding the decoded
value gives the same bytes.

The XID preimage in section 3 is the one place a tag appears, and it is
built as a fixed prefix, not by this codec.

## 5. Record

The unsigned record is one map. All text below is literal.

    { "v": 2,
      "xid": bstr(32),
      "seq": uint,                      ; 1 for genesis
      ?"prev": bstr(32),                ; absent at seq 1, present after
      "control": {
        "classical": { "alg": "ed25519", "key": bstr(32) },
        ?"pq":       { "alg": "ml-dsa-87", "key": bstr(2592) },
        ?"next":     bstr(32)           ; pre-rotation commitment, section 9
      },
      "operational": [ * {
        "alg": tstr, "key": bstr, "privileges": [ * tstr ],
        ?"not_before": uint, ?"not_after": uint } ],
      ?"document": bstr(32)             ; projection, section 13
    }

In canonical order the top-level keys are `v`, `seq`, `xid`, `prev`,
`control`, `document`, `operational`.

Shape rules. A record that breaks one is `malformed`.

1. `v` is read first. A value other than 2 is handled by section 10 and
   no other field is read as version 2.
2. No key appears at any level other than the ones shown.
3. `xid` and `prev` are 32 bytes. `seq` is at least 1. `prev` is absent
   exactly when `seq` is 1.
4. `control.classical.alg` is `ed25519`, and the key is 32 bytes that
   pass the key check of section 7. `control.pq`, when present, has
   `alg` `ml-dsa-87` and a 2,592-byte key. `control.next`, when present,
   is 32 bytes. There is no threshold field. The rule is fixed: every
   control key present signs.
5. `operational` has at most 16 entries. `alg` and each privilege are 1
   to 32 bytes of text. `key` is 1 to 4,096 bytes. An entry has at most
   8 privileges, in strictly ascending order of their UTF-8 bytes, so
   none repeats. Entries are in strictly ascending order of the pair
   (`alg` bytes, `key` bytes), so no key is listed twice.
6. An operational `alg` this contract knows is checked: `ed25519` is 32
   bytes passing the key check; `p256` is a 33-byte SEC1 compressed
   point on the curve; `ml-dsa-87` is 2,592 bytes. An `alg` or a
   privilege it does not know is carried and gives the key nothing this
   reader acts on. A reader therefore keeps following control when a
   later writer adds a device algorithm or a privilege.
7. When both are present, `not_before` is less than `not_after`. Both
   are seconds since the Unix epoch.
8. The unsigned record is at most 65,536 bytes.
9. No control key of the record is also one of its operational entries
   (same `alg`, same bytes). This one is reported as `role-overlap`.

The only privilege this contract defines is `auth`: the key may
authenticate as the identity. What a login must bind is the browser
approval profile (`identikey-core-quf.2`).

## 6. Digest, signatures, stored forms

**Digest.** SHA-256 of the unsigned record bytes. It names the record.
Two byte strings with the same digest are the same record, whatever
signatures travel with them.

**Signing payload.** Canonical CBOR of the two-element array

    [ "identikey-state/v2", bstr(unsigned record) ]

Ed25519 signs those bytes directly (pure Ed25519, RFC 8032). ML-DSA-87
signs them with ML-DSA.Sign of FIPS 204, pure (not HashML-DSA), with an
empty context string. Hedged and deterministic signing both verify.

A signature under this payload means one thing: the key assents to this
record. It is used both for the predecessor's authorization and for an
incoming key's proof of possession. The record names its `prev` and
`seq`, so a signature cannot be moved to another place in any chain.

**Signed record.** The form that is stored and passed between parties:

    { "record": bstr(unsigned record),
      "sigs": [ * { "alg": tstr, "sig": bstr } ] }

`alg` is `ed25519` (64-byte signature) or `ml-dsa-87` (4,627 bytes). At
most 4 entries; any order. A required key is satisfied when one entry of
its algorithm verifies under it. An extra or failing entry is ignored
when every required key is satisfied.

**Checkpoint.** `{ "xid": bstr(32), "seq": uint, "digest": bstr(32) }`.
A checkpoint is a statement by whoever holds it. It carries no
signature in this contract.

## 7. Keys and algorithms

| Role | Algorithm | Public key | Signature |
|---|---|---|---|
| Control, classical | Ed25519 | 32 bytes | 64 bytes |
| Control, post-quantum (optional) | ML-DSA-87, FIPS 204 | 2,592 bytes | 4,627 bytes |
| Operational | `ed25519`, `p256` (33 bytes), others carried | | not used on records |

Ed25519 keys and signatures are checked under the strict profile of
`identikey-group-v1` section 2.1: the key is a canonical encoding of a
point that does not have small order, `S` is canonical, `R` decodes and
does not have small order, and the equation is checked without the
cofactor by comparing encoded bytes. This is `verify_strict` in
`ed25519-dalek` 2.x plus the canonical-key check.

ML-DSA-65 and ML-DSA-44 are not control algorithms in version 2. A
record naming one is malformed. An identity that wants ML-DSA-65
control is a version 1 identity with a version 1 XID.

**Chosen here:** with a post-quantum key present, control is the
conjunction. Both keys sign every record. Either algorithm failing
alone does not hand over an established hybrid chain at a verifier that
holds its accepted hybrid checkpoint. This does not protect first contact
from a forged or second genesis under the Ed25519 inception key (section 14).
Losing either key ends the
ability to change it. In sole custody both keys sit in one wallet file,
so the second loss mode adds little that is new.

## 8. Roles

**Control keys** authorize records. They do nothing else under this
contract. They do not sign logins.

**Operational keys** authenticate. A signature by an operational key is
never counted toward a record, whatever it signs and however it is
labelled in a signed record. That is the whole of the rule "an
operational signature cannot alter control": the successor check in
section 9 asks only for control keys of the parent and of the record.

The two sets never meet in one chain:

- a key that is or was a control key of the chain is never listed as
  operational;
- a key that is or was operational is never named as control;
- a control key the chain has replaced is never named as control again.

Role equality is raw public-key byte equality, independent of `alg`,
including unknown operational algorithm labels. Signature verification still
uses (`alg`, bytes), but relabelling control bytes under another algorithm
does not evade separation.

These are checked against every ancestor of the record (section 9,
successor rule 3). An operational key that was removed may be listed again; a
control key authorizes that like any other change.

The desktop wallet's Ed25519 key is the control key. The device key in
`identity.rs` (hardware P-256 where there is one, otherwise an Ed25519
seed in the OS keychain) is an operational key with `auth`. Distinct
keys on one machine are still one compromise domain; this contract
separates what each key can do, not where it lives.

An incoming operational key does not sign the record. **Chosen here:**
a login names the XID it is for, and the verifier goes from the XID to
the head to the key (section 13), never from a key to a XID. A person
who lists a key they do not hold gains nothing by it.

## 9. Genesis and successors

A record is checked against its ancestors only: the accepted records
from sequence 1 to its parent. Nothing else in a verifier's state
changes whether it is valid. The checks run in the order given and the
first failure is the reason reported.

### Genesis (`seq` 1)

1. `xid` equals the XID of `control.classical.key` by section 3.
   Otherwise `xid-mismatch`.
2. Every control key of the record signs it. Otherwise
   `missing-possession`.

`control.next`, `control.pq`, and `document` may all be present.

### Successor (`seq` above 1)

A verifier's state is for one XID. A candidate that names another XID
is `xid-mismatch`. Let P be the parent: the accepted record at
`seq - 1`, whose digest equals `prev`. If there is no such record the
candidate is `unlinked` and nothing changes.

1. **Post-quantum control is not removed.** If P has `control.pq`, the
   record has `control.pq`. Otherwise `pq-removed`. The key may change
   under rules 4 and 5.
2. **Pre-rotation.** If P has `control.next`, one of these holds, or the
   reason is `commitment-violated`:
   - the record's control keys equal P's and its `next` equals P's; or
   - the commitment of the record's control keys equals P's `next`.
     The record may then carry a new `next` or none.

   The commitment of a control map is SHA-256 of the canonical CBOR of
   `[ "identikey-state/v2/next", K ]`, where K is the map without its
   `next` entry.

   If P has no `next`, the record may add one.
3. **No return and no crossing of roles.** A control key of the record
   that is not a control key of P has not been a control key or an
   operational key of any ancestor. An operational key of the record
   has not been a control key of any ancestor. Otherwise
   `key-reintroduced`.
4. **Authorization.** Every control key of P signs the record.
   Otherwise `missing-authorization`.
5. **Possession.** Every control key of the record that is not a
   control key of P signs the record. Otherwise `missing-possession`.

What these give:

- An operational change is a record whose control map is unchanged,
  signed by the control keys.
- A control rotation needs the old keys and the new ones.
- Adding ML-DSA-87 needs the Ed25519 key and the new ML-DSA-87 key.
- Once ML-DSA-87 is present, no record is valid without an ML-DSA-87
  signature by the parent's key. No set of classical signatures can
  remove it, replace it, or extend the chain.
- With a commitment in force, the current keys alone cannot rotate
  control and cannot drop or change the commitment. They can still
  change operational keys. Pre-rotation protects who controls the
  identity next **for verifiers holding the committing record**, not what
  the current key can do today. A fork at/below the record adding `next`
  can omit it for a verifier that has not seen that record. The inception
  key can also sign a second genesis without `next` for first contact,
  even if the real genesis committed. Holders of the real chain report
  conflict, not a safe branch selection. Enabled writers therefore put
  `next` in the record bringing each control key into office (genesis
  for the inception key); this reduces late-commitment exposure but
  cannot remove the inception/first-contact limit.

### Pre-rotation: support and enablement

**Inherited** (ADR-008, steer 2026-12-03): support is required before
the first C4 release, and it is enabled only when the successor is in
separate custody and a recovery path exists.

Support is rule 2 above. It is always enforced by a verifier, and
`vectors` exercises it. Reserving the field would not be support.

Enablement is the writer's. A wallet does not write `next` unless the
release policy's conditions hold (`identikey-core-quf.3`). A verifier
cannot see where a successor key is kept, so no verifier rule depends
on it.

**Chosen here**, and fork F3: a rotation under a commitment needs the
current keys and the committed keys. The committed keys alone are not
enough. The commitment adds a requirement and never a second way in.
The cost is that losing the current key while holding the successor
leaves the identity unable to rotate. Letting the successor act alone
is superseding recovery (`identikey-core-wzr`), and it is not defined
here.

## 10. A later version

A reader of version 2 will one day meet version 3. It must neither
keep trusting a head that has been replaced nor let anyone freeze an
identity by sending a record with a large number in `v`.

A byte string whose `v` is above 2 is a **handoff** when all of these
hold:

- it is canonical CBOR in the subset of section 4, a map, at most
  65,536 bytes;
- it has `xid` (32 bytes), `seq`, and `prev` (32 bytes), read as in
  version 2, and no other field is interpreted;
- `prev` is the digest of an accepted version 2 record P, `seq` is P's
  plus one, and `xid` is the chain's;
- P has no `control.next`. A handoff while a commitment is outstanding is
  rejected as `commitment-violated`, even if every current key signs.
  The writer must first perform an ordinary version 2 rotation to the
  committed successor under section 9, with current and incoming signatures;
- every control key of P signs the canonical CBOR of
  `[ "identikey-state/v2/handoff", bstr(those bytes) ]`.

A valid handoff is a valid candidate at its sequence, like a successor.
At the position after the head it puts the verifier in the state
`superseded`: the chain's authority has moved to a version this reader
cannot read, so the reader reports no authority. That state is durable.
A reader that implements the later version continues from the same
stored evidence.

Anything else with `v` other than 2 is `unsupported-version` and
changes nothing. A signature under the ordinary payload of section 6
does not make a handoff.

This constrains the handoff carrier to canonical section-4 CBOR and
the 65,536-byte limit as well as the fields and authorization above.
Beyond those carrier constraints, this binds later versions to three things: the four fields above stay
where they are, a version that follows version 2 is entered only by a
handoff, and a version that accepts a parent with `next` enforces that
commitment. Version 2 conservatively refuses a handoff while `next` is
outstanding; it does not trust an unknown-version promise to preserve it.
It binds them to nothing else. Version 2 has no rule for
entering it from version 1.

## 11. Verifier

A verifier keeps, per XID, durably:

- the **chain**: every accepted record with the signatures that
  satisfied it, from genesis to the head;
- the **status**: `active`, `superseded`, or `conflict`;
- the **handoff**, when one was accepted;
- the **evidence**: every valid rival it has been shown, with
  signatures, and the lowest sequence at which one stands (`fork_seq`);
- a **pin**, when its caller supplied a checkpoint.

It never deletes a record or moves the head back. It accepts a record
only when it holds every ancestor. There is no acceptance from a
checkpoint without the records before it.

Nothing writes this state except the rules below. Bytes from a resolver
or a server are candidates like any others.

### One candidate

Given a signed record and the policy input `classical_sound`:

1. Decode. A malformed signed record or record is rejected.
2. If its digest is that of a record already in the chain, the handoff,
   or the evidence, the outcome is `duplicate` and nothing changes.
3. If a pin is pending (the chain is shorter than its sequence), an
   ordinary observation returns `pin-required`, before candidate validity;
   it neither stores a prefix nor retains a rival. The caller may submit
   that evidence again after successful pinned admission. Inside a pinned
   run, a candidate not exactly at the next sequence returns
   `pin-noncontiguous`. Then check it as genesis, successor, or handoff (sections 9 and 10). An
   invalid candidate is rejected with its reason and nothing changes.
   It is never evidence.
4. Apply the classical-soundness rule below.
5. If its sequence is already occupied by a different record (an
   accepted record, or the handoff after the head), it is a **rival**.
   It is added to the evidence, `fork_seq` becomes the lower of its
   sequence and the old value, and the status becomes `conflict`. The
   outcome is `conflict`, or `retained` when the status already was.
6. Otherwise it stands at the position after the head. If the status is
   not `active` it is rejected as `frozen`. If a pin names this sequence
   with another digest it is rejected as `pin-mismatch`. Otherwise it is
   accepted: a successor becomes the head, a handoff sets `superseded`.

### Authority

The verifier names an authority only when the status is `active`: the
head record. In `superseded` and `conflict` it names none, for control
and for every operational key. `conflict` does not end in version 2.

An operational key may authenticate at time `t` when the status is
`active`, the head lists it with `auth`, and `t` is within its window
(`not_before` ≤ `t` < `not_after`, each bound applying when present).

### Rivals

Two different valid records at one sequence are a conflict, at any
depth, in any order of arrival, whoever signed them. That includes a
second genesis signed by the inception key, a rival signed by a control
key the chain replaced later, and a handoff beside a successor.

**Chosen here**, and fork F2. The reasons:

- It is the existing rule (`pq-state-chain` "Two valid successors are
  not a winner", ADR-007 "fail closed, do not pick a winner"), carried
  to every depth by keeping the whole chain. Version 1 saw only a
  sibling of its head, so its answer depended on when the rival came.
- The outcome depends on which records a verifier has been shown and
  not on their order. Two verifiers shown the same records agree. With
  only the records to go on, no rule that picks a branch can have that
  property: the two branches are signed by the same keys, and nothing
  in them says which one the owner meant.
- It fails closed. A verifier that reached the thief's branch first is
  not held to it once it is shown the owner's.

The cost is stated in section 14: a key that was ever a control key can
still freeze the identity, at any verifier it can reach, by signing a
rival at a sequence where it was in office. Replacing the key does not
take that away.

A rotation the commitment forbids is invalid, so it is not a rival
(scenario `uncommitted-successor-is-not-a-rival`). That is what
pre-rotation buys against this cost, and it is limited to rotations.

An invalid record, a repeat, and a record whose parent the verifier
does not hold are never rivals. A verifier does not claim to notice a
branch nobody showed it.

### Classical soundness

`classical_sound` is the verifier's own policy: whether it still treats
Ed25519 signatures as evidence. It is an input, as in version 1.

A candidate is **classically authorized** when it is a genesis, or its
parent has no `control.pq`. Every other candidate needed an ML-DSA-87
signature by the parent's key.

When `classical_sound` is false:

- a classically authorized candidate is not accepted and is not
  evidence. It is rejected as `classical-unsound`. A forger who can
  sign for an Ed25519 key can produce any number of them;
- records already in the chain stay. The stored chain is the
  checkpoint;
- a head with no `control.pq` gives no authority;
- a head with `control.pq` still accepts successors, which need the
  ML-DSA-87 key. Its Ed25519 signatures are still required and still
  checked. What a classical operational key is worth at that point is
  for the profile that relies on it, not this contract.

### Pin

A caller that trusts a checkpoint from somewhere else gives it to the
verifier as a pin. The chain then holds that digest at that sequence or
nothing. Pins may only be installed on an empty active verifier. Repeating
the identical installed pin is `duplicate`; attempting another pin is
`pin-immutable`. With no installed pin and any stored chain, conflict or
superseded state, installation is `pin-install-nonempty`, whether the pin
is below, at (matching or mismatching), or above the head. None changes
state. The caller must retain an existing verifier rather than rewrite it
through a pin. A caller-requested pinned run without a pin, or on a
non-active state, returns `pin-missing`.

With `classical_sound` false, a pin is the only way in for a verifier
with no record. The caller supplies, in one call, the contiguous run of
records from the first one the verifier lacks to the pinned record. The
verifier checks every record as usual, requires the last digest to equal
the pin, and accepts the whole run or none of it. A pending pin suppresses
all authority. Ordinary single-record observations cannot populate a prefix
below the pin: they return `pin-required`. The run is checked against a
private trial state; every input must be the next contiguous sequence and
produce `accepted`. A bad signature, link, commitment, or final digest
leaves every durable field unchanged. Only after every check passes may
the chain, pin, signatures and status be committed atomically, before any
authority or success is exposed. A pin cannot replace an existing pin or
rewind/overwrite a stored prefix, superseded state, or conflict evidence. Where a pin comes from
is the caller's affair. This contract defines no service, timestamp, or
witness that issues one.

### Durability

The verifier stores a record and its signatures, and flushes, before it
answers that the record is accepted, and before it acts on the new
head. The same holds for a rival and the change to `conflict`. After a
restart the verifier answers from what it stored. A restore from an
older copy is a lower bound on the head, not the head: the chain it
holds is still valid history, and it may be behind.

### What the verifier does not do

It does not fetch. It does not decide freshness: its head is the latest
record it was shown. A relying party that needs to know there is
nothing newer reads resolvers under ADR-007, which this change leaves
as it is, including the requirement for C3 and C4 of at least two
declared resolver hosts with one outside the operator's domains. There
is no exemption here for a deployment where the OP is the only
resolver.

## 12. Version 1 and version 2 side by side

A verifier that implements both keeps one chain per XID, of one
version. Once it holds a version 2 record for a XID it rejects version
1 records for that XID, and the reverse. A version 1 migration record
(`elect` plus an ML-DSA-65 key) is therefore never a second head for a
native identity. Native identities do not use the version 1 migration.

Application enrollment MUST bind each XID to one authority mode before
accepting authority: native-v2 or existing hosted/document-governed. A XID
already bound to hosted/document authority rejects v2 genesis and successors;
a native-v2 binding rejects hosted/document-governed takeover, even when
signatures self-certify. Seeing a v2 genesis does not migrate an account.
quf.6 owns the durable authority-mode binding, atomic initial enrollment and
collision rejection; cryptographic record validity alone is not enrollment.

The two XID constructions cannot produce the same preimage: version 1
hashes a map that begins `a2`, version 2 hashes bytes that begin `d9`.

## 13. Projections

**XID document.** **Chosen here**, and fork F4: the chain commits to the
document's bytes. When the head has `document`, the identity's XID
document is exactly the byte string whose SHA-256 is that value, and no
other **that also passes the validation below**. When the head has none, no XID document is current for the
identity. The document carries what ADR-007 puts in it, including the
declared resolvers, so changing the resolver set is a record signed by
the control keys.

Before a resolver or client presents committed bytes as the current document,
it MUST check the exact-byte digest against the accepted head, decode the
bytes as a supported canonical `bc-xid` document with its validating decoder,
require its XID to equal the
chain XID. No independent document signature is required for native currency:
the accepted record's required control signatures authorize the exact document
digest. Decode with the equivalent of `XIDVerifySignature::None`; optional
inception or other envelope signatures are not authority inputs, and their
absence does not invalidate a current projection. In particular no retired
inception private key must be retained to sign a post-rotation document.
A correct digest of malformed bytes or a document for another XID
is not a valid projection. Missing, invalid, or unsupported document bytes
produce an unavailable projection; no resolver declaration or authentication
authority may be inferred from them. Record acceptance itself does not
require fetching the optional document, and the chain remains the sole
authentication authority. Document privileges never override the head.
The concrete document codec and valid/malformed/wrong-XID fixtures are
quf.4 publication/verifier obligations before document resolution is enabled.
The placeholder document commitment in these record fixtures checks binding
only and is deliberately not evidence of document validation.

A provenance mark inside the document does not order anything for a
native identity. Sequence does. A reader that knows only `bc-xid` still
parses the document and sees a valid XID, and it cannot tell a current
document from an older one. That is the reader's position today for any
document it has no newer copy of.

The document's own signature is not authority. A document that verifies
under some key and is not the one the head commits to is not current.

`/.well-known/xid/{xid}` keeps returning document bytes. How a resolver
serves chain records is not defined here.

**Key lookup.** The OP, and any verifier, answers "may this key
authenticate as this XID" from the accepted head (section 11). It keeps
no map from a key to a XID that a signature alone can write. A valid
signature by an unknown key creates nothing.

**Tokens.** The XID, a key fingerprint, and a record digest are
correlatable across relying parties. Whether any of them appears in a
token is ADR-009's and the browser profile's decision. This contract
puts none there.

## 14. Limits

These are properties of the contract, not defects to be fixed in the
verifier.

**First contact.** A verifier with no record accepts the first valid
chain it is given. It cannot know of a branch it was not shown, and it
cannot know the chain is current. Scenario
`first-contact-sees-one-branch`.

**A stale verifier.** A verifier stopped at an old head honours the
operational keys of that head until it is shown more. Shown a rival of
a record it has not yet seen, it accepts the rival, and it reports the
conflict when it is shown the other. Scenario
`stale-verifier-then-both`.

**Replaced control keys.** A control key, once replaced, can no longer
extend the chain, and nothing it lists can authenticate at a verifier
that has the replacement. It can still sign a rival at any sequence
where it was in office, and a verifier shown that rival reports a
conflict for good. With no commitment in force that includes a rival
rotation. It can also show a verifier on first contact its own branch
from that sequence on. Nothing in version 2 clears a conflict.

**The inception key.** It is the first control key. Its holder can
sign a second genesis at any later time. A verifier that holds the
real chain reports a conflict. A verifier on first contact that is
shown only the second genesis accepts it. A XID that is the hash of a
key cannot rule this out; a XID that is the hash of the genesis record
could, and that construction was considered and not chosen
(`identikey-core-pgz`, `identikey-group-v1` section 16.1).

**Commitment limits.** Pre-rotation applies only after a verifier holds a
record carrying it. A fork at or below a late commitment can omit `next`;
a second genesis can always omit it at first contact under the inception
key. A verifier holding the genuine commitment freezes on valid conflicting
evidence rather than accepting that branch. See the `commitment-added-late-*`
and `second-genesis-omits-commitment-*` scenarios. Pre-rotation is not an
unconditional global takeover-prevention guarantee.

**Wrong pin.** An installed pin is immutable. If its digest cannot be met,
this verifier has no authority for the identity permanently; the protocol
provides no reset-to-another-pin operation. External trust recovery requires
a separately reviewed bootstrap procedure, not erasing conflict or history.

**Ed25519 and a later break.** The XID commits to an Ed25519 key and to
nothing else. When Ed25519 signatures stop being evidence:

- an identity that never added ML-DSA-87 has no authority at any
  verifier, and cannot add it then;
- an identity with ML-DSA-87 keeps its authority at every verifier that
  stored the record which added it while Ed25519 was sound, and at a
  verifier given a pin for that record or a later one;
- a verifier with no record and no pin can accept nothing for any
  native identity, including one that had ML-DSA-87 from genesis. A
  forger can make a genesis for the same XID with a different
  ML-DSA-87 key.

The verifier must stop treating classical signatures as sound **before**
a forger presents a rival. If it accepts a forged classically authorized
rival while `classical_sound` remains true, the conflict is permanent even
after the policy flips, including for hybrid-from-genesis identities.

Adding ML-DSA-87 protects the future of the chain at verifiers that
already hold it. It does not make the earlier records post-quantum
evidence, and it does not give a new verifier a way in.

**One writer.** The contract assumes one author of records per
identity. A second copy of the wallet that writes from an older head
creates a rival, and the result is a conflict that does not clear.

## 15. Writer duties

Not checked by a verifier. They are requirements on the wallet and are
owed by the nodes that build it.

- Before it signs a record, the writer holds the current head and
  writes `prev` from it. It stores the signed record durably before it
  gives the record to anyone.
- A wallet restored from a backup does not sign a record until it has
  the chain's current head from the places the identity publishes to.
  If it cannot get one, it does not write.
- The control secret is read from the wallet for each signature and is
  not kept in memory between them. The desktop already caches only
  public data while unlocked.
- A device key is replaced by a record. The software does not swap an
  enrolled key for another backend's key on its own.
- `next` is written only under the release policy's conditions, in the
  record that brings the control key into office, including genesis when
  enabled from inception. A writer never commits to its own current key set
  (which would let that set consume/drop the commitment) or, under a hybrid
  parent, to a successor without ML-DSA-87 (which could never satisfy the
  no-downgrade rule). The writer must validate the revealed successor and
  have a usable separate custody/recovery arrangement before committing.
- The full chain with signatures is kept in more than one place.
  Copies of the history are public verification data. They are a
  different thing from copies of the wallet.

## 16. Decisions and alternatives

Parent DECISION 1, recorded in `steer.md`, selects option (a) for F1–F4
and the hybrid AND rule for F5. The alternatives below document reversal
costs and are not pending decisions.

**F1. A post-quantum inception key.** Section 14 shows that an
Ed25519-derived XID gives a new verifier no way in after a classical
break, even for an identity with ML-DSA-87 at genesis. `pgz` already
allows "a post-quantum inception key" for new identities.
- (a) *Recommended for this change:* Ed25519 inception only, limits
  stated. Matches the wallet (Ed25519 always present, ML-DSA-87
  optional) and ADR-001 as written.
- (b) Also define an ML-DSA-87 inception for wallets created with
  ML-DSA-87: the XID is SHA-256 of the ML-DSA-87 key's encoding, and
  genesis is self-certifying under ML-DSA. This cannot be done later
  for an identity that already exists. It needs a second decision on
  the encoding: `bc-components` gives
  `d99c56 d99ca8 82 05 590a20 ‖ key` (2,603 bytes; printed by
  `vectors/crosscheck`), while version 1 hashes the auth map
  `{"alg","key"}`. The two differ and only the first is what `bc-xid`
  validates.
- Not offered: a XID over both keys, or over the genesis record. `pgz`
  ruled those out, and the root asks for an explicit amendment before
  either.

**F2. Rivals signed by replaced keys.** Sources: `pq-state-chain`
(conflict, head siblings only), `identikey-group-v1` 9.2 (retired
evidence), ADR-007 (fail closed).
- (a) *Recommended:* conflict at any depth (section 11). Order does not
  matter; a replaced key keeps the power to freeze.
- (b) The group's rule: a rival that needs a key the verifier's chain
  has since replaced is ignored. A verifier keeps working when an old
  key leaks. The cost is that the first branch a verifier accepts is
  the one it stays on, two verifiers can settle on different branches
  and each report authority, and the outcome depends on arrival order
  at exactly the rotation an attacker would contest.
- (c) As (b), with the verifier also reporting "contested" so a relying
  party can refuse sensitive operations. Same order dependence.

**F3. What a committed successor may do alone.** Section 9.
- (a) *Recommended:* nothing alone. Current and committed keys both
  sign.
- (b) The committed keys alone may rotate. That recovers from loss of
  the current key and makes the successor a recovery key. It is the
  superseding-recovery design (`identikey-core-wzr`), with its own
  ordering rules against ordinary records.

Also to confirm under F3: the commitment lives in the state record.
`zan.5` and `29v` planned it as an extension assertion on the XID
document and a `successor_digest` column. For a native identity a
commitment that the authority chain does not enforce would have no
force, so the document assertion, if kept, is a copy.

**F4. How the XID document follows the chain.** Section 13.
- (a) *Recommended:* the record commits to the document's bytes.
- (b) The document is computed from the record by a fixed mapping, and
  the record carries the resolver list itself. No `bc-xid` content is
  authoritative. This needs the mapping specified and vectored, and it
  moves the resolver declaration out of the document, which amends
  ADR-007 decision 1 as well as decision 2.

**F5. Whether both halves are required once ML-DSA-87 is present.**
Section 7 chooses yes. The alternative, ML-DSA-87 alone once present,
drops the Ed25519 requirement and with it the protection against a
flaw in ML-DSA.

## 17. Vectors

`vectors/` holds the evidence. `python3 vectors/gen_vectors.py --check`
rebuilds everything from fixed test seeds and compares.

- **Identifiers**: the four hashes of section 3, and the same values
  printed by `bc-components`, `blake3`, and `ed25519-dalek`.
- **Worked example**: the unsigned genesis `g1` (198 bytes), its digest
  `7d73ed64…33c5facb`, its signing payload, its signed record, and a
  checkpoint.
- **Malformed**: 24 inputs that the shape rules reject, and one with an
  unknown operational algorithm and privilege that they accept.
- **Scenarios**: 52, each a sequence of candidates with the outcome of
  every step and the final state. They cover a plain chain, repeats and
  out-of-order arrival, an operational key signing a control change,
  missing possession, a control key returning, role crossing, rivals in
  both orders and below the head, a second genesis, a stale verifier,
  first contact, handoffs, pre-rotation, classical soundness, a hybrid
  chain, ML-DSA-87 added later, and a pinned start.

The ML-DSA-87 signatures are made and verified by `vectors/crosscheck`
(`fips204` 0.4.6, seeded). The Python accepts one only when it equals
those bytes. That is stated in `vectors/README.md`, and it is why
`identikey-core-quf.4` has to reproduce the file with real
verification.

Not in the vectors: `p256` operational keys beyond the generator point,
validity windows at a clock, limits at their exact boundaries, and
non-canonical Ed25519 signatures. Those are owed by quf.4.

## 18. Accounted for, not built

- Recovery, guardians, and superseding recovery. A conflict does not
  clear in version 2. A later version reached by handoff may define how
  it does.
- More than one control writer.
- Any witness, settlement service, timestamp, or chain anchor. A pin is
  whatever its caller trusts.
- Moving a hosted identity onto this chain. Hosted XIDs keep their
  current rules.
- Carrying chain records in resolver responses, and the store at the
  OP.
- Rotation UI.
- The root-signed post-quantum session opening of
  `add-pq-session-proof`. It is not device login and this contract does
  not use it.

## Downstream interoperability checks (quf.4)

- **H1.** Claim: ML-DSA-87 keys and signatures made by the wallet's
  library (`oqs` 0.11 through `recrypt-ffi`) verify under `fips204`
  0.4.6 with an empty context, and the reverse. Confidence: medium.
  Verification: source reading only; not run. Owner: quf.4. Synthesis path:
  `vectors/crosscheck` plus one `oqs` sign-and-verify pair, owed by quf.4 before it relies on wallet-made ML-DSA signatures.
- **H2.** Claim: a `bc-xid` `XIDDocument` whose inception key is the
  Ed25519 control key reports the XID of section 3. Confidence: high
  (`XIDDocument` takes its XID from `XID::new`, which was run).
  Verification: `XID::new` and the `XIDDocument::new` public-key constructor
  independently rebuilt and empirically checked in `vectors/crosscheck`. Synthesis path: one assertion in
  the same tool.
- **H3.** Claim: the desktop's hardware P-256 signer reports its public
  key as the 33-byte SEC1 compressed point, as `SoftwareSigner` does.
  Confidence: medium. Verification: source confirmed in `enclave/macos.rs:169–182`;
  the public key is compressed through `to_encoded_point(true)`. Platform
  runtime capture remains a downstream check. Synthesis path: read the enclave backend in
  `identikey-auth` before the first device key is written to a record.

## Reconciliation 2026-12-03

Root DECISION 1 and FACT 7 were re-read before preparation. Outcome: revised
within the architecture-only grant. Sol applied the parent choices, narrowed
the handoff rule to reject outstanding commitments, made document validation
explicit, and specified transactional pin admission. Fresh other-vendor advise
is owed on this reconciled text. No runtime or shared spec/ADR change is claimed.
H1 is a downstream interoperability gate, not an architecture acceptance claim;
H2 is independently checked below in the crosscheck tool; H3 is source-confirmed
by `identikey-auth/src/enclave/macos.rs:169` (SEC1 compression, line 181),
with platform runtime validation owed by the wallet lane.

## Advise r1 response

R1-1: qualified commitment/hybrid guarantees and added late-commitment/second-
genesis scenarios and writer duties. R1-2: native currency requires no separate
document signature; the accepted control-signed record binds exact bytes.
R1-3: enrollment authority-mode binding excludes implicit hosted migration.
R1-4: immutable pins install only on empty active verifiers, with explicit
ordered rejection behavior and atomic bad-signature/bad-commitment runs.
R1-5: handoff carrier constraints, pre-policy-flip freeze exposure, algorithm-
independent role-byte comparison, and unsafe writer commitments are explicit.
These are clarifications/refinements of DECISION 1, not recovery or migration.
