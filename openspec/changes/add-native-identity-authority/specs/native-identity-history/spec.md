## ADDED Requirements

Byte-level definitions are in `design.md` of this change. Section
numbers below refer to it. Each scenario names the vector in
`vectors/native-identity-v2.json` that shows it.

### Requirement: A native identity's XID is the hash of its Ed25519 inception key

The XID of an identity created under this capability SHALL be SHA-256 of the 39 bytes `d9 9c 56 82 02 58 20` followed by the 32-byte Ed25519 public key of the genesis record's classical control key. That is the `bc-components` 0.31.1 tagged CBOR of the key. The XID SHALL NOT change when any key changes. The wallet fingerprint, the auth fingerprint, and a hash of the key's `{alg, key}` map SHALL NOT be used as the XID or in its place.

#### Scenario: The XID matches bc-components

- GIVEN the RFC 8032 section 7.1 test 1 public key
- WHEN the XID is computed
- THEN it is `8ea1d461d8324061bfb28d9da1f7b7036821b11f62c5fb2cf56b8fa510370742`, the value `XID::new` gives for that key (`identifiers`)

#### Scenario: A genesis that names another XID is refused

- GIVEN a sequence-1 record whose `xid` is not the hash of its classical control key
- WHEN a verifier checks it
- THEN it is rejected as `xid-mismatch` and nothing is stored (`genesis-must-match-xid`)

#### Scenario: Replacing every key keeps the XID

- GIVEN an accepted chain whose control key and device key have both been replaced
- WHEN the head is read
- THEN its `xid` is the genesis XID (`plain-chain`)

### Requirement: One state chain is the identity's authority

Control of a native identity, and the keys that may authenticate as it, SHALL be read only from the accepted head of its version 2 state chain. A XID document, a provenance mark, and a key lookup SHALL be derived from that head and SHALL NOT change it. When the head carries `document`, the identity's XID document SHALL be the byte string whose SHA-256 is that value. Before treating committed bytes as a current document, a reader SHALL validate the supported canonical bc-xid document, its XID binding to the chain; native currency requires no separate document signature because the accepted control-signed record authorizes the exact bytes; a digest alone SHALL NOT validate a document. Missing, unsupported or invalid document bytes SHALL yield an unavailable projection and SHALL grant no authority. Sequence SHALL order a native identity's states; a provenance mark SHALL NOT. A verifier SHALL NOT keep a mapping from a key to a XID that a signature alone can create.

#### Scenario: A document the head does not commit to is not current

- GIVEN an accepted head whose `document` is digest D, and a validly signed XID document whose bytes hash to something else
- WHEN a reader asks for the identity's current document
- THEN only the bytes that hash to D are current

#### Scenario: A signature by an unknown key creates nothing

- GIVEN an accepted head that does not list key K
- WHEN a signature by K is presented for that XID
- THEN K is not authorized and the verifier's state is unchanged

### Requirement: Records have one canonical form, and other versions are not read as version 2

A version 2 record SHALL be the canonical CBOR map of section 5, with the shape rules and limits given there. The digest SHALL be SHA-256 of the unsigned bytes. A signature SHALL cover the canonical CBOR of `["identikey-state/v2", bstr(unsigned)]`. A verifier SHALL read `v` first and SHALL NOT interpret a record with another value as version 2. The control profile SHALL be exactly one Ed25519 key and at most one ML-DSA-87 key. ML-DSA-65 SHALL NOT be accepted as version 2 control, and version 1 records SHALL keep their own version, domain, and XID formula. A verifier that implements both versions SHALL hold one chain of one version per XID.

#### Scenario: The genesis bytes are pinned

- GIVEN the test keys `control-1` and `device-1`
- WHEN the genesis record is encoded
- THEN it is the 198 bytes of `worked_example.unsigned` with digest `7d73ed64818da01ba5d6b172dc7a679a6659a2d571f6dd8d725d8af733c5facb`

#### Scenario: A shape the contract does not name is refused

- GIVEN each input under `malformed`
- WHEN it is decoded as a version 2 record
- THEN the outcome is the one recorded there, including rejection of an ML-DSA-65 control key and of a `threshold` field

#### Scenario: An unknown device algorithm does not stop the chain

- GIVEN a record with an operational entry whose `alg` and privilege this reader does not know
- WHEN it is decoded
- THEN it is accepted, and that entry authorizes nothing for this reader

### Requirement: A successor is authorized by its parent and possessed by its new keys

A record after the first SHALL be valid only when its `prev` is the digest of the accepted record at the sequence before it, every control key of that parent signed it, and every control key it introduces signed it. The first record SHALL be signed by every control key it names. A signature by an operational key SHALL NOT count toward any record. A verifier SHALL evaluate a record against its ancestors and nothing else.

#### Scenario: A device key is replaced

- GIVEN an accepted genesis listing `device-1`
- WHEN a record listing `device-2` instead, signed by the control key, is checked
- THEN it becomes the head, `device-2` may authenticate, and `device-1` may not (`plain-chain`, record `a2`)

#### Scenario: An operational key signs a control change

- GIVEN an accepted head and a successor naming a new control key, signed by a listed device key and by the new key
- WHEN it is checked
- THEN it is rejected as `missing-authorization` and the head is unchanged (`operational-key-cannot-change-control`)

#### Scenario: The incoming control key did not sign

- GIVEN a successor naming a new control key, signed only by the parent's control key
- WHEN it is checked
- THEN it is rejected as `missing-possession` (`incoming-key-must-sign`)

### Requirement: Control keys and operational keys never cross

In one chain, a key that is or was a control key SHALL NOT be listed as operational, a key that is or was operational SHALL NOT be named as control, and a control key the chain has replaced SHALL NOT be named as control again. A record that breaks this SHALL be invalid. Role equality SHALL compare raw public-key bytes independent of algorithm labels, including unknown labels. An operational key that was removed MAY be listed again by a later record.

#### Scenario: A replaced control key returns

- GIVEN a chain that replaced `control-1` with `control-2`
- WHEN a successor naming `control-1` as control again, signed by both, is checked
- THEN it is rejected as `key-reintroduced` (`replaced-control-key-does-not-return`)

#### Scenario: A device key is promoted

- GIVEN a chain that once listed `device-1` as operational
- WHEN a successor names `device-1` as its control key
- THEN it is rejected as `key-reintroduced` (`device-key-does-not-become-control`)

#### Scenario: A control key is listed as a device

- GIVEN a record that lists its own control key as operational, and another that lists a replaced control key
- WHEN each is checked
- THEN the first is rejected as `role-overlap` and the second as `key-reintroduced` (`malformed`, `control-key-does-not-become-device`)

### Requirement: Post-quantum control, once present, is required for every later record

When a record has an ML-DSA-87 control key, every later record of that chain SHALL have one, and SHALL be valid only with an ML-DSA-87 signature by the parent's key as well as the Ed25519 signature. No set of classical signatures SHALL remove, replace, or bypass it.

#### Scenario: The classical key alone extends a hybrid chain

- GIVEN an accepted hybrid head and a successor signed only by the Ed25519 control key
- WHEN it is checked
- THEN it is rejected as `missing-authorization` (`hybrid-needs-both-signatures`)

#### Scenario: A successor drops the post-quantum key

- GIVEN an accepted hybrid head and a successor with no `pq` control key
- WHEN it is checked
- THEN it is rejected as `pq-removed`, whoever signed it (`pq-is-never-removed`)

#### Scenario: The post-quantum key rotates

- GIVEN an accepted hybrid head and a successor naming a new ML-DSA-87 key, signed by the Ed25519 key, the old ML-DSA-87 key, and the new one
- WHEN it is checked
- THEN it becomes the head (`hybrid-chain`, record `q3`)

### Requirement: A pre-rotation commitment is enforced by every verifier

When a parent's control map carries `next`, a successor SHALL be valid only when it keeps the same control keys and the same `next`, or when the commitment of its control keys (section 9) equals that `next`. The parent's control keys SHALL still sign. A verifier SHALL enforce this whenever `next` is present. A writer SHALL write `next` only when the successor is held in a custody domain separate from the current key and a recovery path exists, and SHALL include it in the record bringing the current key into office when enabled. This protection applies only where the verifier holds a committing record: a fork at/below a late commitment or a second genesis may omit it at first contact; holders of both valid histories SHALL report conflict.

#### Scenario: The committed successor takes over

- GIVEN a genesis committing to `control-2`, and an operational change that carries the commitment
- WHEN a rotation to `control-2` signed by both keys is checked
- THEN it becomes the head (`pre-rotation-chain`)

#### Scenario: The current key alone cannot drop or change the commitment

- GIVEN an accepted record with `next`
- WHEN a successor with the same keys and no `next`, or another `next`, is checked
- THEN it is rejected as `commitment-violated` (`commitment-cannot-be-dropped`)

#### Scenario: A rotation the commitment does not name is not a rival

- GIVEN an accepted record with `next` committing to `control-2`
- WHEN a rotation to `control-3`, signed by the current key and `control-3`, is shown before or after the real rotation
- THEN it is rejected as `commitment-violated`, it is not evidence, and the status stays `active` (`uncommitted-successor-is-not-a-rival`)

#### Scenario: A late commitment does not constrain an unseen branch

- GIVEN a commitment added after the current key took office
- WHEN a first-contact verifier sees only the branch omitting it, or a holder sees both branches
- THEN first contact accepts that branch and the holder reports conflict (`commitment-added-late-first-contact`, `commitment-added-late-holder`)

#### Scenario: The inception key presents an uncommitted second genesis

- GIVEN a genuine genesis carrying `next`
- WHEN a second genesis without it is shown alone or alongside the genuine chain
- THEN first contact can accept it and a holder reports conflict (`second-genesis-omits-commitment-first-contact`, `second-genesis-omits-commitment-holder`)

### Requirement: Two valid records at one sequence leave no authority, in either order

A verifier SHALL keep every accepted record with its signatures. When it is shown a valid record at a sequence where it holds a different one, at any depth and whichever keys signed it, it SHALL keep the record as evidence, set the status to `conflict`, and name no authority for that XID from then on. The outcome SHALL NOT depend on which record arrived first. A byte-identical repeat, an invalid record, and a record whose parent the verifier does not hold SHALL NOT be rivals. Nothing in version 2 SHALL clear a conflict. A verifier SHALL NOT claim to notice a record it was not shown.

#### Scenario: Either order is a conflict

- GIVEN two different valid successors of one record
- WHEN a verifier is shown both, in either order
- THEN the status is `conflict` with the same fork sequence and no authority (`rival-at-head-first-order`, `rival-at-head-second-order`, `rival-rotation-first-order`, `rival-rotation-second-order`)

#### Scenario: A replaced key signs a rival below the head

- GIVEN a chain that replaced `control-1` at sequence 3 and has moved to sequence 4
- WHEN a rival at sequence 2 signed by `control-1` is shown
- THEN the status is `conflict` at 2 (`rival-below-head-by-replaced-key`)

#### Scenario: A second genesis

- GIVEN an accepted chain
- WHEN a different sequence-1 record signed by the inception key is shown
- THEN the status is `conflict` at 1 (`rival-genesis`)

#### Scenario: First contact is shown one branch

- GIVEN a verifier with no record
- WHEN it is shown the genesis and one of two rival successors
- THEN it accepts that successor, and reports the conflict only when it is shown the other (`first-contact-sees-one-branch`, `stale-verifier-then-both`)

#### Scenario: A repeat and an out-of-order record change nothing

- GIVEN an accepted chain
- WHEN a held record is shown again, or a record arrives before its parent
- THEN the outcomes are `duplicate` and `unlinked` and the state is unchanged (`repeat-is-not-a-rival`, `out-of-order-is-unlinked`)

#### Scenario: A conflict stays

- GIVEN a verifier in `conflict`
- WHEN a valid successor of its head is shown
- THEN it is rejected as `frozen` and no authority is named (`nothing-restores-a-conflict`)

### Requirement: A later version is entered only by a signed handoff, and an unknown version gives no authority

A byte string whose `v` is above 2 SHALL be accepted as a handoff only under section 10: it links to an accepted version 2 record by `xid`, `seq`, and `prev`, and every control key of that record signed it under the handoff domain. A handoff SHALL be rejected as `commitment-violated` while its parent carries `next`; the committed rotation must first complete as an ordinary version 2 successor with current and incoming authorization. After a handoff at the position after the head, the verifier SHALL name no authority until software that implements that version continues from the stored evidence. Any other record with `v` other than 2 SHALL be rejected without changing state. An unsigned or wrongly signed record SHALL NOT be able to stop an identity.

#### Scenario: The head hands the chain to a later version

- GIVEN an accepted head and a version 3 record that links to it, signed by the head's control key under the handoff domain
- WHEN it is shown
- THEN the status is `superseded` and no authority is named (`handoff-to-a-later-version`)

#### Scenario: A handoff the head did not sign changes nothing

- GIVEN the same bytes signed by a replaced control key, or signed under the version 2 record domain
- WHEN each is shown
- THEN it is rejected as `unsupported-version`, and the chain still grows (`handoff-needs-the-head-control-key`)

#### Scenario: A handoff beside a successor is a conflict

- GIVEN a verifier in `superseded`
- WHEN a valid version 2 successor of the same head, or a second handoff, is shown
- THEN the status is `conflict` (`handoff-to-a-later-version`, `two-handoffs`)

#### Scenario: A handoff cannot evade a committed successor

- GIVEN a parent with `next`
- WHEN an otherwise valid handoff signed by its current key is shown before or after the committed rotation
- THEN it is rejected as `commitment-violated`, is not rival evidence, and grants no authority (`handoff-cannot-bypass-commitment`)

### Requirement: Records only classical keys authorize are not accepted once classical signatures are unsound

A verifier SHALL take as policy input whether it treats Ed25519 signatures as evidence. When it does not, a genesis, and any record whose parent has no ML-DSA-87 control key, SHALL NOT be accepted and SHALL NOT be evidence of a rival. Records already stored SHALL stay. A head with no ML-DSA-87 control key SHALL give no authority. A head with one SHALL still accept successors under the ordinary rules. A verifier with no record SHALL accept such records only as a contiguous run ending at a checkpoint its caller supplied, whole or not at all. While the pin is pending it SHALL expose no authority and SHALL reject ordinary single-record prefix admission as `pin-required`. Pins SHALL be immutable and installable only on an empty active verifier; installing over any stored chain, conflict or superseded state SHALL fail as `pin-install-nonempty`, regardless of matching digest or sequence. Pending ordinary observations SHALL return `pin-required` before validity and SHALL NOT retain rival evidence; contiguous runs SHALL reject a non-next sequence as `pin-noncontiguous`, and a run with no pin or non-active status as `pin-missing`. A wrong immutable pin can permanently leave this verifier without authority. It SHALL validate the contiguous run in a private trial state and atomically commit every record, signature, status and pin only after all checks pass; any failure SHALL leave all durable state unchanged.

#### Scenario: No record and no pin

- GIVEN a verifier with no record that does not treat Ed25519 as sound
- WHEN it is shown a genesis, with or without an ML-DSA-87 key
- THEN it is rejected as `classical-unsound` (`classical-unsound-first-contact`, `hybrid-genesis-unsound-first-contact`)

#### Scenario: A chain that added ML-DSA-87 in time continues

- GIVEN a verifier that accepted the record adding ML-DSA-87 while Ed25519 was sound
- WHEN, after that policy changed, it is shown a successor and then a rival of the adding record
- THEN the successor is accepted and the rival is rejected as `classical-unsound` (`pq-chain-outlives-classical`)

#### Scenario: A classical-only identity has no authority

- GIVEN a stored chain with no ML-DSA-87 control key and a verifier that no longer treats Ed25519 as sound
- WHEN it is asked for authority, and shown a record adding ML-DSA-87
- THEN it names none, and rejects the record (`classical-unsound-stored-chain`, `pq-addition-too-late`)

#### Scenario: A pinned start

- GIVEN a verifier with no record and a caller-supplied checkpoint at the record that added ML-DSA-87
- WHEN it is given the run from genesis to that record, and separately a run ending at a different record
- THEN it accepts the first whole and rejects the second whole as `pin-mismatch` (`pinned-bootstrap`, `pinned-bootstrap-wrong-run`)

#### Scenario: Pin admission exposes no partial prefix

- GIVEN a new verifier pinned to a later record
- WHEN single-prefix admission or an all-at-once run with an invalid intermediate record is attempted
- THEN the verifier retains no partial chain and exposes no authority (`pending-pin-rejects-prefix`, `pinned-invalid-middle-is-atomic`)

### Requirement: Accepted history is stored before it is acted on, and is never moved back

A verifier SHALL store a record with its signatures, and a rival with its signatures and the change of status, durably before it reports the outcome or acts on it. It SHALL NOT delete an accepted record or evidence, and SHALL NOT accept a head at a lower sequence than one it holds. It SHALL accept a record only when it holds every ancestor. After a restart it SHALL answer from what it stored.

#### Scenario: Restart after an accepted record

- GIVEN a verifier that reported a record accepted
- WHEN it restarts
- THEN its head is that record

#### Scenario: Restart after a conflict

- GIVEN a verifier that reported a conflict
- WHEN it restarts and is shown a valid successor of its head
- THEN it still names no authority and rejects the successor as `frozen`

### Requirement: The writer extends the head it can show is current

A wallet SHALL sign a record only from the head it holds, SHALL store the signed record durably before releasing it, and after a restore from backup SHALL NOT sign a record until it has obtained the chain's current head from where the identity publishes. It SHALL read the control secret for each signature and SHALL NOT keep it between signatures. It SHALL NOT replace an enrolled device key with another key except by a record.

#### Scenario: A restored wallet cannot reach its history

- GIVEN a wallet restored from a backup that cannot obtain the chain's current head
- WHEN the person asks to change a device key
- THEN the wallet signs nothing and says why

### Requirement: Resolver diversity is unchanged

This capability SHALL NOT weaken the resolver requirement for self-custody: an identity at C3 or C4 SHALL declare at least two resolver hosts, at least one outside the operator's domains. A deployment in which the OP is the only resolver SHALL NOT be treated as meeting it. A verifier's head SHALL be reported as the latest record it was shown, not as the current one.

#### Scenario: The OP alone holds the chain

- GIVEN a native identity whose records and document are served only by `auth.identikey.me`
- WHEN release readiness for C4 is evaluated
- THEN the resolver requirement is not met

### Requirement: Authority modes cannot migrate by observing a genesis

The enrollment layer SHALL durably bind one authority mode per XID before granting authority. Existing hosted/document-governed XIDs SHALL reject native-v2 enrollment, and native-v2 XIDs SHALL reject hosted/document-governed takeover. A self-certifying genesis SHALL NOT migrate an existing account.

#### Scenario: Existing hosted XID presents a valid native genesis

- GIVEN a stored hosted/document-governed authority binding
- WHEN a cryptographically valid v2 genesis for the same XID is presented
- THEN enrollment fails without changing authority mode (quf.6 store acceptance obligation)
