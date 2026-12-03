# Staged ADR amendments

Text for `docs/ARCHITECTURE.md`, to be applied by the orchestrator when
`add-native-identity-authority` is folded. Nothing here has been applied.
These amendments follow parent DECISION 1 and steer.md. They are staged
architecture commitments, not claims that runtime support has landed.

## ADR-001: add after the 2026-12-02 hardware clarification

**Native inception encoding, pinned (add-native-identity-authority).**
"SHA-256 of the CBOR encoding of the inception key" is exact for a
native identity: the XID is SHA-256 of `d9 9c 56 82 02 58 20` followed
by the 32-byte Ed25519 public key, which is the `bc-components` 0.31.1
tagged encoding `40022([2, key])`. The inception key is the first
control key of the identity's state chain. For the RFC 8032 section 7.1
test 1 key the XID is
`8ea1d461d8324061bfb28d9da1f7b7036821b11f62c5fb2cf56b8fa510370742`.

Three other hashes of the same key exist and none is the XID: the
wallet fingerprint (BLAKE3 of the raw key), the auth fingerprint (BLAKE3
of the `{alg, key}` map), and SHA-256 of that map, which is the formula
state chain version 1 uses for an ML-DSA-65 inception key. Version 1
keeps its formula for version 1 identities. It is not extended to
classical keys.

The decision that the XID is the hash of the inception key, and not of
a genesis record or of two keys, stands. Its cost for a native identity
is recorded in the `native-identity-history` capability: the holder of
the inception key can sign a second genesis, and after Ed25519
signatures stop being evidence a verifier with no stored record and no
checkpoint can accept nothing for the identity. Parent DECISION 1 selects Ed25519 inception for this profile; any future
PQ-inception profile requires its own reviewed encoding and new identities.

## ADR-007: replace the "Native-history integration note (2026-12-02)"

**Native identities (add-native-identity-authority).** For an identity
whose authority is a version 2 state chain, decision 2 does not apply:
the chain's sequence orders its states, and a provenance mark in its
XID document orders nothing. The identity's current XID document is the
byte string the accepted head commits to by SHA-256, so the resolver
set of decision 1 is still declared in the document and changing it is
a record signed by the control keys. Decision 3's duplicity rule is the
chain's: two valid records at one sequence leave no authority, and no
winner is picked.

Decisions 4 and 5 are unchanged. So is the rule for C3 and C4: at least
two declared resolver hosts, at least one outside IdentiKey's domains.
A native identity whose records and document only `auth.identikey.me`
serves does not meet it. A second backup is not a second resolver.

Hosted identities keep provenance ordering as decided.

## ADR-008: add after the "Steer decision, 2026-12-03"

**Where the commitment lives for a native identity
(add-native-identity-authority).** The pre-rotation commitment is the
`next` field of the control map in the state record: SHA-256 of the
canonical CBOR of `["identikey-state/v2/next", K]`, where K is the
successor's control keys. Every verifier enforces it whenever it is
present. This specifies gate 1; design vectors exercise the rules, but
production support remains owed by quf.4 and zan.5 before release. The extension assertion on the XID
document that this ADR proposed, and the `successor_digest` column
left by `identikey-core-29v`, are not the commitment for a native
identity. A copy there has no force.

At a verifier holding the committing record, the current keys cannot rotate control alone and
cannot drop or change the commitment. They can still change
operational keys. A rotation needs the current keys and the committed
keys; the committed keys alone authorize nothing. Recovering from loss
of the current key by the successor alone is superseding recovery
(`identikey-core-wzr`) and is not decided here.

Gate 2 is unchanged and is the writer's: the wallet writes `next` only
when the successor is in a separate custody domain and a recovery path
exists. A verifier cannot check where a key is kept.

This guarantee does not cover verifiers that never saw the commitment. A
fork at or below a late commitment can omit it, and the inception key can
always sign a second genesis without it for first contact. Holders of the
genuine chain freeze on valid conflicting evidence. Enabled writers put
`next` in the record bringing the current key into office, including genesis,
but that does not remove the inception/first-contact limitation. A handoff
is refused while a commitment is outstanding.
