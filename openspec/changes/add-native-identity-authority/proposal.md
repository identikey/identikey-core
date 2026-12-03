# add-native-identity-authority

> **ACTIVE BUILD**

## Why

`identikey-desktop` now creates a local control wallet, and nothing yet says what identity that key makes or who may change it later. The existing state chain is ML-DSA-65 only, sees a fork only beside its current head, and hashes a different encoding of the key than `bc-xid` does. If the first native identities are saved before those are settled, their XIDs and every verifier's stored state are fixed by accident. This change pins the contract first: the exact bytes of the XID, one authority history with its rules, and vectors that reproduce both.

## What

- Add capability `native-identity-history`.
- The XID of a native identity is SHA-256 of the `bc-components` tagged CBOR of its Ed25519 inception key (`d99c5682025820 ‖ key`). Checked against `bc-components` 0.31.1.
- State chain **version 2**: one Ed25519 control key, optionally one ML-DSA-87 control key, both required once both exist. Version 1 (ML-DSA-65) is left as it is and is not read as version 2.
- A successor needs every control key of its parent and every control key it brings in. Operational (device) keys authenticate and never count toward a record. The two roles never cross, and a replaced control key never returns.
- ML-DSA-87, once present, is required for every later record.
- A pre-rotation commitment in the record, enforced by every verifier. Writing one stays conditional on separate custody and a recovery path.
- Two valid records at one sequence leave no authority, at any depth and in either order. The verifier keeps the whole chain and the evidence.
- A later version is entered by a signed handoff; an unknown version cannot be used to stop an identity.
- Records that only classical keys authorize are not accepted once a verifier stops treating classical signatures as sound, except as a run ending at a checkpoint it was given.
- The XID document is the bytes the head commits to. Provenance marks do not order a native identity.
- Stated limits: first contact, a stale verifier, replaced control keys, a second genesis, and what an Ed25519-derived XID cannot give after a classical break.

`design.md` is the contract. `vectors/` reproduces its bytes and outcomes from test seeds. `adr-amendments.md` holds the ADR text to apply when this is folded.

## Impact

- Capabilities: ADDED `native-identity-history`. `pq-state-chain` and `xid-resolution` are not modified.
- ADRs: will amend ARCHITECTURE.md (ADR-001 exact encoding, ADR-007 ordering for native identities, ADR-008 where the commitment lives). The text is staged in `adr-amendments.md` and is not applied by this change's author.
- Code: none in this change. The verifier is `identikey-core-quf.4` in `identikey-protocol`.

## User journey & surfaces

No new UI because this change delivers a contract and vectors that the protocol verifier (`identikey-core-quf.4`), the desktop wallet, and the OP store are built against; the person first meets the outcome in the desktop's identity screen and the `auth.identikey.me` login, which later nodes of `identikey-core-quf` own.

## Out of scope

- The runtime verifier, its canonical codec, and product vectors: `identikey-core-quf.4`.
- Release criteria for pre-rotation enablement and resolver diversity: `identikey-core-quf.3`. This change leaves ADR-007's two-host rule as it is.
- The browser approval transcript and relay policy: `identikey-core-quf.2`.
- Wallet genesis, the OP's record store, publication, and resolver transport of records: later nodes of `identikey-core-quf`.
- Recovery, guardians, superseding recovery: `identikey-core-wzr`, `identikey-core-vt4`.
- Moving hosted identities onto this chain; a witness network; timestamps; an EVM anchor: non-goals of `identikey-core-quf`.
- The root-signed session opening: `add-pq-session-proof` (`identikey-core-pgz.2`), unchanged.

## Preparation

- Upstream: no dependency node. Inputs read at core `f3b67f8`, protocol `94f7209`, desktop `42d8fd7` (one commit past the root's recorded `69abae8`; it pins the enrolled device key and does not change the wallet format), recrypt `0be9ed9`. Root `identikey-core-quf` grant and steer notes of 2026-12-03; `docs/native-self-custody.md` (uncommitted, read as it stands).
- Anchors: `identikey-auth/src/state.rs` (version 1 record, `xid_for_control_key`, head-sibling fork check), `cbor.rs` (the codec subset), `bc-components` 0.31.1 `XID::new` and `SigningPublicKey` CBOR, `identikey-wallet/src/basic.rs`, desktop `wallet.rs`, `identikey-group-v1` 2.1, 9.2, 16.1, ADR-001, ADR-007, ADR-008, living `pq-state-chain`.
- `openspec/specs/living-specs/spec.md` does not exist in this repository. It was not read and nothing was written in its place.
- Outcome: revised. The node said "decision-ready, not drafted"; this is the first draft. Inherited decisions are kept: inception-key XID, no genesis-hash XID, no classical takeover of post-quantum control, version 1 left recognizable, pre-rotation support required and enablement conditional, resolver diversity unchanged.
- Authority: `identikey-core-quf` GRANT 2026-12-03 ("$intention:orchestrate"), which covers architecture preparation of this dependency-ready node. Bounds are the root's goals and non-goals. The banner is ACTIVE BUILD for contract and vector work in this directory only. No runtime, shared-doc, or living-spec write is covered, and none was made.
- Parent DECISION 1 and `steer.md` settle F1–F5. Sol reconciled the architecture under those choices; fresh other-vendor advise is owed. F1 cannot be changed for an identity once it exists.
- Scope correction (root FACT 7): this node lands reviewed architecture and design vectors only. Runtime work and upstream publication belong to quf.4; applying staged shared ADR amendments belongs to the parent.
- Fresh advise is owed. The earlier Fable consultation is input and is not a verdict on this text.

## Preparation after advise r1

Root grant/DECISION 1 and steer.md are unchanged. Sol addressed R1-1–R1-5
as contract clarifications and design evidence; no recovery, hosted migration,
or shared-document scope was added. The current fixture passes 52 scenarios
with 42 records, including bad-signature and bad-commitment atomic pin runs.
Fresh re-advise remains owed before persistence.
