# steer add-managed-group-approval

**When.** 2026-12-02
**Depth.** two forks decided by the orchestrator; the rest by the lane inside the campaign grant

## Decided

- (orchestrator) DECISION 13 on bead identikey-core-rd3, 2026-12-02,
  answering the lane's two forks and four calls.
  - **The seat key is the account's existing managed operational key**
    (the Ed25519 seed in `managed_key_blob`). Conditions, each a
    requirement with a test: the ceremony signs only a `sign_digest` it
    computed itself from an entry it decoded, whose kind is a group
    kind, and never bytes or a digest it was handed; neither existing
    payload this key signs (the identikey-auth Challenge payload, the
    Mjolnir bind) can be 32 bytes, asserted in a unit test beside each
    builder; the design states the cost in plain words (one key serves
    login proofs and group approvals, kept apart only by the shape of
    what is signed, and a climb to self-custody destroys the blob and
    with it the seat's managed key); Schnorr-era blobs fail closed.
  - **A development stand-in, no A4.** `finish/dev` is registered only
    when `IDENTIKEY_DEV_LOGIN` is exactly `1`. The proof kind is fixed
    at begin, begin refuses `dev` without the flag, the two finish
    routes cannot finish each other's rows, and the audit records
    `dev`. Tests: with the flag unset the route is 404 and begin
    refuses `dev`; with the approval flag set and the dev flag unset a
    `dev` row left in the table cannot be finished by any route.
  - **Its own flag**, `IDENTIKEY_GROUP_APPROVAL`.
  - **The OP hands the signature back and the caller posts it.**
  - **The caller supplies the bundle; the OP keeps no verifier record
    between ceremonies.** The limit is stated, and the page says it
    describes the entry against the chain the caller supplied and does
    not claim that chain is the group's current one.
  - **`identikey-group-client` at `25d17a0`** for `read_body`,
    `next_state`, and `changes`, with the check that the computed next
    state hashes to the body's `state`. The crate has no feature that
    leaves out its HTTP client, so it is taken whole and noted as debt
    against `ikp-e4t`. The protocol repository is not changed.
  - **The OP signs as proposer.** A group whose owners hold managed
    keys alone must be able to propose. Before it signs, the OP runs
    every check that does not need the proposer's signature, and the
    contract says precisely, from the verifier's source, which steps of
    §14 have run and which have not. The OP's signature is not a claim
    that the entry will settle.
  - **The WebAuthn challenge is the SHA-256 of the consent
    transcript**, on three conditions: the transcript carries a
    server-random nonce of at least 16 bytes made at begin; a test
    fails loudly if the serialized `AuthenticationState` no longer has
    the field where it is written; finish recomputes the transcript
    digest from the row and compares it with the challenge the
    assertion signed. Spiked before the contract: test
    `group_approval_assertion_signs_the_derived_challenge` in
    `crates/identikey-server/src/ceremonies.rs` passes.

## Decided by the lane

Listed in `design.md`, "Forks decided here", each with its reason. One
of them refines what the lane told the orchestrator before DECISION 13
and is recorded here so nobody is surprised:

- **The attempt keeps the supplied bundle, and the signature is
  released only after the verifier has checked the entry with it.**
  The lane first planned not to store the bundle. Signing as proposer
  for a group whose only keys are managed means an entry with no
  signature at all, and the verifier's check cannot be run on such an
  entry before the OP signs. With the bundle kept (capped at 262,144
  bytes, removed when the attempt ends), finish runs the verifier's
  check on the entry with the new signature merged, inside the same
  transaction, and stores and releases the signature only when the
  result is approved or open. This is more checking than DECISION 13
  asked for and no less: the checks before consent are still run.

## After the first advise

The reader sent the contract back at `2626253` with three required
changes (`reviews/2026-12-02-advise.md`), none of which reopens
DECISION 13. Taken as written: a bare entry's proposer must be an old
key and the verifier's signature-independent checks run before consent;
the founding and bare-entry paths through finish are spelled out; the
storage statement says what is bounded (live attempts, one bundle) and
what is not (the rate, the row).

## Open for the orchestrator

Nothing blocks. One fact for the journey (rd3.6) and the protocol
lane, found while reading: `ikey group` as built at `25d17a0` cannot
write a proposal whose proposer's key is not in the wallet. `propose
--actor KEY` builds the entry and then calls `flow::inspect`, which
refuses it as `actor-not-signer` before `--out` is written
(`ikey/src/group.rs` `propose_change`, `identikey-group-client`
`flow.rs` `check`), and `found` requires the proposing identity in the
wallet. This ceremony accepts an entry with no signature and signs as
proposer; something has to write that entry.
