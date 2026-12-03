# add-personal-state-chain-profile

> **ACTIVE BUILD**

## Why

The accepted authority contract and the accepted release policy name a shared verifier. Until that verifier exists in `identikey-auth`, desktop and core would each be free to enforce a different subset, and the ML-DSA signatures in the design vectors would stay a byte lookup.

## What

- Publish `identikey_auth::native_state` in `identikey-protocol`.
- Keep version 1 in `state.rs`, with its wire format and tests.
- Reproduce the 52 scenarios and 42 records, plus the same-record raw-byte alias, the three release-policy fixtures, and a `bc-xid` document projection check.
- Verify Ed25519, P-256, and ML-DSA-87 with the cryptographic libraries, not a signature table.
- State the standard in `docs/standards/identikey-native-identity-v2.md`.

## Impact

- Capabilities: the implementation of `native-identity-history`. The living spec is not edited here.
- ADRs: none in this change.
- Code: `identikey-protocol` only. identikey-core does not gain a crate dependency.

## User journey & surfaces

No new UI because the person meets this verifier through later wallet and login nodes. This change is the checker those nodes call.

## Out of scope

- Wallet storage, the OP record store, resolver hosting, and deployment.
- Closing `identikey-core-zan.5`. The parent closes it on this verifier's evidence.
- liboqs interoperability. H1 is bounded: `fips204` verifies the vectors; liboqs is not linked.
