## ADDED Requirements

### Requirement: The shared verifier is the protocol crate

identikey-protocol SHALL provide one version 2 verifier in `identikey-auth` that enforces the accepted `add-native-identity-authority` rules and the pre-rotation cases named by `update-native-custody-release-policy`. Version 1 records, APIs, and tests SHALL keep their existing meaning. Ed25519, P-256, and ML-DSA-87 signatures SHALL be verified by the cryptographic implementation. A fixture table SHALL NOT count as verification. The same-record role check SHALL compare raw key bytes. A document projection SHALL require the digest, a validating `bc-xid` decode with signature checking off, and the document XID.

#### Scenario: The published vectors pass under real signatures

- GIVEN `docs/standards/vectors/native-identity-v2/native-identity-v2.json`
- WHEN `cargo test -p identikey-auth` runs in identikey-protocol
- THEN all 52 scenarios and the malformed cases match
- AND a flipped Ed25519 signature is rejected
- AND the three release-policy fixtures match the release contract
