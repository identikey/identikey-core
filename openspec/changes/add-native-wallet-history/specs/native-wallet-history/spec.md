# native-wallet-history

## ADDED Requirements

### Requirement: A local genesis is a candidate

The wallet SHALL store a genesis only after `NativeState::observe` accepts the exact bytes. That acceptance SHALL NOT mark the identity login-ready. With no committed document, freshness SHALL fail closed with no declared hosts, and the identity SHALL remain a candidate.

#### Scenario: Crash between the two files

- **WHEN** the encrypted wallet is durable and the history file is not
- **THEN** restart reports `needs-genesis` and does not create a second identity

#### Scenario: Two creators

- **WHEN** two creations run against the same directory
- **THEN** one wallet remains and the other receives an already-exists error

### Requirement: Freshness is a revalidated byte read

A consequential action SHALL require a freshness result whose bytes the wallet replays through `NativeState`. The wallet SHALL reject a bare digest and SHALL reject a freshness flag supplied by the caller.

#### Scenario: Absent port

- **WHEN** a device replacement is requested and no freshness port is installed
- **THEN** the wallet writes nothing and the previous device key remains the operational key

### Requirement: One device key, one control signature

The first enrollment SHALL accept a hardware P-256 key only as a 33-byte compressed point that a probe record passes through the shared verifier, and otherwise SHALL choose an Ed25519 keychain key once. A later missing backend SHALL be an error. Each control signature SHALL require its own passphrase entry, and the secret SHALL not remain in the unlocked session.

#### Scenario: Replacement

- **WHEN** a replacement record is accepted under a test freshness adapter
- **THEN** the shared verifier's authority record names the new operational key and does not name the old one
