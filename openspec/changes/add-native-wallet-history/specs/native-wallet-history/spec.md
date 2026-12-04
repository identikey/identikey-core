# native-wallet-history

## ADDED Requirements

### Requirement: A local genesis is a candidate

The wallet SHALL store a genesis only after `NativeState::observe` accepts the exact bytes, and only when document bytes pass `document_projection` for that XID. That acceptance SHALL NOT mark the identity login-ready. Ordinary creation with no document SHALL leave `needs-genesis` and SHALL NOT write a history file. A history that already has no document SHALL stay a candidate: freshness SHALL fail closed with no declared hosts, and the wallet SHALL NOT rewrite that genesis or change its XID.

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

### Requirement: A document change is a signed successor with bytes

`commit_document` SHALL require a freshness read of the document the accepted head already commits to, SHALL copy `control` and `next` unchanged, and SHALL store the new record and the new document bytes together. It SHALL NOT sign when that read is unavailable. A freshness extension whose head digest differs SHALL include the new document bytes, and the wallet SHALL persist them before it treats the new head as fresh.

#### Scenario: Relocation through a controlled adapter

- **WHEN** the adapter returns K=2 bytes for the current document and the new document passes `document_projection`
- **THEN** the new head commits to that document and the previous head is unchanged until the write finishes

#### Scenario: Withholding signs nothing

- **WHEN** the adapter withholds the only other host at N=2
- **THEN** no successor signature exists and the stored head is unchanged

#### Scenario: Restored reader follows the new document

- **WHEN** a restored wallet holds document D0 and the adapter returns an extension that commits to D1 together with D1's bytes
- **THEN** the wallet stores D1 with that extension and only then reports the new head fresh
