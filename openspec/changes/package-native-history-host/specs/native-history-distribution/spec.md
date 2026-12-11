## ADDED Requirements

### Requirement: Versioned partner distribution
History-host previews SHALL be distributed as architecture-specific archives
through identikey/identikey-core GitHub Releases, with SHA-256 checksums,
source revision, licenses, an operator guide, and a non-root systemd unit.

#### Scenario: Successful release build
- GIVEN a native-history-v prefixed tag
- WHEN both Linux builds pass the history tests and packaged HTTPS smoke check
- THEN the workflow creates a draft prerelease containing both archives and checksums.

#### Scenario: Failed validation
- GIVEN either build or its checks fails
- WHEN the workflow completes
- THEN it does not create a release.
