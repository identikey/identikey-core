# Tasks

- [x] Add Linux archives, metadata, checksums, systemd unit, and installation guide.
- [x] Add native x86-64 and ARM64 CI builds, existing history tests, and packaged HTTPS smoke checks.
- [x] Validate both architectures and assemble a draft partner-preview release.

Validation: run https://github.com/identikey/identikey-core/actions/runs/48721236270
passed on x86-64 and ARM64 at `5d8eef90b5a2b2bc2442d8a49afda7273f01583c`.
Each ran 42 history tests, verified the archive checksum, started the extracted
binary against disposable PostgreSQL over verified HTTPS, checked discovery and
absent login routes, and validated the systemd unit. Downloaded release assets
were independently checked for checksums, required files, and source revision.

The first candidate failed because CI lacked the separate protocol fixture
checkout. The workflow now pins it at
`7192ae7ba209b8684aecf9fc8af55ae5609b715f`; no test was skipped or weakened.

Distribution: `native-history-v0.1.0-preview.2`, a partner prerelease, at
https://github.com/identikey/identikey-core/releases/tag/native-history-v0.1.0-preview.2.
Packaging does not certify production capacity, recovery, or other distributions.
