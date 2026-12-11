Independent operators can run an IdentiKey public signed identity history host
without running a login provider or holding users' private keys.

This is a **partner preview**, for evaluation before a production commitment.
It packages the existing `identikey-server native-history serve` command.

- Linux x86-64 and ARM64 archives, built and tested on Ubuntu 24.04.
- Non-root systemd service with direct HTTPS and example configuration.
- Installation and operator guides, source revision, toolchain information,
  runtime dependency list, and license files in each archive.
- Per-archive SHA-256 files and a combined `SHA256SUMS` manifest.

Download the archive for your architecture, verify its checksum, and follow
`INSTALL.md` inside. PostgreSQL 17, a stable DNS name, and a publicly trusted TLS
certificate are required. These are dynamically linked GNU/Linux binaries;
Alpine/musl is not supported by this package.

Validation before this draft was assembled: existing native-history tests and
an HTTPS smoke run of the extracted binary on both architectures, including
database migrations and confirmation that login routes are absent. This does
not certify production capacity, disaster recovery, or every Linux distribution.

Hosting is a durable commitment: published records are retained indefinitely.
Use infrastructure and credentials independent of the other host's operator.
Read the included operator guide before accepting identities.
