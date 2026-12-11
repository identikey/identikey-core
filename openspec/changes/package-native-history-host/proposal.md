# Package the native history host

> **ACTIVE BUILD**

## Why
Independent operators need a versioned download and installation instructions,
without building the OIDC provider from source or receiving operator credentials.

## What
- Build native Linux x86-64 and ARM64 archives in GitHub Actions.
- Include the existing server, systemd service, example configuration, operator
  guide, licensing, source revision, and SHA-256 checksums.
- Produce a draft partner-preview release on GitHub Releases after both builds,
  existing history tests, and packaged-binary HTTPS smoke checks pass.

## Impact
- Capabilities: ADDED native-history-distribution.
- ADRs: none. No protocol or runtime behavior changes.

## User journey & surfaces
An operator visits GitHub Releases, chooses their architecture, checks the
checksum, follows the included installation guide, and starts the history-only
service. A failed build or smoke check produces no release. Draft releases are
not public downloads until published.

## Preparation
The existing `native-history serve` command and operator guide supply the
runtime contract. The public repository has no releases or release workflow.
The user's “yep. let's do that” authorizes packaging the existing service.
Publication of the prepared draft is the final handoff; production deployment
and partner outreach are not included.

## Out of scope
- Changes to auth.identikey.me, DNS, protocol, identity policy, or storage.
- Containers and automatic upgrades.
- Claims of production certification or universal Linux compatibility.
