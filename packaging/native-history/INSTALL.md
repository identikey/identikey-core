# Install an IdentiKey history host

Downloads: https://github.com/identikey/identikey-core/releases

This partner preview runs the existing **history-only** mode of
`identikey-server`. It does not run an OIDC login provider. No IdentiKey signing
key or user private key is needed. Read `native-history-host.md` before accepting
identities: published records are retained indefinitely, including after an
identity leaves your host.

## Supported package baseline

Ubuntu 24.04, x86-64 or ARM64, with systemd, PostgreSQL 17, OpenSSL 3,
and trusted CA certificates. These are dynamically linked GNU/Linux binaries,
not static binaries; Alpine/musl is not supported. Other distributions are not
certified by this preview. `BUILD-INFO.txt` records the exact source and toolchain;
`runtime-libraries.txt` records the build runner's shared-library dependencies.

## Download and verify

Choose the archive for your machine (`uname -m`: `x86_64` or `aarch64`) and its
`.sha256` file from the **same release**. In the download directory run, replacing
`<archive>` with the downloaded filename:

```sh
sha256sum --check <archive>.sha256
tar -xzf <archive>
cd <extracted-directory>
```

Checksums detect corrupted downloads; they are not independent signatures.
Use the official HTTPS release page. Do not install an asset from an unrelated
fork or accept a checksum sent separately by an untrusted party.

## Configure

1. Give the host a stable DNS name and a publicly trusted TLS certificate.
   Use infrastructure, DNS, storage, and credentials independent of the other
   host's operator. Wallets publish directly to this host.
2. Install PostgreSQL 17 using your distribution's PostgreSQL installation
   instructions, and create a dedicated database and role. On a local server:

   ```sh
   sudo -u postgres createuser --pwprompt identikey-history
   sudo -u postgres createdb --owner=identikey-history identikey_history
   ```

   Configure password authentication for this role over localhost. Keep `fsync`
   enabled. The application applies its own migrations on first boot. Do not
   point it at an existing provider database.
3. Install the runtime dependencies and create the service account:

   ```sh
   sudo apt-get update
   sudo apt-get install ca-certificates libssl3t64
   sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin identikey-history
   sudo install -d -m 0755 /usr/local/lib/identikey-history
   sudo install -m 0755 identikey-server /usr/local/lib/identikey-history/identikey-server
   sudo install -d -m 0750 -o root -g identikey-history /etc/identikey-history/tls
   sudo install -m 0600 host.env.example /etc/identikey-history/host.env
   sudo install -m 0644 identikey-history.service /etc/systemd/system/identikey-history.service
   sudoedit /etc/identikey-history/host.env
   ```

   Replace both example values. The database password must be URL-encoded.
   Keep the environment file root-owned and mode 0600; systemd reads it before
   dropping privileges. It must not be committed or included in support logs.
4. Copy your certificate chain and private key to these paths, owned by root,
   group `identikey-history`, mode 0640:

   ```text
   /etc/identikey-history/tls/fullchain.pem
   /etc/identikey-history/tls/key.pem
   ```

   Configure your certificate renewal hook to update these copies and restart
   `identikey-history`. TLS certificates are loaded at startup. The service
   binds IPv4 port 443 directly, preserving client addresses for rate limits.
   Do not advertise an IPv6 address without configuring and testing IPv6.
5. Open inbound TCP 443 and start the service:

   ```sh
   sudo systemctl daemon-reload
   sudo systemctl enable --now identikey-history
   sudo systemctl status identikey-history
   curl --fail https://YOUR_HOST/native-history/v1
   ```

   The response is binary CBOR and contains the service name and your exact
   configured HTTPS base. The desktop app checks it during Published history
   setup. If startup fails, inspect `journalctl -u identikey-history`; do not
   disable TLS or change the public base as a workaround.

## Operate and upgrade

Run one process per database. Back up and restore the **whole** database. Keep
the same public base after a restore; identities have signed that name into
their history. The included operator guide covers retention, rate limits,
privacy, recovery, and the consequences of an unavailable host.

To upgrade, read the target release notes, verify its checksum, and back up the
database. Stop the service, replace only `/usr/local/lib/identikey-history/identikey-server`,
then start it and repeat the HTTPS check. Preserve the environment file and TLS
files. A binary downgrade is not a database rollback: do not downgrade across
schema changes without that release's explicit recovery instructions.

## Build from source

The release tag identifies the source at
https://github.com/identikey/identikey-core. With the Rust toolchain and native
build dependencies installed, run:

```sh
SQLX_OFFLINE=true cargo build --locked --release -p identikey-server
```

The release workflow records its tested toolchain in each archive. License and
exception files are included alongside this guide.
