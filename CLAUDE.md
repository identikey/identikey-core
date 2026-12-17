When running vitest tests, always use `bun vitest`.

Rust schema tests (`cargo test -p identikey-keys`) need real Postgres
(ADR-006). Point `DATABASE_URL` at a Postgres you can `CREATE DATABASE`
from and set `PGUSER` (or put a username in the URL). A URL of the form
`postgres://localhost/…` makes sqlx 0.9 ask the `whoami` crate for a user,
which can come back as `anonymous` and fail the test setup.

Do not run `sqlx migrate` against `identikey-core-test` as it stands: that
database still has the old Drizzle schema (`challenges` already exists).
`#[sqlx::test]` can still *use* it as a maintenance DB. For migrate /
`cargo sqlx prepare`, use a clean database (`identikey-core-sqlx`).

After changing any `sqlx::query!` / `query_as!` / `query_scalar!` (or the
schema in `crates/identikey-keys/migrations/`), regenerate the offline
cache against a database that has those migrations applied:

    DATABASE_URL=postgres://$USER@localhost:5432/identikey-core-sqlx \
      cargo sqlx prepare --workspace -- --all-targets

Commit the updated `.sqlx/` directory. CI runs `cargo sqlx prepare --check`
and fails if you forget.

Run the local OP with `scripts/dev-server.sh`. It loads the root
`.env` (gitignored), and on first run creates it from `.env.example`
with your Postgres user and a fresh `IDENTIKEY_MANAGED_WRAP_KEY` (boot
fails without one). Shell env wins. The server does not read `.env`
itself; sqlx macros do, so keep `DATABASE_URL` there with a user in it.
The Keycloak-era TypeScript backend (web CLI, MCP, Drizzle) was removed
2026-09-28; `web/` is only the static app.

Local OIDC (code+PKCE) for hooking an app, after `add-oidc-endpoints`
and `add-dev-authorize`. These are the values in `.env.example`:

    IDENTIKEY_DEV_LOGIN=1
    IDENTIKEY_CLIENT_ID=smoke
    IDENTIKEY_CLIENT_REDIRECT=http://127.0.0.1:9999/cb
    IDENTIKEY_CLIENT_SECTOR=127.0.0.1
    IDENTIKEY_CLIENT_AUTH_METHOD=none
    IDENTIKEY_ISSUER=http://localhost:8080
    WEBAUTHN_RP_ID=localhost
    WEBAUTHN_EXPECTED_ORIGIN=http://localhost:8080
    DATABASE_URL=postgres://$USER@localhost:5432/identikey-core-sqlx

Confidential clients (optional extra registrations, secrets hashed at boot):

    IDENTIKEY_CLIENT_SECRET=...                 # with IDENTIKEY_CLIENT_ID
    IDENTIKEY_CLIENT_AUTH_METHOD=client_secret_basic
    IDENTIKEY_CLIENTS='[{"id":"basic-1","redirect":"https://127.0.0.1:8443/test/a/identikey-basic/callback","sector":"127.0.0.1","secret":"...","auth":"client_secret_basic"}]'

Pairwise clients (the default subject type) require an opaque sector pin.
Before deploying pinned registrations, run `identikey-server check-clients`;
it exits non-zero unless every pairwise pin exactly matches the sector the
previous redirect-derived loader used. Public clients do not require a pin.

See `docs/oidc/README.md` for `oidcc-basic-certification-test-plan`. That
plan is not a required CI job.

The flag must be exactly `1`. `/authorize/dev` is unregistered without
it. `/health` does not report the flag. The test user must already exist
in `KeysStore` (no implicit signup). Pairwise salt and the EdDSA signing
JWK are created under `IDENTIKEY_DATA_DIR` on first boot. Boot fails
closed without `WEBAUTHN_RP_ID` / `WEBAUTHN_EXPECTED_ORIGIN` (no
wildcards). Config OP CI is `.github/workflows/oidf-config-op.yml`.

Loopback registrar for locally deployed apps (lightning-mesh and other
localhost RPs), so they do not need a row on `auth.identikey.me`.
`scripts/install-local-op.sh` builds a release binary and installs a
Homebrew service `identikey-local` (`brew services start identikey-local`).
It listens on `127.0.0.1:8070` (issuer `http://127.0.0.1:8070`), database
`identikey-local` (not `identikey-core-sqlx`), data dir
`$(brew --prefix)/var/identikey-local`, env file
`$(brew --prefix)/etc/identikey-local.env` (mode 0600, holds the wrap
key; do not rotate it once anything has signed up). `IDENTIKEY_LOCAL_REGISTER`
must be exactly `1` or boot fails if it is set to anything else. When it
is `1`, bind must be loopback and `POST /register` accepts loopback
redirects only, persisted to `local-clients.json`. The route is 404
without the flag, and discovery omits `registration_endpoint`. Never set
the flag on the production guest. The service also sets
`IDENTIKEY_DEV_LOGIN=1` so a local app can finish login without a
passkey. Re-run the install script after pulling server changes; it
reinstalls the formula and restarts the service without rewriting the
env file. The install build sets `CARGO_PROFILE_RELEASE_STRIP=none`
because the workspace `strip = "debuginfo"` mis-aligns the sqlx
proc-macro dylib on this Mac (`dyld: mis-aligned LINKEDIT`). Linux
deploys keep the profile. The local tap is
`identikey/local` (`$(brew --repository)/Library/Taps/identikey/homebrew-local`),
not a GitHub remote. `brew tap-new` turns on Homebrew developer mode;
`brew developer off` if you do not want that left on.

Group registrar (`add-group-registrar`, registrar role of protocol
`docs/standards/identikey-group-service-v1.md`): crate
`crates/identikey-groups` (`wire`, `registrar`), tables
`group_registrar_entries` and `group_registrar_proposals` (migration
`0011`). Mounted at `/group-registrar` only when
`IDENTIKEY_GROUP_REGISTRAR` is exactly `1`; any other value fails boot,
and unset makes the base path and everything under it 404. It is not set
on the production guest. No request ever drops a founding proposal: the
operator runs `identikey-server group-registrar prune-founding` (needs
`DATABASE_URL`, not an HTTP route), which deletes unsettled founding
proposals first stored at least 30 days ago and prints each XID with
`deleted`, `busy`, `settled`, `gone`, or `too-new`. Tests need real
Postgres like the schema tests:

    DATABASE_URL=postgres://$USER@localhost:5432/identikey-core-sqlx PGUSER=$USER \
      cargo test -p identikey-groups

`tests/registrar.rs` has one test per registrar case of profile section
11, under its name; `tests/limits.rs` has the flag, limits, founding
pool, and prune scenarios. `dcbor::CBOR` is not `Send`, so a handler
must not hold one across an `.await`.

Group witness (`add-group-witness`, witness role of the same profile,
section 6; ADR-014): module `crates/identikey-groups/src/witness`
(`mod.rs` routes and gates, `store.rs`, `inspect.rs`, `admin.rs`),
server glue `crates/identikey-server/src/group_witness.rs`, tables
`group_witness_keys`, `group_witness_groups`, `group_witness_rows`, and
`group_witness_recovery_events` (migration `0012`). Mounted at
`/group-witness` only when `IDENTIKEY_GROUP_WITNESS` is exactly `1`; any
other value fails boot, and unset makes the base path and everything
under it 404, touches no witness table, and creates no key. It is not
set on the production guest, and no production witness key exists: that
key is the human's to create. The key is one Ed25519 seed, from
`IDENTIKEY_GROUP_WITNESS_KEY` (64 hex) or else the file
`group-witness.key` under `IDENTIKEY_DATA_DIR` (hex, mode 0600), which
the server creates on first boot. A key the register has no record of
starts in recovery unless that boot created it, so moving a key onto a
fresh database, or setting the variable on a first boot, gives a witness
that refuses to sign until the operator ends recovery. Boot fails if the
register holds rows another key settled as its own, and if the database
reports `fsync` or `full_page_writes` off.

The witness never signs two receipts at one sequence of one group
because the row is written and committed before any signature, one row
per `(xid, seq)` is a primary key, and rows cannot be updated or
deleted. Do not weaken those constraints or triggers, and do not delete
witness rows by hand. Three duties are the operator's and the software
cannot check them. A restore from backup, a failover that can lose
acknowledged commits, or a volume that comes back older is a recovery:
run `start-recovery` before the server serves again. The host clock is
in every receipt and head. The storage must honour a flush.

Operator commands (need `DATABASE_URL` and the key; they never create a
key and are not HTTP routes):

    identikey-server group-witness status
    identikey-server group-witness start-recovery [--note <text>]
    identikey-server group-witness end-recovery --register-complete --sole-signer [--note <text>]
    identikey-server group-witness admit --xid <base58> --bundle <file> \
        --tip-seq <n> --tip-entry <base58> [--max-bytes <n>]

`end-recovery` changes nothing without both statements: the register
holds every receipt this key has signed, and nothing else signs with
this key. `admit` takes a group's whole settled log and the tip its
owners gave the operator (default cap 8 MiB); it exits non-zero when it
does not admit. A bundle that holds a receipt under this key that no row
explains puts the key into recovery, admitted or not. In recovery the
witness answers `witness-recovering` to every new settlement and head,
in every group, and still serves reads and repeats of what it settled.
The founding limit is 1,024 groups by route (`witness::MAX_GROUPS`).
The custody route (`POST /group-witness/custody`) reports the witness
key, the OP signing keys, and the managed keys of hosted accounts
(`KeysStore::managed_ed25519_publics`); a later change that signs group
approvals with any other key adds it to `ServerCustodian`.

Tests need real Postgres like the registrar's, with `fsync` on:

    DATABASE_URL=postgres://$USER@localhost:5432/identikey-core-sqlx PGUSER=$USER \
      cargo test -p identikey-groups --test witness

`tests/witness/` is one test binary with one test per witness case of
profile section 11, under its name, plus the scenarios of the
`group-witness` capability. `witness::Probe` stops a request at four
points for the restart tests; a new `Witness` over the same database and
key is a restart.

Managed group approval (`add-managed-group-approval`, ADR-015; capability
`managed-custody`): module `crates/identikey-keys/src/group_approval.rs`
(every check, the transcript, the store), server glue
`crates/identikey-server/src/group_approval.rs`, page in `pages.rs` with
`pages-group-approval.js`, table `group_approval_attempts` (migration
`0013`). Mounted at `/group-approval` only when
`IDENTIKEY_GROUP_APPROVAL` is exactly `1`; any other value fails boot,
and unset makes the base path and everything under it 404. It is not set
on the production guest. The key that signs is the account's managed
operational key (the Ed25519 seed in `managed_key_blob`), and it signs
only the `sign_digest` of a group entry the OP decoded itself. The same
key signs the identikey-auth Challenge and the Mjolnir bind; the three
are kept apart only by shape (a group digest is exactly 32 bytes, the
other two never are, and the responder refuses 32 bytes). Do not add a
fourth use of that key, and do not add a route that takes a digest or
bytes to sign. The member's XID on the group's roster must be the
account's XID.

Routes: `POST /group-approval/begin` (JSON: `xid`, `group` base58btc;
one of `proposal` (profile `Proposal` CBOR) or `entry` (bare entry bytes,
for an entry nobody has signed); `bundle` (the group's `LogBundle`,
absent for a founding entry); `verifier_commitment` (SHA-256 of a
verifier the caller keeps); `proof` `a3` or `dev`; bytes are unpadded
base64url), `GET /group-approval/{request_id}` (the hosted page),
`POST /group-approval/finish/a3`, `POST /group-approval/retrieve`
(`request_id`, `verifier`), and `GET /group-approval/key/{xid}` (the
account's approval key, to put on a roster). The passkey assertion's
WebAuthn challenge is the SHA-256 of a transcript naming the account,
the attempt, the group, the entry, the key, and a server nonce; it is
written into the webauthn-rs state at `/ast/challenge`
(`authentication_state_with_challenge`), and the test
`group_approval_assertion_signs_the_derived_challenge` fails if a
webauthn-rs upgrade moves that field. The account cookie is never read.
The OP sends the signature nowhere: the caller retrieves the profile
`Signature` and merged `Proposal` and posts them to a registrar.

A script drives it locally with the stand-in, which exists only when
`IDENTIKEY_DEV_LOGIN` is also exactly `1` (`identikey-local` sets it):
begin with `"proof":"dev"`, then
`POST /group-approval/finish/dev` with `request_id` and the
`consent_digest` begin returned, then retrieve. A `dev` attempt is
marked in the row, on the page, and in `custody_events`
(`group_approval_dev`), and writes no `consent_log` row. Without the dev
flag the route is 404 and a `dev` row cannot be finished.

Storage: begin is unauthenticated and has no rate limit. Only the number
of unfinished, unexpired attempts for one account (8) and the size of one
bundle (262,144 bytes) are bounded; a row can be about 340 KB, and
expired rows keep their bundle until the operator runs
`identikey-server group-approval prune` (needs `DATABASE_URL`, not a
route; deletes attempts a day or more past their expiry). Production
needs a rate limit or a quota before the flag is set there. `ikey group`
at protocol `25d17a0` cannot write an entry whose proposer's key is not
in the wallet, so a managed proposer's entry has to be built by other
means. Tests need real Postgres:

    DATABASE_URL=postgres://$USER@localhost:5432/identikey-core-sqlx PGUSER=$USER \
      cargo test -p identikey-server group_approval
    cargo test -p identikey-keys --lib -- group_approval never_a_digest refuses_a_32

`crates/identikey-server/src/group_approval_tests.rs` has one test per
scenario of the delta, under its name.

Group journey (`identikey-core-rd3.6`): `scripts/group-journey.sh` runs
a governed group end to end on this machine and exits non-zero on any
failure. It builds `identikey-server` and `ikey` (from
`../identikey-protocol`, or `IDENTIKEY_PROTOCOL`) into this repository's
`target/`, then starts two throwaway servers on free loopback ports, each
with its own new database (`identikey-journey-<pid>-a` and `-b`, migrated
by the server at boot), data dir, and wrap key. Server A has the
registrar, witness, approval, and dev flags on; server B is only a witness,
the one the group moves to. The script makes a hosted account with
`POST /signup` and an `ikey` wallet. Then it founds a group whose owner
seat holds the managed key and a self-held key (the managed key signs the
founding through `/group-approval`), adds a member, and has that member
propose a grant that the managed key approves (signature posted to the
registrar). The test reads `independent` for that group. The group leaves
witness A by the exit path with self-held keys only, and B admits it.
A second group whose only owner key is managed reads `dependent`, and
`ikey group verify` accepts with a fresh head from B. It drops both
databases and the temp dir on exit (`JOURNEY_KEEP=1` keeps the dir).
It needs Postgres as `$PGUSER` (default `$USER`) with `CREATEDB`, plus
`jq`, `python3`, and `openssl`. It takes about 20 s once built.
`JOURNEY_NO_BUILD=1` skips cargo. The helper `scripts/group-journey.py`
(stdlib only) drives begin, `finish/dev`, and retrieve.

Production OP origin (ADR-004): `https://auth.identikey.me`
(issuer, WebAuthn RP ID, `WEBAUTHN_EXPECTED_ORIGIN`). Discovery:
`https://auth.identikey.me/.well-known/openid-configuration`.
`connect.identikey.io` is the Keycloak-era leftover, not this OP.
Client redirects are env-registered exact match:
`IDENTIKEY_CLIENT_ID` + `IDENTIKEY_CLIENT_REDIRECT` (https except
loopback). Extra clients: `IDENTIKEY_CLIENTS` JSON.

Mjolnir managed deploy (`mjolnir.toml`), first live 2026-08-27:

    mix mjolnir.pg.tenant ensure identikey --slug identikey   # on the host
    # secrets file /var/lib/mjolnir/deploy/secrets/identikey.json
    # (mj secrets set 404s until the app is in the registry)
    mj deploy . --name identikey --memory 2048 --domain auth.identikey.me

This OP pins `base_image = "ubuntu-24.04"` in `mjolnir.toml` (mjolnir-6ee1).
`mj deploy . --name identikey --memory 2048 --domain auth.identikey.me`
reads that pin (or `--base ubuntu-24.04` overrides it). Do not omit the
pin: Orchestrator still defaults inferred/unpinned apps to
`deploy-node-bun`. The **host** Mjolnir must include 6ee1; until that
release is running, laptop `mj deploy` still ignores the key and you
must rpc `Orchestrator.deploy(..., base_image: "ubuntu-24.04")`.
Source lands in `/var/lib/mjolnir/deploy/src/identikey` (`git archive`
of HEAD, or `mj deploy` tarball). Bun defaults `NODE_ENV` to
development — the web build step sets `NODE_ENV=production`.

Related Mjolnir beads from the first ship: `mjolnir-bhcr` (live
deploy-node-bun has the agent unit and no binary), `mjolnir-hjnz`
(inject_guest_agent silent no-op; June ubuntu agent cannot unlock
managed secrets), `mjolnir-pj6t` (doctor misses this), `mjolnir-igi9`
(bare `:boot_timeout`), `mjolnir-606w` (`serial-getty@ttyS0` 90s on
snapshot boots).

Apex `identikey.me` must be in **both** `MJOLNIR_GATEWAY_APEXES`
(`/etc/mjolnir/env`, put_env is not durable) **and**
`/etc/mjolnir/gateway.toml` `[[domain]]` (else HTTP 400 "Invalid
domain"). Bind is `0.0.0.0:8080` in `start_command` — `PORT` is
ignored. Do not set `IDENTIKEY_DEV_LOGIN`. Host: `root@45.76.77.97`.

Live (2026-09-30, `2ed829d`: sector pins, passkey list, recovery UI,
takeover fix): app `identikey`, service VM `FaxZyk8oBEEt9vuUQqfvoF`,
owner `3dLGACrVKP67MtW4kwbG54JqBGS5nSb46uZVkJNueWKJ` (cut over from
`Ybwq8bBxJhQTCZfi6yA4cQ`, which was `4884e07`). Sector-pin rollout
verified: pairwise salt sha256 prefix `e96107c3ac49` unchanged and the
`taskmaster-laptop` probe `sub` identical before and after. Unsigned
`register/begin` is 403. Deploy notes: `mj` tokens expire fast; the
host path is `git archive` into `/var/lib/mjolnir/deploy/src/identikey`
plus `Mjolnir.Deploy.Orchestrator.deploy(..., deployer: <base58 owner>)`
over `bin/mjolnir rpc` with `/etc/mjolnir/env` sourced. Build VMs have
stalled mid-`cargo` (`mjolnir-mne7`); `codegen-units = 16` and 8 GB
(`:deploy_build_memory_mb`, runtime only) got a clean ~48 min build.
Takeover audit (2026-09-29, before the fix): 13 accounts, 3 passkeys,
none added after signup. `mj login` defaults to
`https://auth.identikey.me` as `mjolnir-cli`. A token from the old
Keycloak issuer is 401.
Public
`https://auth.identikey.me` — DNS A `45.76.77.97` (grey-cloud), HTTP-01
cert SAN `auth.identikey.me` until 2026-11-25, `/health` 200, discovery
200, JWKS EdDSA kid `JZnOxfXDaklXwH9yyeEbqi6AMkD68zE74w3mv7_A3yk`
(managed `IDENTIKEY_SIGNING_KEY`; did not rotate). Bare `/authorize` is
400 (client_id required). `/signup` 200. Unsigned `GET /account` is 401
hosted HTML (`Your account — IdentiKey`); first-party register/finish
sets `identikey_account` and `next: /account`. OIDC signup still
returns to `/authorize/passkey`. No `IDENTIKEY_DEV_LOGIN` in the guest
(`/authorize/dev` is 404).

`IDENTIKEY_MANAGED_WRAP_KEY` is set (64 hex, kid defaults to `v1`).
Do not rotate it: blobs sealed at signup after this cutover open only
with that key. `POST /managed-challenge/begin` is the real handler
(empty JSON is 422, not the old SPA 405). Signups from this binary mint
Ed25519 operational keys. Accounts created on `35aee29` and earlier are
still Schnorr and cannot use the responder; remint via signup. `mj
deploy` packs untracked files that are not gitignored —
`.identikey-dev-data/` (local signing JWK and pairwise salt) must stay
ignored. Deploy a clean tree, not a dirty checkout.

Keyspace wrap key derivation changed 2026-11-27 (`2ab4de0`, protocol
`16b06a1`): BLAKE3 `derive_key` with one context string per wrap
algorithm (protocol `docs/standards/identikey-keyspace-v1.md` §7.1,
convention in `key-derivation.md`). A wrap sealed by an earlier build
does not open under a later one. This is not
`IDENTIKEY_MANAGED_WRAP_KEY`, which is unchanged and still must not be
rotated. Production (checked 2026-11-27) does not serve
`/account/encapsulation/*` yet: a POST there gets the static fallback's
405, where a live handler such as `/managed-challenge/begin` gives 422.
The routes arrived in `fcdb920` (2026-10-21), after the live build. So
production has sealed no wrap under the old derivation, and the next
deploy brings the routes up on the new one. `identikey-local` and any
dev database that used those routes between `fcdb920` and `2ab4de0` hold
old wraps that stop opening once the binary is rebuilt. New derivations
follow the protocol's `key-derivation.md`. The §7.1 known-answer vectors
were reproduced with a second BLAKE3 implementation on 2026-11-27.

Encoding (cite protocol `docs/standards/encoding-conventions.md`).
Bytes stay bytes in Postgres, Rust, and CBOR. A **text** boundary
picks one encoding per kind — hex is diagnostics only, not the
identifier form. `Xid` `Display` / `FromStr` / JSON `xid` /
`GET /.well-known/xid/{xid}` / `/authorize/dev` / public OIDC `sub`
are **base58btc**. `Xid::to_hex` is diagnostics. Pairwise `sub` is
the same alphabet over **different** 32 bytes (HKDF of salt+sector+XID),
so it never equals a XID. After this cutover, Mjolnir
`owner_id` for `subject_type=public` is the base58 string; `mj logout`
&& `mj login` if an old hex token is still on disk.

| Value | Inside | Text boundary |
|---|---|---|
| XID (32 B SHA-256 of inception CBOR) | `bytea` / `[u8; 32]` | **base58btc** |
| Public OIDC `sub` | token claim | **base58btc** of that XID |
| Pairwise OIDC `sub` | token claim | base58btc of HKDF-SHA-256 (not the XID) |
| Pairwise salt | 32 B | env/file 64-hex (operator secret) |
| JWKS `x` / JWT | — | base64url (RFC 7517/7518) |
| Signing `kid` | — | opaque (not a XID) |
| identikey-auth Response (URN grant) | CBOR envelope | unpadded base64url (variable blob) |
| HTTP ETag of a XID document | SHA-256 of bytes | lowercase hex (cache validator) |
| WebAuthn `user.id` | — | UUID v5 (`NAMESPACE_URL` + xid bytes) |
| WebAuthn `user.name` / `/account` | — | base58btc XID |
| Account cookie / ceremony session | — | UUID |
| Whole envelope in chat/QR | CBOR | `ur:envelope/…` |

`Client::new` defaults to pairwise `sub` (HKDF of salt + sector + XID,
base58btc of those 32 bytes). Mjolnir owner checks are string equality against the
public `sub` (base58btc XID). Live `IDENTIKEY_CLIENTS` already has
`mjolnir-cli` (`http://127.0.0.1/callback`) and `mjolnir-term`
(`https://api.vm.worldtree.network/auth/callback`) as `auth=none`
`subject_type=public`. `mjolnir-cli` must list
`authorization_code`, `refresh_token`, and
`urn:ietf:params:oauth:grant-type:device_code`. Loopback `mj login`
uses the code grant. `mj login --device`, an SSH session, and a
Linux session with no display use the device grant. A client that
omits `grants` gets only code and refresh, so headless login is
`unauthorized_client` until that list is on the host secrets JSON.
`mjolnir-term` stays the code grant. Do not give the device grant to
taskmaster, Conduit, or `wtnf-web`. `taskmaster` / `taskmaster-laptop` stay
pairwise. Conduit laptop RP is confidential `id=localhost`
(`http://127.0.0.1:8008/_matrix/client/v3/login/identikey/callback`,
plus `http://localhost:8008/...`), `auth=client_secret_basic`, pairwise
sector `127.0.0.1`. Secret is not in this file; Conduit reads
`CONDUIT_OIDC_CLIENT_SECRET`. Next `mj deploy` of identikey picks the
host secrets JSON; until then the guest wrapper
`/app/target/release/identikey-server` exports `/root/identikey-clients.json`. The 2026-09-24 binary (`35aee29`) reads `subject_type` from
that JSON (`client_from_spec`). Tokens minted before that cutover stay
pairwise until `mj logout` and `mj login` again. The owner check is
`sub`. There is no Mjolnir user row.

Domains (checked 2026-09-18, bead `identikey-core-wzm` **P2**): both
NameCheap. `identikey.me` created 2023-07-20, registry expiry
**2030-07-20** (Duke multi-year renew; NameCheap WHOIS may lag). WHOIS
`clientTransferProhibited` only (registrar lock on; **not** .ME registry
lock). `identikey.io` expiry **2027-09-26**, same registrar lock,
`renewPeriod`. Remaining on wzm: independent expiry monitor (≥60 days,
not NameCheap email). Registry lock is extra.

Public SPA clients (PKCE `none`) may list extra `redirects` in
`IDENTIKEY_CLIENTS`. CORS on `/token` (and the rest of the OP) allows
those redirect origins, including loopback port flexibility.

World Tree site CMS (`wtnf-web`):

```json
[{"id":"wtnf-web","auth":"none","redirect":"https://worldtree.network/admin/callback/","redirects":["http://127.0.0.1:5173/admin/callback/"],"sector":"worldtree.network"}]
```

Append that object to the existing `IDENTIKEY_CLIENTS` array on the
guest; do not replace taskmaster clients. Pairwise sector is
`worldtree.network`.

First production RP (taskmaster-web ADR 0001): two confidential
clients, never one. Pairwise sector is the redirect *host*.

| client | redirect (exact) | sector |
|---|---|---|
| production | `https://taskmaster.dev/auth/callback` | `taskmaster.dev` |
| laptop | `http://127.0.0.1:5173/auth/callback` | `127.0.0.1` |

Taskmaster guest already has `IDENTIKEY_ISSUER=https://auth.identikey.me`,
`IDENTIKEY_CLIENT_ID=taskmaster`, `ORIGIN=https://taskmaster.dev`
(RP derives redirect as `${ORIGIN}/auth/callback`). PKCE S256.
`client_secret_basic`. Reuse the existing client secret; do not mint a
second one and strand the RP.

Hosted login mints one token shape. A browser on this machine uses
authorization code + PKCE. A headless client uses the device grant
when that registration lists it. The wallet URN grant is a third
path and stays opt-in.

Two ways to get OIDC tokens, one proof format:

- **Managed (C2):** we hold Sign. A browser RP uses authorization-code
  + PKCE. The user authenticates to us with A3 passkeys. A native
  client that needs an edge identity proof uses
  `POST /managed-challenge/begin`, then `/finish/a3` or `/finish/a4`,
  then `/retrieve`. That ceremony signs one canonical identikey-auth
  v1 Challenge with the Ed25519 seed in `managed_key_blob`, and only
  after a fresh A3 assertion or a user-held A4 Elect signature bound
  to that Challenge. The account cookie does not authorize it. C1 is
  not this ceremony. The same consent also signs the Mjolnir session
  bind (`mjolnir-22ff.3.2`, code `b691f47`, folded `091d6bd`). Begin
  requires the session public key, operation, resource, and a 32-byte
  channel. The edge Challenge `aud` is canonical base58btc. The
  Challenge Response is not consent for the bind by itself.
- **Self-custody (C3/C4):** the wallet signs the Response and the
  session bind locally. The RP presents the Response as
  `grant_type=urn:identikey:params:oauth:grant-type:challenge-response`.

Protocol: sibling `identikey-protocol`
`docs/standards/identikey-auth-challenge-v1.md` (§8.1 dual signer) and
`docs/standards/identikey-oidc-urn-grant-v1.md`. This repo depends on
`identikey-auth` (workspace crate, protocol rev `fd073c0`).
`IDENTIKEY_DEV_LOGIN` is the dev stand-in at `/authorize/dev`.
Production login is passkey assertion: `/authorize` redirects to
`/authorize/passkey`. First account: `GET`/`POST /signup`
(`c2_native` + `create_managed`, Ed25519 operational key) then
`POST /webauthn/register/finish`. Adding a passkey to an existing XID
requires that XID's `identikey_account` session cookie. A XID alone
is public. Backup ownership proofs are future work. Assertion of an
unknown credential still inserts no account. Elect-key export at
signup is not this surface. Blobs sealed before `35aee29` are Schnorr
and fail closed on the responder; remint via signup.

<<<<<<< Updated upstream
Shapes (the stage before `intend`; Intention plugin skill `shape`) live
in `docs/shapes/`. A shape is an architecture conversation written down:
a trust or ownership map, a journey matrix, and every statement marked
Decided, Direction, or Open. It chooses among journeys; OpenSpec changes
pin each one. `docs/shapes/sign-in.md` (2026-12-03) covers sign-in across
the hosted OP, the native app, and passkeys: the passkey is the root of
browser sessions and never of the identity, and there is no pairing-code
journey for a remote browser. Build one of its Direction rows with
`intend --extract-from docs/shapes/sign-in.md`.
=======
## Intention

Work loop: intend → steer → change → advise → act → fold.
Tracker is beads (`bd`; DAG nodes are `--type node`). Living specs are
`openspec/specs/`; in-flight work is `openspec/changes/`. Read
[`openspec/AGENTS.md`](openspec/AGENTS.md) before changing behavior.
>>>>>>> Stashed changes
