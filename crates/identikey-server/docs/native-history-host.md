# Running a native history host

A native history host keeps and returns the public signed history of
identities that named it. The wire is
`identikey-protocol/docs/standards/identikey-native-history-service-v1.md`.
The code is `crates/identikey-server/src/native_history.rs`.

A host is a copy of public signed bytes. It signs nothing and decides
nothing. A wallet trusts a head only when two hosts it declared return
it, so a host is useful only if it is run apart from the other hosts an
identity names.

## What you need

- Postgres, with `fsync` on (the default). One database for this host
  and nothing else in it. The host applies its own migrations at boot.
- A DNS name for the host, and a certificate for that name from an
  authority that ordinary clients trust.
- The `identikey-server` binary.

The host reads `DATABASE_URL` and the settings below. It reads no wrap
key, no signing key, no salt, no WebAuthn setting and no client
registration, and it has no route other than the five of the standard.

## Start it

    export DATABASE_URL=postgres://history@localhost:5432/native_history
    export IDENTIKEY_NATIVE_HISTORY_BASE=https://history.example.org
    identikey-server native-history serve --bind 0.0.0.0:443 \
        --tls-cert /etc/history/fullchain.pem --tls-key /etc/history/key.pem

| Setting | Meaning |
|---|---|
| `IDENTIKEY_NATIVE_HISTORY_BASE` | The URI identities declare this host under. It must be `https`, a DNS name (no IP address, no `localhost`), with no userinfo, query, fragment or dot segment, at most 255 bytes (the full rule is section 3 of the wire standard). Unset, the host starts and serves no identity. Set, it is used exactly as written: an empty value, a value with a space before or after it, and a value that breaks a rule each stop the boot. |
| `IDENTIKEY_NATIVE_HISTORY_LIMITS` | Optional. Changes the limits below. See "Limits". |
| `IDENTIKEY_NATIVE_CLASSICAL_SOUND` | Default `true`. `true`, `1`, `false` or `0`, exactly. Read once at boot. Leave it alone unless the protocol owner says otherwise. |
| `--tls-cert`, `--tls-key` | PEM files. With them the host terminates TLS itself (HTTP/1.1). Without them it serves plain HTTP for your own terminator. |

**Choose the base once.** Identities sign it into their documents, and
the host records, for each identity, the base that identity's document
named. A host started with a different base serves none of the
identities that named the old one: they never named the new one. Their
records stay in the database, and the host serves them again when it is
started with the old base. An identity that later publishes a document
naming the new base, and is seeded there, is served under the new base.

This is not the same as an identity leaving. When an identity signs a
newer document that no longer names your host, you keep serving it
under the base it once named. A wallet restored from an old backup
needs that.

**Run one process for one database.** The set of identities the host
serves is read at boot and kept in memory. A second process on the same
database does not see an identity seeded through the first until it
restarts, and answers 404 for it in the meantime.

## Check it

    curl -s https://history.example.org/native-history/v1 | xxd | head

The answer is CBOR and contains the text
`identikey-native-history-service-v1` and your base. A wallet reads
this before it names your host, and refuses when the base differs from
the address the person typed.

    curl -s -o /dev/null -w '%{http_code}\n' \
        https://history.example.org/native-history/v1/11111111111111111111111111111111

404. A host answers 404 for every identity it does not serve, whatever
it holds.

`scripts/native-history-journey.sh` in the repository starts three
hosts on one machine with certificates it makes itself and replays the
protocol vectors against them. Run it to see a working host before you
set up your own.

## TLS and the per-source limits

The host limits requests by source address. With `--tls-cert` it sees
the client's address and the limits mean what the table says. Behind
your own terminator every client has the terminator's address: the
per-source limits then apply to all clients together, and you must
limit by source in the terminator.

The host does not read `X-Forwarded-For` or any other header to find
the source.

## Logs

The host's own log lines never hold a source address, and never hold
text taken from a record or a document. For a request about an identity
it does not serve it logs the outcome and no identity.

A terminator's access log holds the source address and the path, and
the path holds the identity. That pair says who asked about whom. Turn
the access log off for `/native-history/`, or drop the address or the
path from it.

## Limits

These are the defaults. To change some, set
`IDENTIKEY_NATIVE_HISTORY_LIMITS` to `name=value` pairs separated by
commas, for example

    IDENTIKEY_NATIVE_HISTORY_LIMITS=evidence_held=128,writes_per_minute=60

Every value is a whole number. An unknown name, a value that is not a
number, an empty setting, or a zero where the host needs at least one
stops the boot. The same setting is read on the provider.

Other hosts may run with other numbers. A wallet must not assume yours.

| Limit | Default | Names |
|---|---|---|
| POST body | 94,208 bytes | `post_body` |
| Seed or issuer-sync body | 16 MiB, 1,024 records | `seed_body`, `seed_records` |
| Document | 8,192 bytes | fixed by the wire |
| Writes from one source | 30 a minute, burst 10 | `writes_per_minute`, `writes_burst` |
| Seeds and issuer-syncs from one source | 6 an hour, burst 2 | `seeds_per_hour`, `seeds_burst` |
| Reads from one source | 120 a minute | `reads_per_minute` |
| Writes in flight, reads in flight | 32, 16 | `writes_in_flight`, `reads_in_flight` |
| Verification workers, queue | 2, 16 | `trial_workers`, `trial_queue` |
| Store workers, queue | 2, 8 | `ingest_workers`, `ingest_queue` |
| Seed and issuer-sync queue (one at a time) | 4 | `seed_queue` |
| Longest wait in a queue | 10 s | `queue_wait_ms` |
| Heavy identities, one at a time: a replay over 250 ms, or over 32 records before one has been timed | 250 ms, 32 | `heavy_replay_ms`, `heavy_records` |
| Space between two writes for one identity | 250 ms, or 20 times the last write if longer | `spacing_min_ms`, `spacing_factor` |
| Evidence records kept for one identity | 64 | `evidence_held` |
| New evidence for one identity | 12 an hour, burst 4 | `evidence_per_hour`, `evidence_burst` |
| New evidence for the whole host | 600 an hour | `evidence_host_per_hour` |
| New identities | 120 an hour, burst 20 | `new_xids_per_hour`, `new_xids_burst` |
| Identities on the host | 10,000 | `native_xids` |
| Verified states kept in memory | 1,024 states, 256 MiB by estimate | `cache_states`, `cache_mib` |

The memory figure is an estimate: twice the record and signature bytes
each state was built from. It decides what the host drops first. It is
not a measured bound on the memory of the process. The table of
per-source counters is cleaned of sources not seen for an hour and has
no hard cap.

The space between two writes holds for a seed as for a POST: a seed
that would store something for an identity written to a moment ago is
answered 429 with `Retry-After`. It does not apply between the records
of one seed.

One genesis record sent by POST for an identity the host serves is
verified before the verification workers are reached. That work is
bounded by the writes in flight, not by the two workers.

**Measured replay cost.** A release build on the development Mac
(Apple silicon), 2026-12-10, while the machine was heavily loaded (load
average over 100), so read these as upper figures. Chains of 1,000
records.

| Chain | Bytes | Verify in memory | Replay from the store, under the identity's lock | One more record at 1,000 |
|---|---|---|---|---|
| Ed25519 | 302,683 | 472 ms | 473 ms | 497 ms |
| Ed25519 with ML-DSA-87 | 7,478,683 | 4,584 ms | 5,779 ms | 7,702 ms |

That is about 0.5 ms a record for Ed25519 and about 5.8 ms a record with
ML-DSA-87. So the 250 ms line for a heavy identity falls near 530
Ed25519 records or near 43 hybrid records, and the 32-record line used
before an identity has been timed is about 185 ms of hybrid replay: the
two defaults agree. A hybrid identity of 1,000 records takes most of the
10 s queue wait for one write, and the next write to it waits 20 times
as long. Run the figures on your own machine with

    CARGO_PROFILE_RELEASE_STRIP=none cargo test --release -p identikey-keys --lib -- --ignored replay_figures --nocapture

(the strip setting is needed only on macOS).

Over a limit the host answers 429 or 503 with `Retry-After` and stores
nothing.

## What the host keeps, and for how long

| Kept | Bound | Removed |
|---|---|---|
| Chain records | no cap on length | never |
| Evidence records | 64 for an identity | never. Over the cap the host refuses new evidence and keeps what it has |
| Documents | one for each chain record at most | never |
| The fact that it serves an identity under a base | one row for each base it was proved to | never |
| Source addresses | memory only | at restart |

There is no delete. A published history cannot be withdrawn, by you or
by the person. The tables refuse `UPDATE` and `DELETE`. Do not remove
rows by hand: a host that drops records disagrees with the other hosts
of the same identity, and wallets that read both stop signing.

## Backup and restore

Everything is in the one database: records, documents, and the rows
that say which identities the host serves under which base. There is no
data directory. Back the database up as a whole and restore it as a
whole.

Start the restored database with the same
`IDENTIKEY_NATIVE_HISTORY_BASE`. Started with another base it serves
nothing it held, as above, until identities that name the new base seed
it.

A host restored from an older backup serves older heads. Wallets treat
that as a host that is behind and it costs them nothing as long as two
other declared hosts are current. Their next publish brings it forward.

## What not to share with the provider's operator

An identity that names your host and a provider's host is protected
against either one withholding or going back in time only if the two
do not fail together. Do not share with the operator of any other host
the identity names, the provider included:

- the database server or its storage volume,
- the database credential,
- the TLS terminator or gateway,
- the DNS account for the host name,
- the machine or the hosting account.

Two host names on one machine pass every check the software can make
and protect nobody. Whether two hosts are run by different parties is
a statement people make, not one the software can verify.

## On the provider (OP)

The same service mounts on the OIDC provider when
`IDENTIKEY_NATIVE_HISTORY` is exactly `1`. Any other value stops the
boot. Unset, `/native-history` and everything under it is 404.

- With `IDENTIKEY_NATIVE_HISTORY_BASE` unset, the provider serves no
  identity. The local development OP runs that way.
- With the native approval flag also set, `POST
  /native-history/v1/issuer-sync` exists: a wallet in the middle of a
  browser approval brings the provider up to date with it. A history
  that arrived that way is not served to anyone.

Do not set `IDENTIKEY_NATIVE_HISTORY` on a provider that another
machine can reach until both of these are true:

1. The account page escapes record text and carries a content security
   policy with no inline or remote script (quf.8 server review R4).
   The test `hostile_record_text_does_not_reach_the_account_page`
   checks it from the outside: a hostile head brought in through
   issuer-sync, a sign-in, and the real `/account` route asked with
   the session cookie.
2. The approval step does the same database work on every path and
   caps attempts for a ticket (quf.8 server review R12).

This change does not set the flag anywhere.
