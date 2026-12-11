# Running a native history host

A native history host keeps and returns the public signed history of
identities that named it. The wire is
`identikey-protocol/docs/standards/identikey-native-history-service-v1.md`.
The code is `crates/identikey-server/src/native_history.rs`.

## Downloads

Versioned partner-preview packages are distributed through
[GitHub Releases](https://github.com/identikey/identikey-core/releases).
Each Linux x86-64 or ARM64 archive includes the server, a systemd unit, example
configuration, this guide, installation instructions, licenses, and build
metadata. Download its matching SHA-256 file and verify it before installing.
See [installation instructions](../../../packaging/native-history/INSTALL.md).
Draft releases are not public downloads; if no preview is listed, no package
has been published yet.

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

Every value is a whole number written in digits only. The boot stops
on an empty setting, an unknown name, a name given twice, a value that
is not digits (no sign, no space, no decimal point), a value outside
the range in the table, and a combination the rules under the table
refuse. The same setting is read on the provider.

The ranges are this program's. They are not part of the wire, and
other hosts may run with other numbers. A wallet must not assume
yours.

**The ranges are ceilings and floors, not advice.** A value inside its
range starts the host. It is not thereby right for your machine. Keep
the defaults unless you have measured a reason, and read these first:

- At the top, memory. `writes_in_flight` times `seed_body` may reach
  8 GiB of request bodies, and decoding a body and copying its records
  takes more than the body itself: allow two to three times the product.
  `cache_mib` may reach 16 GiB by the host's own estimate, which is not
  a measured bound. A seed body of 256 MiB is one request the host must
  hold whole. Sixty-four workers are sixty-four processors' worth of
  signature checking at once.
- At the bottom, usefulness. A `post_body` or `seed_body` near 1,024
  bytes cannot carry a record signed with ML-DSA-87: one such signature
  is 4,627 bytes. The default `post_body` (94,208) is the largest valid
  request. `seed_records=1` takes a new identity only at its first
  record, so an identity that has ever changed cannot be seeded or
  synced there. These settings are restrictive. They reveal nothing.

Sizing, as a start:

- Memory for bodies: `writes_in_flight` × `seed_body` × 3 should fit
  beside the database's memory and the cache. The defaults come to
  about 1.5 GiB at the very worst.
- Workers: `trial_workers` + `ingest_workers` + 1 (the seed worker)
  at or under the processors you give the host. The defaults use 5.
- `seed_records` and `seed_body`: by the measured figures below, a
  seed of 1,024 hybrid records is about 6 s of one processor and
  about 7.5 MiB. Raise them only if your users' chains are longer, and
  raise `queue_wait_ms` with them.
- Rates: per source and an hour or a minute. Behind a terminator every
  request has the terminator's address, so the per-source rates become
  rates for everyone.

The host never raises a limit by itself, and never by who is asking.

Rules across limits, checked on the whole setting:

- `spacing_min_ms` is at least 10, so two writes to one identity are
  always spaced, whatever `spacing_factor` is. The wait is never over
  an hour.
- `seed_body` is not under `post_body`.
- `writes_in_flight` times `seed_body` is at most 8 GiB. That product
  is the most request bytes the host can hold at once.
- A burst is not over its rate: `writes_burst` and
  `writes_per_minute`, `seeds_burst` and `seeds_per_hour`,
  `evidence_burst` and `evidence_per_hour`, `new_xids_burst` and
  `new_xids_per_hour`. So lowering a rate under its burst needs the
  burst lowered with it.
- `evidence_per_hour` is not over `evidence_host_per_hour`.

A 0 is taken only for `evidence_held`, `native_xids`, `cache_states`,
`cache_mib` and `spacing_factor`. For the first two it closes the host
to that work (no evidence kept, no new identity). For the cache it
turns the cache off. For the factor it leaves the minimum spacing. No
0 removes a bound.

| Limit | Name | Default | Lowest | Highest |
|---|---|---|---|---|
| POST body, bytes | `post_body` | 94,208 | 1,024 | 1,048,576 |
| Seed or issuer-sync body, bytes | `seed_body` | 16,777,216 | 1,024 | 268,435,456 |
| Seed or issuer-sync records | `seed_records` | 1,024 | 1 | 16,384 |
| Document, bytes | fixed by the wire | 8,192 | | |
| Writes from one source, a minute | `writes_per_minute` | 30 | 1 | 6,000 |
| and their burst | `writes_burst` | 10 | 1 | 1,000 |
| Seeds and issuer-syncs from one source, an hour | `seeds_per_hour` | 6 | 1 | 3,600 |
| and their burst | `seeds_burst` | 2 | 1 | 100 |
| Reads from one source, a minute | `reads_per_minute` | 120 | 1 | 60,000 |
| Writes in flight | `writes_in_flight` | 32 | 1 | 256 |
| Reads in flight | `reads_in_flight` | 16 | 1 | 1,024 |
| Verification workers | `trial_workers` | 2 | 1 | 64 |
| and their queue | `trial_queue` | 16 | 1 | 1,024 |
| Store workers | `ingest_workers` | 2 | 1 | 64 |
| and their queue | `ingest_queue` | 8 | 1 | 1,024 |
| Seed and issuer-sync queue (one worker) | `seed_queue` | 4 | 1 | 64 |
| Longest wait in a queue, ms | `queue_wait_ms` | 10,000 | 100 | 60,000 |
| Heavy identity: a replay over this, ms | `heavy_replay_ms` | 250 | 1 | 10,000 |
| or, before one has been timed, more records than this | `heavy_records` | 32 | 1 | 4,096 |
| Least space between two writes for one identity, ms | `spacing_min_ms` | 250 | 10 | 3,600,000 |
| or this many times the last store call, if longer | `spacing_factor` | 20 | 0 | 1,000 |
| Evidence records kept for one identity | `evidence_held` | 64 | 0 | 1,024 |
| New evidence for one identity, an hour | `evidence_per_hour` | 12 | 1 | 3,600 |
| and its burst | `evidence_burst` | 4 | 1 | 1,000 |
| New evidence for the whole host, an hour | `evidence_host_per_hour` | 600 | 1 | 1,000,000 |
| New identities, an hour | `new_xids_per_hour` | 120 | 1 | 100,000 |
| and their burst | `new_xids_burst` | 20 | 1 | 10,000 |
| Identities on the host | `native_xids` | 10,000 | 0 | 10,000,000 |
| Verified states kept in memory | `cache_states` | 1,024 | 0 | 1,000,000 |
| and their size by estimate, MiB | `cache_mib` | 256 | 0 | 16,384 |

Heavy identities are worked on one at a time in each pool, and never
take more than one of its workers, so light identities are not held
behind them.

The memory figure is an estimate: twice the record and signature bytes
each state was built from. It decides what the host drops first. It is
not a measured bound on the memory of the process. The table of
per-source counters is cleaned of sources not seen for an hour and has
no hard cap.

The space between two writes holds for a seed as for a POST: a seed
that would store something for an identity written to a moment ago is
answered 429 with `Retry-After`. It does not apply between the records
of one seed.

**Where signature work is bounded.** Not all of it is bounded by the
verification workers. In full:

- A seed's chain and an issuer-sync's chain are verified on the one
  seed worker, behind the seed queue.
- A POST for a served identity replays what the host holds, and checks
  the new record, on a verification worker, behind that queue.
- One genesis record sent by POST for a served identity (a second
  genesis, which becomes evidence) is verified once before the
  verification workers are reached. That one check is bounded by the
  writes in flight (32) and the source's write rate, not by the two
  workers. It uses the same processors as everything else.
- Each issuer-sync asks the approval routes for one ticket proof, which
  is one signature check, also for a ticket that was used before. That
  is bounded by the seed rate of the source and the writes in flight.
- The store replays an identity again under its lock when it stores a
  record. That is bounded by the store workers.

A long issuer-sync holds one identity's lock for the replay and for
storing every new record. The queue wait above is a wait to start, not
a limit on that time. A person with a key of a large identity can keep
that identity busy; the caps and the spacing limit how often.

**A POST or a seed can answer 500 after it stored.** The record is
stored in one transaction, and then the host reads the head again and
handles the document. If the database fails in that second part the
answer is 500 with an empty body, and the record is there. This
happens only for an identity the host serves or a seed that proved it
names the host, so it tells a stranger nothing. A publisher must not
count an error as stored or as not stored: it reads the bundle back,
or sends the same record again and gets `duplicate`, which also
repairs the document. Issuer-sync is different, as follows.

**Issuer-sync answers (provider only).** Before the ticket is looked
at: 413 for a body over `seed_body`, 429 for the source's rate, 503 for
the writes in flight, the last two with `Retry-After`. From the ticket
on there is `synced` and one failure answer, 409 `not-synced`, with no
`Retry-After`: also when the chain has more than `seed_records`
records, and when no seed worker came free within `queue_wait_ms`. In
both of those the ticket's one sync is already spent.

`not-synced` means nothing was stored, with one exception. Storage is
one transaction, and nothing that can fail runs between its commit and
the answer. If the database connection is lost while the commit is
being acknowledged, the host cannot know whether the commit took
effect, answers `not-synced`, and the records may be there. The log
has a `store error in issuer-sync` line when that can have happened.
Nothing needs repair: the records are valid and the next approval
shows which head the provider has.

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
