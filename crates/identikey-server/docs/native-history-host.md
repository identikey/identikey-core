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
| `IDENTIKEY_NATIVE_HISTORY_BASE` | The URI identities declare this host under. It must be `https`, a DNS name (no IP address, no `localhost`), with no userinfo, query, fragment or dot segment, at most 255 bytes. A value that breaks a rule stops the boot. Unset, the host starts and serves no identity. |
| `IDENTIKEY_NATIVE_CLASSICAL_SOUND` | Default `true`. Read once at boot. Leave it alone unless the protocol owner says otherwise. |
| `--tls-cert`, `--tls-key` | PEM files. With them the host terminates TLS itself (HTTP/1.1). Without them it serves plain HTTP for your own terminator. |

**Choose the base once.** Identities sign it into their documents. If
you change it, every identity that named the old value is still served
(the host never stops serving an identity), and none can newly name the
host under the old value.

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

They are fixed in the code (`Limits::default`). There is no setting.

| Limit | Value |
|---|---|
| POST body | 94,208 bytes |
| Seed body | 16 MiB, 1,024 records |
| Document | 8,192 bytes |
| Writes from one source | 30 a minute, burst 10 |
| Seeds and issuer-syncs from one source | 6 an hour, burst 2 |
| Reads from one source | 120 a minute |
| Writes in flight, reads in flight | 32, 16 |
| Verification workers, queue | 2, 16 |
| Store workers, queue; seed queue | 2, 8; 4 |
| Longest wait in a queue | 10 s |
| Heavy identities (a replay over 250 ms; over 32 records before one has been timed) | one at a time |
| Space between two writes for one identity | 250 ms, or 20 times the last write if longer |
| Evidence records kept for one identity | 64 |
| New evidence for one identity | 12 an hour, burst 4 |
| New evidence for the whole host | 600 an hour |
| New identities | 120 an hour, burst 20 |
| Identities on the host | 10,000 |
| Verified states kept in memory | 1,024, 256 MiB |

Over a limit the host answers 429 or 503 with `Retry-After` and stores
nothing.

## What the host keeps, and for how long

| Kept | Bound | Removed |
|---|---|---|
| Chain records | no cap on length | never |
| Evidence records | 64 for an identity | never. Over the cap the host refuses new evidence and keeps what it has |
| Documents | one for each chain record at most | never |
| The fact that it serves an identity | one row | never |
| Source addresses | memory only | at restart |

There is no delete. A published history cannot be withdrawn, by you or
by the person. The tables refuse `UPDATE` and `DELETE`. Do not remove
rows by hand: a host that drops records disagrees with the other hosts
of the same identity, and wallets that read both stop signing.

## Backup and restore

Everything is in the one database: records, documents, and the rows
that say which identities the host serves. Back it up as a whole and
restore it as a whole.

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
   checks the page from the outside.
2. The approval step does the same database work on every path and
   caps attempts for a ticket (quf.8 server review R12).

This change does not set the flag anywhere.
