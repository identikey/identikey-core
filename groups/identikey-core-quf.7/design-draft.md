# quf.7 initial architecture draft: native history resolution

Change `add-native-history-resolution`, capability
`native-history-resolution`. Author: Fable (`claude-fable-5-2`),
2026-12-05. Draft only. Nothing here is implemented, committed, or
folded. The gating reader is chosen by the parent (Astra for a
Fable-authored contract).

Every statement is marked **Decided** (this draft pins it),
**Direction** (intended, the builder may adjust and must say so), or
**Open** (a fork for the parent, section 12).

## 1. Inputs read

| Source | Used for |
|---|---|
| `groups/identikey-core-quf.7/packet.json` | Goal, write-set, do-nots |
| `groups/identikey-core-quf.3/design-draft.md` D5, section 5 (quf.7), R1 to R3, evidence checklist | Release policy: N, K, independence, evidence owed |
| `docs/ARCHITECTURE.md` ADR-007 | Declared resolvers, threshold reads |
| `openspec/changes/add-native-identity-authority/design.md` sections 6, 13, 14, 15 | Signed record, checkpoint, document projection, writer duties |
| `openspec/changes/add-native-authority-store/design.md` sections 3 to 6, 10 to 14 | Store API, replay cost, `install_pin`, what `public_history` is not |
| `crates/identikey-keys/src/native_authority.rs` at `7a7bc6c` | Actual signatures and limits |
| `openspec/changes/add-native-wallet-history/design.md`, `groups/identikey-core-quf.5/design-draft.md` section 9 | Port contracts, what quf.7 must do |
| `../identikey-desktop/src-tauri/src/native_history.rs` at `f03c11b` | `PublicationPort`, `FreshnessPort`, `check_freshness_in`, `commit_document`, `replace_device`, `create_genesis`, `begin_genesis`, `restore_into`, `bind_bundle`, `replay` |
| `../identikey-protocol` at `1da223a`: `native_state.rs`, `identikey-native-identity-v2.md` | `NativeState` (it is `Clone`), `document_projection` |
| `bc-xid` 0.23.0 `xid_document.rs` | `resolution_methods`, `XIDDocument::from_xid` |

Facts found in the code that shape this draft:

1. `document_projection` checks the digest, the decode, and the XID. It
   returns nothing about declared hosts. No code anywhere reads
   `resolution_methods` yet.
2. `create_genesis` generates the key inside the call, so a caller
   cannot hand it a document for that key. The path that works is
   `create_genesis(.., None, ..)` and then `begin_genesis(.., document)`.
3. `check_freshness_in` returns `conflict` when a reply differs from the
   held chain and stores nothing. The quf.5 draft's table says the rival
   is stored. The port has no way to hand a rival over.
4. The store has no place for document bytes. `PublicHistory` in the
   store carries records only.
5. Every `ingest_candidate`, including one that ends as `duplicate`,
   `unlinked`, or `rejected`, replays the whole stored history under the
   head row lock first (unless an idempotency key hits).
6. Both ports are `None` in the app today, and only `history_status` is
   a Tauri command.

## 2. What this node builds

1. A wire: `identikey-native-history-service-v1` (protocol repo, spec
   and vectors). Section 3.
2. A host: the service in `identikey-server`, mounted on the OP behind a
   flag and runnable alone as `identikey-server native-history serve`.
   Sections 4 to 6.
3. A client: `native_resolution.rs` in the desktop, which implements
   both ports over HTTPS, builds and reads the resolver document, and
   adds the setup, publish, and check commands. Sections 7 to 9.
4. A harness: `scripts/native-history-journey.sh`. Section 10.

It builds no browser login, no relocation page, no deployment, and no
DNS. It claims no production independence.

## 3. Wire: `identikey-native-history-service-v1`

**Decided.** The service adds no identity derivation, no signature
domain, and no new record shape. It carries three existing byte forms:

- the signed record of authority section 6,
  `{ "record": bstr, "sigs": [ * { "alg": tstr, "sig": bstr } ] }`;
- the wallet history bundle `identikey-native-history/1` exactly as
  `native_history.rs` writes it:
  `{ "format", "xid", "chain": [signed], "other": [signed], "head", ?"document" }`;
- the XID document bytes the head commits to.

The spec states the bundle normatively, because until now only desktop
code defines it. All bodies are canonical CBOR, `application/cbor`. A
body that does not re-encode to the same bytes is malformed.

### 3.1 Declared endpoint (fork F2)

**Decided (recommended option of F2).** A declared host is one URI in
the document's `resolution_methods`. It is a base. The service lives at
`{base}/native-history/v1`. `{xid}` in a path is base58btc.

A URI is a valid declared host only when all of these hold:

- scheme `https`;
- the host is a DNS name. No IP literal, no `localhost`;
- no userinfo, no query, no fragment, no dot segments, at most 255
  bytes, host compared in lower case;
- no other URI in the set has the same host name.

The set has 2 to 5 entries. A writer refuses to commit a document that
breaks any rule. A reader counts an entry that breaks a rule as a
declared host that never answers: it stays in N and is never a vote. So
a document with one valid host can never reach K = 2 and the identity
refuses every consequential read. That is fail-closed and the wallet
never writes such a document.

Two different host names is the only independence the software can
check. Whether two hosts are run by different parties is a statement a
person makes (quf.9). The spec says so in those words.

### 3.2 Routes

| Route | Body | Answer |
|---|---|---|
| `GET {base}/native-history/v1/{xid}` | none | 200 bundle, or 404 |
| `POST {base}/native-history/v1/{xid}/records` | `{ "entry": signed-record, ?"document": bstr }` | 200 result, or a refusal below |

**GET.** The bundle is built from `public_history`: `chain` in sequence
order, `other` as the handoff (if any) followed by evidence in stored
order, `head` as SHA-256 of the last chain record, and `document` only
when the host holds bytes for the digest the head record commits to.
The record and signature bytes are the ones the host was given. The
wallet's own `decode_history` accepts this bundle unchanged.

404 covers an unknown XID, a hosted XID, a XID with a pin and no chain,
and a malformed path segment. The response carries
`Cache-Control: no-store`. The bundle is a host's copy of public signed
bytes. It carries no time, no signature by the host, and no statement
that the head is current.

**POST.** One signed record for each request, and optionally the document
that record commits to. Result:

    { "outcome": tstr,
      "have": { "seq": uint, ?"digest": bstr(32) },
      ?"document": tstr }

`have` is the host's checkpoint (authority section 6) after the call. It
is a statement by the host. It carries no signature and is not
freshness. `document` is `stored`, `held` (already there), or
`refused:<reason>`.

| Outcome | HTTP | Stored |
|---|---|---|
| `accepted`, `superseded`, `conflict`, `retained` | 200 | one record |
| `duplicate` | 200 | nothing |
| `unlinked`, `refused:not-next` | 409 | nothing |
| `rejected:<verifier reason>` | 422 | nothing |
| `refused:authority-mode-hosted` | 409 | nothing |
| `refused:xid-busy`, `refused:rate` | 429 with `Retry-After` | nothing |
| `refused:busy`, `refused:host-full` | 503 with `Retry-After` | nothing |
| body over the cap | 413 | nothing |

The record's own `xid` must equal the path XID, or 400.

### 3.3 Vectors

`docs/standards/vectors/native-history-service-v1/native-history-service-v1.json`:

- declared-URI table: accepted and refused URIs with the reason;
- three bundles as bytes (genesis with a document; a chain whose head
  changes the document; a chain with one rival in `other`), built from
  records already in `native-identity-v2.json` where one fits;
- publish requests and results as bytes for each row of the table above
  that a verifier outcome produces;
- reader cases: a held chain, the replies of each declared host, and
  the result (section 8). They are data, so a second implementation can
  reproduce the reader.

**Decided.** No protocol source file changes. The server and the
desktop each carry the small codec for the bundle and the publish body,
guarded by re-encode equality, as quf.5 already does. One upstream note
that blocks nothing: a public bundle codec and a
`declared_resolvers(document)` accessor in `identikey-auth` would
replace three hand-written copies.

## 4. Host

**Decided.** Module `crates/identikey-server/src/native_history.rs`.

- On the OP: mounted at `/native-history` only when
  `IDENTIKEY_NATIVE_HISTORY` is exactly `1`. Any other value fails boot.
  Unset makes the base path and everything under it 404. It is not set
  on the production guest by this node.
- Alone: `identikey-server native-history serve --bind <addr>
  [--tls-cert <pem> --tls-key <pem>]`. It needs `DATABASE_URL` and
  nothing else. It reads no wrap key, no signing JWK, no pairwise salt,
  no WebAuthn setting, and no client registration, and it mounts no
  other route. It applies the existing migrations at boot. Its database
  has an empty `accounts` table and no managed key.

The alone mode is the independently runnable resolver. Its setup lives
in `crates/identikey-server/docs/native-history-host.md`: Postgres with
`fsync` on, one database, a certificate for the declared name, the one
command, and how to check it with `curl`. It names what the operator
must not share with the OP's operator: database, volume, credential,
gateway, DNS account.

**Decided.** The host calls `ingest_candidate` and `public_history`
only. It has no route to `install_pin` or `ingest_pinned_run`. It never
calls `authority_snapshot` or `authority_for_update`: it gates nothing
and serves bytes. It passes no idempotency key, so the public route
writes no attempt rows. `classical_sound` is one value read at boot
(`IDENTIKEY_NATIVE_CLASSICAL_SOUND`, default true). No request changes
it.

**Decided.** Mode binding is untouched. On the OP a genesis for a
hosted XID is `refused:authority-mode-hosted` from a cheap
`authority_mode` read, before any verification. A native XID gets no
`accounts` row from anything here.

### 4.1 Document bytes on the host (fork F4)

A reader that meets a changed commitment needs the bytes, and the store
has no place for them.

**Decided (F4, r1).** The table is not in this packet. The parent must
widen the write-set before anyone adds
`0016_native_history_documents.sql`. This node stores document bytes as
files, and that contract is the one implementation follows.

Path: `$IDENTIKEY_DATA_DIR/native-documents/<xid-hex>/<digest-hex>`.
The directory is created at boot, mode `0700`. A write uses a temp file
in the same directory, `fsync`s the file, renames it over the digest
name, then `fsync`s the directory. A crash leaves a `*.tmp` name, which
readers ignore. Two writers of the same digest: if the file is already
there and the bytes match, the write is a success and stores nothing
new; if the bytes differ, the host refuses and keeps the first file.
The file is not a second authority store. Backup and restore copy this
directory with the database. A database restored without the directory
serves heads whose document reads `document-missing` until a publisher
sends the bytes again. It does not invent a document.

The host stores document bytes only when all of these hold after the
record in the same request has been handled:

- at most 8,192 bytes;
- SHA-256 equals the `document` field of the XID's current head record;
- `document_projection(xid, digest, bytes)` succeeds.

So the host never stores bytes that no accepted record commits to, and
the count of documents for a XID is at most its chain length. The
record and the document are two transactions, because
`ingest_candidate` owns its own. A reader that arrives between them
sees a head with no document and gets `document-missing` from the
wallet, with the disk unchanged. The publisher's read-back (section 7)
closes the gap before it reports success.

`GET /.well-known/xid/{xid}` is unchanged and stays 404 for a native
XID. A document served without its chain cannot be told from an older
one.

### 4.2 TLS (fork F6)

**Decided (recommended option of F6).** The alone mode can terminate
TLS itself when given a certificate and key. Without them it serves
HTTP and the setup document says to put it behind the operator's own
terminator. The harness uses the built-in listener.

## 5. Admission before ingest

The store fact: one `ingest_candidate` replays every stored record of
that XID, verifying every signature, with the head row locked. quf.6
measured 74,627 ms for 1,000 ML-DSA-87 records in a debug build, about
75 ms a record. Lookups for that XID wait or get `Busy` for that long.
The route is unauthenticated.

**Decided.** The host does five things in order, and a request stops at
the first that refuses it. Nothing in stages 0 to 3 takes the head
lock. No stage shortens a history, drops evidence, or skips a verifier
check.

**Stage 0, transport. No parsing.**

- Body cap 94,208 bytes. That is one maximum signed record (65,536 +
  4 × 4,627), one maximum document (8,192), and framing.
- 30 writes a minute for each source address, burst 10. Over: 429.
- 32 writes in flight for the whole host. Over: 503.
- Reads: 120 a minute for each source, 16 in flight. A bundle is never
  cut short.

The source address is a weak key. Every bound below holds without it.

**Stage 1, parse. No signature work.** Canonical decode. The store's
own limits (record size, at most 4 signatures, signature length). Path
XID equals record XID. Read `seq`.

**Stage 2, cheap reads. No lock, no replay.** `authority_mode` and
`status`.

- Hosted: `refused:authority-mode-hosted`.
- `seq` above `head_seq + 1`: `refused:not-next`, with `have`. The
  verifier would answer `unlinked` after a full replay. The host gives
  its own refusal and does not borrow the verifier's word.
- No head row (a new XID): at most 120 new XIDs an hour for the host,
  burst 20, and at most 10,000 native XIDs held. Over:
  `refused:rate` or `refused:host-full`.

**Stage 3, trial. Signature work, outside the lock (fork F3).** The
host keeps, in memory, the verified `NativeState` of recently used
XIDs. An entry is valid only while the store's `HeadStatus` for that
XID equals the one the entry was built from (status, head sequence and
digest, handoff digest, fork sequence, evidence count, pin). The host
reads `status` on every request to check.

- Warm: `observe` the candidate against that state. Cost: the
  candidate's own signatures, at most four verifications.
- Cold: build the state from `public_history` by replay, in a worker,
  without the lock. Cost: one full replay. The host times it and keeps
  the figure with the entry.

If the trial says `unlinked` or `rejected:*`, the host answers that and
stops. A trial `duplicate` skips `ingest_candidate` and does not take
the head lock. It does not skip the document. When the request carries
document bytes, the host re-reads `status` and stores the file only if
that head's record still commits to the digest and `document_projection`
accepts the bytes. If the head moved, the record result stays
`duplicate` and the document result is `document-head-moved`. The two
results are separate fields. A crash after the record commits and
before the rename is repaired by posting the same record and document
again: ingest is not called, and the file is written. A test cuts
between the commit and the rename, retries, and reads the document back.

The cache decides only refusals and duplicates. It never accepts
anything: every stored row still goes through the store's own replay in
stage 4. A wrong cache entry can refuse a good record or call it a
duplicate. The publisher does not trust that answer either. It reads
the bundle back (section 7).

Cache bound: 1,024 states or 256 MiB, whichever comes first, least
recently used out.

**Stage 4, ingest. Only for a candidate the trial classed as
state-changing.** Budgets, all in memory, for one process:

| Bound | Value | When exceeded |
|---|---|---|
| Trial and cold-build workers | 2, queue 16, queue wait 10 s | 503 `refused:busy` |
| Ingest workers | 2, queue 8 for each class, queue wait 10 s | 503 `refused:busy` |
| Heavy class | a XID whose last measured replay is over 250 ms, or unmeasured with more than 32 stored records. Heavy work may hold 1 worker of each pool | queues behind other heavy work |
| One XID at a time | 1 trial or ingest in flight for a XID | 429 `refused:xid-busy` |
| Spacing for one XID | the next state-changing ingest starts no sooner than the larger of 250 ms and 20 × its last measured replay after the previous one ended | 429 `refused:xid-busy`, `Retry-After` set to the wait |
| Evidence for one XID | 12 `conflict` or `retained` ingests an hour, burst 4 | 429 `refused:rate` |
| Evidence for the host | 600 an hour | 503 `refused:busy` |

All values are defaults an operator may change, and the setup document
lists them. A restart clears budgets and the cache. Two processes over
one database double every per-process bound; the setup document says to
run one.

An admitted ingest runs to completion in its own task. A client that
disconnects does not cancel it, and nothing wraps verification in a
timeout. The 10 s limits apply only to waiting in a queue, before any
work starts.

**What each bound gives.**

- Someone with no control key for a XID can make the host do one trial
  for each request: at most four signature verifications on a warm
  entry. They never cause a replay under the lock, so they cannot make a
  lookup wait.
- They can cause one cold build for each XID each time it leaves the
  cache. That is a full replay outside the lock, on at most 2 workers,
  1 for heavy XIDs.
- A holder of a past or present control key can cause real ingests for
  that XID. Spacing holds them to at most 5% of one worker and holds
  the head lock at most 5% of the time. The evidence rate holds stored
  rivals to 12 an hour, about 1 MB an hour at the largest record size.
  Rivals over the rate are refused for now and can be sent later.
  Nothing is dropped from what is stored.
- A XID with a long history can always append: there is no length cap,
  so a revocation is delayed by spacing and never refused for size.

**Residual cost for each admitted item. Stated, not hidden.** One
state-changing ingest costs one full replay of that XID's stored
records plus the candidate's verification, with the head row locked
throughout. On quf.6's figure that is about 75 ms for each stored
ML-DSA-87 record in a debug build, so 74.6 s at 1,000. Lookups for that
XID are `Busy` for that long once for each admitted item. The builder
measures the same replay in a release build, for Ed25519-only and for
ML-DSA-87 chains, and puts both figures in the result. The released
wallet writes Ed25519-only records.

Seeding an empty host with a chain of n records through this route
costs n ingests whose replays grow, so about n²/2 verifications. That
is seconds for a released wallet's chain and not workable for a long
ML-DSA-87 chain. The store's pinned run is the operator's path for that
case. This node adds no route and no command for it.

## 6. What the host serves and refuses

**Serves.** The bundle for a native XID it holds, with every record,
every signature, the handoff, and all evidence. The head's document
when it holds the bytes. Outcomes of a publish as section 3.2 lists.

**Refuses or does not have.**

- Any statement of freshness, time, or currency. It has no clock in the
  wire.
- A pin, a pinned run, or any operator action over HTTP.
- A record for a hosted XID. A record with no control signatures cannot
  be stored, because only the verifier's outcomes write rows.
- Document bytes the head does not commit to, or that fail projection.
- Any user key, account, session, cookie, token, or passkey. The alone
  mode has none to read.
- A partial bundle. Over a limit it answers 429 or 503 with nothing.

## 7. Desktop: publication

**Decided.** `native_resolution.rs` holds one type that implements both
ports with a blocking HTTPS client. The builder uses `ureq` with
`rustls` if the lock already resolves a usable version, and says which
it took. `bc-xid`, `bc-envelope`, `bc-components`, and `dcbor` move
from dev-dependencies to dependencies at the versions already pinned.

**Cargo.lock.** `../identikey-desktop/src-tauri/Cargo.lock` is already
dirty by four lines (the `bc-*` and `dcbor` entries reordered under
`identikey-desktop`). The implementation keeps changes it did not make.
It commits only the lock changes its own dependency edits produce, does
not revert or reformat the existing hunk, and if cargo rewrites those
same lines it says so in the result. The same holds for the core
`Cargo.lock`.

**Decided (publish).** `PublicationPort::publish` is called only after
the record is durable in `native-history.ikh`. For each declared host
of the held head's document:

1. POST each chain record the host does not yet hold, in order, with
   the document on the record that commits to it. `accepted` continues.
   `duplicate` skips ingest and still runs the document path (section 5).
   `conflict`, `retained`, and `superseded` are recorded and do not
   stop the rest of the publication.
2. POST every record in `other`, whether or not the head was already
   `duplicate`. A host that already holds the head still receives a
   new rival.
3. GET the bundle. Decode it with `decode_history`. The host is done
   only when every local chain record and every local `other` record
   is present with the same unsigned bytes and the same signature
   bytes, and the document bytes equal the local document. The host
   may hold extra evidence. Whole-bundle equality is not required.

A 429 or 503 is retried up to five times, waiting `Retry-After` up to
60 s. `publish` returns `Ok` only when every declared host is done. A
host that is missing, refuses, or reads back differently makes it
`Err`, and the identity is not login-ready. The disk does not change
either way.

The bytes sent are the entries of the history file as stored, one for
each request. Fork F5 covers sending the whole file in one request.

**Decided (login-ready).** Login-ready requires all of these, in memory
for this run only: a held history with a document, a replay whose
status is `active` (a conflict, a handoff, or a superseded head is
never login-ready), and a publish that returned `Ok` for the current
publication key. The key is the hash of every chain record's unsigned
bytes and signatures, every `other` record's unsigned bytes and
signatures, and the document bytes. A new record, a new rival, or a
failed publish for that key clears it. It is not written to disk and
no signing path reads it. After a restart the page shows "publication
not checked" until the person checks. A candidate is never login-ready.

`commit_document` and `replace_device` call `publish` after their
history write has been renamed into place. A publish failure leaves
that history as it is and clears login-ready.

**Decided (a receipt is not freshness).** `PublicationReceipt` cannot
be turned into a `FreshHead`. `FreshHead` is still made only inside
`check_freshness_in`. A publish proves the hosts hold what this wallet
holds. It proves nothing about a newer record from another copy of the
wallet.

**Decided (relocation targets, r1 R4).** Before `commit_document`
renames the new history, it writes
`native-history-publish.json` in the wallet directory: the previous
document's host names, the new document's host names, and the new head
digest. The file is `fsync`ed, then the history is renamed. Restart
with that file still present retries publication to both lists through
`PublicationPort`. Login-ready counts only the new set. Failure at a
removed host is advisory: the receipt names that host as not confirmed,
and it must not say the host received the record. The file is removed
only after every new host read back and each removed host has either
read back or been recorded as unconfirmed. Freshness for the relocation
itself still comes only from the previous declared set. A new host is
not a vote for that step.

A crash after the history rename and before the old hosts are told is
the test: restart, the publish file is still there, the old host is
down, the receipt says unconfirmed, and a later retry delivers the
record when that host answers.

## 8. Desktop: freshness

**Decided (where the declared set comes from).** Only from the document
bytes that the held, replayed head commits to, read from disk and
passed through `document_projection`, then through the URI rules of
3.1. Never from a publish result, a `have` checkpoint, a host's
suggestion, the hosts typed at setup, or a proposed document that is
not yet the held head.

**Decided (authentication, fork F1).** TLS with the platform's web
roots to the exact declared host name. No redirect is followed. TLS
answers one question: which declared host replied. It is trusted for
nothing about the content.

**Decided (`read_declared`).**

1. GET the bundle from every declared host at once. Connect timeout
   5 s, 20 s for each reply, reply cap 64 MiB. A reply over the cap is
   not a vote.
2. A reply is a vote only when `decode_history` accepts it and its XID
   is the held XID. Anything else, including a 404, a TLS failure, and
   a bundle that fails replay, is no vote. One vote for each declared
   host.
3. Fewer than two votes: `Unavailable`. With two declared hosts, one
   silent host refuses the read. With three, one may be silent.
4. Compare votes by verified extension, not by the largest sequence
   number alone. Two chains that share a prefix and then differ are a
   fork. The port returns `Conflict { prefix, rivals }`. `prefix` is
   the signed records both votes share, from genesis through the parent
   of the fork, which may be longer than the wallet's held chain.
   `rivals` are the two signed records at the fork, plus any `other`
   records a vote already carried. The held tip is a checkpoint. It is
   not a vote and it is not the state those records are observed on.
5. Otherwise every vote is a prefix of the longest verified chain.
   Take that chain. A shorter vote is staleness and still counts.
6. If that head commits a different document than the held one, take
   the bytes from a vote that carries them. Missing bytes return
   `document-missing` and `check_freshness_in` writes nothing. When
   the bytes pass `document_projection` and the declared set differs,
   repeat from step 1 against the new set. At most four steps. Each
   step needs its own two votes from that step's declared set. A
   conflict found on an earlier step is stored before a later step is
   allowed to fail. A later failure does not delete that file and does
   not return a bare `Unavailable` in its place.
7. Return the final chain, and the final document when it differs from
   the held one.

Step 6 tightens what quf.5 wrote down. Without it, a wallet restored
from before a relocation would get a `FreshHead` from the old set,
whose hosts may have stopped at the relocation record. The "later read
of the new set" happens inside the port, before any `FreshHead`.

`check_freshness_in` then does what it does today: refuses a shorter
chain as `unpublished-records`, requires the document bytes on a
changed commitment or returns `document-missing` with the disk
unchanged, replays, and stores the extension and document together. The
network path adds no way around those checks, because the port can only
return a chain and a document.

**Decided (conflict evidence, r1 R1).** `FreshnessUnavailable` gains
`Conflict { prefix, rivals }`. The wallet does not append either rival
to `chain`, and it does not put a still-`accepted` prefix record into
`other`. Those records would not replay: `chain` must observe as
`accepted`, and `other` must observe as `conflict`, `retained`,
`superseded`, or `duplicate`.

The wallet writes `native-history-conflict.ikh` beside the history
file. It holds both full branches as exact signed records: the shared
prefix, then each rival. The write is a temp file, `fsync`, and rename.
The authority file `native-history.ikh` is not modified, so a missing
document on another path still changes nothing there.

Before the write, the wallet verifies on its own. It starts
`NativeState::new()`, observes `prefix` in order, and requires
`accepted` for each record. It then observes one rival (`accepted`) and
the other (`conflict`, `retained`, or `superseded`). Anything else
refuses the write. The held chain is not the starting state, so a fork
past the restored tip is not `unlinked`.

If that file exists, `commit_document`, `replace_device`, and every
other signing path return `conflict` before they take a passphrase
signature and before they call a port. Restart sees the file and keeps
the refusal. This node has no command that deletes it.

Vectors, as tests: a fork at sequence 5 while the wallet holds sequence
1, with the prefix supplied by the port; a fork at the next sequence,
where one rival would have been `accepted` on the held state; a remote
bundle that already contains `other` evidence. In each, the authority
file is unchanged, the conflict file survives a new process, and no
signature is produced.

A conflict discovered during a relocation is written before the next
declared-set step. If that later step cannot get two votes, the
conflict file remains and the error is `conflict`, not `Unavailable`.

**Decided.** The port has no input for a file. An export, a backup, or
a `file:` URI cannot be a vote: the first is never read by the port,
and the last fails the URI rules.

**Decided (stale restore).** `restore_into` is unchanged and makes
nothing current. The first signing act after it calls
`check_freshness_in`. A stale backup therefore either moves forward to
the hosts' head (and then signs from that head), or gets `Unavailable`
and signs nothing.

## 9. Desktop: bootstrap and commands

**Decided (the document).** `XIDDocument::from_xid(xid)` with the
declared hosts as `resolution_methods`, and nothing else. It names no
key. The chain is the only key authority, so the document holds no copy
of a key that could fall behind it, and the wallet needs no
encapsulation key it does not have. The builder confirms first that
`document_projection` accepts such a document and that its bytes are
the same on every encode; if either fails, return to the parent before
writing any genesis.

**Decided (setup).** Command `native_setup(passphrase, hosts)`:

1. Validate `hosts` by the rules of 3.1.
2. If there is no wallet, `create_genesis(dir, passphrase, None, ..)`.
   That writes the wallet and the device key and no chain.
3. If a history already exists, stop with `already-exists`. A candidate
   with no document stays a candidate. Nothing rewrites a genesis or
   changes a XID.
4. First-contact check: GET the bundle for this XID from every host
   named. If any returns a valid chain, stop with `history-exists`. If
   any cannot be reached, stop with `freshness-unavailable`. Only when
   every named host answers 404 does setup go on.
5. Build the document and call `begin_genesis(dir, passphrase, document, ..)`.
6. Publish.

An existing wallet with no history stays `needs-genesis` until the
person runs setup. No upgrade, launch, or unlock runs it for them.

Step 4 lowers the chance that a wallet which lost its history file
signs a second genesis. It does not remove it: a chain on hosts the
person did not name is not seen (authority section 14, "One writer" and
"The inception key").

**Direction (history lost, wallet kept).** `adopt_history(dir,
passphrase, bundle)` in `native_history.rs`: wallet present, history
absent, the same checks as `restore_into` (`decode_history`, XID equals
the wallet's key). It stores the bundle a named host returned in step 4
and makes nothing current. The next act runs a freshness read of the
set that bundle declares.

**Decided (other commands).** `native_publish()` and `native_check()`
(a freshness read; no passphrase). `commit_document` and
`replace_device` get the real port. A resolver-set change is reachable
as a function and proven in the harness. It has no page in this node
(quf.3 fork R3, option 1).

**Decided.** `check_freshness_in` runs under the directory lock, so the
network read does too. The timeouts in section 8 bound it.

## 10. Harness and tests

**Decided.** `scripts/native-history-journey.sh` starts three hosts in
the alone mode on loopback ports. Each has its own new database, its
own data directory, and its own certificate for a name such as
`host-a.native-history.test`, signed by a certificate authority the
script makes with `openssl`. It drops the databases and the directory
on exit and exits non-zero on any failure. The driver is a set of
ignored tests inside `native_resolution.rs` that the script runs with
`cargo test -- --ignored`.

**Decided (fixtures do not weaken production rules).** The harness
names pass the same URI rules as any other name. The client reaches
them through a constructor that takes extra trust roots and a
name-to-address map. That constructor is compiled only under
`cfg(test)`. The release build has no environment variable, setting, or
flag that adds a root, maps a name, allows `http`, allows an IP
literal, or allows two entries with one host. A test reads the URI
table from the protocol vectors and runs it against the production
validator.

**The harness is not independent ownership.** It is three processes on
one machine run by one person. It shows the network boundary: separate
databases, separate endpoints, authenticated names, publication from
the wallet to each host directly. It shows nothing about who operates a
host. G7 still needs a host another party runs, and quf.9 holds the
statement of who that is.

Journey runs, each named for the evidence line it gives:

| Run | Pass condition |
|---|---|
| Setup and publish, N = 2 | Both hosts read back equal; login-ready |
| Publish with one host down | `Err`; not login-ready; disk unchanged |
| Below threshold, N = 2, either host withheld | `freshness-unavailable`; no signature; no rewind. The remaining host still returns the full chain and it verifies |
| Operator withheld, N = 3 | Read reaches the head on two votes without host A |
| One host stale | The longer chain is taken; a held head is never rewound |
| Disagreement | `conflict`; rival stored in `other`; no later signature; evidence reaches every host |
| Stale-backup restore | Moves to the hosts' head before any signature, or refuses |
| Changed commitment, document withheld | `document-missing`; history file bytes unchanged |
| Resolver-set change | Fresh read of the current set, record signed, published to old and new hosts; a reader restored at the old head follows to the new set and gets its two votes there |
| Proposed host | A host named only in an uncommitted document is never asked for a vote |
| Backup offered as a host | `file:` refused by the URI rules; the port has no file input |
| Setup when a host already holds the XID | `history-exists`; no second genesis |
| Existing candidate | Stays a candidate; file bytes unchanged |

Server tests (real Postgres, as the store's tests):

- flag off is 404 everywhere; a wrong value fails boot;
- alone mode boots with only `DATABASE_URL`, and no wrap key or signing
  key is read or created;
- no route reaches `install_pin` or `ingest_pinned_run`;
- each row of the outcome table;
- a junk candidate for a XID with a stored history takes no head lock:
  a concurrent `authority_for_update` with a short `lock_timeout`
  succeeds while the trial runs;
- `not-next` and `duplicate` are answered with no ingest;
- each admission bound, with its HTTP status and `Retry-After`;
- spacing after a measured replay; the heavy class leaves a worker for
  light XIDs;
- evidence over the rate is refused and accepted later, and what is
  stored is never reduced;
- document bytes: wrong digest, wrong XID, malformed, not the head's,
  over the cap;
- the bundle the host serves decodes with the vectors and equals what
  was published, byte for byte in records and document;
- the release measurement of replay for both algorithms.

## 11. Files

| Path | Change |
|---|---|
| `../identikey-protocol/docs/standards/identikey-native-history-service-v1.md` | New spec |
| `../identikey-protocol/docs/standards/vectors/native-history-service-v1/` | New vectors |
| `crates/identikey-server/src/native_history.rs` | Routes, admission, alone mode |
| `crates/identikey-server/src/main.rs` | Flag, mount, subcommand |
| `crates/identikey-server/docs/native-history-host.md` | Operator setup |
| `crates/identikey-keys/src/native_authority.rs` | `put_document`, `document` (F4) |
| `crates/identikey-keys/migrations/0016_native_history_documents.sql` | **Outside the packet.** F4 |
| `.sqlx/`, `Cargo.toml`, `Cargo.lock` | As the above require |
| `scripts/native-history-journey.sh` | Harness |
| `../identikey-desktop/src-tauri/src/native_resolution.rs` | Client, document, ports, commands, journey tests |
| `../identikey-desktop/src-tauri/src/native_history.rs` | `Conflict` on the port error, status check, `adopt_history` |
| `../identikey-desktop/src-tauri/src/lib.rs`, `wallet.rs`, `Cargo.toml`, `Cargo.lock` | Wiring and dependencies |
| `../identikey-desktop/src/lib/identity.ts`, `src/routes/+page.svelte` | Setup, publish state, check |

Not edited by this node: `CLAUDE.md`, `docs/`, `openspec/specs/`. The
fold carries the flag, the subcommand, and the journey script into
them.

## 12. Forks for the parent

### F1. How a reader knows which host replied

- **Option 1 (recommended).** TLS with web roots to the declared DNS
  name. No new signature format. The limit: whoever controls a declared
  name's DNS or can get a certificate for it can stand in for that
  host. They can withhold or serve an older valid chain. They cannot
  forge. If one party can do that for two declared names, a wallet
  restored from an old backup could be given a stale head as fresh.
  That is the same party operating both hosts, which the independence
  statement already rules out.
- **Option 2.** A host key in the document, and replies signed over a
  reader nonce and the checkpoint. It removes the dependence on web
  roots and DNS. It is a new signing domain and a new key to manage for
  every operator, and it needs its own protocol review before any
  record declares it.
- **Option 3.** Both. Only worth it after option 2 has been reviewed.

### F2. What a declared endpoint is in the document

- **Option 1 (recommended).** An `https` base URI in
  `resolution_methods`, by the rules of 3.1. It is ADR-007 decision 1
  as written, and `bc-xid` already carries it.
- **Option 2.** A `bc-xid` service entry for each host. It can carry a
  name and key references. Nothing here needs them unless F1 option 2
  is taken, and it departs from ADR-007's wording.
- **Option 3.** A dedicated URI scheme. A reader that knows only
  `bc-xid` could no longer tell what to do with the entry.

### F3. The cheap check in front of `ingest_candidate`

- **Option 1 (recommended).** The trial against a cached verified state
  (section 5, stage 3). It uses only the shared verifier and the
  store's existing read functions. No new store API and no new
  cryptography. It costs memory and one more code path whose errors are
  refusals only.
- **Option 2.** The same trial with no cache: a full replay outside the
  lock for every candidate. Simpler. A keyless sender then costs a full
  replay for each request, so the worker bound becomes the only thing
  between a long-chain XID and a busy host.
- **Option 3.** A new store function that ingests only when the caller's
  expected head still holds, with the trial done by the caller. It
  removes the second replay for good candidates. It moves acceptance
  partly out of the store's own replay, which quf.6's review did not
  cover.
- **Option 4.** The protocol constructor that restores `NativeState`
  without verifying again (store design, fork 2). It removes the cost
  at the root, trusts the database for acceptance, and is a protocol
  change outside this packet.

### F4. Where the host keeps document bytes

- **Option 1.** The table. One store and one durability rule. It needs
  a migration outside the packet. **Blocked** until the parent widens
  the write-set. This review cycle does not implement it.
- **Option 2 (the contract for this node).** Digest-named files under
  the data directory, section 4.1. In packet. The durability, crash,
  concurrency, and backup rules are in that section.
- **Option 3.** The host serves no document and readers get it from the
  wallet's own copy. Not recommended: a restored wallet that meets a
  changed commitment could never go on.

### F5. What one publish request carries

- **Option 1 (recommended).** One signed record, and optionally its
  document. One request is at most one unit of expensive work, and the
  body cap is the verifier's own record size.
- **Option 2.** The whole history file in one `PUT`. It matches "the
  exact history bytes" most literally. The host must parse megabytes
  from a stranger, decide how many new records to admit, and report a
  partial result. A long history is sent in full every time.

### F6. TLS for the alone mode

- **Option 1 (recommended).** Optional built-in TLS. One binary and
  Postgres make a host, and the harness needs nothing else installed.
  It adds a TLS listener dependency to the server crate.
- **Option 2.** HTTP only, behind the operator's terminator. Fewer
  dependencies. The harness then needs a terminator on the machine, and
  an operator has one more part to run.

### F7. How conflict evidence reaches the wallet's file

- **Option 1 (the contract).** `Conflict { prefix, rivals }` on the
  port error. The wallet verifies both branches from `NativeState::new`
  and stores them in `native-history-conflict.ikh`. The authority
  history is not extended onto either branch. Signing stops while the
  file exists.
- **Option 2.** The port calls a new `record_rival` function itself.
  The trait stays as it is, and a network type gains a way to write the
  history file.

## 13. Limits that remain

- At two declared hosts, either operator can refuse every consequential
  read until the person changes the set, and changing the set needs
  that same read (quf.3, R1).
- First contact sees one branch. Setup's check covers only the hosts
  the person names.
- The cache and the budgets live in one process's memory.
- A long ML-DSA-87 chain cannot be seeded onto an empty host through
  the public route in useful time, and each append to it blocks lookups
  for the length of one replay.
- TLS names are the only host identity (F1).
- Login-ready is a fact about this run of the app. quf.8 decides what a
  login requires of the OP's own store.
- The harness is one operator on one machine.

## Evidence this node owes

| Line (quf.3 checklist or packet) | Where |
|---|---|
| Independent host with run instructions | Alone mode, `native-history-host.md`, boot test with no key material |
| Withheld-operator read | Journey: operator withheld, N = 3 |
| Below-threshold read | Journey: below threshold |
| Disagreement read | Journey: disagreement. Fork past the held tip, next-sequence fork, remote evidence already present. Authority file unchanged. Conflict file survives restart. No signature. |
| Rival published to a host that already has the head | Publish test: read-back contains the rival byte for byte. Signing stays refused. |
| Document repair after a duplicate | Cut after record commit, retry the same POST, document reads back. |
| Relocation publish after restart | Crash after the history rename. Old host down. Receipt says unconfirmed. Retry delivers when it answers. |
| Stale-backup restore | Journey: stale-backup restore |
| Backup offered as a host | Journey: backup offered as a host |
| Resolver-set change | Journey: resolver-set change |
| Export holds what an independent check needs | Bundle vectors; served bundle equals published bytes |
| Bounded expensive work before ingest | Server admission tests; release replay figures |
