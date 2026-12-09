# quf.7 architecture draft r3: native history resolution

Change `add-native-history-resolution`, capability
`native-history-resolution`. Author: Fable (`claude-fable-5-2`).
First draft 2026-12-05. **Revision r3, 2026-12-08.** Draft only. Nothing
here is implemented or folded. The gating reader is chosen by the parent
(Astra for a Fable-authored contract).

Every statement is marked **Decided** (this draft pins it),
**Direction** (intended, the builder may adjust and must say so), or
**Open** (a fork for the parent, section 12).

## 0. What r3 changes

r3 answers the r2 send-back (`reviews/2026-12-03-r2-advise.md`) and
brings the draft up to date with quf.8, which is now built on both
sides. R3 and F4 were accepted in r2 and are unchanged in substance.

| Item | Change | Where |
|---|---|---|
| R1 | Conflict evidence is one uniform object, the *evidence set*. Every decoded reply is scanned for evidence before votes are counted, so two hosts with the same chain and a rival in one host's `other` reach the conflict path. Every set is verified on its own from an empty state and kept. | 8.2, 8.3, 8.4 |
| R2 | The conflict file blocks signing, login-ready, and the start of a browser approval. Its sets are published record by record and read back exactly. Its bytes are part of the publication key. The disagreement journey matches. | 7.2, 7.3, 7.4, 8.4, 10 |
| R4 | Former-host targets are a durable list of complete endpoints. An entry leaves the list only after an exact read-back. An entry whose record never became durable is removed at reconcile. | 7.5 |
| quf.8 | What the app does on `stale-state`; issuer publication; how login-ready relates. | 7.6 |
| Candidate rule | `accepted_head` and login-ready are one definition. Login-ready is now a disk fact, not a per-run fact. | 7.4 |
| Reveal less | GET serves only identities that declared this host. POST answers tell a caller without a record of the chain nothing. No log pairs a source with a XID. | 3.2, 4.3, 5 |
| Source address | The socket peer, never a header, never a shared bucket. | 5, stage 0 |
| Dev loader | `native-approval load-history` is removed when the route lands. | 4.4 |
| quf.8 server review | What public ingest requires of pages and logs (R4), timing (R12), retention (R13). | 4.5 |

Three things the existing code cannot do, and what r3 defines instead:

1. The verifier cannot observe a record on a branch past the fork: its
   parent is not in the chain, so the answer is `unlinked`. An evidence
   set therefore holds the shared prefix and the records at the fork,
   and nothing later on the losing side.
2. The history file format requires every `chain` record to observe as
   `accepted` and every `other` record as evidence against that one
   chain. It cannot hold evidence whose supporting chain is longer than
   or different from the held chain. The conflict file is a new,
   separate format (8.4).
3. `commit_document` and `replace_device` do not check the replay
   status today. A history restored with a rival in `other` replays
   without error and could be signed from. r3 adds one signing gate
   (8.5).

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
| r3: `../identikey-protocol/docs/standards/identikey-browser-approval-v1.md` | `stale-state`, what the app owes after it |
| r3: `../identikey-desktop/src-tauri/src/browser_approval.rs`, `native_history.rs` (`accepted_head`) at `1f45acb` | `candidate_may_begin`, how `stale-state` ends a session today |
| r3: `crates/identikey-server/src/native_approval.rs` | Approve order, `source_of`, `load_history_dev`, `native_account_html` |
| r3: `groups/identikey-core-quf.8/reviews/2026-12-08-server-r1.md` R4, R12, R13 | What public ingest must not widen |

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

Facts added in r3:

7. `observe_inner` answers `duplicate` on the SHA-256 of the unsigned
   bytes alone, before any signature is checked. It answers `unlinked`
   when `seq` is above head + 1 or `prev` is not the digest of the
   chain record at `seq - 1`. A record at an occupied sequence becomes
   evidence (`conflict`, then `retained`). A handoff at head + 1 is
   `superseded`. Once the status is not `active`, a record at head + 1
   is `rejected:frozen`.
8. `replay` in the desktop observes `chain` first and `other` second and
   does not look at the final status. `decode_history` therefore accepts
   a bundle whose status is `conflict` or `superseded`.
9. `record_bytes` has no time and no nonce. Signing the same document
   on the same parent gives the same unsigned bytes and the same digest.
10. `accepted_head` returns a head only when the replay status is
    `active` and the authority is the head, and reports `candidate`
    when there is no document. `browser_approval_begin` refuses a
    candidate at any issuer but the loopback one. At approve time
    `current_head` calls `accepted_head` again.
11. On `stale-state` the desktop shows a message and drops the session.
    The provider leaves the request `attached`.
12. The provider's approve step answers `key-not-authorized` only after
    `ast` matched an active head, so a caller who holds the head digest
    can already learn that the provider holds an identity.
13. The store refuses a hosted XID inside `ingest_candidate`
    (`refused:authority-mode-hosted`), after `ensure_native`.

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

r3 adds, inside the same four: the wallet's push of its history to a
pinned provider after `stale-state` (7.6), and the removal of the
development loader that stood in for it (4.4).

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
| `GET {base}/native-history/v1` (r3) | none | 200 `{ "service": "identikey-native-history-service-v1", ?"base": tstr }` |

There is no other route. Nothing lists, counts, or searches XIDs, and
nothing takes part of a XID.

**Service description (r3).** The third route names no identity. `base`
is the host's configured own base (section 4), absent when none is
set. A wallet reads it before it signs a document that names the host,
and refuses when it is absent or differs from the URI the person gave
(section 9). Without it, a document could name a host under a URI the
host does not answer to, and that host would never serve the identity.

**GET.** The bundle is built from `public_history`: `chain` in sequence
order, `other` as the handoff (if any) followed by evidence in stored
order, `head` as SHA-256 of the last chain record, and `document` only
when the host holds bytes for the digest the head record commits to.
The record and signature bytes are the ones the host was given. The
wallet's own `decode_history` accepts this bundle unchanged.

**Decided (r3, served only where declared).** A host serves a bundle
only for a XID that has declared that host: the host holds, for that
XID, document bytes that a chain record committed to and whose
`resolution_methods` contain the host's own base (4.3). Every other
case is 404 with an empty body: an unknown XID, a hosted XID, a XID
with a pin and no chain, a malformed path segment, a native XID that
never declared this host, and a host with no base configured. The
response carries `Cache-Control: no-store`, no `ETag`, no
`Last-Modified`, and no CORS header. The bundle is a host's copy of
public signed bytes. It carries no time, no signature by the host, and
no statement that the head is current.

A host that was declared and later removed keeps serving, because the
document that named it is still in its directory. A reader restored at
an old head needs exactly that.

**POST.** One signed record for each request, and optionally the document
that record commits to. Result:

    { "outcome": tstr,
      ?"have": { "seq": uint, ?"digest": bstr(32) },
      ?"document": tstr }

`have` is the host's checkpoint (authority section 6) after the call. It
is a statement by the host. It carries no signature and is not
freshness. It is present only on a 200 result. `document` is `stored`,
`held` (already there), `document-head-moved`, or `refused:<reason>`.

| Outcome | HTTP | Stored |
|---|---|---|
| `accepted`, `superseded`, `conflict`, `retained` | 200 | one record |
| `duplicate` | 200 | nothing |
| `refused:not-linked` | 409 | nothing |
| `rejected:<verifier reason>` | 422 | nothing |
| `refused:authority-mode-hosted` | 409 | nothing |
| `refused:evidence-full` | 409 | nothing |
| `refused:xid-busy`, `refused:rate` | 429 with `Retry-After` | nothing |
| `refused:busy`, `refused:host-full` | 503 with `Retry-After` | nothing |
| body over the cap | 413 | nothing |

The record's own `xid` must equal the path XID, or 400.

**Decided (r3, what a refusal may say).** A caller who has not sent the
exact unsigned bytes of a record the host holds, or a record that the
verifier links to one, learns nothing about what the host holds:

- `refused:not-linked` is one answer for two causes: the host's cheap
  sequence and parent check (section 5, stage 2) and the verifier's
  `unlinked`. It is also the answer when the verifier says
  `rejected:pin-required`. It carries no `have`. An unknown XID and a
  known XID give the same status and body.
- `refused:authority-mode-hosted` is returned only by the store, and
  the store is reached only by a genesis that verified. Only the holder
  of that XID's inception key can produce one. r2 answered it from a
  cheap read before verification, which told anyone that a XID was a
  hosted account.
- `duplicate` with `have` goes only to a caller who sent the unsigned
  bytes of a stored record. That caller already has the history.

This is the same class the provider's approve step already accepts
(fact 12): holding the history is what lets a caller learn that a host
holds it. Holding the XID alone is not enough.

### 3.3 Vectors

`docs/standards/vectors/native-history-service-v1/native-history-service-v1.json`:

- declared-URI table: accepted and refused URIs with the reason;
- three bundles as bytes (genesis with a document; a chain whose head
  changes the document; a chain with one rival in `other`), built from
  records already in `native-identity-v2.json` where one fits;
- publish requests and results as bytes for each row of the table above
  that a verifier outcome produces, and the pair "unknown XID" and
  "known XID, record not linked" with byte-equal answers;
- evidence sets as bytes (8.3): one for each shape, with the verifier
  outcome of every record, and one refused set for each rule;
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
  on the production guest by this node, and 4.5 lists what must be true
  before anyone sets it there.
- Own base: `IDENTIKEY_NATIVE_HISTORY_BASE` is the URI under which
  identities declare this host. Set, it must pass the rules of 3.1 or
  boot fails. Unset, the host takes publications and serves no bundle.
  The local development OP runs that way.
- Alone: `identikey-server native-history serve --bind <addr>
  [--tls-cert <pem> --tls-key <pem>]`. It needs `DATABASE_URL` and
  nothing else to boot, and `IDENTIKEY_NATIVE_HISTORY_BASE` to serve
  anything. It reads no wrap key, no signing JWK, no pairwise salt,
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
hosted XID is `refused:authority-mode-hosted`. r3: that answer comes
from the store's own check inside `ingest_candidate`, which only a
genesis that verified reaches (3.2). r2 took it from a cheap
`authority_mode` read before verification. A native XID gets no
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
terminator. The harness uses the built-in listener. r3: the built-in
listener is the only mode in which the per-source limits of section 5
mean anything, because behind a terminator every client has the
terminator's address. The setup document says so.

### 4.3 What the host reveals (r3)

The owner's rule for an open choice is to take the reading that reveals
less about people and identities. Applied here:

**Decided.** After the host stores document bytes (4.1), it reads their
`resolution_methods`. If one entry equals the host's own base (hosts
compared in lower case, one trailing `/` ignored), it creates the empty
file `native-documents/<xid-hex>/declared` with the same temp, `fsync`,
rename, directory `fsync` steps. GET serves a XID only when that file
exists. The file is never removed. It is copied with the directory in
backup and restore. A database restored without the directory serves
nothing until a publisher sends the head and its document again.

What this gives. An OP that received a history only because someone
signed in there (7.6) never names itself in that identity's document,
so its GET says 404 for that XID to everyone. The fact "this identity
has signed in at this provider" is not readable from the history
route. `GET /.well-known/xid/{xid}` stays 404 for a native XID.

**Decided (logs).** The service's own code writes no log line and no
metric label that holds both a source address and a XID, and no log
line that holds any text taken from a record or a document. It logs
XIDs in base58, sequence numbers, digests in hex, outcomes, and
counters. Limits keyed on a source address live in process memory and
are never written to disk. The setup document tells the operator that a
terminator's access log would hold the pair, and to turn that off for
this path.

**What is still visible. Stated, not hidden.**

- A caller who knows a XID and a host that XID declared gets the whole
  history. That is the purpose of the route.
- A caller who names a XID while another request for that XID is in
  flight can get `refused:xid-busy`. That shows someone is publishing
  for that XID now. The wallet publishes only when its history changes
  or the person asks (7.4), so this shows a history change, which the
  bundle shows anyway a moment later.
- Answers are not constant time. Stage 2 runs the same statements for a
  known and an unknown XID, and a test pins that. The time of a read
  still grows with the size of what is stored.

### 4.4 The development loader (r3)

`identikey-server native-approval load-history` (debug builds only)
loads a desktop export into the local store with no HTTP and no
admission. It was a stand-in for this node's route.

**Decided.** The change that mounts the route deletes the command and
its JSON export shape, once the journey "candidate publishes to the
loopback issuer, then approves" (section 10) passes. Until that change
lands the command stays behind `cfg(debug_assertions)` and nothing
here calls it. One way into the store means one set of limits. If the
file is under another lane's lease when the builder gets there, the
builder says so and the deletion moves to that lane; the command is not
kept as a second path.

### 4.5 What public ingest requires of the provider (r3)

Until this node, a native history reached the provider's store only
through the debug loader. After it, anyone can put any verifier-valid
record there. The quf.8 server review
(`groups/identikey-core-quf.8/reviews/2026-12-08-server-r1.md`) names
three things this changes.

**Decided (R4 there: record text is hostile).** The verifier accepts
any text of 1 to 32 bytes for an operational entry's `alg` and for
each `privileges` entry. The host does not narrow that: a host that
refused a record the verifier accepts would disagree with other hosts
about the same chain. So the duty is on every reader of stored
records:

- any page that shows a field of a published record or document
  escapes it for HTML, and the response carries a content security
  policy that allows no inline or remote script;
- any log line that shows one writes it escaped or as hex.

`native_account_html` does neither today. That fix belongs to quf.8
(its R4). This node adds the test that proves it from the outside:
publish, through the route, a head whose operational entry has
`alg = "<script src=//ab.cd></script>"` and a privilege of the same
kind, sign in as that identity, and require that `/account` contains
no `<` from the record. `IDENTIKEY_NATIVE_HISTORY` must not be set on
any OP that is reachable from another machine until that test passes.
The alone mode has no page and is not affected.

**Decided (R12 there: timing).** This node adds no new answer to the
approve step and no new timing class. It makes the existing difference
matter more, because the store now holds identities that strangers
put there. The fix (the same statements on every path of
`load_authority`, and a cap on approve attempts for a ticket) belongs
to quf.8 and is a second condition on setting the flag on a reachable
OP. This node's own cheap reads follow the same rule (section 5,
stage 2).

**Decided (R13 there: retention).** What this route keeps, and for how
long:

| Kept | Bound | Removed |
|---|---|---|
| Chain records | No cap on length. One XID's writes are spaced (section 5). | Never. Accepted history is not cut. |
| Evidence records | 64 for a XID, 12 an hour | Never. Over the cap the host refuses new evidence and keeps what it has. |
| Document files | One for each chain record at most, 8,192 bytes each, plus the `declared` file | Never |
| Native XIDs | 10,000 for a host | Never |
| Attempt rows | None. The route passes no idempotency key. | n/a |
| Source addresses | Memory only | On restart |

Nothing here is a row about a person's sign-in. The route has no
delete. A person cannot withdraw a published history, and the setup
page of the wallet says so before the first publish.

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

**Decided (r3, source address).** The source is the address of the
socket peer, as the provider's approval routes take it (`source_of` in
`native_approval.rs`). No header is read for it: not
`X-Forwarded-For`, not `Forwarded`, not any other. There is no shared
bucket for "unknown": a request with no peer address is refused, and
with `axum::serve` there is none. Behind a reverse proxy the peer is
the proxy, so every client shares one allowance and the per-source
numbers above become limits on the whole host. A trusted-proxy setting
is an open requirement on core before hosted use. This node does not
add one and does not guess.

The source address is a weak key. Every bound below holds without it.

**Stage 1, parse. No signature work.** Canonical decode. The store's
own limits (record size, at most 4 signatures, signature length). Path
XID equals record XID. Read `seq`.

**Stage 2, link check. No lock, no replay, no signature work on stored
records.** Two reads, the same two for every XID whether the host
knows it or not: `status`, then the digests of that XID's stored
chain records by sequence, with the digests of its handoff and
evidence records (from the stage 3 cache when warm, else a store
read; **Direction:** a small `record_digests` read in
`native_authority.rs`, or `public_history` if the builder prefers no
new function).

- The candidate's digest equals a stored digest: it is a `duplicate`.
  No signature is checked, as in the verifier (fact 7). Go to the
  document path of stage 3.
- `seq` is 1 and it is not a duplicate: observe the candidate alone on
  `NativeState::new()`. A genesis verifies against nothing but itself.
  Anything but `accepted` is answered `rejected:<reason>` and stops.
  Then, if the XID has no head row: at most 120 new XIDs an hour for
  the host, burst 20, and at most 10,000 native XIDs held. Over:
  `refused:rate` or `refused:host-full`. A junk genesis fails before
  it can use up that allowance.
- `seq` is 2 or more: it must be at most `head_seq + 1`, and its `prev`
  must be the stored chain digest at `seq - 1`. If not:
  `refused:not-linked`, with no `have`. The verifier would answer
  `unlinked` after a full replay. The host gives its own refusal and
  does not borrow the verifier's word.

The host does not read `authority_mode` here (3.2). A hosted XID has no
native head row, so it is handled as an unknown one, and the store
gives the mode refusal to a genesis that verified.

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

Only a candidate that passed stage 2 reaches the trial: a genesis that
verified, or a record whose `prev` is a digest the host stores. A
caller with a XID and nothing else never causes a cold build.

If the trial says `unlinked` (answered `refused:not-linked`) or
`rejected:*`, the host answers that and stops. A `duplicate` (found in
stage 2, or by the trial) skips `ingest_candidate` and does not take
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
| Evidence held for one XID (r3) | 64 evidence records, read from `evidence_count` | 409 `refused:evidence-full`. Nothing stored is dropped. A XID with evidence is already frozen, so nothing that could change its status is refused |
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

- Someone who knows only a XID can make the host do the two reads of
  stage 2 for each request and, for a `seq` 1 candidate, verify that
  one candidate against nothing. They cause no trial, no cold build,
  and no replay.
- Someone who also knows the digest of a stored record (they have the
  history, and no key) can cause one trial for each request: at most
  four signature verifications on a warm entry. They can cause one cold
  build for that XID each time it leaves the cache. That is a full
  replay outside the lock, on at most 2 workers, 1 for heavy XIDs. They
  never cause a replay under the lock, so they cannot make a lookup
  wait.
- A holder of a past or present control key can cause real ingests for
  that XID. Spacing holds them to about 5% of one worker and of the
  head lock. That figure is an estimate from the last measured replay,
  not a strict bound: it moves when replay cost changes and it resets
  with the process. The evidence rate holds stored
  rivals to 12 an hour, about 1 MB an hour at the largest record size.
  Rivals over the rate are refused for now and can be sent later. r3:
  a XID holds at most 64, and a rival past that is refused for good.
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

**Serves.** The bundle for a native XID that declared it, with every
record, every signature, the handoff, and all evidence. The head's document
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
- A bundle for a XID that never declared this host (3.2, 4.3).
- Any answer that tells a caller without a record of the chain whether
  the host holds a XID.
- A partial bundle. Over a limit it answers 429 or 503 with nothing.

## 7. Desktop: publication

### 7.1 Client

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

**Decided (r3, what goes through the port).** `PublicationPort::publish`
takes one job and returns one receipt. **Direction** on the names:

    PublicationJob     { history, evidence: [EvidenceSet], former: [endpoint] }
    PublicationReceipt { declared: [HostResult], former: [HostResult] }
    HostResult         { endpoint, history: done | failed:<why>,
                         evidence: [ held | not-held:<why> ] }

The declared hosts are read by the port from `history.document` (8.1).
`evidence` is the content of the conflict file (8.4), empty when there
is none. `former` is the list of 7.5. The receipt states what was read
back and nothing else. The caller, not the port, decides login-ready
from it.

### 7.2 Publishing the history file

**Decided (publish).** `publish` is called only after the record is
durable in `native-history.ikh`. For each declared host of the held
head's document:

1. GET the bundle to learn what the host holds (404 means start at
   genesis). POST each chain record the host does not yet hold, in
   order, with the document on the record that commits to it.
   `accepted` continues. `duplicate` skips ingest and still runs the
   document path (section 5). `conflict`, `retained`, and `superseded`
   are recorded and do not stop the rest of the publication.
2. POST every record in `other`, whether or not the head was already
   `duplicate`. A host that already holds the head still receives a
   new rival.
3. GET the bundle. Decode it with `decode_history`. The host is done
   only when every local chain record and every local `other` record
   is present with the same unsigned bytes and the same signature
   bytes, and the document bytes equal the local document. The host
   may hold extra evidence. Whole-bundle equality is not required.

A 429 or 503 is retried up to five times, waiting `Retry-After` up to
60 s. A host that is missing, refuses, or reads back differently is
`failed` in the receipt. The history file does not change either way.

The bytes sent are the entries of the history file as stored, one for
each request. Fork F5 covers sending the whole file in one request.

`commit_document` and `replace_device` call `publish` after their
history write has been renamed into place. A publish failure leaves
that history as it is, and the identity is not login-ready (7.4).

### 7.3 Publishing evidence (r2 R2)

The conflict file (8.4) holds evidence sets. Each set is a supporting
chain and the records that conflict with it. They are not in the
history file, so 7.2 does not carry them.

**Decided.** After 7.2, for each declared host and each set in file
order:

1. POST each record of the set's `chain`, in order. A host that lacks
   a prefix record and is still `active` takes it as `accepted`. A host
   that has it answers `duplicate`. A host that holds the other branch
   answers `conflict` or `retained` to the record at the fork.
2. POST each record of the set's `other`, in order.
3. After all sets, GET the bundle and decode it with `decode_history`.
   A set is `held` at that host only when every record of the set,
   from `chain` and from `other`, is in the bundle's `chain` or `other`
   with the same unsigned bytes and the same signature bytes.
   Otherwise it is `not-held` with the last outcome for the first
   record that is missing.

The wallet builds no bundle and puts nothing in anyone's `other`. It
sends single signed records, prefix first, and each host's verifier
places them: the prefix records land in that host's chain or are
already there, and whichever record at the fork the host did not
accept lands in its `other`. Read-back therefore does not ask where a
record sits, only that the exact bytes are there. Publication never
writes `native-history.ikh`.

In the two-host disagreement (host A holds prefix and `a`, host B holds
prefix and `b`, the set is prefix, `a`, then `b`): at A the prefix and
`a` are `duplicate` and `b` is `conflict`; at B the prefix is
`duplicate`, `a` is `conflict`, and `b` is `duplicate`. Both read back
all of it.

**What the verifier does not allow. Stated, not hidden.** A set cannot
always be delivered:

- A host that is already frozen and holds a shorter chain answers
  `rejected:frozen` to the missing prefix records, and then
  `refused:not-linked` to the rest.
- A host that first received a record with other signature bytes
  answers `duplicate` and keeps its own. The exact read-back then
  fails for that record for good. The verifier has no path that
  replaces signatures.
- A host at its evidence cap answers `refused:evidence-full`.

In each case the receipt says `not-held` for that set at that host and
does not say anything was delivered. Nothing depends on it: an identity
with a conflict file is not login-ready and signs nothing, whatever the
receipt says. `native_publish` reports "evidence on every declared
host" only when every set is `held` at every declared host.

When it runs: `native_publish` sends the sets. No signing command can
reach its own publish while the file exists. `check_freshness_in` writes the
conflict file and makes no publication call itself. The page shows
the conflict and offers the publish.

Why publish it at all: the conflict file is not in a wallet backup. A
wallet restored from a backup learns of the conflict from the hosts,
on its first freshness read, only if the evidence is there.

### 7.4 Login-ready (r3)

**Decided.** An identity is login-ready when all four hold. Each is read
from disk, under the directory lock, at the moment the question is
asked:

1. `native-history-conflict.ikh` does not exist. Any error other than
   "not found" when looking for it counts as "exists".
2. The history file replays with status `active` and its authority is
   its head.
3. The history file holds a document.
4. `native-history-published.json` holds the publication key of what
   is on disk now.

**Decided (one definition with `accepted_head`).** `accepted_head` in
`native_history.rs` is the only place the browser approval code asks.
It becomes:

- 1 or 2 fails: an error, as today for 2. No head is returned, so
  `browser_approval_begin` refuses, and so does the `current_head`
  check at approve time. A conflict file written while a sign-in is
  on the screen stops the signature.
- 3 or 4 fails: a head with `candidate: true`. `candidate` already
  means "not login-ready" in that struct's own comment. The existing
  `candidate_may_begin` then allows the loopback development issuer
  only and says "This identity is not published yet." for any other.
- all four hold: a head with `candidate: false`.

`browser_approval.rs` needs no change for this. `status` keeps its
narrower word: `candidate` there still means "no document".

**Decided (publication key).** SHA-256 over the stored bytes of
`native-history.ikh`, then the stored bytes of
`native-history-conflict.ikh` when it exists, each preceded by its
length as eight bytes. The history file is the canonical encoding of
every chain record's unsigned bytes and signatures, every `other`
record's unsigned bytes and signatures, the head, and the document, so
the key covers all of them, and the evidence bytes as well. The key is
never sent anywhere.

**Decided (the mark).** `native-history-published.json` is
`{ "schema": 1, "key": "<hex>" }`. It is written, by temp file, `fsync`
and rename, only after a `publish` in which every declared host is
`done` and no conflict file exists. A `publish` for the current key in
which any declared host is `failed` removes it. A new record, a new
rival, a new document, or a conflict file changes the key, so the mark
stops matching without any write. A crash between the read-back and
the write leaves the identity not login-ready, and the next publish
(all `duplicate`, then read-back) writes it.

Rules 1 and 4 are two separate locks on the same door, on purpose: a
conflict file blocks login-ready by rule 1 even if a mark for the new
key were somehow present, and no code path writes a mark while the
file exists.

**Why this is on disk (changed from r2).** r2 kept the mark in memory
for one run of the app and nothing read it. Now `accepted_head` reads
it, so a per-run mark would make the wallet contact every declared
host before the first sign-in of every run. Each of those operators
would learn when, and from which address, the person is active. With
the mark on disk the wallet contacts its hosts when its history
changes or when the person asks, and not when the person signs in.

The mark is not freshness and not a vote. `commit_document` and
`replace_device` do not read it. It says the declared hosts held these
exact bytes when they were last read back. It does not say they still
do. `native_publish` checks again.

**Decided (a receipt is not freshness).** `PublicationReceipt` cannot
be turned into a `FreshHead`. `FreshHead` is still made only inside
`check_freshness_in`. A publish proves the hosts hold what this wallet
holds. It proves nothing about a newer record from another copy of the
wallet.

### 7.5 Former hosts (r1 R4, r2 R4)

When a new document drops a host, a reader restored at the old head
will still ask that host. It must be told about the new record, and
the wallet must not forget that it owes this.

**Decided (the list).** `native-history-publish.json` in the wallet
directory:

    { "schema": 2,
      "former": [ { "endpoint": "<URI>", "removed_by": "<hex digest>" } ] }

- `endpoint` is the complete URI as it stood in the
  `resolution_methods` of the document that declared it: scheme, host,
  port if any, and path. It is everything the request needs. The
  request goes to `{endpoint}/native-history/v1/{xid}` with TLS to that
  host name. A host name alone is not stored.
- `removed_by` is the digest of the chain record whose document no
  longer lists the endpoint.
- At most 16 entries. Each write is a temp file, `fsync`, rename,
  directory `fsync`.

**Decided (when an entry is added).** In `commit_document`, in this
order:

1. Signing gate (8.5). Reconcile the list (below). Freshness read.
2. Work out the removed endpoints: those valid by 3.1 in the held
   document's set whose URI is not in the new document's set. If the
   list would pass 16 entries, stop with `former-hosts-full`. Nothing
   is signed.
3. Build and sign the record in memory.
4. Write the list with the new entries. `removed_by` is the digest of
   the record just signed. Crash point `after-former-hosts`.
5. Rename the history file. Crash point `after-history-rename`.
6. `publish`, with the list as `former`.

**Direction.** `check_freshness_in` does the same when it stores a
head whose document differs from the held one: the held document's
endpoints that the new document lacks are added before the history
rename, with the new head as `removed_by`. Another copy of the wallet
made that change and owed the publication; this adds a second chance.
Sets that were declared and dropped again between the held head and
the new one are not known to this wallet and are not covered.

**Decided (when an entry leaves).** Only two ways:

- *Read-back.* `publish` treats a former endpoint as it treats a
  declared host (7.2, then 7.3). When its bundle reads back complete,
  the list is rewritten without that entry. Until then the entry
  stays, through every restart and every failed attempt, with no
  expiry. The receipt names it `failed:<why>` and the page says
  "not yet confirmed". Neither says the host received anything.
- *Reconcile.* An entry whose `removed_by` is not the digest of any
  record in the held chain is removed. That is the crash between steps
  4 and 5: the record was signed in memory, was never renamed into
  place, and was never sent, because nothing is published before the
  rename. The held document still lists that endpoint, so it is still
  a declared host and nothing is owed to it as a former one. Reconcile
  runs under the directory lock at the start of `commit_document`,
  `replace_device`, `native_publish`, and `native_check`. If the person
  repeats the same change, `record_bytes` gives the same bytes and the
  same digest (fact 9), and step 4 writes the entry again.

A crash between steps 5 and 6, or during 6, leaves entries whose
`removed_by` is in the chain. They are retried by the next publish.

**Decided (what a former host is not).** It is never asked for a vote.
It does not count toward login-ready: the mark needs the current
declared set only, so a former host that is down does not stop
sign-in. Freshness for the change itself still comes only from the set
that was declared before it. A new host is not a vote for that step.
The list is read for publication targets and for nothing else.

A former host receives the wallet's whole current chain and current
document, not only the record that removed it. A reader that asks it
then follows straight to the current set.

Tests:

- crash at `after-former-hosts`: restart, the head is the old one, the
  entry is removed at reconcile, the endpoint is still declared and is
  still asked for votes;
- crash at `after-history-rename` with the old host down: restart,
  publish to the new set succeeds, the mark is written, the entry is
  still in the file, the receipt says `failed` for the old host;
  restart again; the old host comes back; publish delivers, reads
  back, and only then the entry is gone;
- the entry holds a URI with a path and a port, and the retry after
  restart requests exactly that URI;
- a seventeenth entry is refused before any signature.

### 7.6 The provider says `stale-state` (r3, quf.8)

The provider's approve step compares `ast`, the digest of the app's
head, with the head in its own store, and answers `stale-state` when
they differ or it has no such identity. The standard
(`identikey-browser-approval-v1.md`) says the app then publishes or
refreshes, and retries. The app has had no way to publish.

**Decided (the provider is a publication target, not a host of the
identity).** A pinned issuer takes records at
`{issuer}/native-history/v1`. The issuer must pass `require_pinned`,
as every other call to it does. The connection rules are those of the
approval calls: TLS with web roots for the release issuer, no
redirect, and the loopback issuer only in a debug build with the
development file present. An issuer is not in the document, is never
asked for a vote, and its `have` is not freshness. The wallet sends it
no GET: the provider does not serve a bundle for an identity that did
not declare it (3.2).

**Decided (`issuer_sync(issuer)` in `native_resolution.rs`).**

1. Call `accepted_head`. An error stops here: an identity with a
   conflict file, or one that is not `active`, publishes nothing to a
   provider. A `candidate` head may go on only for the loopback issuer.
2. POST the genesis record. Then, by the answer:
   - `accepted`: POST the rest of the chain in order.
   - `duplicate` with `have` at sequence m, and the local chain has n
     records:
     - m < n and `have.digest` is the digest of local record m: POST
       records m + 1 to n in order.
     - m = n and the digests are equal: result `same-head`.
     - m > n: result `issuer-ahead`.
     - the digest at m is not the local one: result `diverged`.
   - anything else: result `refused:<outcome>`.

   The document goes with the head record. Each record after the first
   must be `accepted` or `duplicate`, or the result is
   `refused:<outcome>`. When the head record is `accepted` or
   `duplicate` and the document, if there is one, is `stored` or
   `held`, the result is `synced`.
3. Nothing is written to the wallet directory. The mark and the former
   list are not touched.

**Decided (what the app does with the result).**

| Result | The app |
|---|---|
| `synced`, `same-head` | Sends the same stored approval again, once. It signs nothing new: `ast` has not changed. If the answer is `stale-state` again, it drops the sign-in and says the provider does not accept this history as current. |
| `issuer-ahead` | Drops the sign-in. Runs `native_check` (a freshness read of the declared set; a candidate has none). If the held head moved, the person starts the sign-in again and the new approval carries the new `ast`. The provider's longer chain is never taken from the provider. |
| `diverged` | Drops the sign-in. Runs `native_check`. If the declared hosts hold the other branch, that read finds it and writes the conflict file. |
| `refused:*`, unreachable | Drops the sign-in and shows the outcome. |

One sync and one resend for each sign-in. There is no loop.

**How this relates to login-ready.** They are two different facts.
Login-ready says the identity's own declared hosts hold its history.
`stale-state` says this provider does not hold the head the app signed
over. Login-ready is needed to begin (7.4), so the app never pushes to
a provider a history that its own hosts have not confirmed, except to
the loopback issuer in development. Being login-ready does not put the
history at the provider: the first sign-in at a provider, and the
first after each new record, gets `stale-state` once and is repaired
by the sync.

**Open (F8): where the resend lives.** The table needs the approval
engine to keep the stored approval when it sees `stale-state`. Today
`browser_approval.rs` drops the session, and that file is not in this
packet. See F8 for the two ways to land it.

## 8. Desktop: freshness

### 8.1 The declared set and who replied

**Decided (where the declared set comes from).** Only from the document
bytes that the held, replayed head commits to, read from disk and
passed through `document_projection`, then through the URI rules of
3.1. Never from a publish result, a `have` checkpoint, a host's
suggestion, the hosts typed at setup, the former-host list, a pinned
issuer, or a proposed document that is not yet the held head.

**Decided (authentication, fork F1).** TLS with the platform's web
roots to the exact declared host name. No redirect is followed. TLS
answers one question: which declared host replied. It is trusted for
nothing about the content.

### 8.2 `read_declared`

**Decided.**

1. GET the bundle from every declared host at once. Connect timeout
   5 s, 20 s for each reply, reply cap 64 MiB.
2. A *reply* is a response that `decode_history` accepts and whose XID
   is the held XID. One reply for each declared host at most. Anything
   else, including a 404, a TLS failure, a response over the cap, and a
   bundle that fails replay, is not a reply.
3. **Evidence scan (r3, r2 R1). Before any counting.** Build the
   evidence sets of 8.3 from the replies: from every reply's own
   `other`, and from every pair of replies whose chains differ. If
   there is at least one set, return `Conflict { sets }` now. This
   holds for one reply as well as for five: evidence carries its own
   signatures and needs no second host to be believed.
4. Now every reply replays as `active` and any two reply chains are
   equal or one is a prefix of the other. Each reply is a *vote*. Fewer
   than two votes: `Unavailable`. With two declared hosts, one silent
   host refuses the read. With three, one may be silent. The held tip
   is a checkpoint. It is not a vote.
5. Take the longest chain. Every vote is a prefix of it. A shorter vote
   is staleness and still counts.
6. If that head commits a different document than the held one, take
   the bytes from a vote that carries them. Missing bytes return
   `document-missing` and `check_freshness_in` writes nothing. When
   the bytes pass `document_projection` and the declared set differs,
   repeat from step 1 against the new set. At most four rounds. Each
   round needs its own two votes from that round's declared set, and
   each round runs its own evidence scan.
7. Return the final chain, and the final document when it differs from
   the held one.

**Decided (precedence).** `Conflict` is returned at the round and the
step where the evidence is found. No later step and no later round
runs after it, so a missing document, a silent host, or a failed later
round cannot replace it with `document-missing` or `Unavailable`. The
scan comes before the vote count for the same reason.

Step 6 tightens what quf.5 wrote down. Without it, a wallet restored
from before a relocation would get a `FreshHead` from the old set,
whose hosts may have stopped at the relocation record. The "later read
of the new set" happens inside the port, before any `FreshHead`.

### 8.3 Evidence sets (r1 R1, r2 R1)

**Decided.** One shape carries every kind of conflict evidence:

    EvidenceSet { chain: [signed record], other: [signed record] }

`chain` is the supporting chain: the records from genesis that the
evidence stands on. `other` is what conflicts with it. `FreshnessUnavailable`
gains `Conflict { sets: [EvidenceSet] }`.

**A set is valid when all of these hold** on a new `NativeState::new()`,
with nothing taken from the wallet's held chain:

- every `chain` record, observed in order, is `accepted`;
- every `other` record, observed in order after them, is `conflict`,
  `retained`, or `superseded`. `duplicate` is not allowed: a set holds
  nothing twice;
- the final status is `conflict` or `superseded`;
- every record's `xid` is the held XID;
- `other` is not empty.

Because the start is an empty state and the set brings its own
prefix, a fork far past the wallet's held tip verifies. Because the
held chain is not the starting state, a record that would have been
`accepted` on the held chain is not mistaken for an extension.

**Where sets come from.** `n` is the length of a reply's chain. `seq`
is read from the record's canonical bytes.

| Shape | Source | `chain` | `other` |
|---|---|---|---|
| A. Two chains fork | Replies X and Y (X from the host named earlier in the document) first differ at position f | X's records 1 to f | Y's record f |
| B. Rival in a reply's `other` | Reply X, entry e, replayed as `conflict` or `retained`, `seq(e)` ≤ n | X's records 1 to `seq(e)` | e |
| C. Handoff in a reply's `other` | Reply X, entry h, replayed as `superseded` | all of X's chain | h |
| D. Record after a handoff | Reply X, entry e, replayed as `conflict` or `retained`, `seq(e)` = n + 1 | all of X's chain | h, then e |
| E. Held chain against the agreed chain | The port returned chain L, and the held chain first differs from it at position f (8.6) | L's records 1 to f | the held record f |

An entry of `other` that replays as `duplicate` gives no set. Sets that
are byte-equal are kept once. In shape A with f = 1 the two records are
two genesis records for one XID, and `chain` is one record.

These are all the cases the verifier has. A record becomes evidence
only at an occupied sequence, and its parent must be the chain record
before it (fact 7), so its supporting chain is exactly the reply's
chain up to that sequence. A record further along a losing branch
cannot be verified by anyone, because its parent is not in the chain.
So a set holds the records at the fork and nothing after them on the
losing side. This is a limit of the verifier, and the draft does not
claim to store "both full branches".

Which of two fork records sits in `chain` says nothing about which is
right. A state with evidence has no authority at all.

**The case r2 named.** Hosts A and B return the same chain of five
records. B's bundle also has a rival for sequence 5 in `other`.
`decode_history` accepts both bundles. Step 3 finds shape B in reply
B: `chain` is records 1 to 5, `other` is the rival. The port returns
`Conflict`. The wallet verifies the set from an empty state (five
`accepted`, then `conflict`), writes the conflict file, leaves
`native-history.ikh` as it is, and returns `conflict`. This is the
result whether the wallet held 5 records, or 1, and whether or not A
answered.

**Decided (every supplied set is checked and kept).** On
`Conflict { sets }`, `check_freshness_in` checks each set by the rule
above. Every valid set is written to the conflict file (8.4). An
invalid set is left out. If no set is valid, nothing is written and the
error is `freshness-invalid`: the port made a claim it could not
support, and that is not a fresh head either. If at least one is
valid, the error is `conflict`, or `superseded` when every valid set
ends in that status.

### 8.4 The conflict file

**Decided.** `native-history-conflict.ikh`, beside the history file.
Canonical CBOR:

    { "format": "identikey-native-conflict/1",
      "xid": bstr(32),
      "sets": [ + { "chain": [ + signed ], "other": [ + signed ] } ] }

`signed` is the signed record of section 3. The format string differs
from the history format, so `decode_history` refuses this file and it
can never be restored, adopted, or served as a history. This is a new
file format inside the packet (`native_history.rs`). The existing
history format cannot do the job: its `chain` must be the authority
chain and its `other` must be evidence against that one chain
(fact 8), so it cannot hold a supporting chain that is longer than, or
different from, the held one without changing the authority file.

- **Written** with the same temp file, `fsync`, rename, and directory
  `fsync` as the history file. A crash leaves a temp name that nothing
  reads.
- **Only grows.** A new write holds every set of the old file,
  byte-equal and in order, then the new sets. At most 16 sets and
  256 MiB. A set that does not fit is not added, and the file that is
  already there keeps blocking. The first set always fits.
- **Never touches the authority.** `native-history.ikh` is not
  modified when the conflict file is written, not even to take a
  longer agreed chain that arrived with the evidence. So a missing
  document on another path still changes nothing there.
- **No command deletes it** in this node.

**Decided (what the file blocks).** The test is that the file exists.
A file that does not decode, or holds a set that does not verify,
blocks in the same way and is reported as `conflict-file-unreadable`.

| Blocked while the file exists | How |
|---|---|
| `commit_document`, `replace_device`, any other signing path | The signing gate (8.5), before the passphrase is used and before any port is called |
| Login-ready | Rule 1 of 7.4. The key changes too |
| Beginning a browser approval, at any issuer including loopback | `accepted_head` returns an error (7.4) |
| The signature of an approval already on screen | `current_head` calls `accepted_head` again at approve time |
| `issuer_sync` | Its step 1 is `accepted_head` |

Not blocked: `native_check` (it may add sets), `native_publish` (it
sends the sets, 7.3), `history_status`, and export of the history
file. A restart sees the file and keeps every refusal.

### 8.5 The signing gate (r3)

**Decided.** One function in `native_history.rs`, called first by
`commit_document`, `replace_device`, and any later signing command,
under the directory lock:

1. The conflict file exists: `conflict`, or `superseded` when every
   set in it ends in that status, or `conflict-file-unreadable`.
2. The held history's replay status is not `active`: that status as
   the error.

Rule 2 is new. `replay` today accepts a history whose `other` holds a
rival, and `commit_document` would sign on top of it (fact 8,
change 3 of section 0). A wallet restored from a bundle that already
carried evidence must not sign.

### 8.6 After the port returns

`check_freshness_in`, on `Ok(chain, document)`:

1. **r3.** If the returned chain and the held chain differ at a
   position both have, build shape E, check it, write the conflict
   file, return `conflict`. The declared hosts agree with each other
   and disagree with this wallet, and both records carry control
   signatures. Today the code returns `conflict` here and stores
   nothing, and tests a shorter chain first; the divergence test now
   comes first.
2. A returned chain that is a strict prefix of the held chain:
   `unpublished-records`, as today.
3. Otherwise as today: require the document bytes on a changed
   commitment or return `document-missing` with the disk unchanged,
   replay, and store the extension and document together (after the
   former-host step of 7.5).

The network path adds no way around those checks, because the port can
only return a chain and a document, or sets that the wallet checks
itself.

**Vectors, as tests.** Each has two parts: data in the protocol vector
file (the replies, the expected sets, each record's outcome), and a
desktop test. In every one the bytes of `native-history.ikh` are
unchanged, the conflict file survives a new process, no signature is
produced, `accepted_head` returns an error, and the identity is not
login-ready.

| Name | Case |
|---|---|
| `fork-past-tip` | Fork at sequence 5, wallet holds 1. Shape A |
| `fork-at-next` | Fork at the next sequence. One rival would be `accepted` on the held state |
| `same-chain-remote-rival` | The r2 case: equal chains, rival in one reply's `other`. Shape B. Run with the wallet at 5 and at 1 |
| `same-chain-remote-handoff` | Equal chains, a handoff in one reply. Shape C. Error `superseded` |
| `handoff-then-record` | Shape D |
| `two-rivals-two-sequences` | One reply with rivals at sequences 3 and 5. Two sets, both written |
| `genesis-rival` | Shape A with f = 1 |
| `one-reply-with-evidence` | Only one host answers and it carries a rival. `conflict`, not `Unavailable` |
| `held-against-agreed` | Shape E |
| `conflict-then-later-round-fails` | Evidence in round 1 of a relocation; the new set would not have answered. `conflict` |
| `bad-set-refused` | A supplied set with a flipped signature, and one whose `other` entry is `unlinked`. Not written. `freshness-invalid` when it is the only set |
| `file-grows` | A second read adds a set. The first set's bytes are unchanged |
| `unreadable-file-blocks` | A truncated conflict file. Every row of the table in 8.4 still refuses |
| `restored-rival-refuses-signing` | A history restored with a rival in `other`. The signing gate refuses (rule 2) |

### 8.7 What is never a vote

**Decided.** The port has no input for a file. An export, a backup, or
a `file:` URI cannot be a vote: the first is never read by the port,
and the last fails the URI rules. A former host and a pinned issuer
are never asked.

**Decided (stale restore).** `restore_into` is unchanged and makes
nothing current. The first signing act after it passes the signing
gate and then calls `check_freshness_in`. A stale backup therefore
either moves forward to the hosts' head (and then signs from that
head), or gets `Unavailable` and signs nothing, or finds evidence and
signs nothing. A restored wallet has no mark, so it is not login-ready
until it has published.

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

1. Validate `hosts` by the rules of 3.1. r3: GET the service
   description of each (3.2). Stop with `host-base-mismatch` unless
   each one states a `base` equal to the URI given. This request names
   no identity.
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
6. Publish. When every host reads back, the mark is written and the
   identity is login-ready (7.4).

The page says, before step 5, that a published history cannot be
withdrawn from a host (4.5).

An existing wallet with no history stays `needs-genesis` until the
person runs setup. No upgrade, launch, or unlock runs it for them.

Step 4 lowers the chance that a wallet which lost its history file
signs a second genesis. It does not remove it: a chain on hosts the
person did not name is not seen (authority section 14, "One writer" and
"The inception key"). r3: a host answers 404 for an identity that
never declared it (3.2), so step 4 sees a chain only on a host that
chain named. That is the same set of hosts a reader would ask.

**Direction (history lost, wallet kept).** `adopt_history(dir,
passphrase, bundle)` in `native_history.rs`: wallet present, history
absent, the same checks as `restore_into` (`decode_history`, XID equals
the wallet's key). It stores the bundle a named host returned in step 4
and makes nothing current. The next act runs a freshness read of the
set that bundle declares.

**Decided (other commands).**

- `native_publish()`: reconcile the former list, publish the history
  file, the evidence sets, and the former hosts (7.2, 7.3, 7.5),
  update the mark. No passphrase.
- `native_check()`: a freshness read. No passphrase. It runs when a
  conflict file exists, and may add sets to it.
- `native_issuer_sync(issuer)`: 7.6. No passphrase.
- `native_status()`: the state of `history_status`, login-ready, whether
  a conflict file exists, the former hosts not yet confirmed, and the
  last receipt of this run. It makes no network call.

`commit_document` and `replace_device` get the real ports and the
signing gate. A resolver-set change is reachable as a function and
proven in the harness. It has no page in this node (quf.3 fork R3,
option 1). Before it signs a document that adds a host,
`commit_document`'s caller reads that host's service description as
setup does. That is not a vote and names no identity.

**Decided.** `check_freshness_in` runs under the directory lock, so the
network read does too. The timeouts in section 8 bound it. `publish`
and `issuer_sync` read the files under the lock, release it for the
network calls, and take it again to write the mark or the former list,
after checking that the publication key is still the one they
published.

## 10. Harness and tests

**Decided.** `scripts/native-history-journey.sh` starts three hosts in
the alone mode on loopback ports. Each has its own new database, its
own data directory, its own base, and its own certificate for a name
such as `host-a.native-history.test`, signed by a certificate
authority the script makes with `openssl`. r3: it starts a fourth host
with no base set. That one stands in for a provider's history route in
the `issuer_sync` runs: it takes records and serves no bundle. It drops the databases and the directory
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
| Setup and publish, N = 2 | Both hosts read back equal; the mark is written; `accepted_head` reports `candidate: false`; still so after a restart with no network call |
| Publish with one host down | That host `failed`; no mark; `accepted_head` reports `candidate: true`; history file unchanged |
| New record, then sign-in | After `replace_device` with a host down, the old mark no longer matches; begin at a non-loopback issuer is refused until a publish reads back |
| Host base mismatch | Setup stops with `host-base-mismatch` before any genesis is signed |
| Below threshold, N = 2, either host withheld | `freshness-unavailable`; no signature; no rewind. The remaining host still returns the full chain and it verifies |
| Operator withheld, N = 3 | Read reaches the head on two votes without host A |
| One host stale | The longer chain is taken; a held head is never rewound |
| Disagreement | Host A holds prefix and `a`, host B holds prefix and `b`. The read returns `conflict`. `native-history.ikh` is byte-equal to before. `native-history-conflict.ikh` holds one set: prefix and `a` in `chain`, `b` in `other`. Nothing is added to the history file's `other`. No later signature. Not login-ready, and the mark no longer matches the key. Begin of a browser approval is refused, at the loopback issuer too. After `native_publish`, both hosts read back the prefix, `a`, and `b` byte for byte, and each host's own status is `conflict`. All of this still holds in a new process |
| Disagreement, equal chains | Host B has the rival in `other` and the same chain as A. Same pass condition as the row above (8.3, the r2 case) |
| Evidence that cannot be delivered | A frozen host with a shorter chain: the receipt says `not-held` for that set at that host and claims nothing else |
| Restore after a conflict | A wallet restored from a backup taken before the conflict has no conflict file. Its first freshness read finds the published evidence and writes one |
| Stale-backup restore | Moves to the hosts' head before any signature, or refuses |
| Changed commitment, document withheld | `document-missing`; history file bytes unchanged |
| Resolver-set change | Fresh read of the current set, record signed, published to old and new hosts; a reader restored at the old head follows to the new set and gets its two votes there. The removed host still serves the identity |
| Former host down across two restarts | The four tests of 7.5 |
| Provider behind | `issuer_sync` to the fourth host: genesis `accepted`, rest in order, result `synced`; the wallet directory is byte-equal before and after; no GET is sent |
| Provider ahead, diverged, same head | Each result of 7.6, from a host prepared that way. Nothing is taken from the provider's answer |
| Provider sync refused | With a conflict file, and with a candidate at a non-loopback issuer: no request is sent |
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
- `refused:not-linked` and `duplicate` are answered with no ingest and
  no signature check;
- reveal-less (3.2, 4.3): for an unknown XID and for a known XID, a
  junk `seq` 1 record and a junk `seq` 2 record get byte-equal answers
  and run the same statements (a statement log pins the path, as quf.8
  R12 asks of approve); neither causes a cold build;
  `refused:authority-mode-hosted` is reached only with a genesis that
  verifies; GET is 404 for a native XID whose documents never named
  this host, and 200 after a head whose document names it; a removed
  host keeps serving; with no base set every GET of a XID is 404;
- no log line of the service holds a source address together with a
  XID, or raw text from a record (a test publishes a record whose
  `alg` holds a newline and angle brackets and reads the log);
- the source of a request is the socket peer: the same peer with
  different `X-Forwarded-For` values is one source, and two peers with
  one `X-Forwarded-For` value are two;
- the `/account` test of 4.5 (it fails until quf.8 fixes its R4, and it
  is a condition on the flag, not on this node's merge);
- published through the route, then approved: before the POST the
  approve step answers `stale-state`, after it the same approval is
  accepted, and `native-approval load-history` no longer exists (4.4);
- the evidence cap: the sixty-fifth rival is `refused:evidence-full`
  and the first sixty-four are still served;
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
| `crates/identikey-server/src/main.rs` | Flag, base, mount, subcommand |
| `crates/identikey-server/src/native_approval.rs` | Delete `load-history` (4.4). Nothing else: the page fix is quf.8's |
| `crates/identikey-server/docs/native-history-host.md` | Operator setup |
| `crates/identikey-keys/src/native_authority.rs` | `put_document`, `document` (F4, blocked with the migration). r3 **Direction:** `record_digests` read for stage 2 |
| `crates/identikey-keys/migrations/0016_native_history_documents.sql` | **Outside the packet.** F4 |
| `.sqlx/`, `Cargo.toml`, `Cargo.lock` | As the above require |
| `scripts/native-history-journey.sh` | Harness |
| `../identikey-desktop/src-tauri/src/native_resolution.rs` | Client, document, ports, `issuer_sync`, commands, journey tests |
| `../identikey-desktop/src-tauri/src/native_history.rs` | `Conflict { sets }` on the port error, evidence-set check, conflict file, signing gate, `accepted_head` rules, mark, former-host list and reconcile, the new job and receipt on `PublicationPort`, `adopt_history` |
| `../identikey-desktop/src-tauri/src/browser_approval.rs` | **Outside the packet.** F8 |
| `../identikey-desktop/src-tauri/src/lib.rs`, `wallet.rs`, `Cargo.toml`, `Cargo.lock` | Wiring and dependencies |
| `../identikey-desktop/src/lib/identity.ts`, `src/routes/+page.svelte` | Setup, publish state, check, conflict state, former hosts not confirmed, the `stale-state` step of F8 option 2 |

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

- **Option 1 (the contract).** `Conflict { sets }` on the port error
  (8.3). The wallet checks every set from `NativeState::new()` and
  stores the valid ones in `native-history-conflict.ikh` (8.4). The
  authority history is not extended onto either branch. Signing,
  login-ready, and browser approval stop while the file exists.
- **Option 2.** The port calls a new `record_rival` function itself.
  The trait stays as it is, and a network type gains a way to write the
  history file.

### F8. Where the resend after `stale-state` lives (r3)

7.6 needs the approval engine to keep its stored approval when the
provider answers `stale-state`, call `issuer_sync`, and send the same
bytes once more. `browser_approval.rs` maps `stale-state` to "start
over" and drops the session. That file is quf.8's and is not in this
packet.

- **Option 1 (recommended).** The parent adds
  `../identikey-desktop/src-tauri/src/browser_approval.rs` to this
  packet, or gives the change to quf.8's lane. The edit is small:
  `stale-state` keeps the session and its stored approval, the engine
  calls `issuer_sync`, and the existing resend path (the one `busy`
  uses, which does not sign again) runs once. The person sees one
  sign-in.
- **Option 2 (what this node builds if the packet is not widened).**
  The engine is untouched and still drops the session. The page sees
  the `stale-state` view, calls `native_issuer_sync`, and on `synced`
  or `same-head` tells the person to start the sign-in again. The
  second attempt carries a new ticket and a new signature and passes.
  It costs the person one extra start, on the first sign-in at a
  provider and after each new record. Every rule of 7.6 other than
  "the same stored approval" holds.

Neither option changes the wire or the provider.

### F9. Which sign-ins need a confirmed publication (r3)

- **Option 1 (the contract, 7.4).** Beginning at any issuer but the
  loopback one needs login-ready, and the mark is on disk. The wallet
  contacts its hosts when the history changes, not when the person
  signs in. The cost: after a new record, the person cannot sign in
  until every declared host has read back. One declared host that
  stays down blocks sign-in until the set is changed, and with two
  hosts the set cannot be changed without both (section 13).
- **Option 2.** Beginning needs only an active history with a document
  and no conflict file. The mark is shown and gates nothing. A down
  host never blocks sign-in. A person can then sign in with a history
  that no declared host holds, which is the state the desktop's
  message "This identity is not published yet." exists to refuse.
- **Option 3.** As option 1, with the mark needing K of N hosts and
  not all. It needs the release policy to say so first.

### F10. What a host serves (r3)

- **Option 1 (the contract, 3.2, 4.3).** A host serves a XID only if
  one of that XID's documents named it. A provider that got a history
  through a sign-in does not reveal that it has it. The cost is one
  setting (the host's own base), one marker file, the service
  description route, and a host that reads `resolution_methods`.
- **Option 2 (r2).** A host serves every native XID it holds. Simpler.
  Anyone who knows a XID can then ask any provider whether that
  identity has signed in there.

## 13. Limits that remain

- At two declared hosts, either operator can refuse every consequential
  read until the person changes the set, and changing the set needs
  that same read (quf.3, R1). r3: a declared host that stays down also
  keeps a new record from being confirmed, so the person cannot begin
  a sign-in until the set is changed (F9).
- First contact sees one branch. Setup's check covers only the hosts
  the person names.
- The cache and the budgets live in one process's memory.
- A long ML-DSA-87 chain cannot be seeded onto an empty host through
  the public route in useful time, and each append to it blocks lookups
  for the length of one replay.
- TLS names are the only host identity (F1).
- The mark says the declared hosts held these bytes when they were
  read back. A host that lost them later is found by the next
  `native_publish`, or by a reader.
- An evidence set holds the records at a fork and nothing later on the
  losing side, because the verifier cannot check those (8.3).
- An evidence set cannot be delivered to every host in every state
  (7.3). The receipt says so. Nothing is gated on it.
- An identity with a conflict file has no way forward in this node.
  No command removes the file. What a person does next is not designed
  here.
- A former host that never stored a document naming it serves nothing,
  so its entry never reads back and stays in the list. Each publish
  spends one connect timeout on it. The list holds 16; a seventeenth
  removal is refused until an entry reads back.
- Former hosts of sets that came and went between two freshness reads
  are not known to this wallet (7.5).
- A caller who holds an identity's history can learn that a host or a
  provider holds it too (3.2). A caller who holds only the XID cannot.
  Answers are not constant time (4.3).
- Per-source limits are per socket peer. Behind a proxy they are limits
  on the whole host until core has a trusted-proxy setting (section 5).
- A published history cannot be withdrawn.
- The harness is one operator on one machine.

## Evidence this node owes

| Line (quf.3 checklist or packet) | Where |
|---|---|
| Independent host with run instructions | Alone mode, `native-history-host.md`, boot test with no key material |
| Withheld-operator read | Journey: operator withheld, N = 3 |
| Below-threshold read | Journey: below threshold |
| Disagreement read | Journeys: disagreement, and disagreement with equal chains. The vectors of 8.6. History file unchanged. Conflict file survives restart. No signature, not login-ready, no browser approval. |
| Evidence published | Journey: disagreement. Both hosts read back prefix and both rivals byte for byte. Journey: restore after a conflict. |
| Rival published to a host that already has the head | Publish test with a rival in the history file's `other` (a restored bundle): read-back contains the rival byte for byte. The signing gate refuses. |
| Document repair after a duplicate | Cut after record commit, retry the same POST, document reads back. |
| Relocation publish after restart | The four tests of 7.5: crash before and after the history rename, old host down across two restarts, the entry leaves only on read-back. |
| Stale-backup restore | Journey: stale-backup restore |
| Backup offered as a host | Journey: backup offered as a host |
| Resolver-set change | Journey: resolver-set change |
| Export holds what an independent check needs | Bundle vectors; served bundle equals published bytes |
| Bounded expensive work before ingest | Server admission tests; release replay figures |
| Routes are not an oracle | Server tests: reveal-less, logs, source address |
| Provider can be brought up to date | Journeys: provider behind, ahead, diverged; server test: published, then approved |
