# quf.7 architecture draft r4: native history resolution

Change `add-native-history-resolution`, capability
`native-history-resolution`. Author: Fable (`claude-fable-5-2`).
First draft 2026-12-05. **Revision r4, 2026-12-08.** Draft only. Nothing
here is implemented or folded. The gating reader is chosen by the
parent.

Every statement is marked **Decided** (this draft pins it),
**Direction** (intended, the builder may adjust and must say so), or
**Open** (a question for the owner, section 13).

## 0. What r4 changes

r4 answers the r3 send-back (`reviews/2026-12-08-r3-advise.md`). That
review found r2's R1, R2, and R4 met and R3 and F4 unchanged. It
required three fixes (P1, P2, P3), two corrected code facts, and three
contradictions removed. The whole document was read from the first
line to the last for r4, and the further changes that read produced are
in the second table.

| Item | Change against r3 | Where |
|---|---|---|
| P1 | No record is sent to a host as chain unless it is in the wallet's own authority file and below every fork the wallet knows of. A record at a fork is sent only to a host whose bundle shows that sequence already occupied, so the first stored answer is `conflict` or `retained`, never `accepted`. A host that is behind the fork is brought no further than the record before it, and the set is `not-held` there. The same rule now covers the `other` records of the history file. | 7.2, 7.3, fact 14 |
| P2 | A former host that never stored the document naming it is seeded with the part of the chain that named it and that document, which the list now keeps. After that it serves and reads back like any other. The discharge rule the review asked for is added. A wrong bundle keeps the entry. GET 404 has one meaning. | 7.5, 3.2 |
| P3 | A host's record routes store and answer only for a XID it serves. For every other XID, the answer and the work are those of an unknown XID, and no store read happens. A host starts to serve a XID through one seed request that carries proof that the XID names the host. The wallet's push to a provider moves to a separate call that needs a live approval ticket and the approval the app already signed. | 3.2, 4.3, 4.6, 5, 7.6 |
| Fact 5 | Says what `prepare_one` and `apply` do: which answers take the head lock and replay, and which return before it. | 1 |
| Fact 7 | Says that `parse_sigs` runs before the digest comparison. The host's parse stage now applies the same signature-shape rule, so stage 3 is not stronger than the verifier. | 1, 5 |
| Fact 13 | The hosted-mode refusal is before any verification inside the store. The host must verify first. | 1, 4, 5 |
| Contradiction 1 | 7.3 no longer lets a fork record be `accepted`. It agrees with 8.3: evidence has no authority. | 7.3 |
| Contradiction 2 | 4.3 no longer says a sign-in is unreadable while a probe exists. It lists what each route can and cannot show. | 4.3 |
| Contradiction 3 | 404 from GET means "this host does not serve this XID" everywhere. The wallet never reads it as "empty, start at genesis". | 3.2, 7.2, 7.5, 9 |
| Publish lock | The former list is re-read under the lock before it is rewritten. The interleaving has a named vector. | 9, 10 |
| Evidence cap | Stated as a limit a key holder can reach, not an anonymous one. | 4.5, 14 |
| Owner decisions | One section, each as a question with options, costs, and a recommendation. | 13 |

Found in the full read and changed:

| Found | Change | Where |
|---|---|---|
| The read-back of 7.2 counted a host as done when it held every local record and also a rival, or a longer chain. The mark could then be written over evidence the publish had just read. | The mark needs every read-back bundle to replay `active` with a chain equal to the local chain. | 7.2, 7.4 |
| 7.2 step 2 could send an `other` record to a host that lacked the chain record at that sequence. The host would have accepted it. This is P1 again in a second place. | Same occupied-sequence rule. | 7.2 |
| 7.2 sent the wallet's own chain record to a host that held a different record at that sequence, as a side effect of publishing. | Publishing the history only extends a host along the local chain. A host that differs is `failed:host-differs` and the page offers the check. | 7.2 |
| The `declared` file was created only when the document was newly stored. A crash between the document rename and the marker left a host that would never serve. | The marker is checked and created whenever the document is `stored` or `held`. | 4.3 |
| Section 4 said a host with no base "takes publications". Under the new rule nothing can show that it is named, so it takes none. | Stated. | 4 |
| `native_issuer_sync` was listed as a command with no passphrase that any page code could call. | Removed. The sync is called only by the approval engine, with the ticket it holds. | 7.6, 9 |
| The harness's fourth host stood in for a provider with no approval route. The sync now needs a ticket. | The fourth process is the OP with both flags set. | 10 |
| The header named a fixed gating reader. | It says the parent chooses. | header |

What r3 changed stays as r3 wrote it, except where a row above says
otherwise: evidence sets and the scan before votes (8.2, 8.3), the
conflict file and what it blocks (8.4), the signing gate (8.5),
login-ready as a disk fact (7.4), the durable former-host list (7.5),
served only where declared (3.2, 4.3), the socket peer as the source
(5), the removal of the development loader (4.4), and what public
ingest requires of the provider (4.5).

Four things the existing code cannot do or does not do, and what this
draft defines instead:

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
   without error and could be signed from. The signing gate closes
   that (8.5).
4. r4. The verifier accepts any correctly signed record at the next
   free sequence of an `active` chain. It cannot be told "store this
   only as evidence". So whether a record lands as chain or as
   evidence is decided by what the host already holds, and the wallet
   must look before it sends (7.3).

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
| r4: `reviews/2026-12-08-r3-advise.md` | P1, P2, P3, the two code facts, the contradictions |
| r4: `../identikey-protocol/crates/identikey-auth/src/native_state.rs` (`observe_inner`, `parse_sigs`), read again line by line | Which answer each order of records gives (fact 14) |
| r4: `crates/identikey-keys/src/native_authority.rs` (`prepare_one`, `apply`, `ensure_native`), read again | Facts 5 and 13 |
| r4: `crates/identikey-server/src/native_approval.rs` (`approve`, `load_ticket`, `load_attached`, `fields_match`), `../identikey-desktop/src-tauri/src/browser_approval.rs` (`post_stored`, `Session`) at `f29ab6b` | What a ticket-bound sync can check, and what the app still holds at `stale-state` (facts 15, 16) |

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
5. (Corrected in r4.) `ingest_candidate` has three ways out before any
   replay, and one after:
   - `prepare_one` returns `rejected:malformed` with no transaction
     and no lock for an empty record, a record over 65,536 bytes, more
     than four signatures, a signature over 4,627 bytes, an empty
     `alg`, or bytes from which `xid` and `seq` cannot be read. It
     does not check the `alg` name or the exact signature length.
   - `apply` then opens a transaction and calls `ensure_native`, which
     inserts a native enrollment row and a head row when the XID has
     none. If the XID's mode is hosted it rolls back and returns
     `refused:authority-mode-hosted`. This is before `lock_head` and
     before any signature is looked at.
   - It takes the head row lock. With an idempotency key that hits, it
     returns the stored outcome without replay.
   - Otherwise it replays the whole stored history under the lock and
     observes the candidate. `duplicate`, `unlinked`, and every
     verifier `rejected:*` (including the `rejected:malformed` that
     `parse_sigs` gives for an unknown `alg` or a wrong signature
     length, which `prepare_one` let through) are answered only after
     that replay, and the transaction is rolled back, which also
     removes the rows `ensure_native` inserted.
6. Both ports are `None` in the app today, and only `history_status` is
   a Tauri command.

Facts added in r3:

7. (Corrected in r4.) `observe_inner` runs `parse_sigs` first: more
   than four signatures, an `alg` other than `ed25519` or `ml-dsa-87`,
   or a signature that is not exactly 64 or 4,627 bytes for its `alg`
   is `rejected:malformed`. Then it parses the record. Only then does
   it compare the SHA-256 of the unsigned bytes with the stored
   digests and answer `duplicate`, before any signature is verified.
   So the same unsigned bytes with well-formed signatures that do not
   verify are `duplicate`, and the same unsigned bytes with a
   malformed signature list are `rejected:malformed`. The rest of the
   order is in fact 14.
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
13. (Corrected in r4.) The store refuses a hosted XID inside
    `ingest_candidate` (`refused:authority-mode-hosted`), after
    `ensure_native` and before it verifies anything (fact 5). The
    store therefore gives that answer to any caller who names a hosted
    XID in a record that parses. Nothing in the store keeps it from a
    stranger. The host must verify before it calls the store, and that
    rule is in section 5.

Facts added in r4:

14. The order of `observe_inner` after the digest comparison, which
    decides every answer a publisher can get:
    1. a pin that is not yet satisfied: `rejected:pin-required`;
    2. a record whose `xid` is not the chain's: `rejected:xid-mismatch`;
    3. `seq` 1: the genesis check. Otherwise `seq` above head + 1, or
       `prev` not the digest of the chain record at `seq - 1`:
       `unlinked`. Otherwise the signatures are verified against the
       ancestors, and a failure is `rejected:*`;
    4. the sequence is *occupied* when `seq` is at or below the head,
       or `seq` is head + 1 and a handoff is stored. An occupied
       sequence makes the record evidence: `retained` when the status
       is already `conflict`, otherwise the status becomes `conflict`
       and the answer is `conflict`. This is so for a handoff as well,
       and it turns a `superseded` state into `conflict`;
    5. not occupied and the status is not `active`: `rejected:frozen`;
    6. not occupied, `active`, a handoff: `superseded`;
    7. not occupied, `active`, a record: it is appended and the answer
       is `accepted`.

    Step 7 has no condition on who sent the record or why. A correctly
    signed rival sent to a host that stops one short of the fork is
    `accepted` there. Nothing stored is ever removed, so a sequence
    that is occupied stays occupied.
15. The provider's `approve` checks, in this order: the app secret
    against the ticket, the ticket and request states and the clock,
    the transcript decode, the fields it fixed against the stored
    request (`fields_match`), the transcript `xid` against the
    ticket's, then the authority (`stale-state` or
    `key-not-authorized`), and the signature last. On `stale-state`
    the request stays `attached` and the signature has not been
    checked. `load_ticket`, `load_attached`, and `fields_match` are
    private to `native_approval.rs`.
16. At `stale-state` the desktop engine still holds, in memory, the
    ticket id, the app secret, the transcript bytes, and the signature
    (`post_stored` has them as arguments and in `Session`). It then
    drops the session, and the app secret with it. Nothing outside
    `browser_approval.rs` can read them.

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
development loader that stood in for it (4.4). r4 adds a seed request
to the wire and makes the push to a provider its own call (3.2).

It builds no browser login, no relocation page, no deployment, and no
DNS. It claims no production independence.

## 3. Wire: `identikey-native-history-service-v1`

**Decided.** The service adds no identity derivation, no signature
domain, and no new record shape. It carries three existing byte forms,
and on one route (issuer-sync) the transcript and signature of
`identikey-browser-approval-v1`, unchanged:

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
| `PUT {base}/native-history/v1/{xid}` (r4) | a bundle with a document and an empty `other` | 200 result, or a refusal below |
| `GET {base}/native-history/v1` (r3) | none | 200 `{ "service": "identikey-native-history-service-v1", ?"base": tstr }` |
| `POST {issuer}/native-history/v1/issuer-sync` (r4, on a provider only) | `{ "tkt": bstr(16), "transcript": bstr, "sig": bstr, "chain": [ + signed-record ] }` | 200 `synced`, or 409 `not-synced` |

There is no other route. Nothing lists, counts, or searches XIDs, and
nothing takes part of a XID.

**Service description (r3).** The fourth route names no identity. `base`
is the host's configured own base (section 4), absent when none is
set. A wallet reads it before it signs a document that names the host,
and refuses when it is absent or differs from the URI the person gave
(section 9). Without it, a document could name a host under a URI the
host does not answer to, and that host would never serve the identity.

**Decided (r3, r4: one rule for the three identity routes).** A host
*serves* a XID when it holds, for that XID, document bytes that a
stored chain record commits to and whose `resolution_methods` contain
the host's own base. The host records that as a marker (4.3). GET
and POST read the marker first. For a XID the host does not
serve, they do no other work for that XID: no store read, no
directory read beyond the marker, no signature work. Their status and
body are those of a XID the host has never seen. PUT is the one way
to become served, and it answers from the request alone until the
request has proved that the XID names the host. "Not served" covers an
unknown XID, a hosted XID, a XID with a pin and no chain, a native XID
the host holds records for and that never named it (a provider that
got the history through a sign-in, a seed that stopped half way), and
every XID on a host with no base configured.

**GET.** 200 with the bundle for a XID the host serves. Otherwise 404
with an empty body. A malformed path segment is 404 as well. 404 has
one meaning for a reader and for a publisher: *this host does not
serve this XID*. It does not mean the host holds nothing, and a
publisher must not act as if it did (7.2).

The bundle is built from `public_history`: `chain` in sequence
order, `other` as the handoff (if any) followed by evidence in stored
order, `head` as SHA-256 of the last chain record, and `document` only
when the host holds bytes for the digest the head record commits to.
The record and signature bytes are the ones the host was given. The
wallet's own `decode_history` accepts this bundle unchanged. The
response carries `Cache-Control: no-store`, no `ETag`, no
`Last-Modified`, and no CORS header. The bundle is a host's copy of
public signed bytes. It carries no time, no signature by the host, and
no statement that the head is current.

A host that was declared and later removed keeps serving, because the
marker is never removed. A reader restored at an old head needs
exactly that.

**POST.** One signed record for each request, and optionally the document
that record commits to. It is for a XID the host already serves.
Result:

    { "outcome": tstr,
      ?"have": { "seq": uint, ?"digest": bstr(32) },
      ?"document": tstr }

`have` is the host's checkpoint (authority section 6) after the call. It
is a statement by the host. It carries no signature and is not
freshness. It is present only on a 200 result. `document` is `stored`,
`held` (already there), `document-head-moved`, or `refused:<reason>`.

| Outcome | HTTP | Stored | Given for |
|---|---|---|---|
| `accepted`, `superseded`, `conflict`, `retained` | 200 | one record | a served XID |
| `duplicate` | 200 | nothing | a served XID |
| `seeded` (PUT only) | 200 | the records the host lacked, the document, the marker | a bundle that proves the XID names this host |
| `refused:not-linked` | 409 | nothing | any XID. For a XID the host does not serve it is the only POST answer that is not decided from the request alone or from host-wide load |
| `refused:not-declared` (PUT only) | 409 | nothing | any XID. Decided from the request alone |
| `rejected:malformed` from the parse stage | 422 | nothing | any XID. Decided from the request alone |
| other `rejected:<verifier reason>` | 422 | nothing | a served XID on POST; from the request alone on PUT |
| `refused:authority-mode-hosted` | 409 | nothing | PUT, after the bundle verified |
| `refused:evidence-full` | 409 | nothing | a served XID |
| `refused:xid-busy` | 429 with `Retry-After` | nothing | a served XID, or PUT after the bundle verified |
| `refused:rate` | 429 with `Retry-After` | nothing | per source; and, for a served XID, the evidence rate |
| `refused:busy`, `refused:host-full` | 503 with `Retry-After` | nothing | host-wide |
| body over the cap | 413 | nothing | any |

The record's own `xid` must equal the path XID, or 400. A body that is
not canonical CBOR is 400.

**PUT, the seed (r4).** One request that makes a host start to serve a
XID. The body is the bundle of section 3 with a `document` and an
empty `other`. It is the only way records for a XID the host does not
yet serve reach the store through this service. The host answers
`refused:not-declared` unless all of these hold, checked without
reading anything the host holds for that XID:

- every record's `xid` is the path XID, the sequences are 1 to n with
  no gap, and `head` is SHA-256 of the last record;
- SHA-256 of `document` is the `document` field of the last record,
  and `document_projection` accepts it;
- the document's `resolution_methods` contain this host's own base.

Then the host verifies the chain from `NativeState::new()`. A record
that is not `accepted` there is answered `rejected:<reason>`. Only
after that does the host read or write its store (section 5). The
result has the same shape as a POST result, with outcome `seeded`
when every record of the bundle is in the host's chain afterward and
the document is `stored` or `held`.

A seed does not need the newest head. The wallet seeds a former host
with the part of its chain that named that host (7.5). A seed for a
XID the host already serves is allowed and stores whatever the host
lacks, so a lost answer is repaired by sending the same bytes again.

**Decided (r4, what a caller can learn).** Stated as who can get an
answer that depends on what the host holds for a XID:

- GET and POST: anyone, and only for a XID the host serves. That XID's
  own signed document names this host, so the fact that the host holds
  it is already public.
- PUT: a caller who sends a verified chain whose last document names
  this host. The same reasoning applies: the identity said so itself.
  Before that proof, every answer is computed from the request bytes,
  the host's own base, and host-wide load.
- `refused:authority-mode-hosted`: only after a seed's chain verified,
  so only for a genesis made with that XID's inception key. The store
  itself would give this answer to anyone (fact 13). The host's order
  is what prevents that.
- issuer-sync: below.

r3 let any caller who sent a stored record's unsigned bytes get
`duplicate` and `have`. A stranger with the public bundle has those
bytes, so that told them which providers hold an identity. r4 removes
it: for a XID the host does not serve there is no `duplicate`, no
`have`, no `refused:xid-busy`, and no read whose time depends on what
is stored.

**POST issuer-sync (r4).** This is how a wallet brings a provider up
to date after `stale-state` (7.6). It exists only on a host that also
runs the browser approval routes, and it is the only route here that
is not open to everyone. The request carries
`Authorization: Bearer <unpadded base64url of the app secret>`, as the
approval calls do. The body is canonical CBOR:

- `tkt`: the ticket id of a browser approval in progress;
- `transcript`, `sig`: the approval the app has already signed and
  sent to `approve` for that ticket, byte for byte;
- `chain`: the wallet's whole chain, in order. No document and no
  `other`.

The provider stores the chain only when all of 4.6 holds. In short:
the secret is the ticket's, the request is still `attached`, the
transcript is the one the provider issued, the signature verifies
under the key inside the transcript, the chain verifies from an empty
state, the transcript's `ast` is the digest of the chain's last
record, that record lists the transcript's key as an operational
`auth` entry, and what the provider already holds for the XID is a
prefix of the chain or equal to it.

There are two answers. 200 `{ "outcome": "synced" }` means the
provider's head is now the chain's last record. 409
`{ "outcome": "not-synced" }` is every other case, with no reason and
no `have`. The load refusals 413, 429 `refused:rate`, and 503
`refused:busy` are the only others, and they depend on the source and
on the host, never on the XID.

The signature reused here is the approval signature the standard
already defines. This service adds no signing domain and asks the key
for nothing new.

### 3.3 Vectors

`docs/standards/vectors/native-history-service-v1/native-history-service-v1.json`:

- declared-URI table: accepted and refused URIs with the reason;
- three bundles as bytes (genesis with a document; a chain whose head
  changes the document; a chain with one rival in `other`), built from
  records already in `native-identity-v2.json` where one fits;
- publish requests and results as bytes for each row of the table above
  that a verifier outcome produces;
- r4, the not-served set: the same POST requests (a real genesis, a
  real second record, a junk record at `seq` 1, a junk record at
  `seq` 2, the head record) against four host states (never seen;
  holds the chain with no marker; hosted XID; no base configured),
  with byte-equal answers in every state;
- r4, seeds as bytes: accepted; a document that does not name the
  host; a head that does not commit to the document; a gap in the
  sequence; a record that fails verification; a non-empty `other`;
- r4, issuer-sync bodies as bytes, built on a transcript from the
  browser approval vectors: accepted, and one refused body for each
  rule of 4.6;
- r4, the order table of fact 14: a prefix, two records at the fork,
  and a handoff, with the verifier's answer for each order in which a
  host can receive them, including the order that gives `accepted`
  for a rival and that 7.3 forbids a publisher to produce;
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
  boot fails. Unset, no identity can name the host, so it serves no
  bundle and stores nothing through GET, POST, or PUT: every XID is
  not served (3.2). On an OP that leaves issuer-sync as the only way
  in. The local development OP runs that way. (r3 said such a host
  "takes publications". Under the r4 rule it cannot.)
- Issuer-sync is mounted only on the OP, and only when
  `IDENTIKEY_NATIVE_HISTORY` and the native approval flag are both set.
  The alone mode has no approval tables and answers 404 there.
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
hosted XID is `refused:authority-mode-hosted`. The answer is the
store's, and the store gives it before it verifies anything (fact 13).
So the host carries the duty: it calls `ingest_candidate` for a XID it
does not yet serve only from a seed or an issuer-sync whose chain it
has already verified from an empty state, and never from a single
POST. A caller who gets the hosted answer has therefore shown a
genesis made with that XID's inception key. A test calls the route
with a hosted XID in a record that parses and does not verify, and
requires that the store was not called. A native XID gets no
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
serves nothing, because the markers of 4.3 are gone with it, until a
publisher seeds again. A directory that lost one document file and
kept its marker serves a head with no document, which a wallet reads
as `document-missing`, until a publisher sends the bytes again. The
host does not invent a document. (r3 said two different things about
the first case, here and in 4.3. This is the one that follows from
the marker.)

The host stores document bytes only when all of these hold after the
record or records in the same request have been handled:

- at most 8,192 bytes;
- SHA-256 equals the `document` field of a stored chain record: the
  XID's current head record for a POST, and the record at the
  bundle's last sequence for a seed (r4; a seed may stop before the
  head, 7.5);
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

### 4.3 What the host reveals (r3, rewritten in r4)

The owner's rule for an open choice is to take the reading that reveals
less about people and identities. Applied here:

**Decided (the marker).** When the document result of a request is
`stored` or `held` (4.1), the host reads that document's
`resolution_methods`. If one entry equals the host's own base (hosts
compared in lower case, one trailing `/` ignored), it makes sure the
empty file `native-documents/<xid-hex>/declared` exists, with the same
temp, `fsync`, rename, directory `fsync` steps. The host serves a XID
only when that file exists (3.2). The file is never removed. It is
copied with the directory in backup and restore. r4: the check runs
for `held` as well as `stored`, so a crash between the document rename
and the marker is repaired by the same request sent again. In practice
the marker is made by a seed, because POST handles only XIDs that
already have it.

A database restored without the directory serves nothing until a
publisher seeds again: the wallet's GET is 404, it sends the seed, the
records are already there, and the document and the marker are
written. A directory restored without the database has markers and no
rows. GET is 404 because there is no history, and a seed fills it.

**Decided (what each route can show about a XID).**

| Route | A XID the host serves | A XID the host holds and does not serve | A XID it has never seen |
|---|---|---|---|
| GET | the bundle | 404 | 404 |
| POST one record | the verifier's outcome and `have` | `refused:not-linked`, after the marker check and nothing else | the same bytes, the same work |
| PUT seed, document does not name this host | `refused:not-declared` | the same | the same |
| PUT seed, chain verified, document names this host | `seeded` | `seeded`. The host now serves it | `seeded`. The host now serves it |
| issuer-sync without a ticket, a matching transcript, a verifying signature, and a verified chain whose head lists the key | `not-synced` | the same | the same |
| issuer-sync with all of those | `synced` or `not-synced` | `synced` or `not-synced` | `synced` |

So an OP that received a history only because someone signed in there
(7.6) shows nothing about that XID on GET, POST, or PUT to a caller
who holds the public bundle and no key of that identity. r3 claimed
this for the whole history route and it was true only of GET.

**What is still visible. Stated, not hidden.**

- A caller who knows a XID and a host that XID declared gets the whole
  history. That is the purpose of the route.
- For a XID a host serves, `refused:xid-busy` shows that a request for
  it is in flight, and answer times grow with the stored chain. Both
  are about an identity whose document names the host.
- A caller who can produce a verified chain whose document names a
  host can seed it there. If the host already held a longer chain for
  that XID without serving it, it serves all of it afterward. The
  caller learns the host held more than they sent. This needs the
  identity itself to have named that host in a signed document.
- Issuer-sync answers a holder of an operational key that is
  authorized under the head of the chain they send. A key that the
  identity has since removed still passes that test with the older
  chain. Its holder learns `synced` (the provider held nothing, or a
  prefix) or `not-synced` (anything else), and on `synced` has brought
  the provider to that older head. See 7.6 and section 14: this is the
  provider's missing freshness read, not something this route adds.
- **The approval route is unchanged and is the remaining probe.** A
  caller who mints a ticket for a XID, attaches it in their own
  browser, and sends a transcript with the true current head digest
  gets `key-not-authorized` when the provider holds that head and
  `stale-state` when it does not (fact 12; the approval standard's
  decision 6 accepts this). That caller needs the current head digest,
  which the public bundle gives. r4 does not widen it: no history
  route tells anyone more, or tells it for less. Closing it is the
  approval standard's to do (section 13, D4).
- Answers are not constant time. For a XID a host does not serve, GET
  and POST do one marker lookup and nothing else, and a test pins the
  statement log. PUT and issuer-sync spend time that depends on the
  bytes the caller sent, until the proof has passed.

**Decided (logs).** The service's own code writes no log line and no
metric label that holds both a source address and a XID, and no log
line that holds any text taken from a record or a document. It logs
XIDs in base58, sequence numbers, digests in hex, outcomes, and
counters. For a request that ends as `refused:not-linked` on a XID
the host does not serve, as `refused:not-declared`, or as
`not-synced`, it logs the outcome and no XID. Limits keyed on a
source address live in process memory and are never written to disk.
The setup document tells the operator that a terminator's access log
would hold the pair, and to turn that off for this path.

### 4.4 The development loader (r3)

`identikey-server native-approval load-history` (debug builds only)
loads a desktop export into the local store with no HTTP and no
admission. It was a stand-in for this node's route.

**Decided.** The change that mounts the route deletes the command and
its JSON export shape, once the journey "candidate signs in at the
loopback issuer: `stale-state`, issuer-sync, approved" (section 10)
passes. Until that change
lands the command stays behind `cfg(debug_assertions)` and nothing
here calls it. One way into the store means one set of limits. If the
file is under another lane's lease when the builder gets there, the
builder says so and the deletion moves to that lane; the command is not
kept as a second path.

### 4.5 What public ingest requires of the provider (r3)

Until this node, a native history reached the provider's store only
through the debug loader. After it, a history reaches a provider's
store in two ways: issuer-sync, from a holder of one of its operational
keys, and a seed, for an identity whose document names the provider as
a host. Either way the text inside the records is chosen by whoever
holds the identity's keys, and that can be anyone who makes an
identity. The quf.8 server review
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
bring to the OP, through issuer-sync, a head whose operational entry has
`alg = "<script src=//ab.cd></script>"` and a privilege of the same
kind, sign in as that identity, and require that `/account` contains
no `<` from the record. `IDENTIKEY_NATIVE_HISTORY` must not be set on
any OP that is reachable from another machine until that test passes.
The alone mode has no page and is not affected.

**Decided (R12 there: timing).** This node adds no new answer to the
approve step and no new timing class. It makes the existing difference
matter more, because anyone who makes an identity can now bring it
to the store. The fix (the same statements on every path of
`load_authority`, and a cap on approve attempts for a ticket) belongs
to quf.8 and is a second condition on setting the flag on a reachable
OP. This node's own cheap reads follow the same rule (section 5,
stages 2 and 3).

**Decided (R13 there: retention).** What this route keeps, and for how
long:

| Kept | Bound | Removed |
|---|---|---|
| Chain records | No cap on length. One XID's writes are spaced (section 5). | Never. Accepted history is not cut. |
| Evidence records | 64 for a XID, 12 an hour | Never. Over the cap the host refuses new evidence and keeps what it has. r4: only a holder of a past or present control key of that XID can add one, so this is a limit that key holder can fill, not a stranger (section 5). |
| Document files | One for each chain record at most, 8,192 bytes each, plus the `declared` file | Never |
| Native XIDs | 10,000 for a host | Never |
| Attempt rows | None. The route passes no idempotency key. | n/a |
| Source addresses | Memory only | On restart |

Nothing here is a row about a person's sign-in. The route has no
delete. A person cannot withdraw a published history, and the setup
page of the wallet says so before the first publish.

### 4.6 Issuer-sync on the provider (r4)

**Decided.** The handler does these in order. Every failure is the one
answer `not-synced`. Nothing before step 7 reads the authority store or
the document directory, so for a caller who fails earlier the answer
and the work do not depend on whether the provider holds the XID.

1. Transport, as stage 0 of section 5: the seed body cap, the
   per-source rate, the in-flight cap.
2. Ticket. `tkt` names a ticket, SHA-256 of the bearer secret equals
   its stored hash (compared in constant time), the ticket and its
   request are both `attached`, and the provider's clock is at or
   before the request's `exp`.
3. Transcript. It decodes by the approval standard's codec, every
   field the provider fixed equals the stored request (the comparison
   `approve` makes), and its `xid` is the ticket's XID.
4. Signature. It verifies under the key inside the transcript, by the
   standard's `verify_approval`. This is one verification. It shows
   that the caller holds that key and signed for this ticket and this
   provider's fresh `srv`. It does not yet show that the key belongs
   to the identity. One request may pass this step for each ticket: a
   second is `not-synced`. The set of tickets that have used theirs is
   in memory and holds an entry until that ticket's `exp`.
5. Shape of the chain, no signature work: canonical; at most 1,024
   records and 16 MiB; every record's `xid` is the transcript's; the
   sequences are 1 to n; SHA-256 of the last record is the
   transcript's `ast`; the last record lists the transcript's key,
   by exact `alg` and exact bytes, as an operational entry that has
   `auth` and whose window contains the provider's clock.
6. Verify the chain from `NativeState::new()`, on the seed worker,
   outside any lock, with the host's `classical_sound` value: every
   record `accepted`, the final status `active`, the authority the
   last record.
7. Read `status` and the stored digests for the XID. Go on only when
   there is nothing, or an `active` chain that is a prefix of the sent
   chain or equal to it, with no pin that the sent chain does not
   satisfy. A longer chain, a different record at any sequence, a
   handoff, or evidence is `not-synced` and nothing is stored.
8. Call `ingest_candidate` for each record the store lacks, in order.
   Each must be `accepted` or `duplicate`. Anything else stops and is
   `not-synced`, including the store's `refused:authority-mode-hosted`
   for a hosted XID, which this handler reaches only with a verified
   genesis. The new-XID allowance of section 5 applies when the store
   held nothing.
9. Answer `synced`.

The handler changes no approval row: not the ticket, not the request,
not a mismatch or attempt counter. It stores no document and creates
no marker, so the provider does not start to serve the XID and does
not learn which hosts the identity uses.

**Why step 7 refuses instead of storing evidence.** The route never
stores a record as evidence and never makes a provider `conflict`. A
caller whose chain disagrees with the provider's copy is told nothing
about how. The wallet then asks its own declared hosts (7.6).

**What a caller with no key of the identity can make the provider do.**
Steps 1 to 4 need a ticket of their own, attached in their own
browser, and one signature by their own key. Step 5 stops them unless
the last record they send lists their key, and step 6 stops a record
they made up. The most they cause is one in-memory replay of a chain
they sent, on the seed worker, once for each ticket they mint and
attach. Minting is limited by source in the approval routes. They
cause no store read, no lock, and no stored byte.

**Direction (where the code lives).** The ticket and request checks of
steps 2 and 3 exist as private functions in `native_approval.rs`
(fact 15), which is quf.8's file and under another lane's lease. The
handler needs one function from that file, for example
`sync_proof(pool, tkt, app_secret, transcript, sig, now)` returning
the XID, `ast`, and key when steps 2 to 4 pass. The builder asks that
lane for it and does not copy the checks (section 13, D7).

## 5. Admission before ingest

The store fact: one `ingest_candidate` replays every stored record of
that XID, verifying every signature, with the head row locked. quf.6
measured 74,627 ms for 1,000 ML-DSA-87 records in a debug build, about
75 ms a record. Lookups for that XID wait or get `Busy` for that long.
The route is unauthenticated.

**Decided.** A POST goes through six stages in order, and a request
stops at the first that refuses it. Nothing in stages 0 to 4 takes the
head lock. No stage shortens a history, drops evidence, or skips a
verifier check. The seed and issuer-sync have their own order, given
after stage 5.

**Stage 0, transport. No parsing.**

- Body cap 94,208 bytes for a POST. That is one maximum signed record
  (65,536 + 4 × 4,627), one maximum document (8,192), and framing.
  16 MiB for a seed and for issuer-sync.
- 30 writes a minute for each source address, burst 10. Over: 429.
  Of those, at most 6 an hour, burst 2, may be seeds or issuer-syncs.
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

**Stage 1, parse. No signature work, no state.** Canonical decode. The
store's own limits (record size, at most 4 signatures). Path XID
equals record XID. Read `seq`. r4: the signature list must pass the
verifier's own shape rule (fact 7): every `alg` is `ed25519` or
`ml-dsa-87` and every signature is exactly 64 or 4,627 bytes for its
`alg`. A list that fails is `rejected:malformed`, here, for every XID.
The store's `prepare_one` is weaker than this (fact 5) and would take
the head lock and replay before the verifier refused the same list, so
the host must not leave the check to it. Every answer of this stage is
a function of the request bytes.

**Stage 2, served check (r4). One marker lookup.** Does the host serve
the path XID (3.2, 4.3)? The lookup is the same statement for every
XID: one `stat` of the marker path, or one lookup in a set loaded from
the directory at boot and updated when a marker is made. If not:
`refused:not-linked`, 409, the fixed body, and the request ends. No
store read, no cache read, no per-XID budget, and no `refused:xid-busy`
happen for that XID. Everything from stage 3 on concerns a XID whose
own document names this host.

**Stage 3, link check. No lock, no replay, no signature work on stored
records.** Two reads: `status`, then the digests of that XID's stored
chain records by sequence, with the digests of its handoff and
evidence records (from the stage 4 cache when warm, else a store
read; **Direction:** a small `record_digests` read in
`native_authority.rs`, or `public_history` if the builder prefers no
new function).

- The candidate's digest equals a stored digest: it is a `duplicate`.
  No signature is verified. That is exactly the verifier's answer,
  because stage 1 has already applied the shape rule the verifier
  applies before its own digest comparison (fact 7). Go to the
  document path of stage 4.
- `seq` is 1 and it is not a duplicate: observe the candidate alone on
  `NativeState::new()`. A genesis verifies against nothing but itself.
  Anything but `accepted` is answered `rejected:<reason>` and stops.
  One that verifies goes on to the trial. The host serves this XID, so
  it normally holds a genesis already and the verifier makes the new
  one evidence.
- `seq` is 2 or more: it must be at most `head_seq + 1`, and its `prev`
  must be the stored chain digest at `seq - 1`. If not:
  `refused:not-linked`, with no `have`. The verifier would answer
  `unlinked` after a full replay. The host gives its own refusal and
  does not borrow the verifier's word. `rejected:pin-required` from
  the trial is answered the same way.

The host does not read `authority_mode`. A hosted XID has no marker
and stops at stage 2.

**Stage 4, trial. Signature work, outside the lock (fork F3).** The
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

Only a candidate that passed stage 3 reaches the trial: a genesis
that verified, or a record at `seq` 2 or more whose `prev` is
the digest of the stored chain record before it. A caller with a XID
and nothing else never causes a cold build. A caller who resends a
stored record is a `duplicate` at stage 3 and does not reach the trial
either. The caller who can cause a cold build is one who can make a
new record whose `prev` is a stored digest: they have the history.

If the trial says `unlinked` (answered `refused:not-linked`) or
`rejected:*`, the host answers that and stops. A `duplicate` (found in
stage 3, or by the trial) skips `ingest_candidate` and does not take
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
stage 5. A wrong cache entry can refuse a good record or call it a
duplicate. The publisher does not trust that answer either. It reads
the bundle back (section 7).

Cache bound: 1,024 states or 256 MiB, whichever comes first, least
recently used out.

**Stage 5, ingest. Only for a candidate the trial classed as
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
| Seeds and issuer-syncs (r4) | 1 in flight for the host, queue 4, queue wait 10 s. At most 1,024 records and 16 MiB each | 503 `refused:busy`; 413 |

All values are defaults an operator may change, and the setup document
lists them. A restart clears budgets and the cache. Two processes over
one database double every per-process bound; the setup document says to
run one.

An admitted ingest runs to completion in its own task. A client that
disconnects does not cancel it, and nothing wraps verification in a
timeout. The 10 s limits apply only to waiting in a queue, before any
work starts.

**The seed, in order (r4).** Stage 0. Then the checks of 3.2 that need
no signature work and nothing the host holds for the XID: shape,
sequence, `head`, the document against the last record, the host's own
base in the document. A failure is `refused:not-declared`. Then the
chain is verified from `NativeState::new()` on the one seed worker,
outside any lock; a failure is `rejected:<reason>`. Only then:

1. Read `status` and the stored chain digests. "One XID at a time"
   applies from here (`refused:xid-busy`). The new-XID allowance
   applies when there is no head row: at most 120 new XIDs an hour for
   the host, burst 20, and at most 10,000 native XIDs held. Over:
   `refused:rate` or `refused:host-full`.
2. Call `ingest_candidate` for each bundle record the store lacks, in
   order, on that worker. Each ingest is its own transaction and takes
   the head lock for one replay. The spacing rule is not applied
   between the ingests of one seed: until the marker exists nothing
   reads this XID through the history routes. A record that is not
   `accepted` or `duplicate` stops the seed and is the outcome. That
   includes `refused:authority-mode-hosted` on the first, and
   `conflict` when the host held a different record at that sequence:
   the verifier decides, and both records carry control signatures.
3. The document and the marker (4.1, 4.3).

A seed that stops half way leaves records and no marker. The XID is
not served, GET is 404, and the same seed sent again finishes the job.

Issuer-sync follows 4.6 and uses the same worker and the same caps.

**What each bound gives.**

- Someone who knows only a XID causes one marker lookup for each POST
  or GET, for any XID, served or not. For a served XID they also cause
  the two reads of stage 3 and, for a `seq` 1 candidate, one
  verification of that candidate against nothing. They cause no
  trial, no cold build, and no replay.
- Someone who has the history of a served XID and no key can cause one
  trial for each request: at most four signature verifications on a
  warm entry. They can cause one cold build for that XID each time it
  leaves the cache. That is a full replay outside the lock, on at most
  2 workers, 1 for heavy XIDs. They never cause a replay under the
  lock, so they cannot make a lookup wait.
- Someone who has the public bundle of an identity can send it as a
  seed to a host that identity's document names. The host verifies it
  once outside the lock and then finds every record a duplicate. Sent
  to any other host, it fails the document check before any signature
  work. Six an hour for a source, one in flight for the host.
- A holder of a past or present control key can cause real ingests for
  that XID. Spacing holds them to about 5% of one worker and of the
  head lock. That figure is an estimate from the last measured replay,
  not a strict bound: it moves when replay cost changes and it resets
  with the process. The evidence rate holds stored
  rivals to 12 an hour, about 1 MB an hour at the largest record size.
  Rivals over the rate are refused for now and can be sent later. r3:
  a XID holds at most 64, and a rival past that is refused for good.
  Nothing is dropped from what is stored. r4: only this caller can
  fill the 64. A row is written only for `conflict` or `retained`, and
  both need a control signature that verifies. A past control key can
  therefore fill the cap with junk rivals in about five hours, and a
  genuine rival that arrives later is refused. The XID was frozen by
  the first of them, and every reader sees `conflict` from that one,
  so the freeze does not depend on the sixty-fifth.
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

Seeding a host with a chain of n records costs one verification of
the bundle outside the lock and then n ingests whose replays grow, so
about n²/2 verifications more. That is seconds for a released wallet's
chain and not workable for a long ML-DSA-87 chain. A chain over 1,024
records or 16 MiB cannot be seeded or synced at all. The store's
pinned run is the operator's path for those cases. This node adds no
route and no command for it.

## 6. What the host serves and refuses

**Serves.** The bundle for a native XID that declared it, with every
record, every signature, the handoff, and all evidence. The head's document
when it holds the bytes. Outcomes of a publish as section 3.2 lists,
for a XID it serves.

**Refuses or does not have.**

- Any statement of freshness, time, or currency. It has no clock in the
  wire.
- A pin, a pinned run, or any operator action over HTTP.
- A record for a hosted XID. A record with no control signatures cannot
  be stored, because only the verifier's outcomes write rows.
- Document bytes that no stored chain record commits to (4.1), or that
  fail projection.
- Any user key, account, session, cookie, token, or passkey. The alone
  mode has none to read.
- A bundle for a XID that never declared this host (3.2, 4.3).
- Any answer on GET, POST, or PUT that depends on what the host holds
  for a XID it does not serve. On issuer-sync, any such answer to a
  caller who has not passed every proof of 4.6.
- A record, through any route, for a XID that has not named this host,
  except from issuer-sync.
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

    PublicationJob     { history, evidence: [EvidenceSet], former: [FormerHost] }
    PublicationReceipt { declared: [HostResult], former: [HostResult] }
    HostResult         { endpoint, history: done | failed:<why>,
                         exact: bool,
                         evidence: [ held | not-held:<why> ] }

The declared hosts are read by the port from `history.document` (8.1).
`evidence` is the content of the conflict file (8.4), empty when there
is none. `former` is the list of 7.5, each entry with its endpoint and
the document that named it. `exact` is true when the bundle read back
replays `active` and its chain equals the local chain (7.2 step 4).
The receipt states what was read back and nothing else. The caller,
not the port, decides login-ready from it.

### 7.2 Publishing the history file

**Decided (r4, the one rule for everything a publisher sends).** A
record is sent to a host to be stored *as chain* only when it is a
chain record of the wallet's own `native-history.ikh`. Every other
record the wallet holds (an `other` entry of the history file, any
record of a conflict-file set) is sent only to a host that the wallet
has just seen holding the sequence it would occupy, so that the
verifier can only store it as evidence (fact 14, step 4). The wallet
never sends a record in the hope that the host sorts it out.

**Decided (r4, a wallet that knows of a fork extends no host to it).**
Let F be the lowest sequence at which the wallet holds evidence: the
lowest f of any set in the conflict file (7.3), and the lowest
sequence of any `other` entry in its own history file. When there is
none, F is unbounded. Publication sends chain records only below F,
and sends no seed while F is bounded. 8.3 says a state with evidence
has no authority, and that holds for the wallet's own branch as much
as for the other: a wallet in conflict does not move any host onto
either. A host that is behind the fork stays there.

**Decided (publish).** `publish` is called only after the record is
durable in `native-history.ikh`. For each declared host of the held
head's document:

1. GET the bundle.
   - 404: the host does not serve this XID. That is all it means
     (3.2). The wallet does not POST from genesis. It sends one seed:
     PUT of the local chain and the local document. `seeded` goes on
     to step 3. Anything else is `failed:<outcome>` for this host.
     When F is bounded no seed is sent: `failed:not-served`.
   - 200 with a bundle that `decode_history` accepts for this XID, and
     whose chain is a prefix of the local chain or equal to it: POST
     each local chain record the host lacks and whose sequence is
     below F, in order, with the
     document on the head record when the host's document differs.
     Each answer must be `accepted` or `duplicate`. `duplicate` still
     runs the document path (section 5). Any other answer stops this
     host: `failed:<outcome>`.
   - 200 with a chain that is longer than the local chain and has it
     as a prefix: nothing is sent. Go to step 3, where the host will
     be `done` and not `exact`.
   - 200 with a chain that differs from the local chain at a sequence
     both have: nothing is sent. `failed:host-differs`.
   - anything else: `failed:<why>`.
2. The history file's `other` records. A history file has them only
   when it was restored from a bundle that carried them. Together
   with the local chain they are evidence the wallet holds, and they
   are sent by the rule of 7.3 step 3 and no other: a record that is
   not a handoff goes only to a host whose bundle shows its sequence
   occupied. Sending a rival to a host that lacks the chain record at
   that sequence would get it `accepted` (fact 14, step 7), and by
   the rule above this wallet no longer sends that chain record
   either. The answers can only be `conflict`, `retained`,
   `superseded`, or `duplicate`.
3. GET the bundle. Decode it with `decode_history`. The host is `done`
   only when every local chain record is in the bundle's chain at its
   sequence, every local `other` record is in the bundle's chain or
   `other`, each with the same unsigned bytes and the same signature
   bytes, and the document bytes equal the local document. The host
   may hold extra evidence. Whole-bundle equality is not required.
4. r4. The result is also `exact` when the bundle replays `active` and
   its chain has the same length as the local chain. A host that is
   `done` and not `exact` holds something this wallet does not: a
   rival, a handoff, or a longer chain. The mark is not written on
   such a result (7.4), and the page offers `native_check`, which is
   the only thing that reads evidence into the conflict file. Publish
   itself writes no conflict file and takes nothing from a host.

A 429 or 503 is retried up to five times, waiting `Retry-After` up to
60 s. A host that is missing, refuses, or reads back differently is
`failed` in the receipt. The history file does not change either way.

The bytes sent are the entries of the history file as stored. A POST
carries one. A seed carries the chain (F5).

`commit_document` and `replace_device` call `publish` after their
history write has been renamed into place. A publish failure leaves
that history as it is, and the identity is not login-ready (7.4).

**What r3 did differently, and why it changed.** r3 read 404 as "the
host is empty" and posted every record from genesis. On a host that
held the chain and did not serve it, that was a stream of `duplicate`
answers and a read-back that could never succeed (the review's third
contradiction). r3 also posted the wallet's own record to a host that
held a different one at that sequence, which stored it there as
evidence as a side effect of an ordinary publish. A disagreement is now
found by `native_check` and published as an evidence set (7.3), in one
place and by one rule.

### 7.3 Publishing evidence (r2 R2, rewritten in r4 for P1)

The conflict file (8.4) holds evidence sets. Each set is a supporting
chain and the records that conflict with it. They are not in the
history file, so 7.2 does not carry them.

**Terms.** For a set, f is the sequence of its first `other` record.
The *prefix* is the set's `chain` records 1 to f − 1. The *fork
records* are the set's `chain` record at f, when it has one (shapes A,
B, and E of 8.3), and every record of its `other`. Which fork record
sits in `chain` and which in `other` carries no meaning (8.3), and the
publisher treats them alike: each one is a rival to whatever a host
holds at f.

**Decided.** After 7.2, for each declared host and each set in file
order, using the bundle the host last returned:

1. The host must serve the XID (a 200 bundle that decodes). If not,
   the set is `not-held:not-served`.
2. The bundle's chain records 1 to f − 1 must equal the prefix, by
   unsigned bytes. A shorter chain is `not-held:host-behind`. A
   different record is `not-held:host-differs`. Nothing is sent.
3. For each fork record the bundle does not already hold, in the
   order "the set's `chain` record at f, then `other`":
   - a record that is not a handoff is sent only when sequence f is
     occupied in the bundle: the bundle's chain has a record at f, or
     it ends at f − 1 and the bundle has a handoff. Otherwise it is
     not sent and the set is `not-held:host-behind`;
   - a handoff is sent when the bundle's chain reaches f − 1.

   A sequence also counts as occupied once this run has had a stored
   answer (`superseded`, `conflict`, `retained`) or `duplicate` for
   another record at it on this host. That is how a record after a
   handoff (shape D) follows the handoff it was found with.

   The stored answers this can produce are `conflict`, `retained`,
   `superseded` (a handoff to a host that had none), and `duplicate`.
   None of them makes a record part of a host's chain.
4. If a host ever answers `accepted` to a fork record, the publisher
   stops sending to that host, marks the set `not-held:host-accepted`,
   and `native_publish` reports that host by name as having taken a
   rival as its head. This cannot follow from steps 1 to 3 unless the
   host lost records between its GET and the POST (a restore from
   backup). A stored sequence is never emptied otherwise (fact 14).
5. After all sets, GET the bundle and decode it with `decode_history`.
   A set is `held` at that host only when every record of the set,
   from `chain` and from `other`, is in the bundle's `chain` or `other`
   with the same unsigned bytes and the same signature bytes.
   Otherwise it is `not-held` with the reason above, or with the last
   outcome for the first record that is missing.

**The prefix is never sent by this section.** A host gets chain
records only from 7.2, and 7.2 sends only the wallet's own authority
chain, and only below the lowest fork the wallet knows of. So a host
that lacks part of the prefix is first brought along the wallet's
held chain by 7.2, as far as the record before the fork. It is not
brought to the fork: not with the set's `chain` record, and not with
the wallet's own record at f when the wallet holds one. Sequence f on
that host stays empty, the set is `not-held:host-behind` there, and
the host stays `active` at the last record before the fork.

Two readings were possible for a host that lacks the prefix: bring it
to the wallet's own chain and then deliver the rival, or report the
set not held. This is the second, taken all the way: bringing a host to
the wallet's own record at f would make that host `active` on one of
two records the wallet knows to be in conflict, for the time between
two requests or for good if the second failed.

**Why this agrees with 8.3.** 8.3 says a state with evidence has no
authority and that neither fork record is the right one. r3 posted a
set's `chain` first, and a host one short of the fork answered
`accepted` to it: the publish order picked a winner, and a wallet
restored from backup that read two such hosts would have adopted it.
Under the rules above the wallet's publication can move a host's head
only along the wallet's own authority chain and never onto a sequence
where the wallet knows of a fork. Evidence publication can only
freeze a host that already holds one of the two records.

**Which answer in which order** (fact 14; f = 5, prefix is records 1
to 4, `a` and `b` are the two records at 5, both correctly signed):

| The host holds | Sent | Answer | The host afterward |
|---|---|---|---|
| prefix and `a`, `active` | `b` | `conflict` | `conflict`, head still `a`, `b` in `other` |
| prefix and `a`, already `conflict` | `b` | `retained` | unchanged status, `b` in `other` |
| prefix and `b`, `active` | `a` | `conflict` | `conflict`, head still `b`, `a` in `other` |
| prefix and `a`, and `b` in `other` | either | `duplicate` | unchanged |
| prefix only, `active` | nothing (r3 sent `a`: `accepted`) | none | unchanged: `active` at 4 |
| prefix only, frozen by evidence at a lower sequence | nothing (it would be `rejected:frozen`) | none | unchanged |
| records 1 to 3 | nothing (it would be `unlinked`) | none | unchanged |
| prefix, `a`, and a sixth record | `b` | `conflict` | `conflict`, `b` in `other` |
| all of a chain of n, no handoff, `active` | handoff at n + 1 | `superseded` | `superseded` |
| all of a chain of n and a handoff | a record at n + 1 | `conflict` | `conflict` |

In the two-host disagreement (host A holds prefix and `a`, host B holds
prefix and `b`, the wallet holds the prefix or less): 7.2 sends neither
host anything. At A, `b` is `conflict`. At B, `a` is `conflict`. Both
read back the prefix, `a`, and `b`. A third declared host that holds
only the prefix receives nothing, stays `active` at 4, and the set is
`not-held:host-behind` there.

**What cannot be delivered. Stated, not hidden.**

- A host behind the fork. The wallet sends it nothing at the fork, by
  the rule of 7.2.
- A host that is already frozen and holds a shorter chain.
- A host that first received a record with other signature bytes
  answers `duplicate` and keeps its own. The exact read-back then
  fails for that record for good. The verifier has no path that
  replaces signatures.
- A host at its evidence cap answers `refused:evidence-full`.
- A host that does not serve the XID.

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
on its first freshness read, only if the evidence is there. Every host
that holds either fork record can be given the other, and a reader
that gets one reply from such a host sees the conflict (8.2 step 3).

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
`done` and `exact` (7.2 steps 3 and 4) and no conflict file exists.
r4 added `exact`: without it, a host that returned the wallet's whole
chain and also a rival, or a longer chain, counted as done, and the
identity became login-ready on top of evidence the publish had just
read. A `publish` for the current key in
which any declared host is `failed` or not `exact` removes it. A new record, a new
rival, a new document, or a conflict file changes the key, so the mark
stops matching without any write. A crash between the read-back and
the write leaves the identity not login-ready, and the next publish
(nothing to send, then read-back) writes it.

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

### 7.5 Former hosts (r1 R4, r2 R4, r3 P2)

When a new document drops a host, a reader restored at the old head
will still ask that host. It must be told about the new record, and
the wallet must not forget that it owes this.

**Decided (the list).** `native-history-publish.json` in the wallet
directory:

    { "schema": 3,
      "former": [ { "endpoint": "<URI>",
                    "removed_by": "<hex digest>",
                    "document": "<base64url>" } ] }

- `endpoint` is the complete URI as it stood in the
  `resolution_methods` of the document that declared it: scheme, host,
  port if any, and path. It is everything the request needs. The
  request goes to `{endpoint}/native-history/v1/{xid}` with TLS to that
  host name. A host name alone is not stored.
- `removed_by` is the digest of the chain record whose document no
  longer lists the endpoint.
- `document` (r4) is the document that named the endpoint: the bytes
  the chain record before `removed_by` commits to, at most 8,192. The
  history file keeps only the head's document, and a host that never
  stored the older one can be made to serve only by being shown it
  (below).
- At most 16 entries. Each write is a temp file, `fsync`, rename,
  directory `fsync`. A schema 2 file (r3, never released) is read as
  entries with no `document`.

**Decided (when an entry is added).** In `commit_document`, in this
order:

1. Signing gate (8.5). Reconcile the list (below). Freshness read.
2. Work out the removed endpoints: those valid by 3.1 in the held
   document's set whose URI is not in the new document's set. If the
   list would pass 16 entries, stop with `former-hosts-full`. Nothing
   is signed.
3. Build and sign the record in memory.
4. Write the list with the new entries. `removed_by` is the digest of
   the record just signed, and `document` is the held document. Crash
   point `after-former-hosts`.
5. Rename the history file. Crash point `after-history-rename`.
6. `publish`, with the list as `former`.

**Direction.** `check_freshness_in` does the same when it stores a
head whose document differs from the held one: the held document's
endpoints that the new document lacks are added before the history
rename, with the held document as `document`. `removed_by` is the
first record after the held head whose document digest differs from
the held one, read from the new chain, so that the record before it
is one that commits to the stored document. Another copy of the
wallet made that change and owed the publication; this adds a second
chance. Sets
that were declared and dropped again between the held head and the new
one are not known to this wallet and are not covered.

**Decided (r4, publishing to a former endpoint).** k is the sequence
of the record before `removed_by`.

1. GET the bundle.
   - 200: the host serves the XID. Go on as 7.2 step 1 does for a
     served host: POST the local chain records it lacks, in order,
     with the current document on the head.
   - 404: the host does not serve the XID. It never stored a document
     that named it: it was down when that document was published, or
     it lost its directory. Send a seed of local chain records 1 to k
     with the entry's `document`. That document names this endpoint,
     so the host can check it (3.2). On `seeded`, POST records k + 1
     to the head as above. An entry with no `document` cannot be
     seeded and is `failed:no-document`.
2. Evidence sets by 7.3, when a conflict file exists.
3. GET the bundle and compare as 7.2 step 3.

The r3 text had no step for a 404, and its failing case was exactly
that host: nothing it could be sent would make it serve, so the
read-back could never succeed. After the seed the host is an ordinary
former host. It serves the whole chain to a reader restored at the old
head, which is the reason the entry exists.

**Decided (when an entry leaves).** Three ways and no other:

- *Read-back.* The bundle of step 3 is `done` by the comparison of 7.2
  step 3. The list is rewritten without that entry.
- *Delivered (r4, the rule the r3 review asked for).* The current
  local document does not name the endpoint (reconcile has already
  removed any entry it does name), the POST or seed that carried
  the current head record was answered `accepted`, `duplicate`, or
  `seeded`, its document result was `stored` or `held`, and the GET of
  step 3 did not return a bundle. That GET may be a 404 or no answer.
  The host has said, in a stored answer, that it holds the head and
  its document, and the wallet has nothing further it can send. The
  entry is removed and the receipt says `delivered`, not `done`.
- *Reconcile.* An entry whose `removed_by` is not the digest of any
  record in the held chain is removed. That is the crash between steps
  4 and 5 of the add: the record was signed in memory, was never
  renamed into place, and was never sent, because nothing is published
  before the rename. The held document still lists that endpoint, so
  it is still a declared host and nothing is owed to it as a former
  one. r4: an entry whose endpoint is in the held document's set is
  removed as well. The person named that host again, so it is a
  declared host and 7.2 covers it. Reconcile runs under the directory
  lock at the start of
  `commit_document`, `replace_device`, `native_publish`, and
  `native_check`. If the person repeats the same change, `record_bytes`
  gives the same bytes and the same digest (fact 9), and step 4 writes
  the entry again.

**Decided (when an entry stays).** In every other case, through every
restart and every failed attempt, with no expiry:

- the host cannot be reached, or refuses;
- the GET of step 3 returns a bundle and it fails the comparison: a
  record is missing, a record has other bytes, the document differs,
  or the bundle does not decode. *Delivered* is never used here, even
  when the head POST was `accepted`. A host that returns a wrong
  bundle is serving readers something other than what the wallet
  holds, and that must stay visible;
- the head POST or seed was not answered as above.

The receipt names it `failed:<why>` and the page says "not yet
confirmed". Neither says the host received anything.

A crash between steps 5 and 6 of the add, or during 6, leaves entries
whose `removed_by` is in the chain. They are retried by the next
publish.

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
- a seventeenth entry is refused before any signature;
- r4, the review's case: three hosts, B is down for the publish that
  names it, a later document drops B. B comes back holding nothing.
  Publish gets 404, seeds B with the records and the document that
  named it, posts the rest, reads the full bundle back, and the entry
  is gone. B then serves a reader restored at the old head;
- r4, *delivered*: a former host that answers the head POST with
  `accepted` and a stored document and then 404 to GET. The entry
  leaves and the receipt says `delivered`;
- r4, a wrong bundle: a former host that answers the head POST with
  `accepted` and then serves a bundle with one record's signature
  bytes changed. The entry stays and the receipt says `failed`;
- r4, sixteen entries for hosts that come back empty: one publish
  seeds them all and the list is empty, so the next removal is not
  `former-hosts-full`.

### 7.6 The provider says `stale-state` (r3, quf.8; rewritten in r4 for P3)

The provider's approve step compares `ast`, the digest of the app's
head, with the head in its own store, and answers `stale-state` when
they differ or it has no such identity. The standard
(`identikey-browser-approval-v1.md`) says the app then publishes or
refreshes, and retries. The app has had no way to publish.

**Decided (the provider is not a host of the identity).** A pinned
issuer is not in the document, is never asked for a vote, is sent no
GET, and gives no `have`. It receives the chain through issuer-sync
(3.2, 4.6) and through nothing else. The issuer must pass
`require_pinned`, as every other call to it does. The connection
rules are those of the approval calls: TLS with web roots for the
release issuer, no redirect, and the loopback issuer only in a debug
build with the development file present.

**Why not the public POST (r3).** r3 pushed the chain record by record
to the provider's public route and read `duplicate` and `have` to find
where to start. Anyone holding the public bundle could do the same,
and so could learn which providers an identity has signed in at, and
could push a history to any provider. The channel is now one that
needs something only the person's app has at that moment.

**Decided (what the app proves).** At `stale-state` the app holds the
ticket id, the app secret, and the approval it just signed: a
transcript that contains the provider's fresh `srv`, this ticket, the
XID, `ast`, and the operational key, with that key's signature
(fact 16). Sent again with the chain, those show three things at once:
the caller is the app this ticket was minted to, it holds an
operational key now, and that key is authorized under the head of the
chain it sends. The provider checks the third against the chain
itself, so it needs no earlier knowledge of the identity. No new
signature is made, the key is asked for nothing new, and no passphrase
is needed.

**Decided (`issuer_sync` in `native_resolution.rs`).** It is a
function, not a command. Its inputs are the issuer, the ticket id, the
app secret, the transcript bytes, and the signature. Only the approval
engine can supply them.

1. Call `accepted_head`. An error stops here: an identity with a
   conflict file, or one that is not `active`, sends nothing to a
   provider. A `candidate` head may go on only for the loopback
   issuer. The head digest must equal the transcript's `ast`, or
   nothing is sent: the history moved after the approval was signed.
2. POST the body of 3.2 with the whole local chain. No document.
3. The result is `synced`, `not-synced`, or `unreachable` (which
   includes 413, 429, and 503 after the retries of 7.2).
4. Nothing is written to the wallet directory. The mark and the former
   list are not touched.

**Decided (what the app does with the result).**

| Result | The app |
|---|---|
| `synced` | Sends the same stored approval again, once. It signs nothing new: `ast` has not changed. If the answer is `stale-state` again, it drops the sign-in and says the provider does not accept this history as current. |
| `not-synced` | Drops the sign-in. Runs `native_check` (a freshness read of the declared set; a candidate has none). The provider did not say why, and the wallet does not guess: its own hosts tell it whether its chain is behind (the read moves it forward and the person starts the sign-in again) or in conflict (the read writes the conflict file). Nothing is ever taken from the provider. |
| `unreachable` | Drops the sign-in and shows that. |

One sync and one resend for each sign-in. There is no loop. D1 in
section 13 covers the case where the person starts again instead of
the resend.

**How this relates to login-ready.** They are two different facts.
Login-ready says the identity's own declared hosts hold its history.
`stale-state` says this provider does not hold the head the app signed
over. Login-ready is needed to begin (7.4), so the app never pushes to
a provider a history that its own hosts have not confirmed, except to
the loopback issuer in development. Being login-ready does not put the
history at the provider: the first sign-in at a provider, and the
first after each new record, gets `stale-state` once and is repaired
by the sync.

**What the provider learns, and what it does not.** It learns the
chain, which is public, at the moment the person signs in there, which
it knows anyway. It is not sent the document, so it does not learn
from the wallet which hosts the identity uses.

**What this does not fix. Stated, not hidden.** A provider has no
freshness read of its own. Its head for an identity is whatever an app
last brought it. A device key that the identity has since removed is
still authorized under the older head. Its holder can sign in at a
provider that still holds that older head, with no sync at all: that
is true of quf.8 as built. With issuer-sync the same holder can also
bring a provider that holds nothing, or less, up to that older head
and then sign in. r3's public route allowed the same push to anyone
with the bundle, so r4 narrows who can do it and does not close it.
Closing it needs the provider to check a head against the identity's
declared hosts, which makes the provider contact them at sign-in. That
tells those hosts where the person signs in. It is a decision for the
owner and for quf.8, not a detail of this route (section 13, D4;
section 14).

**Open (D1, was F8): where the resend lives.** Both ways to land this
need a change in `browser_approval.rs`, which is not in this packet,
because the four values exist only inside the engine (fact 16).

## 8. Desktop: freshness

### 8.1 The declared set and who replied

**Decided (where the declared set comes from).** Only from the document
bytes that the held, replayed head commits to, read from disk and
passed through `document_projection`, then through the URI rules of
3.1. Never from a publish result, a `have` checkpoint, a host's
suggestion, the hosts typed at setup, the former-host list (its
`document` field is read only to build a seed, 7.5), a pinned issuer,
or a proposed document that is not yet the held head.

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
   bundle that fails replay, is not a reply. A 404 from a declared
   host means it does not serve the XID (3.2). To a reader that is a
   silent host, whatever the host may hold.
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
before it (fact 14), so its supporting chain is exactly the reply's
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
| `issuer_sync` | Its step 1 is `accepted_head`, and it cannot be reached at all without an approval, which the row above already stops |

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
6. Publish. Every host answered 404 in step 4, so each gets one seed
   (7.2). When every host reads back, the mark is written and the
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
chain named. That is the same set of hosts a reader would ask. A 404
here does not show that the host holds nothing for this XID, and
setup does not read it that way: if a named host holds records for
this XID without serving it, the seed of step 6 meets them. The same
genesis is a duplicate and the seed goes through. A different genesis
is stored there as `conflict`, the seed's outcome says so, the host
does not become `done`, and the identity is not login-ready.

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
- r4: there is no `native_issuer_sync` command. r3 listed one. The
  sync needs a ticket, its secret, and a signed approval, and only the
  approval engine has them (7.6, D1).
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
reads the files under the lock, releases it for the network calls, and
takes it again to write. `issuer_sync` reads under the lock, releases
it, and writes nothing.

**Decided (r4, what `publish` does when it takes the lock back).**

1. Compute the publication key again. If it is not the key this call
   published, write nothing: neither the mark nor the list. The
   history or the conflict file changed underneath, and the call that
   changed it owes its own publish.
2. The mark: write or remove it by 7.4.
3. The former list: read it from disk again, remove from *that* copy
   only the entries this call confirmed (matched by `endpoint` and
   `removed_by`), and write the result. The list is never written
   from the copy the call read before the network.

Step 3 is new. Two publishes of the same key can overlap: both read a
list with entries X and Y, the first confirms X and writes "Y", the
second confirms Y and, in r3, wrote "X" from its old copy. X came
back and cost another round trip. No unconfirmed entry was lost,
because an entry is added only in `commit_document` before the rename
and that changes the key. With step 3 the second write is the empty
list. Vector `publish-overlap` in section 10 runs that interleaving
with a test hook between the read-back and the lock.

## 10. Harness and tests

**Decided.** `scripts/native-history-journey.sh` starts three hosts in
the alone mode on loopback ports. Each has its own new database, its
own data directory, its own base, and its own certificate for a name
such as `host-a.native-history.test`, signed by a certificate
authority the script makes with `openssl`. r4: the fourth process is
the OP itself on the loopback issuer address, with the native approval
flag and `IDENTIKEY_NATIVE_HISTORY` set and no base. It is the
provider in the `issuer_sync` runs: it has the ticket routes, takes a
chain only through issuer-sync, and serves no bundle. (r3 used a
fourth history host with no base. That host has no tickets, and under
r4 it would take nothing.) The driver mints a ticket, makes the
browser calls of the approval standard over HTTP as quf.8's own HTTP
tests do, and signs with a test device key. The script drops the
databases and the directories on exit and exits non-zero on any
failure. The driver is a set of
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
| Disagreement | Host A holds prefix and `a`, host B holds prefix and `b`. The read returns `conflict`. `native-history.ikh` is byte-equal to before. `native-history-conflict.ikh` holds one set: prefix and `a` in `chain`, `b` in `other`. Nothing is added to the history file's `other`. No later signature. Not login-ready, and the mark no longer matches the key. Begin of a browser approval is refused, at the loopback issuer too. After `native_publish`, both hosts read back the prefix, `a`, and `b` byte for byte, and each host's own status is `conflict`. A's head is still `a` and B's is still `b`. The request log of each host shows one POST: the other branch's record. All of this still holds in a new process |
| Disagreement, equal chains | Host B has the rival in `other` and the same chain as A. Same pass condition as the row above (8.3, the r2 case) |
| `evidence-host-behind` (r4, P1) | The wallet holds sequence 1. A and B fork at 5. A third declared host C holds records 1 to 4 and is `active`. After `native_publish`: C received no request but GETs, its bundle is byte-equal to before, its status is `active` at 4, and the receipt says `not-held:host-behind` for C. A reader that asks only C still sees an `active` chain of 4 and no record of either branch |
| `evidence-rival-post-fails` (r4, P1, the vector the review asked for) | As above, with A on branch `a`. The POST of `b` to A is made to fail (503 through every retry, then a dropped connection). A's bundle and status are byte-equal to before, the receipt says `not-held` for A, and no host anywhere became `active` on a record the wallet's history file lacks. Run again with the failure removed: A answers `conflict` |
| `evidence-own-branch-not-pushed` (r4) | The wallet holds prefix and `a` (shape E: its hosts agreed on `b`). A third host holds records 1 to 3. After `native_publish` the third host holds 1 to 4 and is `active`: 7.2 sent it record 4 and did not send `a`. The two hosts on `b` received `a` and are `conflict`. The set is `not-held:host-behind` at the third |
| `other-needs-occupied` (r4) | A restored history with a rival at sequence 5 in `other`. A declared host holds 1 to 4. Neither the local record 5 nor the rival is sent to it. A host that holds 1 to 5 receives the rival and answers `conflict` |
| `no-seed-in-conflict` (r4) | With a conflict file, a declared host answers 404. No PUT is sent |
| Evidence that cannot be delivered | A frozen host with a shorter chain: the receipt says `not-held` for that set at that host and claims nothing else |
| Publish reads a rival (r4) | A declared host holds the wallet's whole chain and a rival in `other`. Publish reads back every local record: the host is `done` and not `exact`, the mark is not written, and `native_check` then writes the conflict file |
| Restore after a conflict | A wallet restored from a backup taken before the conflict has no conflict file. Its first freshness read finds the published evidence and writes one |
| Stale-backup restore | Moves to the hosts' head before any signature, or refuses |
| Changed commitment, document withheld | `document-missing`; history file bytes unchanged |
| Resolver-set change | Fresh read of the current set, record signed, published to old and new hosts; a reader restored at the old head follows to the new set and gets its two votes there. The removed host still serves the identity |
| Former host down across two restarts | The first four tests of 7.5 |
| Former host that never stored the document (r4, P2) | The last four tests of 7.5: seeded and read back; `delivered`; a wrong bundle stays; sixteen entries clear |
| `publish-overlap` (r4) | Two publishes of one key, held apart by a test hook between read-back and lock. Each confirms a different former entry. The list on disk ends empty, and no entry comes back |
| Provider behind | A sign-in at the OP for an identity it has never seen: `approve` answers `stale-state`, `issuer_sync` answers `synced`, the same approval sent again is `approved`. The wallet directory is byte-equal before and after. No GET is sent to the provider. The provider's document directory has nothing for the XID and its GET for the XID is 404 |
| Provider ahead, diverged, frozen, same head | The OP prepared each way. `not-synced` for the first three, with byte-equal bodies, and nothing new in the OP's store. `synced` for the same head, with nothing written. After `not-synced` the wallet runs `native_check` and takes nothing from the provider |
| Provider sync not sent | With a conflict file; with a candidate at a non-loopback issuer; with a head that moved after the approval was signed: no request is sent |
| Proposed host | A host named only in an uncommitted document is never asked for a vote |
| Backup offered as a host | `file:` refused by the URI rules; the port has no file input |
| Setup when a host already serves the XID | `history-exists`; no second genesis |
| Existing candidate | Stays a candidate; file bytes unchanged |

Server tests (real Postgres, as the store's tests):

- flag off is 404 everywhere; a wrong value fails boot;
- alone mode boots with only `DATABASE_URL`, and no wrap key or signing
  key is read or created;
- no route reaches `install_pin` or `ingest_pinned_run`;
- each row of the outcome table;
- a junk candidate for a served XID with a stored history takes no
  head lock:
  a concurrent `authority_for_update` with a short `lock_timeout`
  succeeds while the trial runs;
- for a served XID, `refused:not-linked` and `duplicate` are answered
  with no ingest and no signature verification; the same unsigned
  bytes with an unknown `alg`, or with a signature of the wrong
  length, are `rejected:malformed` and not `duplicate` (fact 7), and
  the store is not called for them (fact 5);
- not-served equals unknown (3.2, 4.3, the r3 review's P3): the
  not-served vector set of 3.3 is run against a host that has never
  seen the XID, a host that holds its whole chain with no marker
  (loaded through issuer-sync), a hosted XID, and a host with no base.
  Every POST gets `refused:not-linked` with byte-equal status, headers
  apart from the date, and body, and every GET gets 404. That includes
  the real genesis, which r3 answered `duplicate` with `have`. A
  statement log shows no statement that names the XID, for a chain of
  1 record and of 500. Thirty-two such requests in flight for one XID
  never produce `refused:xid-busy`;
- the seed: each refused body of 3.3 is `refused:not-declared` or
  `rejected:*` with no statement that names the XID; a seed whose
  document names another host is refused before any signature is
  verified; an accepted seed makes GET 200; a seed cut after two of
  five records leaves GET 404, and the same seed again completes it;
  `refused:authority-mode-hosted` is reached only by a seed whose
  genesis verifies, and a hosted XID in a record that does not verify
  never reaches the store;
- the marker: a crash between the document rename and the marker is
  repaired by the same request; a removed host keeps serving; with no
  base set every GET, POST, and PUT of a XID is refused as not served;
- issuer-sync (4.6): one refused request for each step, each
  `not-synced` with byte-equal bodies and no statement against the
  authority tables before step 7; a second sync on one ticket is
  `not-synced`; no approval row changes; a caller with their own
  ticket, their own key, and the public chain of another identity is
  `not-synced` and causes no stored row and no lock; a key that the
  head has removed is `not-synced` when sent with the full chain
  (step 5) and when sent with the older chain to a provider that
  holds the newer one (step 7); sent with the older chain to a
  provider that holds nothing it is `synced`, and the test says so by
  name (`sync-removed-key-empty-provider`) so that the limit of 7.6 is
  on record and is not read as a guarantee;
- no log line of the service holds a source address together with a
  XID, or raw text from a record (a test publishes a record whose
  `alg` holds a newline and angle brackets and reads the log);
- the source of a request is the socket peer: the same peer with
  different `X-Forwarded-For` values is one source, and two peers with
  one `X-Forwarded-For` value are two;
- the `/account` test of 4.5 (it fails until quf.8 fixes its R4, and it
  is a condition on the flag, not on this node's merge);
- synced, then approved: before issuer-sync the approve step answers
  `stale-state`, after it the same approval is accepted, and
  `native-approval load-history` no longer exists (4.4);
- the evidence cap: the sixty-fifth rival is `refused:evidence-full`
  and the first sixty-four are still served; a record that carries no
  verifying control signature never adds to `evidence_count`;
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
| `crates/identikey-server/src/native_history.rs` | Routes, admission, the seed, the issuer-sync handler, alone mode |
| `crates/identikey-server/src/main.rs` | Flag, base, mount, subcommand |
| `crates/identikey-server/src/native_approval.rs` | Delete `load-history` (4.4). r4: one function for issuer-sync's ticket proof (4.6). Both through quf.8's lane (D7). The page fix is quf.8's |
| `crates/identikey-server/docs/native-history-host.md` | Operator setup |
| `crates/identikey-keys/src/native_authority.rs` | `put_document`, `document` (F4, blocked with the migration). r3 **Direction:** `record_digests` read for stage 3 |
| `crates/identikey-keys/migrations/0016_native_history_documents.sql` | **Outside the packet.** F4 |
| `.sqlx/`, `Cargo.toml`, `Cargo.lock` | As the above require |
| `scripts/native-history-journey.sh` | Harness |
| `../identikey-desktop/src-tauri/src/native_resolution.rs` | Client, document, ports, `issuer_sync`, commands, journey tests |
| `../identikey-desktop/src-tauri/src/native_history.rs` | `Conflict { sets }` on the port error, evidence-set check, conflict file, signing gate, `accepted_head` rules, mark, former-host list and reconcile, the new job and receipt on `PublicationPort`, `adopt_history` |
| `../identikey-desktop/src-tauri/src/browser_approval.rs` | **Outside the packet.** D1 (was F8). r4: needed under either option of D1 |
| `../identikey-protocol/docs/standards/identikey-browser-approval-v1.md` | **Not edited.** Two notes for its owner (D4) |
| `../identikey-desktop/src-tauri/src/lib.rs`, `wallet.rs`, `Cargo.toml`, `Cargo.lock` | Wiring and dependencies |
| `../identikey-desktop/src/lib/identity.ts`, `src/routes/+page.svelte` | Setup, publish state, check, conflict state, former hosts not confirmed, the text after a sync (D1) |

Not edited by this node: `CLAUDE.md`, `docs/`, `openspec/specs/`. The
fold carries the flag, the subcommand, and the journey script into
them.

## 12. Forks settled in earlier rounds

F1 to F7 were put to the parent in r1 and r2 and are not reopened.
They are kept so the reasons stay with the contract. The questions
that are still the owner's are in section 13.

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
  body cap is the verifier's own record size. r4 keeps this for every
  write to a XID a host serves, and adds one exception: the seed
  (3.2), a whole chain in one request. It is needed because a host can
  be shown that an identity names it only by a chain that reaches the
  document that says so, and until it is shown that, it must not
  answer about the XID record by record (P3). The seed is not option
  2: it is used once for a host, it is refused before any signature
  work unless its document names the host, and it reports no partial
  result.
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

## 13. Owner decisions

Each is a question for the owner. The contract above is written for
the recommended answer, and each entry says what changes under the
other.

### D1 (F8). After `stale-state` and a sync, does the app finish the same sign-in, or does the person start again?

`issuer_sync` needs the ticket id, the app secret, the transcript, and
the signature. They exist only inside the approval engine in
`../identikey-desktop/src-tauri/src/browser_approval.rs`, which drops
them at `stale-state` (fact 16). That file is quf.8's and is not in
this packet. r3 offered an option that left it untouched. With a
ticket-bound sync (D4) there is none: both options below edit it. The
parent adds the file to this packet or gives the edit to quf.8's lane.

- **Option 1 (recommended, and what 7.6 describes).** On
  `stale-state` the engine keeps the session and its stored approval,
  calls `issuer_sync`, and on `synced` runs the existing resend path
  once (the one `busy` uses, which does not sign again). The person
  sees one sign-in. Cost: the larger edit to the engine, a new state
  ("syncing") in its view, and one more test of the resend path.
- **Option 2.** On `stale-state` the engine calls `issuer_sync` with
  the four values and then drops the session as it does today. On
  `synced` the page says the provider now has this identity's history
  and to start the sign-in again. The second attempt has a new ticket
  and a new signature and passes. Cost: the person starts twice on the
  first sign-in at a provider and after each new record. The edit is
  one call before the existing drop. What changes in the contract: the
  first row of the table in 7.6 reads "drops the sign-in and asks the
  person to start again" and "one resend" goes away. Nothing else.

Neither option changes the wire or the provider. If the owner will not
have `browser_approval.rs` edited at all, D4 option 1 cannot be built
and D4 option 2 is the one that fits.

### D2 (F9). Must every declared host have read back before a sign-in at a real provider, or is a threshold enough?

- **Option 1 (recommended for this node, and the contract in 7.4).**
  Every declared host is `done` and `exact`, and the mark is on disk.
  The wallet contacts its hosts when the history changes, not when the
  person signs in. Cost: after a new record the person cannot sign in
  until every declared host has read back. One declared host that
  stays down blocks sign-in until the set is changed. With two hosts
  the set cannot be changed without both (section 14). With three or
  more, the person can drop the dead host, because the freshness read
  for that change needs only two votes.
- **Option 2.** A threshold: the mark needs all but one declared host,
  and never fewer than two. That is the number that makes every
  two-vote read include a host that holds the head (N − K + 1 with
  K = 2). With two hosts nothing changes. With three, one down host no
  longer blocks sign-in. Cost: the mark stops meaning "every host",
  so the host that missed the record must be kept on a durable retry
  list like the former hosts, or it is forgotten until the next
  record; and quf.3's release policy has to state the number first.
  What changes in the contract: rule 4 of 7.4 and the mark's write
  rule; the mark file gains the list of hosts still owed; the journey
  "publish with one host down" passes with the mark written at N = 3.
- **Option 3.** No gate: beginning needs only an active history with a
  document and no conflict file. A down host never blocks. A person
  can then sign in with a history no declared host holds, which is the
  state the message "This identity is not published yet." exists to
  refuse. Not recommended.

Why option 1 now and not option 2: option 2 is the better end state
for three or more hosts, and it is not a small change. It adds a
second durable list and a policy number that quf.3 has not written.
Option 1 can be loosened to option 2 later without a wire change.

### D3. Is a conflict file permanent for this install, and what would recovery take?

Nothing in this node deletes `native-history-conflict.ikh`. While it
exists the identity signs nothing and cannot sign in (8.4).

- **Option 1 (recommended, and the contract).** Permanent in this
  node. Recovery is a later bead. Cost: a real fork ends the use of
  that identity on that install, and so does a single declared host
  that serves one genuine rival (8.2 step 3: one reply is enough). A
  host cannot do that without a second valid control signature, so
  this is a cost of a leaked or misused control key, not of a
  misbehaving host.
- **Option 2.** A command that deletes the file after the person
  confirms. Cost: it does not recover anything where the evidence
  reached a declared host. Those hosts are `conflict` for good (the
  verifier has no way out of it), so the next freshness read writes
  the file again. Where the evidence reached no host it would let the
  wallet sign on a branch it knows has a rival. Not recommended in any
  form that this node could ship.

What a real recovery path needs, so the later bead can be sized:

1. A protocol decision in identikey-protocol on what ends a fork. The
   verifier today refuses every record after a conflict
   (`rejected:frozen`), including a handoff. So either a new record
   kind that the verifier accepts on a conflicted state and that names
   the surviving branch, or a successor identity with a new XID and a
   signed link from the old one. Either is a wire change with its own
   review.
2. Who may sign it. A fork means two parties hold a valid control key,
   or one party signed twice. A rule that either can invoke settles
   nothing. This is where pre-rotation (`next`) or assisted recovery
   would have to carry weight.
3. Host and provider support for that record, and what readers and
   relying parties do with sessions issued under the losing branch.
4. Only then a wallet command, behind the passphrase, that replaces
   the conflict file with the outcome.

None of that should be improvised inside publish.

### D4. Through which channel does a wallet bring a provider up to date?

The r3 review's P3: the public POST told anyone with the public
bundle which providers hold an identity, and let anyone push a
history to a provider. The owner's rule is to reveal less.

- **Option 1 (recommended, and the contract in 3.2, 4.6, 7.6).** A
  separate call bound to the live approval ticket, carrying the
  approval the app already signed. Proof: the app secret, the
  transcript the provider issued (with its fresh `srv`), the
  operational key's signature over it, and a chain whose head lists
  that key. Why this one: it adds one route and no new signature, no
  new signing domain, no challenge state on the provider, no new key
  use, and no passphrase; a sync can happen only during a sign-in the
  person started at that provider, so a provider never receives a
  history it was not being asked to act on; and the two answers carry
  no reason. Costs: `browser_approval.rs` must be edited (D1);
  `native_approval.rs` must export one function (D7); the approval
  standard's owner should add two notes (below); the whole chain is
  sent each time (16 MiB and 1,024 records at most).
- **Option 2.** A challenge of its own: the app asks the provider for
  a nonce, signs it with the operational key under a new domain
  (`history-sync`), and sends the chain with it, outside any ticket.
  It fits the packet without touching the engine. Rejected as the
  recommendation because it adds a signing domain and a second thing
  the device key signs, a nonce route and nonce state on the provider,
  and a new unauthenticated first step to probe; and because a sync
  with no sign-in lets a history be placed at a provider the person
  never used.
- **Option 3.** Proof by the control key. Rejected: it needs the
  passphrase at every first sign-in, and uses the identity's root key
  for a routine step.
- **Option 4.** The ticket alone, with no key proof. Rejected: minting
  is unsigned and anyone can attach their own ticket for any XID, so
  it authenticates nothing.
- **Option 5.** Keep the public POST and make its answers uniform (one
  outcome for `accepted` and `duplicate`, no `have`, work deferred).
  Rejected: a stranger can still push any public chain to any
  provider, the timing of an ingest against a no-op still shows, and
  the publisher loses the answers 7.2 relies on.
- **Option 6.** The provider fetches the history from the identity's
  declared hosts itself. Rejected: the provider's request tells those
  hosts where the person is signing in, and it gives the provider an
  outbound fetch to URIs a caller supplies.

Under every option one thing stays open, and it is the owner's to
weigh: the provider has no freshness read (7.6). A removed device key
can sign in wherever a provider still holds, or can be brought to, the
older head. Option 6 is the only one that would close it, at the
price named there. This draft recommends accepting it for this node
and recording it against quf.8, because it exists there today without
any sync.

Two notes for the owner of `identikey-browser-approval-v1.md`. This
draft does not edit that standard and does not depend on either being
adopted before it can be built:

1. Required for the record: section 3's table says the app secret is
   used to "read, approve, deny". Issuer-sync is a fourth use, on
   another route of the same issuer, and it presents the same
   transcript and signature that `approve` received. The standard
   should name it and point to the history service spec. No approval
   state, field, or code changes.
2. Suggested: `key-not-authorized` is given only after `ast` matched,
   so a caller with the public head digest and any key of their own
   can still learn that a provider holds an identity (decision 6
   there accepts this). Answering `stale-state` for an unauthorized
   key too would close the last such probe. That is that standard's
   trade to make: the honest app would lose the one answer that tells
   it "your history is here, your key is not in it".

### D5 (F10). Does a host serve every identity it holds, or only those that named it?

- **Option 1 (recommended, and the contract in 3.2, 4.3).** Only those
  that named it. r4 extends the same line to writes: a host answers
  record by record only for those too. A provider that got a history
  through a sign-in shows nothing on the history routes. Cost: one
  setting (the host's own base), one marker file, the service
  description route, a host that reads `resolution_methods`, and the
  seed request.
- **Option 2 (r2).** A host serves and answers for every native XID it
  holds. Simpler: no base, no marker, no seed, and the former-host
  list needs no `document`. Anyone who knows a XID can then ask any
  provider whether that identity has signed in there. What changes in
  the contract: 3.2's served rule and the seed go away, stage 2 of
  section 5 goes away, and 7.2 posts from genesis on a 404.

### D6. Should a host cap the evidence it keeps for one identity at 64?

- **Option 1 (recommended, and the contract).** 64 records, 12 an
  hour. Only a holder of a past or present control key can add one
  (section 5). Cost: such a holder can fill the cap with junk in about
  five hours, after which a genuine rival is refused by that host and
  never reaches a wallet restored later. The identity is frozen from
  the first of them, so what is lost is the particular record, not
  the fact of the conflict.
- **Option 2.** No cap. Nothing genuine is ever refused. A leaked
  control key can then make every host store up to about 1 MB an hour
  for that XID with no end.
- **Option 3.** A larger cap. Same shape as option 1 with a later
  limit. The number is an operator default either way.

### D7. May this node change quf.8's file `native_approval.rs`?

Two changes fall in that file, which another lane holds:

- deleting `native-approval load-history` once the sync journey passes
  (4.4), so there is one way into the store and one set of limits;
- one exported function that checks a ticket, its secret, and a
  transcript for issuer-sync (4.6), so those checks are not copied.

- **Option 1 (recommended).** Both go to quf.8's lane as requests, and
  this node's merge waits for them. Cost: a dependency between lanes.
- **Option 2.** The parent adds the file to this packet for those two
  edits only. Cost: two lanes editing one file at the same time, which
  is happening now.
- **Option 3.** Keep the loader, copy the checks. Not recommended: a
  second way into the store with no admission, and a second copy of
  the ticket checks that will drift.

## 14. Limits that remain

- At two declared hosts, either operator can refuse every consequential
  read until the person changes the set, and changing the set needs
  that same read (quf.3, R1). A declared host that stays down also
  keeps a new record from being confirmed, so the person cannot begin
  a sign-in until the set is changed (D2).
- First contact sees one branch. Setup's check covers only the hosts
  the person names, and only what those hosts serve.
- A provider has no freshness read. A device key the identity has
  removed can still sign in at a provider that holds the older head,
  and through issuer-sync can bring a provider that holds less up to
  that head (7.6, D4).
- A caller with the current head digest can still learn from the
  approval route, not from any history route, that a provider holds an
  identity (4.3, D4 note 2).
- The cache and the budgets live in one process's memory, and so does
  the set of tickets that have used their sync.
- A long ML-DSA-87 chain cannot be seeded in useful time, a chain over
  1,024 records or 16 MiB cannot be seeded or synced at all, and each
  append to a long chain blocks lookups for the length of one replay.
- TLS names are the only host identity (F1).
- The mark says the declared hosts held these bytes when they were
  read back. A host that lost them later is found by the next
  `native_publish`, or by a reader.
- An evidence set holds the records at a fork and nothing later on the
  losing side, because the verifier cannot check those (8.3).
- An evidence set cannot be delivered to every host in every state
  (7.3). In particular a host behind the fork is never brought to it,
  so a wallet restored from backup that reads only such hosts sees an
  `active` chain that stops before the fork. It is not shown either branch as current. The
  receipt says what was not delivered. Nothing is gated on it.
- The wallet's rule against a rival being `accepted` rests on what the
  host's bundle showed a moment before. A host restored from an older
  backup between that GET and the POST could accept it. The publisher
  detects the answer, stops, and reports the host (7.3 step 4). It
  cannot undo it. The verifier has no "store only as evidence" (fact
  14), and a host-side check would need a store function this packet
  does not have.
- An identity with a conflict file has no way forward in this node
  (D3).
- A former host that never comes back, or that answers and keeps
  refusing, stays on the list. The list holds 16; a seventeenth
  removal is refused until an entry leaves. A former host that comes
  back empty no longer stays: it is seeded (7.5). There is no command
  to drop an entry by hand.
- Former hosts of sets that came and went between two freshness reads
  are not known to this wallet (7.5).
- A holder of a past control key can fill a XID's evidence cap on a
  host (D6).
- A seed that the same identity's document justifies makes a host
  serve everything it holds for that XID, including records it got
  another way (4.3).
- Answers are not constant time (4.3).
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
| Evidence publication moves no host's head (r3 review P1) | Journeys `evidence-host-behind`, `evidence-rival-post-fails`, `evidence-own-branch-not-pushed`, `other-needs-occupied`, `no-seed-in-conflict`. The order table of 3.3. |
| Rival published to a host that already has the head | Publish test with a rival in the history file's `other` (a restored bundle): read-back contains the rival byte for byte. The signing gate refuses. |
| The mark is not written over evidence | Journey: publish reads a rival. |
| Document repair after a duplicate | Cut after record commit, retry the same POST, document reads back. |
| Relocation publish after restart | The first four tests of 7.5: crash before and after the history rename, old host down across two restarts, the entry leaves only on read-back. |
| A former host that never stored the document (r3 review P2) | The last four tests of 7.5. Journey `publish-overlap`. |
| Stale-backup restore | Journey: stale-backup restore |
| Backup offered as a host | Journey: backup offered as a host |
| Resolver-set change | Journey: resolver-set change |
| Export holds what an independent check needs | Bundle vectors; served bundle equals published bytes |
| Bounded expensive work before ingest | Server admission tests; release replay figures |
| Routes are not an oracle (r3 review P3) | Server tests: not-served equals unknown, the seed, the marker, issuer-sync, logs, source address. The not-served vector set. |
| Provider can be brought up to date | Journeys: provider behind; ahead, diverged, frozen, same head; sync not sent. Server test: synced, then approved |
