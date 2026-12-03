# quf.5 initial architecture draft: add-native-wallet-history

- **Author:** Fable 5.2 (`claude-fable-5-2`), design sub-agent, 2026-12-03.
  Worked alone, no subagents.
- **Status:** draft for the gating reader. Not reviewed, not committed.
  No Rust, no living spec, no protocol file was touched.
- **Inputs read:** packet `pkt-quf-5-wallet-history`; authority design
  at `c7ea352` (sections 3 to 9, 11, 13, 15); release policy at
  `e4166f0`; protocol `1da223a` `identikey-auth::native_state`;
  desktop `42d8fd7` (`wallet.rs`, `identity.rs`, `lib.rs`,
  `Cargo.toml`, `identity.ts`); parent FACT14.
- **Spike `native-wallet-history-commit`:** specified in section 11,
  not run. It is still unverified.
- **Returned to the parent:** fork F1 (crash-file layout, recommendation
  given), fork F2 (first declaration of hosts), upstream notes U1 to U5.
  Section 14.

Every statement below is marked **Decided** or **Open**. "Decided" means
locked by this draft for the implementer; the gating reader or the
parent may reverse it.

## 1. What the current desktop code does, and what is wrong with it

These are facts about `42d8fd7`, read from the files.

1. `wallet::create` checks `path.exists()` and then calls
   `identikey_wallet::write_secret_file`. That function writes a fixed
   temp name (`.wallet.ikeyw.tmp`, truncating) and renames it over the
   target. Two creators that both pass the `exists` check share one
   temp file, and the second rename replaces the first wallet. There is
   no lock.
2. `wallet::unlock` decrypts, reads the fingerprint, and drops the
   seed. `WalletState` holds a fingerprint and a date. Nothing signs
   with the control key today. The public key itself is not kept
   anywhere readable without the passphrase.
3. `identity::device_signer` records only a fingerprint and a backend
   name, with `std::fs::write` (not atomic; a torn file reads as
   "corrupt" forever). First enrollment runs outside any lock and is
   triggered as a side effect of `device_enroll`.
4. The device key label is one fixed string. `load_or_create` under
   that label always returns the old key, so a replacement key cannot
   be made without a new label.
5. On Windows and Linux, `TpmSigner::load_or_create` cannot load
   without creating. The fingerprint check catches a wrong key but a
   stray key can be left behind.
6. `native_state` exposes no writer: `identikey_auth::cbor` is a
   private module, there is no public signing-payload function, no
   public view of a record's `control` or `operational`, and
   `NativeState` cannot be serialized. A wallet has to encode records
   itself and persist by replay.

## 2. Scope of this node

**Decided.** quf.5 writes two kinds of record and no others:

| Record | When | Signed by |
|---|---|---|
| Genesis (`seq` 1) | Wallet creation, or first explicit setup of a wallet that has no history | Wallet Ed25519 control key |
| Operational change (`seq` n+1) | Device replacement | Wallet Ed25519 control key |

**Decided (r1 reconciliation, owned by quf.7, function in this crate).** A third record, a document update, is not a quf.5 command and not a page. `native_history.rs` still exposes `commit_document` so quf.7 can call it without a second record shape. quf.5 tests that function with injected signers and a controlled freshness adapter. It does not ship a resolver UI or a network client.

**Decided.** There is no writer for a control rotation, for adding
ML-DSA-87, or for a version handoff. Those intents exist only as
entry points that return a refusal (section 7). `HANDOFF_DOMAIN` and
`NEXT_DOMAIN` are never used to sign or to compute a value the wallet
writes.

**Decided.** The verifier's `classical_sound` input is the constant
`true`, defined once in `native_history.rs`. The wallet holds no
ML-DSA key; with `false` a classical head gives no authority at all.

**Decided.** No network code. No port has a production implementation
in this node. No environment variable, setting, or hidden command
supplies one.

## 3. Validity, freshness, readiness

These are three different things and the types keep them apart.
(FACT14.)

**Decided.**

- **Valid** means `NativeState` accepted the record bytes and
  signatures. It says the history is well formed and authorized. It
  says nothing about whether a newer record exists.
- **Fresh** means the declared host set, read at K=2 under release
  policy D5 and R1, returned a full chain, and this wallet replayed
  those bytes through `NativeState` and found them equal to the chain
  it holds (after storing any extension). Only `FreshnessPort` plus
  the wallet's own replay can produce it.
- **Login-ready** means fresh, and the enrolled device key is the one
  the authority record lists with `auth`.

**Decided.** A genesis that has only been stored locally is a
**candidate**. It is valid. It is not fresh and not login-ready.
Publication does not change that by itself: a `PublicationReceipt` is
shown to the person and is never an input to any decision. Whether the
world holds the head is learned only by a freshness read.

**Decided.** Freshness is never stored, never passed in by a caller,
and never taken from a field in a network reply. It is a value of type
`FreshHead` with private fields and no public constructor, not
`Clone`, not serializable. Only `check_freshness` (section 9) creates
one, and a consequential operation consumes it by value inside the
same lock hold. It does not survive the command that made it.

**Decided.** Consequential actions, each requiring a `FreshHead`:

1. Answering that the history is current for a reader (the
   `login_authority` function quf.8 will call).
2. Signing any successor record, including device replacement.
3. Signing anything on a machine whose history came from a restore.

With no port, or a port that returns unavailable, each of these
returns `freshness-unavailable` before any passphrase is read and
before any signature exists.

**Decided.** Not consequential, allowed with no port: creating a
wallet and its candidate genesis, reading status, exporting, restoring
onto a machine that has no wallet, and storing more valid records for
the XID already held (that only raises a lower bound; section 10).

## 4. Records the wallet writes

**Decided.** Genesis, in the canonical key order of authority
section 5:

    { "v": 2, "seq": 1, "xid": xid_for_ed25519(K),
      "control": { "classical": { "alg": "ed25519", "key": K } },
      ?"document": bstr(32),
      "operational": [ { "alg": A, "key": D, "privileges": ["auth"] } ] }

`K` is the wallet's Ed25519 public key. `A`, `D` are the enrolled
device key (`p256` with 33 bytes, or `ed25519` with 32). No `next`, no
`pq`, no `not_before`, no `not_after`. The bytes are a function of
`K`, the device key, and the optional document digest, and Ed25519
signatures are deterministic, so the same inputs give the same signed
genesis on every attempt.

**Decided.** `document` is present only when the caller supplies
document bytes that pass
`document_projection(&xid, Some(&sha256(bytes)), bytes)`. The Tauri
command in this node supplies none. Section 14, fork F2.

**Decided.** A device-replacement successor copies the parent's
`control` map value unchanged, including a `next` it finds, sets `seq`
and `prev`, keeps `document` unchanged, and sets `operational` to
exactly one entry.

**Decided (document update, quf.7 caller).** `commit_document` builds
one successor that copies `control` unchanged, including `next`, copies
the current operational entry unchanged, and sets `document` to
SHA-256 of the new document bytes. The bytes must pass
`document_projection` for this XID before any passphrase is read. The
pre-signing freshness read uses only the document the accepted head
already commits to. Proposed hosts are not votes. One explicit unlock
signs that record. The new record and the new document bytes are
durable together, or neither is. That call does not return `FreshHead`
for the new head: the head is valid and stored, and the next freshness
read is what can make it fresh, using the new document's declared set.
If the pre-signing read is unavailable, including N=2 withholding,
`commit_document` signs nothing and leaves the disk unchanged.

**Decided.** The wallet writes exactly one operational entry. If the
held authority record lists more than one entry, or one whose `alg` is
not `p256` or `ed25519`, the wallet refuses to write a successor
(`unsupported-operational-set`). It does not drop keys it does not
understand. Rejected alternative: carry unknown entries. That is a
multi-device feature and J1 has one device.

**Decided.** The signing payload is canonical CBOR of
`[ NATIVE_DOMAIN, bstr(unsigned) ]`. `wallet.rs` builds that wrapper
itself around the unsigned bytes it is handed, so the control key
cannot be asked to sign bytes outside that domain.

**Decided (codec).** `native_history.rs` carries a private canonical
CBOR codec for the subset of authority section 4 (unsigned integers,
byte strings, text strings, definite arrays, text-keyed maps sorted by
encoded key bytes). It is used to encode records the wallet writes and
to read `control` and `operational` out of records the verifier has
already accepted. It never decides validity. Guards:

- Every record the wallet builds goes through `NativeState::observe`
  on a clone before anything is stored (section 6). A wrong encoding
  cannot be persisted.
- Before building a successor, the wallet decodes the head and
  requires that re-encoding gives the same bytes. Otherwise it refuses
  (`head-not-reencodable`).
- A test re-encodes every `unsigned` value in the protocol's
  `native-identity-v2.json` and requires byte equality.

This exists because of upstream note U1. `dcbor` as a direct
dependency was not selected: the subset has no tags or floats and the
verifier is the judge either way.

**Decided (reading the head).** The current operational keys are read
from the stored record whose SHA-256 equals `summary(true).authority`.
If `authority` is `None` (empty, conflict, superseded, pending pin),
no key is authorized. This is the wallet's stand-in for the lookup the
verifier does not expose (U2).

## 5. Control signatures need an explicit unlock

**Decided.** `wallet.rs` gets one signing function:

    pub(crate) fn sign_record_once(
        path: &Path,
        passphrase: &str,
        build: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>, String>,
    ) -> Result<([u8; 32], [u8; 64]), String>

It reads the IKEYW file, derives the key (Argon2id) into `Zeroizing`,
decrypts, takes the active identity's seed into `Zeroizing`, calls
`build` once with the public key, wraps the returned unsigned record
in the `NATIVE_DOMAIN` payload, signs once, and returns the public key
and signature. The derived key, the decrypted `WalletData`, and the
signing key are dropped before it returns. `FnOnce` and the single
return value mean one passphrase entry gives one signature.

**Decided.** Creation is the same shape with a fresh seed:
`create_with_genesis(path, passphrase, build)` generates the seed,
encrypts, signs the one genesis payload, and returns the encrypted
bytes, the public key, and the signature. It does not write the file;
the transaction in section 8 does.

**Decided.** `wallet_unlock`, `wallet_lock`, and `WalletState` keep
their present meaning: a display session holding public data. No
command signs with the control key without a passphrase argument of
its own. `wallet_unlock` never writes a record, including when a
wallet has no history yet. Every signing command takes the passphrase,
runs the Argon2 work again, and leaves `WalletState` as it was.

**Open (implementer check, not a design fork).** Whether
`WalletData<BasicIdentity>` zeroizes its secret `Vec<u8>` on drop. If
it does not, the function overwrites that vector before dropping it.

## 6. One write path

**Decided.** Every record, whether the wallet built it or received it
(restore, freshness read), takes the same path, under the lock:

1. Load the history file and replay it into a new `NativeState`.
2. Clone the state. Call `observe(unsigned, sigs, true)` on the clone.
3. A wallet-built record must return `accepted`. Anything else is a
   bug or a refusal: the signature is discarded and nothing is stored.
   A received record is stored when the outcome is `accepted`,
   `conflict`, `retained`, or `superseded`, and ignored otherwise
   (`duplicate`, `unlinked`, any `rejected:`).
4. Write the new history file durably (section 8).
5. Only then report the outcome, hand the record to a port, or use the
   new head.

This is the verifier durability rule of authority section 11 and the
first writer duty of section 15.

**Decided.** Refusal to rotate or hand off does not depend on step 3
alone. The writer refuses those intents before building anything
(section 7). Step 3 is the second check.

## 7. `next`, and control changes this wallet cannot sign

**Decided.** No code path constructs a `next` value. The genesis
builder has no parameter for it. The successor builder copies the
parent's `control` value and has no parameter that edits it. Tests:
for every writer entry point, the output `control` equals the
parent's, or, for genesis, has the single key `classical`.

**Decided.** Before asking for a passphrase, a write is refused when:

| Condition on the held authority record | Reason returned |
|---|---|
| `control.classical.key` differs from the genesis control key | `control-key-not-held` |
| `control.pq` present | `pq-control-not-held` |
| State is `conflict`, `superseded`, or has no authority | `no-authority` |

The first two cover a restored history whose control this wallet can
no longer satisfy. With `control.pq` present even an operational
change needs an ML-DSA-87 signature the wallet cannot make.

**Decided.** The intents `RotateControl`, `AddPq`, and `Handoff` are
values of the same `Intent` enum as `ReplaceDevice`, so the refusal is
a tested function result and not an absence:

| Intent | Head carries `next` | Head has no `next` |
|---|---|---|
| `ReplaceDevice` | allowed, `next` carried | allowed |
| `RotateControl`, `AddPq` | `commitment-outstanding` | `not-offered` |
| `Handoff` | `commitment-outstanding` | `not-offered` |

**Decided (evidence).** A test fixture builds a genesis that carries a
`next` (test code only, with a throwaway successor key) and shows:
the wallet's device replacement on that head carries the same `next`
and `observe` returns `accepted`; the three other intents return
`commitment-outstanding`; and records a test builds by hand for a
rotation and a handoff get `rejected:commitment-violated` from the
verifier, so the wallet's refusal and the verifier agree.

## 8. Files, lock, and crash safety

All files are in the app data directory.

| File | Holds | Written |
|---|---|---|
| `wallet.ikeyw` | IKEYW v2, unchanged format | Once, create-no-replace. Never rewritten in this node |
| `native-history.ikh` | Section 8.1 | Atomic replace, only with a longer or equal chain |
| `device.json` | Section 8.2 | Atomic replace |
| `native.lock` | Nothing | Created once, never deleted |

**Decided: no database** and no second store. The history is one
file. There is no separate "published" copy, no cache that is treated
as authority, and no index. Every command loads the file under the
lock and replays it.

### 8.1 History file, which is also the public bundle

**Decided.** One format, `identikey-native-history/1`, canonical CBOR
in the same subset:

    { "format": "identikey-native-history/1",
      "xid": bstr(32),
      "chain": [ * { "record": bstr, "sigs": [ * { "alg": tstr, "sig": bstr } ] } ],
      "other": [ * same ],        ; a handoff and rival records, in the order observed
      ?"document": bstr,          ; the bytes the head's `document` digest names, when held
      "head": bstr(32) }          ; SHA-256 of the last `chain` record

Each entry is the signed-record form of authority section 6. `record`
is the exact unsigned bytes the verifier accepted, and `sigs` the
exact signatures. Nothing is re-encoded on load, export, or
publication.

**Decided.** Load is a replay into `NativeState::new()`: every `chain`
entry must return `accepted` in order, every `other` entry must return
`conflict`, `retained`, or `superseded`, the first record's `xid` must
equal the file's, and the replayed head digest must equal `head`.
Anything else is `history-corrupt`: no write, no signature, and the
file is left in place for the person. It is never deleted or repaired
automatically. Chain-then-other reproduces the state because a chain
stops growing once a rival or a handoff is stored.

**Decided.** The file contains no secret and nothing about this
machine. It is the export bundle and the `PublicHistory` payload,
byte for byte. The suggested separate "device operational key" field
is not carried: it would be a second source of truth beside the head
record, which already lists the key.

### 8.2 Device selection

**Decided.** `device.json`, schema 2:

    { "schema": 2,
      "current": { "slot": u32, "backend": "secure-enclave"|"tpm"|"keychain",
                   "alg": "p256"|"ed25519", "public_key": base64url,
                   "fingerprint": base58, "enrolled_at": u64,
                   "fallback_reason": string|null },
      "pending": same|null }

A file without `schema` is the `42d8fd7` form. It is honoured as slot
0: the wallet loads that backend's key without creating one, checks
the fingerprint, and rewrites the file in schema 2 with the public
key. It never chooses again.

**Decided.** Slot `n` selects the key label: slot 0 is today's label
unchanged, slot `n` appends `.n`. A replacement uses the next slot.

### 8.3 Lock

**Decided.** Every transaction takes an exclusive OS advisory lock on
`native.lock` (`std::fs::File::lock` where the toolchain has it,
otherwise `fs4`), waits at most 5 seconds, then returns `busy`. An
in-process `Mutex` wraps the same region. All state is read after the
lock is taken. The lock is held through the Argon2 work. A killed
process releases it.

**Decided.** The lock is not the only guard. `wallet.ikeyw` is created
by writing a uniquely named temp file (`create_new`, mode 0600),
`sync_all`, then `std::fs::hard_link(temp, wallet.ikeyw)`, which fails
if the target exists, then removing the temp and syncing the
directory. `write_secret_file` is not used for creation. A `42d8fd7`
build running at the same time takes no lock and can still rename over
a wallet; that limit is stated in the change and cannot be fixed from
here.

**Decided.** Atomic replace is: unique temp, write, `sync_all`,
rename, sync the directory (Unix). Temp files matching the wallet's
own pattern are removed at the start of a transaction, under the lock.
Before replacing the history, the code re-reads the file on disk and
requires its chain to be a prefix of the new one
(`history-rewind-refused` otherwise).

### 8.4 Creation order (recommended layout, fork F1)

**Decided, with F1 returned to the parent.**

1. Lock. If `wallet.ikeyw` exists, refuse (`already-exists`).
2. Select the device (section 9.1) and write `device.json` durably.
3. Generate the seed, encrypt the wallet in memory, build and sign the
   genesis, run it through the verifier clone.
4. Create `wallet.ikeyw` with no-replace.
5. Write `native-history.ikh`.
6. Unlock the file lock; zeroize.

The secret is made durable before the public record, so a public
genesis never exists for a key that was lost.

| Crash after | On restart | Outcome |
|---|---|---|
| 2 | Device selected, no wallet | Next creation reuses the recorded device |
| 4 | Wallet, no history: state `needs-genesis` | The person runs `native_history_begin` with the passphrase. Same key, same device, same genesis bytes |
| 5 | Complete | Nothing to do |

No state lets a second identity appear: the XID is fixed by the key in
`wallet.ikeyw`, that file is never replaced, and no record leaves the
machine before step 5 completes.

The same `needs-genesis` path serves a wallet made by `42d8fd7`. It is
always an explicit command with its own passphrase entry, never a side
effect of unlock.

### 8.5 Replacement order

**Decided.**

1. Lock. Load. Obtain a `FreshHead` (section 9.2). Refuse on any
   condition of section 7.
2. Write `device.json` with `pending` set to the next slot and backend,
   create the key, verify it (section 9.1), write `pending` again with
   its public key.
3. `sign_record_once` on the successor whose single operational entry
   is the pending key. Verify on the clone.
4. Replace `native-history.ikh`. This is the commit point.
5. Write `device.json` with `current` set to the pending entry and
   `pending` null.

On every load: if `pending.public_key` is the key in the authority
record, promote it; otherwise discard `pending`. That rule needs no
secret and settles a crash on either side of step 4. The old key is
not deleted in this node.

## 9. Device key and the two ports

### 9.1 Enrollment

**Decided.** Backends are reached through an injected trait so tests
never touch hardware or the OS keychain:

    pub(crate) trait DeviceBackends: Send + Sync {
        fn hardware(&self) -> Option<&'static str>;
        fn open(&self, backend: &str, slot: u32, create: bool)
            -> Result<Box<dyn Signer>, String>;
    }

**Decided.** First enrollment, under the lock, when `device.json` is
absent:

1. If the build has a hardware backend, create the key in it.
2. Accept it only if its `alg` is `p256`, its public key is 33 bytes
   starting `02` or `03`, and the shared verifier takes it: a probe
   genesis under a throwaway Ed25519 control key, listing this key,
   must return `accepted` from a scratch `NativeState`. The verifier
   is the judge of "on the curve"; no P-256 dependency is added.
3. If step 1 or 2 fails, choose the Ed25519 keychain key and record
   why in `fallback_reason`. The same probe is run on it.
4. Write `device.json`.

**Decided.** After `device.json` exists, the only key the app loads is
the one it names: that backend, that slot, `create: false`, and the
public key bytes must match. A missing backend, a missing key, or
different bytes is the error `device-unavailable`. Nothing is created,
nothing is rewritten, and no other backend is tried. The remedy is
replacement. `device_enroll` no longer creates a key as a side effect;
it reports the recorded selection or `not-enrolled`.

**Decided.** Replacement chooses its backend by the same rule, once,
and records it. That is a new enrollment made under a control
signature, not a substitution.

**Open (accepted limit).** A crash between creating a hardware key
and writing `device.json` leaves an unrecorded key. The next run
selects again and may pick the keychain if the hardware now fails. No
record has named either key at that point.

### 9.2 Ports

**Decided.** Defined in `native_history.rs`, owned by the desktop,
public in the library crate:

    pub struct SignedRecord { pub unsigned: Vec<u8>, pub sigs: Vec<RawSig> }

    pub struct PublicHistory {            // decoded form of section 8.1
        pub xid: [u8; 32],
        pub chain: Vec<SignedRecord>,
        pub other: Vec<SignedRecord>,
        pub document: Option<Vec<u8>>,
        pub head: [u8; 32],
    }

    pub trait PublicationPort: Send + Sync {
        fn publish(&self, history: &PublicHistory)
            -> Result<PublicationReceipt, PublicationUnavailable>;
    }

    pub trait FreshnessPort: Send + Sync {
        fn read_declared(&self, held: &PublicHistory)
            -> Result<FreshChain, FreshnessUnavailable>;
    }

    pub struct FreshChain {
        pub chain: Vec<SignedRecord>,          // from seq 1
        pub document: Option<Vec<u8>>,         // required when the new head's digest differs
    }

**Decided (FreshnessPort contract, FACT14).** An implementation must:

- take the host set only from the document that `held.head` commits
  to (`held.document`, checked with `document_projection`). The caller
  passes no host list. If the head commits to no document, or the
  bytes are missing or fail the check, return
  `FreshnessUnavailable::NoDeclaredHosts`;
- read that set and apply release policy D5 and R1: K=2 valid replies,
  a reply that does not verify is not a vote, a prefix is staleness
  and the longer chain is taken, two valid records at one sequence is
  a conflict;
- return only after that threshold is met, and return the full record
  bytes and signatures of the chain. It returns no digest on its own,
  no boolean, no timestamp the wallet is asked to trust.

`FreshChain` has no field that could carry such a claim.

**Decided (what the wallet does with it).** `check_freshness`, under
the lock:

1. Replays `FreshChain.chain` into a new `NativeState`. All records
   must be `accepted`, the state active, the XID equal to the held
   one. Otherwise `freshness-invalid`.
2. Compares byte for byte with the held chain:

| Returned chain is | Action | Result |
|---|---|---|
| Equal to held, same document digest | None | `FreshHead` |
| A proper extension, same document digest | Store the new records by section 6. `document` on the reply is ignored | `FreshHead` at the new head |
| A proper extension whose head digest differs | Require `FreshChain.document`. It must pass `document_projection` for the new digest and this XID. Persist those bytes with the new records, or persist neither. Only then `FreshHead` | `FreshHead`, or `document-missing` with disk unchanged |
| A proper prefix of held | None. No rewind | `unpublished-records`, refuse |
| Different at some sequence | Feed the rival through section 6; the state becomes `conflict` and is stored | `conflict`, refuse |

The K=2 read that produced the extension used the held head's declared set. Freshness of the new head is issued only after the new document bytes are durable and the replay accepts them. A later read uses the new set. No freshness flag rides on `FreshChain`.

A port that is absent, or returns unavailable, gives
`freshness-unavailable`.

**Decided (PublicationPort).** Called only after the record is
durable. Failure changes nothing on disk and the history stays a
candidate. Success is a receipt for display.

**Decided.** The app holds `Option<Arc<dyn PublicationPort>>` and
`Option<Arc<dyn FreshnessPort>>`. Both are `None` in every build of
this node. Tests inject controlled adapters.

**Decided (what a controlled adapter proves).** That the wallet fails
closed, replays what it is given, refuses a prefix, records a
conflict, and asks for no passphrase before freshness holds. It proves
nothing about hosts, thresholds, or the network. Live claims are
quf.7's evidence. The change must not describe this node as
publishing or as reading anything remote.

### 9.3 What quf.6 and quf.7 must do

**Decided.**

- **quf.7** implements both traits inside the desktop crate. A read
  that returns a longer chain whose head commits to a new document
  also returns those document bytes on `FreshChain.document`. quf.7
  calls `commit_document` for a resolver-set change: freshness of the
  current document first, then one control signature, then the new
  record and document bytes. It supplies genesis document bytes
  through the existing parameter. What goes over the wire per record
  is the signed-record form of authority section 6. It adds no field
  to `identikey-native-history/1`, keeps no second copy of the
  history, and writes no "fresh" or "published" marker to disk. If it
  needs a different shape it returns to the parent. The three
  release-policy evidence runs (relocation while the current set still
  answers K=2, N=2 withholding that signs nothing, a restored reader
  following the new document) are quf.7's network evidence. quf.5
  covers the same three transitions only through a controlled adapter.
- **quf.6** stores, per record, the exact `record` bytes and `sigs` it
  was given, names records by SHA-256 of those bytes, and reaches its
  head by its own `NativeState` replay. It defines no wallet file, no
  bundle format, and no separate database for native authority; it
  must be able to ingest the `chain` of a section 8.1 bundle without
  conversion. It never needs `device.json` or `wallet.ikeyw`.
- Neither node depends on the other through the wallet. quf.5 depends
  on neither.

## 10. Export and restore

**Decided.** Export writes two files into a directory the person
picks: a byte copy of `native-history.ikh` and a byte copy of
`wallet.ikeyw`. No passphrase is needed; nothing is decrypted. The
history file is public verification data. The wallet copy is the
encrypted secret. They are never combined into one file.

**Decided.** Restore takes a wallet file, a history file, and the
passphrase, under the lock:

1. If `wallet.ikeyw` exists here, refuse (`already-exists`). There is
   no overwrite and no merge of wallets.
2. Replay the history by section 8.1. Refuse if it does not verify.
3. Decrypt the wallet bytes with the passphrase, read the public key,
   drop the secret. `xid_for_ed25519(K)` must equal the history's XID,
   or refuse (`wallet-history-mismatch`).
4. Create `wallet.ikeyw` with no-replace, written with the exact bytes
   supplied. Then write the history.

The result is a lower bound, as authority section 11 says of any
restore. The machine has no enrolled device in the head, so the next
step is a replacement, which needs a `FreshHead`. With no port the
restored wallet signs nothing. A test with a controlled adapter that
holds a longer chain shows the wallet storing the extension before it
signs, and a test with an unavailable adapter shows no passphrase read
and no signature.

**Decided.** Importing a history file for the XID already held is not
a restore. Its records go through section 6 one by one: an extension
is stored, a prefix is a no-op, a rival is stored as conflict. It
never lowers the head and needs no port, because it makes nothing
current.

**Decided (acceptance check).** After export, restore into an empty
directory, and reload, the `record` and `sigs` bytes and the head
digest equal the originals byte for byte, and a new `NativeState` fed
those bytes reports the same `head_digest`.

## 11. Spike `native-wallet-history-commit`

**Decided.** The implementer runs this first and stops if it fails.
It uses real processes, real files, and a real kill.

- **Stand-in.** A test in `native_history.rs` re-runs its own test
  binary (`std::env::current_exe()`, `--exact`, an ignored child test)
  with a directory and a crash point in environment variables. No new
  file outside the owned paths is needed.
- **Crash points.** A `CrashPoints` trait is called between every pair
  of writes in sections 8.4 and 8.5. Production passes a no-op. In the
  child it writes a marker file and blocks; the parent then kills the
  child (`Child::kill`, SIGKILL on Unix). Points: after device
  selection, after the wallet temp file, after the wallet link, after
  the history temp file, after the history rename, after the pending
  device write, after the replacement history commit.
- **Device.** A `DeviceBackends` stand-in that keeps software keys as
  files in the spike directory, so a restarted process finds the same
  device. No hardware, no keychain, no prompt.
- **Concurrent creator.** Two children with different passphrases wait
  on a start file and run creation on one directory. A second variant
  starts the second creator while the first is blocked at each crash
  point, then kills the first. A third variant disables the lock in
  the second child (test-only switch) to show the no-replace link
  holds alone.
- **Restart assertions**, in a new process, for every case:
  1. At most one `wallet.ikeyw`; it opens with exactly one of the
     passphrases.
  2. If the state is `needs-genesis`, `native_history_begin` completes.
  3. The history replays in a new `NativeState` with every record
     `accepted`, and `summary.head_digest` equals the stored `head`.
  4. The XID equals `xid_for_ed25519` of the key in the wallet, and
     equals the XID reported before the crash when one was reported.
  5. The authority record lists exactly the device in `device.json`
     `current`.
  6. The losing creator's passphrase opens nothing and it reported
     `already-exists` or `busy`.

Unit tests that only mirror the write order are not this spike.

## 12. Device replacement evidence

**Decided.** After a replacement (controlled freshness adapter,
injected device), a new `NativeState` fed the exported chain shows:

1. `observe` returns `accepted` for the replacement record, and
   `summary.authority` is its digest.
2. The record with that digest lists the new key and not the old one.
3. A record at the next sequence that puts the old key back, signed by
   the old device key in place of the control key, returns
   `rejected:missing-authorization` (Ed25519 device) or
   `rejected:malformed` (a P-256 signature is not a record signature
   algorithm). A device key cannot restore itself.
4. The replacement was produced by one `sign_record_once` call with a
   passphrase, and `WalletState` was not consulted.

Statement 2 is read by the wallet's decoder, because `NativeState` has
no key lookup (U2). The verifier is still what selects the authority
record.

## 13. Commands and the page

**Decided.** New or changed Tauri commands. XIDs are base58btc at the
text boundary; digests are hex and shown only as diagnostics.

| Command | Passphrase | Notes |
|---|---|---|
| `wallet_create(passphrase)` | yes | Now the section 8.4 transaction |
| `native_status()` | no | State, XID, head sequence, device alg and backend, whether the device is authorized, `carriesNext`, `publication` and `freshness` (both `unavailable` here), rung `C4`, pre-rotation `off` |
| `native_history_begin(passphrase)` | yes | Only in `needs-genesis` |
| `native_device_replace(passphrase)` | yes | Refuses before reading the passphrase unless fresh |
| `native_export(dir)` | no | |
| `native_restore(walletPath, historyPath, passphrase)` | yes | |
| `device_enroll()` | no | Reports the selection; creates nothing |

States reported: `no-wallet`, `needs-genesis`, `candidate`,
`device-not-authorized`, `device-unavailable`, `conflict`,
`superseded`, `history-corrupt`.

**Decided.** The page shows the XID, the state in words, where the
control key and the device key are kept, that pre-rotation is off, and
that the identity is not published. It gets a "Finish setup" action in
`needs-genesis`, a "Replace this device's key" action, and export. No
key-management screen.

**Decided.** The existing `challenge_sign` keeps working with the
enrolled device key and is not a native login: it names no XID. It
inherits the no-substitution rule of section 9.1.

## 14. Returned to the parent

### F1. Crash-file layout

Two safe layouts remain.

- **A (recommended, written above).** No journal. A crash between the
  wallet and the history leaves `needs-genesis`, finished by an
  explicit command with the passphrase. Genesis is deterministic.
- **B.** A creation journal written before the wallet, holding the
  signed genesis and the SHA-256 of the encrypted wallet bytes.
  Restart promotes it without a passphrase when the wallet on disk
  matches that digest, and discards it otherwise.

A is recommended because the `needs-genesis` path must exist anyway
for wallets made by `42d8fd7`, so B adds a file format and a
reconciliation rule for the sake of one saved passphrase entry after a
crash.

### F2. First declaration of hosts

Not a code cycle; a gap between this node and release policy D5 that
this draft does not close by weakening anything.

A genesis written here commits to no document, so it declares no
hosts, so `FreshnessPort` must return `NoDeclaredHosts`, so the
identity can never sign a successor. D5 also says a resolver-set
change needs a fresh K=2 read of the set the head already declares,
and an empty set cannot give one. Read strictly, an identity whose
genesis has no document stays a candidate for life.

What this draft does: genesis accepts validated document bytes, so
quf.7 can declare hosts at genesis with no change to the wallet
format; identities made before that are candidates and the page says
so. This agrees with the release policy's rule that a build short of
the gates must not create an identity that will be kept.

The parent should decide: (a) confirm that reading, recommended; or
(b) take a policy amendment for a first declaration to the human. One
consequence to weigh under (a): running "Finish setup" on a real
wallet made by `42d8fd7` before quf.7 lands fixes that key's genesis
without a document.

### Upstream notes (protocol unchanged; nothing here blocks the build)

- **U1.** `identikey_auth::cbor` is private and `native_state` has no
  public encoder or signing-payload function. The desktop carries a
  subset codec, guarded as in section 4.
- **U2.** `NativeState` exposes no view of the authority record's
  operational keys or `control.next`. The desktop decodes the stored
  bytes named by `summary().authority`. quf.6 will need the same
  lookup; one public accessor in the protocol would stop each node
  writing its own.
- **U3.** `NativeState` cannot be serialized. Persistence is replay.
- **U4.** `identikey_wallet::write_secret_file` replaces its target
  and uses a fixed temp name. It is unsafe for creation under
  concurrency.
- **U5.** `TpmSigner::load_or_create` cannot load without creating.

### How two parent instructions were read

- "Restore over a machine that should match the world fails closed":
  restore never overwrites a wallet and never makes a head current.
  The first act after any restore needs a `FreshHead`.
- "No database split": one history file on the desktop, no second
  local store, and quf.6 is told to keep native authority in the OP's
  existing database in the same record form. If the parent meant
  something else, section 8 and 9.3 are where it changes.

## 15. Not in this node

Control rotation, ML-DSA-87 control, version handoff, originating
`next`, more than one device, host configuration, any network client,
the OP store, browser approval, passkeys, deleting retired device
keys, changing the wallet passphrase.
