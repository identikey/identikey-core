# Implementation mapping: add-native-wallet-history

> **ADVISE:** send-back
> **READER:** gpt-6-astra, independent implementation review sub-agent
> **DESKTOP:** `b8f66f787b9b63ebefd8ba9b7d2dcb940880522e` (parent `3439e6958810e0a21bb1010e163d4fe6f7dae894`)
> **CORE:** `a15dd23600411c38464d2b3b25ed8d130c4fb0a9`

Reviewed the accepted contract, parent F2-a amendment, spec delta, tasks, desktop implementation and test bodies. The r2 note is contract acceptance only. The reported 11 passing tests were not rerun: the findings below are missing cases and direct code-path discrepancies, not a dispute of that reported result. References below are desktop paths unless marked core. No code, task checkbox, bead, commit, or other file was changed by this review.

## Required corrections

### 1. Production replacement reuses the old key

`src-tauri/src/native_history.rs:1136` increments the slot and calls the enrolled backend once, but `src-tauri/src/identity.rs:167` names that argument `_slot` and discards it. `signer_for` uses the same fixed key label/TPM handle, and `keychain_signer` reads the same service/account and returns the existing seed (`identity.rs:108`, `identity.rs:173`). With an existing usable key, production replacement therefore signs another record containing the old operational key. There is no same-key rejection in `replace_device`.

The positive replacement test at `native_history.rs:1537` passes because `Soft::open` derives its key from the slot (`:1252`). That behavior is absent from `Platform`. Moreover, normal device signing reads only backend/fingerprint from the new enrollment shape and opens the fixed label (`identity.rs:97`, `:150`); it does not reopen the promoted slot.

**Missing mapping:** required behavior 1's new operational key, pinned once and promoted for subsequent use. Implement actual slot-specific backend creation and reopening, preserving the current key until history is durable. Test through the production adapter's naming/selection logic using an injectable backend store: distinct old/new keys, current-slot reopening after promotion, no fallback when the enrolled backend fails, and both recovery cuts. The existing fake-only proof of a changed key is insufficient.

### 2. Document signing and standalone freshness writes escape the transaction lock

`replace_device` takes `lock_dir` at `native_history.rs:1124`, but `commit_document` at `:1050` and public `check_freshness` at `:952` take no lock. Their callers in the tests also take none. This violates core `design.md`'s single-use, lock-scoped freshness contract and the draft's exclusive transaction requirement.

Two document writers, or a document writer racing replacement, can read freshness for the same head and both sign successors. `store_history`'s prefix check (`:677`) is a read followed by a rename, not a compare-and-swap: both writers can pass it before either rename. Atomic individual files do not serialize this transaction. A standalone freshness extension can likewise race a replacement that holds the advisory lock.

**Missing mapping:** freshness remains valid for the accepted head through signing and durable commit. Give public transaction entry points a lock and use an internal helper for freshness while already locked. Add a controlled concurrent document/replacement test showing that a competing writer cannot sign against the same old head or overwrite the winning extension. The creator SIGKILL test does not exercise these paths.

### 3. FreshChain document validation is conditional on the wrong comparison

At `native_history.rs:965`, the trial document takes any supplied `FreshChain.document` in preference to the held bytes. At `:986`, projection runs only when the new record's document digest differs from the hash of the **held** document. For a valid extension retaining D0's digest, an adapter can supply unrelated D1 bytes: projection is skipped, replay validates only record bytes, and `:994` persists the extension with D1. The function then returns `FreshHead`; the next adapter receives a document the accepted head never committed to. This breaks the current-declared-set requirement without requiring a live network implementation.

For a changed digest with no supplied document, the same early fallback also makes `document-missing` unreachable when a held document exists: old bytes are projected against the new digest instead. This fails closed, but does not implement the specified missing-document result.

**Missing mapping:** a persisted freshness extension always retains or validates the document committed by its head. Ignore reply document bytes when the committed digest is unchanged; require supplied bytes and project them when it changes. Validate held/restored document bindings before handing them to the port. Add tests for an unchanged-digest extension with unrelated supplied bytes, a changed-digest extension without bytes, and invalid/wrong-XID document bytes, asserting the specified result and unchanged disk on rejection. The positive D1-to-D2 test at `:1466` does not cover these cases.

### 4. Restore's XID comparison is not bound to the signed records

`decode_history` accepts the outer bundle `xid` at `native_history.rs:548`. `replay` (`:643`) feeds the signed chain to `NativeState` and checks its head digest, but never compares the records' XID to that outer field. `restore_into` (`:1213`) compares the wallet-derived XID only to the outer field. Consequently, a valid chain for identity B with its outer `xid` replaced by identity A's XID passes restore with wallet A and writes both files. No signature needs changing because the outer field is not signed. Document projection is also absent from this restore validation.

The wrong-XID test at `:1577` supplies an unmodified bundle from another wallet, so it catches only the straightforward outer-field mismatch.

**Missing mapping:** required behavior 6's wrong-XID restore refusal before durable wallet/history writes. Bind the bundle XID to the verified chain's XID, and validate any attached document against that chain/head. Add the relabeled-valid-chain case and check that neither wallet nor history is created. Preserve valid document-less legacy candidates as required by the parent amendment.

## Mapping of the requested evidence

| Required behavior | Implementation and existing test evidence | Assessment |
| --- | --- | --- |
| 1. Replacement, explicit passphrase, freshness, preserved control/next, pending promotion/recovery, enrolled backend only | `replace_device` :1117; `sign_unsigned` :344 and `wallet::sign_record_once` :131; `recover_pending` :1095. Tests `replacement_is_accepted_and_keeps_control_and_next` :1537 and `replacement_crash_keeps_state_and_key_consistent` :1619. | The function signs after freshness, carries `next`, replays before atomic history storage, then promotes; recovery branches are exercised. Production new-key mapping fails finding 1. Lock protection is undermined by finding 2's other public writers. |
| 2. Real XID document at genesis | `begin_genesis` :888 projects bytes before signing and admission. `xid_envelope` :1228 constructs a real `bc_xid::XIDDocument` and `bc_envelope::Envelope`. Positive test :1466 and crash-finish test :1390 replay the resulting chain. | Positive path mapped. `create_genesis(Some(...))` also has a projection/admission gate at :858; positive tests use the two-stage creation path. |
| 3. FreshChain document change persisted with extension | `check_freshness` :952; positive test :1466 constructs a signed third record and checks persisted document, chain length and replay. | Positive transition mapped; validation boundaries fail finding 3. |
| 4. N=2 withholding: unavailable, no signature or file change | `Withhold` :1307 returns `Unavailable`; `withholding_signs_nothing_and_writes_nothing` :1515 checks the signature counter and history/device snapshots for replacement, then no signature/history mutation for document commit. | Controlled unavailable-port behavior mapped. This fake does not implement N=2 host counting; that is explicitly quf.7, not evidence of live quorum behavior. |
| 5. Controlled replacement accepted by NativeState | Test :1537 replays both records, checks changed operational bytes and unchanged genesis/`next`; `replay` requires every chain record to return `accepted`. | Controlled proof mapped, subject to production adapter gap in finding 1. |
| 6. Export/restore wrong passphrase, wrong XID, stale/shorter chain | `export_bytes` :1195, `restore_into` :1206; test :1577 rejects a wrong passphrase and ordinary cross-wallet bundle, then restores, advances, and refuses a shorter freshness chain with history unchanged. | Those examples are mapped; wrong-XID binding remains incomplete under finding 4. A shorter backup into an empty directory is a permitted lower bound, not itself a forbidden restore. |
| 7. Wallet SIGKILL and replacement crash cuts | Test :1390 starts two child processes, kills the first after wallet link, checks one wallet, second-passphrase refusal, absent history and `needs-genesis`, then finishes with a real projected document. Test :1619 panics after pending and after history storage, then invokes status/recovery and checks the respective discard/promotion outcomes. | Requested crash paths mapped. Production slot handling still needs the same recovery proof once finding 1 is fixed. |
| 8. Compressed P-256 injection and no substitution | `key_of` :393 rejects noncompressed P-256 and probes through NativeState; `choose_device` :405 pins successful hardware bytes. Test :1653 checks byte equality and zero keychain opens on success; the uncompressed fake selects Ed25519 fallback. | Requested injected selection proof mapped. It does not repair or test production replacement slot handling. |

## Parent amendment and scope

The parent decision is implemented in the ordinary creation path: `wallet_create` (`wallet.rs:222`) passes `None`; `create_genesis` (`native_history.rs:850`) writes the wallet but no history. Test :1455 verifies `needs-genesis`. `begin_genesis` takes real document bytes, and existing histories are refused rather than rewritten. The explicit document-less fixture at :1687 confirms no successor signature, unchanged history/XID and candidate status. This review does not reopen F2-a or propose a freshness bypass.

SHA-256 uses locked `sha2 0.10.9`. Positive record tests replay the desktop's local canonical CBOR through `NativeState`; no demonstrated byte divergence warrants a protocol edit. Live network ports, passkeys and quf.7 implementation remain out of scope.

**Disposition:** send-back for production key-slot replacement, transaction locking, FreshChain document binding, and restore chain/XID binding. Retain the existing positive/crash evidence and add the missing regression cases above before implementation acceptance.
