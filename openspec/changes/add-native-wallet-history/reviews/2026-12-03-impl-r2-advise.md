# Implementation mapping recheck: identikey-core-quf.5

> **ADVISE:** send-back
> **READER:** gpt-6-astra, independent implementation review sub-agent
> **DESKTOP:** `33bdfe4e4d651c43ee3ae6402eb8d59df5359125`
> **CORE:** `2b52f4f9bfbab5a6aff6cb79c80e641af3242f3a`

The four production corrections are present. Acceptance remains blocked by the restore regression fixture: it still passes under the former wallet-to-outer-XID check and does not establish the requested signed-chain binding regression. This is a test-evidence send-back, not a finding that the new binding code is ineffective.

Reviewed the previous send-back, current contract/spec delta, implementation and test bodies. The reported `cargo test --offline --locked --lib native_history` result (15 passed) was not rerun or disputed. Passing the existing fixture cannot resolve the gap below. All code references below are relative to `identikey-desktop`.

## Required correction: make the restore fixture exercise the former vulnerability

`restore_rejects_a_relabeled_chain_and_keeps_a_documentless_candidate` (`src-tauri/src/native_history.rs:1937`) reads wallet A and its valid chain A, changes the outer bundle XID to `[9; 32]`, then supplies wallet A (`:1943–1951`). The wallet-derived XID therefore differs from the outer field. Even with `bind_bundle` removed, the existing comparison in `restore_into` (`:1282`) rejects this fixture before either file is written. The test would also pass before this follow-up.

Use two distinct identities: wallet A and a valid signed chain B. Set only B's outer bundle XID to A's wallet-derived XID, then restore with wallet A. Assert rejection and absence of both wallet and history files. Use a document-less valid B candidate for this regression, or otherwise ensure attached-document validation cannot independently mask removal of the signed-record XID comparison. The current successful document-less restore case should remain. No product change is requested for this finding.

## Mapping of the four former blockers

1. **Production replacement slots — mapped.** `identity.rs:81` preserves the original slot-zero names and suffixes later names. `open_named` (`:117`) feeds those names to `NamedKeyStore`; `Platform::open` (`:221`) uses it with `OsKeys`. The OS branches consume the name/account, including the Linux slot-derived handle (`:156–180`, `:227`). Enrollment parsing retains the current slot (`:148`) and normal signing reopens it (`:207`). `replace_device` opens only the enrolled backend at the next slot (`native_history.rs:1200`) and rejects unchanged bytes before writing pending state (`:1206`). `production_slot_names_pin_a_new_key_and_reopen_it` (`:1832`) goes through `MemBack` → production `open_named`, proves old/new key separation, reopens the promoted slot and slot zero, exercises both recovery cuts on that same store, and checks device/history bytes after enrolled-backend failure. Recovery discards pending enrollment metadata; it does not delete the underlying named key.

2. **Transaction locks — mapped.** Public `check_freshness` acquires `lock_dir` before calling the private helper (`:999`). `commit_document` retains its guard through freshness, signing, replay and storage (`:1119–1154`). `replace_device` holds its own guard and calls `check_freshness_in` (`:1188–1190`). `lock_dir` combines an in-process mutex with Unix file locking (`:215–258`). `a_second_writer_cannot_sign_the_same_head` (`:1980`) blocks a document transaction inside its freshness port, observes `busy` from competing replacement, checks no signature and unchanged history, then releases the writer and verifies its document successor and unchanged current device slot. It does not byte-compare the device file in the race; the competing call returns at lock acquisition, before recovery or any device mutation.

3. **FreshChain document handling — mapped.** Held history is decoded/bound on load, and its document is explicitly projected before the port call (`:1011–1020`). The helper compares committed record digests, keeps held bytes when unchanged, requires supplied bytes when changed, projects them, replays, then stores (`:1037–1058`). `freshness_keeps_the_committed_document_and_refuses_a_missing_one` (`:1890`) proves unrelated reply bytes are ignored for an unchanged digest, changed-digest/no-bytes returns `document-missing` without changing history, and a supplied wrong-XID document is rejected without changing history. The latter fixture also has a digest mismatch, so it demonstrates rejection rather than isolating the XID check alone.

4. **Restore signed-chain binding — code mapped; regression evidence incomplete.** `decode_history` replays then calls `bind_bundle` (`:597–598`). That function compares every record in `chain` and `other` to the bundle XID and projects any attached document against the head commitment (`:609–621`). `restore_into` completes decoding and wallet comparison before writing (`:1280–1286`). The successful document-less candidate restore is covered at `:1953–1972`. The relabeled-chain rejection fixture needs the correction above to distinguish the fix from the old vulnerable implementation.

**Disposition:** send-back for the focused restore regression correction. Leave the implementation-mapping checkbox unchecked. This review changes only this file; no product code, protocol, task checkbox, bead, commit, push, fold, live network or passkey work was performed.
