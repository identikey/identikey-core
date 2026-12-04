# Implementation mapping recheck: identikey-core-quf.5

> **ADVISE:** accept
> **READER:** gpt-6-astra, independent implementation review sub-agent
> **DESKTOP:** `f03c11b6efcb756dd8a924ec858b0f9bfd8c1f80`
> **CORE:** `2b52f4f9bfbab5a6aff6cb79c80e641af3242f3a`

The revised restore fixture resolves the sole r2 blocker. The four production fixes remain mapped: the complete desktop diff from `33bdfe4e4d651c43ee3ae6402eb8d59df5359125` changes only this test. Product `bind_bundle` and the other mapped production code are unchanged.

All code references below are in desktop `src-tauri/src/native_history.rs`.

- Lines 1938–1942 create wallet A and derive `xid_a` from its decrypted public key.
- Lines 1944–1957 independently create wallet B and construct a valid document-less genesis chain B: its record derives its XID from B's control public key (`record_bytes`, lines 325–326), is signed with wallet B, and retains the matching record hash as its head. Both the document commitment and attached document are absent.
- Lines 1959–1961 assert that B's XID differs from A's, clone B's bundle, and change only its outer XID to `xid_a`. B's signed record, signature, head and absent document remain intact.
- Lines 1962–1965 restore that relabeled B bundle with wallet A, assert rejection, and assert that neither the destination wallet nor history file exists.
- Lines 1966–1970 retain the successful matching restore: original document-less B bytes plus wallet B restore successfully, report `candidate`, and reload with B's XID.

This fixture distinguishes the binding fix. Replay (lines 690–712) validates signed records and the head hash without comparing the outer bundle XID. The old wallet-versus-outer-field comparison (lines 1281–1283) would accept this pair because both operands are A's wallet-derived XID. With `bind_bundle` absent, the unchanged valid chain B would pass replay and the fresh destination would reach both writes; the rejection assertion would fail. With binding present, decoding invokes `bind_bundle` (lines 597–598), whose signed-record XID comparison (lines 613–615) rejects B's record under A's outer label before either write. There is no attached document that could independently mask removal of that comparison.

Validation: inspected the commit diff and relevant fixture, replay, binding and restore paths. The author's reported focused `--offline --locked` test result (1 passed) is consistent with the code and is not disputed; no test rerun or mutation experiment was performed.

**Disposition:** pass. This review writes only this file. `tasks.md` remains unchecked and untouched. No product code, commit, push, fold or bead closure was performed.
