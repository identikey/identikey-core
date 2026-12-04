# Design: native wallet history

The architecture is `groups/identikey-core-quf.5/design-draft.md` (Fable, FACT14 folded in). This file is the contract the implementation follows. It does not reopen pre-rotation enablement.

## Locks

**Decided.** Validity, freshness, and readiness are three states. `NativeState` acceptance is validity only. An unpublished local genesis is a candidate and is not login-ready. A publication receipt is shown to the person and is never an input.

**Decided.** `FreshnessPort` reads the host set only from the document the held head commits to, enforces the accepted K=2 policy, and returns full record bytes. The wallet replays those bytes. There is no bare digest and no freshness flag. Freshness is a private value used once inside the lock and is not stored.

**Decided.** Consequential actions (device replacement, treating the history as current, the first act after restore) require that value. Creating a candidate, exporting bytes, and restoring into an empty directory do not. Restore never overwrites an existing wallet and never makes a head current.

**Decided.** The wallet never constructs `next`. A found `next` is copied unchanged. Rotate, add ML-DSA-87, and handoff are refusals.

**Decided.** One history file, `identikey-native-history/1`, holds the exact records, signatures, and head. No second local store and no database in this node. quf.6 stores those same record bytes in the OP's existing database.

**Decided (F1-A).** No creation journal. A crash between the wallet file and the history file leaves `needs-genesis`, finished by an explicit passphrase command. Genesis is deterministic. Layout B (a journal promoted without a passphrase) is not built. The parent can still reverse this before implementation lands.

**Decided (F2-a, amended by the parent before any durable genesis of this format is relied on).** A history that already commits no document declares no hosts. `FreshnessPort` then returns `NoDeclaredHosts`, and release policy D5 gives that identity no later way to add hosts. It stays a candidate, and this node does not rewrite it or change its XID. Ordinary wallet creation does not write that history. With no resolver document, creation stops at `needs-genesis` (wallet and device only). `create_genesis` and `begin_genesis` take document bytes and commit them on the first record only when `document_projection` accepts them for that XID. That is the quf.7 invocation path. It is not a freshness exception: every later record, including `commit_document` and device replacement, still requires a freshness read of the declared set on the accepted head. An explicit document-less fixture may exist only as a negative test.

**Decided (r1).** Device replacement keeps `document` unchanged. A resolver-set change is `commit_document` in this crate, called by quf.7, not a quf.5 page. It requires a freshness read of the head's current declared set, one explicit unlock, unchanged `control` and `next`, and one new operational list copied as it stands. The new record and the new document bytes become durable together. That call does not treat the new head as fresh. The next read does, and only after `document_projection` succeeds.

**Decided (r1).** `FreshChain` carries full records plus document bytes when the new head's digest differs from the held document. The wallet persists those bytes with the extension or persists neither. It then may issue `FreshHead`. Missing bytes leave the disk unchanged and return `document-missing`. A bare digest still cannot arrive. N=2 withholding is an unavailable read: no signature.

**Decided.** Controlled adapters prove only fail-closed behavior and these transitions in-process. Live network claims are quf.7 evidence.

## Spike

`native-wallet-history-commit` runs before the rest of the persistence design is treated as settled. It must kill or drop a stand-in between the wallet write and the history write, and it must run two creators at once. Restart shows one identity and a verifier-accepted head, or `needs-genesis` without a second identity. A test that only renames files in the same process is not this spike.

## Upstream, not this commit

U1–U5 in the draft. The desktop carries a small canonical codec guarded by a trial `observe` before any write. No protocol change in this node.
