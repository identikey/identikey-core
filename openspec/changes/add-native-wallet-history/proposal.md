# add-native-wallet-history

**Status: ACTIVE BUILD**

## Why

The desktop wallet holds an Ed25519 control seed and a separate device key, and neither is a native identity history. quf.4 shipped the shared verifier. This change is the wallet that writes records that verifier accepts, stores them crash-safely, and refuses to treat a local file as login-ready.

## What changes

- One control signature per explicit passphrase entry. The unlocked session does not sign.
- A genesis and later operational-key records, replayed with `identikey_auth::native_state`.
- One device key, chosen once: a 33-byte compressed hardware P-256 point, or an Ed25519 keychain key if hardware cannot produce that point.
- One public history file, which is also the export bundle and the payload of the publication and freshness ports.
- Those ports fail closed. A controlled adapter is not a network proof.

## Impact

- Desktop paths named by `groups/identikey-core-quf.5/packet.json`.
- No protocol edit, no identikey-core store, no browser login.
- quf.6 ingests the history `chain` as exact record bytes. quf.7 implements the two ports and may pass document bytes at genesis. Neither invents a second wallet format.

## Out of scope

Originating `control.next`, control rotation, ML-DSA-87 control, version handoff, live multi-host transport, passkeys, a full key-management UI.
