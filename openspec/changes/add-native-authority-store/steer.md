# Steer — native authority store

2026-12-03. Initial architecture author (Fable 5.2). One fork settled
in drafting. It is a preparation choice, not an acceptance verdict.

## DECISION 1: the store decodes the head's operational entries

**Fork.** `authority_for_update` must return the head's operational
entries. `NativeState` at protocol `1da223a` exposes none: `Summary`
holds digests only and the parsed record is private. This node cannot
edit the protocol.

**Options.**

- A. The store decodes the `operational` array from the accepted head
  record's stored bytes, in one private function.
- B. Wait for a protocol accessor before quf.6 can be built.
- C. Materialize the entries into a table at ingest.

**Chosen: A.** The bytes passed the verifier before they were stored,
so they are canonical and well shaped. The decoder reads the format of
`add-native-identity-authority` section 5 and defines none. It fails
closed as `Corrupt` on anything it cannot read. B blocks the campaign
on a change of a few lines elsewhere. C needs the same decoder and adds
rows that must be deleted on every head change.

**Cost.** One reader of record internals outside the verifier. If the
record shape changes in a later version, this function has to follow.

**Reversal.** Cheap. When the protocol returns the head's operational
entries, delete the function and call that. Follow-up for the protocol
repo, not blocking.

**Reviewer attention.** That the decoder cannot return an empty or
partial list for bytes it fails to read, and that `permits` compares
`alg` and key bytes exactly.

## Not settled

See `design.md` section 14: a native identity with an `accounts` row,
and replay cost. Astra r1 required every rival with signatures and an
enrollment check on `accounts.xid` update; both are in the contract.
The account-row question is the one a downstream
node is most likely to push on.
