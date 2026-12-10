# Design: native history resolution

The design is `groups/identikey-core-quf.7/design-draft.md` (r5). This
file does not restate it. It records where the build differs from the
letter of that draft, and why. Open questions met during the build are
in `groups/identikey-core-quf.7/build-questions.md`.

## Differences from the draft

**Migration number.** The draft names
`0016_native_history_documents.sql`. Numbers 0016 to 0018 were taken by
quf.8 after the draft was written. The file is
`0019_native_history_documents.sql`. It adds two tables and changes no
existing one.

**Documents and the marker are rows, not files (draft 4.1, 4.3, F4).**
The draft stored document bytes as files only because the table was
outside its packet, and said the table "stays blocked until the parent
widens the write-set". The parent has widened it. So:

- `native_history_documents (xid, digest, bytes)` holds document bytes.
  A row is written only for bytes a stored chain record commits to and
  that pass `document_projection`, as 4.1 requires.
- `native_history_served (xid, base)` is the marker of 4.3. A row is
  made for the base the identity's document was proved to name, and is
  never removed. Both tables are made by
  `0019_native_history_documents.sql`. (An unreleased `0020` and a
  marker table without a base existed during review. They were folded
  away before anything was deployed.)

The alone mode therefore reads no data directory at all. A database
backup carries the documents and the markers with the records, so the
two half-restored states of 4.3 cannot arise.

**The served check makes no statement (draft section 5, stage 2).** The
draft allows "one lookup in a set loaded from the directory at boot and
updated when a marker is made". The host loads the markers for its own base into
memory at boot and adds to the set when it writes a marker row. A host
started with another base loads none of them. For a XID it
does not serve, GET and POST touch no table. The test runs them against
a closed pool. A second process over the same database would not see a
marker made by the first until it restarts, and answers 404 until then.
The setup page says to run one process.

**Issuer-sync's ticket proof is passed in (draft 4.6, D7).** Steps 2 to
4 are `native_approval::sync_proof`, exported by the quf.8 lane in
`9defa49`. The handler takes the proof as a function (`TicketProof`), so
the alone mode, which mounts no approval route (the tables exist, since
the migrations are one set), passes none and answers
404 there. On the OP `main.rs` passes `approval_proof` only when the
approval flag is also set.

**A new-XID refusal in issuer-sync is `not-synced`.** The draft lists
429 and 503 as load refusals that "depend on the source and on the host,
never on the XID". The new-XID allowance and the host-full cap apply only
when the provider held nothing, so naming them would say so. They are
answered `not-synced`.
