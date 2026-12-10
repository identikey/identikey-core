# quf.7 stage 1: questions met while building

Each is a place where the accepted design (r5) was ambiguous or could
not be built as written. In each the builder took the reading that
reveals less, or the one that changes least, and went on. None is
settled by this file. The owner or the designer decides.

## Storage

1. **Migration number.** The design names
   `0016_native_history_documents.sql`. 0016 to 0018 were taken by
   quf.8. Built as `0019_native_history_documents.sql`. Additive.

2. **Documents and the marker are rows, not files.** Design 4.1 and 4.3
   specify files under `$IDENTIKEY_DATA_DIR/native-documents/` because
   the table was then outside the packet. The owner's decision put the
   migration in scope, so documents (`native_history_documents`) and
   the marker (`native_history_declared`) are rows, with triggers that
   refuse update and delete. Effects: the alone mode needs no data
   directory; backup is the one database; the design's two partial
   restores (database without directory, directory without database)
   cannot happen. Is the row form accepted, or does the designer want
   the files as well?

3. **The served check is a set in memory, loaded at boot.** Design 3.2
   allows GET and POST "no directory read beyond the marker" for a XID
   that is not served. With the marker in the database a per-request
   lookup would be a statement whose presence depends on nothing, but a
   test pins that a not-served request runs no statement at all. Cost:
   a second process on the same database does not see a newly seeded
   XID until it restarts (it answers 404). The setup document says to
   run one process. Is one process for one database an accepted limit?

## Answers

4. **Issuer-sync for a new XID when the host is at its new-identity
   rate or its 10,000 cap.** The design gives issuer-sync only
   `synced`, `not-synced`, 413, 429 `refused:rate` (source) and 503
   `refused:busy` (host). `refused:host-full` is not in its list. Built
   as `not-synced`. That hides the cap and also tells a legitimate
   wallet nothing about why.

5. **Issuer-sync while another request for the same XID is in flight.**
   `refused:xid-busy` would show that the provider holds or is being
   given that XID. Built as `not-synced`. The wallet cannot tell it
   from a refusal and has spent the ticket's one sync only if the
   proof had passed; a retry needs a new approval.

6. **Issuer-sync body that does not parse, or a missing or malformed
   bearer value.** Built as 409 `not-synced` and not 400, so the route
   has two answers as the design says. The standard states this.

7. **A seed whose record the host already holds as evidence.** The
   design's table gives `conflict` or `retained` for a seed "that a
   held record stopped". When the seed's own record at a sequence is
   byte-equal to a record the host holds outside its chain, the
   verifier's answer is `duplicate`. Returning `seeded` there was a bug
   found by test (the marker was written for a chain the host does not
   hold). Built: outcome `duplicate`, status 200, the host does not
   start to serve. The standard states this in 4.5. Is `duplicate` the
   wanted word, or should it be `conflict`?

8. **400 or 422 at the parse stage.** The design says a body that is
   not canonical CBOR is 400, and `rejected:malformed` from the parse
   stage is 422. Built: 400 with an empty body for bytes that are not
   canonical CBOR, for a body whose map shape is wrong, and for a
   record whose `xid` is not the path XID; 422 `rejected:malformed` for
   a well-formed body whose record or signature list the verifier's own
   parser would refuse (unknown `alg`, signature length).

9. **Seed refusals before the proof are all `refused:not-declared`.**
   A wrong `head`, a gap, a non-empty `other`, a document the head does
   not commit to, and a document that does not name the host are one
   answer. The design lists them as the conditions of that one answer;
   noted because a client author may expect `rejected:malformed` for
   the first three.

## Limits

10. **What "heavy" is measured on.** Design section 5 defines a heavy
    XID by replay time. Built: the time of the last trial replay when
    one has run in this process, and otherwise a stored record count
    over 32. The spacing between two writes for one XID is 250 ms or 20
    times the duration of the last store call. The release figures the
    design asks for (Ed25519 and ML-DSA-87 chains) were not measured,
    so 250 ms and 32 are the design's numbers, untested against real
    replay cost.

11. **Built-in TLS is HTTP/1.1 only.** HTTP/2 would add the `h2` crate
    to the lock file. The design does not ask for it.

## Process

12. **`packet.json` says not to push; the conductor said to push.**
    Pushed, on `main`, by explicit path.

13. **The account page test does not go through the `/account` route.**
    It brings a hostile head in through real issuer-sync and approval
    and then reads `native_account_html`, the function the route
    serves. The route's session cookie and policy header are covered by
    quf.8's tests. If the owner wants the route itself in this test, it
    needs a helper from quf.8's HTTP tests that this lane may not edit.

14. **The vectors' issuer-sync rows stand in for a live ticket.** Rules
    about the ticket, the transcript and the signature need a ticket
    the provider issued, which cannot be a fixed vector. The rows cover
    the rules decided from the chain; the others are host tests
    (`every_refused_sync_is_one_answer`). The design asked for bodies
    "built on a transcript from the browser approval vectors"; the
    rows build a transcript of the same form with fixed values instead.

15. **The vectors' bundles do not reuse records from
    `native-identity-v2.json`.** The design says "where one fits". None
    carries a document that names these hosts, so all records are made
    from the seeds in the file.

16. **`reader` vectors are unverified.** They were written from the
    rules of the standard's section 9. Stage 2 must reproduce them, and
    a case that the desktop reader disagrees with is a question for the
    designer, not a reader bug by default.
