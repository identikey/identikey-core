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

   **Amendment, accepted by the conductor on 2026-12-10 (review of
   `69e57eb`).** Rows, not files. The design's 4.1 and 4.3 are read with
   "row in the one database" for "file under the data directory". The
   host document's backup and restore section says so. After review
   item B1 the marker is `native_history_served (xid, base)` from
   migration `0020_native_history_served.sql`: one row for each base an
   identity's document was proved to name. `native_history_declared`
   from 0019 stays in the schema, is no longer read or written, and its
   rows (made before B1, with no base) serve nothing. No deployment
   held such rows.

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

   **For the owner (2026-12-10).** The conductor asked for `conflict`
   or `retained` if either states the truth. Neither does. `conflict`
   says the host stored the record as evidence of a rival; `retained`
   says it stored the record as evidence beside its chain. Here the
   seed stores nothing: the host already has these exact bytes. A
   wallet that read `conflict` or `retained` would add a rival to its
   evidence that does not exist. So `duplicate` is kept, the host does
   not start serving, and no outcome was added to the table
   (`duplicate` is already in it for POST). What the wallet should do
   next is the open part: its own chain is evidence on this host, so
   the host's chain, if it has one, is a rival the wallet learns of
   only by reading. Does the owner want this case to stay `duplicate`?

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

    **Measured 2026-12-10.** Release build, development Mac, machine heavily
    loaded (load average over 100), chains of 1,000 records. Ed25519:
    verify in memory 472 ms, replay from the store under the lock
    473 ms, one more record 497 ms (about 0.5 ms a record). Ed25519
    with ML-DSA-87: 4,584 ms, 5,779 ms, 7,702 ms (about 5.8 ms a
    record). So 250 ms is near 530 Ed25519 records or 43 hybrid
    records, and 32 records is about 185 ms of hybrid replay. The
    design's two numbers are kept and agree with each other. Open for
    the designer: one write to a 1,000-record hybrid identity takes
    most of the 10 s queue wait on a loaded machine. The figures come
    from `replay_figures` in `native_authority.rs`; they are not
    asserted by any test.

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

    **Closed 2026-12-10.** The test now builds the whole provider
    router, signs in through `/native-approval/complete`, and asks
    `/account` with the session cookie. It checks the policy header
    and that no byte of the hostile entry is in the page. No quf.8
    file was edited.

14. **The vectors' issuer-sync rows stand in for a live ticket.** Rules
    about the ticket, the transcript and the signature need a ticket
    the provider issued, which cannot be a fixed vector. The rows cover
    the rules decided from the chain; the others are host tests
    (`every_refused_sync_is_one_answer`). The design asked for bodies
    "built on a transcript from the browser approval vectors"; the
    rows build a transcript of the same form with fixed values instead.

    **Closed as far as a fixed file can (2026-12-10).** A transcript
    from the approval vectors cannot be accepted by a sync: its ticket
    was never issued by the host under test and its state does not fit
    these chains. So: (a) the vector check now verifies every sync
    row's signature with the real `verify_approval` and only stands in
    for the ticket's state; (b) the row
    `browser-approval-vector-first-party-ed25519` carries a transcript
    and signature taken byte for byte from the approval vectors and
    must be `not-synced`; (c) the row `signature-by-another-key` was
    added; (d) the rules that need an issued ticket (expired, never
    attached, approved, finished, key window, used once) are host
    tests against real tickets
    (`the_remaining_sync_rules_each_leave_the_store_alone`,
    `every_refused_sync_is_one_answer`).

15. **The vectors' bundles do not reuse records from
    `native-identity-v2.json`.** The design says "where one fits". None
    carries a document that names these hosts, so all records are made
    from the seeds in the file.

16. **`reader` vectors are unverified.** They were written from the
    rules of the standard's section 9. Stage 2 must reproduce them, and
    a case that the desktop reader disagrees with is a question for the
    designer, not a reader bug by default.

## After the review of 69e57eb (2026-12-10)

17. **Issuer-sync stores in one transaction.** Review item B5 allowed
    per-record commits if one transaction did not fit. It fits:
    `ingest_chain_run` takes the XID's lock once, checks every missing
    record against the state the one before it leaves, and commits all
    or none. A record whose result is not `accepted`, and any database
    error, rolls the run back. No fallback was needed.

18. **A pinned identity is never synced.** With a pin installed the
    host's view of the identity is not the plain chain, so step 6
    answers `not-synced` whatever the body holds. The design does not
    name the case. This is the reading that changes nothing in the
    store.

19. **The limits setting.** The design says the production limits are
    settable and does not name the setting. Built as
    `IDENTIKEY_NATIVE_HISTORY_LIMITS`, `name=value` pairs separated by
    commas; names are in the host document. An unknown name or a bad
    value stops the boot. The document size (8,192 bytes) is a wire
    constant and has no name.

20. **A seed is paced like a POST, but only when it would store
    something.** A seed that finds every record already held is not
    refused for pace and does not move the clock, so repeating a seed
    is always safe. Records of one seed are not paced against each
    other.

21. **A seed's rival at a handoff is evidence and is charged as
    evidence.** A seed record at head + 1 on a host that holds a
    different chain, or at a sequence the host's chain already fills
    with other bytes, is counted against the 64 held, the per-identity
    rate and the host rate before the store is asked. The refusals are
    `refused:evidence-full`, `refused:rate` and `refused:busy`, as for
    POST.

22. **Host tests the review listed that were not added.** Each needs
    an instrument this lane does not have or belongs to a later stage:
    - a statement-log comparison of a 1-record and a 500-record
      request for a XID that is not served (the closed-pool test shows
      no statement runs; the log comparison would show the same thing
      a second way);
    - a trace that issuer-sync asks nothing about authority before
      step 7 (the order is in the code and the refusal tests show the
      store unchanged; no query tracer exists);
    - counters of signature checks per request;
    - real saturation of the queues and fairness of a heavy ingest
      beside light ones (the caps are unit-tested as numbers; no load
      harness exists);
    - an upgrade of a populated database through 0019 and 0020 (both
      are additive; no populated fixture exists);
    - the spacing asserted against measured replay time;
    - the provider journey as a fourth process over HTTP (stage 2,
      with the desktop client).
    Also not changed: one genesis record POSTed for a served identity
    is verified before the verification workers are reached (the
    review's optional remark). It is bounded by the writes in flight.
    The host document says so.
