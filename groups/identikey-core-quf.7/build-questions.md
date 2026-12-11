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
   item B1 the marker is `native_history_served (xid, base)`: one row
   for each base an identity's document was proved to name. After the
   recheck it is made by `0019_native_history_documents.sql` itself:
   the unreleased `0020` and the dead `native_history_declared` table
   and trigger were folded away. Nothing was deployed, and the
   installed local OP's database stops at migration 18 (read from its
   migration table, nothing written).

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

   **Amendment to the contract, accepted by the conductor on
   2026-12-10.** PUT's set of 200 outcomes grew by one: the design
   gave `seeded`, `conflict` and `retained`; `duplicate` is added for
   this case. (An earlier note here said "no outcome was added". That
   was wrong: the word existed for POST, and PUT did not have it.)
   Neither `conflict` nor `retained` is true here, because the seed
   stores nothing: the host already has these exact bytes, and a
   wallet told otherwise would record a write that did not happen. The
   host does not start serving. The answer is given only after the
   caller proved a signed chain that names this host, so it is no
   membership answer for a stranger.

   What the publisher does (standard 4.5 and 8.1): `duplicate` to a
   seed is like every answer other than `seeded`. The host is
   `failed:duplicate` in this run, nothing more is sent to it, and the
   seed is not sent again in this run. It means the host holds another
   chain for the XID with the publisher's record beside it as evidence,
   and does not serve the XID. The identity is not published while a
   declared host is in that state. The desktop lane owes a test of that
   handling; this lane cannot add it there.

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

18. **Pins and issuer-sync (corrected after the recheck).** The
    earlier text here said a pinned identity is never synced. That was
    wrong as a rule. Design 4.6 step 7 refuses only "a pin that the
    sent chain does not satisfy", and the host does the same:
    - an identity whose stored prefix is `active` under a pin, sent a
      chain that holds the pinned record at the pinned sequence, is
      extended and answers `synced`
      (`a_compatible_pin_on_an_active_prefix_is_synced`);
    - a chain that does not hold the pinned record is `not-synced`
      before the store is written;
    - a pin installed on an identity with no record yet is
      `not-synced` for a different reason: the store takes the records
      up to a pin only as one pinned run, which is the operator's
      command and not this route. That is the store's rule, not a
      prohibition of this service, and the route installs no pin.

19. **The limits setting.** The design says the production limits are
    settable and does not name the setting. Built as
    `IDENTIKEY_NATIVE_HISTORY_LIMITS`, `name=value` pairs separated by
    commas; names are in the host document. An unknown name or a bad
    value stops the boot. The document size (8,192 bytes) is a wire
    constant and has no name. After the recheck every limit has a
    lowest and a highest value and there are rules across limits (see
    R2 below).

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

22. **Host tests the first review listed (state after the recheck).**
    Added after the recheck, each with a small test hook:
    - no authority table is read before sync step 7
      (`nothing_before_step_seven_reads_the_authority_store`: the
      tables are locked against reading by another connection, the
      requests that fail at steps 2 to 6 are answered, and one that
      reaches step 7 waits);
    - signature work counted where it happens
      (`proof_calls_and_verifier_attempts_are_counted_where_they_happen`:
      proof calls and record-verifier attempts, the lone genesis on
      POST, a ticket used twice. These count calls the host module
      makes. They are not a count of signature checks: a proof call
      that fails at the ticket verifies nothing, a trial replay is
      counted whole before it runs, and the store's own replay is not
      counted);
    - queues that fill, waits that run out, heavy beside light
      (`pool_tests` in `native_history.rs` and
      `queues_fill_wait_and_run_out_on_the_routes`, which hold permits
      by hand; and, after the third review,
      `a_running_heavy_ingest_leaves_a_worker_for_a_light_identity`,
      which runs a real heavy ingest stopped inside the store call and
      fails when stage 5 ignores the heavy class);
    - spacing against an observed store duration
      (`pacing_follows_the_observed_store_duration`: the store call is
      made slower by a known amount).
    Still not performed, accepted as deferred by the second review:
    - the statement-log comparison of a 1-record and a 500-record
      request for a XID that is not served (the closed-pool test shows
      no statement runs);
    - an upgrade of a populated database (nothing is deployed; to be
      run on a disposable populated copy before any deployed upgrade
      is claimed);
    - the provider journey as a fourth process over HTTP (stage 2).
    One genesis record POSTed for a served identity is verified before
    the verification workers are reached. Accepted by the second review
    for now. The host document says what bounds each kind of signature
    work, and the counter test shows this one.

## After the recheck of 964fa78 (2026-12-10)

Numbered R1 on, so they do not collide with the stage 2 numbers below.

R1. **A committed sync is never answered `not-synced` by the host's own
    doing (C1).** `ingest_chain_run` reads the head inside the
    transaction and does nothing that can fail after the commit. One
    case stays and cannot be removed by any code: a connection lost
    while the database acknowledges the commit. The host then answers
    `not-synced` and the records may be stored. The standard (section
    7) and the host document say so, and say that a wallet reads
    `not-synced` as "not known to be synced". Not changed: the store's
    older `ingest_candidate` and `install_pin` still read the head
    after their commit. For a POST that means a possible 500 after a
    stored record, repaired by sending it again (`duplicate`). Those
    functions are shared with the quf.5 and quf.8 lanes and were not in
    the review's item.

R2. **Limit ranges are the builder's numbers (C2).** The conductor
    asked for finite ranges, checked arithmetic and rules across
    fields. The design gives none of the numbers. The ranges and rules
    are in the host document's table and in `LIMIT_RANGES`. Choices an
    owner may want to change: the highest values (for example 256
    writes in flight, 64 workers, a 256 MiB seed body, 8 GiB of bodies
    in flight); a burst may not be over its rate, so an operator who
    lowers `writes_per_minute` under 10 must lower `writes_burst` too;
    queues and the queue wait may not be 0 (a host that refuses every
    write is not a setting); the wait between writes is never over an
    hour. A 0 is taken only where it closes the host to that work.

R3. **Sync answers (C3), as narrowed by the conductor.** 413, 429 and
    503 only for what is decided before the ticket is looked at. A
    body that does not parse and a missing bearer value stay
    `not-synced`, as before. The record cap is step 5, after the
    ticket's one sync is spent, so a wallet whose chain is over a
    provider's cap loses that ticket's sync and learns only
    `not-synced`. It cannot tell that from any other refusal. Is a
    wallet with more than 1,024 records to be told somewhere that it
    cannot sync here? Nothing in r5 gives it a way.

R4. **Ports (C4).** A present port is 1 to 5 digits and at most 65535,
    read from the written text. Within that, leading zeros are allowed
    (`:00443` is 443 and is dropped in the compared form) and so is
    port 0: the standard forbids neither, and the conductor asked for
    no rule beyond it. A declared host on port 0 never answers.

R5. **Reader vector `held-against-agreed` (C6, and stage 2 entry 20).**
    The desktop builder's finding was right. The case now carries
    `then_the_new_set` (b and c reply, d is silent), `rounds: 2`, and
    keeps its result: conflict, shape E. That is the first of the two
    fixes entry 20 proposes, and it is what the client's own test
    already does by hand. The explanation on
    `held-differs-and-document-withheld` no longer says that supplying
    the document gives conflict by itself. No signed bytes changed
    (protocol `55ff7c3`).

R6. **Migrations folded.** `0019_native_history_documents.sql` now
    makes `native_history_documents` and `native_history_served`.
    `0020` is deleted and `native_history_declared` never exists. A
    database that ran the old 0019 or 0020 (only throwaway test and
    journey databases did) must be made again. For the desktop lane
    nothing else changes: no route, body or answer depends on it.

R7. **After the third review (2026-12-10).** The reviewer's advice on
    R2 and R3 is taken as documentation only. R2: the ranges are
    ceilings and floors, not safe settings; the host document now says
    what the extremes cost and gives sizing guidance. R3: one
    `not-synced` answer stays. A provider-wide statement of its byte
    and record caps, the same for everyone, so a wallet could compare
    its chain before spending a ticket, would need its own agreed
    contract and is not built. The counters and the two pace fields
    that only tests read are compiled into tests only.

## Stage 2 (the desktop client, 2026-12-10)

Each is a place where the client could not be built from the design
and the standard alone. The reading taken is named. None is worked
around silently. Entries are numbered S20 to S28 so they do not
collide with the host's 20 to 22 above.

S20. **Reader vector `held-against-agreed` (closed).** As first
    written the case gave no replies for the set its agreed head moves
    to, so by design 7.1 and standard 9.1 step 6 the client ended
    `unavailable` where the vector expected shape E. Vectors `55ff7c3`
    gave the case its `then_the_new_set`. The client now gives the
    vector's result for all 14 reader cases with no special handling.
    It is the first reader to run them.

S21. **"The host named earlier" has no order (amended, accepted by the
    conductor after the stage 2 review).** `resolution_methods` in a
    bc-xid document is a set, and its dCBOR encoding orders the
    assertions by digest, not by how they were typed. The standard now
    states the rule (protocol `7192ae7`, section 10, shape A): X is the
    reply of the host whose declared URI, in its compared form, sorts
    first as bytes. The client first sorted the URIs as written. It now
    sorts the replies by the compared form, as bytes
    (`Resolver::replies`). Test
    `shape_a_is_supported_by_the_host_whose_compared_uri_sorts_first`
    uses a document whose written order (`https://HOST-B…:443/` before
    `https://host-a…`) is the reverse of the compared order, with the
    branches swapped between the two hosts, and the supporting chain is
    host a's both times. The document bytes the client builds from a
    host list equal `identity.document` and `identity.moved_document`
    in the vectors, in any typed order. No objection to the compared
    form: it is the form every other comparison in the standard uses.

S22. **A read does not move the history while a conflict file exists.**
    The design says the file blocks signing, login and approval and
    does not say whether a later clean read may still extend the
    history file. The client does not extend it: the read still runs,
    still adds any new evidence set, and stores nothing else.

S23. **An unreadable conflict file sends nothing.** `native_publish`
    with a conflict file it cannot parse returns an error and makes no
    request, because it cannot tell which records are evidence and
    which sequence F is. Signing, approval and login are refused as for
    a readable file.

S24. **Setup when a named host already serves the XID.** A wallet with
    no history file whose named host answers with a bundle gets
    `history-exists` and no new genesis (a second genesis would be a
    fork at sequence 1). The client offers `native_adopt`: it takes the
    longest verified bundle with a document from the named hosts,
    checks it against the wallet's own control key behind the
    passphrase, stores it, and makes nothing current: the identity is
    a candidate until a publish reads back from every declared host.
    The design names the case (`adopt_history`) and not the screen
    flow.

S25. **A history made before stage 2 whose document names fewer than
    two valid hosts cannot be published or re-pointed.** Changing hosts
    needs a fresh read (two votes) from the hosts the held document
    names. Such an identity stays a candidate: usable at the loopback
    issuer in a development build, never at a real provider. No path
    around the two votes was built.

S26. **`not-synced` and the app's own check.** After `not-synced` the
    engine drops the session (the ticket's one sync is spent) and the
    screen runs one `native_check` against the identity's own hosts, so
    a conflict or a stale device shows at once. The check sends the
    hosts only the GETs any reader sends. It is started by the screen,
    not by the engine, so the approval engine still makes no request
    outside its pinned issuer.

S27. **Host changes are a command of their own.** The task names setup,
    publish and check. The former-host rules of design 7.5 can only be
    reached by a host change, so the client also has
    `native_change_hosts` (passphrase, fresh read, one record, then
    publish). It is on the same allowlist as the others.

S28. **The provider run over HTTP (closed by review item E4a).** The
    journey script now starts the OP as a fifth process on its own
    database and an unused port, claiming the loopback issuer as its
    name, and the desktop test `journey_provider` runs the real
    approval engine and the real issuer-sync against it while playing
    the browser over HTTP. See "After the stage 2 review" below for
    what it found.

## After the stage 2 review (2026-12-10, `reviews/2026-12-10-stage2-build.md`)

S29. **How the safe transport retry fits "one sync and one resend"
    (E1).** The ticket's sync state is on the session: not tried,
    attempted, synced. It is written before the sync is sent. After
    `synced` the engine sends the stored approval again once by
    itself. If the answer to that resend is lost, is a 5xx, or the
    provider stays busy, the person's Retry sends the same bytes again.
    That is a transport retry of the one resend: nothing is signed and
    no sync is sent. A `stale-state` at any point after the sync was
    attempted ends the sign-in (`stale-after-sync`) and drops the
    session.

S30. **Deadlines (E2; corrected after the recheck, see S34 and S35).**
    Every request of the history client has one deadline for the whole
    reply (20 s, standard 9.1), not one for each read. What enforces it
    is the request's own `.timeout(budget)`: in reqwest that is a total
    timeout, kept by the blocking client and carried into the response
    body, so it covers the connect, the headers and every read of the
    body and ends a read that has stalled. The clock check in the
    client's read loop is a second guard between reads; alone it could
    not end a stalled read. (The first version of this entry gave the
    loop the credit.) The reader still waits for every declared host, because a
    third reply can be evidence and evidence is found before votes are
    counted; it waits no longer than that host's deadline. Issuer-sync
    is lent the approval's `exp` and the engine's clock: nothing is sent
    at or after `exp`, each request may take only the time left, and a
    `Retry-After` that would end at or after `exp` is not waited for.
    The first version of this entry said the session lock is held
    through the sync and so no longer than the approval lives. Both
    halves were wrong or are no longer true: see S34 (the boundary) and
    S35 (the lock is not held during the sync).

S31. **The conflict gate and the device-key commands (E3).**
    `device_authenticate` and `challenge_sign` now refuse once a
    conflict file exists, under the directory lock, before the key is
    opened. `device_enroll` is not gated. It does not merely read a
    saved public key: it opens the existing key-backed signer named in
    `device.json` to obtain its public identity and checks the
    fingerprint. It cannot create or replace a key (`create` is false,
    and with no enrollment it answers `not-enrolled`), and it signs
    nothing. Setup, genesis and a host change refuse before the
    passphrase and before any request. The browser approval's own
    signature was not covered by this entry; see S36.

S32. **What the provider run found (E4a).** Against the OP at core
    `b05d24e` over HTTP, with the real engine: an identity the OP had
    never seen got `stale-state`, `synced`, and `approved` on the one
    resend, and the browser's `complete` answered 200; the same head
    was approved with no sync; an OP brought to the same head between
    its `stale-state` and the sync answered `synced`; an OP that was
    ahead, diverged or frozen answered `not-synced` with the same
    bytes each time, and the wallet's check of its own hosts sent the
    provider nothing. One signature in every case, the wallet directory
    byte-equal, no history GET to the provider, and the provider's GET
    for the XID stayed 404. No fault in the host or the approval server
    was found. The OP is prepared for the last three cases with the
    debug command `native-approval load-history`, so the journey needs
    a debug build while that command exists (review B9).

S33. **Not closed: the screen's own trigger.** After `not-synced` the
    page calls `native_check`. The journey runs the same check from
    Rust and asserts what it sends. The Svelte effect that starts it
    has not been run, because the app bundle is not to be rebuilt.

## After the stage 2 recheck (2026-12-10, `reviews/2026-12-10-stage2-recheck.md`)

S34. **The expiry boundary of the sync (F1).** For the sync and the
    resend that follows it the client is stricter than the approval
    wire: no request is admitted at or after `exp`, and no sync answer
    is accepted at or after `exp`. (Narrowed after the second recheck.
    This is about the sync's answer. The answer to the approval resend
    is not checked against `exp` when it arrives: a 200 that arrives
    after `exp` can describe an approval the server accepted before
    it. And the time left is read at the admission point, just before
    the bytes go out; it is not a guarantee about the instant they
    leave the socket.) The time left is `exp` minus the clock to the
    clock's own precision (the system clock, not whole seconds), and
    it is what each sync request is given as its budget. The clock is
    read again after every answer in `issuer_sync` and again by the
    engine after the sync returns, for every outcome; at or after `exp`
    the end is reported as `expired`, also when the sync's answer was
    `synced`, `not-synced` or a transport error. The approval wire's
    inclusive rule (`now > exp` refuses) is kept for an approval that
    never met `stale-state`: the standard states it and the server
    decides it.

S35. **Cancel and deny during the sync (F2).** The session mutex is
    not held while the sync runs. Ownership of the app secret is not
    shared for that time: the secret is moved out of the session to the
    sync and moved back when the sync returns, never copied, and wiped
    if the session is gone by then. The stored transcript and signature
    are zeroized when dropped. While the sync runs, every other call
    answers at once and sends nothing. Cancel and deny seal the session
    and return at once. The sync reads the seal before every send and
    every quarter second of a `Retry-After` wait; the approval is not
    resent whatever the sync answered. (What can still go out after the
    seal is in S41: a request already admitted.)
    (Corrected after the second recheck; the first version claimed the
    denial takes "20 s at most, and never past `exp`", which the code
    did not enforce, and claimed that nothing is sent after the seal,
    which had a gap. See S41 and S42 for what is true now.)
    Still true and not changed: the mutex is held during the approval
    posts themselves, as before stage 2 (each 15 s at most, busy waits
    up to five minutes in total, ended at `exp`). Cancel does not
    interrupt those.

S36. **The approval's signature and the conflict gate (F3).** The
    approve path read the head under the directory lock, released it,
    and then opened the key and signed, twice over. It is now one hold
    of the directory lock from the last conflict and head check,
    through opening the device key, to the signature. The lock is
    released before anything is sent and before issuer-sync, which
    reads the directory. `run_approve` no longer has a head check of
    its own before the key is opened: the engine's check under the hold
    replaces it, with the same two refusals. A check that runs beside
    the signing step finds the directory busy and writes nothing; it
    writes its conflict after the signature. The approve path waits up
    to five seconds for a directory another call holds, then refuses
    the sign-in as it did before.

S37. **Conductor's ruling: opening a key without signing while a
    conflict file exists.** The reviewer asked whether `wallet_unlock`,
    `wallet_xid` and adoption (`adopt_in`, `adopt_history`), and
    `device_enroll` should be refused once a conflict file exists. They
    open a key to read a public value or to unlock; none of them signs.
    Ruling (conductor, 2026-12-10): the design's rule is that nothing
    signs, signs in or approves. Opening a key to read a public value
    or to unlock is not prohibited. They are left as they are.

S38. **Issuer-sync refuses an approval that names another issuer.**
    Added with F4. The engine never asks for this (it checks the
    ticket's `iss` against the session before it signs), but the sync
    now checks by itself that the stored transcript names the issuer it
    is about to send to, and sends nothing otherwise. An approval is
    shown only to the issuer it names.

S39. **The panic test of E1.** `a_sync_attempt_whose_answer_never_came_
    is_still_the_one_sync` proves that `Attempted` is written before
    the sync is called and that a sync call that never returns leaves
    the session with its secret. It does not prove that the app
    recovers from a panicking worker thread. In the app a sync that
    fails returns an outcome and the session ends, with the state
    already written; that has its own test now.

S40. **The provider run after the recheck (F4; amends S32).** S32
    claimed more than its test required: the refusal loop accepted a
    case that never reached the sync, and it counted key openings, not
    signatures. `journey_provider` now requires, for each of ahead,
    diverged and frozen by itself: the sign-in ends as `not-synced`,
    exactly one issuer-sync was sent, the answer was 409 with the one
    refusal body, and the check of the identity's own hosts that
    follows asked those hosts and only read. The three bodies are
    compared with each other. Signatures are counted at the signing
    call. New pin cases: a sign-in begun at an unpinned issuer (the
    OP's real address, which would answer), the loopback issuer with
    the dev setting off, a ticket whose status names another issuer,
    and issuer-sync asked for an unpinned issuer or with an approval
    naming another issuer. The test transports no longer refuse a URL
    outside the pinned issuer: they send it and record it, so the
    refusal has to be the engine's. Checked once by removing the
    engine's two `require_pinned` calls (not committed): the journey
    failed with "the engine's transport was called: POST
    http://127.0.0.1:<port>/native-approval/tickets". For the ticket
    whose status names another issuer the engine has nothing to refuse
    before a transport call: it refuses when it reads the status,
    shows no review, opens no key, sends no approve and no sync, and
    its one call after that is the `deny` to the pinned issuer.

## After the second stage 2 recheck (2026-12-10, `reviews/2026-12-10-stage2-recheck2.md`)

S41. **One admission point for sync requests (G2; conductor's
    ruling).** Ruling: a cancel, deny, reset or replacement that wins
    must prevent dispatch; a request already admitted is described to
    the person as in flight. Each sync has a gate with its own lock,
    held only to read and write two flags and never across a request.
    The transport asks the gate for admission after the request is
    built (headers set, body copied) and immediately before the bytes
    go out, for the first send and for every retry; the time left is
    read there and is the request's budget. Cancel, deny, reset, a new
    sign-in, a local refusal and a poisoned session lock all stop the
    gate. Whoever takes the gate first wins. A stop that comes first:
    the request is not sent. A request admitted first is "in flight"
    from admission until the transport returns; it cannot be recalled,
    and the view shown after the stop says one request had already
    started. The session mutex is not held across the network wait.
    What this does not cover: the approval posts themselves (before the
    sync and the one resend after it) are still sent under the session
    mutex, so a cancel waits for them rather than racing them.

S42. **The denial after a sync (corrects S35; conductor's ruling).**
    Ruling: a denial is not sent at or after `exp`; the ticket is dead
    at the issuer by then. After the ticket's sync was tried, every
    denial (after a cancel or deny, on "Cancel again", after a reset or
    a replacement) is given the time left before `exp` as its whole
    budget and is skipped when none is left; the person is then told
    the sign-in had already expired and the server was not told. What
    is true about timing (reworded after the third recheck, see S47):
    the denial starts when the sync's request in flight ends and the
    session lock is free again, which can be behind a call on a
    replacement session. It is not dispatched at or after `exp`, and
    its exchange is given a total timeout of the time left at dispatch.
    That is what the code guarantees: a dispatch before `exp` and a
    client-side timeout that ends at `exp`, not that the issuer has
    stopped processing by then.
    After a reset or replacement it is one try, with no session left to
    keep a failed denial for. A denial with no sync behind it is
    unchanged (the ordinary 15 s call).

S43. **No signature after expiry (G1).** Moving the key opening inside
    the directory hold (S36) left no clock check between the wait for
    the directory, the key work and the signature. Approve now reads
    the clock after the head is read under the hold and before the key
    is opened, and again immediately before the signature. The rule is
    the wire's inclusive one (`now > exp` refuses); at `exp` itself it
    still signs.

S44. **A poisoned session lock.** Every entry point now recovers the
    guard. A poisoned lock means a call died part way through, so the
    session is ended: removed, which stops its sync gate and wipes the
    secret and the stored approval, and the poison is cleared so the
    app stays usable. No denial is sent for it by that path; the ticket
    expires at the issuer. Two limits, stated: if a sync was away and
    returns normally it still sends its one denial; if the sync call
    itself unwinds after the session was removed, the secret is wiped
    and no denial is sent (an unwinding destructor does not start a
    network call). A call that hangs without unwinding is not covered
    by any of this.

S45. **Open: the directory lock during a check of the hosts.**
    `native_check` holds the wallet directory through its read of the
    declared hosts. Approve waits five seconds for the directory and
    then refuses the sign-in; it now says the app was busy checking
    this identity's hosts and that the sign-in can be started again.
    The cost: one slow declared host can hold the directory for its
    20-second reply budget, so a sign-in approved while a check is
    running can be refused although two other hosts answered. A host
    cannot start the check by itself. Not changed in this pass by
    instruction: the conflict hold is kept and the check's lock is
    neither shortened nor dropped. Whether the check should read the
    hosts outside the lock is open.

S46. **The page (still not run in the app; S33 stays open).** Every
    view now carries the number of its sign-in, and the page ignores a
    sync notice whose number is not the one on screen. Results of the
    native commands that come back after the wallet was locked or
    opened are dropped. Locking the wallet ends a pending sign-in
    through the engine (`reset`: the server is told it is denied, or
    the running sync tells it), not only by hiding the controls. The
    engine side of each has a Rust test; the page itself is only
    type-checked.

## After the third stage 2 recheck (2026-12-10, `reviews/2026-12-10-stage2-recheck3.md`)

S47. **One denial function (H1).** Every `deny` is sent by
    `send_deny`. Its callers, which are all the sites there are:
    cancel and deny (`tell_sealed`, also "Cancel again" and "Deny
    again"), a refusal the app makes by itself (`refuse_in`), reset,
    lock and a newer sign-in (`end_current`), a session found gone when
    its sync returns (`post_stored`), the ticket of a begin that was
    invalidated, and a begin whose browser could not be opened. Whether
    the post-sync rule applies is read from the session
    (`deny_not_after`: the sync was tried and a request was shown), not
    chosen by the caller. The rule carries `exp` itself, not a sampled
    duration. The transport asks for admission after any wait for its
    own lock and after the request is built, immediately before
    dispatch (`IssuerHttp::execute_admitted`, as the sync's transport
    does in S41); the clock is read there, nothing is sent at or after
    `exp`, and the budget is what is left at that moment. A denial with
    no sync behind it is the ordinary 15 s call, unchanged. One reading
    that reveals less was taken: the ticket of an invalidated begin is
    not denied at or after the `exp` its mint stated.

S48. **What a removed sign-in says.** When the sync returns and its
    session was reset or replaced, the view now says which happened:
    the server was sent the denial, the denial did not reach it, or the
    sign-in had already expired and nothing was sent. Reset itself
    answers "idle" and claims nothing.

S49. **A begin that has not returned (H2).** A begin mints with the
    session lock free. The engine counts everything that ends or
    replaces a sign-in (reset and so lock, cancel, deny, a newer
    begin), under the session lock. A begin reads the count in the same
    locked step that ended the sign-in before it, and after the mint
    installs its session only if the count has not moved; the check,
    the install and the opening of the browser are one hold of the
    session lock. An invalidated begin installs nothing, does not open
    the browser, and denies the ticket it minted. A second gap is
    closed the same way: the begin command waits for the wallet
    directory before it reaches the engine, so a lock could reach the
    engine first. The page names itself and numbers what it sends; a
    reset records the number, and a begin from the same page with a
    lower number is refused before it mints. In the page, lock always
    starts a new epoch and calls reset, whatever is on screen, and a
    result from an older epoch is dropped and no longer owns the busy
    flag.

S50. **Smaller corrections.** A view is marked with the sign-in that
    produced it (the session there when the call started; a begin marks
    its own), not with the newest number. The page takes a sync notice
    only while the approve call is running, from the review, for the
    same sign-in; Cancel during the sync applies its answer only to the
    sign-in it was pressed on while that is still shown as syncing. The
    native busy flag is cleared only by the epoch that set it. An
    admitted sync request is settled by a drop guard, so a transport
    panic also clears the gate's `in_flight`.

S51. **Open: a cancel waits for an approval post.** Beside S45. The
    approval posts (the first, and the one resend after a sync) and
    their busy loop run under the session mutex, so cancel, deny, reset
    and lock wait for them. One exchange can take 15 s (the client's
    total timeout). While the issuer answers `busy` the loop sleeps and
    posts again under the same hold until `exp` or five minutes of
    waiting (`BUSY_LIMIT`), whichever is first; an approval's `exp` is at
    most 300 s after attachment, so in practice the bound is `exp`. Nothing is
    signed again in that time and the approval sent is the one the
    person approved, so this is a delay of the cancel, not a second
    approval. Not restructured in this pass by instruction. Whether the
    posts should go through an admission gate like the sync's is open.

S52. **The page, after its first run.** The Linux sign-in journey ran
    the real page against the real engine at `e8bdc0c`. Two defects it
    showed are fixed: a long identifier in a card row now wraps inside
    the card, and the issuer menu is disabled while a sign-in is not
    idle. The page changes in S49 and S50 are type-checked only; they
    have not been run in the app.

## After the fourth stage 2 recheck (2026-12-10, `reviews/2026-12-10-stage2-recheck4.md`)

S53. **Every request after a sync (J1; conductor's ruling).** Ruling:
    after a sync has been tried, nothing is dispatched at or after
    `exp`, resends, status GETs and polls included. The session keeps
    the approval's `exp` from the moment its sync is tried
    (`Session::not_after`), whatever happens to `shown`. Every request
    made for a session (status GET, approval post, denial) goes through
    one function, `session_call`, which asks the transport's admission
    point as `send_deny` did (S47): the clock is read after any wait
    for the transport's lock and after the request is built, and the
    budget is what is left then. The only request outside it is the
    mint, which has no session. A late answer to a request dispatched
    before `exp` is taken for what it says and starts no further
    request: a 200 to the resend seals the session as approved and the
    status GET that used to follow is not sent. What the person is told
    at `exp`: if the server accepted the approval, that, and that the
    app did not ask whether the browser finished; if an approval was
    sent after the sync and no answer said whether it was accepted,
    that the outcome is not known; otherwise that the sign-in expired.
    A sign-in with no sync behind it is unchanged.

S54. **The wallet's lock ends the sign-in (J2).** `wallet_lock` closes
    the approval engine before anything that can wait, then ends the
    sign-in there is and invalidates every begin that has not installed
    its session. A begin is refused while the engine is closed, under
    the session lock, whatever the page sent. The engine starts closed
    and is opened by a successful unlock or creation. In the page,
    `lock()` enters a locking state before its first wait; the sign-in
    button and every approval action are off until the locked screen is
    shown. The page is not the guard. The engine side has a test; the
    page side is type-checked only.

S55. **Which page may begin (J3).** The single `(page, order)` floor is
    gone. The engine numbers page loads itself (`browser_approval_page`,
    asked on mount); asking retires every earlier load and ends its
    sign-in. A begin from a load that is not the current one is refused
    before it mints, so there is nothing to retain or evict for old
    pages. Within the current load the order still refuses a begin sent
    before a reset. The begin command also reads the engine's count of
    endings as its first step, before the wait for the wallet
    directory, and the begin is refused if the count has moved when it
    reaches the engine. `page` and `order` are required arguments of
    the begin and reset commands, so a partial pair cannot be sent; the
    unordered begin exists only in test builds. A reset from a retired
    page still ends the sign-in and records nothing. These are ordering
    guards for the app's own page, not an authorization boundary.

S56. **A view's number is read under the hold that made it.** Each
    engine call reads the sign-in's number from the session lock in the
    same hold that produces its view; `stamped` is gone. Limit of the
    test, stated: a mutation that reads the number in a separate,
    earlier hold was not caught by the contended test (the window
    between two holds is too short to hit by scheduling), so this rests
    on the code having one hold, plus direct assertions for each call.

S57. **Open: what the lock waits for.** `wallet_lock` returns after the
    denial of the pending sign-in, which can take 15 s when the issuer
    is slow, and behind an approval post under S51. The door is shut
    before that wait. Corrected after review L1 (see S61): shutting the
    door stopped only new sign-ins; a sign-in already admitted could
    still sign and post during the wait. Now no key is opened and no
    request of that sign-in but its denial is dispatched once the door
    is shut. What can still exist is a signature that was being made
    when the lock won; it is dropped, not sent. Only the locked screen
    is late.
    Whether the lock should return at once and leave the denial to
    finish behind it is open.

S58. **Open: a page load ends the sign-in.** Asking for a page number
    ends the current sign-in (the server is told it is denied). A
    reload of the page during a sign-in therefore cancels it. Taken as
    the reading that reveals less; whether a reloaded page should pick
    the sign-in up again is open.

## After the fifth stage 2 recheck (2026-12-11, `reviews/2026-12-11-stage2-recheck5.md`)

S59. **The wallet's state and the engine's admission are one fact (K1;
    conductor's ruling; corrects S54).** S54 kept two things, the
    wallet's state and an engine flag, and wrote them in separate
    steps. They are now one object, `wallet::Door`: whether the wallet
    is unlocked, with what identity, and the number of its last
    transition, under one guard. The wallet commands and the approval
    engine hold the same door; the engine has no flag of its own.
    `wallet_lock` advances the number and clears the state in one step,
    before anything that can wait. `wallet_unlock` and `wallet_create`
    are both `Door::open_with`: the number is read first, the work is
    done, and the result is published only if the number has not moved.
    An unlock or creation that a lock overtook publishes nothing and
    returns an error saying the wallet is locked and to unlock again.
    The lock's later work (`lock_down`: end the sign-in, invalidate
    outstanding begins, tell the server) changes nothing about
    admission, so a late one cannot shut out a newer unlock; it runs
    outside the guard. The begin command reads the door's number as its
    first step, and the begin is refused under the session lock unless
    the wallet is unlocked and the number is the same.

S60. **Open, small: two unlocks at once.** Each successful unlock
    advances the number, so of two unlocks that finish together the
    second is told the wallet was locked meanwhile although it is
    unlocked. The page sends one at a time. A creation overtaken by a
    lock has written the wallet file and is told the wallet is locked;
    the next unlock opens it.

## After the sixth stage 2 recheck (2026-12-11, `reviews/2026-12-11-stage2-recheck6.md`)

S61. **A sign-in belongs to the wallet transition that admitted it
    (L1; conductor's ruling).** The session keeps the door's number
    from its begin. A later unlock has a different number and does not
    revive it. Approve asks the door for that number at entry, again
    after the wait for the wallet directory (`head()`), and again after
    the key is opened, before the signature is asked. Every request of
    the session (approval post and resend, poll, the status request
    after an approval, the sync's requests) asks once more at the
    transport's admission point in `session_call`, beside the `exp`
    check, after the wait for the transport. So once `Door::lock()` has
    returned, no key open starts and no such request is dispatched,
    whether or not `lock_down` has run. The door's guard is held for
    none of this; lock stays immediate. A begin whose ticket came back
    after the door shut installs nothing and denies the ticket.
    A refused action ends the session and sends the denial; the denial
    does not ask the door. An approval dispatched before the lock keeps
    its answer (S51): a 200 is reported as accepted, with the sentence
    that the app did not ask whether the browser finished it.

S62. **Polls and status requests after the lock.** Not sent: it is the
    same admission check, given the session's number (one argument per
    call). A poll that finds the door shut ends the session and sends
    the denial, as `lock_down` would have.

S63. **Unlock and create read the number when the command arrives (L2;
    conductor's ruling; corrects S59).** S59 read it inside the worker,
    so a command queued before a lock and run after it took the new
    number and reopened the wallet. `wallet_unlock` and `wallet_create`
    now read it as their first line, before the offload, and the worker
    is `Door::open_from(number, work)`: if the number has moved the
    work is not run (no passphrase check, no file written) and the
    answer is "locked meanwhile"; otherwise the result is published
    only if the number is still the same.

S64. **Open, small.** (a) The first line of the two commands is Tauri
    glue; the tests drive `open_from` and the unlock's worker function
    with a number read before the lock, not the commands themselves.
    (b) A second successful unlock while a sign-in is up (S60) gives the
    door a new number, so that sign-in is ended at its next request;
    the page does not offer unlock while unlocked. (c) Showing a review
    without signing (`unsigned_view`) does not ask the door; it opens no
    key and sends nothing but what a poll sends, which does ask.
    (d) A request the sync had already been admitted for when the door
    shut is not recalled. (e) The check after the sync returns
    is not told apart by a test from the resend's own admission check
    behind it: with it removed the resend is refused at admission and
    the outcome is the same.
