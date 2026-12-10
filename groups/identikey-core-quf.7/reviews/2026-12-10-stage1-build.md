SEND-BACK

Independent stage-1 review, 2026-12-10. Reviewed core b1afa57, d55a745,
a120ebb and the add-native-history-resolution change; protocol f35de93.
Contract: r5 and the owner's option 1 for D1–D7, including the additional
D5 privacy rule. No source was changed. Paths below are relative to core
unless prefixed `protocol/` (the sibling identikey-protocol checkout).

Required items

B1. Bind the permanent served marker to the declared base.
`crates/identikey-server/src/native_history.rs:1186`,
`crates/identikey-keys/src/native_authority.rs:549`, and
`crates/identikey-server/docs/native-history-host.md:43`.
Boot loads every marker whenever any base is configured. Markers contain
only a XID. Seed at A, restart the same database with base C, and C serves
identities whose documents never named C. The operator page explicitly
promises this behavior. Keeping A served after an identity removes A is
required; making C served after an operator changes A to C is different.
This violates the served predicate and the reveal-less rule.
Close with base-bound markers or an enforced immutable database/base
binding. Test a base change and a database restore under a different base.
Keep the old-host-removal behavior.

B2. Apply evidence budgets to seed rivals of a handoff.
`crates/identikey-server/src/native_history.rs:1948`–1977.
`bring` charges the evidence cap and rates only when a chain record
occupies the sequence. A host with chain 1..n and a handoff at n+1 has
no chain record at n+1. A fully verified seed ending in a different,
valid control-signed record at n+1 reaches ingest without those checks.
It becomes conflict/retained evidence. Repeating with distinct rivals
bypasses the 64-record cap and both evidence rates. Source seed limits
are not a replacement for per-identity limits.
Close by classifying the actual prospective verifier outcome before
writing, including handoff occupancy. Test PUT with a handoff, exhausted
rates, and 64 existing rivals; the next rival must write nothing.

B3. Reject duplicate CBOR map keys.
`crates/identikey-server/src/native_history.rs:223`, 346–357.
The decoder retains duplicate keys in a vector. The encoder sorts and
retains them too. Equal-key entries already in order round-trip unchanged;
`field` then uses the first one. Thus re-encode equality does not enforce
standard section 1's no-duplicate-key rule. This affects envelopes and
nested signed-record/signature maps, not just unsigned records that the
verifier may later reject.
Close with an explicit uniqueness check. Use hand-encoded duplicate-key
POST, PUT and sync bodies, including identical repeated values and
conflicting repeated values. Require rejection before proof/store work.

B4. Complete the wire transcription before calling it the standard.
`protocol/docs/standards/identikey-native-history-service-v1.md:269`
(section 7), section 8, and section 9.
The sync rules omit ticket expiry, both attached states, the key's exact
algorithm/bytes and validity window, final active authority, no handoff
or evidence, pin compatibility, and the 16 MiB/1,024-record sync cap.
They also omit the required pre-store ordering and spending the single
sync at successful proof, even if the later chain fails. The host does
many of these checks; an independent implementation of the standard need
not. Publisher read-back and reader ordering also differ, listed below.
Close by transcribing the actual contract and adding independent expected
bytes/results for the differences. Do not resolve them by regenerating
expected output from the same host.

B5. Make issuer-sync failures uniform and address partial writes.
`crates/identikey-server/src/native_history.rs:1977` and 2131–2135.
Authority-store errors other than Busy return 500 after proof, outside
the specified answer set. The per-record loop commits earlier records
before a later ingest can fail or time out on a head lock. That can leave
new rows despite a failed sync. The process-local guard does not exclude
approval transactions or other authority-store writers. No fault test
covers this. The design itself prescribes per-record transactions; that
explains the implementation but does not establish the caller's explicit
“writes nothing on failure” requirement.
Close with a failure-atomic sync store operation and uniform not-synced
responses, or an explicit owner resolution of the transactional conflict.
Inject a failure/Busy on the second missing record and compare all rows.
Do not silently apply seed's permitted partial-write semantics to sync.

B6. Enforce the exact flag and invalid-base contract.
`crates/identikey-server/src/native_history.rs:67` and 931.
`flag_from_env` trims whitespace and treats an empty value as unset.
Consequently ` 1 ` enables the feature and empty/whitespace values do not
fail boot. Config similarly treats an explicitly empty base as unset.
The design and change delta require exactly `1`, any other set flag to
fail, and a set invalid base to fail. The flag test even asserts the
opposite for an empty flag (native_history_tests.rs:401).
Close with literal-value validation and process-level tests of unset,
empty, whitespace, padded 1, and malformed base values.

B7. Repair the journey's binary-body assertion.
`scripts/native-history-journey.sh:198` (the base grep).
The requested command exits 1: “FAIL: host a does not state its base”.
Running the same grep on the correct service-description vector also
returns 1 in this environment. CBOR is not locale-sensitive text.
Close by decoding CBOR or comparing bytes, and run the whole script in
the default locale. Preserve actual TLS/name verification.

B8. Supply the missing host evidence and correct completion claims.
`openspec/changes/add-native-history-resolution/tasks.md:25`,
`crates/identikey-server/src/native_history_tests.rs:1486`, 1683, and
`crates/identikey-server/src/native_history_vectors.rs:617`.
The checked “Server tests of design section 10” item overstates coverage.
Release replay timing is absent. The account test calls a renderer,
not /account. The sync tests do not cover every proof/chain rule or
failure atomicity. The vector test silently passes without comparing a
file when the sibling checkout is absent, and write mode writes expected
output and returns success. Neither path validates compatibility.
Close with the missing cases below, measured release replay results for
both algorithms, a required comparison mode that fails if vectors are
unavailable, and accurate completion marks. The account route test is a
condition on enabling a reachable OP, not independently a merge gate.

B9. Finish the cross-lane loader removal before stage 1 is complete.
`crates/identikey-server/src/native_approval.rs:131`, 2717;
`openspec/changes/add-native-history-resolution/tasks.md:47`.
The debug load-history command remains. The stale-state → sync → approve
server journey now passes. D7 option 1 makes removal the approval lane's
work and makes this node wait for it. Close with that lane's removal and
a regression check. Do not edit the other lane opportunistically.

Optional remarks and implementation assessment

- GET description states only the configured base and applies read limits.
  GET bundle gates on the in-memory served set before store reads, returns
  the chain, handoff, evidence and head document, with no-store and no
  freshness claim. The no-base behavior is correct. B1 affects restarts.
- POST stage 0 uses socket IP, not forwarded headers, body/in-flight/source
  limits. Stage 1 checks outer shape, record basics and signature lengths.
  B3 remains. Stage 2 returns uniform not-linked without a store read.
  Stage 3 reads status/digests, handles duplicates without replay, and
  checks linkage. Stage 4 trials outside the head lock with bounded pools
  and a status-keyed cache. Stage 5 uses verifier outcomes, evidence
  budgets, spacing and ingest workers. Ordinary POST evidence cannot be
  written without a verifying control signature and does not replace
  the host's chain head. Duplicate document repair is implemented.
- Stage-3 genesis verification runs in spawn_blocking before the per-XID
  guard and trial pool (native_history.rs:1543). It is bounded by the
  transport's 32 writes, not by two trial workers or one verification for
  a XID. The design expressly puts this verification at stage 3; clarify
  the intended worker accounting rather than claiming all signature work
  runs through the trial pool.
- PUT checks document commitment/projection/declaration and verifies from
  an empty state before reading identity state. Partial seeds are allowed.
  Its separate seed worker matches the design. It neither checks nor
  updates per-XID pace across requests; the design exempts spacing between
  records of one seed, not explicitly between successive seed requests.
  Clarify and test that boundary, including a seed followed by POST.
- Sync calls the real native_approval::sync_proof. After it, the handler
  checks XID/sequence/ast, exact key and auth/window, verifies the whole
  chain and active final authority, then checks active stored prefix,
  no handoff and no evidence. It stores no document/marker or approval
  row. A second proof spends no second chain replay. Proof signature
  verification itself happens before the used-ticket lookup, so repeats
  still incur that verification. Pin compatibility is implicit in valid
  stored-chain invariants, not explicitly checked in bring; test it.
- Alone dispatch precedes OP key setup and mounts only the history
  router. It reads a TLS private key when TLS is requested, as intended;
  it loads no identity signing/wrap key. Applying all migrations creates
  approval tables too: comments claiming “no approval tables” are false,
  but no approval route/proof is mounted.
- No new membership-query endpoint was found. Own request logs omit XIDs
  for not-served POST, rejected seed proofs and sync; they never take a
  source argument. This does not prove arbitrary subscriber/SQL/proxy
  logging configurations safe. The operator warning about access logs is
  appropriate. Authenticated membership introspection remains out of scope.
- Cache byte accounting after ingest adds unsigned bytes only
  (native_history.rs:1703). It omits new signature bytes and Rust object
  overhead. The 256 MiB value is an estimate, not a demonstrated memory
  bound. The source bucket map also has expiry cleanup, not a hard cap.
- Limits are fixed in production code. Design section 5 says operators
  may change defaults. The operator page correctly admits no setting.

Migration

0019 is additive: two new empty tables, constraints, a new trigger function,
and update/delete triggers. It rewrites no existing authority/account row.
The enrollment foreign keys fit the ingest-then-document order. Digest
conflicts keep the first bytes and compare for equality; markers are
idempotent. Projection is the host's responsibility, not enforced by SQL.
The row form is a sensible backup simplification. It needs a documented
contract amendment, and B1's base binding. Tests exercised migrations on
fresh test databases. I did not run an upgrade against a populated clone.
No production/local service database was deliberately accessed.

The 16 build questions

| # | Judgment | Reason / resolution |
|---|---|---|
| 1 | Right | 0019 avoids existing migration numbers; additive. |
| 2 | Needs owner | Widening the write-set allows a table but does not itself amend r5's explicit file/restore contract. Rows are sensible; record acceptance and updated restore semantics. |
| 3 | Right, with B1 | r5 expressly permits a boot-loaded set and says one process. This is not a new multi-process promise. Markers must remain tied to the base. |
| 4 | Right | New-identity cap/rate reasons would expose held-versus-new. Uniform not-synced is the privacy-preserving answer. |
| 5 | Right | XID contention must not create a third identity-dependent sync answer. Spending the ticket after proof follows 4.6. |
| 6 | Right | Parse/bearer failures are not-synced; no extra oracle. |
| 7 | Needs owner | Not marking served is correct. Adding PUT duplicate changes the accepted outcome table. Obtain approval for the word and have disclosure; do not claim a new conflict was stored. |
| 8 | Right, narrowly | Outer invalid shape 400 versus verifier malformed 422 is reasonable and request-only. Inner noncanonical bytes and duplicate maps still need explicit rules/tests; B3 is not excused. |
| 9 | Right | The design groups these seed proof failures as not-declared. It reveals less and precedes store reads. |
| 10 | Right choice; incomplete evidence | Replay/count classification and measuring store time are reasonable conservative defaults. Required release measurements are still missing. |
| 11 | Right | HTTP/2 is not required. TLS/name verification is what matters. |
| 12 | Right | Explicit conductor push instruction overrides packet guidance. |
| 13 | Wrong as completion | Renderer coverage is useful but cannot satisfy the required route/cookie/CSP integration test. |
| 14 | Wrong as completion | A fixed browser-approval vector transcript is possible. Live-ticket tests supplement it; a fake proof callback does not replace that contract fixture. |
| 15 | Right | “Where one fits” permits new records for host-bearing documents. Keep deterministic seeds and independently checked expected bytes. |
| 16 | Right as deferral | Reader implementation belongs to stage 2. Wrong to treat a future disagreement as automatically an owner question: first compare both implementations with r5. |

Standard/design differences

1. Section 1 explicitly bans duplicate keys, tags, floats and unknown keys;
   these refine canonical encoding. The host misses duplicate keys (B3).
2. PUT duplicate for already-held evidence is added (4.5/5), absent from
   r5's allowed PUT outcomes. This is build question 7.
3. Document refusal reasons are enumerated, narrowing r5's open
   refused:<reason> field. The document-head-moved wording loses the
   distinction between POST head and a valid older seed's last record.
4. Section 5 says not-linked is the one not-served POST answer without
   r5's exception for request-only parse and host/source load failures.
5. Section 6 says no duplicate/have/xid-busy for any unserved XID without
   restricting this to unproved requests/POST. That contradicts its own
   proved PUT behavior and r5's corrected section 6.
6. Section 7 omits the sync constraints and order listed in B4; it says
   already signed, while r5 says signed and sent to approve. It does not
   state no approval changes, no documents/marker, or failure no-write.
7. Section 5 omits the sync size/record cap and makes 64 a wire constant,
   while r5 calls all admission values operator-changeable defaults.
8. Publisher section 8 omits durable-local-history-before-send; exact
   done/exact receipt rules (including signature/document equality);
   login-ready mark exclusion for extra evidence/longer chains; stop and
   receipt behavior for failed seeds, divergent hosts and failed POSTs;
   five retries, Retry-After at most 60 seconds, and no retry above that.
9. Evidence publication omits file order, skip-already-held, unsigned-byte
   prefix comparison, chain-at-f then other ordering, and that a stored
   handoff answer in this run establishes occupancy. These matter for
   shape D. It omits per-set receipts and prohibition on publish importing
   host evidence or writing a conflict file.
10. Reader section 9 omits parallel GET, 5-second connect/20-second reply
    timeouts, 64 MiB cap, and at most one reply per declared host. It moves
    held-chain divergence and unpublished-records before changed-document
    retrieval and resolver-set rounds. r5 places those checks after the
    port returns (8.6). A held divergence plus missing changed document
    therefore has different precedence. Do not silently change it.
11. The standard compresses port Conflict and outer conflict/superseded
    handling into one reader result. Evidence-set validation and shapes
    A–E otherwise track r5, but stage-2 conflict-file retention/signing
    rules, invalid-set behavior, relocation/former-host rules and the
    all-host publication gate are not fully carried into this purported
    sections-3-to-8 transcription. Either incorporate the promised
    normative rules or explicitly bound the standard's scope and reference
    the remaining contract. This is not a request to implement stage 2.
12. URI prose follows r5, but the implementation adds rejection of .localhost
    subdomains, non-ASCII input and doubled path slashes, and normalizes
    default ports/scheme. These are not all stated in the URI rule list.
    DNS-label syntax is delegated to URL parsing, which is not the same
    as enforcing a DNS-name grammar. Specify and hand-test the boundary.
13. Owner's added D5 role/owner restriction appears in section 6. Correct.
    No such additional call is implemented in this stage.

Tests and missing evidence

All 21 host tests have substantive assertions. The vector check is the
22nd test. No entire host test was found to be an unconditional tautology.
The “closed pool” setup at native_history_tests.rs:651 closes an unused
pool and thus cannot detect SQL in that part of the test. The later dark
host really closes the used pool and does provide useful coverage.
The heavy-worker test holds a semaphore, not an actual measured long
replay. The document/seed crash tests construct the partial state rather
than interrupt a live transaction. These are useful tests with narrower
claims than their commentary suggests.

Missing or narrower server evidence from section 10:

- Exact environment/real boot failures, no identity key creation in a
  sanitized alone-process environment, and a populated-database upgrade.
- The 1-record/500-record statement-log comparison; sync authority-query
  tracing before step 7. An ingest counter proves no ingest, not no read.
- Explicit expired and unattached ticket, already-finished request,
  key-window boundaries, missing auth privilege, pin cases and per-rule
  store nonmutation. The comment promising an unattached case does not
  actually construct one in every_refused_sync_is_one_answer.
- Fault/concurrency sync atomicity; duplicate CBOR keys; base changes;
  PUT evidence cap/rate at a handoff; seed/POST pacing interaction.
- Signature-work counters for malformed, duplicate and unlinked paths;
  actual queue saturation/wait expiry and heavy-ingest fairness. Existing
  reduced-limit tests do not establish every configured queue bound.
- Actual release replay measurements for Ed25519 and ML-DSA-87, and a
  spacing assertion derived from the measured replay duration rather
  than only a configured minimum.
- Real /account response with cookie and CSP after hostile sync; loader
  removal; fourth-process OP HTTP journey. The in-process real approval
  journey is good evidence, but not that network journey.
- Independent vector assertions for canonical bytes, refusal bodies and
  status/headers, declaration normalization, each sync rule, handoff-seed
  limits, reader precedence and evidence-set held-XID mismatch. The
  evidence-set generator checks replay outcomes but has no held-XID
  comparison in its computed validity predicate. Add a coherent foreign
  identity set as a negative fixture.

The generated vector comparison detects drift, not a shared host/generator
mistake. In write mode it cannot fail because expected output differed;
without the sibling checkout it cannot check expected output at all.
Hand-derived expected values are particularly needed for B3/B4 and URI
edge cases. Reader JSON expectations are unexecuted. Preserve that label.

Host-side “Evidence this node owes”: standalone TLS/run instructions,
byte-preserving bundles, document retry, ordinary evidence storage and
not-served response equality have substantial coverage. Bounded work
lacks release figures and the edge cases above. Provider update has an
in-process test but not the fourth-process journey. All wallet freshness,
publication receipt/mark, conflict-file persistence, withheld-operator,
former-host and stale-restore journeys remain stage 2; they are not host
implementation failures and are not claimed complete here.

Observed results

- `cargo test -p identikey-server --bin identikey-server -- native_history`:
  PASS, 22 passed, 0 failed, 213 filtered out, 4.07 seconds.
- `scripts/native-history-journey.sh`: FAIL, exit 1, first base assertion.
  Correct vector bytes also fail the script's grep in the default locale.
- `LC_ALL=C scripts/native-history-journey.sh`: PASS, all 8 checks.
  This isolates the default-locale failure to the binary/text assertion.
- No source edits, test edits, reset, stash, checkout or clean. No use of
  port 8070 or the identikey-local database. Test-created databases and
  journey-created databases only.

Not checked / limits

No release benchmark, reader execution, desktop review, production
rollout, real independent operator, packet capture, or statistically
controlled timing measurement. No arbitrary deployment log audit. No
fault-injected sync or executable exploit for the static findings.
The base-marker and handoff-budget findings follow directly from the
read/write branches; the existing passing tests do not exercise them.
No accepted owner decision is reopened. B5 identifies a conflict between
the explicit review requirement and the design's transaction mechanics.
