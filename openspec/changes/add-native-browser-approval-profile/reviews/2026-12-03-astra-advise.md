# Architecture review — round 1

> **ADVISE:** send-back
> **READER:** astra-arch-review (OpenAI, independent reader)
> **AUTHOR:** Fable (Anthropic)
> **ROUND:** 1
> **DATE:** 2026-12-03
> **CHANGE:** add-native-browser-approval-profile
> **BEAD:** identikey-core-quf.2

D1 remains an unanswered human ASK. This review neither answers it nor
accepts or activates the change. Acceptance is **not blocked only by D1**:
the contract defects below also need correction and independent re-review.
No runtime, living spec, ADR, task list, or quf.1 file was edited.

## Read and assessment

Read proposal, design, decision, steer, spec delta, tasks, and proposed
ADR amendment; reconciled against quf.1 design sections 5, 6, 8, and 9.
Also checked the living OIDC requirements and the existing `issue_code`
boundary in `crates/identikey-oidc/src/provider.rs:374`.

The authority reconciliation is sound at this draft level. One operational
entry supplies the algorithm, key, `auth` privilege, and validity window;
one signature satisfies approval. The state digest matches quf.1 section
6. Control keys, including ML-DSA-87 `control.pq`, are neither login
signers nor a required hybrid half. `control.next` never signs. quf.1
remains a draft and must be reconciled again after acceptance. O1's
dedicated purpose and O6's protocol ownership are preserved.

The intake rule and remote residual-risk statement are clear. This review
does not propose a different remote mechanism, remove remote scope, or
add extensions, a phone app, or recovery. The H1–H5 spikes remain quf.8
work before implementation; this architecture review is not evidence
that the OS-open or leakage hypotheses hold.

## Owed defects

- [ ] **D1 — Human remote relay policy remains unresolved.** Obtain the already-requested human answer, record it, and reconcile the remote requirement and proposed ADR with that answer before seeking acceptance; do not infer approval from O1–O6 or this review.
- [ ] **R1 / O2 — Remove executable fallback instructions that bypass the mechanism decision.** `design.md:579` directs the builder to put the attach secret in the query if the fragment is lost, and `design.md:615` keeps loopback as “the fallback if H1 fails,” whereas `decision.md:121–124` returns failure to the orchestrator with no automatic fallback; make failure stop the affected implementation path and return the mechanism choice for a recorded decision, with candidate alternatives explicitly non-authorized and corresponding spec/test obligations.
- [ ] **R2 / O3 — Specify unsigned-mint admission controls that cannot consume another identity's availability, and make account-existence neutrality explicit.** `design.md:250` and `design.md:488–492` still prescribe quotas/caps by an unauthenticated declared XID without a non-lockout rule or mechanism, while the spec has neither mint-abuse nor existence-neutrality requirements; reconcile these with O3 and add adversarial scenarios for repeated victim-XID mints and equivalent known/unknown-XID mint behavior.
- [ ] **R3 / O4 — Carry the evidence-retention bound into the normative contract and cleanup obligations.** Design section 9 states O4, but the spec's “Session provenance is internal and rechecked” requirement only restricts disclosure and permits keeping signed bytes indefinitely; require separation of necessary provenance from raw evidence, retention through live derived lineages/token validity, bounded deletion afterward (including approvals that never produce a session), and cleanup that cannot race pending issuance or an unredeemed live code; quf.8 may still pin the exact references and finite grace as delegated.
- [ ] **R4 / O5 — Separate durable consumption from reported issuance success and cover the post-commit failure window.** Design section 8 and the spec mark `completed` before minting, but section 6 step 7 tells the other tab the sign-in is done, with no success-reporting gate or non-crash mint-failure behavior; explicitly forbid success based solely on `completed`, retain at-most-once/restart semantics on mint or response failure, and add fault/race cases for commit → failed mint and commit → revocation → mint rather than only process death and revocation before completion.
- [ ] **R5 — Pin one signing-payload encoding across design, spec, and ADR.** `design.md:81` signs a third element named `transcript_bytes`, whereas `specs/native-browser-approval/spec.md:64–65` signs `transcript` and defines it as a map (also used in the ADR); a byte string containing canonical map bytes and an embedded CBOR map produce different signature inputs, so choose one explicit type, align every formula, and require a cross-implementation vector plus rejection of the other representation in quf.8's protocol work.

## Why these block

R1 is a disagreement with a recorded decision, not a request to prove H1
in this node. Query transport changes where the secret can appear; a
directive to “re-argue A5” does not itself return the choice to the
orchestrator.

R2 is not a demand to sign minting. An attacker is expressly allowed to
mint for any declared XID. A shared cap on that unproved name can be
exhausted without the owner's key; source throttles alone do not specify
how legitimate issuance survives that targeted exhaustion. The design
does defer the authority check until approval, which supports neutral
mint behavior, but the normative rule and negative tests are missing.

R3 does not require this node to choose a numeric cleanup grace. It
requires O4 to survive folding into the living spec and gives quf.8 an
unambiguous invariant to implement. In particular, the durable completion
record precedes issuance, and an OIDC code precedes its token lineage;
cleanup must account for those intervals rather than infer that no live
session means evidence is already disposable.

R4 preserves the chosen availability tradeoff. The conflicting authority
locks provide a valid order at the completion transaction: revocation
first refuses completion; completion first permits later issuance subject
to the specified rechecks. However, the text says “the session exists”
when completion wins, even though minting occurs after lock release.
Document that distinction and test the late-issuance case, including
revocation failure on the next refresh/sensitive operation. No durable
delivery, retry mint, or new blanket ban on post-commit issuance is being
requested. A committed consumption marker must not become a false success
notification when issuance fails.

R5 is a protocol interoperability ambiguity, independent of the sound
choice of domain separation. Protocol publication and vectors remain in
identikey-protocol via quf.8, not a local variant here.

**Disposition:** task-red, round 1. D1 and R1–R5 remain owed. Every R item
is an additional blocker to later acceptance; none is waived by a human
answer to D1.
