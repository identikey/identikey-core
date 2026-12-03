# Architecture review — round 2

> **ADVISE:** send-back
> **READER:** astra-arch-review (OpenAI, independent reader)
> **AUTHOR:** Fable (Anthropic)
> **ROUND:** 2
> **DATE:** 2026-12-03
> **CHANGE:** add-native-browser-approval-profile
> **BEAD:** identikey-core-quf.2

R1–R5 are fixed in the current contract. D1 is the sole remaining
blocker; no other defect blocks later acceptance. This verdict does not
answer D1, accept the change, or activate it.

## Review basis

Read the current proposal, design, spec delta, proposed ADR amendment,
tasks, decision, and steer files, then checked the round-1 findings
against their current text. Also checked the living OIDC contract,
the existing `issue_code` boundary, and quf.1's draft operational-key
and state-digest definitions. Round 1 was input to this independent
re-review, not a verdict to defend. References below are relative to
this change directory unless otherwise stated.

## Resolved findings

| Finding | Current evidence and assessment |
|---|---|
| R1 / O2 | Fixed. `design.md:610` makes H1 failure stop the affected path and return the mechanism to the orchestrator; `design.md:648` explicitly leaves loopback unauthorized. `specs/native-browser-approval/spec.md:117` requires the same stop and forbids an automatic query-string or loopback substitution. |
| R2 / O3 | Fixed. `design.md:259` requires existence-neutral mint responses, source-based admission, and no quota keyed by declared XID. `specs/native-browser-approval/spec.md:370` makes these normative, including status, body shape, and timing class; scenarios at lines 380 and 388 cover known/unknown XIDs and victim-XID flooding without blocking the owner's different source. |
| R3 / O4 | Fixed. `specs/native-browser-approval/spec.md:327` separates provenance from signed evidence, requires retention through live lineages, token validity, in-progress issuance, and unredeemed unexpired codes, and requires bounded deletion afterward. It explicitly excludes indefinite retention for approvals producing no session. The code and failed-issuance scenarios exercise those boundaries; `design.md:550` agrees. Exact references and finite cleanup grace remain delegated to quf.8, without weakening the normative no-race obligation. |
| R4 / O5 | Fixed. `design.md:299` and `design.md:483` distinguish consumed `completed` state from issuance success and prohibit a second mint after post-commit failure. `design.md:495` specifies that revocation after commit may precede the single mint, with enforcement at the next recheck. The normative completion requirement at `specs/native-browser-approval/spec.md:216` agrees, with explicit failed-mint and commit/revocation/mint scenarios at lines 261 and 268. |
| R5 | Fixed. `design.md:81`, `specs/native-browser-approval/spec.md:61`, and `adr-amendment.md:39` all specify the third payload element as a byte string containing canonical transcript bytes. The embedded-map representation is explicitly rejected; the spec requires valid and rejection vectors from quf.8. |

These are contract fixes, not implementation or empirical validation.
H1–H5 remain quf.8 spike obligations before its act; this review does
not claim those hypotheses have been proven. The draft quf.1 interface
still requires reconciliation after its acceptance, as already recorded.

## Sole owed box

- [ ] **D1 — Human remote relay policy remains unresolved.** Obtain and record the human answer, including the default-policy sub-question, reconcile the remote contract and proposed ADR with it, and seek fresh acceptance; O1–O6 and this review do not supply that answer.

**Disposition:** task-red, round 2, solely for D1. No other defect blocks
later acceptance. Only this review file was written; runtime, living
specs, shared ADRs, task lists, and quf.1 were not edited.
