# Independent architecture review — round 3

> **ADVISE:** send-back
> **READER:** astra-arch-review (OpenAI)
> **ROUND:** 3
> **AUTHOR:** Fable
> **DATE:** 2026-12-03

Fresh review of the current same-computer contract, not an extension of either prior verdict. Read proposal, design, decision, delta spec, ADR amendment, tasks, and steer; checked the accepted `add-native-identity-authority` native-identity-history spec and its design sections 5 and 8. D1 is resolved as option D by `docs/shapes/sign-in.md` section 4 (J1/J5) and steer's Current D1 disposition. Passkeys are later work. No relay-risk acceptance is inferred or requested.

The normative local-only requirement and authority boundary are sound, but reconciliation is incomplete and one retained leakage oracle now asserts the wrong outcome. These are contract corrections, not a request to reopen D1.

## Owed defects

1. **R3-1 — Remove active check-value and remote-enable instructions from the design.** `design.md:665`–`666` says number matching is “Kept only as the typed check value”; `design.md:396`–`398` describes remote as off per identity until turned on. Neither passage is marked as superseded history. They contradict the delta's prohibition on check values and remote settings and the current D1 decision. Remove these implementation directions or explicitly confine them to rejected historical alternatives. Update the “both journeys” labels at lines 342 and 356 to describe the sole supported journey. The historical threat discussion may remain; machinery to implement it may not.

2. **R3-2 — Restore a concrete local-secret leakage oracle.** `design.md:417` makes RELAY-8 LIMIT (“leaks a local attach secret before the victim's browser claims it”) expect “As RELAY-6.” But RELAY-6 at line 415 now points to RELAY-4's non-local-mode rejection. A stolen **local** ticket secret does not change its mode to `remote`: an attacker can claim it first, attach their own request, and obtain an approval if the victim approves before a competing claim cancels it. That is N3's documented failure of A5/G2, not a remote-mode rejection. Give RELAY-8 its own setup and observable: attacker claims/attaches first using the leaked local secret, victim approves, attacker completes as the victim if no intervening second claim cancels the ticket. Keep RELAY-3 as the separate cancellation case. This preserves the leakage obligation without offering a remote journey or accepting relay risk for one.

3. **R3-3 — Reconcile current scope and gate statements across the review bundle.** The proposal still calls quf.1 a draft and waits for D1 to be answered (`proposal.md:22`–`27`), describes another-device approval in its Why (`:38`–`39`), and has a broken non-local-mode sentence (`:112`–`113`). The spec introduction still says a PENDING D1 option-A requirement exists (`specs/native-browser-approval/spec.md:3`–`5`); the ADR amendment introduction likewise says its text is for option A pending an answer (`adr-amendment.md:5`–`6`). `decision.md:129` says D1 stays open, and `tasks.md:16`–`17` describes acceptance as waiting on the human answer. Make current statements agree with resolved option D, the accepted authority contract, and the actual remaining fresh-review gate. Historical questions and prior verdict explanations can remain clearly dated/superseded. No edits to steer, quf.1, shared ADRs, or living specs are needed to fix this bundle.

## Checks that hold

- **Local-only mode:** the delta's “Only a same-computer approval” requirement rejects non-local values in transcripts, tickets, and requests, including `remote` and unknown values, with no session or code. It explicitly reserves no future remote semantics. Design sections 3 and 8 agree.
- **O2/H1:** design section 12 and the same-computer delta retain the platform spike and stop-on-failure obligation. Neither query-string delivery nor loopback is an authorized fallback. H2 and the leakage assumptions remain, subject to correcting RELAY-8 above. H1–H5 remain quf.8's pre-act spike obligations, not proven properties.
- **O3:** design sections 6 and 8 and the mint requirement preserve known/unknown-XID response neutrality, source-based limits, storage bounds, and the prohibition on declared-XID quotas that lock out another source.
- **O4:** design section 9 and the provenance requirement separate provenance from signed evidence; cover live sessions/refresh lineage, token validity, outstanding codes and in-progress issuance; require bounded pruning after those intervals, including failed issuance; and prohibit client/public export of evidence.
- **O5:** design section 8 and the completion requirement distinguish consumption at commit from successful issuance, forbid a second mint, require restart after failure, and explicitly allow the single mint after a revocation in the post-commit gap, with subsequent rechecks. This is the selected availability tradeoff.
- **R5:** design section 2, the signature requirement, and the proposed ADR pin the third payload element as a byte string of canonical transcript bytes, reject an embedded map, and owe both vectors to quf.8.
- **Accepted authority interface:** design section 4 and the approval requirement use one listed operational entry with `auth`, its own algorithm, validity window and accepted state digest. One operational signature suffices. Control keys, including `control.pq`, neither approve nor supply a required second signature. This matches quf.1's role separation and its native-identity-history prohibition on role crossover; no authority-contract change is owed.

Remaining defects: **R3-1, R3-2, R3-3**. This review neither activates runtime nor folds the change. Only this review file was written; task checkboxes and other artifacts were left untouched as requested.
