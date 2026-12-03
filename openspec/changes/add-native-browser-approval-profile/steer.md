# Steer — native browser approval

2026-12-03. Orchestrator decisions under the user's bounded until-done grant.

## Decided (orchestrator)

- O1: use dedicated browser-approval purpose. Reject generic challenge signatures for this profile; preserve direct-token URN behavior. Domain separation makes the approved use explicit. Reversal changes the new profile only before release.
- O2: app-opened default-browser ticket for the same-computer flow, subject to H1 and leakage/relay tests. Do not claim the OS-open property proven; an unsuccessful spike returns the mechanism choice to the orchestrator. No automatic fallback that changes the security claim.
- O3: unsigned ticket mint is acceptable because it creates no identity authority or session. Bound issuance/storage and avoid distinguishing account existence or allowing a declared-XID quota to become an unrestricted targeted lockout. Reviewer to check the exact controls.
- O4: retain signed approval evidence only while a derived session/refresh lineage is live or an issued token remains within its validity window. No extra indefinite forensic retention; bounded operator pruning thereafter. Keep necessary internal session provenance separate from raw signed evidence. Owner-only evidence access; no public/client claim or pairwise-export inclusion. quf.8 pins exact retention references and grace needed for transactional cleanup.
- O5: completion is at-most-once; if commit succeeds but response/session/code issuance fails, restart the ceremony. No success claim until issuance succeeds. This is an explicit availability tradeoff, not a durable-session guarantee. Independent review must cover the commit/mint boundary and revocation ordering.
- O6: identikey-protocol owns the application standard, tag and vectors; quf.8 owns publication/implementation of this profile alongside core/desktop integration. quf.2 stages the reviewed contract only. No local protocol variant.

## Current D1 disposition — resolved by the sign-in shape

D1 is **option D, with B as separate later work**: no pairing-code remote
browser journey; quf.2/quf.8 are same-computer app approval only. Passkeys as
sign-in-only operational keys require a separate intention; they never recover
identity control. This follows `docs/shapes/sign-in.md` section 4 (J1/J5).

The orchestrator verified Duke's original approvals and his 20:39:53 UTC
instruction in thread `5b256ade-8291-4e51-9ff7-b19c1ed62518` to bring those
decisions here. That instruction follows the 20:36 UTC "Leave undecided"
dialog; it resolves the contradictory records below. No relay-risk acceptance
is inferred. See root DECISION 3. Historical text is retained as provenance,
not active direction. Revise the contract, then obtain fresh independent review.

## Historical D1 record (superseded for this campaign)

- ANSWERED 2026-12-03 (Duke): D1 is option D, with B as separate later work. No pairing-code remote journey, opt-in or otherwise. Complete this profile for the same-computer journey. Remote sign-in moves to passkeys as sign-in-only operational keys under a new intention. See `decision.md` D1 and `docs/shapes/sign-in.md`. The contract is not yet revised to match. The original ask follows.
- ASK (superseded): D1 remote relay-risk policy. User has been asked whether to ship app-originated remote pairing opt-in with RELAY-6 explicitly accepted, or require a stronger mechanism. No answer yet. Recommend opt-in, not on by default. Same-computer scope alone is not a substitute for selected remote scope.

## Next

Apply O1-O6; reconcile against quf.1's draft interface without treating it as accepted. Fresh independent review may inspect the prepared contract and flag remaining issues while D1 is open, but no acceptance or activation may pretend D1 is resolved. Do not implement runtime behavior. If the only remaining blocker is D1, report once and keep the lane resumable.

## Human response, 2026-12-03

D1: **left undecided** — user: "Leave undecided; continue independent work".
The ASK remains open. Continue independent preparation/review and the authority
lane. Remote remains in first-release scope, but its residual relay risk is not
accepted; do not activate or implement that unresolved behavior.

## Handoff after reconciliation

Remove the remote pairing requirement and implementation scope, including chk,
remote enablement and pairing/check-code machinery. Reject non-local mode if
mode remains; retaining a local-only discriminator does not authorize future
remote semantics without a reviewed profile change. Keep H1 and leakage tests.
Update tasks and decision.md from this disposition, then obtain one fresh
independent read using the same reader route. Do not reuse the prior verdict
for this changed contract. Existing campaign grant covers implementation after
preparation and acceptance; no new activation utterance is needed.
