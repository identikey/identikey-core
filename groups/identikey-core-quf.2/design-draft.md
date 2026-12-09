# quf.2 initial architecture draft: result

- **Author:** Fable 5.2 (`claude-fable-5-2`), design sub-agent for the
  quf.2 builder (lease holder `identikey-core-quf-approval`),
  2026-12-03. Worked alone, no subagents.
- **Status:** DECISION. The draft is complete and stays PENDING. One
  human decision blocks activation: D1, what the remote-browser
  journey may claim (`openspec/changes/add-native-browser-approval-profile/decision.md`).
- **Not done:** no review verdict, no commit, no runtime code, no edit
  outside this directory and the change directory.

## Preparation

- Inputs: core `f3b67f8`, protocol `94f7209` (identikey-auth challenge,
  verify, nonce, signer unchanged since core's pinned `25d17a0`),
  desktop `42d8fd7`.
- Outcome: new contract, decision-ready.
- Authority: root bead GRANT 2026-12-03, contract preparation only. It
  does not cover weakening a relay guarantee, so D1 goes to the human.
- quf.1 has no proposal yet. The authority interface is named, not
  pinned.

## Findings

1. Reusing the Challenge with a digest nonce is wire-valid and was
   not selected. One signing domain for all Challenges, the OP's URN
   grant, and the desktop app's generic `challenge_sign` make it a
   convention, not a separation. The draft uses a `browser-approval`
   purpose tag.
2. The acceptance attack is closed by structure, not by display: the
   app accepts no request reference, so an attacker's request has no
   way to the victim's approval screen.
3. Same computer has a concrete binding (the app opens the browser
   with a one-time secret) with five untested hypotheses for quf.8.
4. Remote has no relay-resistant mechanism inside the allowed
   surfaces. Option A is drafted with its limit stated and pinned by a
   test.

## Files

- `openspec/changes/add-native-browser-approval-profile/proposal.md`
- `openspec/changes/add-native-browser-approval-profile/design.md`
- `openspec/changes/add-native-browser-approval-profile/decision.md`
- `openspec/changes/add-native-browser-approval-profile/adr-amendment.md`
- `openspec/changes/add-native-browser-approval-profile/tasks.md`
- `openspec/changes/add-native-browser-approval-profile/specs/native-browser-approval/spec.md`
- `groups/identikey-core-quf.2/design-draft.md` (this file)
