# update-native-custody-release-policy

> **ACTIVE BUILD**

## Why

The accepted native authority contract (`add-native-identity-authority`, `c7ea352`) enforces a pre-rotation commitment when one is present, and it leaves enablement and resolver diversity to this node. ADR-008 requires that support exist before the first C4 release and that enablement stay off unless a successor is separately custodied and recoverable. ADR-007 requires two resolver hosts at C3/C4, one not run by the operator. Without a written release gate, a later node can treat a reserved field, a database backup, or a single-device successor as if those obligations were met.

## What

- Add capability `native-custody-release`.
- **Support** is the accepted verifier rule for `control.next`, including refusal of a version handoff while a commitment is outstanding. It is required before the first native C4 release. `identikey-core-zan.5` remains the only support obligation and closes on quf.4 evidence. No second carrier is built.
- **Enablement** (a writer originating `next`) is off for this release. Criteria E1–E6 must all be demonstrated by a later change. A normal C4 identity may ship with pre-rotation off.
- A lost committed successor permanently ends control rotation and version handoff. Operational keys and the committed document can still change. This campaign has no recovery from that.
- Late enablement, when a later change opens it, rotates to a control key that has never been in office and puts `next` on that same record. Writers do not add `next` to a key already in office. Verifiers still accept a late `next`. First-contact and fork-before-commitment limits stay as in quf.1.
- Resolver independence is a runnable host another party, or the identity's owner, operates. N≥2 and K=2 stay the floor. A second table, replica, or backup is not a host. Evidence of a withheld-operator read uses three declared hosts. At the floor, withholding one host refuses the read and also refuses resolver relocation. Relocation needs a fresh K=2 read of the set the accepted head already declares. It is proactive, not an outage remedy.
- The device key prefers non-exportable hardware P-256, else an Ed25519 OS-keychain seed, chosen once. The control key stays the wallet Ed25519 key. No silent substitution.
- Native release is J1 only. J5 is not offered. Passkeys are not this release and never recover control. Meeting the gate does not deploy.

`design.md` is the contract. `adr-amendments.md` holds ADR text for fold. The Fable draft and its rejected alternatives are `groups/identikey-core-quf.3/design-draft.md`.

## Impact

- Capabilities: ADDED `native-custody-release`. Living `pq-state-chain`, `xid-resolution`, and `managed-custody` are not modified.
- ADRs: will amend ARCHITECTURE.md (ADR-007 what counts as an independent host; ADR-008 native release gates). Staged in `adr-amendments.md`. Not applied here.
- Code: none. Evidence owners are quf.4, quf.5, quf.6, quf.7, quf.8, quf.9, and zan.5.

## User journey & surfaces

No new UI because this change is the release contract those later nodes build against. The person meets J1 in the desktop app and the browser on the same computer. This release has no pairing-code screen, no passkey admission, and no pre-rotation switch.

## Out of scope

- Verifier implementation and the named scenario runs: `identikey-core-quf.4`.
- Wallet writer behaviour, device-key enrollment, and the hardware public-key format check: `identikey-core-quf.5`.
- OP store, authority-mode binding, and the rule that no passkey or session writes a native record: `identikey-core-quf.6`.
- Resolver wire, host software, withheld-operator and disagreement runs, record-level resolver-set change: `identikey-core-quf.7`.
- Same-computer approval and the absence of J5: `identikey-core-quf.2` and `identikey-core-quf.8`.
- Integrated release package and the human deploy action: `identikey-core-quf.9`.
- Guardian recovery and superseding recovery: `identikey-core-vt4`, `identikey-core-wzr`.
- Bead graph edits (`zan.5` depends on `quf.4`; retiring the "deferred from v1" title): parent, outside this write set.
- Production deployment, push, and public identity creation.

## Preparation

- Upstream: `identikey-core-quf.1` closed. Architecture `c7ea352`, evidence `a6247c2`. Parent verified hashes and ancestry. Authority rules are not redesigned.
- Shape: `docs/shapes/sign-in.md` section 4. Root DECISION 3: J1 this release; J5 not offered; J2–J4 and J6–J8 are a later intention; a passkey never recovers control; C4 until a recovery journey exists.
- Advise r2 notes C and D are answered here (lost successor; late enablement).
- `openspec/specs/living-specs/spec.md` does not exist. Nothing was written in its place.
- Authority: root GRANT 2026-12-03 (`$intention:orchestrate`) covers this dependency-ready architecture node. Banner is ACTIVE BUILD for this directory only.
- Forks R1, R2, R3, and B1 are locked to the Fable draft's recommended options (design section 9). The parent may reverse them before accept. No human question was asked.
