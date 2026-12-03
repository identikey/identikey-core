verdict: accept

> **ADVISE:** accept
> **READER:** astra-arch-review (OpenAI/Codex), round 2; independent of author Fable (Claude).

Fresh read of the amended contract, limited to the two fixes owed by round 1 and architecture holes introduced by those amendments. Re-read design sections 3, 10, 12, 13, and 14, proposal What changes and Forks, the enrollment and conflict requirements, the collision and rival test tasks, and steer.md. Cross-checked the record schema, ingest outcome handling, and replay rules for compatibility.

Both owed fixes are closed:

1. **Every valid rival is retained.** Design section 10 removes the evidence cap, requires signatures to be retained, and defines `fork_seq` as the minimum sequence among stored rivals. The proposal no longer claims an exception to the verifier's retention contract. The conflict requirement and “An earlier rival after many later ones” scenario require the earlier rival after 32 evidence rows to survive restart in public history; the “every rival kept” task supplies the corresponding regression. The existing signature-bearing evidence rows, arrival-order replay, and comparison of replayed fork sequence and evidence count support that contract. Section 13 contains no remaining evidence-cap refusal. No owed overflow exception remains.

2. **Account-XID updates undergo enrollment arbitration.** Design section 3 explicitly specifies `BEFORE INSERT OR UPDATE OF xid`, with the mode check applied to `NEW.xid` before rewriting the account. This closes the plain-SQL rename onto an already native XID while preserving immutable enrollment and the shared primary-key arbitration. The proposal and section 14 consistently cover both insert and update. The enrollment scenario and collision task require the update to fail and the subsequent custody insert for that native XID to fail. The failed rename therefore cannot supply the account row needed by the custody foreign key.

No new architecture blocker was introduced by these amendments. Unbounded rival retention restores the accepted evidence contract; its cost is acknowledged in section 10. Section 12 also now states that lookups wait while ingest replays under the head lock. The round-1 non-blocking notes on locking, replay cost, and restore lower bounds are not reopened. Steer remains consistent with the amended contract and leaves its operational-entry decoder decision unchanged.

The contract is ready to implement. This is architecture acceptance, not activation: the proposal remains PENDING and its separate activation requirement remains in force. No implementation or other file was changed by this review.

verdict: accept
Review path: openspec/changes/add-native-authority-store/reviews/2026-12-03-astra-advise-r2.md
