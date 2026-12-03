# Tasks

- [x] Draft proposal, authority contract and native-identity-history delta
- [x] Pin inception bytes against bc-components 0.31.1 with reference vectors
- [x] Record parent DECISION 1 / steer.md choices F1–F5 and reconcile handoff, document and pin rules
- [x] Stage ADR-001/007/008 amendments inside this change only
- [x] Independently rebuild the Rust crosscheck and regenerate/check design vectors
- [x] Fresh advise after preparation (accept, `reviews/2026-12-03-r2-advise.md`, reader fable-arch-review; bound to `design.md` SHA-256 `9c75b150…f4f25ef8a7` and the other hashes listed there)
- [x] R1-1 (advise r1, send-back): state the reach of `next` in design sections 9 and 14 and the staged ADR-008 text: a fork below the committing record and a second genesis both rotate without the committed successor at a verifier that does not hold the commitment. Add the writer duty (write `next` in the record that brings a control key into office) and scenarios for both, at first contact and at a holder. Qualify design section 7's "does not hand over the identity" the same way.
- [x] R1-2 (advise r1): replace "required document signatures" in design section 13 and the spec delta with one rule naming the key, or saying none is required, and what holds after the inception key is replaced.
- [x] R1-3 (advise r1): state how a verifier treats a version 2 genesis for a XID it already holds as hosted or document-governed, and the reverse; note it in the store-lane handoff.
- [x] R1-4 (advise r1): put `pin-required` in the candidate order of section 11 with the dropped-rival consequence, list `pin-noncontiguous` and `pin-missing`, give the outcomes of setting a pin over stored state, say a wrong pin is permanent, and add a pinned run with a bad signature or commitment in the middle.
- [x] R1-5 (advise r1): answer or decline notes N1 to N4 of `reviews/2026-12-03-r1-advise.md` in the text.
- [x] Commit exact owned architecture artifacts and record acceptance/evidence (artifact commit `c7ea352`; `groups/identikey-core-quf.1/result.json`)

Handoffs, not implementation claimed here:

- quf.4 owns runtime verifier/codec and upstream standard/vector publication in identikey-protocol; reproduce the design fixtures with real ML-DSA-87 verification.
- quf.4 owns H1 (oqs/fips204 interoperability), document codec/validation fixtures, signature canonicality, clock windows and exact resource boundaries before relying on those surfaces. H2 is checked by this architecture crosscheck; H3 is source-confirmed only, with hardware/runtime validation owned by wallet work.
- quf.6 also owns atomic durable enrollment authority-mode binding and hosted/native collision rejection. A valid genesis must never migrate an existing hosted identity.
- quf.5/.6 own durable writer/store transactions and restart evidence; quf.7 owns document projection/resolution implementation.
- quf.3 owns pre-rotation enablement/release criteria and resolver diversity; zan.5 remains the pre-rotation support obligation. The authority record carries the enforced commitment.
- Advise r2 notes A and B (not blocking): quf.4 reads shape rule 9 by section 8 (raw key bytes, not `alg` plus bytes), adds a same-record alias fixture, and corrects the parenthetical on publication; quf.6 states that a verifier holding a prefix cannot take a pin.
- Advise r2 notes C and D (not blocking): quf.3 records that a lost committed successor permanently ends control rotation and version handoff, and says whether pre-rotation can be enabled for a key already in office.
- Parent owns applying adr-amendments.md and folding living specifications with honest implementation status. No shared ADR/spec write or runtime implementation is completed by this architecture commit.
