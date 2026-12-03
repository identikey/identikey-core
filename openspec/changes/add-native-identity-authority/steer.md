# Steer — native identity authority

2026-12-03. Orchestrator decisions under the user's bounded until-done grant.

- F1: Ed25519 inception, bc-components tagged encoding, inception key is initial control key. Preserve wallet default and existing XID decision. PQ inception is a later explicit profile, not retroactively available to these XIDs. Record post-classical first-contact checkpoint requirement prominently. Costly to reverse after identity creation.
- F2: retain fail-closed conflict at any depth for this profile, not silent retired-evidence discard. This preserves arrival-order independence and the existing fail-closed doctrine. Retired-key freeze exposure is an explicit cost, not solved by rotation. A later different policy needs a reviewed version transition, not an undocumented verifier switch.
- F3: current AND committed successor authorize committed rotation; successor alone is not a recovery path. Enforce next in the authority state record; document assertion/column, if retained, are projections. Keep existing zan.5 obligation. Reversal would add superseding recovery, outside this campaign.
- F4: commit exact document bytes by digest; resolver declaration stays in the document, but provenance does not independently select native authority. Document validity and XID binding must still be checked; a digest alone is not validation. Deterministic projection alternative remains possible in a later version.
- F5: require both Ed25519 and ML-DSA-87 once hybrid under this profile, including required incoming-key possession. Do not permit current-version downgrade. Version migration policy is separately reviewed; avoid claiming every future algorithm pair is immutable forever.

These settle preparation choices, not an independent acceptance verdict. Reviewer attention: a future-version handoff must not become an escape around a committed successor; the draft's full record/document and atomic pin semantics need adversarial review. Retired-key freeze exposure and first-contact limitations remain real acceptance facts.

Node boundary: quf.1 delivers an accepted contract and vectors staged in core's change; runtime verifier and upstream standard publication belong to quf.4. Fold/shared ADR edits belong to the orchestrator. Do not let downstream implementation or fold tasks block committing the architecture artifact; describe handoffs honestly without checking them as implemented.
