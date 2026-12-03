# Staged ADR text

Not applied. Fold copies these paragraphs into `docs/ARCHITECTURE.md`.

## ADR-008

After the native-identity paragraph staged by `add-native-identity-authority`:

> **Release policy for a native identity (`update-native-custody-release-policy`).** Gate 1 is met by the shared verifier enforcing `control.next`, including refusal of a version handoff while a commitment is outstanding. `identikey-core-zan.5` closes on that evidence. No document extension assertion is built, and the `29v` successor column is not written for native identities. Gate 2 is unmet in the first native release: the wallet originates no commitment. Once a commitment is accepted, losing the committed successor permanently ends control rotation and version handoff. Operational keys and the committed document can still change. Version 2 has no recovery from that loss. A writer that later enables pre-rotation on an existing identity first rotates to a control key that has never been in office and commits on that record. Verifiers still accept a commitment added to a key already in office. Writers do not produce one. A commitment protects only a verifier that holds the committing record.

## ADR-007

After the native-identity paragraph staged by `add-native-identity-authority`:

> **What counts as a second resolver (`update-native-custody-release-policy`).** The C3/C4 floor stays N≥2 and K=2, with no native exemption. A host is independent when another party runs it, or the identity's owner runs it, on infrastructure the operator does not administer, the wallet publishes to it directly, and readers reach it without passing through the operator. A second table, a replica, a backup, an export, or a second process under the same administrators is not a resolver. At the floor, withholding one host refuses a consequential read, including a change of the resolver set, for as long as the withhold lasts. That change needs a fresh K=2 read from the set the accepted head already declares. A proposed new host, a held head, and a backup are not that read. Relocation is proactive, while the current set can still supply K=2. It is not a remedy for the floor outage. A demonstration that still reaches a head with the operator withheld uses three declared hosts, two of them independent. The same three-host set can show relocation without the operator. An identity that declared only two hosts cannot.
