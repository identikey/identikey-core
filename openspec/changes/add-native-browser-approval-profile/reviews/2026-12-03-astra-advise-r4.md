# Independent architecture review — round 4

> **ADVISE:** accept
> **READER:** astra-arch-review (OpenAI)
> **ROUND:** 4
> **AUTHOR:** Fable
> **DATE:** 2026-12-03
> **SCOPE:** architecture contract only

Fresh independent read of the current `proposal.md`, `design.md`,
`decision.md`, `specs/native-browser-approval/spec.md`,
`adr-amendment.md`, and `tasks.md`, checked against the round-3
send-back. This verdict covers those documents after the builder's
corrections; it does not inherit coverage from round 3. D1 remains
closed as option D.

The current contract consistently defines same-computer approval.
Design section 6 excludes pairing codes and remote opt-in; N4
explicitly excludes a per-identity remote switch; alternative A5 is
explicitly rejected and historical (`design.md:399`, `:667`). G1 and
G3 now refer to this profile rather than both journeys. The remaining
remote discussion describes excluded mechanisms and the historical
D1 question, not implementation instructions. The delta explicitly
prohibits check values and remote settings and rejects every mode
other than `local`.

The local-secret leakage oracle is concrete and correct
(`design.md:393`, `:419`). RELAY-8 gives the attacker the local attach
secret before the victim claims it, has the attacker claim and attach
first, and has the victim approve without an intervening second
claim. Its expected result is the attacker's browser signed in as the
victim. It does not expect remote-mode rejection. RELAY-3 separately
requires cancellation when another browser claims the ticket.

The proposal's preparation and gate statements, delta introduction,
ADR introduction, decision's O-section, and tasks agree on the
resolved same-computer scope and the fresh-review gate. The proposal,
design authority interface, and tasks identify quf.1 as accepted at
`c7ea352`. The proposal's Off journey now says plainly that there is
no remote opt-in and a non-local mode is rejected. Historical D1
options are subordinate to the explicit resolved disposition.

The reviewed contract retains the dedicated signature domain and
byte-string payload, operational-only authority, ordered approval and
completion checks, at-most-once issuance tradeoff, source-based mint
limits, and bounded private evidence retention. Acceptance does not
prove the platform assumptions: quf.8 still owes H1–H5 spikes before
act, including leakage tests and stopping the OS-open path if H1
fails. Neither query-string delivery nor loopback is an authorized
fallback.

**Remaining defects: none.** No round-3 defect remains. This accepts
only the architecture contract, not runtime implementation, platform
validation, production enablement, or fold. Only this review file was
written; task checkboxes, steer, quf.1, living specs, shared ADRs, and
runtime were left untouched.
