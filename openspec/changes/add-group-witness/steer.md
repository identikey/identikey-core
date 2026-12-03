# steer add-group-witness

**When.** 2026-12-02
**Depth.** forks decided by the lane inside the campaign grant

## Decided

The orchestrator's brief for node identikey-core-rd3.3 named the forks
this lane decides in the contract and reports: the register's table
layout and how one receipt for a sequence is enforced, how the witness
key is configured and loaded for development, the flag name, how
recovery is stored and what ends it, the admission subcommand's name
and inputs, and the operator limits. Each is in `design.md`, "Forks
decided here", with its reason. Fixed from outside this lane:

- FACT 9 on bead identikey-core-rd3: a role mounts behind its own flag,
  exactly `1`, off by default; turning it on in production is the
  human's.
- FACT 4, 5, 6, 7, 14: the witness and the registrar are separate trust
  roles; the witness does not trust the registrar's storage and keeps
  its register in its own tables; a register in doubt stops signing.
- The witness key for development is created locally from
  configuration. No production witness key is created, named, or stored
  by this change.

## Open for the orchestrator

Nothing blocks. Two things the profile's own rules make true, which a
reader of profile section 11 might not expect, are stated in
`design.md` ("Two places where a case needs the operator") and in the
scenarios `settle-parent-unknown` and `witness-admission`. If the
orchestrator reads those cases differently, that is a profile question
and not this lane's to settle.

## After the first advise

- (orchestrator, 2026-12-02) On `settle-parent-unknown` and
  `witness-admission`: the lane's reading of the rules stands (a
  receipt under the witness's own key that its register lacks starts
  recovery). Each case also gets a fixture in which nothing is
  unexplained, if one is profile-valid. The reader ruled the first
  scenarios right as written, so they are kept and the second fixtures
  are added beside them. For `witness-admission` the example of §9.2
  fixes the receipts at 3 to 5 to the witness in office, so the second
  fixture changes where the example replaces the witness and says so.
  The loose "goes on serving" is a note for the profile's authors; the
  profile is not changed here.
