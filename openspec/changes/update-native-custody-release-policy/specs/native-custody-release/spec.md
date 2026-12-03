## ADDED Requirements

### Requirement: Pre-rotation support is enforced before native C4 is released

The shared verifier SHALL enforce `control.next` as specified by `add-native-identity-authority`, including `commitment-violated` when a record drops or changes an outstanding commitment, when a rotation names other keys, and when a version handoff is attempted while `next` is outstanding. That enforcement SHALL have no build feature or runtime switch that removes it. `identikey-core-zan.5` SHALL be closed only by citing a quf.4 commit where those scenarios pass with real signature verification. A reserved field, a `bc-xid` extension assertion, and the `29v` successor column SHALL NOT be treated as support for a native identity.

#### Scenario: Support evidence names the verifier commit

- GIVEN the accepted authority scenarios for pre-rotation, handoff refusal, late commitment, and a second genesis
- WHEN quf.4 reports them against `native-identity-v2.json` with real signature verification
- THEN zan.5 may close by citing that commit and those scenario names
- AND the close states that no document extension assertion was built

#### Scenario: A reserved field is not support

- GIVEN a verifier that parses `next` and does not apply the commitment rule
- WHEN a native C4 release is evaluated
- THEN support is not met

### Requirement: Pre-rotation enablement stays off until separation and recovery are demonstrated

The released wallet SHALL NOT originate `control.next`. It SHALL copy an existing `next` onto an operational record unchanged. Originating `next` SHALL wait until, for that identity, the successor is outside the current key's device, unlock, and backup; the wallet has checked a possession proof from that domain; both the current key and the successor have a recovery path that does not combine the two domains; the person has confirmed that losing the successor ends control rotation and version handoff; `next` is written only on the record that brings a never-before-in-office control key into office, or on genesis when enabled from the start; and a later reviewed change names the custody arrangements it accepts. None of those criteria are met by this campaign.

#### Scenario: The released wallet does not originate a commitment

- GIVEN a native chain whose head has no `next`
- WHEN the released wallet writes any record it can produce
- THEN that record has no `next`

#### Scenario: A found commitment is carried and not consumed

- GIVEN a head that carries `next`
- WHEN the wallet writes an operational change
- THEN the new record carries the same `next` and verifies
- AND the wallet does not rotate control or hand off, and it says why

#### Scenario: A lost successor halts rotation and handoff

- GIVEN an accepted record whose `next` commits to a successor that is later lost
- WHEN the holder still has the current control key
- THEN operational keys and the committed document, including the resolver set, can still change
- AND no control key can be replaced, ML-DSA-87 cannot be added to control, and no version handoff is accepted

### Requirement: Resolver diversity is a runnable independent host

A released native identity SHALL declare at least two resolver hosts, and a consequential read SHALL require two valid replies (K=2). At least one declared host SHALL be independent: another party, or the identity's owner, runs it on infrastructure the operator does not administer; the wallet publishes to it directly; readers reach it without passing through the operator. A second table, replica, backup, export, or same-administrator process SHALL NOT count. At N=2, withholding either host SHALL refuse the consequential read. Evidence that a read still reaches the head with the operator withheld SHALL use three declared hosts, two independent. Two valid forked replies SHALL fail closed with evidence kept and no winner. Changing the declared set SHALL be a control-signed document update that readers follow, with no resolver-management UI required for the evidence. Before that record is signed, the wallet SHALL obtain a fresh K=2 read from the resolver set the accepted head already declares. A proposed replacement host SHALL NOT count as a reply. A head already held, and a backup, SHALL NOT stand in for the missing reply. At N=2, one declared host withholding SHALL block relocation as well as every other consequential write. Relocation during that withhold is not available, including indefinitely. Relocation while the current set can still supply K=2 is the supported path.

#### Scenario: Three hosts still answer when the operator is withheld

- GIVEN three declared hosts, two of them independent, all holding the current chain
- WHEN a restored wallet performs the consequential read and the operator host does not answer
- THEN the read reaches the current head from the two independent replies

#### Scenario: The floor refuses a single reply

- GIVEN two declared hosts
- WHEN either host does not answer
- THEN the consequential read is refused, nothing is written, and the head is not rewound
- AND the remaining reply is reported as below threshold even if it verifies

#### Scenario: Relocation while one floor host withholds is refused

- GIVEN a native identity whose accepted document declares exactly two hosts
- AND one of those hosts does not answer
- WHEN the holder attempts to replace the silent host
- THEN the wallet signs no record
- AND the declared set is unchanged

#### Scenario: Relocation uses a fresh read of the current set

- GIVEN a native identity whose two declared hosts both return the current chain
- WHEN the holder replaces one host with a new independent host
- THEN the wallet signs that change only after a fresh K=2 read of the two hosts already declared
- AND a reader that accepts the new head uses the new set
- AND the new host was not a vote in that read

#### Scenario: A backup is not a host

- GIVEN only the operator host and a local backup or export
- WHEN a consequential read is attempted
- THEN the backup is not a reply and the read is refused

### Requirement: Native release is same-computer approval without key substitution

Native mode SHALL be called released only when design gates G1–G13 all hold. The only sign-in journey SHALL be same-computer app approval. A pairing-code or other remote-browser journey SHALL NOT exist, including behind a switch. A passkey, hosted session, or OP action SHALL NOT write or authorize a native authority record, and passkey possession SHALL NOT recover control. The control key SHALL be the wallet Ed25519 key, plus ML-DSA-87 only when a record added it. A new device key SHALL prefer a non-exportable hardware P-256 key where the platform has one, otherwise an Ed25519 seed in the OS keychain, chosen once and recorded with its algorithm. If the enrolled device key is unavailable, approval SHALL fail with a stated reason and no other key SHALL sign in its place. Replacement SHALL be a new record the control keys sign after an explicit unlock. Meeting G1–G12 SHALL NOT deploy, change production, or create a production identity. That action is G13, a separate human decision.

#### Scenario: Remote origin is not a journey

- GIVEN a native identity build of this release
- WHEN a request does not start from the app on the same computer
- THEN it is refused
- AND no pairing-code route exists

#### Scenario: An unavailable device key is not replaced quietly

- GIVEN an enrolled device key whose backend is missing
- WHEN the person tries to approve
- THEN approval fails with a stated reason
- AND no other key signs
- AND a replacement exists only as a control-signed record after unlock
