# native-browser-login

Delta for the OP half of same-computer native login. The wire rules
are `identikey-browser-approval-v1` at protocol `85ed618`. This delta
states the server behaviour that change adds.

## ADDED Requirements

### Requirement: The ticket stays attached until completion

An accepted approval SHALL set the request to `approved` and SHALL
leave the ticket `attached`. `used` SHALL mean the completion
transaction has set the request to `completed`. A completion that then
fails to issue SHALL answer `start-again`, leave the request
`completed`, and SHALL NOT mint a second session or code.

#### Scenario: Approval does not consume the ticket

- GIVEN an attached ticket and a valid approval
- WHEN approve succeeds
- THEN the ticket state is `attached` and the request state is `approved`

#### Scenario: Completion consumes the ticket

- GIVEN an approved request whose ticket is `attached`
- WHEN complete commits
- THEN the request is `completed` and the ticket is `used` before any session or code is issued

### Requirement: Malformed secrets are malformed

A `tkt`, transcript, or signature that is not unpadded base64url SHALL
answer `malformed`. An unknown ticket and a wrong app secret SHALL
answer `bad-secret`.

#### Scenario: Stars are not a ticket

- GIVEN an approve body whose `tkt` is `***`
- WHEN the app posts it with a valid bearer
- THEN the status is 400 and the error is `malformed`

### Requirement: The browser calls carry the binding cookie

`status` and `cancel` SHALL require the binding cookie, and the
SHA-256 of that cookie SHALL equal `bind`. A missing or different
cookie SHALL NOT read or change the row. `req` SHALL be in the JSON
body of `POST /native-approval/status`, not in the query string.

#### Scenario: Status without the cookie

- GIVEN an attached request
- WHEN status is posted with the request id and no binding cookie
- THEN the status is 401 and the row is unchanged

### Requirement: Issued sessions carry provenance

A completed approval SHALL record provenance before the session or
code is issued. A refresh of that provenance SHALL end the session
when the approving key is no longer authorized. The access token,
userinfo, and introspection responses SHALL NOT contain the xid,
fingerprint, authority state, mode, amr, or acr of the approval.

#### Scenario: Removing the key ends refresh

- GIVEN a refresh session whose provenance names an operational key
- WHEN a later head no longer grants that key `auth`
- THEN refresh answers `invalid_grant` and the presented refresh is revoked

### Requirement: A native account with no custody row is still an account

The account page for an active native identity with no custody row
SHALL say that custody is the person's and that there is no hosted
signing key. `GET /.well-known/xid/{xid}` SHALL stay 404 when no
custody document is stored.

#### Scenario: The account page names self-custody

- GIVEN a completed first-party approval and no custody row
- WHEN the browser opens `/account` with the session cookie
- THEN the page contains "Custody: only you, no recovery."
