# native-browser-approval

Draft delta, 2026-12-03, Fable 5.2 (`claude-fable-5-2`). The change is
PENDING. The requirement marked **PENDING D1** is written for option A
of `decision.md` and is not agreed.

## ADDED Requirements

### Requirement: The app accepts no request reference

The native app SHALL have no input that takes a browser request's
link, identifier, number, QR, or any other reference to it. A request
SHALL reach the app's approval screen only by being attached, at the
issuer, to a ticket that this app instance minted and for which it
holds the app secret. A link that wakes the app SHALL carry at most an
issuer hint and SHALL be ignored for every other purpose.

#### Scenario: A relayed genuine request goes nowhere

- GIVEN an attacker who created a genuine request in their own browser
- WHEN the victim's app is given that request's link, id, number and
  QR through every input the app has
- THEN the app shows no approval screen, the signer is not called, and
  the request expires in the `created` state

#### Scenario: The wake link carries nothing

- GIVEN a wake link with a request id and other parameters added
- WHEN the app handles it
- THEN only the issuer hint is read, and it is used only to choose
  among pinned issuers

### Requirement: The issuer is pinned in the app

The app SHALL talk only to issuers on its pinned list, over HTTPS with
the system trust store, at fixed paths under the issuer. It SHALL NOT
take an issuer, an endpoint, or any request field from a link, a QR, a
clipboard, a file, or a browser. An issuer SHALL be added only by an
explicit action in the app's settings. A plain-HTTP loopback issuer
SHALL be accepted only when a developer setting is on.

#### Scenario: An unpinned issuer hint is refused

- GIVEN a wake link naming an issuer that is not pinned
- WHEN the app handles it
- THEN it shows a refusal and makes no request to that host

### Requirement: The identity is chosen in the app

The identity that approves SHALL be chosen by the person in the app.
A browser request SHALL be created without an identity. The ticket
SHALL declare one XID at mint, and an approval for any other XID SHALL
be refused.

#### Scenario: A ticket for one identity cannot approve as another

- GIVEN a ticket minted declaring XID `A`
- WHEN an approval whose transcript names XID `B` is submitted
- THEN it is refused and the request is unchanged

### Requirement: An approval is a signature over the approval transcript, under its own purpose

An approval SHALL be a signature by an operational key over a dCBOR
array of three elements: the text `identikey-auth/v1`, the text
`browser-approval`, and a byte string whose contents are the
canonical bytes of the approval transcript. The transcript SHALL be
a canonical dCBOR map holding the issuer, the
purpose (`first-party-session` or `oidc-authorization`), the mode, the
request id, 32 bytes of issuer randomness fresh for that request, the
ticket id, the browser binding commitment, the issuer's `iat` and
`exp`, the XID, the authority state digest, and the signing key. For
`oidc-authorization` it SHALL also hold the client id, the exact
redirect URI, the PKCE challenge, the scope, the OIDC nonce when one
was sent, and a hash of the OAuth `state` when one was sent. For
`first-party-session` it SHALL hold no OIDC fields. The issuer SHALL
accept only canonical bytes with no unknown key, SHALL compare every
field it set with the stored request, and SHALL keep the exact bytes
and signature. An identikey-auth Challenge Response SHALL NOT be
accepted as an approval, and an approval SHALL NOT verify as a
Response. A payload whose third element is a map, rather than a
byte string of that map's canonical bytes, SHALL be rejected. quf.8
SHALL publish one vector of the byte-string payload and one vector
of that rejection.

#### Scenario: An embedded map is not the payload

- GIVEN an approval whose third array element is the transcript map
- WHEN it is verified
- THEN verification fails

#### Scenario: An approval cannot move to another request

- GIVEN a valid approval of request 1
- WHEN it is submitted for request 2
- THEN it is refused and both requests are unchanged

#### Scenario: A changed OIDC parameter is refused

- GIVEN a request stored with one client, redirect, PKCE challenge,
  nonce, scope and state
- WHEN a transcript differing in any one of them is submitted
- THEN it is refused

#### Scenario: The two signature purposes do not cross

- GIVEN a Challenge Response signed by an authorized operational key
- WHEN its signature is submitted as an approval
- THEN verification fails
- AND an approval signature placed in a Response fails at `/token`

#### Scenario: First-party and OIDC are distinct

- GIVEN an approved `first-party-session` request
- WHEN completion runs
- THEN an account session is set and no authorization code is issued

### Requirement: Same-computer attachment is by a browser the app opened

For mode `local`, the app SHALL deliver the ticket's attach secret (at
least 256 bits) only by asking the operating system to open the
issuer's attach page, with the secret in the URL fragment. If that
open does not deliver the fragment only to a browser in the current
user's session, implementation SHALL stop that path and return the
mechanism to the orchestrator. It SHALL NOT move the secret into the
query string and SHALL NOT switch to a loopback channel on its own.
The page SHALL claim the ticket for the browser
that loaded it as soon as it loads, and SHALL attach a request only
after a click in that browser. A ticket SHALL be claimed once and a
request attached once. A claim or attachment from a second browser
SHALL cancel the ticket and any request attached to it.

#### Scenario: The opened browser attaches its own request

- GIVEN a pending request in the default browser and a local ticket
- WHEN the app opens the attach page and the person clicks attach
- THEN the request is attached and the app shows its context

#### Scenario: A second browser cancels

- GIVEN a local ticket already claimed by one browser
- WHEN another browser presents the same attach secret
- THEN the ticket and any attached request are cancelled and no
  session is created

#### Scenario: No pending request in that browser

- GIVEN the app-opened browser has no pending request
- WHEN the attach page loads
- THEN it offers to start a first-party sign-in there and attaches
  nothing from any other browser

### Requirement: Remote attachment is by a pairing code typed into the browser (PENDING D1)

For mode `remote`, the app SHALL show a pairing code that the person
types into the issuer's page in the other browser. The issuer SHALL
then show that browser a check value, and the approval transcript
SHALL carry the check value as the person typed it into the app. A
wrong check value SHALL be refused, and three SHALL cancel. The app
SHALL mint a remote ticket only for an identity whose owner has turned
remote sign-in on in the app, and it SHALL be off until then. No page,
message, or document SHALL describe the remote journey as phishing
resistant or relay resistant.

#### Scenario: A guessed code cannot be approved

- GIVEN an attacker who attached their request with a guessed code
- WHEN the victim's app asks for the check value
- THEN the victim has none to type, and three wrong values cancel

#### Scenario: Remote is off until turned on

- GIVEN an identity that has not turned remote sign-in on
- WHEN the person looks for it
- THEN the app offers no way to mint a remote ticket

#### Scenario: The limit is pinned

- GIVEN remote is on, and the victim gives the pairing code to an
  attacker who relays the check value
- WHEN the victim approves
- THEN the attacker's browser is signed in as the victim, and the test
  that shows this is kept and marked as a limit

### Requirement: Approval checks current authority and inserts nothing

The issuer SHALL accept an approval only when, in one transaction: the
request is `attached` and not expired by the issuer's clock; the
identity is known and not conflicted; the transcript's state digest is
the issuer's accepted head; the signing key is listed there as
operational with the `auth` privilege and inside its validity window;
and one signature by that entry's own algorithm verifies. A control
key, including a post-quantum control key, SHALL NOT approve and
SHALL NOT be required. A valid signature SHALL NOT add a key,
create an identity, or bind an account. A managed key SHALL NOT sign
in its place.

#### Scenario: An unknown key is refused

- GIVEN a well-formed approval signed by a key the accepted head does
  not list
- WHEN it is submitted
- THEN it is refused and nothing about the identity changes

#### Scenario: A stale state is refused

- GIVEN an approval signed under a digest that is not the accepted head
- WHEN it is submitted
- THEN the answer is `stale-state` and the request stays `attached`

#### Scenario: A conflicted identity cannot approve

- GIVEN an identity the authority reports as conflicted
- WHEN an approval is submitted
- THEN it is refused

### Requirement: Completion is once, by the creating browser, after a second authority check

Only a caller presenting the browser binding secret whose hash the
request stored SHALL complete it. Completion SHALL, in one
transaction, require the `approved` state and an unexpired request,
check again that the approving key is authorized under the accepted
head as it is now and that the identity is not conflicted, write the
provenance record, and mark the request `completed`. That transaction
SHALL be ordered against any advance of the identity's head. The
account session or authorization code SHALL be minted only after the
commit, from the stored request and never from parameters the browser
sends at completion. Marking the request `completed` SHALL NOT by
itself be reported as success. The issuer SHALL report success only
after the session or the code has been issued and that response has
been produced. If issuance fails after the commit, or the process
stops before the response, the request SHALL stay `completed`,
nothing further SHALL be minted, and the person SHALL be told to
start again. A request SHALL complete at most once. The app SHALL
never receive a code or a token. A revocation that arrives after the
completion commit and before issuance SHALL NOT cause a second
completion decision. The single mint MAY still proceed, and the next
recheck SHALL end the resulting session or refuse its refresh.

#### Scenario: Another browser cannot complete

- GIVEN an approved request
- WHEN a browser without the binding secret calls completion
- THEN it is refused and the request stays `approved`

#### Scenario: Revocation before completion wins

- GIVEN an approved request
- WHEN the key is removed from the accepted head and then completion
  is called
- THEN completion is refused with `authority-changed` and no session
  exists

#### Scenario: A lost response is a lost sign-in

- GIVEN the issuer stops after the completion commit and before
  answering
- WHEN it restarts and the browser asks again
- THEN the answer is `already-completed`, no session or code is
  minted, and the person is told to start again

#### Scenario: A failed mint is not success

- GIVEN the completion commit has succeeded
- WHEN issuance of the session or the code returns an error
- THEN no success response is sent, the request stays `completed`,
  and a later completion mints nothing

#### Scenario: Revocation between commit and mint

- GIVEN the completion commit has succeeded and the head lock is
  released
- WHEN the approving key is removed and issuance then runs
- THEN that one mint may succeed, and the next refresh or sensitive
  first-party operation ends the session

#### Scenario: The code is the ordinary PKCE code

- GIVEN a completed `oidc-authorization` request
- WHEN the relying party redeems the code
- THEN `/token` requires the matching verifier and returns the same
  token response as any authorization-code login

### Requirement: Requests and tickets expire, cancel, and never repeat

Request and ticket states SHALL move only forward, by conditional
update, and SHALL be stored durably. A ticket SHALL be attached within
120 seconds of mint. A request SHALL complete within 300 seconds of
attachment. The browser MAY cancel and the app MAY deny in any
non-terminal state. Resubmitting the same approval bytes SHALL return
the same answer. Different bytes after approval SHALL be refused
without change. The app SHALL hold its app secret only in memory.

#### Scenario: Expiry is the issuer's clock

- GIVEN an attached request past its `exp`
- WHEN an approval or a completion arrives
- THEN it is refused and the request is `expired`

#### Scenario: Deny is terminal

- GIVEN an attached request
- WHEN the app denies it
- THEN the browser shows that it was denied and nothing can revive it

#### Scenario: An app restart abandons its tickets

- GIVEN a ticket minted before the app restarted
- WHEN the app starts again
- THEN it cannot read or approve that ticket, which expires

### Requirement: Session provenance is internal and rechecked

At completion the issuer SHALL record the XID, the approving key's
fingerprint, the state digests at approval and completion, the
purpose, the mode, the request id, and the client. Every session and
refresh session made from that completion SHALL reference the record.
On each refresh and each sensitive first-party operation the issuer
SHALL require that key still authorized and the identity not
conflicted, and SHALL otherwise end the session. A newer head SHALL
NOT end a session whose key is still authorized. No ID token, access
token, userinfo, or introspection response SHALL carry the XID to a
pairwise client, a key, a fingerprint, a state digest, the mode, or
any claim that a passkey login of the same client would not carry.
Approval evidence SHALL be shown only to the identity's authenticated
owner and SHALL NOT be part of the pairwise export.

The provenance record and the signed transcript SHALL be stored
separately. The signed transcript SHALL be kept while a session or
refresh lineage derived from that approval is live, or while a token
issued from it is inside its validity window, or while issuance for
that request is still in progress, or while an authorization code
from it is unredeemed and unexpired. It SHALL also be kept until a
failed issuance has finished and left no such lineage. After those
intervals the issuer SHALL delete it by a bounded operator prune.
An approval that never produces a session SHALL NOT be kept as
indefinite forensic storage. quf.8 pins the references and any finite
cleanup grace. The prune SHALL NOT delete a transcript that one of
those intervals still covers.

#### Scenario: Evidence outlives an unredeemed code

- GIVEN an approved OIDC request whose code has been issued and not
  redeemed
- WHEN the operator prune runs
- THEN the signed transcript is still stored

#### Scenario: A failed issuance does not keep the transcript forever

- GIVEN a `completed` request whose issuance failed and which has no
  session, code, or token
- WHEN the bounded prune runs after issuance has finished
- THEN the signed transcript is deleted and the provenance record is
  not given to a client

#### Scenario: Refresh after revocation fails

- GIVEN a refresh session made by a native approval
- WHEN the approving key has been removed from the accepted head and
  the client refreshes
- THEN the answer is `invalid_grant` and the session is deleted

#### Scenario: Tokens look the same

- GIVEN a native identity and a passkey account signed in to the same
  pairwise client
- WHEN their tokens are compared
- THEN they carry the same claim names, and the native identity's
  tokens for two clients share no subject value

### Requirement: An unsigned mint reveals nothing and cannot lock an identity out

Minting a ticket SHALL require no signature. The response for a
declared XID the issuer does not know SHALL match the response for a
XID it does know in status, body shape, and timing class, and SHALL
NOT say whether an account or an authority row exists. Admission
volume SHALL be limited per source. The declared XID SHALL NOT be a
quota key. Mints that name one XID SHALL NOT exhaust that identity's
ability to mint from a different source.

#### Scenario: Known and unknown identities mint alike

- GIVEN one source
- WHEN it mints a ticket for a XID the issuer knows and a ticket for
  a XID the issuer has never stored
- THEN both responses have the same status and body shape, and
  neither says which XID exists

#### Scenario: A flood against one XID does not block its owner

- GIVEN an attacker who has used up their source's mint allowance by
  naming the victim's XID
- WHEN the victim mints from a different source for that same XID
- THEN the victim's mint is accepted

### Requirement: The profile is flag-gated and waives no release gate

The routes SHALL be mounted only when `IDENTIKEY_NATIVE_APPROVAL` is
exactly `1`. Any other value SHALL fail boot, and unset SHALL make the
path 404. Setting the flag in production SHALL require the recorded
evidence for the C4 resolver-diversity rule of ADR-007 and the
pre-rotation support gate of ADR-008. This profile SHALL NOT use the
root-signed session opening of `add-pq-session-proof`.

#### Scenario: Unset is absent

- GIVEN the flag is unset
- WHEN any path under `/native-approval` is requested
- THEN the answer is 404 and discovery does not mention the profile
