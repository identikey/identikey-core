# add-native-browser-login

Bead `identikey-core-quf.8`, with the account page from `quf.10` and the
local loopback wiring from `quf.11`. The wire contract is
`identikey-browser-approval-v1` at protocol `85ed618`. The architecture
this implements is `add-native-browser-approval-profile` (design §7.5
and §8–9). That change is not folded and its design file is not edited.

## Why

A browser on this computer can sign in as a native identity only when
the desktop app minted the ticket and the same browser attached its own
request. The OP has to keep that binding, issue the session after the
approval is committed, and forget the transcript on the schedule in §9.

## What

- Routes under `/native-approval` when `IDENTIKEY_NATIVE_APPROVAL` is
  exactly `1`. Unset answers 404 for the tree. Any other value fails boot.
- Ticket states: minted, claimed, attached, then `used` only at
  completion. Approval leaves the ticket `attached`.
- Request states follow the standard. A second attach cancels the
  request and leaves the ticket `attached`. A failed completion sets
  the request `failed` and the ticket `cancelled`.
- Issuance runs after the completion commit. A failure there is
  `start-again` and does not mint again.
- Refresh sessions store `provenance_id`. A later refresh ends the
  session when the approving key is no longer authorized. Access tokens,
  userinfo, and introspection stay free of approval evidence.
- The account page for an active native identity with no custody row
  says the person holds custody. `GET /.well-known/xid/{xid}` still
  answers only when a custody document exists.
- Rate limit keys on the socket peer address. `X-Forwarded-For` is
  ignored. There is no trusted-proxy setting yet.
- `identikey-server native-approval prune` deletes rows under the §9
  grace. Account sessions are process memory, so a first-party
  provenance row with no refresh and no issued code is kept 24 hours.
- A debug-only `load-history` command ingests records through the store
  API. A release binary, including identikey-local, does not contain it.

## Out of scope

- The public history-ingest route (`quf.7`).
- The desktop app (`identikey-desktop`): RELAY-1, RELAY-2, RELAY-5, and
  the desktop half of BIND-3.
- Production. The flag stays off the production guest.
- A trusted-proxy source for the rate limit.
