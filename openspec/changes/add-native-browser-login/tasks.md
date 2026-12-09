# Tasks

- [x] Mount `/native-approval` behind `IDENTIKEY_NATIVE_APPROVAL=1`
      (migration `0016`, `native_approval.rs`). Core `c45a4d5`.
- [x] Approve leaves the ticket `attached`. Complete sets `used` in the
      same transaction as `completed`, then issues. A failed issue is
      `start-again`. Bad base64url is `malformed`.
- [x] `POST /native-approval/status` takes `{req}` in the body. Status
      and cancel require the binding cookie to match `bind`.
- [x] Refresh provenance and the account page for a native identity
      with no custody row. Core `6e0798f`.
- [x] Rate limit on the socket peer. Operator prune with the §9 grace
      (60s issuance, 24h first-party with no refresh, issued codes until
      4200s unless a refresh still points at the provenance).
- [x] HTTP oracles for the same-computer journey the OP can see:
      first-party, OIDC code and refresh, privacy of the token,
      `start-again`, `busy` with no row, attach failures, second attach,
      remote mode refused, key removed before complete, prune, malformed
      approval, `used` only after complete.
- [ ] Desktop oracles RELAY-1, RELAY-2, RELAY-5, and the desktop half
      of BIND-3. Those live in `identikey-desktop`.
- [ ] Public history publish (`quf.7`). Until then, history for a local
      test is `native-approval load-history` on a debug build.
- [ ] Trusted-proxy configuration before this rate limit is the client
      address in production.
