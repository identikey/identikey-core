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
- [x] R12. `load_authority` does the same four steps for an unknown xid,
      a hosted enrollment, a different head, and a matching head
      (`load_authority_runs_the_same_steps_for_four_xids`). Approve
      attempts are capped at 8, then `cancelled` (the standard has no
      separate cap code). `approve_cap_cancels_the_ticket`.
- [x] R13. Prune deletes abandoned `minted`/`claimed`/`attached` tickets
      and `created`/`attached`/`approved` requests, including the stored
      transcript, once `exp` or `created_at` is past. Parked `created`
      requests are capped at 8 per source address (`429 rate-limited`).
      `prune_clock_and_grace_windows` (60s, 4,200s, 24h) and
      `parked_requests_are_capped_per_source`.
- [x] R5 and R6, core `8492279`. Expiry after attach follows the
      request `exp`; the attach window is 120s and creation + 600s.
      `approval_window_follows_the_request_after_attach` sets
      `now_override` at each state. The redirect is built with
      `url::Url` and `append_pair`. `redirect_uses_the_url_builder`
      uses reserved characters in `state` and a redirect that already
      has a query.
- [x] R15. The six browser calls require `Sec-Fetch-Site: same-origin`
      or an `Origin` equal to the issuer. Neither header is
      `403 cross-site`. Parked and attach pages send CSP,
      `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, and a
      `noscript` message. `cross_site_browser_calls_are_refused` and
      `parked_pages_are_walked_and_headers_are_set`.
- [x] R20 OP rows, each over HTTP with Postgres:
      RELAY-1 `relay1_unattached_request_expires` (the desktop half is
      not this repo). RELAY-3 `relay3_second_browser_claim_cancels`.
      RELAY-7 `relay7_victim_browser_receives_the_attacker_identity`.
      RELAY-8 `relay8_leaked_secret_signs_the_attacker_browser_in`.
      RELAY-9 `relay9_other_key_is_not_authorized`. ORDER-2
      `order2_completion_and_recheck_do_not_leave_a_live_session`.
      ORDER-3 `order3_conflicted_before_approval_and_completion`.
      The four authority cases over HTTP
      `stale_state_for_four_cases_over_http`. BIND-1
      `bind1_third_mismatch_cancels`. BIND-2
      `bind2_changed_field_and_purpose_are_refused`. BIND-3 server half
      `bind3_approval_and_challenge_are_not_interchangeable` (desktop
      `challenge_sign` is not this repo). BIND-4
      `bind4_complete_needs_the_binding_cookie`. LIFE-1
      `life1_expiry_cancel_and_deny`. LIFE-2
      `life2_different_bytes_after_approval_do_not_change_the_row`
      (same bytes and a second complete are
      `first_party_and_oidc_journeys`). CRASH-1
      `crash1_approved_row_completes_on_a_new_server`. PRIV-1
      `priv1_two_clients_differ_and_match_a_passkey_token_shape`.
      Flag `flag_off_is_404_bad_value_fails_and_discovery_is_silent`.
      Text limits through `/authorize` then park
      `text_limits_apply_on_park`. Real listener
      `mint_through_a_real_listener`. Walk of the parked and attach
      pages `parked_pages_are_walked_and_headers_are_set`.
- [ ] Desktop oracles RELAY-2, the desktop half of RELAY-1 and RELAY-5,
      and the desktop half of BIND-3. Those live in `identikey-desktop`.
- [ ] Public history publish (`quf.7`). Until then, history for a local
      test is `native-approval load-history` on a debug build.
- [ ] Trusted-proxy configuration before this rate limit is the client
      address in production.
