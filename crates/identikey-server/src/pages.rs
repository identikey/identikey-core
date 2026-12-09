//! Hosted HTML for passkey login and signup (`add-hosted-login-ui`).
//!
//! Kept out of `main.rs` so the product pages are not a `format!` of
//! inline HTML mixed with route wiring.

/// Escape text for HTML element or attribute content.
#[must_use]
pub fn html_escape(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for c in raw.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

/// JSON embedded in `<script type="application/json">` must not contain `</`.
#[must_use]
pub fn json_for_script(raw: &str) -> String {
    raw.replace('<', "\\u003c")
        .replace('\u{2028}', "\\u2028")
        .replace('\u{2029}', "\\u2029")
}

// The hosted pages' styles and scripts live beside this file so they can be
// linted and read as CSS/JS; they are embedded, so the binary is self-contained.
const PAGES_CSS: &str = include_str!("pages.css");
const COMMON_JS: &str = include_str!("pages-common.js");
const LOGIN_JS: &str = include_str!("pages-login.js");
const ACCOUNT_JS: &str = include_str!("pages-account.js");
const SIGNUP_JS: &str = include_str!("pages-signup.js");
const DEVICE_JS: &str = include_str!("pages-device.js");
const GROUP_APPROVAL_JS: &str = include_str!("pages-group-approval.js");

fn shell(title: &str, inner: &str) -> String {
    format!(
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"/>\
         <meta name=\"viewport\" content=\"width=device-width,initial-scale=1\"/>\
         <title>{}</title><style>{PAGES_CSS}</style></head>\
         <body><main><div class=\"brand\">IdentiKey</div>{}</main></body></html>",
        html_escape(title),
        inner
    )
}

/// Shown only on loopback hosts (by `pages-common.js`), so a local account is
/// never mistaken for one on the live service.
const LOCAL_NOTICE: &str = "<p id=\"local-notice\" class=\"local\" hidden>\
     Local development server. Accounts here are separate from your live IdentiKey account.</p>";

/// Feedback panel filled by `status()` in `pages-common.js`. It takes focus
/// and is announced, so keyboard and screen-reader users hear the outcome.
const STATUS_PANEL: &str = "<div id=\"status\" class=\"status\" role=\"status\" \
     aria-live=\"polite\" tabindex=\"-1\" hidden>\
     <h2 id=\"status-title\"></h2><p id=\"status-description\"></p>\
     <button type=\"button\" id=\"copy-report\" hidden>Copy diagnostics</button>\
     <p id=\"copy-result\" role=\"status\"></p></div>";

/// Collapsed API error for developers: code, description and HTTP status,
/// written with `textContent`, never as HTML.
const TECHNICAL_DETAILS: &str = "<details id=\"technical\" hidden>\
     <summary>Technical details</summary><pre id=\"technical-message\"></pre></details>";

/// Production assertion page for `GET /authorize/passkey`.
#[must_use]
pub fn passkey_login(ceremony_json: &str, used_here: &[String], native_app: bool) -> String {
    let json = json_for_script(ceremony_json);
    let remembered = device_passkey_line(used_here);
    shell(
        "Sign in — IdentiKey",
        &format!(
            "{LOCAL_NOTICE}\
             <h1>Sign in</h1>\
             <p>Use a passkey from 1Password, iCloud Keychain, or this device. No username.</p>\
             {remembered}\
             {STATUS_PANEL}\
             <button type=\"button\" id=\"go\">Continue with passkey</button>\
             <div class=\"secondary-path\">\
             <h2>New to IdentiKey?</h2>\
             <p>Creating an account makes a new identity. It does not recover an existing one.</p>\
             <a id=\"signup\" class=\"action\" href=\"/signup\">Create an account</a>\
             </div>\
             <details id=\"passkey-help\">\
             <summary>Passkey not showing up?</summary>\
             <ul>\
             <li>In the browser prompt, choose where your passkey is saved: another password \
             manager, a security key, or a phone or tablet nearby.</li>\
             <li>A passkey saved on your phone works here too: pick the phone option in the \
             prompt and scan the code it shows.</li>\
             <li>A passkey belongs to the site it was made for. One made for another site or app \
             will not appear here.</li>\
             </ul>\
             </details>\
             {TECHNICAL_DETAILS}\
             <script type=\"application/json\" id=\"ceremony\">{json}</script>\
             <script>{COMMON_JS}\n{LOGIN_JS}</script>\
             {}\
             <p><a id=\"password-link\" href=\"/authorize/password\">Sign in with password</a></p>\
             <script>document.getElementById('password-link').search = location.search;</script>",
            if native_app {
                "<form id=\"native-app\" method=\"post\" action=\"/native-approval/park\">\
                 <button type=\"submit\">Sign in with the IdentiKey app</button></form>\
                 <script>document.getElementById('native-app').action = '/native-approval/park' + location.search;</script>"
            } else {
                ""
            }
        ),
    )
}

/// Password login preserves the validated authorization query in the form action.
#[must_use]
pub fn password_login() -> String {
    shell(
        "Sign in with password — IdentiKey",
        r#"
        <h1>Sign in with password</h1>
        <form method="post">
        <label>Verified email <input type="email" name="email" autocomplete="username" required></label>
        <label>Password <input type="password" name="password" autocomplete="current-password" required maxlength="1024"></label>
        <button type="submit">Sign in</button></form>
        <p><a id="passkey-link" href="/authorize/passkey">Use a passkey</a></p>
        <script>document.getElementById('passkey-link').search = location.search;</script>"#,
    )
}

#[must_use]
pub fn password_account(devices: &[identikey_keys::DeviceRecord]) -> String {
    let rows = devices.iter().map(|row| {
        let kind = html_escape(&row.kind);
        let revoke = if row.kind == "password" {
            format!(r#"<form method="post" action="/account/devices/{}/revoke"><button type="submit">Revoke password</button></form>"#, row.id)
        } else { String::new() };
        format!("<li>{kind} {revoke}</li>")
    }).collect::<String>();
    shell(
        "Password and devices — IdentiKey",
        &format!(
            r#"
        <h1>Password and devices</h1><ul>{rows}</ul>
        <h2>Attach a password</h2>
        <p>A saved passkey and verified email are required. Use that email to sign in.</p>
        <form method="post" action="/account/password">
        <label>New password <input type="password" name="password" autocomplete="new-password" required maxlength="1024"></label>
        <button type="submit">Attach password</button></form>
        <p><a href="/account">Back to account</a></p>"#
        ),
    )
}

/// Names of passkeys this browser has already used. Empty when there are none.
fn device_passkey_line(labels: &[String]) -> String {
    if labels.is_empty() {
        return String::new();
    }
    let rendered = match labels {
        [one] => html_escape(one),
        [first, second] => format!("{} and {}", html_escape(first), html_escape(second)),
        many => {
            let Some((last, head)) = many.split_last() else {
                return String::new();
            };
            let head = head
                .iter()
                .map(|label| html_escape(label))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{head}, and {}", html_escape(last))
        }
    };
    format!("<p class=\"device-passkeys\">This browser has used {rendered}.</p>")
}

/// `GET /signup` — creates nothing until POST.
#[must_use]
pub fn signup() -> String {
    shell(
        "Create account — IdentiKey",
        &format!(
            "{LOCAL_NOTICE}\
             <h1>Create an account</h1>\
             <p>We will create a managed identity and enroll a passkey. Save it in \
             1Password (or iCloud Keychain / this device) when the browser asks. \
             This is access, not your Elect key.</p>\
             <p>This makes a new account. If you already have one, go back and sign in \
             with its passkey instead; a new account will not restore it.</p>\
             {STATUS_PANEL}\
             <button type=\"button\" id=\"go\">Create account and add a passkey</button>\
             <div class=\"secondary-path\">\
             <a id=\"back\" class=\"action\" href=\"/\">Back to IdentiKey</a>\
             </div>\
             {TECHNICAL_DETAILS}\
             <script>{COMMON_JS}\n{SIGNUP_JS}</script>"
        ),
    )
}

/// Signed-in first-party account page after hosted signup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccountPasskey {
    pub id: String,
    pub nickname: Option<String>,
    pub provider_name: Option<String>,
    pub icon: Option<String>,
    pub backed_up: Option<bool>,
    pub last_used: Option<String>,
    pub used_here: bool,
}

/// Public information only; private custody material never enters the renderer.
pub enum AccountManagedKey {
    Ed25519(String),
    LegacySchnorr,
    Unavailable,
}

#[must_use]
pub fn account(
    xid: &str,
    rung: &str,
    managed_key: &AccountManagedKey,
    passkeys: &[AccountPasskey],
) -> String {
    let account_json = json_for_script(&serde_json::json!({"xid": xid}).to_string());
    let xid = html_escape(xid);
    let rung = html_escape(rung);
    let passkeys = render_passkeys(passkeys);
    let managed_key = match managed_key {
        AccountManagedKey::Ed25519(public) => format!(
            "<p>Held by IdentiKey</p><p>Ed25519 operational public key (base64url): <code>{}</code></p>",
            html_escape(public)
        ),
        AccountManagedKey::LegacySchnorr =>
            "<p>Held by IdentiKey</p><p>This legacy Schnorr operational key is not usable for the responder.</p>".to_owned(),
        AccountManagedKey::Unavailable => "<p>No operational public key available.</p>".to_owned(),
    };
    shell(
        "Your account — IdentiKey",
        &format!(
            "<h1>Your IdentiKey</h1>\
             <p><a href=\"/account/password\">Password and devices</a></p>\
             <p>Use your passkeys to sign in to apps that use IdentiKey.</p>\
             <dl class=\"facts\">\
             <dt>Account</dt><dd><code>{xid}</code></dd>\
             <dt>Custody</dt><dd>{rung}</dd>\
             <dt>Passkeys</dt><dd>{passkeys}</dd>\
             </dl>\
             {LOCAL_NOTICE}{STATUS_PANEL}\
             <button type=\"button\" id=\"go\">Add a passkey</button>\
             <section id=\"last-access\" aria-labelledby=\"last-access-title\" hidden>\
             <h2 id=\"last-access-title\">Remove your last way to sign in?</h2>\
             <p>You will have no account login left. This does not start account recovery.</p>\
             <button type=\"button\" id=\"confirm-last-access\">Revoke my last account login</button>\
             <button type=\"button\" id=\"cancel-last-access\">Keep this passkey</button></section>\
             <section aria-labelledby=\"managed-key-title\">\
             <h2 id=\"managed-key-title\">Operational key</h2>\
             {managed_key}</section>\
             <p>Keep the passkey. Creating another account will not restore this one.</p>\
             <p><a href=\"/signup\">Create a different account</a></p>\
             {TECHNICAL_DETAILS}\
             <script type=\"application/json\" id=\"account-data\">{account_json}</script>\
             <script>{COMMON_JS}\n{ACCOUNT_JS}</script>"
        ),
    )
}

/// No session: do not create an account.
#[must_use]
pub fn account_signed_out() -> String {
    shell(
        "Your account — IdentiKey",
        "<h1>Your account</h1>\
         <p>This page appears after you create an account and save a passkey.</p>\
         <p><a href=\"/signup\">Create an account</a></p>",
    )
}

fn render_passkeys(passkeys: &[AccountPasskey]) -> String {
    if passkeys.is_empty() {
        return "No passkey saved yet".to_owned();
    }
    let rows = passkeys.iter().map(render_passkey).collect::<String>();
    format!("<ul class=\"passkeys\">{rows}</ul>")
}

fn render_passkey(passkey: &AccountPasskey) -> String {
    let id = html_escape(&passkey.id);
    let nickname = html_escape(passkey.nickname.as_deref().unwrap_or(""));
    let label = passkey
        .nickname
        .as_deref()
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .or(passkey.provider_name.as_deref())
        .unwrap_or("Passkey");
    let label = html_escape(label);
    let icon = passkey.icon.as_deref().map_or_else(String::new, |src| {
        format!("<img src=\"{}\" alt=\"\"/>", html_escape(src))
    });
    let backup = match passkey.backed_up {
        Some(true) => "Backed up",
        Some(false) => "Not backed up",
        None => "Backup unknown",
    };
    let last_used = passkey.last_used.as_deref().map_or_else(
        || "Never used".to_owned(),
        |value| format!("Last used {}", html_escape(value)),
    );
    let here = if passkey.used_here {
        " · On this browser"
    } else {
        ""
    };
    format!(
        "<li class=\"passkey\" data-passkey-id=\"{id}\"><div class=\"passkey-name\">{icon}<span>{label}</span></div>\
         <div class=\"passkey-meta\">{backup} · {last_used}{here}</div>\
         <form class=\"passkey-nickname\"><label>Nickname \
         <input name=\"nickname\" value=\"{nickname}\"/></label>\
         <button type=\"submit\">Save nickname</button></form>\
         <button type=\"button\" class=\"revoke-passkey\">Revoke passkey</button></li>"
    )
}

pub struct DeviceConfirm {
    pub user_code: String,
    pub display_name: String,
}

/// `GET /device`. A missing or rejected code is the type-in form.
/// A prefilled code shows the client and the code. The passkey approves it.
#[must_use]
pub fn device_confirm(confirm: Option<&DeviceConfirm>, rejected: bool) -> String {
    let form = match confirm {
        None => {
            let notice = if rejected {
                "<p id=\"reject\" class=\"status\">That code is not valid.</p>"
            } else {
                ""
            };
            format!(
                "{notice}\
                 <h1>Sign in</h1>\
                 <form method=\"get\" action=\"/device\">\
                 <label for=\"user_code\">Code</label>\
                 <input id=\"user_code\" name=\"user_code\" autocomplete=\"one-time-code\" required/>\
                 <button type=\"submit\">Continue</button>\
                 </form>"
            )
        }
        Some(confirm) => {
            let name = html_escape(&confirm.display_name);
            let code = html_escape(&confirm.user_code);
            let payload = json_for_script(
                &serde_json::json!({
                    "user_code": confirm.user_code,
                })
                .to_string(),
            );
            format!(
                "<h1>Sign in to {name}</h1>\
                 <p class=\"device-code\"><code>{code}</code></p>\
                 {STATUS_PANEL}\
                 <button type=\"button\" id=\"go\">Approve</button>\
                 <button type=\"button\" id=\"deny\" class=\"action\">Cancel</button>\
                 {TECHNICAL_DETAILS}\
                 <script type=\"application/json\" id=\"device\">{payload}</script>\
                 <script>{COMMON_JS}\n{DEVICE_JS}</script>"
            )
        }
    };
    shell("Sign in — IdentiKey", &format!("{LOCAL_NOTICE}{form}"))
}

/// What `GET /group-approval/{request_id}` shows. Every value comes from the
/// stored attempt; text values are escaped here.
pub struct GroupApprovalView<'a> {
    pub request_id: &'a str,
    pub account: &'a str,
    pub group: &'a str,
    pub entry: &'a str,
    pub kind: &'a str,
    pub seq: u64,
    pub key: &'a str,
    pub role: &'a str,
    pub dev: bool,
    pub entry_exp: Option<u64>,
    pub exp: u64,
    /// `pending`, `expired`, `signed`, or `failed`.
    pub standing: &'a str,
    pub reason: Option<&'a str>,
    pub changes: &'a [String],
    /// The stored WebAuthn request options, for a pending `a3` attempt.
    pub options: Option<&'a serde_json::Value>,
}

/// The sentence the page must carry about the chain the caller supplied.
pub const GROUP_APPROVAL_CHAIN_NOTICE: &str = "This describes the entry against the group \
     history that the requester supplied. IdentiKey has not checked that this is the group\u{2019}s \
     current history.";

/// The page's one executed script. The route allows exactly this text by
/// its hash in the page's content security policy.
#[must_use]
pub fn group_approval_script() -> String {
    format!("{COMMON_JS}\n{GROUP_APPROVAL_JS}")
}

/// Hosted consent page of the managed group approval ceremony.
#[must_use]
pub fn group_approval(view: &GroupApprovalView<'_>) -> String {
    let e = html_escape;
    let facts = format!(
        "<dl>\
         <dt>Group</dt><dd><code id=\"group\">{}</code></dd>\
         <dt>Entry</dt><dd><code id=\"entry\">{}</code></dd>\
         <dt>Kind</dt><dd id=\"kind\">{}</dd>\
         <dt>Sequence</dt><dd id=\"seq\">{}</dd>\
         <dt>Account</dt><dd><code id=\"account\">{}</code></dd>\
         <dt>Signing key</dt><dd><code id=\"key\">{}</code></dd>\
         <dt>Signs as</dt><dd id=\"role\">{}</dd>\
         </dl>",
        e(view.group),
        e(view.entry),
        e(view.kind),
        view.seq,
        e(view.account),
        e(view.key),
        e(view.role),
    );
    let dev = if view.dev {
        "<p id=\"dev\" class=\"local\">Development attempt. It has no passkey step and is \
         not a proof of consent.</p>"
    } else {
        ""
    };
    let body = match view.standing {
        "pending" => {
            let changes: String = view
                .changes
                .iter()
                .map(|line| format!("<li>{}</li>", e(line)))
                .collect();
            let lapses = view.entry_exp.map_or_else(
                || "This entry has no expiry.".to_string(),
                |exp| format!("This entry lapses at Unix time {exp}."),
            );
            let action = match view.options {
                Some(options) if !view.dev => {
                    let json = json_for_script(
                        &serde_json::json!({
                            "request_id": view.request_id,
                            "options": options,
                        })
                        .to_string(),
                    );
                    format!(
                        "{STATUS_PANEL}\
                         <button type=\"button\" id=\"go\">Approve with passkey</button>\
                         {TECHNICAL_DETAILS}\
                         <script type=\"application/json\" id=\"approval\">{json}</script>\
                         <script>{}</script>",
                        group_approval_script()
                    )
                }
                _ => String::new(),
            };
            format!(
                "<h2>What this entry does</h2><ul id=\"changes\">{changes}</ul>\
                 <p id=\"lapses\">{lapses} This request lapses at Unix time {}.</p>\
                 <p id=\"chain-notice\">{GROUP_APPROVAL_CHAIN_NOTICE}</p>\
                 <p id=\"custody-notice\">IdentiKey holds this key for your account and signs \
                 with it only after you approve here. Your approval is for this one entry. \
                 It does not mean the group will accept the entry. Once the entry is settled, \
                 the approval cannot be withdrawn.</p>\
                 {action}",
                view.exp
            )
        }
        "signed" => "<p id=\"outcome\">This entry was signed with your key. Nothing more is \
                     needed here.</p>"
            .to_string(),
        "failed" => format!(
            "<p id=\"outcome\">This entry was not signed: with your signature added it is \
             not valid ({}). No signature was released.</p>",
            e(view.reason.unwrap_or("refused"))
        ),
        _ => "<p id=\"outcome\">This request has lapsed. Nothing was signed.</p>".to_string(),
    };
    shell(
        "Approve a group entry — IdentiKey",
        &format!("{LOCAL_NOTICE}<h1>Approve a group entry</h1>{dev}{facts}{body}"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn device_page_names_the_client_and_the_code() {
        let html = device_confirm(
            Some(&DeviceConfirm {
                user_code: "ABCD-EFGH".into(),
                display_name: "Mjolnir CLI".into(),
            }),
            false,
        );
        assert!(html.contains("Sign in to Mjolnir CLI"));
        assert!(html.contains("ABCD-EFGH"));
        assert!(html.contains(">Approve</button>"));
        assert!(!html.contains("checkbox"));
        assert!(!html.contains("must match"));
        assert!(!html.contains("base58btc"));
        assert!(!html.contains("Signed in"));
        let rejected = device_confirm(None, true);
        assert!(rejected.contains("That code is not valid."));
        assert!(!rejected.contains(">Approve</button>"));
    }

    #[test]
    fn managed_key_visibility_escapes_public_text_and_handles_absence() {
        let html = account(
            "xid",
            "Managed (C2)",
            &AccountManagedKey::Ed25519("<key>&".into()),
            &[],
        );
        assert!(html.contains("&lt;key&gt;&amp;"));
        assert!(!html.contains("<key>"));
        let absent = account(
            "xid",
            "Self-custody (C3)",
            &AccountManagedKey::Unavailable,
            &[],
        );
        assert!(absent.contains("No operational public key available."));
        assert!(!absent.contains("Held by IdentiKey"));
    }

    #[test]
    fn account_page_shows_xid_and_not_a_sub() {
        let html = account(
            "abc123",
            "Managed (C2)",
            &AccountManagedKey::Unavailable,
            &[AccountPasskey {
                id: "test-passkey".into(),
                nickname: None,
                provider_name: None,
                icon: None,
                backed_up: Some(false),
                last_used: None,
                used_here: false,
            }],
        );
        assert!(html.contains("abc123"));
        assert!(html.contains("Managed (C2)"));
        assert!(html.contains("Passkey"));
        assert!(!html.contains("pairwise"));
        assert!(signup().contains("/account"));
    }

    /// The recovery UI lives in pages-*.js/css. Those files existed for a
    /// week without being embedded, so pin the wiring and the ids they use.
    #[test]
    fn hosted_pages_embed_recovery_ui() {
        let login = passkey_login(r#"{"session":"s","publicKey":{}}"#, &[], false);
        assert!(!login.contains("device-passkeys"));
        let remembered = passkey_login(
            r#"{"session":"s","publicKey":{}}"#,
            &["1Password".into(), "Desk <mac>".into()],
            false,
        );
        assert!(remembered.contains("This browser has used 1Password and Desk &lt;mac&gt;."));
        assert!(!remembered.contains("Desk <mac>"));
        for id in [
            "status",
            "status-title",
            "status-description",
            "technical",
            "technical-message",
            "passkey-help",
            "local-notice",
            "signup",
            "go",
            "ceremony",
        ] {
            assert!(login.contains(&format!("id=\"{id}\"")), "login lacks #{id}");
        }
        assert!(login.contains("function showFailure"));
        assert!(login.contains("async function freshOptions"));
        let signup = signup();
        for id in ["status", "technical", "back", "go", "local-notice"] {
            assert!(
                signup.contains(&format!("id=\"{id}\"")),
                "signup lacks #{id}"
            );
        }
        assert!(signup.contains("/webauthn/register/begin"));
        assert!(signup.contains(".secondary-path"));
    }

    #[test]
    fn passkey_legibility_uses_nickname_before_provider_and_escapes_both() {
        let html = account(
            "abc123",
            "Managed (C2)",
            &AccountManagedKey::Unavailable,
            &[AccountPasskey {
                id: "test-passkey".into(),
                nickname: Some("  Work <key>  ".into()),
                provider_name: Some("Provider <ignored>".into()),
                icon: Some("data:image/svg+xml;base64,PHN2Zy8+\" onerror=\"x".into()),
                backed_up: Some(true),
                last_used: Some("2026-09-27 12:34:56 +00:00".into()),
                used_here: true,
            }],
        );
        assert!(html.contains("On this browser"));
        assert!(html.contains("Work &lt;key&gt;"));
        assert!(!html.contains("Provider &lt;ignored&gt;"));
        assert!(html.contains("&quot; onerror=&quot;x"));
        assert!(html.contains("Backed up"));
        assert!(html.contains("Last used 2026-09-27"));
    }

    #[test]
    fn passkey_legibility_unknown_aaguid_falls_back_to_passkey() {
        let html = account(
            "abc123",
            "Managed (C2)",
            &AccountManagedKey::Unavailable,
            &[AccountPasskey {
                id: "test-passkey".into(),
                nickname: None,
                provider_name: None,
                icon: None,
                backed_up: Some(false),
                last_used: None,
                used_here: false,
            }],
        );
        assert!(html.contains("<span>Passkey</span>"));
        assert!(html.contains("Not backed up · Never used"));
    }

    #[test]
    fn passkey_legibility_unknown_backup_is_distinct_from_stored_false() {
        for (backed_up, expected) in [
            (None, "Backup unknown"),
            (Some(false), "Not backed up"),
            (Some(true), "Backed up"),
        ] {
            let html = account(
                "abc123",
                "Managed (C2)",
                &AccountManagedKey::Unavailable,
                &[AccountPasskey {
                    id: "test-passkey".into(),
                    nickname: None,
                    provider_name: None,
                    icon: None,
                    backed_up,
                    last_used: None,
                    used_here: false,
                }],
            );
            assert!(html.contains(&format!("{expected} · Never used")));
            assert_eq!(html.contains("Backup unknown"), backed_up.is_none());
            assert_eq!(html.contains("Not backed up"), backed_up == Some(false));
        }
    }

    #[test]
    fn passkey_legibility_escapes_provider_metadata_without_a_nickname() {
        let html = account(
            "abc123",
            "Managed (C2)",
            &AccountManagedKey::Unavailable,
            &[AccountPasskey {
                id: "test-passkey".into(),
                nickname: None,
                provider_name: Some("Provider <unsafe> & friends".into()),
                icon: None,
                backed_up: Some(false),
                last_used: None,
                used_here: false,
            }],
        );
        assert!(html.contains("Provider &lt;unsafe&gt; &amp; friends"));
        assert!(!html.contains("Provider <unsafe>"));
    }
}
