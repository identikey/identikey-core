//! Native browser approval (`identikey-browser-approval-v1`).
//!
//! Mounted at `/native-approval` only when `IDENTIKEY_NATIVE_APPROVAL` is
//! exactly `1`. Unset is 404 for the whole path. Any other value fails boot.
//!
//! Lock order, in every handler that locks both rows: the ticket row, then
//! the request row. `approve` and `deny` lock the ticket, then the request.
//! `attach` does the same. `claim` locks only the ticket. `cancel` and
//! `complete` lock the ticket when the request holds one, then the request.
//! `status` takes no row lock. A deadlock (`40P01`) is `503 busy`. Postgres
//! `55P03` is the same answer.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Router;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use identikey_auth::browser_approval::{
    verify_approval, ApprovalSignature, ApprovalTranscript, ApprovalUse, PURPOSE_FIRST_PARTY,
    PURPOSE_OIDC,
};
use identikey_auth::key::ClassicalSignature;
use identikey_auth::ClassicalAlg;
use identikey_keys::native_authority::{Authority, NativeAuthority, StoreError as AuthorityError};
use identikey_keys::{KeysStore, Xid};
use identikey_oidc::{AuthorizeError, AuthorizeQuery, PendingAuthorization, Provider};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::account::AccountSessions;
use crate::BoxError;

pub const FLAG: &str = "IDENTIKEY_NATIVE_APPROVAL";
pub const BASE: &str = "/native-approval";
const BIND_COOKIE: &str = "__Host-identikey-bind";
const TICKET_TTL: u64 = 120;
const ATTACH_WINDOW: u64 = 300;
const REQUEST_TTL: u64 = 600;
const LOCK_TIMEOUT: &str = "2s";
const RATE_LIMIT: i64 = 30;
const RATE_WINDOW: u64 = 60;
/// Approve attempts on one ticket. The standard has no code for the cap,
/// so the attempt that reaches it cancels the ticket and returns `cancelled`.
const APPROVE_CAP: i32 = 8;
const PARKED_PER_SOURCE: i64 = 8;

pub fn flag_from_env(raw: Option<&str>) -> Result<bool, BoxError> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(format!("{FLAG} must be unset or exactly 1").into()),
    }
}

#[derive(Clone)]
pub struct NativeApproval {
    pub store: KeysStore,
    pub provider: Arc<Provider>,
    pub accounts: Arc<AccountSessions>,
    pub issuer: String,
    /// When set, `now()` returns this unix second instead of the clock.
    pub now_override: Arc<std::sync::atomic::AtomicU64>,
    /// Test switch. When set, completion commits and then reports start-again
    /// without minting. Production leaves it false.
    pub fail_issue: Arc<std::sync::atomic::AtomicBool>,
}

impl NativeApproval {
    fn now(&self) -> u64 {
        let forced = self.now_override.load(std::sync::atomic::Ordering::Relaxed);
        if forced != 0 {
            return forced;
        }
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0)
    }

    pub fn router(self) -> Router {
        Router::new()
            .route("/native-approval/tickets", post(mint))
            .route("/native-approval/tickets/{tkt}", get(read_ticket))
            .route("/native-approval/approve", post(approve))
            .route("/native-approval/deny", post(deny))
            .route("/native-approval/requests", post(create_request))
            .route("/native-approval/claim", post(claim))
            .route("/native-approval/park", post(park_from_query))
            .route("/native-approval/attach", post(attach).get(attach_page))
            .route("/native-approval/status", post(status))
            .route("/native-approval/cancel", post(cancel))
            .route("/native-approval/complete", post(complete))
            .route("/native-approval", get(wait_page))
            .with_state(self)
    }
}

pub fn with_native_approval(app: Router, approval: Option<NativeApproval>) -> Router {
    let Some(approval) = approval else {
        let off = || async { StatusCode::NOT_FOUND };
        return app.merge(
            Router::new()
                .route(BASE, any(off))
                .route(&format!("{BASE}/"), any(off))
                .route(&format!("{BASE}/{{*rest}}"), any(off)),
        );
    };
    app.merge(approval.router())
}

pub async fn command(args: &[String]) -> Result<(), BoxError> {
    match args.first().map(String::as_str) {
        Some("prune") => {
            let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required")?;
            let store = KeysStore::connect(&url).await?;
            let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
            let n = prune(store.pool(), now).await?;
            println!("deleted {n}");
            Ok(())
        }
        #[cfg(debug_assertions)]
        Some("load-history") => load_history_dev(args).await,
        _ => Err(
            "usage: identikey-server native-approval prune"
                .into(),
        ),
    }
}

/// Retention pinned for section 9.
///
/// Account sessions and authorization codes live in process memory, so
/// prune cannot see them. A provenance row is kept while a refresh
/// session references it. An issued code is kept until 600s (code) plus
/// 3600s (access token) after the provenance row was written, unless a
/// refresh session still points at it. A first-party provenance row with
/// neither is kept for 24h, the account-session lifetime. Anything else
/// with no lineage is deleted 60s after it was written, so a prune cannot
/// remove evidence while issuance after the completion commit is still
/// in progress. A request transcript is deleted only after its provenance
/// row is gone. Tickets in a terminal state older than a day are deleted
/// once no request still points at them.
pub async fn prune(pool: &sqlx::PgPool, now: u64) -> Result<u64, sqlx::Error> {
    let issuance_grace = now.saturating_sub(60);
    let session_grace = now.saturating_sub(86_400);
    let token_window = now.saturating_sub(600 + 3600);
    let day = now.saturating_sub(86_400);
    let mut tx = pool.begin().await?;
    sqlx::query(
        "DELETE FROM native_approval_issued i
         USING native_approval_provenance p
         WHERE i.provenance_id = p.id
           AND p.created_at < to_timestamp($1)
           AND NOT EXISTS (
             SELECT 1 FROM oidc_refresh_sessions r WHERE r.provenance_id = p.id
           )",
    )
    .bind(token_window as i64)
    .execute(&mut *tx)
    .await?;
    let provenance = sqlx::query(
        "DELETE FROM native_approval_provenance p
         WHERE p.created_at < to_timestamp($1)
           AND NOT EXISTS (
             SELECT 1 FROM oidc_refresh_sessions r WHERE r.provenance_id = p.id
           )
           AND NOT EXISTS (
             SELECT 1 FROM native_approval_issued i WHERE i.provenance_id = p.id
           )
           AND (
             p.purpose <> 'first-party-session'
             OR p.created_at < to_timestamp($2)
           )",
    )
    .bind(issuance_grace as i64)
    .bind(session_grace as i64)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let requests = sqlx::query(
        "DELETE FROM native_approval_requests r
         WHERE (
             r.state IN ('created', 'attached', 'approved')
             AND COALESCE(r.exp, extract(epoch FROM r.created_at)::bigint) < $3
             AND NOT EXISTS (
               SELECT 1 FROM native_approval_provenance p WHERE p.req = r.req
             )
           )
           OR (
             r.transcript IS NULL
             AND r.state IN ('created', 'expired', 'cancelled', 'denied')
             AND r.created_at < to_timestamp($1)
           )
           OR (
             r.transcript IS NOT NULL
             AND r.state IN ('completed', 'failed', 'denied', 'expired', 'cancelled')
             AND r.created_at < to_timestamp($2)
             AND NOT EXISTS (
               SELECT 1 FROM native_approval_provenance p WHERE p.req = r.req
             )
           )",
    )
    .bind(day as i64)
    .bind(issuance_grace as i64)
    .bind(now as i64)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    let tickets = sqlx::query(
        "DELETE FROM native_approval_tickets t
         WHERE (
             (
               t.state IN ('minted', 'claimed', 'attached')
               AND t.exp < $2
             )
             OR (
               t.state IN ('expired', 'cancelled', 'used')
               AND t.created_at < to_timestamp($1)
             )
           )
           AND NOT EXISTS (
             SELECT 1 FROM native_approval_requests r WHERE r.tkt = t.tkt
           )",
    )
    .bind(day as i64)
    .bind(now as i64)
    .execute(&mut *tx)
    .await?
    .rows_affected();
    sqlx::query("DELETE FROM native_approval_rate WHERE at < $1")
        .bind(day as i64)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(provenance + requests + tickets)
}

/// The approving key is still on an active head. A missing provenance row
/// is not authorized. A store error leaves the session: prune and refresh
/// must not treat an outage as a revocation.
pub async fn provenance_still_authorized(pool: &sqlx::PgPool, id: Uuid) -> bool {
    let row: Result<Option<(Vec<u8>, String, Vec<u8>)>, sqlx::Error> = sqlx::query_as(
        "SELECT xid, key_alg, key_bytes FROM native_approval_provenance WHERE id = $1",
    )
    .bind(id)
    .fetch_optional(pool)
    .await;
    let row = match row {
        Ok(row) => row,
        Err(_) => return true,
    };
    let Some((xid, alg, key)) = row else {
        return false;
    };
    let Ok(xid) = <[u8; 32]>::try_from(xid.as_slice()) else {
        return false;
    };
    let now = unix_now();
    let Ok(authority) = NativeAuthority::new(pool.clone())
        .authority_snapshot(&xid, now, true)
        .await
    else {
        return true;
    };
    authority.permits(&alg, &key, "auth", now)
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn unb64(text: &str) -> Result<Vec<u8>, ()> {
    URL_SAFE_NO_PAD.decode(text).map_err(|_| ())
}

fn take_json<T: for<'a> Deserialize<'a>>(body: Result<Json<T>, JsonRejection>) -> Result<T, Response> {
    match body {
        Ok(Json(value)) => Ok(value),
        Err(_) => Err(json_err(StatusCode::BAD_REQUEST, "malformed")),
    }
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

/// `key-not-authorized` only after `ast` matches the head of an active
/// identity. Every other authority outcome is `stale-state`.
fn authority_refusal(
    authority: &Authority,
    ast: &[u8],
    alg: &str,
    key: &[u8],
    now: u64,
) -> Option<&'static str> {
    let matched = matches!(authority, Authority::Active { state, .. } if state.as_slice() == ast);
    if !matched {
        return Some("stale-state");
    }
    if !authority.permits(alg, key, "auth", now) {
        return Some("key-not-authorized");
    }
    None
}

fn text_ok(value: &str) -> Result<(), &'static str> {
    if value.len() > 2048 {
        return Err("text-length");
    }
    if !unicode_normalization::is_nfc(value) {
        return Err("not-canonical");
    }
    Ok(())
}

fn is_lock_timeout(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "55P03" || code == "40P01")
}

fn is_unique(err: &sqlx::Error) -> bool {
    err.as_database_error()
        .and_then(|db| db.code())
        .is_some_and(|code| code == "23505")
}

/// A lock wait or a deadlock is `503 busy`. Any other store error is 500.
/// Neither is `bad-secret`: that code makes the page drop a live sign-in.
fn store_err(err: &sqlx::Error) -> Response {
    if is_lock_timeout(err) {
        json_err(StatusCode::SERVICE_UNAVAILABLE, "busy")
    } else {
        StatusCode::INTERNAL_SERVER_ERROR.into_response()
    }
}

/// The six browser calls require `Sec-Fetch-Site: same-origin` or an
/// `Origin` equal to this issuer. A call with neither is refused. The
/// desktop app does not call these routes.
fn cross_site(headers: &HeaderMap, issuer: &str) -> Option<Response> {
    let site = headers.get("sec-fetch-site").and_then(|v| v.to_str().ok());
    let origin = headers.get(header::ORIGIN).and_then(|v| v.to_str().ok());
    let origin_ok = origin.is_some_and(|origin| {
        let expected = url::Url::parse(issuer).ok().map(|url| url.origin());
        let got = url::Url::parse(origin).ok().map(|url| url.origin());
        expected.is_some() && got == expected
    });
    if site == Some("same-origin") || origin_ok {
        return None;
    }
    Some(json_err(StatusCode::FORBIDDEN, "cross-site"))
}

fn terminal_request(state: &str) -> bool {
    matches!(state, "denied" | "cancelled" | "expired" | "failed" | "completed")
}

/// Lock the XID value for this transaction, including when no authority row exists.
async fn lock_xid(tx: &mut sqlx::Transaction<'_, sqlx::Postgres>, xid: &[u8; 32]) -> Result<(), Response> {
    let k1 = i32::from_be_bytes([xid[0], xid[1], xid[2], xid[3]]);
    let k2 = i32::from_be_bytes([xid[4], xid[5], xid[6], xid[7]]);
    match sqlx::query("SELECT pg_advisory_xact_lock($1, $2)")
        .bind(k1)
        .bind(k2)
        .execute(&mut **tx)
        .await
    {
        Ok(_) => Ok(()),
        Err(err) if is_lock_timeout(&err) => Err(json_err(StatusCode::SERVICE_UNAVAILABLE, "busy")),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR.into_response()),
    }
}

fn approval_redirect(uri: &str, code: &str, state: Option<&str>) -> Result<String, ()> {
    let mut parsed = url::Url::parse(uri).map_err(|_| ())?;
    {
        let mut pairs = parsed.query_pairs_mut();
        pairs.append_pair("code", code);
        if let Some(state) = state {
            pairs.append_pair("state", state);
        }
    }
    Ok(parsed.to_string())
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn same_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in left.iter().zip(right) {
        diff |= a ^ b;
    }
    diff == 0
}

fn random(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    let mut file = std::fs::File::open("/dev/urandom").expect("os random");
    std::io::Read::read_exact(&mut file, &mut buf).expect("os random");
    buf
}

fn json_err(status: StatusCode, error: &str) -> Response {
    (status, Json(json!({ "error": error }))).into_response()
}

fn bearer(headers: &HeaderMap) -> Result<Vec<u8>, Response> {
    let Some(value) = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()) else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "bad-secret"));
    };
    let Some(token) = value.strip_prefix("Bearer ") else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "bad-secret"));
    };
    URL_SAFE_NO_PAD
        .decode(token)
        .map_err(|_| json_err(StatusCode::BAD_REQUEST, "malformed"))
}

fn cookie_secret(headers: &HeaderMap) -> Option<Vec<u8>> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    for part in raw.split(';') {
        let part = part.trim();
        let Some((name, value)) = part.split_once('=') else {
            continue;
        };
        if name == BIND_COOKIE {
            return unb64(value).ok();
        }
    }
    None
}

fn set_bind_cookie(secret: &[u8]) -> HeaderMap {
    let mut headers = HeaderMap::new();
    let value = format!(
        "{BIND_COOKIE}={}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=600",
        b64(secret)
    );
    if let Ok(parsed) = value.parse() {
        headers.insert(header::SET_COOKIE, parsed);
    }
    headers
}

async fn admit(pool: &sqlx::PgPool, source: &[u8], now: u64) -> Result<(), Response> {
    let window = now.saturating_sub(RATE_WINDOW) as i64;
    sqlx::query("DELETE FROM native_approval_rate WHERE at < $1")
        .bind(window)
        .execute(pool)
        .await
        .map_err(|_| json_err(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM native_approval_rate WHERE source_hash = $1 AND at >= $2",
    )
    .bind(source)
    .bind(window)
    .fetch_one(pool)
    .await
    .map_err(|_| json_err(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    if count >= RATE_LIMIT {
        return Err(json_err(StatusCode::TOO_MANY_REQUESTS, "rate-limited"));
    }
    sqlx::query("INSERT INTO native_approval_rate (source_hash, at) VALUES ($1, $2)")
        .bind(source)
        .bind(now as i64)
        .execute(pool)
        .await
        .map_err(|_| json_err(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    Ok(())
}

/// The socket peer. Hosted routes read `X-Forwarded-For` with no trusted
/// proxy list. This cap does not: a caller must not choose its own source.
/// The process serves with `into_make_service_with_connect_info`, which is
/// what inserts `ConnectInfo`. A request that lacks it never reaches this
/// handler, so there is no shared `"unknown"` bucket. A deployment behind
/// a reverse proxy needs a trusted-proxy setting before this peer is the client.
fn source_of(peer: std::net::SocketAddr) -> [u8; 32] {
    sha256(peer.ip().to_string().as_bytes())
}

#[derive(Deserialize)]
struct MintBody {
    xid: String,
    mode: String,
}

async fn mint(
    State(svc): State<NativeApproval>,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    body: Result<Json<MintBody>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if body.mode != "local" {
        return json_err(StatusCode::BAD_REQUEST, "mode");
    }
    let Ok(xid) = Xid::parse(&body.xid) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    let now = svc.now();
    if let Err(resp) = admit(svc.store.pool(), &source_of(peer), now).await {
        return resp;
    }
    let tkt = random(16);
    let app_secret = random(32);
    let attach_secret = random(32);
    let exp = now + TICKET_TTL;
    if sqlx::query(
        "INSERT INTO native_approval_tickets
            (tkt, xid, app_secret_hash, attach_secret_hash, state, exp)
         VALUES ($1, $2, $3, $4, 'minted', $5)",
    )
    .bind(tkt.as_slice())
    .bind(xid.as_bytes().as_slice())
    .bind(sha256(&app_secret).as_slice())
    .bind(sha256(&attach_secret).as_slice())
    .bind(exp as i64)
    .execute(svc.store.pool())
    .await
    .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    no_store(
        (
            StatusCode::CREATED,
            Json(json!({
                "tkt": b64(&tkt),
                "app_secret": b64(&app_secret),
                "attach_secret": b64(&attach_secret),
                "exp": exp,
            })),
        )
            .into_response(),
    )
}

async fn load_ticket(
    pool: &sqlx::PgPool,
    tkt: &[u8],
    app_secret: &[u8],
) -> Result<(String, i64, i32, Vec<u8>), Response> {
    let row: Option<(String, i64, i32, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT state, exp, mismatch_count, app_secret_hash, xid
         FROM native_approval_tickets WHERE tkt = $1",
    )
    .bind(tkt)
    .fetch_optional(pool)
    .await
    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())?;
    let Some((state, exp, mismatches, hash, xid)) = row else {
        return Err(json_err(StatusCode::UNAUTHORIZED, "bad-secret"));
    };
    if !same_bytes(hash.as_slice(), &sha256(app_secret)) {
        return Err(json_err(StatusCode::UNAUTHORIZED, "bad-secret"));
    }
    let _ = xid;
    Ok((state, exp, mismatches, hash))
}

async fn read_ticket(
    State(svc): State<NativeApproval>,
    axum::extract::Path(tkt_text): axum::extract::Path<String>,
    headers: HeaderMap,
) -> Response {
    let Ok(tkt) = unb64(&tkt_text) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    if tkt.len() != 16 {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    }
    let app_secret = match bearer(&headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let (mut state, exp, _, _) = match load_ticket(svc.store.pool(), &tkt, &app_secret).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    let now = svc.now();
    // An unattached ticket expires 120s after mint. Once a request is
    // attached, the window is that request's `exp`.
    if !matches!(state.as_str(), "cancelled" | "expired" | "used" | "attached") && (exp as u64) < now
    {
        if sqlx::query(
            "UPDATE native_approval_tickets SET state = 'expired' WHERE tkt = $1 AND state = $2",
        )
        .bind(&tkt)
        .bind(&state)
        .execute(svc.store.pool())
        .await
        .is_err()
        {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        state = "expired".into();
    }
    let row: Result<Option<(String, String, Vec<u8>, Vec<u8>, Vec<u8>, Option<i64>, Option<i64>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<Vec<u8>>)>, sqlx::Error> = sqlx::query_as(
        "SELECT state, purpose, srv, req, bind, iat, exp, client_id, redirect_uri, code_challenge, scope, nonce, rp_state
         FROM native_approval_requests WHERE tkt = $1",
    )
    .bind(&tkt)
    .fetch_optional(svc.store.pool())
    .await;
    let row = match row {
        Ok(row) => row,
        Err(err) => return store_err(&err),
    };
    let Some((mut request_state, purpose, srv, req, bind, iat, request_exp, client_id, redirect, challenge, scope, nonce, rp_state)) = row else {
        return no_store(Json(json!({
            "ticket_state": state,
            "request_state": Value::Null,
            "exp": exp,
        })).into_response());
    };
    if matches!(request_state.as_str(), "attached" | "approved")
        && request_exp.unwrap_or(exp) < now as i64
    {
        if sqlx::query(
            "UPDATE native_approval_requests SET state = 'expired' WHERE req = $1 AND state = $2",
        )
        .bind(&req)
        .bind(&request_state)
        .execute(svc.store.pool())
        .await
        .is_err()
        {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        if sqlx::query(
            "UPDATE native_approval_tickets SET state = 'expired' WHERE tkt = $1 AND state = 'attached'",
        )
        .bind(&tkt)
        .execute(svc.store.pool())
        .await
        .is_err()
        {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        request_state = "expired".into();
        state = "expired".into();
    }
    let mut body = json!({
        "ticket_state": state,
        "request_state": request_state,
        "exp": request_exp.unwrap_or(exp),
        "iss": svc.issuer,
        "purpose": purpose,
        "mode": "local",
        "req": b64(&req),
        "srv": b64(&srv),
        "tkt": b64(&tkt),
        "bind": b64(&bind),
        "iat": iat,
    });
    if purpose == PURPOSE_OIDC {
        let mut oidc = json!({
            "client_id": client_id,
            "redirect_uri": redirect,
            "code_challenge": challenge,
            "scope": scope,
        });
        if let Some(nonce) = nonce {
            oidc["nonce"] = json!(nonce);
        }
        if let Some(rp) = rp_state {
            oidc["rp_state"] = json!(b64(&rp));
        }
        body["oidc"] = oidc;
    }
    no_store(Json(body).into_response())
}

/// Counted approve refusals. The eighth one cancels the ticket and the
/// attached request in this same transaction.
async fn finish_counted(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    tkt: &[u8],
    attempts: i32,
    status: StatusCode,
    code: &'static str,
) -> Response {
    let next = attempts.saturating_add(1);
    if next >= APPROVE_CAP {
        let ticket = sqlx::query(
            "UPDATE native_approval_tickets
             SET state = 'cancelled', approve_attempts = $2
             WHERE tkt = $1 AND state IN ('minted', 'claimed', 'attached')",
        )
        .bind(tkt)
        .bind(next)
        .execute(&mut *tx)
        .await;
        let request = sqlx::query(
            "UPDATE native_approval_requests SET state = 'cancelled'
             WHERE tkt = $1 AND state IN ('created', 'attached', 'approved')",
        )
        .bind(tkt)
        .execute(&mut *tx)
        .await;
        if ticket.is_err() || request.is_err() || tx.commit().await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return json_err(StatusCode::CONFLICT, "cancelled");
    }
    if sqlx::query("UPDATE native_approval_tickets SET approve_attempts = $2 WHERE tkt = $1")
        .bind(tkt)
        .bind(next)
        .execute(&mut *tx)
        .await
        .is_err()
        || tx.commit().await.is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    json_err(status, code)
}

#[derive(Deserialize)]
struct ApproveBody {
    tkt: String,
    transcript: String,
    sig: String,
}

async fn approve(
    State(svc): State<NativeApproval>,
    headers: HeaderMap,
    body: Result<Json<ApproveBody>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let app_secret = match bearer(&headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Ok(tkt) = unb64(&body.tkt) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    if tkt.len() != 16 {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    }
    let Ok(transcript_bytes) = unb64(&body.transcript) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    let Ok(sig_bytes) = unb64(&body.sig) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    // The secret is checked before the row lock, so a caller who has only
    // seen `tkt` cannot hold the connection in a lock wait.
    let preview: Option<Vec<u8>> = match sqlx::query_scalar(
        "SELECT app_secret_hash FROM native_approval_tickets WHERE tkt = $1",
    )
    .bind(&tkt)
    .fetch_optional(svc.store.pool())
    .await
    {
        Ok(row) => row,
        Err(err) => return store_err(&err),
    };
    let Some(preview) = preview else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    if !same_bytes(&preview, &sha256(&app_secret)) {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    let mut tx = match svc.store.pool().begin().await {
        Ok(tx) => tx,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let ticket: Option<(String, i64, i32, i32, Vec<u8>, Vec<u8>)> = match sqlx::query_as(
        "SELECT state, exp, mismatch_count, approve_attempts, app_secret_hash, xid
         FROM native_approval_tickets WHERE tkt = $1 FOR UPDATE",
    )
    .bind(&tkt)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) => return store_err(&err),
    };
    let Some((state, exp, mismatches, attempts, hash, declared)) = ticket else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    if !same_bytes(hash.as_slice(), &sha256(&app_secret)) {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    let now = svc.now();
    // A stored approval, completion, denial, or failure is answered before
    // the ticket's own cancelled or expired state, and it does not count
    // toward the approve cap. A completed request keeps its 200 after `exp`.
    if let Some(answer) = stored_approval_answer(&mut tx, &tkt, &transcript_bytes, now).await {
        return answer;
    };
    if state == "cancelled" {
        return json_err(StatusCode::CONFLICT, "cancelled");
    }
    if state == "attached" {
        let window: Result<Option<i64>, sqlx::Error> = sqlx::query_scalar(
            "SELECT exp FROM native_approval_requests WHERE tkt = $1 AND state IN ('attached', 'approved')",
        )
        .bind(&tkt)
        .fetch_optional(&mut *tx)
        .await;
    let window = match window {
        Ok(row) => row,
        Err(err) => return store_err(&err),
    };
        if let Some(window) = window {
            if (window as u64) < now {
                let request = sqlx::query(
                    "UPDATE native_approval_requests SET state = 'expired'
                     WHERE tkt = $1 AND state IN ('attached', 'approved')",
                )
                .bind(&tkt)
                .execute(&mut *tx)
                .await;
                let ticket = sqlx::query(
                    "UPDATE native_approval_tickets SET state = 'expired' WHERE tkt = $1 AND state = 'attached'",
                )
                .bind(&tkt)
                .execute(&mut *tx)
                .await;
                if request.is_err() || ticket.is_err() || tx.commit().await.is_err() {
                    return StatusCode::INTERNAL_SERVER_ERROR.into_response();
                }
                return json_err(StatusCode::CONFLICT, "expired");
            }
        }
    } else if (exp as u64) < now || state == "expired" {
        let ticket = sqlx::query(
            "UPDATE native_approval_tickets SET state = 'expired'
             WHERE tkt = $1 AND state NOT IN ('cancelled', 'used', 'expired')",
        )
        .bind(&tkt)
        .execute(&mut *tx)
        .await;
        if ticket.is_err() || tx.commit().await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return json_err(StatusCode::CONFLICT, "expired");
    }
    if state != "attached" {
        return json_err(StatusCode::CONFLICT, "not-attached");
    }
    let transcript = match ApprovalTranscript::from_bytes(&transcript_bytes) {
        Ok(t) => t,
        Err(_) => {
            return finish_counted(
                tx,
                &tkt,
                attempts,
                StatusCode::BAD_REQUEST,
                "bad-transcript",
            )
            .await;
        }
    };
    let signature = match transcript.key.alg_tag() {
        "ml-dsa-87" => ApprovalSignature::MlDsa87(sig_bytes),
        other => {
            let Ok(alg) = ClassicalAlg::from_tag(other) else {
                return finish_counted(
                    tx,
                    &tkt,
                    attempts,
                    StatusCode::BAD_REQUEST,
                    "bad-transcript",
                )
                .await;
            };
            ApprovalSignature::Classical(ClassicalSignature { alg, bytes: sig_bytes })
        }
    };
    let stored = match load_attached(&mut tx, &tkt).await {
        Ok(row) => row,
        Err(resp) => return resp,
    };
    if !fields_match(&svc.issuer, &transcript, &stored, &tkt) {
        return bump_mismatch(tx, &tkt, mismatches).await;
    }
    if transcript.xid.as_slice() != declared.as_slice() {
        return finish_counted(tx, &tkt, attempts, StatusCode::CONFLICT, "xid-mismatch").await;
    }
    let xid_bytes: [u8; 32] = match declared.as_slice().try_into() {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if let Err(resp) = lock_xid(&mut tx, &xid_bytes).await {
        return resp;
    }
    let authority = match NativeAuthority::authority_for_update(&mut tx, &xid_bytes, now, true).await {
        Ok(a) => a,
        Err(AuthorityError::Busy) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy"),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if let Some(code) = authority_refusal(
        &authority,
        &transcript.authority_state,
        transcript.key.alg_tag(),
        transcript.key.bytes(),
        now,
    ) {
        return finish_counted(tx, &tkt, attempts, StatusCode::CONFLICT, code).await;
    }
    if verify_approval(&transcript_bytes, &signature).is_err() {
        return finish_counted(tx, &tkt, attempts, StatusCode::CONFLICT, "bad-signature").await;
    }
    let req = stored.req.clone();
    let updated = sqlx::query(
        "UPDATE native_approval_requests
         SET state = 'approved', transcript = $2, sig_alg = $3, sig = $4, xid = $5
         WHERE req = $1 AND state = 'attached'",
    )
    .bind(&req)
    .bind(&transcript_bytes)
    .bind(signature.alg_tag())
    .bind(signature.bytes())
    .bind(xid_bytes.as_slice())
    .execute(&mut *tx)
    .await;
    let updated = match updated {
        Ok(updated) => updated,
        Err(err) => return store_err(&err),
    };
    if updated.rows_affected() == 0 {
        if let Some(answer) = stored_approval_answer(&mut tx, &tkt, &transcript_bytes, now).await {
            return answer;
        }
        return json_err(StatusCode::CONFLICT, "not-attached");
    }
    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(json!({ "state": "approved" })).into_response()
}

struct Attached {
    req: Vec<u8>,
    purpose: String,
    srv: Vec<u8>,
    bind: Vec<u8>,
    iat: i64,
    exp: i64,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    scope: Option<String>,
    nonce: Option<String>,
    rp_state: Option<Vec<u8>>,
}

async fn load_attached(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tkt: &[u8],
) -> Result<Attached, Response> {
    let row: Option<(Vec<u8>, String, Vec<u8>, Vec<u8>, i64, i64, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<Vec<u8>>)> = sqlx::query_as(
        "SELECT req, purpose, srv, bind, iat, exp, client_id, redirect_uri, code_challenge, scope, nonce, rp_state
         FROM native_approval_requests WHERE tkt = $1 AND state = 'attached' FOR UPDATE",
    )
    .bind(tkt)
    .fetch_optional(&mut **tx)
    .await
    .map_err(|err| store_err(&err))?;
    let Some((req, purpose, srv, bind, iat, exp, client_id, redirect_uri, code_challenge, scope, nonce, rp_state)) = row else {
        let other: Option<String> = match sqlx::query_scalar(
            "SELECT state FROM native_approval_requests WHERE tkt = $1",
        )
        .bind(tkt)
        .fetch_optional(&mut **tx)
        .await
        {
            Ok(row) => row,
            Err(err) => return Err(store_err(&err)),
        };
        let code = match other.as_deref() {
            Some("cancelled") | None => "cancelled",
            Some("expired") => "expired",
            Some("denied") => "denied",
            Some("failed") => "failed",
            Some("approved") | Some("completed") => "not-attached",
            _ => "not-attached",
        };
        return Err(json_err(StatusCode::CONFLICT, code));
    };
    Ok(Attached {
        req,
        purpose,
        srv,
        bind,
        iat,
        exp,
        client_id,
        redirect_uri,
        code_challenge,
        scope,
        nonce,
        rp_state,
    })
}

fn fields_match(issuer: &str, transcript: &ApprovalTranscript, stored: &Attached, tkt: &[u8]) -> bool {
    if transcript.issuer != issuer
        || transcript.request_id.as_slice() != stored.req.as_slice()
        || transcript.server_random.as_slice() != stored.srv.as_slice()
        || transcript.ticket_id.as_slice() != tkt
        || transcript.bind.as_slice() != stored.bind.as_slice()
        || transcript.issued_at != stored.iat as u64
        || transcript.expires_at != stored.exp as u64
    {
        return false;
    }
    match (&transcript.use_for, stored.purpose.as_str()) {
        (ApprovalUse::FirstPartySession, PURPOSE_FIRST_PARTY) => true,
        (ApprovalUse::OidcAuthorization(oidc), PURPOSE_OIDC) => {
            oidc.client_id == stored.client_id.clone().unwrap_or_default()
                && oidc.redirect_uri == stored.redirect_uri.clone().unwrap_or_default()
                && oidc.code_challenge == stored.code_challenge.clone().unwrap_or_default()
                && oidc.scope == stored.scope.clone().unwrap_or_default()
                && oidc.nonce == stored.nonce
                && oidc.rp_state.map(|b| b.to_vec()) == stored.rp_state
        }
        _ => false,
    }
}

/// Ticket, secret, transcript, and signature checks for issuer-sync (quf.7).
/// A match returns the XID, authority state, and key. Every failure is
/// `None`. This reads two rows and writes nothing: no lock, no counter.
pub struct SyncProof {
    pub xid: [u8; 32],
    pub authority_state: Vec<u8>,
    pub key_alg: String,
    pub key_bytes: Vec<u8>,
}

pub async fn sync_proof(
    pool: &sqlx::PgPool,
    issuer: &str,
    tkt: &[u8],
    app_secret: &[u8],
    transcript_bytes: &[u8],
    sig_bytes: &[u8],
    now: u64,
) -> Option<SyncProof> {
    let ticket: Option<(String, Vec<u8>, Vec<u8>)> = sqlx::query_as(
        "SELECT state, app_secret_hash, xid FROM native_approval_tickets WHERE tkt = $1",
    )
    .bind(tkt)
    .fetch_optional(pool)
    .await
    .ok()?;
    let (ticket_state, hash, declared) = ticket?;
    if ticket_state != "attached" || !same_bytes(hash.as_slice(), &sha256(app_secret)) {
        return None;
    }
    let row: Option<(
        Vec<u8>,
        String,
        Vec<u8>,
        Vec<u8>,
        i64,
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<String>,
        Option<Vec<u8>>,
        String,
    )> = sqlx::query_as(
        "SELECT req, purpose, srv, bind, iat, exp, client_id, redirect_uri, code_challenge, scope, nonce, rp_state, state
         FROM native_approval_requests WHERE tkt = $1",
    )
    .bind(tkt)
    .fetch_optional(pool)
    .await
    .ok()?;
    let (req, purpose, srv, bind, iat, exp, client_id, redirect_uri, code_challenge, scope, nonce, rp_state, request_state) = row?;
    if request_state != "attached" || exp < now as i64 {
        return None;
    }
    let stored = Attached {
        req,
        purpose,
        srv,
        bind,
        iat,
        exp,
        client_id,
        redirect_uri,
        code_challenge,
        scope,
        nonce,
        rp_state,
    };
    let transcript = ApprovalTranscript::from_bytes(transcript_bytes).ok()?;
    if !fields_match(issuer, &transcript, &stored, tkt) {
        return None;
    }
    if transcript.xid.as_slice() != declared.as_slice() {
        return None;
    }
    let signature = match transcript.key.alg_tag() {
        "ml-dsa-87" => ApprovalSignature::MlDsa87(sig_bytes.to_vec()),
        other => {
            let alg = ClassicalAlg::from_tag(other).ok()?;
            ApprovalSignature::Classical(ClassicalSignature { alg, bytes: sig_bytes.to_vec() })
        }
    };
    verify_approval(transcript_bytes, &signature).ok()?;
    let xid: [u8; 32] = declared.as_slice().try_into().ok()?;
    Some(SyncProof {
        xid,
        authority_state: transcript.authority_state.to_vec(),
        key_alg: transcript.key.alg_tag().to_string(),
        key_bytes: transcript.key.bytes().to_vec(),
    })
}

async fn bump_mismatch(
    mut tx: sqlx::Transaction<'_, sqlx::Postgres>,
    tkt: &[u8],
    mismatches: i32,
) -> Response {
    let next = mismatches + 1;
    let cancel = next >= 3;
    let ticket = if cancel {
        "UPDATE native_approval_tickets SET state = 'cancelled', mismatch_count = $2 WHERE tkt = $1"
    } else {
        "UPDATE native_approval_tickets SET mismatch_count = $2 WHERE tkt = $1"
    };
    if sqlx::query(ticket)
        .bind(tkt)
        .bind(next)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if cancel {
        if sqlx::query(
            "UPDATE native_approval_requests SET state = 'cancelled' WHERE tkt = $1 AND state = 'attached'",
        )
        .bind(tkt)
        .execute(&mut *tx)
        .await
        .is_err()
        {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
    }
    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    json_err(
        StatusCode::CONFLICT,
        if cancel { "cancelled" } else { "mismatch" },
    )
}

async fn stored_approval_answer(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    tkt: &[u8],
    transcript: &[u8],
    now: u64,
) -> Option<Response> {
    let row: Option<(String, Option<Vec<u8>>, Option<i64>)> = match sqlx::query_as(
        "SELECT state, transcript, exp FROM native_approval_requests
         WHERE tkt = $1 AND state IN ('approved', 'completed', 'failed', 'denied')",
    )
    .bind(tkt)
    .fetch_optional(&mut **tx)
    .await
    {
        Ok(row) => row,
        Err(err) => return Some(store_err(&err)),
    };
    let (state, stored, exp) = row?;
    // A completed request keeps its 200 after `exp`. An approved one does not.
    if state == "approved" && exp.unwrap_or(0) < now as i64 {
        return None;
    }
    Some(match state.as_str() {
        "approved" | "completed" if stored.as_deref() == Some(transcript) => {
            Json(json!({ "state": "approved" })).into_response()
        }
        "approved" | "completed" => json_err(StatusCode::CONFLICT, "already-approved"),
        "failed" => json_err(StatusCode::CONFLICT, "failed"),
        "denied" => json_err(StatusCode::CONFLICT, "denied"),
        _ => return None,
    })
}

#[derive(Deserialize)]
struct TktBody {
    tkt: String,
}

async fn deny(
    State(svc): State<NativeApproval>,
    headers: HeaderMap,
    body: Result<Json<TktBody>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    let app_secret = match bearer(&headers) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let Ok(tkt) = unb64(&body.tkt) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    if tkt.len() != 16 {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    }
    let mut tx = match svc.store.pool().begin().await {
        Ok(tx) => tx,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let ticket: Option<(String, Vec<u8>)> = match sqlx::query_as(
        "SELECT state, app_secret_hash FROM native_approval_tickets WHERE tkt = $1 FOR UPDATE",
    )
    .bind(&tkt)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) if is_lock_timeout(&err) => {
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy");
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Some((state, hash)) = ticket else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    if !same_bytes(hash.as_slice(), &sha256(&app_secret)) {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    let request_state: Option<String> = match sqlx::query_scalar(
        "SELECT state FROM native_approval_requests WHERE tkt = $1 FOR UPDATE",
    )
    .bind(&tkt)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) => return store_err(&err),
    };
    if request_state.as_deref().is_some_and(terminal_request)
        || (request_state.is_none() && matches!(state.as_str(), "used" | "cancelled" | "expired"))
    {
        return json_err(StatusCode::CONFLICT, "terminal");
    }
    let ticket_updated = sqlx::query(
        "UPDATE native_approval_tickets SET state = 'cancelled'
         WHERE tkt = $1 AND state IN ('minted', 'claimed', 'attached')",
    )
    .bind(&tkt)
    .execute(&mut *tx)
    .await;
    let Ok(ticket_updated) = ticket_updated else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    let request_updated = sqlx::query(
        "UPDATE native_approval_requests SET state = 'denied'
         WHERE tkt = $1 AND state IN ('created', 'attached', 'approved')",
    )
    .bind(&tkt)
    .execute(&mut *tx)
    .await;
    let Ok(request_updated) = request_updated else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if ticket_updated.rows_affected() == 0 && request_updated.rows_affected() == 0 {
        return json_err(StatusCode::CONFLICT, "terminal");
    }
    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(json!({ "state": "denied" })).into_response()
}

#[derive(Deserialize)]
struct CreateBody {
    purpose: String,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    scope: Option<String>,
    nonce: Option<String>,
    state: Option<String>,
}

async fn create_request(
    State(svc): State<NativeApproval>,
    headers: HeaderMap,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
    body: Result<Json<CreateBody>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if let Some(resp) = cross_site(&headers, &svc.issuer) {
        return resp;
    }
    if body.purpose != PURPOSE_FIRST_PARTY
        || body.client_id.is_some()
        || body.redirect_uri.is_some()
        || body.code_challenge.is_some()
        || body.scope.is_some()
        || body.nonce.is_some()
        || body.state.is_some()
    {
        return json_err(StatusCode::BAD_REQUEST, "purpose");
    }
    let now = svc.now();
    let source = source_of(peer);
    if let Err(resp) = admit(svc.store.pool(), &source, now).await {
        return resp;
    }
    if let Err(resp) = parked_limit(svc.store.pool(), &source, now).await {
        return resp;
    }
    let (secret, set_cookie) = match cookie_secret(&headers) {
        Some(existing) => {
            let headers = set_bind_cookie(&existing);
            (existing, headers)
        }
        None => {
            let secret = random(32);
            let headers = set_bind_cookie(&secret);
            (secret, headers)
        }
    };
    let req = random(16);
    let srv = random(32);
    let exp = now + REQUEST_TTL;
    if sqlx::query(
        "INSERT INTO native_approval_requests
            (req, purpose, srv, bind, state, exp, client_id, redirect_uri, code_challenge, scope, nonce, oauth_state, rp_state, source)
         VALUES ($1, $2, $3, $4, 'created', $5, $6, $7, $8, $9, $10, $11, $12, $13)",
    )
    .bind(req.as_slice())
    .bind(&body.purpose)
    .bind(srv.as_slice())
    .bind(sha256(&secret).as_slice())
    .bind(exp as i64)
    .bind(&body.client_id)
    .bind(&body.redirect_uri)
    .bind(&body.code_challenge)
    .bind(&body.scope)
    .bind(&body.nonce)
    .bind(&body.state)
    .bind(body.state.as_deref().map(|s| sha256(s.as_bytes()).to_vec()))
    .bind(source.as_slice())
    .execute(svc.store.pool())
    .await
    .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let mut response = Json(json!({ "req": b64(&req) })).into_response();
    response.headers_mut().extend(set_cookie);
    response
}

/// Park a validated `/authorize` as an OIDC request. The browser is sent
/// to the waiting page. The passkey form is not used for this request.
async fn parked_limit(pool: &sqlx::PgPool, source: &[u8], now: u64) -> Result<(), Response> {
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM native_approval_requests
         WHERE source = $1 AND state = 'created' AND exp >= $2",
    )
    .bind(source)
    .bind(now as i64)
    .fetch_one(pool)
    .await
    .map_err(|_| json_err(StatusCode::SERVICE_UNAVAILABLE, "unavailable"))?;
    if count >= PARKED_PER_SOURCE {
        Err(json_err(StatusCode::TOO_MANY_REQUESTS, "rate-limited"))
    } else {
        Ok(())
    }
}

pub async fn park_authorize(
    svc: &NativeApproval,
    pending: PendingAuthorization,
    headers: &HeaderMap,
    source: [u8; 32],
) -> Response {
    for text in [
        pending.client_id.as_str(),
        pending.redirect_uri.as_str(),
        pending.code_challenge.as_str(),
        pending.scope.as_str(),
    ] {
        if let Err(code) = text_ok(text) {
            return json_err(StatusCode::BAD_REQUEST, code);
        }
    }
    if let Some(nonce) = &pending.nonce {
        if let Err(code) = text_ok(nonce) {
            return json_err(StatusCode::BAD_REQUEST, code);
        }
    }
    if let Some(state) = &pending.state {
        if let Err(code) = text_ok(state) {
            return json_err(StatusCode::BAD_REQUEST, code);
        }
    }
    let now = svc.now();
    if let Err(resp) = parked_limit(svc.store.pool(), &source, now).await {
        return resp;
    }
    let (secret, set_cookie) = match cookie_secret(headers) {
        Some(existing) => {
            let headers = set_bind_cookie(&existing);
            (existing, headers)
        }
        None => {
            let secret = random(32);
            (secret.clone(), set_bind_cookie(&secret))
        }
    };
    let req = random(16);
    let srv = random(32);
    if sqlx::query(
        "INSERT INTO native_approval_requests
            (req, purpose, srv, bind, state, exp, client_id, redirect_uri, code_challenge, scope, nonce, oauth_state, rp_state, source)
         VALUES ($1, 'oidc-authorization', $2, $3, 'created', $4, $5, $6, $7, $8, $9, $10, $11, $12)",
    )
    .bind(req.as_slice())
    .bind(srv.as_slice())
    .bind(sha256(&secret).as_slice())
    .bind((now + REQUEST_TTL) as i64)
    .bind(&pending.client_id)
    .bind(&pending.redirect_uri)
    .bind(&pending.code_challenge)
    .bind(&pending.scope)
    .bind(&pending.nonce)
    .bind(&pending.state)
    .bind(pending.state.as_deref().map(|s| sha256(s.as_bytes()).to_vec()))
    .bind(source.as_slice())
    .execute(svc.store.pool())
    .await
    .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let mut response = page(
        wait_body(&svc.issuer, &b64(&req), Some(pending.client_id.as_str())),
        WAIT_SCRIPT,
    );
    response.headers_mut().extend(set_cookie);
    response
}

#[derive(Deserialize)]
struct ParkQuery {
    response_type: Option<String>,
    client_id: Option<String>,
    redirect_uri: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    state: Option<String>,
    nonce: Option<String>,
    scope: Option<String>,
}

async fn park_from_query(
    State(svc): State<NativeApproval>,
    Query(params): Query<ParkQuery>,
    headers: HeaderMap,
    axum::extract::ConnectInfo(peer): axum::extract::ConnectInfo<std::net::SocketAddr>,
) -> Response {
    if let Some(resp) = cross_site(&headers, &svc.issuer) {
        return resp;
    }
    let query = AuthorizeQuery {
        response_type: params.response_type,
        client_id: params.client_id,
        redirect_uri: params.redirect_uri,
        code_challenge: params.code_challenge,
        code_challenge_method: params.code_challenge_method,
        state: params.state,
        nonce: params.nonce,
        scope: params.scope,
    };
    match svc.provider.validate_authorize(&query) {
        Ok(pending) => park_authorize(&svc, pending, &headers, source_of(peer)).await,
        Err(AuthorizeError::Redirect {
            uri,
            error,
            description,
            state,
        }) => {
            let Ok(mut parsed) = url::Url::parse(&uri) else {
                return json_err(StatusCode::BAD_REQUEST, "malformed");
            };
            {
                let mut pairs = parsed.query_pairs_mut();
                pairs.append_pair("error", error);
                pairs.append_pair("error_description", &description);
                if let Some(state) = state.as_deref() {
                    pairs.append_pair("state", state);
                }
            }
            found(&parsed.to_string())
        }
        Err(AuthorizeError::Deny { error, description }) => (
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": error, "error_description": description })),
        )
            .into_response(),
    }
}

const WAIT_SCRIPT: &str = r#"
const meta = document.getElementById('req');
const req = meta.dataset.req;
const clientId = meta.dataset.client || '';
localStorage.setItem('identikey.native.req', JSON.stringify({ req: req, client_id: clientId }));
const passkey = document.getElementById('passkey');
passkey.search = location.search;
// Removes the stored entry only when it is this page's request, so one
// tab ending does not drop another tab's live sign-in.
function forget() {
  try {
    const stored = JSON.parse(localStorage.getItem('identikey.native.req') || 'null');
    if (stored && stored.req === req) localStorage.removeItem('identikey.native.req');
  } catch (e) { localStorage.removeItem('identikey.native.req'); }
}
function say(code) {
  if (code === 'bad-secret') return 'This browser is not the one that started the sign-in.';
  if (code === 'expired') return 'This sign-in expired. Start again.';
  if (code === 'start-again') return 'Start the sign-in again.';
  if (code === 'already-completed') return 'This sign-in already finished.';
  if (code === 'cancelled' || code === 'denied' || code === 'failed') return 'This sign-in stopped.';
  return 'The sign-in did not finish.';
}
async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body)
  });
  return response.json();
}
document.getElementById('cancel').onclick = async () => {
  try {
    await post('/native-approval/cancel', { req });
  } catch (e) {
    setTimeout(() => document.getElementById('cancel').click(), 1000);
    return;
  }
  forget();
  location.href = passkey.href;
};
async function poll() {
  let body;
  try { body = await post('/native-approval/status', { req }); }
  catch (e) { setTimeout(poll, 1000); return; }
  const msg = document.getElementById('msg');
  if (body.error === 'busy') { setTimeout(poll, 1000); return; }
  if (body.error === 'bad-secret') { forget(); msg.textContent = say(body.error); return; }
  if (body.state === 'approved') {
    let done;
    try { done = await post('/native-approval/complete', { req }); }
    catch (e) { setTimeout(poll, 1000); return; }
    if (done.redirect) { forget(); location.href = done.redirect; return; }
    if (done.session) { forget(); location.href = '/account'; return; }
    if (done.error === 'busy') { setTimeout(poll, 1000); return; }
    msg.textContent = say(done.error);
    return;
  }
  if (body.error || (body.state && body.state !== 'created' && body.state !== 'attached')) {
    forget();
    msg.textContent = say(body.error || body.state);
    return;
  }
  setTimeout(poll, 1000);
}
poll();
"#;

const ATTACH_SCRIPT: &str = r#"
const hash = location.hash.startsWith('#') ? location.hash.slice(1) : '';
history.replaceState(null, '', location.pathname + location.search);
const msg = document.getElementById('msg');
const who = document.getElementById('who');
const dot = hash.indexOf('.');
// The request this page showed and will attach. The click attaches this
// one, not whatever another tab stored since.
let chosen = null;
function forget(req) {
  const stored = loadStored();
  if (!stored || stored.req === req) localStorage.removeItem('identikey.native.req');
}
function say(code) {
  if (code === 'bad-secret') return 'This browser is not the one that started the sign-in.';
  if (code === 'expired') return 'This sign-in expired. Start again.';
  if (code === 'start-again') return 'Start the sign-in again.';
  if (code === 'already-completed') return 'This sign-in already finished.';
  if (code === 'cancelled' || code === 'denied' || code === 'failed') return 'This sign-in stopped.';
  return 'The sign-in did not finish.';
}
function loadStored() {
  const raw = localStorage.getItem('identikey.native.req');
  if (!raw) return null;
  try {
    const stored = JSON.parse(raw);
    if (stored && stored.req) return stored;
  } catch (e) {}
  return null;
}
async function post(path, body) {
  const response = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify(body)
  });
  return response.json();
}
if (dot < 1) {
  msg.textContent = 'This page has no ticket.';
} else {
  const tkt = hash.slice(0, dot);
  const attach_secret = hash.slice(dot + 1);
  async function finish(req) {
    let body;
    try { body = await post('/native-approval/status', { req }); }
    catch (e) { setTimeout(() => finish(req), 1000); return; }
    if (body.error === 'busy') { setTimeout(() => finish(req), 1000); return; }
    if (body.error === 'bad-secret') { forget(req); msg.textContent = say(body.error); return; }
    if (body.state === 'approved') {
      let done;
      try { done = await post('/native-approval/complete', { req }); }
      catch (e) { setTimeout(() => finish(req), 1000); return; }
      if (done.session || done.redirect) { forget(req); location.href = done.redirect || '/account'; return; }
      if (done.error === 'busy') { setTimeout(() => finish(req), 1000); return; }
      if (done.error === 'start-again') {
        msg.textContent = say('start-again');
        document.getElementById('start').hidden = false;
        return;
      }
      msg.textContent = say(done.error);
      return;
    }
    if (body.state && body.state !== 'created' && body.state !== 'attached') {
      forget(req);
      if (body.state === 'start-again') document.getElementById('start').hidden = false;
      msg.textContent = say(body.state);
      return;
    }
    setTimeout(() => finish(req), 1000);
  }
  async function offer() {
    const stored = loadStored();
    if (!stored) {
      msg.textContent = 'No sign-in is waiting in this browser.';
      document.getElementById('start').hidden = false;
      return;
    }
    const req = stored.req;
    let body;
    try { body = await post('/native-approval/status', { req }); }
    catch (e) { setTimeout(offer, 1000); return; }
    if (body.error === 'bad-secret' || (body.state && body.state !== 'created')) {
      forget(req);
      msg.textContent = 'No sign-in is waiting in this browser.';
      document.getElementById('start').hidden = false;
      return;
    }
    if (body.state !== 'created') { setTimeout(offer, 1000); return; }
    chosen = req;
    if (stored.client_id) who.textContent = who.textContent + ' for ' + stored.client_id;
    document.getElementById('go').hidden = false;
  }
  document.getElementById('start').onclick = async () => {
    let created;
    try {
      created = await post('/native-approval/requests', { purpose: 'first-party-session' });
    } catch (e) { setTimeout(() => document.getElementById('start').click(), 1000); return; }
    if (!created.req) { msg.textContent = say(created.error); return; }
    localStorage.setItem('identikey.native.req', JSON.stringify({ req: created.req, client_id: '' }));
    document.getElementById('start').hidden = true;
    chosen = created.req;
    document.getElementById('go').hidden = false;
  };
  document.getElementById('go').onclick = async () => {
    const button = document.getElementById('go');
    button.disabled = true;
    const req = chosen;
    if (!req) { button.disabled = false; msg.textContent = 'No sign-in is waiting in this browser.'; return; }
    let body;
    try { body = await post('/native-approval/attach', { tkt, req, attach_secret }); }
    catch (e) { button.disabled = false; setTimeout(() => button.click(), 1000); return; }
    if (body.error === 'busy') { button.disabled = false; setTimeout(() => button.click(), 1000); return; }
    if (body.state === 'attached') { msg.textContent = 'Attached. This page finishes the sign-in.'; finish(req); return; }
    msg.textContent = say(body.error);
  };
  post('/native-approval/claim', { tkt, attach_secret }).then(body => {
    if (body.error) { msg.textContent = say(body.error); return; }
    who.textContent = body.xid;
    msg.textContent = 'This browser is claimed. Choose the sign-in to attach.';
    offer();
  }).catch(() => {
    msg.textContent = 'This page could not claim the ticket. Start again in the app.';
  });
}
"#;

fn page(body: String, script: &str) -> Response {
    let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(script.as_bytes()));
    let csp = format!(
        "default-src 'none'; script-src 'sha256-{hash}'; style-src 'unsafe-inline'; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );
    let html = format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"></head><body>{body}\
         <noscript>This page needs its own script. With scripts off, the ticket secret stays in the address bar and this page cannot attach.</noscript>\
         <script>{script}</script></body></html>"
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::CONTENT_SECURITY_POLICY, csp.as_str()),
            (header::REFERRER_POLICY, "no-referrer"),
        ],
        html,
    )
        .into_response()
}

fn found(location: &str) -> Response {
    match HeaderValue::from_str(location) {
        Ok(value) => (StatusCode::FOUND, [(header::LOCATION, value)]).into_response(),
        Err(_) => json_err(StatusCode::BAD_REQUEST, "malformed"),
    }
}

fn wait_body(issuer: &str, req: &str, client_id: Option<&str>) -> String {
    let wake = url::Url::parse("identikey://native-approval").ok().map(|mut url| {
        url.query_pairs_mut().append_pair("iss", issuer);
        url.to_string()
    });
    let wake = wake.unwrap_or_else(|| "identikey://native-approval".into());
    format!(
        "<title>Use the IdentiKey app</title>\
         <p id=\"msg\">Use the IdentiKey app on this computer.</p>\
         <p><a id=\"wake\" href=\"{}\">Open the app</a></p>\
         <p><button type=\"button\" id=\"cancel\">Cancel</button></p>\
         <p><a id=\"passkey\" href=\"/authorize/passkey\">Use a passkey</a></p>\
         <meta id=\"req\" data-req=\"{}\" data-client=\"{}\">",
        crate::pages::html_escape(&wake),
        crate::pages::html_escape(req),
        crate::pages::html_escape(client_id.unwrap_or(""))
    )
}

async fn wait_page() -> Response {
    page(
        "<title>Use the IdentiKey app</title><p>Open this page from the sign-in screen.</p>\
         <p><a id=\"passkey\" href=\"/authorize/passkey\">Use a passkey</a></p>"
            .into(),
        "",
    )
}

fn attach_body() -> String {
    "<title>Attach this browser</title>\
     <p id=\"who\"></p>\
     <p id=\"msg\">Attaching this browser.</p>\
     <p><button type=\"button\" id=\"go\" hidden>Attach this sign-in</button></p>\
     <p><button type=\"button\" id=\"start\" hidden>Start a sign-in in this browser</button></p>\
     <meta id=\"req\">"
        .into()
}

async fn attach_page() -> Response {
    page(attach_body(), ATTACH_SCRIPT)
}

#[derive(Deserialize)]
struct ClaimBody {
    tkt: String,
    attach_secret: String,
}

async fn claim(
    State(svc): State<NativeApproval>,
    headers: HeaderMap,
    body: Result<Json<ClaimBody>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if let Some(resp) = cross_site(&headers, &svc.issuer) {
        return resp;
    }
    let Ok(tkt) = unb64(&body.tkt) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    let Ok(secret) = unb64(&body.attach_secret) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    if secret.len() != 32 {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    let (browser, fresh_cookie) = match cookie_secret(&headers) {
        Some(existing) => {
            let headers = set_bind_cookie(&existing);
            (existing, headers)
        }
        None => {
            let created = random(32);
            let headers = set_bind_cookie(&created);
            (created, headers)
        }
    };
    let mut tx = match svc.store.pool().begin().await {
        Ok(tx) => tx,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let row: Option<(String, Vec<u8>, Vec<u8>, i64)> = match sqlx::query_as(
        "SELECT state, attach_secret_hash, xid, exp FROM native_approval_tickets WHERE tkt = $1 FOR UPDATE",
    )
    .bind(&tkt)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) if is_lock_timeout(&err) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy"),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Some((state, hash, xid, exp)) = row else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    if !same_bytes(hash.as_slice(), &sha256(&secret)) {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    let now = svc.now();
    if (exp as u64) < now || state == "expired" {
        if sqlx::query(
            "UPDATE native_approval_tickets SET state = 'expired'
             WHERE tkt = $1 AND state = 'minted'",
        )
        .bind(&tkt)
        .execute(&mut *tx)
        .await
        .is_err()
            || tx.commit().await.is_err()
        {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return json_err(StatusCode::CONFLICT, "expired");
    }
    if state != "minted" {
        if matches!(state.as_str(), "used" | "cancelled" | "expired") {
            let code = if state == "expired" { "expired" } else { "cancelled" };
            return json_err(StatusCode::CONFLICT, code);
        }
        let ticket_updated = sqlx::query(
            "UPDATE native_approval_tickets SET state = 'cancelled'
             WHERE tkt = $1 AND state IN ('claimed', 'attached')",
        )
        .bind(&tkt)
        .execute(&mut *tx)
        .await;
        let request_updated = sqlx::query(
            "UPDATE native_approval_requests SET state = 'cancelled'
             WHERE tkt = $1 AND state IN ('created', 'attached', 'approved')",
        )
        .bind(&tkt)
        .execute(&mut *tx)
        .await;
        if ticket_updated.is_err() || request_updated.is_err() || tx.commit().await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return json_err(StatusCode::CONFLICT, "cancelled");
    }
    let bind = sha256(&browser);
    let claimed = sqlx::query(
        "UPDATE native_approval_tickets SET state = 'claimed', claimed_bind = $2
         WHERE tkt = $1 AND state = 'minted'",
    )
    .bind(&tkt)
    .bind(bind.as_slice())
    .execute(&mut *tx)
    .await;
    let Ok(claimed) = claimed else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if claimed.rows_affected() != 1 {
        // The other claim won. This one is the second claim.
        let ticket_updated = sqlx::query(
            "UPDATE native_approval_tickets SET state = 'cancelled'
             WHERE tkt = $1 AND state IN ('claimed', 'attached')",
        )
        .bind(&tkt)
        .execute(&mut *tx)
        .await;
        let request_updated = sqlx::query(
            "UPDATE native_approval_requests SET state = 'cancelled'
             WHERE tkt = $1 AND state IN ('created', 'attached', 'approved')",
        )
        .bind(&tkt)
        .execute(&mut *tx)
        .await;
        if ticket_updated.is_err() || request_updated.is_err() || tx.commit().await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return json_err(StatusCode::CONFLICT, "cancelled");
    }
    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let text = Xid::from_bytes(xid.as_slice().try_into().unwrap_or([0; 32])).to_string();
    let mut response = Json(json!({ "state": "claimed", "xid": text })).into_response();
    response.headers_mut().extend(fresh_cookie);
    response
}

#[derive(Deserialize)]
struct AttachBody {
    tkt: String,
    req: String,
    attach_secret: String,
}

/// Which attach binding failed. A wrong secret does not cancel the ticket.
#[cfg(test)]
#[derive(Debug, PartialEq, Eq)]
enum AttachFailure {
    Secret,
    ClaimCookie,
    RequestBind,
}

#[cfg(test)]
fn classify_attach(
    attach_secret: &[u8],
    stored_secret_hash: &[u8],
    cookie: &[u8],
    claimed_bind: Option<&[u8]>,
    request_bind: &[u8],
) -> Option<AttachFailure> {
    if !same_bytes(&sha256(attach_secret), stored_secret_hash) {
        return Some(AttachFailure::Secret);
    }
    let cookie_hash = sha256(cookie);
    match claimed_bind {
        Some(claimed) if same_bytes(claimed, &cookie_hash) => {}
        _ => return Some(AttachFailure::ClaimCookie),
    }
    if !same_bytes(&cookie_hash, request_bind) {
        return Some(AttachFailure::RequestBind);
    }
    None
}

async fn attach(
    State(svc): State<NativeApproval>,
    headers: HeaderMap,
    body: Result<Json<AttachBody>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if let Some(resp) = cross_site(&headers, &svc.issuer) {
        return resp;
    }
    let Some(browser) = cookie_secret(&headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    let Ok(tkt) = unb64(&body.tkt) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    let Ok(req) = unb64(&body.req) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    let Ok(attach_secret) = unb64(&body.attach_secret) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    if attach_secret.len() != 32 {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    let mut tx = match svc.store.pool().begin().await {
        Ok(tx) => tx,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    // Ticket, then request. A second attach also locks the ticket the
    // request already holds, in `tkt` byte order, before the request.
    let peeked: Option<Vec<u8>> = match sqlx::query_scalar(
        "SELECT tkt FROM native_approval_requests WHERE req = $1",
    )
    .bind(&req)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row.flatten(),
        Err(err) => return store_err(&err),
    };
    let mut tickets = vec![tkt.clone()];
    if let Some(held) = &peeked {
        if held.as_slice() != tkt.as_slice() {
            tickets.push(held.clone());
        }
    }
    tickets.sort();
    tickets.dedup();
    for id in &tickets {
        if let Err(err) = sqlx::query(
            "SELECT tkt FROM native_approval_tickets WHERE tkt = $1 FOR UPDATE",
        )
        .bind(id)
        .fetch_optional(&mut *tx)
        .await
        {
            return store_err(&err);
        }
    }
    let ticket: Option<(String, Vec<u8>, Option<Vec<u8>>, i64)> = match sqlx::query_as(
        "SELECT state, attach_secret_hash, claimed_bind, exp
         FROM native_approval_tickets WHERE tkt = $1 FOR UPDATE",
    )
    .bind(&tkt)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) if is_lock_timeout(&err) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy"),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let Some((ticket_state, secret_hash, claimed, ticket_exp)) = ticket else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    if !same_bytes(&sha256(&attach_secret), &secret_hash) {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    let request: Option<(String, Vec<u8>, i64, Option<Vec<u8>>)> = match sqlx::query_as(
        "SELECT state, bind, exp, tkt FROM native_approval_requests WHERE req = $1 FOR UPDATE",
    )
    .bind(&req)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) if is_lock_timeout(&err) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy"),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let cookie_ok = claimed
        .as_deref()
        .is_some_and(|claimed| same_bytes(claimed, &sha256(&browser)));
    if !cookie_ok {
        return cancel_in_tx(tx, &tkt).await;
    }
    let Some((state, stored_bind, request_exp, held)) = request else {
        return json_err(StatusCode::CONFLICT, "expired");
    };
    if held.as_ref().is_some_and(|held| {
        !tickets.iter().any(|id| id.as_slice() == held.as_slice())
    }) {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy");
    }
    let now = svc.now();
    let unattachable = !same_bytes(&stored_bind, &sha256(&browser))
        || (request_exp as u64) < now
        || terminal_request(&state);
    if unattachable {
        return json_err(StatusCode::CONFLICT, "expired");
    }
    if state == "attached" || state == "approved" {
        if held.as_deref() == Some(tkt.as_slice()) {
            return Json(json!({ "state": "attached" })).into_response();
        }
        // Keep tkt so the app's ticket read still finds this request.
        let request_updated = sqlx::query(
            "UPDATE native_approval_requests SET state = 'cancelled'
             WHERE req = $1 AND state IN ('attached', 'approved')",
        )
        .bind(&req)
        .execute(&mut *tx)
        .await;
        let previous = held.unwrap_or_default();
        let ticket_updated = sqlx::query(
            "UPDATE native_approval_tickets SET state = 'cancelled'
             WHERE tkt = $1 AND state IN ('minted', 'claimed', 'attached')",
        )
        .bind(&previous)
        .execute(&mut *tx)
        .await;
        if let Err(err) = request_updated {
            return store_err(&err);
        }
        if let Err(err) = ticket_updated {
            return store_err(&err);
        }
        if tx.commit().await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return json_err(StatusCode::CONFLICT, "cancelled");
    }
    if state != "created" {
        return json_err(StatusCode::CONFLICT, "expired");
    }
    if ticket_state != "claimed" || (ticket_exp as u64) < now {
        return json_err(StatusCode::CONFLICT, "expired");
    }
    // `exp` was set to creation + 600 at park or create. Attach shortens it.
    let cap = request_exp as u64;
    if now >= cap {
        return json_err(StatusCode::CONFLICT, "expired");
    }
    let exp = (now + ATTACH_WINDOW).min(cap);
    let updated = sqlx::query(
        "UPDATE native_approval_requests
         SET state = 'attached', tkt = $2, iat = $3, exp = $4
         WHERE req = $1 AND state = 'created'",
    )
    .bind(&req)
    .bind(&tkt)
    .bind(now as i64)
    .bind(exp as i64)
    .execute(&mut *tx)
    .await;
    match updated {
        Err(err) if is_unique(&err) || is_lock_timeout(&err) => {
            return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy");
        }
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        Ok(updated) if updated.rows_affected() != 1 => {
            return json_err(StatusCode::CONFLICT, "expired");
        }
        Ok(_) => {}
    }
    let ticket_updated = sqlx::query(
        "UPDATE native_approval_tickets SET state = 'attached' WHERE tkt = $1 AND state = 'claimed'",
    )
    .bind(&tkt)
    .execute(&mut *tx)
    .await;
    let ticket_updated = match ticket_updated {
        Ok(updated) => updated,
        Err(err) => return store_err(&err),
    };
    if ticket_updated.rows_affected() != 1 {
        return json_err(StatusCode::CONFLICT, "expired");
    }
    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(json!({ "state": "attached" })).into_response()
}

async fn cancel_in_tx(mut tx: sqlx::Transaction<'_, sqlx::Postgres>, tkt: &[u8]) -> Response {
    let ticket = sqlx::query(
        "UPDATE native_approval_tickets SET state = 'cancelled'
         WHERE tkt = $1 AND state IN ('minted', 'claimed', 'attached')",
    )
    .bind(tkt)
    .execute(&mut *tx)
    .await;
    let request = sqlx::query(
        "UPDATE native_approval_requests SET state = 'cancelled'
         WHERE tkt = $1 AND state IN ('created', 'attached', 'approved')",
    )
    .bind(tkt)
    .execute(&mut *tx)
    .await;
    if ticket.is_err() || request.is_err() || tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    json_err(StatusCode::CONFLICT, "cancelled")
}

#[derive(Deserialize)]
struct ReqQuery {
    req: String,
}

async fn status(
    State(svc): State<NativeApproval>,
    headers: HeaderMap,
    body: Result<Json<ReqQuery>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if let Some(resp) = cross_site(&headers, &svc.issuer) {
        return resp;
    }
    let Some(browser) = cookie_secret(&headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    let Ok(req) = unb64(&body.req) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    let row: Option<(String, Vec<u8>, Option<i64>)> = match sqlx::query_as(
        "SELECT state, bind, exp FROM native_approval_requests WHERE req = $1",
    )
    .bind(&req)
    .fetch_optional(svc.store.pool())
    .await
    {
        Ok(row) => row,
        Err(err) => return store_err(&err),
    };
    let Some((mut state, bind, exp)) = row else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    if !same_bytes(bind.as_slice(), &sha256(&browser)) {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    if matches!(state.as_str(), "created" | "attached" | "approved")
        && exp.unwrap_or(0) < svc.now() as i64
    {
        if sqlx::query(
            "UPDATE native_approval_requests SET state = 'expired' WHERE req = $1 AND state = $2",
        )
        .bind(&req)
        .bind(&state)
        .execute(svc.store.pool())
        .await
        .is_err()
        {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        if sqlx::query(
            "UPDATE native_approval_tickets SET state = 'expired'
             WHERE tkt = (SELECT tkt FROM native_approval_requests WHERE req = $1)
               AND state = 'attached'",
        )
        .bind(&req)
        .execute(svc.store.pool())
        .await
        .is_err()
        {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        state = "expired".into();
    }
    Json(json!({ "state": state })).into_response()
}

async fn cancel(
    State(svc): State<NativeApproval>,
    headers: HeaderMap,
    body: Result<Json<ReqQuery>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if let Some(resp) = cross_site(&headers, &svc.issuer) {
        return resp;
    }
    let Some(browser) = cookie_secret(&headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    let Ok(req) = unb64(&body.req) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    let mut tx = match svc.store.pool().begin().await {
        Ok(tx) => tx,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let held: Option<Vec<u8>> = match sqlx::query_scalar(
        "SELECT tkt FROM native_approval_requests WHERE req = $1",
    )
    .bind(&req)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row.flatten(),
        Err(err) => return store_err(&err),
    };
    if let Some(held) = &held {
        if let Err(err) = sqlx::query(
            "SELECT state FROM native_approval_tickets WHERE tkt = $1 FOR UPDATE",
        )
        .bind(held)
        .fetch_optional(&mut *tx)
        .await
        {
            return store_err(&err);
        }
    }
    let state: Option<(String, Vec<u8>, Option<Vec<u8>>)> = match sqlx::query_as(
        "SELECT state, bind, tkt FROM native_approval_requests WHERE req = $1 FOR UPDATE",
    )
    .bind(&req)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) => return store_err(&err),
    };
    let Some((state, bind, current)) = state else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    if !same_bytes(bind.as_slice(), &sha256(&browser)) {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    if current != held {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy");
    }
    if terminal_request(&state) {
        return json_err(StatusCode::CONFLICT, "terminal");
    }
    let request_updated = sqlx::query(
        "UPDATE native_approval_requests SET state = 'cancelled'
         WHERE req = $1 AND bind = $2 AND state IN ('created', 'attached', 'approved')",
    )
    .bind(&req)
    .bind(sha256(&browser).as_slice())
    .execute(&mut *tx)
    .await;
    let ticket_updated = sqlx::query(
        "UPDATE native_approval_tickets SET state = 'cancelled'
         WHERE tkt = (SELECT tkt FROM native_approval_requests WHERE req = $1 AND bind = $2)
           AND state IN ('minted', 'claimed', 'attached')",
    )
    .bind(&req)
    .bind(sha256(&browser).as_slice())
    .execute(&mut *tx)
    .await;
    match (request_updated, ticket_updated) {
        (Ok(request_updated), Ok(_)) if request_updated.rows_affected() == 1 => {}
        (Ok(_), Ok(_)) => return json_err(StatusCode::CONFLICT, "cancelled"),
        _ => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    Json(json!({ "state": "cancelled" })).into_response()
}

async fn fail_completion(mut tx: sqlx::Transaction<'_, sqlx::Postgres>, req: &[u8]) -> Response {
    if sqlx::query("UPDATE native_approval_requests SET state = 'failed' WHERE req = $1 AND state = 'approved'")
        .bind(req)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    if sqlx::query(
        "UPDATE native_approval_tickets SET state = 'cancelled'
         WHERE tkt = (SELECT tkt FROM native_approval_requests WHERE req = $1)
           AND state = 'attached'",
    )
    .bind(req)
    .execute(&mut *tx)
    .await
    .is_err()
        || tx.commit().await.is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    json_err(StatusCode::CONFLICT, "authority-changed")
}

async fn complete(
    State(svc): State<NativeApproval>,
    headers: HeaderMap,
    body: Result<Json<ReqQuery>, JsonRejection>,
) -> Response {
    let body = match take_json(body) {
        Ok(body) => body,
        Err(resp) => return resp,
    };
    if let Some(resp) = cross_site(&headers, &svc.issuer) {
        return resp;
    }
    let Some(browser) = cookie_secret(&headers) else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    let Ok(req) = unb64(&body.req) else {
        return json_err(StatusCode::BAD_REQUEST, "malformed");
    };
    let mut tx = match svc.store.pool().begin().await {
        Ok(tx) => tx,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if sqlx::query("SELECT set_config('lock_timeout', $1, true)")
        .bind(LOCK_TIMEOUT)
        .execute(&mut *tx)
        .await
        .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let held: Option<Vec<u8>> = match sqlx::query_scalar(
        "SELECT tkt FROM native_approval_requests WHERE req = $1",
    )
    .bind(&req)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row.flatten(),
        Err(err) => return store_err(&err),
    };
    if let Some(held) = &held {
        if let Err(err) = sqlx::query(
            "SELECT state FROM native_approval_tickets WHERE tkt = $1 FOR UPDATE",
        )
        .bind(held)
        .fetch_optional(&mut *tx)
        .await
        {
            return store_err(&err);
        }
    }
    let row: Option<(String, Vec<u8>, Option<i64>, Option<Vec<u8>>, String, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<String>, Option<Vec<u8>>, Option<String>, Option<Vec<u8>>, Option<Vec<u8>>)> = match sqlx::query_as(
        "SELECT state, bind, exp, xid, purpose, client_id, redirect_uri, code_challenge, scope, nonce, oauth_state, transcript, sig_alg, sig, tkt
         FROM native_approval_requests WHERE req = $1 FOR UPDATE",
    )
    .bind(&req)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(row) => row,
        Err(err) => return store_err(&err),
    };
    let Some((state, bind, exp, xid, purpose, client_id, redirect, challenge, scope, nonce, oauth_state, transcript, _sig_alg, _sig, current)) = row else {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    };
    if !same_bytes(bind.as_slice(), &sha256(&browser)) {
        return json_err(StatusCode::UNAUTHORIZED, "bad-secret");
    }
    if current != held {
        return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy");
    }
    if state == "completed" {
        return json_err(StatusCode::CONFLICT, "already-completed");
    }
    if state == "attached" {
        return json_err(StatusCode::CONFLICT, "not-approved");
    }
    if state != "approved" {
        let code = match state.as_str() {
            "created" => "not-attached",
            "denied" | "cancelled" | "expired" | "failed" => state.as_str(),
            _ => "not-attached",
        };
        return json_err(StatusCode::CONFLICT, code);
    }
    let now = svc.now();
    if exp.unwrap_or(0) < now as i64 {
        let request = sqlx::query(
            "UPDATE native_approval_requests SET state = 'expired'
             WHERE req = $1 AND state = 'approved'",
        )
        .bind(&req)
        .execute(&mut *tx)
        .await;
        let ticket = sqlx::query(
            "UPDATE native_approval_tickets SET state = 'expired'
             WHERE tkt = (SELECT tkt FROM native_approval_requests WHERE req = $1)
               AND state = 'attached'",
        )
        .bind(&req)
        .execute(&mut *tx)
        .await;
        if request.is_err() || ticket.is_err() || tx.commit().await.is_err() {
            return StatusCode::INTERNAL_SERVER_ERROR.into_response();
        }
        return json_err(StatusCode::CONFLICT, "expired");
    }
    let Some(xid) = xid else {
        return json_err(StatusCode::CONFLICT, "failed");
    };
    let xid_bytes: [u8; 32] = match xid.as_slice().try_into() {
        Ok(v) => v,
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    if let Err(resp) = lock_xid(&mut tx, &xid_bytes).await {
        return resp;
    }
    let authority = match NativeAuthority::authority_for_update(&mut tx, &xid_bytes, now, true).await {
        Ok(a) => a,
        Err(AuthorityError::Busy) => return json_err(StatusCode::SERVICE_UNAVAILABLE, "busy"),
        Err(_) => return StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    };
    let parsed = transcript.as_deref().and_then(|b| ApprovalTranscript::from_bytes(b).ok());
    let Some(parsed) = parsed else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if !authority.permits(parsed.key.alg_tag(), parsed.key.bytes(), "auth", now) {
        return fail_completion(tx, &req).await;
    }
    let Authority::Active { state: head, .. } = &authority else {
        return fail_completion(tx, &req).await;
    };
    let id = Uuid::new_v4();
    if sqlx::query(
        "INSERT INTO native_approval_provenance
            (id, xid, key_alg, key_bytes, fingerprint, state_at_approval, state_at_completion, purpose, mode, req, client_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'local', $9, $10)",
    )
    .bind(id)
    .bind(xid_bytes.as_slice())
    .bind(parsed.key.alg_tag())
    .bind(parsed.key.bytes())
    .bind(sha256(&parsed.key.encoded()).as_slice())
    .bind(parsed.authority_state.as_slice())
    .bind(head.as_slice())
    .bind(&purpose)
    .bind(&req)
    .bind(&client_id)
    .execute(&mut *tx)
    .await
    .is_err()
    {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let completed = sqlx::query(
        "UPDATE native_approval_requests SET state = 'completed' WHERE req = $1 AND state = 'approved'",
    )
    .bind(&req)
    .execute(&mut *tx)
    .await;
    let Ok(completed) = completed else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if completed.rows_affected() != 1 {
        return json_err(StatusCode::CONFLICT, "not-approved");
    }
    let used = sqlx::query(
        "UPDATE native_approval_tickets SET state = 'used'
         WHERE tkt = (SELECT tkt FROM native_approval_requests WHERE req = $1)
           AND state = 'attached'",
    )
    .bind(&req)
    .execute(&mut *tx)
    .await;
    let Ok(used) = used else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    if used.rows_affected() != 1 {
        return json_err(StatusCode::CONFLICT, "not-attached");
    }
    if tx.commit().await.is_err() {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    }
    let xid = Xid::from_bytes(xid_bytes);
    if svc.fail_issue.load(std::sync::atomic::Ordering::Relaxed) {
        return json_err(StatusCode::CONFLICT, "start-again");
    }
    let replacement = set_bind_cookie(&random(32));
    if purpose == PURPOSE_FIRST_PARTY {
        let Ok(token) = svc.accounts.issue_with(xid, Some(id)) else {
            return json_err(StatusCode::CONFLICT, "start-again");
        };
        let mut headers = HeaderMap::new();
        headers.insert(header::SET_COOKIE, crate::account::set_cookie(&token, true));
        if let Some(bind) = replacement.get(header::SET_COOKIE) {
            headers.append(header::SET_COOKIE, bind.clone());
        }
        return (headers, Json(json!({ "state": "completed", "session": true }))).into_response();
    }
    let pending = PendingAuthorization {
        client_id: client_id.unwrap_or_default(),
        redirect_uri: redirect.unwrap_or_default(),
        code_challenge: challenge.unwrap_or_default(),
        state: oauth_state,
        nonce,
        scope: scope.unwrap_or_else(|| "openid".into()),
    };
    match svc.provider.issue_code_with_provenance(&pending, xid, Some(id)) {
        Ok(code) => {
            let hash = sha256(code.as_bytes());
            if sqlx::query(
                "INSERT INTO native_approval_issued (code_hash, provenance_id) VALUES ($1, $2)",
            )
            .bind(hash.as_slice())
            .bind(id)
            .execute(svc.store.pool())
            .await
            .is_err()
            {
                return json_err(StatusCode::CONFLICT, "start-again");
            }
            let Ok(url) = approval_redirect(&pending.redirect_uri, &code, pending.state.as_deref()) else {
                return json_err(StatusCode::CONFLICT, "start-again");
            };
            let mut response = Json(json!({ "state": "completed", "redirect": url })).into_response();
            response.headers_mut().extend(replacement.clone());
            response
        }
        Err(_) => json_err(StatusCode::CONFLICT, "start-again"),
    }
}

/// Account page for a native identity that has no custody row.
pub async fn native_account_html(store: &KeysStore, xid: Xid) -> Option<String> {
    let authority = NativeAuthority::new(store.pool().clone())
        .authority_snapshot(xid.as_bytes(), unix_now(), true)
        .await
        .ok()?;
    let Authority::Active { operational, .. } = authority else {
        return None;
    };
    let mut keys = String::new();
    for op in operational {
        keys.push_str(&render_key_line(&op.alg, &op.key, &op.privileges));
    }
    Some(format!(
        "<!doctype html><title>Your account — IdentiKey</title>\
         <h1>Your account</h1>\
         <p>Custody: only you, no recovery.</p>\
         <p>This identity has no hosted signing key.</p>\
         <ul>{keys}</ul>"
    ))
}

fn render_key_line(alg: &str, key: &[u8], privileges: &[String]) -> String {
    let privileges = privileges
        .iter()
        .map(|p| crate::pages::html_escape(p))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        "<li>{} {} ({})</li>",
        crate::pages::html_escape(alg),
        crate::pages::html_escape(&b64(key)),
        privileges
    )
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Debug-only history load. Not an HTTP route. Absent from a release build,
/// so the installed identikey-local binary cannot run it. A debug
/// `cargo run -p identikey-server -- native-approval load-history <file>`
/// ingests the file through `NativeAuthority::ingest_candidate`.
#[cfg(debug_assertions)]
async fn load_history_dev(args: &[String]) -> Result<(), BoxError> {
    let path = args
        .get(1)
        .ok_or("usage: identikey-server native-approval load-history <file>")?;
    let url = std::env::var("DATABASE_URL").map_err(|_| "DATABASE_URL is required")?;
    let bytes = std::fs::read(path)?;
    let doc: serde_json::Value = serde_json::from_slice(&bytes)?;
    let records = doc
        .get("records")
        .and_then(|v| v.as_array())
        .ok_or("history file needs a records array")?;
    let store = KeysStore::connect(&url).await?;
    let authority = NativeAuthority::new(store.pool().clone());
    for record in records {
        let unsigned = unb64(record["unsigned"].as_str().unwrap_or(""))
            .map_err(|_| "unsigned is not base64url")?;
        let mut sigs = Vec::new();
        for sig in record["sigs"].as_array().ok_or("sigs must be an array")? {
            sigs.push(identikey_auth::native_state::RawSig {
                alg: sig["alg"].as_str().unwrap_or("").to_string(),
                sig: unb64(sig["sig"].as_str().unwrap_or("")).map_err(|_| "sig is not base64url")?,
            });
        }
        let ingested = authority
            .ingest_candidate(&unsigned, &sigs, true, None)
            .await?;
        println!("{:?}", ingested.outcome);
    }
    Ok(())
}

#[cfg(test)]
mod attach_checks {
    use super::{authority_refusal, classify_attach, render_key_line, sha256, text_ok, AttachFailure};
    use identikey_keys::native_authority::{Authority, Operational};

    #[test]
    fn account_html_escapes_a_hostile_alg() {
        let html = render_key_line("<script>", b"<>", &["\"><img".into()]);
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&quot;&gt;&lt;img"));
        assert!(!html.contains("<script>"));
        assert!(!html.contains("<img"));
    }

    #[test]
    fn a_wrong_secret_is_not_a_cancel_cause() {
        let secret = [1u8; 32];
        let cookie = [2u8; 32];
        let secret_hash = sha256(&secret);
        let cookie_hash = sha256(&cookie);
        let failure = classify_attach(&[9u8; 32], &secret_hash, &cookie, Some(&cookie_hash), &cookie_hash);
        assert_eq!(failure, Some(AttachFailure::Secret));
    }

    #[test]
    fn each_binding_failure_is_distinct() {
        let secret = [1u8; 32];
        let cookie = [2u8; 32];
        let secret_hash = sha256(&secret);
        let cookie_hash = sha256(&cookie);
        assert_eq!(
            classify_attach(&secret, &secret_hash, &cookie, Some(&cookie_hash), &cookie_hash),
            None
        );
        assert_eq!(
            classify_attach(&[9u8; 32], &secret_hash, &cookie, Some(&cookie_hash), &cookie_hash),
            Some(AttachFailure::Secret)
        );
        let other = sha256(&[3u8; 32]);
        assert_eq!(
            classify_attach(&secret, &secret_hash, &cookie, Some(other.as_slice()), &cookie_hash),
            Some(AttachFailure::ClaimCookie)
        );
        assert_eq!(
            classify_attach(&secret, &secret_hash, &cookie, None, &cookie_hash),
            Some(AttachFailure::ClaimCookie)
        );
        assert_eq!(
            classify_attach(&secret, &secret_hash, &cookie, Some(&cookie_hash), other.as_slice()),
            Some(AttachFailure::RequestBind)
        );
    }

    fn active(head: [u8; 32], key: &[u8]) -> Authority {
        Authority::Active {
            xid: [1u8; 32],
            state: head,
            head_seq: 1,
            operational: vec![Operational {
                alg: "ed25519".into(),
                key: key.to_vec(),
                privileges: vec!["auth".into()],
                not_before: None,
                not_after: None,
            }],
        }
    }

    #[test]
    fn key_not_authorized_requires_a_matching_active_head() {
        let head = [0x22u8; 32];
        let key = [0x33u8; 32];
        let other = [0x44u8; 32];
        assert_eq!(
            authority_refusal(&active(head, &key), &head, "ed25519", &other, 1),
            Some("key-not-authorized")
        );
        assert_eq!(authority_refusal(&active(head, &key), &head, "ed25519", &key, 1), None);
        for authority in [
            Authority::Unknown,
            Authority::NotNative,
            Authority::None { status: "conflicted".into(), reason: "fork".into() },
            Authority::None { status: "superseded".into(), reason: "rotated".into() },
            active(other, &key),
        ] {
            assert_eq!(
                authority_refusal(&authority, &head, "ed25519", &key, 1),
                Some("stale-state"),
                "{authority:?}"
            );
        }
    }

    #[test]
    fn overlong_and_non_nfc_text_are_refused_before_storage() {
        assert_eq!(text_ok(&"a".repeat(2048)), Ok(()));
        assert_eq!(text_ok(&"a".repeat(2049)), Err("text-length"));
        assert_eq!(text_ok("e\u{0301}"), Err("not-canonical"));
        assert_eq!(text_ok("é"), Ok(()));
    }
}
