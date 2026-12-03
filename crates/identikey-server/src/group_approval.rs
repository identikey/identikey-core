//! HTTP ceremony for the managed group approval (openspec managed-custody,
//! change `add-managed-group-approval`).
//!
//! Mounted under `/group-approval` only when `IDENTIKEY_GROUP_APPROVAL` is
//! exactly `1`, and outside the hosted application's cross-origin policy.
//! No route here reads the account cookie. The ceremony itself, and every
//! check of an entry, is `identikey_keys::group_approval`.

use std::sync::Arc;

use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use identikey_keys::{
    BeginGroupApproval, GroupApprovalError, GroupApprovalFinish, GroupApprovalProof,
    GroupApprovalStanding, GroupApprovalStatus, KeysStore, ManagedKeyring, RetrievedGroupApproval,
    Xid,
};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use uuid::Uuid;
use webauthn_rs::prelude::PublicKeyCredential;

use crate::BoxError;
use crate::ceremonies::CeremonyHub;
use crate::pages;

/// The environment variable that mounts the ceremony.
pub const FLAG: &str = "IDENTIKEY_GROUP_APPROVAL";
pub const BASE_PATH: &str = "/group-approval";
/// The most bytes a request body may have.
const MAX_BODY: usize = 524_288;

/// Exactly `1` mounts the ceremony. Unset or empty leaves it off. Any other
/// value fails boot.
pub fn flag_from_env(raw: Option<&str>) -> Result<bool, BoxError> {
    match raw.map(str::trim).filter(|value| !value.is_empty()) {
        None => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(format!("{FLAG} must be unset or exactly 1").into()),
    }
}

/// What the routes hold.
#[derive(Clone)]
pub struct GroupApproval {
    pub store: KeysStore,
    pub ceremonies: Arc<CeremonyHub>,
    pub managed_keys: Arc<ManagedKeyring>,
    /// `IDENTIKEY_DEV_LOGIN` is exactly `1`.
    pub dev_login: bool,
}

/// Mount the ceremony, or make its base path and everything under it 404,
/// never the static fallback.
pub fn with_group_approval(app: Router, approval: Option<GroupApproval>) -> Router {
    let Some(approval) = approval else {
        let off = || async { StatusCode::NOT_FOUND };
        return app.merge(
            Router::new()
                .route(BASE_PATH, any(off))
                .route(&format!("{BASE_PATH}/"), any(off))
                .route(&format!("{BASE_PATH}/{{*rest}}"), any(off)),
        );
    };
    let missing = || async { StatusCode::NOT_FOUND };
    let mut routes = Router::new()
        .route("/group-approval/begin", post(begin))
        .route("/group-approval/finish/a3", post(finish_a3))
        .route("/group-approval/retrieve", post(retrieve))
        .route("/group-approval/key/{xid}", get(key))
        // The page is `GET /group-approval/{request_id}`. It shares the
        // catch-all, so every other path under the base is 404 and never
        // the static fallback.
        .route(
            &format!("{BASE_PATH}/{{*rest}}"),
            get(page).fallback(missing),
        );
    // The stand-in exists only under the development flag. Without it the
    // path is 404 like any other that is not a route.
    routes = if approval.dev_login {
        routes.route("/group-approval/finish/dev", post(finish_dev))
    } else {
        routes.route("/group-approval/finish/dev", any(missing))
    };
    app.merge(
        routes
            .route(BASE_PATH, any(missing))
            .route(&format!("{BASE_PATH}/"), any(missing))
            .layer(DefaultBodyLimit::max(MAX_BODY))
            .with_state(approval),
    )
}

/// `identikey-server group-approval prune`: delete attempts whose expiry is
/// at least a day past. The operator's; no request does this.
pub async fn command(args: &[String]) -> Result<(), BoxError> {
    if args.first().map(String::as_str) != Some("prune") || args.len() != 1 {
        return Err("usage: identikey-server group-approval prune".into());
    }
    let url = crate::database_url(std::env::var("DATABASE_URL").ok())?;
    let store = KeysStore::connect(&url).await?;
    let deleted = store
        .prune_group_approvals(unix_now())
        .await
        .map_err(|error| format!("prune failed: {}", error.name))?;
    println!("{deleted} deleted");
    Ok(())
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        header::HeaderValue::from_static("no-store"),
    );
    response
}

fn refusal(error: &GroupApprovalError) -> Response {
    let status = match error.status {
        GroupApprovalStatus::Refused => StatusCode::BAD_REQUEST,
        GroupApprovalStatus::NotFound => StatusCode::NOT_FOUND,
        GroupApprovalStatus::Ended => StatusCode::CONFLICT,
        GroupApprovalStatus::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let body = match &error.reason {
        Some(reason) => serde_json::json!({ "error": error.name, "reason": reason }),
        None => serde_json::json!({ "error": error.name }),
    };
    no_store((status, Json(body)).into_response())
}

fn malformed() -> Response {
    no_store(
        (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "malformed" })),
        )
            .into_response(),
    )
}

fn b64(text: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}

fn b58_32(text: &str) -> Option<[u8; 32]> {
    // An XID's text form is base58btc of 32 bytes; a group XID, an entry
    // hash, and a key have the same text form.
    let parsed: Xid = text.parse().ok()?;
    (parsed.to_string() == text).then_some(*parsed.as_bytes())
}

fn b58(bytes: &[u8]) -> String {
    Xid::try_from_slice(bytes).map_or_else(|_| String::new(), |xid| xid.to_string())
}

/// A JSON body, read by hand so that a body that is not the closed object
/// is answered `malformed` in this ceremony's own shape.
fn parse<T: serde::de::DeserializeOwned>(body: &[u8]) -> Option<T> {
    serde_json::from_slice(body).ok()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BeginRequest {
    xid: String,
    group: String,
    proposal: Option<String>,
    entry: Option<String>,
    bundle: Option<String>,
    verifier_commitment: String,
    proof: String,
}

async fn begin(State(state): State<GroupApproval>, body: axum::body::Bytes) -> Response {
    // B1.
    let Some(body) = parse::<BeginRequest>(&body) else {
        return malformed();
    };
    let (Some(xid), Some(group)) = (b58_32(&body.xid), b58_32(&body.group)) else {
        return malformed();
    };
    let xid = Xid::from_bytes(xid);
    let Some(commitment) =
        b64(&body.verifier_commitment).and_then(|c| <[u8; 32]>::try_from(c).ok())
    else {
        return malformed();
    };
    let proof = match body.proof.as_str() {
        "a3" => GroupApprovalProof::A3,
        "dev" => GroupApprovalProof::Dev,
        _ => return malformed(),
    };
    let decode = |field: &Option<String>| match field {
        None => Some(None),
        Some(text) => b64(text).map(Some),
    };
    let (Some(proposal), Some(entry), Some(bundle)) = (
        decode(&body.proposal),
        decode(&body.entry),
        decode(&body.bundle),
    ) else {
        return malformed();
    };
    if proposal.is_some() == entry.is_some() {
        return malformed();
    }
    let request = BeginGroupApproval {
        xid,
        group,
        proposal: proposal.as_deref(),
        entry: entry.as_deref(),
        bundle: bundle.as_deref(),
        verifier_commitment: commitment,
        proof,
        dev_enabled: state.dev_login,
        now: unix_now(),
    };
    let begun = if proof == GroupApprovalProof::A3 {
        // The passkeys are read before the ceremony's own steps; an account
        // with none is refused by the ceremony at its place (B3).
        let passkeys = match state
            .ceremonies
            .group_assert_passkeys(&state.store, xid)
            .await
        {
            Ok(passkeys) => passkeys,
            Err(error) => {
                tracing::error!(%error, "group approval: passkeys");
                Vec::new()
            }
        };
        let ceremonies = Arc::clone(&state.ceremonies);
        let start = move |digest: &[u8; 32]| {
            ceremonies
                .start_group_assert(&passkeys, digest)
                .map_err(|error| error.to_string())
        };
        state
            .store
            .begin_group_approval(request, Some(&start))
            .await
    } else {
        state.store.begin_group_approval(request, None).await
    };
    match begun {
        Ok(begun) => {
            let mut answer = serde_json::Map::new();
            let fields = serde_json::json!({
                "request_id": begun.request_id,
                "proof": begun.proof.as_str(),
                "consent_digest": URL_SAFE_NO_PAD.encode(begun.consent_digest),
                "page": format!("{BASE_PATH}/{}", begun.request_id),
                "exp": begun.exp,
                "entry": b58(&begun.entry_hash),
                "sign_digest": URL_SAFE_NO_PAD.encode(begun.sign_digest),
                "key": b58(&begun.key),
                "role": begun.role.as_str(),
            });
            if let serde_json::Value::Object(fields) = fields {
                answer.extend(fields);
            }
            if let Some(options) = begun.options {
                answer.insert("options".into(), options);
            }
            no_store(Json(answer).into_response())
        }
        Err(error) => refusal(&error),
    }
}

async fn page(State(state): State<GroupApproval>, Path(request_id): Path<String>) -> Response {
    let Ok(request_id) = Uuid::parse_str(&request_id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let view = match state
        .store
        .group_approval_page(request_id, unix_now())
        .await
    {
        Ok(view) => view,
        Err(error) if error.status == GroupApprovalStatus::NotFound => {
            return StatusCode::NOT_FOUND.into_response();
        }
        Err(error) => return refusal(&error),
    };
    let (standing, reason) = match &view.standing {
        GroupApprovalStanding::Pending => ("pending", None),
        GroupApprovalStanding::Expired => ("expired", None),
        GroupApprovalStanding::Signed => ("signed", None),
        GroupApprovalStanding::Failed(reason) => ("failed", Some(reason.as_str())),
    };
    let html = pages::group_approval(&pages::GroupApprovalView {
        request_id: &view.request_id.to_string(),
        account: &view.xid.to_string(),
        group: &b58(&view.group),
        entry: &b58(&view.entry_hash),
        kind: &view.kind,
        seq: view.seq,
        key: &b58(&view.key),
        role: view.role.as_str(),
        dev: view.proof == GroupApprovalProof::Dev,
        entry_exp: view.entry_exp,
        exp: view.exp,
        standing,
        reason,
        changes: &view.changes,
        options: view.options.as_ref(),
    });
    // Only the page's own script runs: it is allowed by its hash.
    let script_hash = base64::engine::general_purpose::STANDARD
        .encode(Sha256::digest(pages::group_approval_script().as_bytes()));
    let csp = format!(
        "default-src 'none'; script-src 'sha256-{script_hash}'; style-src 'unsafe-inline'; \
         connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
    );
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "no-store"),
            (header::X_FRAME_OPTIONS, "DENY"),
            (header::CONTENT_SECURITY_POLICY, csp.as_str()),
        ],
        html,
    )
        .into_response()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishA3Request {
    request_id: Uuid,
    credential: PublicKeyCredential,
}

async fn finish_a3(State(state): State<GroupApproval>, body: axum::body::Bytes) -> Response {
    let Some(body) = parse::<FinishA3Request>(&body) else {
        return malformed();
    };
    finished(
        state
            .store
            .finish_group_approval(
                &state.managed_keys,
                body.request_id,
                GroupApprovalFinish::A3 {
                    webauthn: state.ceremonies.verifier(),
                    credential: &body.credential,
                },
                unix_now(),
            )
            .await,
    )
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FinishDevRequest {
    request_id: Uuid,
    consent_digest: String,
}

async fn finish_dev(State(state): State<GroupApproval>, body: axum::body::Bytes) -> Response {
    let Some(body) = parse::<FinishDevRequest>(&body) else {
        return malformed();
    };
    let Some(digest) = b64(&body.consent_digest) else {
        return malformed();
    };
    finished(
        state
            .store
            .finish_group_approval(
                &state.managed_keys,
                body.request_id,
                GroupApprovalFinish::Dev {
                    consent_digest: &digest,
                },
                unix_now(),
            )
            .await,
    )
}

fn finished(result: Result<(), GroupApprovalError>) -> Response {
    match result {
        Ok(()) => no_store(Json(serde_json::json!({ "state": "signed" })).into_response()),
        Err(error) => refusal(&error),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetrieveRequest {
    request_id: Uuid,
    verifier: String,
}

async fn retrieve(State(state): State<GroupApproval>, body: axum::body::Bytes) -> Response {
    let Some(body) = parse::<RetrieveRequest>(&body) else {
        return malformed();
    };
    let answer = match state
        .store
        .retrieve_group_approval(body.request_id, &body.verifier, unix_now())
        .await
    {
        Ok(RetrievedGroupApproval::Pending) => serde_json::json!({ "state": "pending" }),
        Ok(RetrievedGroupApproval::Expired) => serde_json::json!({ "state": "expired" }),
        Ok(RetrievedGroupApproval::Failed { reason }) => {
            serde_json::json!({ "state": "failed", "reason": reason })
        }
        Ok(RetrievedGroupApproval::Signed {
            key,
            sig,
            signature,
            proposal,
        }) => serde_json::json!({
            "state": "signed",
            "key": URL_SAFE_NO_PAD.encode(key),
            "sig": URL_SAFE_NO_PAD.encode(sig),
            "signature": URL_SAFE_NO_PAD.encode(signature),
            "proposal": URL_SAFE_NO_PAD.encode(proposal),
        }),
        Err(error) => return refusal(&error),
    };
    no_store(Json(answer).into_response())
}

async fn key(State(state): State<GroupApproval>, Path(xid): Path<String>) -> Response {
    let Some(bytes) = b58_32(&xid) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match state.store.group_approval_key(Xid::from_bytes(bytes)).await {
        Ok(Some(key)) => {
            no_store(Json(serde_json::json!({ "xid": xid, "key": b58(&key) })).into_response())
        }
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(error) => refusal(&error),
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_arguments
)]
#[path = "group_approval_tests.rs"]
mod tests;
