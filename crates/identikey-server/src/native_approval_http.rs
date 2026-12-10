//! HTTP and Postgres oracles for native browser approval.
//! RELAY-1, RELAY-2, and RELAY-5 are app behavior. This file asserts the
//! OP side only: no remote mode, no pairing route, and a request that
//! nobody attaches stays `created`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};

use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use axum::Router;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use dcbor::{CBOR, Map};
use identikey_auth::browser_approval::{
    sign_approval, ApprovalPublicKey, ApprovalTranscript, ApprovalUse, OidcFields,
};
use identikey_auth::{signing_payload, Challenge};
use identikey_auth::key::ClassicalPublicKey;
use identikey_auth::native_state::{xid_for_ed25519, RawSig, NATIVE_DOMAIN};
use identikey_auth::ClassicalAlg;
use identikey_auth::{Signer, SoftwareSigner};
use tower::ServiceExt;
use identikey_keys::native_authority::{Authority, NativeAuthority};
use identikey_keys::{KeysStore, Xid};
use identikey_oidc::{Client, PairwiseExport, PairwiseSalt, Provider};
use serde_json::Value;
use sha2::{Digest, Sha256};
use sqlx::PgPool;

use super::native_approval::{
    prune, provenance_still_authorized, sync_proof, with_native_approval, NativeApproval,
};
use super::{account_page, parse_webauthn_config, router_with_keyring, AppState};
use identikey_keys::ManagedKeyring;

struct World {
    app: Router,
    pool: PgPool,
    native: NativeApproval,
    xid: [u8; 32],
    device: [u8; 32],
    control: [u8; 32],
    genesis: Vec<u8>,
    head: [u8; 32],
}

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

fn sign(secret: &[u8; 32], msg: &[u8]) -> Vec<u8> {
    SoftwareSigner::from_ed25519_seed(*secret)
        .sign_classical(msg)
        .unwrap()
        .bytes
}

fn domain_payload(unsigned: &[u8]) -> Vec<u8> {
    CBOR::from(vec![
        CBOR::from(NATIVE_DOMAIN),
        CBOR::to_byte_string(unsigned),
    ])
    .to_cbor_data()
}

fn op(key: Vec<u8>) -> CBOR {
    let mut map = Map::new();
    map.insert("alg", "ed25519");
    map.insert("key", CBOR::to_byte_string(key));
    map.insert("privileges", vec![CBOR::from("auth")]);
    CBOR::from(map)
}

fn signed(secret: &[u8; 32], seq: u64, prev: Option<[u8; 32]>, ops: Vec<CBOR>) -> (Vec<u8>, Vec<RawSig>, [u8; 32]) {
    let pk: [u8; 32] = SoftwareSigner::from_ed25519_seed(*secret)
        .classical_public_key()
        .bytes
        .as_slice()
        .try_into()
        .unwrap();
    let xid = xid_for_ed25519(&pk);
    let mut map = Map::new();
    map.insert("v", 2u64);
    map.insert("seq", seq);
    map.insert("xid", CBOR::to_byte_string(xid));
    let mut classical = Map::new();
    classical.insert("alg", "ed25519");
    classical.insert("key", CBOR::to_byte_string(pk));
    let mut control = Map::new();
    control.insert("classical", CBOR::from(classical));
    map.insert("control", CBOR::from(control));
    map.insert("operational", ops);
    if let Some(prev) = prev {
        map.insert("prev", CBOR::to_byte_string(prev));
    }
    let unsigned = CBOR::from(map).to_cbor_data();
    let sig = sign(secret, &domain_payload(&unsigned));
    (unsigned, vec![RawSig { alg: "ed25519".into(), sig }], xid)
}

async fn world(pool: PgPool) -> World {
    world_with(pool, true).await
}

async fn world_with(pool: PgPool, install_recheck: bool) -> World {
    let control = [1u8; 32];
    let device = [9u8; 32];
    let pk = SoftwareSigner::from_ed25519_seed(device).classical_public_key().bytes;
    let (genesis, sigs, xid) = signed(&control, 1, None, vec![op(pk)]);
    let store = NativeAuthority::new(pool.clone());
    let ingested = store.ingest_candidate(&genesis, &sigs, true, None).await.unwrap();
    assert!(matches!(ingested.outcome, identikey_keys::native_authority::Outcome::Accepted));
    let Authority::Active { state: head, .. } = store.authority_snapshot(&xid, 10, true).await.unwrap() else {
        panic!("native identity is not active");
    };
    let keys = KeysStore::from_pool(pool.clone());
    let salt = PairwiseSalt::from_hex(&"ab".repeat(32)).unwrap();
    let provider = Arc::new(Provider::generate("http://127.0.0.1:8080", salt).unwrap());
    provider.register(
        Client::new("smoke", "127.0.0.1").with_redirect("http://127.0.0.1:9999/cb"),
    );
    provider.register(
        Client::new("other", "127.0.0.1").with_redirect("http://127.0.0.1:9998/cb"),
    );
    let accounts = Arc::new(crate::account::AccountSessions::default());
    if install_recheck {
        let sessions = Arc::clone(&accounts);
        let recheck_pool = pool.clone();
        provider.set_native_recheck(Arc::new(move |id| {
            let pool = recheck_pool.clone();
            let sessions = Arc::clone(&sessions);
            Box::pin(async move {
                let ok = provenance_still_authorized(&pool, id).await;
                if !ok {
                    sessions.end_provenance(id);
                }
                ok
            })
        }));
    }
    let native = NativeApproval {
        store: keys.clone(),
        provider: Arc::clone(&provider),
        accounts: Arc::clone(&accounts),
        issuer: provider.issuer().to_string(),
        now_override: Arc::new(AtomicU64::new(0)),
        fail_issue: Arc::new(AtomicBool::new(false)),
    };
    let webauthn = parse_webauthn_config(Some("localhost"), Some("http://127.0.0.1:8080")).unwrap();
    let app = with_native_approval(
        router_with_keyring(
            keys,
            provider,
            false,
            webauthn,
            accounts,
            Arc::new(ManagedKeyring::single("test", [0x6d; 32])),
            None,
            true,
        ),
        Some(native.clone()),
    );
    World { app, pool, native, xid, device, control, genesis, head }
}

fn origin() -> &'static str {
    "http://127.0.0.1:8080"
}

fn park_req(qs: &str, port: u16) -> Request<Body> {
    peer(
        Request::builder()
            .method("POST")
            .uri(format!("/native-approval/park?{qs}"))
            .header("origin", origin())
            .body(Body::empty())
            .unwrap(),
        port,
    )
}

fn peer(req: Request<Body>, port: u16) -> Request<Body> {
    let mut req = req;
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([10, 0, 0, 1], port))));
    req
}

async fn call(app: &Router, req: Request<Body>) -> (StatusCode, Value, String) {
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let cookie = response
        .headers()
        .get(header::SET_COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json, cookie)
}

fn cookie_pair(set_cookie: &str) -> String {
    set_cookie.split(';').next().unwrap_or("").to_string()
}

struct Ticket {
    tkt: String,
    app_secret: String,
    attach_secret: String,
}

async fn mint(world: &World, xid: [u8; 32]) -> Ticket {
    let (status, json, _) = call(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri("/native-approval/tickets")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"xid":"{}","mode":"local"}}"#,
                    Xid::from_bytes(xid)
                )))
                .unwrap(),
            1,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{json}");
    Ticket {
        tkt: json["tkt"].as_str().unwrap().to_string(),
        app_secret: json["app_secret"].as_str().unwrap().to_string(),
        attach_secret: json["attach_secret"].as_str().unwrap().to_string(),
    }
}

async fn create_first_party(world: &World) -> (String, String) {
    let (status, json, cookie) = call(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri("/native-approval/requests")
                .header("content-type", "application/json")
                .header("origin", origin())
                .body(Body::from(r#"{"purpose":"first-party-session"}"#))
                .unwrap(),
            2,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    (json["req"].as_str().unwrap().to_string(), cookie_pair(&cookie))
}

async fn claim(world: &World, ticket: &Ticket, cookie: &str) -> StatusCode {
    let (status, _, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", cookie)
            .body(Body::from(format!(
                r#"{{"tkt":"{}","attach_secret":"{}"}}"#,
                ticket.tkt, ticket.attach_secret
            )))
            .unwrap(),
    )
    .await;
    status
}

async fn attach(world: &World, ticket: &Ticket, req: &str, cookie: &str) -> (StatusCode, Value) {
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/attach")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", cookie)
            .body(Body::from(format!(
                r#"{{"tkt":"{}","req":"{}","attach_secret":"{}"}}"#,
                ticket.tkt, req, ticket.attach_secret
            )))
            .unwrap(),
    )
    .await;
    (status, json)
}

async fn ticket_json(world: &World, ticket: &Ticket) -> Value {
    let (_, json, _) = call(
        &world.app,
        Request::builder()
            .uri(format!("/native-approval/tickets/{}", ticket.tkt))
            .header("authorization", format!("Bearer {}", ticket.app_secret))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    json
}

fn transcript_from(view: &Value, xid: [u8; 32], head: [u8; 32], device: [u8; 32], oidc: Option<OidcFields>) -> ApprovalTranscript {
    let raw = |name: &str| URL_SAFE_NO_PAD.decode(view[name].as_str().unwrap()).unwrap();
    let mut req = [0u8; 16];
    req.copy_from_slice(&raw("req"));
    let mut srv = [0u8; 32];
    srv.copy_from_slice(&raw("srv"));
    let mut tkt = [0u8; 16];
    tkt.copy_from_slice(&raw("tkt"));
    let mut bind = [0u8; 32];
    bind.copy_from_slice(&raw("bind"));
    ApprovalTranscript {
        issuer: view["iss"].as_str().unwrap().to_string(),
        use_for: match oidc {
            None => ApprovalUse::FirstPartySession,
            Some(fields) => ApprovalUse::OidcAuthorization(fields),
        },
        request_id: req,
        server_random: srv,
        ticket_id: tkt,
        bind,
        issued_at: view["iat"].as_u64().unwrap(),
        expires_at: view["exp"].as_u64().unwrap(),
        xid,
        authority_state: head,
        key: ApprovalPublicKey::Classical(ClassicalPublicKey {
            alg: ClassicalAlg::Ed25519,
            bytes: SoftwareSigner::from_ed25519_seed(device).classical_public_key().bytes,
        }),
    }
}

async fn approve(world: &World, ticket: &Ticket, transcript: &ApprovalTranscript) -> (StatusCode, Value) {
    let sig = sign_approval(&SoftwareSigner::from_ed25519_seed(world.device), transcript).unwrap();
    let body = serde_json::json!({
        "tkt": ticket.tkt,
        "transcript": b64(&transcript.to_bytes()),
        "sig": b64(sig.bytes()),
    });
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/approve")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", ticket.app_secret))
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    (status, json)
}

async fn complete(world: &World, req: &str, cookie: &str) -> (StatusCode, Value, String) {
    call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/complete")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn first_party_and_oidc_journeys(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    let (status, _) = attach(&world, &ticket, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    let (status, json) = approve(&world, &ticket, &transcript).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let (again, _) = approve(&world, &ticket, &transcript).await;
    assert_eq!(again, StatusCode::OK, "same approval bytes are the stored answer");
    let (status, json, set_cookie) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["session"], true);
    let account_cookie = cookie_pair(&set_cookie);
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(header::COOKIE, account_cookie.parse().unwrap());
    let state = AppState {
        store: world.native.store.clone(),
        provider: Arc::clone(&world.native.provider),
        webauthn: parse_webauthn_config(Some("localhost"), Some("http://127.0.0.1:8080")).unwrap(),
        ceremonies: Arc::new(crate::ceremonies::CeremonyHub::from_config(
            &parse_webauthn_config(Some("localhost"), Some("http://127.0.0.1:8080")).unwrap(),
        )),
        accounts: Arc::clone(&world.native.accounts),
        managed_keys: Arc::new(ManagedKeyring::single("test", [0x6d; 32])),
        local_register: false,
        native_approval: true,
    };
    let page = account_page(axum::extract::State(state.clone()), headers).await;
    let page_status = page.status();
    let html = axum::body::to_bytes(page.into_body(), 1_000_000).await.unwrap();
    let html = String::from_utf8(html.to_vec()).unwrap();
    assert_eq!(page_status, StatusCode::OK);
    assert!(html.contains("Custody: only you, no recovery."));
    assert!(html.contains("no hosted signing key"));
    let custody: i64 = sqlx::query_scalar("SELECT count(*) FROM custody_records WHERE xid = $1")
        .bind(world.xid.as_slice())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(custody, 0);
    let (doc_status, _, _) = call(
        &world.app,
        Request::builder()
            .uri(format!("/.well-known/xid/{}", Xid::from_bytes(world.xid)))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(doc_status, StatusCode::NOT_FOUND);

    let (second, json2, cookie2) = complete(&world, &req, &cookie).await;
    assert_eq!(second, StatusCode::CONFLICT, "{json2}");
    assert_eq!(json2["error"], "already-completed");
    assert!(cookie2.is_empty(), "a second complete mints nothing");

    let prev = sha256(&world.genesis);
    let (next, sigs, _) = signed(&world.control, 2, Some(prev), vec![]);
    NativeAuthority::new(world.pool.clone())
        .ingest_candidate(&next, &sigs, true, None)
        .await
        .unwrap();
    let mut headers = axum::http::HeaderMap::new();
    headers.insert(header::COOKIE, account_cookie.parse().unwrap());
    let page = account_page(axum::extract::State(state), headers).await;
    assert_eq!(page.status(), StatusCode::UNAUTHORIZED);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn oidc_code_pkce_refresh_and_privacy(pool: PgPool) {
    let world = world(pool).await;
    let verifier = "verifier-verifier-verifier-verifier-verifier";
    let challenge = b64(&sha256(verifier.as_bytes()));
    let pending = identikey_oidc::PendingAuthorization {
        client_id: "smoke".into(),
        redirect_uri: "http://127.0.0.1:9999/cb".into(),
        code_challenge: challenge.clone(),
        state: Some("rp-state".into()),
        nonce: Some("n".into()),
        scope: "openid".into(),
    };
    let parked = crate::native_approval::park_authorize(&world.native, pending, &axum::http::HeaderMap::new(), [0u8; 32]).await;
    let cookie = cookie_pair(
        parked.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).unwrap(),
    );
    let req: String = sqlx::query_scalar("SELECT encode(req, 'base64') FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    let req = req.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
    let ticket = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let mut rp = [0u8; 32];
    rp.copy_from_slice(&sha256(b"rp-state"));
    let transcript = transcript_from(
        &view,
        world.xid,
        world.head,
        world.device,
        Some(OidcFields {
            client_id: "smoke".into(),
            redirect_uri: "http://127.0.0.1:9999/cb".into(),
            code_challenge: challenge,
            scope: "openid".into(),
            nonce: Some("n".into()),
            rp_state: Some(rp),
        }),
    );
    let (status, json) = approve(&world, &ticket, &transcript).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let redirect = json["redirect"].as_str().unwrap();
    let code = redirect.split("code=").nth(1).unwrap().split('&').next().unwrap();
    let (status, token, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://127.0.0.1:9999/cb&client_id=smoke&code_verifier={verifier}"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let access = token["access_token"].as_str().unwrap();
    let refresh = token["refresh_token"].as_str().unwrap().to_string();
    let id_token = token["id_token"].as_str().unwrap();
    let payload = URL_SAFE_NO_PAD.decode(id_token.split('.').nth(1).unwrap()).unwrap_or_else(|_| {
        let mut padded = id_token.split('.').nth(1).unwrap().to_string();
        while padded.len() % 4 != 0 { padded.push('='); }
        base64::engine::general_purpose::URL_SAFE.decode(padded).unwrap()
    });
    let claims: Value = serde_json::from_slice(&payload).unwrap();
    for forbidden in ["xid", "fingerprint", "ast", "mode", "amr", "acr"] {
        assert!(claims.get(forbidden).is_none(), "{forbidden} in id token");
    }
    let (status, info, _) = call(
        &world.app,
        Request::builder()
            .uri("/userinfo")
            .header("authorization", format!("Bearer {access}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{info}");
    assert!(info.get("xid").is_none());
    assert!(info.get("sub").is_some());
    let (status, intro, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/introspect")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!("token={access}")))
            .unwrap(),
    )
    .await;
    assert_eq!(intro["active"], true);
    assert!(intro.get("xid").is_none());
    let _ = status;

    let export = PairwiseExport::for_xid(
        &PairwiseSalt::from_hex(&"ab".repeat(32)).unwrap(),
        Xid::from_bytes(world.xid),
    );
    assert_eq!(export.kdf, "HKDF-SHA-256");
    assert_eq!(export.xid, Xid::from_bytes(world.xid).to_string());
    let rendered = format!("{export:?}");
    assert!(!rendered.contains("fingerprint"));
    assert!(!rendered.contains("transcript"));

    let prev = sha256(&world.genesis);
    let (next, sigs, _) = signed(&world.control, 2, Some(prev), vec![]);
    NativeAuthority::new(world.pool.clone())
        .ingest_candidate(&next, &sigs, true, None)
        .await
        .unwrap();
    let (status, refreshed, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=refresh_token&refresh_token={refresh}&client_id=smoke"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refreshed}");
    assert_eq!(refreshed["error"], "invalid_grant");
    assert_eq!(refreshed["error_description"], "unknown or revoked refresh token");
    let (again_status, again, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=refresh_token&refresh_token={refresh}&client_id=smoke"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(again_status, status);
    assert_eq!(again, refreshed);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn rate_limit_uses_the_socket_peer(pool: PgPool) {
    let world = world(pool).await;
    let body = format!(r#"{{"xid":"{}","mode":"local"}}"#, Xid::from_bytes(world.xid));
    let mut last = StatusCode::OK;
    for _ in 0..31 {
        let (status, _, _) = call(
            &world.app,
            peer(
                Request::builder()
                    .method("POST")
                    .uri("/native-approval/tickets")
                    .header("content-type", "application/json")
                    .header("x-forwarded-for", "1.2.3.4")
                    .body(Body::from(body.clone()))
                    .unwrap(),
                9,
            ),
        )
        .await;
        last = status;
    }
    assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
    let (other, _, _) = call(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri("/native-approval/tickets")
                .header("content-type", "application/json")
                .header("x-forwarded-for", "1.2.3.4")
                .body(Body::from(body.clone()))
                .unwrap(),
            10,
        ),
    )
    .await;
    // Same IP, different port: the cap is the address, so this is still limited.
    assert_eq!(other, StatusCode::TOO_MANY_REQUESTS);
    let mut req = Request::builder()
        .method("POST")
        .uri("/native-approval/tickets")
        .header("content-type", "application/json")
        .header("x-forwarded-for", "9.9.9.9")
        .body(Body::from(body))
        .unwrap();
    req.extensions_mut().insert(ConnectInfo(SocketAddr::from(([10, 1, 0, 2], 1))));
    let (fresh, _, _) = call(&world.app, req).await;
    assert_eq!(fresh, StatusCode::CREATED);
    let mut bad = Request::builder()
        .method("POST")
        .uri("/native-approval/tickets")
        .header("content-type", "application/json")
        .body(Body::from(r#"{"xid":"aaaa","mode":"local"}"#))
        .unwrap();
    bad.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from(([10, 2, 0, 2], 1))));
    let (missing, json, _) = call(&world.app, bad).await;
    assert_eq!(missing, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "malformed");
    let (no_peer, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/tickets")
            .header("content-type", "application/json")
            .body(Body::from(format!(r#"{{"xid":"{}","mode":"local"}}"#, Xid::from_bytes(world.xid))))
            .unwrap(),
    )
    .await;
    assert_ne!(no_peer, StatusCode::CREATED);
    assert_ne!(no_peer, StatusCode::TOO_MANY_REQUESTS);
    let _ = json;
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn start_again_does_not_mint_twice(pool: PgPool) {
    let world = world(pool).await;
    world.native.fail_issue.store(true, std::sync::atomic::Ordering::Relaxed);
    let world = world;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, cookie_out) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "start-again");
    assert!(cookie_out.is_empty());
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "completed");
    world.native.fail_issue.store(false, std::sync::atomic::Ordering::Relaxed);
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "already-completed");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn busy_when_the_xid_lock_is_held_and_no_row_exists(pool: PgPool) {
    let world = world(pool).await;
    let missing = [7u8; 32];
    let mut a = [0u8; 4];
    let mut b = [0u8; 4];
    a.copy_from_slice(&missing[0..4]);
    b.copy_from_slice(&missing[4..8]);
    let mut hold = world.pool.acquire().await.unwrap().detach();
    sqlx::query("SELECT pg_advisory_lock($1, $2)")
        .bind(i32::from_be_bytes(a))
        .bind(i32::from_be_bytes(b))
        .execute(&mut hold)
        .await
        .unwrap();
    let ticket = mint(&world, missing).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, missing, [0u8; 32], world.device, None);
    let (status, json) = approve(&world, &ticket, &transcript).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
    assert_eq!(json["error"], "busy");
    sqlx::query("SELECT pg_advisory_unlock($1, $2)")
        .bind(i32::from_be_bytes(a))
        .bind(i32::from_be_bytes(b))
        .execute(&mut hold)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn attach_failures_and_replay(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/attach")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(
                r#"{{"tkt":"{}","req":"{}","attach_secret":"{}"}}"#,
                ticket.tkt,
                req,
                b64(&[1u8; 32])
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    assert_eq!(json["error"], "bad-secret");
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "minted");
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    let (status, _) = attach(
        &world,
        &ticket,
        &req,
        &format!("__Host-identikey-bind={}", b64(&[5u8; 32])),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "cancelled");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn second_attach_cancels_and_remote_mode_is_refused(pool: PgPool) {
    let world = world(pool).await;
    let (status, json, _) = call(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri("/native-approval/tickets")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"xid":"{}","mode":"remote"}}"#,
                    Xid::from_bytes(world.xid)
                )))
                .unwrap(),
            3,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(json["error"], "mode");
    let (status, _, _) = call(
        &world.app,
        Request::builder()
            .uri("/native-approval/pair")
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let (status, json) = attach(&world, &ticket, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "attached");
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "attached");

    let again = claim(&world, &ticket, &cookie).await;
    assert_eq!(again, StatusCode::CONFLICT);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn attach_to_a_second_ticket_cancels_and_keeps_tkt(pool: PgPool) {
    let world = world(pool).await;
    let first = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &first, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &first, &req, &cookie).await.0, StatusCode::OK);
    let second = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &second, &cookie).await, StatusCode::OK);
    let (status, json) = attach(&world, &second, &req, &cookie).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "cancelled");
    let view = ticket_json(&world, &first).await;
    assert_eq!(view["ticket_state"], "cancelled", "{view}");
    assert_eq!(view["request_state"], "cancelled", "{view}");
    let kept: Option<Vec<u8>> = sqlx::query_scalar(
        "SELECT tkt FROM native_approval_requests WHERE state = 'cancelled'",
    )
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert!(kept.is_some());
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn attach_window_is_five_minutes_capped_at_ten(pool: PgPool) {
    let world = world(pool).await;
    let t0 = 1_700_000_000u64;
    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    world.native.now_override.store(t0 + 100, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let exp: i64 = sqlx::query_scalar("SELECT exp FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(exp, (t0 + 100 + 300) as i64);
    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let (late_req, late_cookie) = create_first_party(&world).await;
    world.native.now_override.store(t0 + 500, std::sync::atomic::Ordering::Relaxed);
    let late = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &late, &late_cookie).await, StatusCode::OK);
    world.native.now_override.store(t0 + 550, std::sync::atomic::Ordering::Relaxed);
    assert_eq!(attach(&world, &late, &late_req, &late_cookie).await.0, StatusCode::OK);
    let late_exp: i64 = sqlx::query_scalar("SELECT exp FROM native_approval_requests WHERE req <> $1")
        .bind(URL_SAFE_NO_PAD.decode(&req).unwrap())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(late_exp, (t0 + 600) as i64);
    let ticket_exp: i64 = sqlx::query_scalar(
        "SELECT exp FROM native_approval_tickets WHERE state = 'attached' ORDER BY exp DESC LIMIT 1",
    )
    .fetch_one(&world.pool)
    .await
    .unwrap();
    // The ticket was minted at t0+500, so a cap measured from the ticket
    // would be t0+1100. The stored request cap is creation + 600.
    assert!(ticket_exp > late_exp);
    assert_eq!(ticket_exp, (t0 + 500 + 120) as i64);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn key_removed_before_complete_and_refresh_recheck(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let prev = sha256(&world.genesis);
    let (next, sigs, _) = signed(&world.control, 2, Some(prev), vec![]);
    NativeAuthority::new(world.pool.clone())
        .ingest_candidate(&next, &sigs, true, None)
        .await
        .unwrap();
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "authority-changed");
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "failed");
    let ticket_state: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(ticket_state, "cancelled");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn malformed_approval_and_used_means_completion(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/approve")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", ticket.app_secret))
            .body(Body::from(r#"{"tkt":"***","transcript":"***","sig":"***"}"#))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "malformed");
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let attached: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(attached, "attached");
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/status")
            .header("content-type", "application/json")
            .header("origin", origin())
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let used: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(used, "used");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn prune_keeps_live_lineage(pool: PgPool) {
    let world = world(pool).await;
    sqlx::query(
        "INSERT INTO native_approval_requests (req, purpose, srv, bind, state, created_at)
         VALUES ($1, 'first-party-session', $2, $3, 'expired', now() - interval '2 days')",
    )
    .bind([1u8; 16].as_slice())
    .bind([2u8; 32].as_slice())
    .bind([3u8; 32].as_slice())
    .execute(&world.pool)
    .await
    .unwrap();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let deleted = prune(&world.pool, now).await.unwrap();
    assert!(deleted >= 1);
    let left: i64 = sqlx::query_scalar("SELECT count(*) FROM native_approval_requests WHERE req = $1")
        .bind([1u8; 16].as_slice())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(left, 0);

    let id = uuid::Uuid::new_v4();
    sqlx::query(
        "INSERT INTO native_approval_provenance
            (id, xid, key_alg, key_bytes, fingerprint, state_at_approval, state_at_completion, purpose, mode, req, created_at)
         VALUES ($1, $2, 'ed25519', $3, $4, $4, $4, 'oidc-authorization', 'local', $5, now() - interval '2 days')",
    )
    .bind(id)
    .bind(world.xid.as_slice())
    .bind(world.device.as_slice())
    .bind([9u8; 32].as_slice())
    .bind([4u8; 16].as_slice())
    .execute(&world.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO oidc_refresh_sessions (issuer, token_hash, client_id, xid, sub, provenance_id)
         VALUES ('http://127.0.0.1:8080', $1, 'smoke', $2, 'sub', $3)",
    )
    .bind([8u8; 32].as_slice())
    .bind(world.xid.as_slice())
    .bind(id)
    .execute(&world.pool)
    .await
    .unwrap();
    prune(&world.pool, now).await.unwrap();
    let kept: i64 = sqlx::query_scalar("SELECT count(*) FROM native_approval_provenance WHERE id = $1")
        .bind(id)
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(kept, 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn mint_through_a_real_listener(pool: PgPool) {
    let world = world(pool).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = world.app.clone();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await
        .unwrap();
    });
    let body = format!(r#"{{"xid":"{}","mode":"local"}}"#, Xid::from_bytes(world.xid));
    let request = format!(
        "POST /native-approval/tickets HTTP/1.1\r\nHost: 127.0.0.1\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.unwrap();
    let text = String::from_utf8(buf).unwrap();
    assert!(text.starts_with("HTTP/1.1 201"), "{text}");
    assert!(text.contains("app_secret"), "{text}");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn pages_keep_req_and_claim_sets_the_cookie(pool: PgPool) {
    let world = world(pool).await;
    let qs = "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256";
    let (status, _, _) = call(
        &world.app,
        Request::builder().uri(format!("/authorize?{qs}")).body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FOUND);
    let response = world.app.clone().oneshot(
        park_req(&qs, 9),
    ).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let html = String::from_utf8(axum::body::to_bytes(response.into_body(), 1_000_000).await.unwrap().to_vec()).unwrap();
    assert!(html.contains("localStorage.setItem('identikey.native.req'"));
    assert!(html.contains("data-req="));
    assert!(html.contains("/native-approval/complete"));
    assert!(html.contains("/native-approval/cancel"));
    assert!(html.contains("/authorize/passkey"));
    let attach = world.app.clone().oneshot(
        Request::builder().uri("/native-approval/attach").body(Body::empty()).unwrap(),
    ).await.unwrap();
    let attach_html = String::from_utf8(axum::body::to_bytes(attach.into_body(), 1_000_000).await.unwrap().to_vec()).unwrap();
    assert!(attach_html.contains("/native-approval/attach"));
    assert!(attach_html.contains("first-party-session"));
    assert!(attach_html.contains("localStorage.getItem('identikey.native.req')"));
    let ticket = mint(&world, world.xid).await;
    let (status, _, cookie) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .body(Body::from(format!(
                r#"{{"tkt":"{}","attach_secret":"{}"}}"#,
                ticket.tkt, ticket.attach_secret
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookie.contains("__Host-identikey-bind="));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn approval_window_follows_the_request_after_attach(pool: PgPool) {
    let world = world(pool).await;
    let t0 = 1_700_000_000u64;
    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    world.native.now_override.store(t0 + 125, std::sync::atomic::Ordering::Relaxed);
    let view = ticket_json(&world, &ticket).await;
    assert_eq!(view["ticket_state"], "attached", "{view}");
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    world.native.now_override.store(t0 + 400, std::sync::atomic::Ordering::Relaxed);
    let later = ticket_json(&world, &ticket).await;
    assert_eq!(later["ticket_state"], "expired", "{later}");
    assert_eq!(later["request_state"], "expired");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn redirect_uses_the_url_builder(pool: PgPool) {
    let world = world(pool).await;
    let pending = identikey_oidc::PendingAuthorization {
        client_id: "smoke".into(),
        redirect_uri: "http://127.0.0.1:9999/cb?tenant=1".into(),
        code_challenge: b64(&sha256(b"verifier-verifier-verifier-verifier-verifier")),
        state: Some("a+b&c#d".into()),
        nonce: None,
        scope: "openid".into(),
    };
    let parked = crate::native_approval::park_authorize(&world.native, pending, &axum::http::HeaderMap::new(), [0u8; 32]).await;
    let cookie = cookie_pair(parked.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).unwrap());
    let req: String = sqlx::query_scalar("SELECT encode(req, 'base64') FROM native_approval_requests")
        .fetch_one(&world.pool).await.unwrap();
    let req = req.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
    let ticket = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, Some(identikey_auth::browser_approval::OidcFields {
        client_id: "smoke".into(),
        redirect_uri: "http://127.0.0.1:9999/cb?tenant=1".into(),
        code_challenge: b64(&sha256(b"verifier-verifier-verifier-verifier-verifier")),
        scope: "openid".into(),
        nonce: None,
        rp_state: Some(sha256(b"a+b&c#d")),
    }));
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let redirect = json["redirect"].as_str().unwrap();
    let parsed = url::Url::parse(redirect).unwrap();
    assert_eq!(parsed.query_pairs().find(|(k, _)| k == "tenant").unwrap().1, "1");
    assert_eq!(parsed.query_pairs().filter(|(k, _)| k == "code").count(), 1);
    assert_eq!(parsed.query_pairs().find(|(k, _)| k == "state").unwrap().1, "a+b&c#d");
}

async fn deny(world: &World, ticket: &Ticket) -> (StatusCode, Value) {
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/deny")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", ticket.app_secret))
            .body(Body::from(format!(r#"{{"tkt":"{}"}}"#, ticket.tkt)))
            .unwrap(),
    )
    .await;
    (status, json)
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn deny_is_one_transition_and_terminals_stay(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (status, json) = deny(&world, &ticket).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "denied");
    let ticket_state: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(ticket_state, "cancelled");
    let (again, json) = deny(&world, &ticket).await;
    assert_eq!(again, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "terminal");

    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json) = deny(&world, &ticket).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let (approved, body) = approve(&world, &ticket, &transcript).await;
    assert_eq!(approved, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "denied");
    let (completed, body, _) = complete(&world, &req, &cookie).await;
    assert_eq!(completed, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "denied");
    let raw = URL_SAFE_NO_PAD.decode(&req).unwrap();
    let request_state: String = sqlx::query_scalar(
        "SELECT state FROM native_approval_requests WHERE req = $1",
    )
    .bind(&raw)
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(request_state, "denied");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn cross_site_browser_calls_are_refused(pool: PgPool) {
    let world = world(pool).await;
    let (req, cookie) = create_first_party(&world).await;
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/status")
            .header("content-type", "application/json")
            .header("cookie", &cookie)
            .header("sec-fetch-site", "cross-site")
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error"], "cross-site");
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/status")
            .header("content-type", "application/json")
            .header("cookie", &cookie)
            .header("origin", "https://evil.example")
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/status")
            .header("content-type", "application/json")
            .header("cookie", &cookie)
            .header("sec-fetch-site", "same-origin")
            .header("origin", "http://127.0.0.1:8080")
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "created");
    for (method, uri, body) in [
        ("POST", "/native-approval/cancel", format!(r#"{{"req":"{req}"}}"#)),
        ("POST", "/native-approval/complete", format!(r#"{{"req":"{req}"}}"#)),
        ("POST", "/native-approval/requests", r#"{"purpose":"first-party-session"}"#.into()),
        // requests needs a peer; the call below wraps it.
        ("POST", "/native-approval/claim", r#"{"tkt":"aa","attach_secret":"bb"}"#.into()),
        ("POST", "/native-approval/attach", r#"{"tkt":"aa","req":"bb","attach_secret":"cc"}"#.into()),
    ] {
        let built = Request::builder()
            .method(method)
            .uri(uri)
            .header("content-type", "application/json")
            .header("cookie", &cookie)
            .body(Body::from(body))
            .unwrap();
        let built = if uri.ends_with("/requests") { peer(built, 2) } else { built };
        let (status, json, _) = call(&world.app, built).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{uri} {json}");
        assert_eq!(json["error"], "cross-site");
    }
    let qs = "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256";
    let (status, json, _) = call(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri(format!("/native-approval/park?{qs}"))
                .body(Body::empty())
                .unwrap(),
            2,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{json}");
    assert_eq!(json["error"], "cross-site");
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/cancel")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/cancel")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "terminal");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn native_account_page_refuses_framing(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, _, set_cookie) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK);
    let response = world
        .app
        .oneshot(
            Request::builder()
                .uri("/account")
                .header("cookie", cookie_pair(&set_cookie))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let csp = response
        .headers()
        .get(header::CONTENT_SECURITY_POLICY)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    assert!(csp.contains("frame-ancestors 'none'"), "{csp}");
    assert_eq!(
        response.headers().get(header::X_FRAME_OPTIONS).and_then(|v| v.to_str().ok()),
        Some("DENY")
    );
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000).await.unwrap();
    let html = String::from_utf8(bytes.to_vec()).unwrap();
    assert!(html.contains("Custody: only you, no recovery."));
    assert!(!html.contains("<script"));
}

fn jwt_payload(token: &str) -> Value {
    let part = token.split('.').nth(1).unwrap_or("");
    let bytes = URL_SAFE_NO_PAD.decode(part).unwrap_or_else(|_| {
        let mut padded = part.to_string();
        while padded.len() % 4 != 0 {
            padded.push('=');
        }
        base64::engine::general_purpose::URL_SAFE.decode(padded).unwrap_or_default()
    });
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

async fn status_of(world: &World, req: &str, cookie: &str) -> (StatusCode, Value) {
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/status")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    (status, json)
}

async fn other_identity(pool: &PgPool, control: [u8; 32], device: [u8; 32]) -> ([u8; 32], [u8; 32]) {
    let pk = SoftwareSigner::from_ed25519_seed(device).classical_public_key().bytes;
    let (genesis, sigs, xid) = signed(&control, 1, None, vec![op(pk)]);
    NativeAuthority::new(pool.clone())
        .ingest_candidate(&genesis, &sigs, true, None)
        .await
        .unwrap();
    let Authority::Active { state: head, .. } = NativeAuthority::new(pool.clone())
        .authority_snapshot(&xid, 10, true)
        .await
        .unwrap()
    else {
        panic!("identity is not active");
    };
    (xid, head)
}

async fn post_approve(world: &World, ticket: &Ticket, transcript: &ApprovalTranscript, device: [u8; 32]) -> (StatusCode, Value) {
    let sig = sign_approval(&SoftwareSigner::from_ed25519_seed(device), transcript).unwrap();
    let body = serde_json::json!({
        "tkt": ticket.tkt,
        "transcript": b64(&transcript.to_bytes()),
        "sig": b64(sig.bytes()),
    });
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/approve")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", ticket.app_secret))
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    (status, json)
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn relay1_unattached_request_expires(pool: PgPool) {
    let world = world(pool).await;
    let t0 = 1_700_000_000u64;
    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let (req, cookie) = create_first_party(&world).await;
    let (status, json) = status_of(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "created");
    world.native.now_override.store(t0 + 601, std::sync::atomic::Ordering::Relaxed);
    let (status, json) = status_of(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "expired");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn relay3_second_browser_claim_cancels(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, victim) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &victim).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &victim).await.0, StatusCode::OK);
    let attacker = format!("__Host-identikey-bind={}", b64(&[5u8; 32]));
    let (status, json, set_cookie) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &attacker)
            .body(Body::from(format!(
                r#"{{"tkt":"{}","attach_secret":"{}"}}"#,
                ticket.tkt, ticket.attach_secret
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "cancelled");
    assert!(!set_cookie.contains("identikey_account"));
    let ticket_state: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(ticket_state, "cancelled");
    let request_state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(request_state, "cancelled");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn relay7_victim_browser_receives_the_attacker_identity(pool: PgPool) {
    let world = world(pool).await;
    let (attacker, ahead) = other_identity(&world.pool, [2u8; 32], [3u8; 32]).await;
    let (req, victim_cookie) = create_first_party(&world).await;
    let ticket = mint(&world, attacker).await;
    assert_eq!(claim(&world, &ticket, &victim_cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &victim_cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, attacker, ahead, [3u8; 32], None);
    assert_eq!(post_approve(&world, &ticket, &transcript, [3u8; 32]).await.0, StatusCode::OK);
    let (status, json, set_cookie) = complete(&world, &req, &victim_cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let page = world.app.clone().oneshot(
        Request::builder()
            .uri("/account")
            .header("cookie", cookie_pair(&set_cookie))
            .body(Body::empty())
            .unwrap(),
    ).await.unwrap();
    let html = String::from_utf8(axum::body::to_bytes(page.into_body(), 1_000_000).await.unwrap().to_vec()).unwrap();
    let attacker_key = b64(&SoftwareSigner::from_ed25519_seed([3u8; 32]).classical_public_key().bytes);
    let victim_key = b64(&SoftwareSigner::from_ed25519_seed(world.device).classical_public_key().bytes);
    assert!(html.contains(&attacker_key), "{html}");
    assert!(!html.contains(&victim_key), "{html}");
    assert!(html.contains("Custody: only you, no recovery."));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn relay8_leaked_secret_signs_the_attacker_browser_in(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, attacker) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &attacker).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &attacker).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, _) = complete(&world, &req, &attacker).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["session"], true);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn relay9_other_key_is_not_authorized(pool: PgPool) {
    let world = world(pool).await;
    let (_, _) = other_identity(&world.pool, [2u8; 32], [3u8; 32]).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, [3u8; 32], None);
    let (status, json) = post_approve(&world, &ticket, &transcript, [3u8; 32]).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "key-not-authorized");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn bind1_third_mismatch_cancels(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    let (other, other_cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let mut transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    transcript.request_id = [9u8; 16];
    for (i, expected) in ["mismatch", "mismatch", "cancelled"].into_iter().enumerate() {
        let (status, json) = approve(&world, &ticket, &transcript).await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["error"], expected);
        let (ticket_state, request_state, mismatches): (String, String, i32) = sqlx::query_as(
            "SELECT t.state, r.state, t.mismatch_count
             FROM native_approval_tickets t
             JOIN native_approval_requests r ON r.tkt = t.tkt",
        )
        .fetch_one(&world.pool)
        .await
        .unwrap();
        if i < 2 {
            assert_eq!(ticket_state, "attached", "{i}");
            assert_eq!(request_state, "attached", "{i}");
            assert_eq!(mismatches, i as i32 + 1);
        } else {
            assert_eq!(ticket_state, "cancelled");
            assert_eq!(request_state, "cancelled");
        }
    }
    let other_state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests WHERE req = $1")
        .bind(URL_SAFE_NO_PAD.decode(&other).unwrap())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(other_state, "created");
    let _ = other_cookie;
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn bind2_changed_field_and_purpose_are_refused(pool: PgPool) {
    let world = world(pool).await;
    let (status, json, _) = call(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri("/native-approval/requests")
                .header("content-type", "application/json")
                .header("origin", origin())
                .body(Body::from(r#"{"purpose":"oidc-authorization","client_id":"smoke"}"#))
                .unwrap(),
            4,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "purpose");
    let qs = "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256&state=stored";
    let parked = world.app.clone().oneshot(
        park_req(qs, 4),
    ).await.unwrap();
    assert_eq!(parked.status(), StatusCode::OK);
    let cookie = cookie_pair(parked.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).unwrap());
    let req: String = sqlx::query_scalar("SELECT encode(req, 'base64') FROM native_approval_requests ORDER BY created_at DESC LIMIT 1")
        .fetch_one(&world.pool).await.unwrap();
    let req = req.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
    let ticket = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let mut fields = OidcFields {
        client_id: "other".into(),
        redirect_uri: "http://127.0.0.1:9999/cb".into(),
        code_challenge: "challenge-challenge-challenge-challenge-ch".into(),
        scope: "openid".into(),
        nonce: None,
        rp_state: Some(sha256(b"stored")),
    };
    let transcript = transcript_from(&view, world.xid, world.head, world.device, Some(fields.clone()));
    let (status, json) = approve(&world, &ticket, &transcript).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "mismatch");
    fields.client_id = "smoke".into();
    let transcript = transcript_from(&view, world.xid, world.head, world.device, Some(fields));
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert!(json["redirect"].as_str().unwrap().contains("redirect_uri") || json["redirect"].as_str().unwrap().starts_with("http://127.0.0.1:9999/cb"));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn bind3_approval_and_challenge_are_not_interchangeable(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    let approval = sign_approval(&SoftwareSigner::from_ed25519_seed(world.device), &transcript).unwrap();
    world.native.provider.register(
        Client::new("urn", "127.0.0.1")
            .with_redirect("http://127.0.0.1:9999/cb")
            .with_grant(identikey_oidc::GRANT_CHALLENGE_RESPONSE),
    );
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=urn:identikey:params:oauth:grant-type:challenge-response&client_id=urn&response={}",
                b64(approval.bytes())
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "invalid_grant");
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/approve")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", ticket.app_secret))
            .body(Body::from(format!(
                r#"{{"tkt":"{}","transcript":"{}","sig":"{}"}}"#,
                ticket.tkt,
                b64(&transcript.to_bytes()),
                b64(challenge_domain_signature(&world, &transcript).as_slice())
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "bad-signature");
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
}

fn challenge_domain_signature(world: &World, transcript: &ApprovalTranscript) -> Vec<u8> {
    let challenge = Challenge {
        version: 1,
        audience: world.native.issuer.clone(),
        nonce: transcript.to_bytes(),
        issued_at: transcript.issued_at,
        expires_at: transcript.expires_at,
    };
    SoftwareSigner::from_ed25519_seed(world.device)
        .sign_classical(&signing_payload(&challenge.to_bytes()))
        .unwrap()
        .bytes
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn bind4_complete_needs_the_binding_cookie(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/complete")
            .header("content-type", "application/json")
            .header("origin", origin())
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    let (status, json, _) = complete(&world, &req, &format!("__Host-identikey-bind={}", b64(&[6u8; 32]))).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{json}");
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests WHERE req = $1")
        .bind(URL_SAFE_NO_PAD.decode(&req).unwrap())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "approved");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn order2_completion_and_recheck_do_not_leave_a_live_session(pool: PgPool) {
    let world = world(pool).await;
    let verifier = "verifier-verifier-verifier-verifier-verifier";
    let challenge = b64(&sha256(verifier.as_bytes()));
    // Completion first, then the head moves: the refresh recheck ends the session.
    let pending = identikey_oidc::PendingAuthorization {
        client_id: "smoke".into(),
        redirect_uri: "http://127.0.0.1:9999/cb".into(),
        code_challenge: challenge,
        state: None,
        nonce: None,
        scope: "openid".into(),
    };
    let parked = crate::native_approval::park_authorize(
        &world.native,
        pending,
        &axum::http::HeaderMap::new(),
        [9u8; 32],
    )
    .await;
    let cookie = cookie_pair(parked.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).unwrap());
    let req: String = sqlx::query_scalar("SELECT encode(req, 'base64') FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    let req = req.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
    let ticket = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, Some(OidcFields {
        client_id: "smoke".into(),
        redirect_uri: "http://127.0.0.1:9999/cb".into(),
        code_challenge: b64(&sha256(verifier.as_bytes())),
        scope: "openid".into(),
        nonce: None,
        rp_state: None,
    }));
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let code = url::Url::parse(json["redirect"].as_str().unwrap()).unwrap();
    let code = code.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
    let (status, token, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://127.0.0.1:9999/cb&client_id=smoke&code_verifier={verifier}"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let refresh = token["refresh_token"].as_str().unwrap();
    // A second approval is committed, then the head moves before it completes.
    let (late_req, late_cookie) = create_first_party(&world).await;
    let late = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &late, &late_cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &late, &late_req, &late_cookie).await.0, StatusCode::OK);
    let late_view = ticket_json(&world, &late).await;
    let late_transcript = transcript_from(&late_view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &late, &late_transcript).await.0, StatusCode::OK);
    let prev = sha256(&world.genesis);
    let (next, sigs, _) = signed(&world.control, 2, Some(prev), vec![]);
    NativeAuthority::new(world.pool.clone()).ingest_candidate(&next, &sigs, true, None).await.unwrap();
    let (status, refreshed, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=refresh_token&refresh_token={refresh}&client_id=smoke"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refreshed}");
    assert_eq!(refreshed["error"], "invalid_grant");
    let (status, json, set_cookie) = complete(&world, &late_req, &late_cookie).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "authority-changed");
    assert!(set_cookie.is_empty() || !set_cookie.contains("identikey_account"));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn order3_conflicted_before_approval_and_completion(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (waiting_req, waiting_cookie) = create_first_party(&world).await;
    let waiting = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &waiting, &waiting_cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &waiting, &waiting_req, &waiting_cookie).await.0, StatusCode::OK);
    let prev = sha256(&world.genesis);
    let (left, left_sigs, _) = signed(&world.control, 2, Some(prev), vec![]);
    let (right, right_sigs, _) = signed(&world.control, 2, Some(prev), vec![op(vec![3u8; 32])]);
    let store = NativeAuthority::new(world.pool.clone());
    store.ingest_candidate(&left, &left_sigs, true, None).await.unwrap();
    store.ingest_candidate(&right, &right_sigs, true, None).await.unwrap();
    let waiting_view = ticket_json(&world, &waiting).await;
    let waiting_transcript = transcript_from(&waiting_view, world.xid, world.head, world.device, None);
    let (status, json) = approve(&world, &waiting, &waiting_transcript).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "stale-state");
    let still: String = sqlx::query_scalar(
        "SELECT state FROM native_approval_requests WHERE req = $1",
    )
    .bind(URL_SAFE_NO_PAD.decode(&waiting_req).unwrap())
    .fetch_one(&world.pool)
    .await
    .unwrap();
    assert_eq!(still, "attached");
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "authority-changed");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn stale_state_for_four_cases_over_http(pool: PgPool) {
    let world = world(pool).await;
    let unknown = [8u8; 32];
    let hosted = [4u8; 32];
    NativeAuthority::new(world.pool.clone())
        .enroll_hosted(&hosted)
        .await
        .unwrap();
    for (label, xid, head, expect_ok) in [
        ("unknown", unknown, [0u8; 32], false),
        ("hosted", hosted, [0u8; 32], false),
        ("different-head", world.xid, [0u8; 32], false),
        ("matching", world.xid, world.head, true),
    ] {
        let ticket = mint(&world, xid).await;
        let (req, cookie) = create_first_party(&world).await;
        assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK, "{label}");
        assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK, "{label}");
        let view = ticket_json(&world, &ticket).await;
        let transcript = transcript_from(&view, xid, head, world.device, None);
        let (status, json) = approve(&world, &ticket, &transcript).await;
        if expect_ok {
            assert_eq!(status, StatusCode::OK, "{label} {json}");
        } else {
            assert_eq!(status, StatusCode::CONFLICT, "{label} {json}");
            assert_eq!(json["error"], "stale-state", "{label}");
        }
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn approve_cap_cancels_the_ticket(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, [9u8; 32], world.device, None);
    for _ in 0..7 {
        let (status, json) = approve(&world, &ticket, &transcript).await;
        assert_eq!(json["error"], "stale-state", "{status} {json}");
    }
    let (status, json) = approve(&world, &ticket, &transcript).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "cancelled");
    let ticket_state: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    let request_state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(ticket_state, "cancelled");
    assert_eq!(request_state, "cancelled");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn life1_expiry_cancel_and_deny(pool: PgPool) {
    let world = world(pool).await;
    let t0 = 1_700_000_000u64;
    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let minted = mint(&world, world.xid).await;
    world.native.now_override.store(t0 + 121, std::sync::atomic::Ordering::Relaxed);
    let view = ticket_json(&world, &minted).await;
    assert_eq!(view["ticket_state"], "expired", "{view}");
    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let (req, cookie) = create_first_party(&world).await;
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/cancel")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "cancelled");
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(deny(&world, &ticket).await.0, StatusCode::OK);
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "not-attached");

    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let exp = ticket_json(&world, &ticket).await["exp"].as_u64().unwrap();
    world.native.now_override.store(exp + 1, std::sync::atomic::Ordering::Relaxed);
    let (status, json) = status_of(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "expired");

    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let exp = view["exp"].as_u64().unwrap();
    world.native.now_override.store(exp + 1, std::sync::atomic::Ordering::Relaxed);
    let (status, json) = status_of(&world, &req, &cookie).await;
    assert_eq!(json["state"], "expired", "{status} {json}");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn life2_different_bytes_after_approval_do_not_change_the_row(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let mut other = transcript.clone();
    other.authority_state = [4u8; 32];
    let (status, json) = approve(&world, &ticket, &other).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "already-approved");
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests WHERE req = $1")
        .bind(URL_SAFE_NO_PAD.decode(&req).unwrap())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "approved");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn crash1_approved_row_completes_on_a_new_server(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let accounts = Arc::new(crate::account::AccountSessions::default());
    let native = NativeApproval {
        store: world.native.store.clone(),
        provider: Arc::clone(&world.native.provider),
        accounts: Arc::clone(&accounts),
        issuer: world.native.issuer.clone(),
        now_override: Arc::new(AtomicU64::new(0)),
        fail_issue: Arc::new(AtomicBool::new(false)),
    };
    let webauthn = parse_webauthn_config(Some("localhost"), Some("http://127.0.0.1:8080")).unwrap();
    let app = with_native_approval(
        router_with_keyring(
            world.native.store.clone(),
            Arc::clone(&world.native.provider),
            false,
            webauthn,
            accounts,
            Arc::new(ManagedKeyring::single("test", [0x6d; 32])),
            None,
            true,
        ),
        Some(native),
    );
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests WHERE req = $1")
        .bind(URL_SAFE_NO_PAD.decode(&req).unwrap())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "approved");
    let (status, json, _) = call(
        &app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/complete")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["session"], true);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn priv1_two_clients_differ_and_match_a_passkey_token_shape(pool: PgPool) {
    let world = world(pool).await;
    let verifier = "verifier-verifier-verifier-verifier-verifier";
    let challenge = b64(&sha256(verifier.as_bytes()));
    world.native.provider.register(
        Client::new("far", "far.example").with_redirect("https://far.example/cb"),
    );
    let mut subs = Vec::new();
    let mut native_access = String::new();
    let mut native_id = Value::Null;
    for (client, redirect) in [("smoke", "http://127.0.0.1:9999/cb"), ("far", "https://far.example/cb")] {
        let pending = identikey_oidc::PendingAuthorization {
            client_id: client.into(),
            redirect_uri: redirect.into(),
            code_challenge: challenge.clone(),
            state: None,
            nonce: None,
            scope: "openid".into(),
        };
        let parked = crate::native_approval::park_authorize(&world.native, pending, &axum::http::HeaderMap::new(), [client.as_bytes()[0]; 32]).await;
        let cookie = cookie_pair(parked.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).unwrap());
        let req: String = sqlx::query_scalar("SELECT encode(req, 'base64') FROM native_approval_requests WHERE client_id = $1")
            .bind(client)
            .fetch_one(&world.pool)
            .await
            .unwrap();
        let req = req.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
        let ticket = mint(&world, world.xid).await;
        assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
        assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
        let view = ticket_json(&world, &ticket).await;
        let transcript = transcript_from(&view, world.xid, world.head, world.device, Some(OidcFields {
            client_id: client.into(),
            redirect_uri: redirect.into(),
            code_challenge: challenge.clone(),
            scope: "openid".into(),
            nonce: None,
            rp_state: None,
        }));
        assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
        let (status, json, _) = complete(&world, &req, &cookie).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let code = url::Url::parse(json["redirect"].as_str().unwrap()).unwrap();
        let code = code.query_pairs().find(|(k, _)| k == "code").unwrap().1.to_string();
        let (status, token, _) = call(
            &world.app,
            Request::builder()
                .method("POST")
                .uri("/token")
                .header("content-type", "application/x-www-form-urlencoded")
                .body(Body::from(format!(
                    "grant_type=authorization_code&code={code}&redirect_uri={redirect}&client_id={client}&code_verifier={verifier}"
                )))
                .unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{token}");
        let access = jwt_payload(token["access_token"].as_str().unwrap());
        let id = jwt_payload(token["id_token"].as_str().unwrap());
        for claims in [&access, &id] {
            assert!(claims.get("xid").is_none(), "{claims}");
            assert!(claims.get("fingerprint").is_none(), "{claims}");
            assert!(claims.get("mode").is_none(), "{claims}");
        }
        if client == "smoke" {
            native_access = token["access_token"].as_str().unwrap().to_string();
            native_id = id.clone();
        }
        subs.push(id["sub"].as_str().unwrap().to_string());
    }
    assert_ne!(subs[0], subs[1]);
    assert_ne!(subs[0], Xid::from_bytes(world.xid).to_string());
    let hosted = Xid::from_bytes([7u8; 32]);
    let pending = identikey_oidc::PendingAuthorization {
        client_id: "smoke".into(),
        redirect_uri: "http://127.0.0.1:9999/cb".into(),
        code_challenge: challenge,
        state: None,
        nonce: None,
        scope: "openid".into(),
    };
    let code = world.native.provider.issue_code(&pending, hosted).unwrap();
    let (status, token, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://127.0.0.1:9999/cb&client_id=smoke&code_verifier={verifier}"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let passkey_access = token["access_token"].as_str().unwrap();
    let hosted_xid = hosted.to_string();
    for (label, raw) in [("native", native_access.as_str()), ("passkey", passkey_access)] {
        assert!(!raw.contains(&hosted_xid), "{label} access token contains an xid");
        assert!(!raw.contains("fingerprint"), "{label}");
        let claims = jwt_payload(raw);
        if let Some(obj) = claims.as_object() {
            for key in ["xid", "fingerprint", "mode"] {
                assert!(obj.get(key).is_none(), "{label} {key}");
            }
        }
    }
    assert_eq!(native_access.matches('.').count(), passkey_access.matches('.').count());
    let passkey_id = jwt_payload(token["id_token"].as_str().unwrap());
    assert!(passkey_id.get("sub").is_some());
    assert!(passkey_id.get("xid").is_none());
    let native_keys: Vec<_> = native_id.as_object().unwrap().keys().cloned().collect();
    let passkey_keys: Vec<_> = passkey_id.as_object().unwrap().keys().cloned().collect();
    assert_eq!(native_keys, passkey_keys, "native id token claims differ from a passkey id token");
    let (status, info, _) = call(
        &world.app,
        Request::builder()
            .uri("/userinfo")
            .header("authorization", format!("Bearer {}", token["access_token"].as_str().unwrap()))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{info}");
    for key in ["xid", "fingerprint", "mode"] {
        assert!(info.get(key).is_none(), "{key}");
    }
    let (status, native_info, _) = call(
        &world.app,
        Request::builder()
            .uri("/userinfo")
            .header("authorization", format!("Bearer {native_access}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{native_info}");
    for key in ["xid", "fingerprint", "mode"] {
        assert!(native_info.get(key).is_none(), "{key}");
    }
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn flag_off_is_404_bad_value_fails_and_discovery_is_silent(pool: PgPool) {
    let world = world(pool).await;
    assert!(crate::native_approval::flag_from_env(Some("yes")).is_err());
    assert!(!crate::native_approval::flag_from_env(None).unwrap());
    let off = with_native_approval(Router::new(), None);
    let (status, _, _) = call(&off, Request::builder().uri("/native-approval/tickets").body(Body::empty()).unwrap()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _, _) = call(
        &world.app,
        Request::builder().uri("/.well-known/openid-configuration").body(Body::empty()).unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, body, _) = call(
        &world.app,
        Request::builder().uri("/.well-known/openid-configuration").body(Body::empty()).unwrap(),
    )
    .await;
    let _ = status;
    assert!(body.get("native_approval").is_none());
    assert!(!body.to_string().contains("native-approval"));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn text_limits_apply_on_park(pool: PgPool) {
    let world = world(pool).await;
    let long = "a".repeat(2049);
    let qs = format!(
        "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256&state={long}"
    );
    let authorized = world.app.clone().oneshot(
        Request::builder().uri(format!("/authorize?{qs}")).body(Body::empty()).unwrap(),
    ).await.unwrap();
    let location = authorized.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(location.starts_with("/authorize/passkey?"), "{location}");
    let (status, json, _) = call(
        &world.app,
        park_req(&qs, 6),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "text-length");
    let qs = "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256&state=e%CC%81";
    let authorized = world.app.clone().oneshot(
        Request::builder().uri(format!("/authorize?{qs}")).body(Body::empty()).unwrap(),
    ).await.unwrap();
    assert_eq!(authorized.status(), StatusCode::FOUND);
    let (status, json, _) = call(
        &world.app,
        park_req(qs, 6),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "not-canonical");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn parked_pages_are_walked_and_headers_are_set(pool: PgPool) {
    let world = world(pool).await;
    let qs = "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256";
    let response = world.app.clone().oneshot(
        park_req(qs, 11),
    ).await.unwrap();
    assert_eq!(response.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()), Some("no-store"));
    assert_eq!(response.headers().get(header::REFERRER_POLICY).and_then(|v| v.to_str().ok()), Some("no-referrer"));
    let csp = response.headers().get(header::CONTENT_SECURITY_POLICY).and_then(|v| v.to_str().ok()).unwrap_or("");
    assert!(csp.contains("script-src"), "{csp}");
    let cookie = cookie_pair(response.headers().get(header::SET_COOKIE).and_then(|v| v.to_str().ok()).unwrap());
    let html = String::from_utf8(axum::body::to_bytes(response.into_body(), 1_000_000).await.unwrap().to_vec()).unwrap();
    assert!(html.contains("<noscript>This page needs its own script. With scripts off, the ticket secret stays in the address bar and this page cannot attach.</noscript>"));
    let req = html.split("data-req=\"").nth(1).unwrap().split('"').next().unwrap().to_string();
    let (status, json) = status_of(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "created");
    let (status, _, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/status")
            .header("content-type", "application/json")
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/cancel")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "cancelled");

    let attach_page = world.app.clone().oneshot(
        Request::builder().uri("/native-approval/attach").body(Body::empty()).unwrap(),
    ).await.unwrap();
    assert_eq!(attach_page.headers().get(header::CACHE_CONTROL).and_then(|v| v.to_str().ok()), Some("no-store"));
    assert_eq!(attach_page.headers().get(header::REFERRER_POLICY).and_then(|v| v.to_str().ok()), Some("no-referrer"));
    let attach_html = String::from_utf8(axum::body::to_bytes(attach_page.into_body(), 1_000_000).await.unwrap().to_vec()).unwrap();
    assert!(attach_html.contains("<noscript>This page needs its own script. With scripts off, the ticket secret stays in the address bar and this page cannot attach.</noscript>"));
    assert!(attach_html.contains("/native-approval/claim"));
    assert!(attach_html.contains("/native-approval/attach"));
    let (req, cookie) = create_first_party(&world).await;
    let ticket = mint(&world, world.xid).await;
    let (status, claimed, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(
                r#"{{"tkt":"{}","attach_secret":"{}"}}"#,
                ticket.tkt, ticket.attach_secret
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(claimed["state"], "claimed", "{status} {claimed}");
    let (status, attached) = attach(&world, &ticket, &req, &cookie).await;
    assert_eq!(attached["state"], "attached", "{status} {attached}");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn prune_clock_and_grace_windows(pool: PgPool) {
    let world = world(pool).await;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    sqlx::query(
        "INSERT INTO native_approval_tickets (tkt, xid, app_secret_hash, attach_secret_hash, state, exp)
         VALUES ($1, $2, $3, $3, 'minted', $4)",
    )
    .bind([1u8; 16].as_slice())
    .bind(world.xid.as_slice())
    .bind([2u8; 32].as_slice())
    .bind((now - 10) as i64)
    .execute(&world.pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO native_approval_requests (req, purpose, srv, bind, state, exp, transcript)
         VALUES ($1, 'first-party-session', $2, $2, 'approved', $3, $4)",
    )
    .bind([3u8; 16].as_slice())
    .bind([4u8; 32].as_slice())
    .bind((now - 10) as i64)
    .bind(b"signed-transcript".as_slice())
    .execute(&world.pool)
    .await
    .unwrap();
    let id_recent = uuid::Uuid::new_v4();
    let id_old = uuid::Uuid::new_v4();
    let id_issued = uuid::Uuid::new_v4();
    let id_issued_old = uuid::Uuid::new_v4();
    let id_day = uuid::Uuid::new_v4();
    let id_day_old = uuid::Uuid::new_v4();
    for (id, purpose, seconds) in [
        (id_recent, "oidc-authorization", 30_i64),
        (id_old, "oidc-authorization", 90),
        (id_issued, "oidc-authorization", 100),
        (id_issued_old, "oidc-authorization", 5000),
        (id_day, "first-party-session", 23 * 3600),
        (id_day_old, "first-party-session", 25 * 3600),
    ] {
        sqlx::query(
            "INSERT INTO native_approval_provenance
                (id, xid, key_alg, key_bytes, fingerprint, state_at_approval, state_at_completion, purpose, mode, req, created_at)
             VALUES ($1, $2, 'ed25519', $3, $3, $3, $3, $4, 'local', $5, now() - make_interval(secs => $6))",
        )
        .bind(id)
        .bind(world.xid.as_slice())
        .bind([5u8; 32].as_slice())
        .bind(purpose)
        .bind([6u8; 16].as_slice())
        .bind(seconds as f64)
        .execute(&world.pool)
        .await
        .unwrap();
    }
    for id in [id_issued, id_issued_old] {
        sqlx::query("INSERT INTO native_approval_issued (code_hash, provenance_id) VALUES ($1, $2)")
            .bind(sha256(id.as_bytes()).as_slice())
            .bind(id)
            .execute(&world.pool)
            .await
            .unwrap();
    }
    prune(&world.pool, now).await.unwrap();
    async fn kept(pool: &PgPool, id: uuid::Uuid) -> bool {
        sqlx::query_scalar::<_, i64>("SELECT count(*) FROM native_approval_provenance WHERE id = $1")
            .bind(id)
            .fetch_one(pool)
            .await
            .unwrap()
            == 1
    }
    assert!(kept(&world.pool, id_recent).await, "inside 60s");
    assert!(!kept(&world.pool, id_old).await, "past 60s");
    assert!(kept(&world.pool, id_issued).await, "issued inside 4200s");
    assert!(!kept(&world.pool, id_issued_old).await, "issued past 4200s");
    assert!(kept(&world.pool, id_day).await, "first-party inside 24h");
    assert!(!kept(&world.pool, id_day_old).await, "first-party past 24h");
    let tickets: i64 = sqlx::query_scalar("SELECT count(*) FROM native_approval_tickets WHERE tkt = $1")
        .bind([1u8; 16].as_slice())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    let requests: i64 = sqlx::query_scalar("SELECT count(*) FROM native_approval_requests WHERE req = $1")
        .bind([3u8; 16].as_slice())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(tickets, 0);
    assert_eq!(requests, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn parked_requests_are_capped_per_source(pool: PgPool) {
    let world = world(pool).await;
    let qs = "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256";
    for _ in 0..8 {
        let parked = world.app.clone().oneshot(park_req(qs, 12)).await.unwrap();
        assert_eq!(parked.status(), StatusCode::OK);
    }
    let capped = world.app.clone().oneshot(park_req(qs, 12)).await.unwrap();
    assert_eq!(capped.status(), StatusCode::TOO_MANY_REQUESTS);
    let capped_body = axum::body::to_bytes(capped.into_body(), 1_000_000).await.unwrap();
    let capped_json: Value = serde_json::from_slice(&capped_body).unwrap();
    assert_eq!(capped_json["error"], "rate-limited");
    sqlx::query("UPDATE native_approval_requests SET exp = 1 WHERE state = 'created'")
        .execute(&world.pool)
        .await
        .unwrap();
    let again = world.app.clone().oneshot(park_req(qs, 12)).await.unwrap();
    assert_eq!(again.status(), StatusCode::OK);
    sqlx::query("ALTER TABLE native_approval_requests RENAME COLUMN exp TO exp_away")
        .execute(&world.pool)
        .await
        .unwrap();
    let before: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    let broken = world.app.clone().oneshot(park_req(qs, 12)).await.unwrap();
    assert_eq!(broken.status(), StatusCode::SERVICE_UNAVAILABLE);
    let after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(before, after);
    sqlx::query("ALTER TABLE native_approval_requests RENAME COLUMN exp_away TO exp")
        .execute(&world.pool)
        .await
        .unwrap();
}

fn bind_secret(set_cookie: &str) -> String {
    set_cookie
        .split(';')
        .next()
        .unwrap_or("")
        .split_once('=')
        .map(|(_, value)| value.to_string())
        .unwrap_or_default()
}

async fn exchange(app: &Router, req: Request<Body>) -> (StatusCode, Value, Vec<String>) {
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let cookies: Vec<String> = response
        .headers()
        .get_all(header::SET_COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok().map(|text| text.to_string()))
        .collect();
    let bytes = axum::body::to_bytes(response.into_body(), 1_000_000).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json, cookies)
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn stale_req_after_cookie_replacement_does_not_cancel_the_new_ticket(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, cookies) = exchange(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/complete")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["session"], true);
    let replacement = cookies
        .iter()
        .find(|cookie| cookie.contains("__Host-identikey-bind="))
        .expect("complete replaces the bind cookie");
    assert!(replacement.contains("Max-Age=600"));
    assert_ne!(bind_secret(replacement), bind_secret(&cookie));
    let next = mint(&world, world.xid).await;
    let fresh = cookie_pair(replacement);
    assert_eq!(claim(&world, &next, &fresh).await, StatusCode::OK);
    let (status, json) = attach(&world, &next, &req, &fresh).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "expired");
    let view = ticket_json(&world, &next).await;
    assert_eq!(view["ticket_state"], "claimed", "{view}");
    let old: String = sqlx::query_scalar("SELECT state FROM native_approval_requests WHERE req = $1")
        .bind(URL_SAFE_NO_PAD.decode(&req).unwrap())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(old, "completed");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn created_request_past_its_exp_does_not_attach(pool: PgPool) {
    let world = world(pool).await;
    let (req, cookie) = create_first_party(&world).await;
    let ticket = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    sqlx::query("UPDATE native_approval_requests SET exp = 1 WHERE state = 'created'")
        .execute(&world.pool)
        .await
        .unwrap();
    let (status, json) = attach(&world, &ticket, &req, &cookie).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "expired");
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests WHERE req = $1")
        .bind(URL_SAFE_NO_PAD.decode(&req).unwrap())
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "created");
    let ticket_state: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(ticket_state, "claimed");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn attach_page_finishes_a_first_party_sign_in(pool: PgPool) {
    let world = world(pool).await;
    let page = world
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/native-approval/attach")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let html = String::from_utf8(
        axum::body::to_bytes(page.into_body(), 1_000_000)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let finish = html.find("async function finish").expect("finish");
    let status_at = html[finish..].find("/native-approval/status").expect("status");
    let complete_at = html[finish..].find("/native-approval/complete").expect("complete");
    assert!(status_at < complete_at);
    assert!(html.contains("chosen = created.req"));
    let (req, cookie) = create_first_party(&world).await;
    let ticket = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json) = status_of(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["state"], "approved");
    let (status, json, set_cookie) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["session"], true);
    let account = world
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/account")
                .header("cookie", cookie_pair(&set_cookie))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(account.status(), StatusCode::OK);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn uncounted_approve_answers_leave_the_cap(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    let transcript = ApprovalTranscript {
        issuer: world.native.issuer.clone(),
        use_for: ApprovalUse::FirstPartySession,
        request_id: [0u8; 16],
        server_random: [0u8; 32],
        ticket_id: [0u8; 16],
        bind: [0u8; 32],
        issued_at: 1,
        expires_at: 2,
        xid: world.xid,
        authority_state: world.head,
        key: ApprovalPublicKey::Classical(ClassicalPublicKey {
            alg: ClassicalAlg::Ed25519,
            bytes: SoftwareSigner::from_ed25519_seed(world.device).classical_public_key().bytes,
        }),
    };
    for _ in 0..9 {
        let (status, json) = approve(&world, &ticket, &transcript).await;
        assert_eq!(status, StatusCode::CONFLICT, "{json}");
        assert_eq!(json["error"], "not-attached");
    }
    let attempts: i32 = sqlx::query_scalar("SELECT approve_attempts FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(attempts, 0);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let attached = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&attached, world.xid, world.head, world.device, None);
    let mut a = [0u8; 4];
    let mut b = [0u8; 4];
    a.copy_from_slice(&world.xid[0..4]);
    b.copy_from_slice(&world.xid[4..8]);
    let mut hold = world.pool.acquire().await.unwrap().detach();
    sqlx::query("SELECT pg_advisory_lock($1, $2)")
        .bind(i32::from_be_bytes(a))
        .bind(i32::from_be_bytes(b))
        .execute(&mut hold)
        .await
        .unwrap();
    for _ in 0..9 {
        let (status, json) = approve(&world, &ticket, &transcript).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
        assert_eq!(json["error"], "busy");
    }
    sqlx::query("SELECT pg_advisory_unlock($1, $2)")
        .bind(i32::from_be_bytes(a))
        .bind(i32::from_be_bytes(b))
        .execute(&mut hold)
        .await
        .unwrap();
    let attempts: i32 = sqlx::query_scalar("SELECT approve_attempts FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(attempts, 0);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let attempts: i32 = sqlx::query_scalar("SELECT approve_attempts FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(attempts, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn concurrent_identical_approve_stays_approved(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    let mut a = [0u8; 4];
    let mut b = [0u8; 4];
    a.copy_from_slice(&world.xid[0..4]);
    b.copy_from_slice(&world.xid[4..8]);
    let mut hold = world.pool.acquire().await.unwrap().detach();
    sqlx::query("SELECT pg_advisory_lock($1, $2)")
        .bind(i32::from_be_bytes(a))
        .bind(i32::from_be_bytes(b))
        .execute(&mut hold)
        .await
        .unwrap();
    let left = approve(&world, &ticket, &transcript);
    let right = approve(&world, &ticket, &transcript);
    let release = async {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        sqlx::query("SELECT pg_advisory_unlock($1, $2)")
            .bind(i32::from_be_bytes(a))
            .bind(i32::from_be_bytes(b))
            .execute(&mut hold)
            .await
            .unwrap();
    };
    let ((left_status, left_json), (right_status, right_json), _) = tokio::join!(left, right, release);
    assert_eq!(left_status, StatusCode::OK, "{left_json}");
    assert_eq!(left_json["state"], "approved");
    assert_eq!(right_status, StatusCode::OK, "{right_json}");
    assert_eq!(right_json["state"], "approved");
    let attempts: i32 = sqlx::query_scalar("SELECT approve_attempts FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(attempts, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn attach_page_shows_the_claimed_identity_before_the_click(pool: PgPool) {
    let world = world(pool).await;
    let smoke = "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256";
    let other = "response_type=code&client_id=other&redirect_uri=http://127.0.0.1:9998/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256";
    let parked_a = world.app.clone().oneshot(park_req(smoke, 21)).await.unwrap();
    let cookie = cookie_pair(
        parked_a
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    );
    let html_a = String::from_utf8(
        axum::body::to_bytes(parked_a.into_body(), 1_000_000)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let req_a = html_a
        .split("data-req=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    assert!(html_a.contains(&format!("data-req=\"{req_a}\" data-client=\"smoke\"")));
    let parked_b = world.app.clone().oneshot(park_req(other, 22)).await.unwrap();
    let html_b = String::from_utf8(
        axum::body::to_bytes(parked_b.into_body(), 1_000_000)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    let req_b = html_b
        .split("data-req=\"")
        .nth(1)
        .unwrap()
        .split('"')
        .next()
        .unwrap()
        .to_string();
    assert_ne!(req_a, req_b);
    assert!(html_b.contains(&format!("data-req=\"{req_b}\" data-client=\"other\"")));
    assert!(html_b.contains("JSON.stringify({ req: req, client_id: clientId })"));
    assert!(html_a.contains("function forget()"));
    assert!(html_a.contains("if (body.error === 'bad-secret') { forget();"));
    assert!(html_a.contains("try { done = await post('/native-approval/complete'"));
    let page = world
        .app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/native-approval/attach")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let attach_html = String::from_utf8(
        axum::body::to_bytes(page.into_body(), 1_000_000)
            .await
            .unwrap()
            .to_vec(),
    )
    .unwrap();
    assert!(attach_html.contains("id=\"who\""));
    assert!(!attach_html.contains("innerHTML"));
    assert!(!attach_html.contains("body.client_id"));
    assert!(!attach_html.contains("location.reload"));
    let claimed = attach_html.find("post('/native-approval/claim'").expect("claim");
    let who = attach_html[claimed..].find("who.textContent = body.xid").expect("who");
    let offer = attach_html[claimed..].find("offer()").expect("offer");
    assert!(who < offer, "the identity is written before a stored request is offered");
    let shown = attach_html.find("if (stored.client_id) who.textContent").expect("client of the stored req");
    let posted = attach_html.find("post('/native-approval/attach', { tkt, req, attach_secret })").expect("attach");
    assert!(shown < posted, "the page names the stored client before it posts that req");
    assert!(attach_html.contains("const req = stored.req;"));
    // The click attaches the request the page showed, not whatever another
    // tab stored since (r4 U1): it reads `chosen`, never storage.
    let click = attach_html.find("getElementById('go').onclick").expect("go");
    let click_end = click + attach_html[click..].find("post('/native-approval/claim'").expect("claim after go");
    assert!(attach_html[click..click_end].contains("const req = chosen;"));
    assert!(!attach_html[click..click_end].contains("loadStored"));
    assert!(attach_html.contains("chosen = req;"));
    assert!(attach_html.contains("try { done = await post('/native-approval/complete'"));
    assert!(attach_html.contains("could not claim the ticket"));
    assert!(attach_html.contains("if (body.state !== 'created')"));
    let ticket = mint(&world, world.xid).await;
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(
                r#"{{"tkt":"{}","attach_secret":"{}"}}"#,
                ticket.tkt, ticket.attach_secret
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(json["xid"], Xid::from_bytes(world.xid).to_string());
    assert_eq!(json["state"], "claimed");
    assert!(json.get("client_id").is_none());
    assert!(req_a.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    assert!(req_b.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn concurrent_claims_exactly_one_is_claimed(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (_, cookie) = create_first_party(&world).await;
    let body = format!(
        r#"{{"tkt":"{}","attach_secret":"{}"}}"#,
        ticket.tkt, ticket.attach_secret
    );
    let left_call = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(body.clone()))
            .unwrap(),
    );
    let right_call = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(body))
            .unwrap(),
    );
    let (left, right) = tokio::join!(left_call, right_call);
    let claimed = [&left, &right]
        .into_iter()
        .filter(|(status, json, _)| *status == StatusCode::OK && json["state"] == "claimed")
        .count();
    assert_eq!(claimed, 1, "{left:?} {right:?}");
    let other = [&left, &right]
        .into_iter()
        .find(|(status, _, _)| *status != StatusCode::OK)
        .expect("the loser is not claimed");
    assert_eq!(other.0, StatusCode::CONFLICT);
    assert_eq!(other.1["error"], "cancelled");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn binding_cookie_refreshes_on_create_park_and_claim(pool: PgPool) {
    let world = world(pool).await;
    let (status, _, cookies) = exchange(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri("/native-approval/requests")
                .header("content-type", "application/json")
                .header("origin", origin())
                .body(Body::from(r#"{"purpose":"first-party-session"}"#))
                .unwrap(),
            31,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(cookies[0].contains("Max-Age=600"), "{}", cookies[0]);
    let first = bind_secret(&cookies[0]);
    let (status, _, again) = exchange(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri("/native-approval/requests")
                .header("content-type", "application/json")
                .header("origin", origin())
                .header("cookie", cookie_pair(&cookies[0]))
                .body(Body::from(r#"{"purpose":"first-party-session"}"#))
                .unwrap(),
            31,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bind_secret(&again[0]), first);
    assert!(again[0].contains("Max-Age=600"));
    let qs = "response_type=code&client_id=smoke&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256";
    let (status, _, parked) = exchange(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri(format!("/native-approval/park?{qs}"))
                .header("origin", origin())
                .header("cookie", cookie_pair(&cookies[0]))
                .body(Body::empty())
                .unwrap(),
            32,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bind_secret(&parked[0]), first);
    assert!(parked[0].contains("Max-Age=600"));
    let ticket = mint(&world, world.xid).await;
    let (status, json, claimed) = exchange(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", cookie_pair(&cookies[0]))
            .body(Body::from(format!(
                r#"{{"tkt":"{}","attach_secret":"{}"}}"#,
                ticket.tkt, ticket.attach_secret
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{json}");
    assert_eq!(bind_secret(&claimed[0]), first);
    assert!(claimed[0].contains("Max-Age=600"));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn recheck_refuses_refresh_when_the_flag_is_off(pool: PgPool) {
    // No recheck is installed, so a grant that carries provenance takes
    // `None => false` in `exchange_refresh` and the refresh is refused.
    let world = world_with(pool, false).await;
    let verifier = "verifier-verifier-verifier-verifier-verifier";
    let challenge = b64(&sha256(verifier.as_bytes()));
    let pending = identikey_oidc::PendingAuthorization {
        client_id: "smoke".into(),
        redirect_uri: "http://127.0.0.1:9999/cb".into(),
        code_challenge: challenge.clone(),
        state: None,
        nonce: None,
        scope: "openid".into(),
    };
    let parked = crate::native_approval::park_authorize(
        &world.native,
        pending,
        &axum::http::HeaderMap::new(),
        [9u8; 32],
    )
    .await;
    let cookie = cookie_pair(
        parked
            .headers()
            .get(header::SET_COOKIE)
            .and_then(|value| value.to_str().ok())
            .unwrap(),
    );
    let req: String = sqlx::query_scalar("SELECT encode(req, 'base64') FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    let req = req.replace('+', "-").replace('/', "_").trim_end_matches('=').to_string();
    let ticket = mint(&world, world.xid).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(
        &view,
        world.xid,
        world.head,
        world.device,
        Some(OidcFields {
            client_id: "smoke".into(),
            redirect_uri: "http://127.0.0.1:9999/cb".into(),
            code_challenge: challenge,
            scope: "openid".into(),
            nonce: None,
            rp_state: None,
        }),
    );
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let code = url::Url::parse(json["redirect"].as_str().unwrap()).unwrap();
    let code = code.query_pairs().find(|(key, _)| key == "code").unwrap().1.to_string();
    let (status, token, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=authorization_code&code={code}&redirect_uri=http://127.0.0.1:9999/cb&client_id=smoke&code_verifier={verifier}"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{token}");
    let refresh = token["refresh_token"].as_str().unwrap().to_string();
    let off = with_native_approval(
        router_with_keyring(
            world.native.store.clone(),
            Arc::clone(&world.native.provider),
            false,
            parse_webauthn_config(Some("localhost"), Some("http://127.0.0.1:8080")).unwrap(),
            Arc::clone(&world.native.accounts),
            Arc::new(ManagedKeyring::single("test", [0x6d; 32])),
            None,
            false,
        ),
        None,
    );
    let (status, refreshed, _) = call(
        &off,
        Request::builder()
            .method("POST")
            .uri("/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(format!(
                "grant_type=refresh_token&refresh_token={refresh}&client_id=smoke"
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{refreshed}");
    assert_eq!(refreshed["error"], "invalid_grant");
}

fn handoff_record(secret: &[u8; 32], seq: u64, prev: [u8; 32], xid: [u8; 32]) -> (Vec<u8>, Vec<RawSig>) {
    let mut map = Map::new();
    map.insert("prev", CBOR::to_byte_string(prev));
    map.insert("seq", seq);
    map.insert("v", 3u64);
    map.insert("xid", CBOR::to_byte_string(xid));
    let unsigned = CBOR::from(map).to_cbor_data();
    let msg = CBOR::from(vec![
        CBOR::from(identikey_auth::native_state::HANDOFF_DOMAIN),
        CBOR::to_byte_string(unsigned.clone()),
    ])
    .to_cbor_data();
    (
        unsigned,
        vec![RawSig {
            alg: "ed25519".into(),
            sig: sign(secret, &msg),
        }],
    )
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn stale_state_for_conflict_and_superseded_over_http(pool: PgPool) {
    let world = world(pool).await;
    let control = [4u8; 32];
    let device = [5u8; 32];
    let pk = SoftwareSigner::from_ed25519_seed(device).classical_public_key().bytes;
    let (genesis, sigs, xid) = signed(&control, 1, None, vec![op(pk.clone())]);
    let store = NativeAuthority::new(world.pool.clone());
    store.ingest_candidate(&genesis, &sigs, true, None).await.unwrap();
    let head = sha256(&genesis);
    let (left, left_sigs, _) = signed(&control, 2, Some(head), vec![]);
    let (right, right_sigs, _) = signed(&control, 2, Some(head), vec![op(vec![6u8; 32])]);
    store.ingest_candidate(&left, &left_sigs, true, None).await.unwrap();
    store.ingest_candidate(&right, &right_sigs, true, None).await.unwrap();
    let ticket = mint(&world, xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, xid, head, device, None);
    let (status, json) = post_approve(&world, &ticket, &transcript, device).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "stale-state");

    let control = [6u8; 32];
    let device = [7u8; 32];
    let pk = SoftwareSigner::from_ed25519_seed(device).classical_public_key().bytes;
    let (genesis, sigs, xid) = signed(&control, 1, None, vec![op(pk)]);
    store.ingest_candidate(&genesis, &sigs, true, None).await.unwrap();
    let (hand, hand_sigs) = handoff_record(&control, 2, sha256(&genesis), xid);
    let superseded = store.ingest_candidate(&hand, &hand_sigs, true, None).await.unwrap();
    assert!(matches!(
        superseded.outcome,
        identikey_keys::native_authority::Outcome::Superseded
    ));
    let ticket = mint(&world, xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, xid, sha256(&genesis), device, None);
    let (status, json) = post_approve(&world, &ticket, &transcript, device).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "stale-state");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn unregistered_client_park_stores_nothing(pool: PgPool) {
    let world = world(pool).await;
    let qs = "response_type=code&client_id=missing&redirect_uri=http://127.0.0.1:9999/cb&code_challenge=challenge-challenge-challenge-challenge-ch&code_challenge_method=S256";
    let (status, json, _) = call(&world.app, park_req(qs, 41)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "invalid_client");
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(count, 0);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn claim_of_an_expired_ticket_expires_the_row(pool: PgPool) {
    let world = world(pool).await;
    let t0 = 1_700_000_000u64;
    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let ticket = mint(&world, world.xid).await;
    let (_, cookie) = create_first_party(&world).await;
    world.native.now_override.store(t0 + 121, std::sync::atomic::Ordering::Relaxed);
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/claim")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(
                r#"{{"tkt":"{}","attach_secret":"{}"}}"#,
                ticket.tkt, ticket.attach_secret
            )))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "expired");
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "expired");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn non_base64url_bearer_is_malformed_and_cancel_is_not_a_raw_state(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/approve")
            .header("content-type", "application/json")
            .header("authorization", "Bearer !!!")
            .body(Body::from(format!(r#"{{"tkt":"{}","transcript":"YQ","sig":"YQ"}}"#, ticket.tkt)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
    assert_eq!(json["error"], "malformed");
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    let (status, json, _) = complete(&world, &req, &cookie).await;
    assert_eq!(status, StatusCode::OK, "{json}");
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/cancel")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "terminal");
    assert_ne!(json["error"], "completed");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn cancel_while_the_request_row_is_held(pool: PgPool) {
    let world = world(pool).await;
    let (req, cookie) = create_first_party(&world).await;
    let raw = URL_SAFE_NO_PAD.decode(req.as_bytes()).unwrap();
    let mut hold = world.pool.acquire().await.unwrap().detach();
    sqlx::query("BEGIN").execute(&mut hold).await.unwrap();
    sqlx::query("SELECT state FROM native_approval_requests WHERE req = $1 FOR UPDATE")
        .bind(&raw)
        .fetch_one(&mut hold)
        .await
        .unwrap();
    let (status, json, _) = call(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/cancel")
            .header("content-type", "application/json")
            .header("origin", origin())
            .header("cookie", &cookie)
            .body(Body::from(format!(r#"{{"req":"{req}"}}"#)))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
    assert_eq!(json["error"], "busy");
    sqlx::query("ROLLBACK").execute(&mut hold).await.unwrap();
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests WHERE req = $1")
        .bind(&raw)
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "created");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn approved_request_past_exp_is_not_a_fresh_approval(pool: PgPool) {
    let world = world(pool).await;
    let t0 = 1_700_000_000u64;
    world.native.now_override.store(t0, std::sync::atomic::Ordering::Relaxed);
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    assert_eq!(approve(&world, &ticket, &transcript).await.0, StatusCode::OK);
    world.native.now_override.store(t0 + 400, std::sync::atomic::Ordering::Relaxed);
    let (status, json) = approve(&world, &ticket, &transcript).await;
    assert_eq!(status, StatusCode::CONFLICT, "{json}");
    assert_eq!(json["error"], "expired");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn mint_store_error_is_unavailable(pool: PgPool) {
    let world = world(pool).await;
    sqlx::query("ALTER TABLE native_approval_rate RENAME TO native_approval_rate_away")
        .execute(&world.pool)
        .await
        .unwrap();
    let (status, json, _) = call(
        &world.app,
        peer(
            Request::builder()
                .method("POST")
                .uri("/native-approval/tickets")
                .header("content-type", "application/json")
                .body(Body::from(format!(
                    r#"{{"xid":"{}","mode":"local"}}"#,
                    Xid::from_bytes(world.xid)
                )))
                .unwrap(),
            44,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
    assert_ne!(status, StatusCode::TOO_MANY_REQUESTS);
    sqlx::query("ALTER TABLE native_approval_rate_away RENAME TO native_approval_rate")
        .execute(&world.pool)
        .await
        .unwrap();
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn sync_proof_checks_ticket_secret_and_transcript_without_writing(pool: PgPool) {
    let world = world(pool).await;
    let ticket = mint(&world, world.xid).await;
    let (req, cookie) = create_first_party(&world).await;
    assert_eq!(claim(&world, &ticket, &cookie).await, StatusCode::OK);
    assert_eq!(attach(&world, &ticket, &req, &cookie).await.0, StatusCode::OK);
    let view = ticket_json(&world, &ticket).await;
    let transcript = transcript_from(&view, world.xid, world.head, world.device, None);
    let sig = sign_approval(&SoftwareSigner::from_ed25519_seed(world.device), &transcript).unwrap();
    let tkt = URL_SAFE_NO_PAD.decode(ticket.tkt.as_bytes()).unwrap();
    let secret = URL_SAFE_NO_PAD.decode(ticket.app_secret.as_bytes()).unwrap();
    let proof = sync_proof(
        &world.pool,
        origin(),
        &tkt,
        &secret,
        &transcript.to_bytes(),
        sig.bytes(),
        0,
    )
    .await
    .expect("attached transcript");
    assert_eq!(proof.xid, world.xid);
    assert_eq!(proof.authority_state, world.head);
    assert_eq!(proof.key_alg, "ed25519");
    assert!(!proof.key_bytes.is_empty());
    let state: String = sqlx::query_scalar("SELECT state FROM native_approval_requests")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    let attempts: i32 = sqlx::query_scalar("SELECT approve_attempts FROM native_approval_tickets")
        .fetch_one(&world.pool)
        .await
        .unwrap();
    assert_eq!(state, "attached");
    assert_eq!(attempts, 0);
    assert!(sync_proof(&world.pool, origin(), &tkt, &[0; 32], &transcript.to_bytes(), sig.bytes(), 0)
        .await
        .is_none());
    assert!(sync_proof(&world.pool, origin(), &tkt, &secret, &transcript.to_bytes(), &[0; 64], 0)
        .await
        .is_none());
    assert!(sync_proof(
        &world.pool,
        origin(),
        &tkt,
        &secret,
        &transcript.to_bytes(),
        sig.bytes(),
        i64::MAX as u64,
    )
    .await
    .is_none());
}
