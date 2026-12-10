//! Tests of the native history host (design section 10, the server list).
//! Real Postgres, as the store's tests.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    reason = "panicking on failure is the assertion in a test"
)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::extract::connect_info::ConnectInfo;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use identikey_auth::browser_approval::{
    ApprovalPublicKey, ApprovalTranscript, ApprovalUse, sign_approval,
};
use identikey_auth::key::ClassicalPublicKey;
use identikey_auth::native_state::{HANDOFF_DOMAIN, NATIVE_DOMAIN, RawSig, xid_for_ed25519};
use identikey_auth::{ClassicalAlg, Signer, SoftwareSigner};
use identikey_keys::native_authority::NativeAuthority;
use identikey_keys::{KeysStore, Xid};
use identikey_oidc::{PairwiseSalt, Provider};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tower::ServiceExt;

use super::native_approval::NativeApproval;
use super::native_history::{
    Bundle, Config, Limits, NativeHistory, ProofRequest, Signed, SyncProof, TicketProof, Value,
    alone_router, approval_proof, declared_set, declared_uri, flag_from_env, post_body, sync_body,
    with_native_history,
};

pub(crate) const BASE_A: &str = "https://host-a.native-history.test";
pub(crate) const BASE_B: &str = "https://host-b.native-history.test";
const BASE_C: &str = "https://host-c.native-history.test";

fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

pub(crate) fn public(seed: &[u8; 32]) -> [u8; 32] {
    SoftwareSigner::from_ed25519_seed(*seed)
        .classical_public_key()
        .bytes
        .as_slice()
        .try_into()
        .unwrap()
}

fn sign(seed: &[u8; 32], domain: &str, unsigned: &[u8]) -> Vec<u8> {
    let payload = Value::Array(vec![
        Value::Text(domain.into()),
        Value::Bytes(unsigned.to_vec()),
    ])
    .to_bytes();
    SoftwareSigner::from_ed25519_seed(*seed)
        .sign_classical(&payload)
        .unwrap()
        .bytes
}

pub(crate) fn op(alg: &str, key: &[u8], privileges: &[&str]) -> Value {
    Value::Map(vec![
        ("alg".into(), Value::Text(alg.into())),
        ("key".into(), Value::Bytes(key.to_vec())),
        (
            "privileges".into(),
            Value::Array(privileges.iter().map(|p| Value::Text((*p).into())).collect()),
        ),
    ])
}

/// One signed record under `control`. `salt` changes the bytes without
/// changing the meaning (a second operational key), to make a rival.
pub(crate) fn record(
    control: &[u8; 32],
    seq: u64,
    prev: Option<[u8; 32]>,
    ops: Vec<Value>,
    document: Option<&[u8]>,
) -> Signed {
    let pk = public(control);
    let mut map = vec![
        ("v".into(), Value::Uint(2)),
        ("seq".into(), Value::Uint(seq)),
        ("xid".into(), Value::Bytes(xid_for_ed25519(&pk).to_vec())),
        (
            "control".into(),
            Value::Map(vec![(
                "classical".into(),
                Value::Map(vec![
                    ("alg".into(), Value::Text("ed25519".into())),
                    ("key".into(), Value::Bytes(pk.to_vec())),
                ]),
            )]),
        ),
        ("operational".into(), Value::Array(ops)),
    ];
    if let Some(prev) = prev {
        map.push(("prev".into(), Value::Bytes(prev.to_vec())));
    }
    if let Some(doc) = document {
        map.push(("document".into(), Value::Bytes(sha256(doc).to_vec())));
    }
    let unsigned = Value::Map(map).to_bytes();
    let sig = sign(control, NATIVE_DOMAIN, &unsigned);
    Signed {
        record: unsigned,
        sigs: vec![RawSig {
            alg: "ed25519".into(),
            sig,
        }],
    }
}

pub(crate) fn handoff(control: &[u8; 32], seq: u64, prev: [u8; 32]) -> Signed {
    let pk = public(control);
    let unsigned = Value::Map(vec![
        ("v".into(), Value::Uint(3)),
        ("seq".into(), Value::Uint(seq)),
        ("xid".into(), Value::Bytes(xid_for_ed25519(&pk).to_vec())),
        ("prev".into(), Value::Bytes(prev.to_vec())),
    ])
    .to_bytes();
    let sig = sign(control, HANDOFF_DOMAIN, &unsigned);
    Signed {
        record: unsigned,
        sigs: vec![RawSig {
            alg: "ed25519".into(),
            sig,
        }],
    }
}

/// The document of design section 9: the XID and its declared hosts.
pub(crate) fn document(xid: &[u8; 32], hosts: &[&str]) -> Vec<u8> {
    use dcbor::prelude::*;
    let mut doc = bc_xid::XIDDocument::from_xid(bc_components::XID::from_data(*xid));
    for host in hosts {
        doc.add_resolution_method(bc_components::URI::new(*host).unwrap());
    }
    let envelope = doc
        .to_envelope(
            bc_xid::XIDPrivateKeyOptions::default(),
            bc_xid::XIDGeneratorOptions::default(),
            bc_xid::XIDSigningOptions::default(),
        )
        .unwrap();
    envelope.to_cbor_data()
}

/// An identity: a control seed, a device seed, and a chain built on them.
pub(crate) struct Ident {
    pub control: [u8; 32],
    pub device: [u8; 32],
    pub xid: [u8; 32],
    pub chain: Vec<Signed>,
    pub doc: Vec<u8>,
}

impl Ident {
    pub(crate) fn new(n: u8, hosts: &[&str]) -> Self {
        let control = [n; 32];
        let device = [n.wrapping_add(100); 32];
        let xid = xid_for_ed25519(&public(&control));
        let doc = document(&xid, hosts);
        let genesis = record(
            &control,
            1,
            None,
            vec![op("ed25519", &public(&device), &["auth"])],
            Some(&doc),
        );
        Self {
            control,
            device,
            xid,
            chain: vec![genesis],
            doc,
        }
    }

    pub(crate) fn ops(&self) -> Vec<Value> {
        vec![op("ed25519", &public(&self.device), &["auth"])]
    }

    pub(crate) fn head(&self) -> [u8; 32] {
        self.chain.last().unwrap().digest()
    }

    /// The next record, not yet part of the chain.
    pub(crate) fn next(&self, doc: &[u8]) -> Signed {
        record(
            &self.control,
            self.chain.len() as u64 + 1,
            Some(self.head()),
            self.ops(),
            Some(doc),
        )
    }

    /// A different record for sequence `seq`: it lists one more key.
    pub(crate) fn rival(&self, seq: u64, salt: u8) -> Signed {
        let prev = (seq > 1).then(|| self.chain[seq as usize - 2].digest());
        let ops = vec![
            op("ed25519", &public(&self.device), &["auth"]),
            op("x-test", &[salt; 8], &["none"]),
        ];
        record(&self.control, seq, prev, ops, Some(&self.doc))
    }

    pub(crate) fn extend(&mut self, n: usize) {
        for _ in 0..n {
            let next = self.next(&self.doc.clone());
            self.chain.push(next);
        }
    }

    pub(crate) fn bundle(&self) -> Bundle {
        Bundle {
            xid: self.xid,
            chain: self.chain.clone(),
            other: Vec::new(),
            head: self.head(),
            document: Some(self.doc.clone()),
        }
    }

    fn path(&self) -> String {
        format!("/native-history/v1/{}", Xid::from_bytes(self.xid))
    }
}

/// Limits that never refuse, so a test meets only the bound it sets.
pub(crate) fn loose() -> Limits {
    let open = (1e9, 1e9, Duration::from_secs(60));
    Limits {
        writes: open,
        seeds: open,
        reads: open,
        evidence: open,
        evidence_host: open,
        new_xids: open,
        spacing_min: Duration::ZERO,
        spacing_factor: 0,
        ..Limits::default()
    }
}

pub(crate) struct Host {
    pub svc: NativeHistory,
    pub app: Router,
}

pub(crate) async fn host_with(pool: &PgPool, base: Option<&str>, limits: Limits, proof: Option<TicketProof>) -> Host {
    let config = Config::from_values(base, None).unwrap();
    let svc = NativeHistory::boot(pool.clone(), config, limits, proof)
        .await
        .unwrap();
    let app = with_native_history(Router::new(), Some(svc.clone()));
    Host { svc, app }
}

async fn host(pool: &PgPool, base: Option<&str>) -> Host {
    host_with(pool, base, loose(), None).await
}

pub(crate) struct Answer {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Answer {
    pub(crate) fn outcome(&self) -> String {
        self.text("outcome")
    }

    fn text(&self, key: &str) -> String {
        let Some(Value::Map(map)) = Value::canonical(&self.body) else {
            return String::new();
        };
        map.iter()
            .find(|(k, _)| k == key)
            .and_then(|(_, v)| match v {
                Value::Text(t) => Some(t.clone()),
                _ => None,
            })
            .unwrap_or_default()
    }

    fn have_seq(&self) -> Option<u64> {
        let Some(Value::Map(map)) = Value::canonical(&self.body) else {
            return None;
        };
        let (_, Value::Map(have)) = map.iter().find(|(k, _)| k == "have")? else {
            return None;
        };
        have.iter().find(|(k, _)| k == "seq").and_then(|(_, v)| match v {
            Value::Uint(n) => Some(*n),
            _ => None,
        })
    }

    /// Everything a caller can compare: status, headers apart from the
    /// date, and body.
    fn shape(&self) -> (StatusCode, Vec<(String, Vec<u8>)>, Vec<u8>) {
        let mut headers: Vec<(String, Vec<u8>)> = self
            .headers
            .iter()
            .filter(|(k, _)| k.as_str() != "date")
            .map(|(k, v)| (k.to_string(), v.as_bytes().to_vec()))
            .collect();
        headers.sort();
        (self.status, headers, self.body.clone())
    }
}

pub(crate) async fn send(app: &Router, req: Request<Body>, peer: [u8; 4]) -> Answer {
    let mut req = req;
    req.extensions_mut()
        .insert(ConnectInfo(SocketAddr::from((peer, 4000))));
    let response = app.clone().oneshot(req).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let body = axum::body::to_bytes(response.into_body(), 64 << 20)
        .await
        .unwrap()
        .to_vec();
    Answer {
        status,
        headers,
        body,
    }
}

pub(crate) async fn call(app: &Router, method: &str, path: &str, body: Vec<u8>) -> Answer {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .body(Body::from(body))
        .unwrap();
    send(app, req, [10, 0, 0, 1]).await
}

async fn get(app: &Router, id: &Ident) -> Answer {
    call(app, "GET", &id.path(), Vec::new()).await
}

async fn put(app: &Router, id: &Ident) -> Answer {
    call(app, "PUT", &id.path(), id.bundle().to_bytes()).await
}

async fn post(app: &Router, id: &Ident, rec: &Signed, doc: Option<&[u8]>) -> Answer {
    call(
        app,
        "POST",
        &format!("{}/records", id.path()),
        post_body(rec, doc),
    )
    .await
}

async fn ingest(pool: &PgPool, rec: &Signed) {
    NativeAuthority::new(pool.clone())
        .ingest_candidate(&rec.record, &rec.sigs, true, None)
        .await
        .unwrap();
}

fn bundle_of(answer: &Answer) -> Bundle {
    Bundle::from_bytes(&answer.body).expect("a bundle")
}

fn same(a: &[Signed], b: &[Signed]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            x.record == y.record
                && x.sigs.len() == y.sigs.len()
                && x.sigs.iter().zip(&y.sigs).all(|(s, t)| s.alg == t.alg && s.sig == t.sig)
        })
}

// ---------------------------------------------------------------------
// Flag, base, declared URIs, the document
// ---------------------------------------------------------------------

#[tokio::test]
async fn flag_off_is_404_everywhere_and_a_wrong_value_fails_boot() {
    assert!(!flag_from_env(None).unwrap());
    assert!(!flag_from_env(Some("")).unwrap());
    assert!(flag_from_env(Some("1")).unwrap());
    assert!(flag_from_env(Some("true")).is_err());
    assert!(flag_from_env(Some("0")).is_err());
    assert!(Config::from_values(Some("http://host-a.example"), None).is_err());
    assert!(Config::from_values(Some("https://127.0.0.1"), None).is_err());
    assert!(Config::from_values(Some(BASE_A), Some("maybe")).is_err());
    assert!(!Config::from_values(None, Some("false")).unwrap().classical_sound);
    let app = with_native_history(Router::new(), None);
    let id = Ident::new(1, &[BASE_A, BASE_B]);
    for (method, path) in [
        ("GET", "/native-history".to_string()),
        ("GET", "/native-history/v1".to_string()),
        ("GET", id.path()),
        ("PUT", id.path()),
        ("POST", format!("{}/records", id.path())),
        ("POST", "/native-history/v1/issuer-sync".to_string()),
    ] {
        let answer = call(&app, method, &path, Vec::new()).await;
        assert_eq!(answer.status, StatusCode::NOT_FOUND, "{method} {path}");
    }
}

/// The declared-URI table. The same rows are in the protocol vectors.
pub(crate) const URI_TABLE: &[(&str, Result<&str, &str>)] = &[
    ("https://host-a.example", Ok("https://host-a.example")),
    ("https://host-a.example/", Ok("https://host-a.example")),
    ("https://Host-A.Example", Ok("https://host-a.example")),
    ("https://host-a.example:8443/id", Ok("https://host-a.example:8443/id")),
    ("https://host-a.example:443", Ok("https://host-a.example")),
    ("https://host-a.example/a/b/", Ok("https://host-a.example/a/b")),
    ("http://host-a.example", Err("scheme")),
    ("file:///tmp/history", Err("scheme")),
    ("https://127.0.0.1", Err("host")),
    ("https://[::1]", Err("host")),
    ("https://localhost", Err("host")),
    ("https://localhost:8070", Err("host")),
    ("https://user@host-a.example", Err("userinfo")),
    ("https://host-a.example?x=1", Err("query")),
    ("https://host-a.example#x", Err("fragment")),
    ("https://host-a.example/a/../b", Err("dot-segment")),
    ("https://host-a.example/./a", Err("dot-segment")),
    ("https://host-a.example/%2e%2e/a", Err("dot-segment")),
    ("https://host-a.example/a b", Err("syntax")),
    ("", Err("syntax")),
];

#[test]
fn declared_uri_rules() {
    for (uri, want) in URI_TABLE {
        assert_eq!(declared_uri(uri), want.map(str::to_string), "{uri}");
    }
    let long = format!("https://host-a.example/{}", "a".repeat(240));
    assert_eq!(declared_uri(&long), Err("too-long"));
    assert!(declared_set(&[BASE_A, BASE_B]).is_ok());
    assert_eq!(declared_set(&[BASE_A]), Err("count"));
    assert_eq!(
        declared_set(&[BASE_A, BASE_B, BASE_C, "https://d.example", "https://e.example", "https://f.example"]),
        Err("count")
    );
    assert_eq!(
        declared_set(&[BASE_A, "https://HOST-A.native-history.test/other"]),
        Err("duplicate-host")
    );
    assert_eq!(declared_set(&[BASE_A, "http://b.example"]), Err("scheme"));
}

#[test]
fn the_host_only_document_projects_and_encodes_the_same_every_time() {
    let xid = xid_for_ed25519(&public(&[1; 32]));
    let one = document(&xid, &[BASE_A, BASE_B, BASE_C]);
    let two = document(&xid, &[BASE_C, BASE_A, BASE_B]);
    assert_eq!(one, two);
    assert!(one.len() < 8_192);
    identikey_auth::native_state::document_projection(&xid, Some(&sha256(&one)), &one).unwrap();
}

// ---------------------------------------------------------------------
// Seed, read back, the outcome table
// ---------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn an_accepted_seed_is_served_byte_for_byte(pool: PgPool) {
    let host = host(&pool, Some(BASE_A)).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(2);
    let describe = call(&host.app, "GET", "/native-history/v1", Vec::new()).await;
    assert_eq!(describe.status, StatusCode::OK);
    assert_eq!(
        describe.body,
        Value::Map(vec![
            ("service".into(), Value::Text("identikey-native-history-service-v1".into())),
            ("base".into(), Value::Text(BASE_A.into())),
        ])
        .to_bytes()
    );
    assert_eq!(get(&host.app, &id).await.status, StatusCode::NOT_FOUND);
    let seeded = put(&host.app, &id).await;
    assert_eq!(seeded.status, StatusCode::OK);
    assert_eq!(seeded.outcome(), "seeded");
    assert_eq!(seeded.text("document"), "stored");
    assert_eq!(seeded.have_seq(), Some(3));
    let read = get(&host.app, &id).await;
    assert_eq!(read.status, StatusCode::OK);
    assert_eq!(read.headers["cache-control"], "no-store");
    assert_eq!(read.headers["content-type"], "application/cbor");
    for absent in ["etag", "last-modified", "access-control-allow-origin"] {
        assert!(!read.headers.contains_key(absent), "{absent}");
    }
    // The served bundle is the published one: records, signatures, document.
    assert_eq!(read.body, id.bundle().to_bytes());
    // The same seed again stores nothing and says so.
    let again = put(&host.app, &id).await;
    assert_eq!((again.outcome(), again.text("document")), ("seeded".into(), "held".into()));
    assert_eq!(host.svc.ingest_calls(), 3);
    // A restart loads the marker.
    let restarted = host_with(&pool, Some(BASE_A), loose(), None).await;
    assert_eq!(get(&restarted.app, &id).await.body, id.bundle().to_bytes());
    // A malformed path segment is 404.
    assert_eq!(
        call(&host.app, "GET", "/native-history/v1/not-a-xid", Vec::new()).await.status,
        StatusCode::NOT_FOUND
    );
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn each_row_of_the_outcome_table(pool: PgPool) {
    let host = host(&pool, Some(BASE_A)).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(2);
    assert_eq!(put(&host.app, &id).await.outcome(), "seeded");
    let calls = host.svc.ingest_calls();

    // accepted, with a new document that drops this host.
    let moved = document(&id.xid, &[BASE_B, BASE_C]);
    let fourth = id.next(&moved);
    let accepted = post(&host.app, &id, &fourth, Some(&moved)).await;
    assert_eq!((accepted.status, accepted.outcome()), (StatusCode::OK, "accepted".into()));
    assert_eq!(accepted.text("document"), "stored");
    assert_eq!(accepted.have_seq(), Some(4));
    // A removed host keeps serving.
    let served = bundle_of(&get(&host.app, &id).await);
    assert_eq!(served.chain.len(), 4);
    assert_eq!(served.document.as_deref(), Some(moved.as_slice()));

    // duplicate: no ingest.
    let before = host.svc.ingest_calls();
    let duplicate = post(&host.app, &id, &fourth, None).await;
    assert_eq!((duplicate.status, duplicate.outcome()), (StatusCode::OK, "duplicate".into()));
    assert_eq!(duplicate.have_seq(), Some(4));

    // refused:not-linked: a sequence past the head, and a wrong parent.
    let far = record(&id.control, 9, Some([7; 32]), id.ops(), None);
    let unlinked = post(&host.app, &id, &far, None).await;
    assert_eq!((unlinked.status, unlinked.outcome()), (StatusCode::CONFLICT, "refused:not-linked".into()));
    assert_eq!(unlinked.have_seq(), None);
    let wrong_parent = record(&id.control, 5, Some([7; 32]), id.ops(), None);
    assert_eq!(post(&host.app, &id, &wrong_parent, None).await.outcome(), "refused:not-linked");

    // rejected:malformed from the parse stage: the stored record's own
    // bytes with an unknown alg, and with a signature of the wrong length.
    let mut unknown = fourth.clone();
    unknown.sigs[0].alg = "ed448".into();
    let mut short = fourth.clone();
    short.sigs[0].sig.pop();
    for bad in [&unknown, &short] {
        let answer = post(&host.app, &id, bad, None).await;
        assert_eq!(
            (answer.status, answer.outcome()),
            (StatusCode::UNPROCESSABLE_ENTITY, "rejected:malformed".into())
        );
    }

    // rejected:<verifier reason>: linked, and the signature does not verify.
    id.chain.push(fourth);
    let mut forged = id.next(&moved);
    forged.sigs[0].sig[0] ^= 1;
    let rejected = post(&host.app, &id, &forged, None).await;
    assert_eq!(
        (rejected.status, rejected.outcome()),
        (StatusCode::UNPROCESSABLE_ENTITY, "rejected:missing-authorization".into())
    );
    assert_eq!(host.svc.ingest_calls(), before, "none of those reached the store");
    assert_eq!(before, calls + 1);

    // A genesis that does not verify is answered from itself alone.
    let mut bad_genesis = id.rival(1, 1);
    bad_genesis.sigs[0].sig[0] ^= 1;
    assert_eq!(post(&host.app, &id, &bad_genesis, None).await.outcome(), "rejected:missing-possession");

    // conflict, then retained, then frozen.
    let conflict = post(&host.app, &id, &id.rival(4, 1), None).await;
    assert_eq!((conflict.status, conflict.outcome()), (StatusCode::OK, "conflict".into()));
    assert_eq!(conflict.have_seq(), Some(4));
    assert_eq!(post(&host.app, &id, &id.rival(2, 2), None).await.outcome(), "retained");
    assert_eq!(post(&host.app, &id, &id.rival(1, 3), None).await.outcome(), "retained");
    let frozen = post(&host.app, &id, &id.next(&moved), None).await;
    assert_eq!((frozen.status, frozen.outcome()), (StatusCode::UNPROCESSABLE_ENTITY, "rejected:frozen".into()));
    let served = bundle_of(&get(&host.app, &id).await);
    assert!(same(&served.chain, &id.chain));
    assert_eq!(served.other.len(), 3);

    // superseded, and a record after the handoff is conflict.
    let mut other = Ident::new(2, &[BASE_A, BASE_B]);
    other.extend(1);
    assert_eq!(put(&host.app, &other).await.outcome(), "seeded");
    let bye = handoff(&other.control, 3, other.head());
    let superseded = post(&host.app, &other, &bye, None).await;
    assert_eq!((superseded.status, superseded.outcome()), (StatusCode::OK, "superseded".into()));
    assert_eq!(post(&host.app, &other, &other.next(&other.doc), None).await.outcome(), "conflict");
    let served = bundle_of(&get(&host.app, &other).await);
    assert_eq!(served.other[0].record, bye.record);
    assert_eq!(served.other.len(), 2);

    // 400: the record names another XID; the body is not canonical.
    let wrong_path = post(&host.app, &id, &other.chain[0], None).await;
    assert_eq!(wrong_path.status, StatusCode::BAD_REQUEST);
    let mut loose_body = post_body(&id.chain[0], None);
    loose_body.push(0);
    let path = format!("{}/records", id.path());
    assert_eq!(call(&host.app, "POST", &path, loose_body).await.status, StatusCode::BAD_REQUEST);
    // 413.
    assert_eq!(
        call(&host.app, "POST", &path, vec![0; 94_209]).await.status,
        StatusCode::PAYLOAD_TOO_LARGE
    );
}

// ---------------------------------------------------------------------
// Not served equals unknown
// ---------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn not_served_equals_unknown(pool: PgPool) {
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    let hosted = Ident::new(3, &[BASE_A, BASE_B]);
    // The probes of the vector set, each for its own XID.
    let probes = |id: &Ident| -> Vec<Signed> {
        let mut junk_one = id.chain[0].clone();
        junk_one.sigs[0].sig[5] ^= 1;
        let mut junk_two = id.rival(2, 9);
        junk_two.sigs[0].sig[5] ^= 1;
        vec![
            id.chain[0].clone(),
            id.rival(2, 1),
            junk_one,
            junk_two,
            id.chain.last().unwrap().clone(),
        ]
    };
    // State 1: a host that has never seen the XID, with a closed pool.
    // An answer that needed any statement would fail here.
    let never = host(&pool, Some(BASE_A)).await;
    let reference: Vec<_> = {
        let closed = PgPool::connect_lazy("postgres://nobody@127.0.0.1:1/none").unwrap();
        closed.close().await;
        let dead = NativeHistory::boot(pool.clone(), Config::from_values(Some(BASE_A), None).unwrap(), loose(), None)
            .await
            .unwrap();
        drop(dead);
        let mut out = Vec::new();
        for probe in probes(&id) {
            out.push(post(&never.app, &id, &probe, Some(&id.doc)).await.shape());
        }
        out
    };
    for shape in &reference {
        assert_eq!(shape.0, StatusCode::CONFLICT);
        assert_eq!(
            Value::canonical(&shape.2),
            Some(Value::Map(vec![("outcome".into(), Value::Text("refused:not-linked".into()))]))
        );
    }
    assert!(reference.windows(2).all(|w| w[0] == w[1]), "every probe gets one answer");
    let missing = get(&never.app, &id).await.shape();
    assert_eq!(missing.0, StatusCode::NOT_FOUND);
    assert!(missing.2.is_empty());

    // State 2: the host holds the whole chain and no marker.
    for rec in &id.chain {
        ingest(&pool, rec).await;
    }
    // State 3: a hosted XID.
    NativeAuthority::new(pool.clone()).enroll_hosted(&hosted.xid).await.unwrap();
    let holds = host(&pool, Some(BASE_A)).await;
    // State 4: a host with no base, over the same rows.
    let no_base = host(&pool, None).await;
    for (name, app, who) in [
        ("holds, no marker", &holds.app, &id),
        ("hosted", &holds.app, &hosted),
        ("no base", &no_base.app, &id),
    ] {
        for (index, probe) in probes(who).iter().enumerate() {
            let answer = post(app, who, probe, Some(&who.doc)).await;
            assert_eq!(answer.shape(), reference[0], "{name}, probe {index}");
        }
        assert_eq!(get(app, who).await.shape(), missing, "{name}");
    }
    assert_eq!(holds.svc.ingest_calls() + no_base.svc.ingest_calls(), 0);

    // No statement at all: the same answers from a host whose pool is closed.
    let closed = pool.clone();
    let dark = host(&closed, Some(BASE_A)).await;
    closed.close().await;
    for probe in probes(&id) {
        assert_eq!(post(&dark.app, &id, &probe, None).await.shape().0, StatusCode::CONFLICT);
    }
    assert_eq!(get(&dark.app, &id).await.shape(), missing);
    // Thirty-two in flight for one XID never produce xid-busy.
    let mut flights = Vec::new();
    for _ in 0..32 {
        let app = dark.app.clone();
        let probe = id.rival(2, 1);
        let path = format!("{}/records", id.path());
        flights.push(tokio::spawn(async move {
            call(&app, "POST", &path, post_body(&probe, None)).await.outcome()
        }));
    }
    for flight in flights {
        assert_eq!(flight.await.unwrap(), "refused:not-linked");
    }
    // No log line for these names a XID.
    assert!(dark.svc.lines().iter().all(|l| !l.contains("xid=")));
}

// ---------------------------------------------------------------------
// The seed
// ---------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn seed_refusals_come_from_the_request_alone(pool: PgPool) {
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(2);
    let elsewhere = {
        let mut other = Ident::new(1, &[BASE_B, BASE_C]);
        other.extend(2);
        other
    };
    let mut wrong_head = id.bundle();
    wrong_head.head = [0; 32];
    let mut gap = id.bundle();
    gap.chain.remove(1);
    let mut with_other = id.bundle();
    with_other.other.push(id.rival(2, 1));
    let mut no_document = id.bundle();
    no_document.document = None;
    let mut other_document = id.bundle();
    other_document.document = Some(document(&id.xid, &[BASE_A, BASE_C]));
    let mut forged = id.bundle();
    forged.chain[1].sigs[0].sig[0] ^= 1;
    let mut malformed = id.bundle();
    malformed.chain[1].sigs[0].alg = "ed448".into();
    let cases: Vec<(&str, Bundle, StatusCode, &str)> = vec![
        ("document names another host", elsewhere.bundle(), StatusCode::CONFLICT, "refused:not-declared"),
        ("head does not commit", wrong_head, StatusCode::CONFLICT, "refused:not-declared"),
        ("gap", gap, StatusCode::CONFLICT, "refused:not-declared"),
        ("non-empty other", with_other, StatusCode::CONFLICT, "refused:not-declared"),
        ("no document", no_document, StatusCode::CONFLICT, "refused:not-declared"),
        ("not the committed document", other_document, StatusCode::CONFLICT, "refused:not-declared"),
        ("signature shape", malformed, StatusCode::UNPROCESSABLE_ENTITY, "rejected:malformed"),
        ("fails verification", forged, StatusCode::UNPROCESSABLE_ENTITY, "rejected:missing-authorization"),
    ];
    // Against a host that holds the chain, one that does not, and one
    // whose pool is closed: one answer, and no statement.
    let live = host(&pool, Some(BASE_A)).await;
    let dark_pool = pool.clone();
    let dark = host(&dark_pool, Some(BASE_A)).await;
    let mut first = Vec::new();
    for (name, bundle, status, outcome) in &cases {
        let answer = call(&live.app, "PUT", &id.path(), bundle.to_bytes()).await;
        assert_eq!((answer.status, answer.outcome()), (*status, (*outcome).to_string()), "{name}");
        assert_eq!(answer.have_seq(), None);
        first.push(answer.shape());
    }
    assert_eq!(live.svc.ingest_calls(), 0);
    for rec in &id.chain {
        ingest(&pool, rec).await;
    }
    for ((name, bundle, _, _), want) in cases.iter().zip(&first) {
        let answer = call(&live.app, "PUT", &id.path(), bundle.to_bytes()).await;
        assert_eq!(&answer.shape(), want, "{name}, held");
    }
    // A host with no base refuses every seed the same way.
    let no_base = host(&pool, None).await;
    assert_eq!(put(&no_base.app, &id).await.outcome(), "refused:not-declared");
    // A bundle for another XID on this path, and a non-canonical body.
    let stranger = Ident::new(2, &[BASE_A, BASE_B]);
    assert_eq!(
        call(&live.app, "PUT", &id.path(), stranger.bundle().to_bytes()).await.outcome(),
        "refused:not-declared"
    );
    assert_eq!(call(&live.app, "PUT", &id.path(), vec![0xa0, 0x00]).await.status, StatusCode::BAD_REQUEST);
    dark_pool.close().await;
    for ((name, bundle, _, _), want) in cases.iter().zip(&first) {
        let answer = call(&dark.app, "PUT", &id.path(), bundle.to_bytes()).await;
        assert_eq!(&answer.shape(), want, "{name}, closed pool");
    }
    assert!(live.svc.lines().iter().all(|l| !l.contains("xid=")));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_hosted_xid_reaches_the_store_only_with_a_verified_genesis(pool: PgPool) {
    let host = host(&pool, Some(BASE_A)).await;
    let id = Ident::new(1, &[BASE_A, BASE_B]);
    NativeAuthority::new(pool.clone()).enroll_hosted(&id.xid).await.unwrap();
    // A record that parses and does not verify: the store is not called.
    let mut forged = id.bundle();
    forged.chain[0].sigs[0].sig[0] ^= 1;
    let refused = call(&host.app, "PUT", &id.path(), forged.to_bytes()).await;
    assert_eq!(refused.outcome(), "rejected:missing-possession");
    assert_eq!(host.svc.ingest_calls(), 0);
    // The genesis made with the inception key gets the store's answer.
    let hosted = put(&host.app, &id).await;
    assert_eq!((hosted.status, hosted.outcome()), (StatusCode::CONFLICT, "refused:authority-mode-hosted".into()));
    assert_eq!(hosted.have_seq(), None);
    assert_eq!(host.svc.ingest_calls(), 1);
    assert_eq!(get(&host.app, &id).await.status, StatusCode::NOT_FOUND);
    // A single POST never reaches the store for it.
    assert_eq!(post(&host.app, &id, &id.chain[0], None).await.outcome(), "refused:not-linked");
    assert_eq!(host.svc.ingest_calls(), 1);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_seed_cut_half_way_is_finished_by_the_same_seed(pool: PgPool) {
    let host = host(&pool, Some(BASE_A)).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(4);
    // Two of five records arrived and the seed stopped: records, no marker.
    ingest(&pool, &id.chain[0]).await;
    ingest(&pool, &id.chain[1]).await;
    assert_eq!(get(&host.app, &id).await.status, StatusCode::NOT_FOUND);
    let seeded = put(&host.app, &id).await;
    assert_eq!(seeded.outcome(), "seeded");
    assert_eq!(host.svc.ingest_calls(), 3, "only the records the store lacked");
    assert_eq!(get(&host.app, &id).await.body, id.bundle().to_bytes());

    // A crash between the document and the marker: records and document
    // rows, no marker. The same request repairs it.
    let mut second = Ident::new(2, &[BASE_A, BASE_B]);
    second.extend(1);
    let store = NativeAuthority::new(pool.clone());
    for rec in &second.chain {
        ingest(&pool, rec).await;
    }
    store.put_document(&second.xid, 2, &second.doc).await.unwrap();
    assert_eq!(get(&host.app, &second).await.status, StatusCode::NOT_FOUND);
    let repaired = put(&host.app, &second).await;
    assert_eq!((repaired.outcome(), repaired.text("document")), ("seeded".into(), "held".into()));
    assert_eq!(get(&host.app, &second).await.status, StatusCode::OK);

    // A seed that stops before the head (a former host, design 7.5): the
    // host held a longer chain and serves all of it afterward.
    let mut third = Ident::new(3, &[BASE_A, BASE_B]);
    third.extend(1);
    let early = third.bundle();
    let moved = document(&third.xid, &[BASE_B, BASE_C]);
    let later = third.next(&moved);
    for rec in third.chain.iter().chain([&later]) {
        ingest(&pool, rec).await;
    }
    let seeded = call(&host.app, "PUT", &third.path(), early.to_bytes()).await;
    assert_eq!(seeded.outcome(), "seeded");
    assert_eq!(seeded.have_seq(), Some(3));
    let served = bundle_of(&get(&host.app, &third).await);
    assert_eq!(served.chain.len(), 3);
    assert_eq!(served.document, None, "the head's document was never given");

    // A host that held a different genesis: the verifier decides.
    let fourth = Ident::new(4, &[BASE_A, BASE_B]);
    ingest(&pool, &fourth.rival(1, 1)).await;
    let conflict = put(&host.app, &fourth).await;
    assert_eq!((conflict.status, conflict.outcome()), (StatusCode::OK, "conflict".into()));
    assert_eq!(get(&host.app, &fourth).await.status, StatusCode::NOT_FOUND);
    // Sent again, the record is held as evidence: `duplicate`, never `seeded`.
    let again = put(&host.app, &fourth).await;
    assert_eq!((again.status, again.outcome()), (StatusCode::OK, "duplicate".into()));
    assert_eq!(get(&host.app, &fourth).await.status, StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------
// Documents
// ---------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn document_bytes_are_stored_only_under_the_head_that_commits_to_them(pool: PgPool) {
    let host = host(&pool, Some(BASE_A)).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    assert_eq!(put(&host.app, &id).await.outcome(), "seeded");
    let moved = document(&id.xid, &[BASE_A, BASE_C]);

    // Record stored, document lost (a cut between the two transactions).
    let second = id.next(&moved);
    let accepted = post(&host.app, &id, &second, None).await;
    assert_eq!((accepted.outcome(), accepted.text("document")), ("accepted".into(), String::new()));
    assert_eq!(bundle_of(&get(&host.app, &id).await).document, None);
    // Wrong digest: not the bytes the head commits to.
    let wrong = post(&host.app, &id, &second, Some(&id.doc)).await;
    assert_eq!((wrong.outcome(), wrong.text("document")), ("duplicate".into(), "refused:not-committed".into()));
    // Over the cap.
    let big = post(&host.app, &id, &second, Some(&vec![1; 8_193])).await;
    assert_eq!(big.text("document"), "refused:too-large");
    // The same record and document again: no ingest, the document is written.
    let calls = host.svc.ingest_calls();
    let repaired = post(&host.app, &id, &second, Some(&moved)).await;
    assert_eq!((repaired.outcome(), repaired.text("document")), ("duplicate".into(), "stored".into()));
    assert_eq!(host.svc.ingest_calls(), calls);
    assert_eq!(bundle_of(&get(&host.app, &id).await).document.as_deref(), Some(moved.as_slice()));
    assert_eq!(post(&host.app, &id, &second, Some(&moved)).await.text("document"), "held");
    id.chain.push(second);

    // Not the head's: an older record with its own document.
    let old = post(&host.app, &id, &id.chain[0], Some(&id.doc)).await;
    assert_eq!((old.outcome(), old.text("document")), ("duplicate".into(), "document-head-moved".into()));

    // The head commits to bytes that are not a document, and to another
    // XID's document.
    let junk = vec![0x01, 0x02, 0x03];
    let third = id.next(&junk);
    assert_eq!(post(&host.app, &id, &third, Some(&junk)).await.text("document"), "refused:not-a-document");
    id.chain.push(third);
    let foreign = document(&[9; 32], &[BASE_A, BASE_B]);
    let fourth = id.next(&foreign);
    assert_eq!(post(&host.app, &id, &fourth, Some(&foreign)).await.text("document"), "refused:not-a-document");
    let documents: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM native_history_documents")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(documents, 2);
    // The store refuses on its own as well, and rows are permanent.
    let store = NativeAuthority::new(pool.clone());
    assert_eq!(
        store.put_document(&id.xid, 1, &moved).await.unwrap(),
        identikey_keys::native_authority::DocumentPut::NotCommitted
    );
    assert!(sqlx::query("DELETE FROM native_history_documents").execute(&pool).await.is_err());
    assert!(sqlx::query("DELETE FROM native_history_declared").execute(&pool).await.is_err());
}

// ---------------------------------------------------------------------
// Cheap refusals, admission bounds
// ---------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn junk_and_duplicates_take_no_head_lock(pool: PgPool) {
    let host = host(&pool, Some(BASE_A)).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(2);
    assert_eq!(put(&host.app, &id).await.outcome(), "seeded");
    let calls = host.svc.ingest_calls();
    // Another transaction holds the head row for the whole test.
    let mut tx = pool.begin().await.unwrap();
    NativeAuthority::authority_for_update(&mut tx, &id.xid, 0, true).await.unwrap();
    let mut forged = id.next(&id.doc);
    forged.sigs[0].sig[0] ^= 1;
    let started = std::time::Instant::now();
    assert_eq!(post(&host.app, &id, &forged, None).await.outcome(), "rejected:missing-authorization");
    assert_eq!(post(&host.app, &id, &id.chain[1], None).await.outcome(), "duplicate");
    let far = record(&id.control, 7, Some([1; 32]), id.ops(), None);
    assert_eq!(post(&host.app, &id, &far, None).await.outcome(), "refused:not-linked");
    assert!(started.elapsed() < Duration::from_millis(900), "nothing waited for the lock");
    assert_eq!(host.svc.ingest_calls(), calls);
    // A real record does wait for it, and is told to come back.
    let busy = post(&host.app, &id, &id.next(&id.doc), None).await;
    assert_eq!((busy.status, busy.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy".into()));
    assert!(busy.headers.contains_key("retry-after"));
    tx.rollback().await.unwrap();
    // A concurrent lookup with a short lock timeout succeeds while the
    // trial of a junk record runs: the trial holds no lock at all.
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL lock_timeout = '50ms'").execute(&mut *tx).await.unwrap();
    let (answer, lookup) = tokio::join!(
        post(&host.app, &id, &forged, None),
        NativeAuthority::authority_for_update(&mut tx, &id.xid, 0, true)
    );
    assert_eq!(answer.outcome(), "rejected:missing-authorization");
    lookup.unwrap();
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn each_admission_bound(pool: PgPool) {
    let hour = Duration::from_secs(3_600);
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    let open = host(&pool, Some(BASE_A)).await;
    assert_eq!(put(&open.app, &id).await.outcome(), "seeded");
    let path = format!("{}/records", id.path());
    let post_from = |app: Router, peer: [u8; 4], forwarded: &'static str, body: Vec<u8>| {
        let path = path.clone();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri(path)
                .header("x-forwarded-for", forwarded)
                .header("forwarded", format!("for={forwarded}"))
                .body(Body::from(body))
                .unwrap();
            send(&app, req, peer).await
        }
    };
    let dup = post_body(&id.chain[0], None);

    // Writes for one source. The source is the socket peer: one peer
    // with two forwarded values is one source, two peers with one
    // forwarded value are two.
    let rated = host_with(&pool, Some(BASE_A), Limits { writes: (2.0, 2.0, hour), ..loose() }, None).await;
    assert_eq!(post_from(rated.app.clone(), [10, 0, 0, 1], "1.1.1.1", dup.clone()).await.status, StatusCode::OK);
    assert_eq!(post_from(rated.app.clone(), [10, 0, 0, 1], "2.2.2.2", dup.clone()).await.status, StatusCode::OK);
    let over = post_from(rated.app.clone(), [10, 0, 0, 1], "3.3.3.3", dup.clone()).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:rate".into()));
    assert!(over.headers["retry-after"].to_str().unwrap().parse::<u64>().unwrap() >= 60);
    assert_eq!(post_from(rated.app.clone(), [10, 0, 0, 2], "1.1.1.1", dup.clone()).await.status, StatusCode::OK);

    // Seeds for one source: burst two, then the hour.
    let seeds = host_with(&pool, Some(BASE_A), Limits { seeds: (6.0, 2.0, hour), ..loose() }, None).await;
    assert_eq!(put(&seeds.app, &id).await.status, StatusCode::OK);
    assert_eq!(put(&seeds.app, &id).await.status, StatusCode::OK);
    let over = put(&seeds.app, &id).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:rate".into()));
    assert!(over.headers["retry-after"].to_str().unwrap().parse::<u64>().unwrap() > 60);
    // A POST is still allowed: the seed allowance is its own.
    assert_eq!(post(&seeds.app, &id, &id.chain[0], None).await.status, StatusCode::OK);

    // Reads for one source, and reads in flight. A bundle is never cut.
    let reads = host_with(&pool, Some(BASE_A), Limits { reads: (1.0, 1.0, hour), ..loose() }, None).await;
    assert_eq!(get(&reads.app, &id).await.status, StatusCode::OK);
    let over = get(&reads.app, &id).await;
    assert_eq!(over.status, StatusCode::TOO_MANY_REQUESTS);
    assert!(over.body.is_empty() && over.headers.contains_key("retry-after"));
    let none = host_with(&pool, Some(BASE_A), Limits { reads_in_flight: 0, writes_in_flight: 0, ..loose() }, None).await;
    let over = get(&none.app, &id).await;
    assert_eq!(over.status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(over.body.is_empty() && over.headers.contains_key("retry-after"));
    let over = post(&none.app, &id, &id.chain[0], None).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    assert!(over.headers.contains_key("retry-after"));

    // Worker queues: trial, ingest, seed.
    let next = id.next(&id.doc);
    let no_trial = host_with(&pool, Some(BASE_A), Limits { trial_queue: 0, ..loose() }, None).await;
    let over = post(&no_trial.app, &id, &next, None).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    let no_ingest = host_with(&pool, Some(BASE_A), Limits { ingest_queue: 0, ..loose() }, None).await;
    assert_eq!(post(&no_ingest.app, &id, &next, None).await.outcome(), "refused:busy");
    let no_seed = host_with(&pool, Some(BASE_A), Limits { seed_queue: 0, ..loose() }, None).await;
    assert_eq!(put(&no_seed.app, &id).await.outcome(), "refused:busy");
    // The seed's caps.
    let small = host_with(&pool, Some(BASE_A), Limits { seed_records: 1, seed_body: 4_096, ..loose() }, None).await;
    assert_eq!(put(&small.app, &id).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(call(&small.app, "PUT", &id.path(), vec![0; 4_097]).await.status, StatusCode::PAYLOAD_TOO_LARGE);

    // One XID at a time.
    let held = open.svc.hold(id.xid).unwrap();
    let busy = post(&open.app, &id, &next, None).await;
    assert_eq!((busy.status, busy.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy".into()));
    assert_eq!(put(&open.app, &id).await.outcome(), "refused:xid-busy");
    // A duplicate and a read are not held up by it.
    assert_eq!(post(&open.app, &id, &id.chain[0], None).await.outcome(), "duplicate");
    assert_eq!(get(&open.app, &id).await.status, StatusCode::OK);
    drop(held);

    // Spacing after a measured replay, with the default floor of 250 ms.
    let spaced = host_with(
        &pool,
        Some(BASE_A),
        Limits { spacing_min: Duration::from_millis(250), spacing_factor: 20, ..loose() },
        None,
    )
    .await;
    assert_eq!(post(&spaced.app, &id, &next, None).await.outcome(), "accepted");
    id.chain.push(next);
    let soon = post(&spaced.app, &id, &id.next(&id.doc), None).await;
    assert_eq!((soon.status, soon.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy".into()));
    assert!(soon.headers.contains_key("retry-after"));
    tokio::time::sleep(Duration::from_millis(1_200)).await;
    let later = id.next(&id.doc);
    let mut answer = post(&spaced.app, &id, &later, None).await;
    for _ in 0..20 {
        if answer.outcome() != "refused:xid-busy" {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        answer = post(&spaced.app, &id, &later, None).await;
    }
    assert_eq!(answer.outcome(), "accepted");
    id.chain.push(later);

    // New XIDs: the allowance, and the cap on native XIDs held.
    let stranger = Ident::new(7, &[BASE_A, BASE_B]);
    let full = host_with(&pool, Some(BASE_A), Limits { native_xids: 1, ..loose() }, None).await;
    let over = put(&full.app, &stranger).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:host-full".into()));
    assert!(over.headers.contains_key("retry-after") && over.have_seq().is_none());
    let slow = host_with(&pool, Some(BASE_A), Limits { new_xids: (1.0, 0.0, hour), ..loose() }, None).await;
    let over = put(&slow.app, &stranger).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:rate".into()));
    // Neither applies to a XID the host already holds.
    assert_eq!(put(&full.app, &id).await.outcome(), "seeded");
    assert_eq!(put(&slow.app, &id).await.outcome(), "seeded");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn evidence_is_rated_and_capped_and_never_dropped(pool: PgPool) {
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    // The rate: one now, the next refused, and accepted later.
    let rated = host_with(
        &pool,
        Some(BASE_A),
        Limits { evidence: (1.0, 1.0, Duration::from_millis(400)), ..loose() },
        None,
    )
    .await;
    assert_eq!(put(&rated.app, &id).await.outcome(), "seeded");
    assert_eq!(post(&rated.app, &id, &id.rival(2, 1), None).await.outcome(), "conflict");
    let over = post(&rated.app, &id, &id.rival(2, 2), None).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:rate".into()));
    assert!(over.headers.contains_key("retry-after"));
    assert_eq!(bundle_of(&get(&rated.app, &id).await).other.len(), 1);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(post(&rated.app, &id, &id.rival(2, 2), None).await.outcome(), "retained");
    // The host-wide evidence rate is busy, not rate.
    let host_rated = host_with(&pool, Some(BASE_A), Limits { evidence_host: (1.0, 0.0, Duration::from_secs(60)), ..loose() }, None).await;
    let over = post(&host_rated.app, &id, &id.rival(2, 3), None).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));

    // The cap: sixty-four held, the sixty-fifth refused, all still served.
    let open = host(&pool, Some(BASE_A)).await;
    for salt in 3..=64u8 {
        assert_eq!(post(&open.app, &id, &id.rival(2, salt), None).await.outcome(), "retained", "{salt}");
    }
    // A record with no verifying control signature never adds to it.
    let mut forged = id.rival(2, 200);
    forged.sigs[0].sig[0] ^= 1;
    assert_eq!(post(&open.app, &id, &forged, None).await.outcome(), "rejected:missing-authorization");
    let full = post(&open.app, &id, &id.rival(2, 65), None).await;
    assert_eq!((full.status, full.outcome()), (StatusCode::CONFLICT, "refused:evidence-full".into()));
    let served = bundle_of(&get(&open.app, &id).await);
    assert_eq!(served.other.len(), 64);
    assert!(same(&served.chain, &id.chain));
    assert_eq!(served.other[0].record, id.rival(2, 1).record);
    let count = NativeAuthority::new(pool.clone()).status(&id.xid).await.unwrap().unwrap().evidence_count;
    assert_eq!(count, 64);
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn the_heavy_class_leaves_a_worker_for_light_xids(pool: PgPool) {
    // More than `heavy_records` stored and never measured: heavy.
    let limits = Limits { heavy_records: 2, ..loose() };
    let host = host_with(&pool, Some(BASE_A), limits, None).await;
    let mut heavy = Ident::new(1, &[BASE_A, BASE_B]);
    heavy.extend(3);
    let light = Ident::new(2, &[BASE_A, BASE_B]);
    assert_eq!(put(&host.app, &heavy).await.outcome(), "seeded");
    assert_eq!(put(&host.app, &light).await.outcome(), "seeded");
    // Take the one heavy slot of the trial pool, as a long heavy trial would.
    let slot = host.svc.take_heavy_trial().await;
    let app = host.app.clone();
    let waiting_id = Ident { chain: heavy.chain.clone(), doc: heavy.doc.clone(), ..Ident::new(1, &[BASE_A, BASE_B]) };
    let next = waiting_id.next(&waiting_id.doc);
    let waiting = tokio::spawn(async move { post(&app, &waiting_id, &next, None).await.outcome() });
    // A light XID goes through while heavy work waits.
    assert_eq!(post(&host.app, &light, &light.next(&light.doc), None).await.outcome(), "accepted");
    assert!(!waiting.is_finished());
    drop(slot);
    assert_eq!(waiting.await.unwrap(), "accepted");
}

// ---------------------------------------------------------------------
// Logs
// ---------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn no_log_line_pairs_a_source_with_a_xid_or_holds_record_text(pool: PgPool) {
    let host = host(&pool, Some(BASE_A)).await;
    let hostile = "<script>\nalert(1)</script>";
    let control = [1u8; 32];
    let xid = xid_for_ed25519(&public(&control));
    let doc = document(&xid, &[BASE_A, BASE_B]);
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.chain = vec![record(
        &control,
        1,
        None,
        vec![op(hostile, &[5; 16], &[hostile])],
        Some(&doc),
    )];
    assert_eq!(put(&host.app, &id).await.outcome(), "seeded");
    let next = record(&control, 2, Some(id.head()), vec![op(hostile, &[6; 16], &[hostile])], Some(&doc));
    assert_eq!(post(&host.app, &id, &next, Some(&doc)).await.outcome(), "accepted");
    let _ = post(&host.app, &id, &id.rival(1, 1), None).await;
    let _ = get(&host.app, &id).await;
    let unknown = Ident::new(9, &[BASE_B, BASE_C]);
    let _ = post(&host.app, &unknown, &unknown.chain[0], None).await;
    let _ = put(&host.app, &unknown).await;
    let lines = host.svc.lines();
    assert!(lines.len() >= 4);
    for line in &lines {
        assert!(!line.contains('<') && !line.contains('\n') && !line.contains("script"), "{line}");
        assert!(!line.contains("10.0.0.1") && !line.contains("4000"), "{line}");
        assert!(line.bytes().all(|b| (0x20..0x7f).contains(&b)), "{line}");
    }
    let named = format!("xid={}", Xid::from_bytes(xid));
    assert!(lines.iter().any(|l| l.contains(&named) && l.contains("outcome=accepted")));
    assert!(lines.iter().filter(|l| !l.contains("xid=")).count() >= 2, "not-served lines name no XID");
    assert!(lines.iter().all(|l| !l.contains(&Xid::from_bytes(unknown.xid).to_string())));
}

// ---------------------------------------------------------------------
// The alone mode
// ---------------------------------------------------------------------

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn the_alone_mode_mounts_the_service_and_nothing_else(pool: PgPool) {
    // Its whole input is a pool and the two settings: no wrap key, no
    // signing key, no salt, no WebAuthn setting, no client, no data dir.
    let svc = NativeHistory::boot(pool.clone(), Config::from_values(Some(BASE_A), None).unwrap(), loose(), None)
        .await
        .unwrap();
    let app = alone_router(svc);
    assert_eq!(call(&app, "GET", "/native-history/v1", Vec::new()).await.status, StatusCode::OK);
    for path in [
        "/health",
        "/authorize",
        "/token",
        "/signup",
        "/account",
        "/.well-known/openid-configuration",
        "/.well-known/jwks.json",
        "/native-approval/tickets",
        "/native-history/v1/issuer-sync",
    ] {
        for method in ["GET", "POST"] {
            assert_eq!(call(&app, method, path, Vec::new()).await.status, StatusCode::NOT_FOUND, "{method} {path}");
        }
    }
    let id = Ident::new(1, &[BASE_A, BASE_B]);
    assert_eq!(put(&app, &id).await.outcome(), "seeded");
    assert_eq!(get(&app, &id).await.status, StatusCode::OK);
    let accounts: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM accounts").fetch_one(&pool).await.unwrap();
    assert_eq!(accounts, 0);
    // No route reaches a pin: nothing in the module names one.
    let source = include_str!("native_history.rs");
    assert!(!source.contains("install_pin(") && !source.contains("ingest_pinned_run("));
    assert!(!source.contains("authority_snapshot") && !source.contains("authority_for_update"));
}

// ---------------------------------------------------------------------
// Issuer-sync (design 4.6), against the real approval routes
// ---------------------------------------------------------------------

const ISSUER: &str = "http://127.0.0.1:8080";

struct Provided {
    app: Router,
    svc: NativeHistory,
    pool: PgPool,
}

async fn provider(pool: &PgPool) -> Provided {
    let keys = KeysStore::from_pool(pool.clone());
    let salt = PairwiseSalt::from_hex(&"ab".repeat(32)).unwrap();
    let oidc = Arc::new(Provider::generate(ISSUER, salt).unwrap());
    let native = NativeApproval {
        store: keys,
        provider: Arc::clone(&oidc),
        accounts: Arc::new(crate::account::AccountSessions::default()),
        issuer: ISSUER.to_string(),
        now_override: Arc::new(AtomicU64::new(0)),
        fail_issue: Arc::new(AtomicBool::new(false)),
    };
    // The provider has no base: issuer-sync is its only way in.
    let host = host_with(pool, None, loose(), Some(approval_proof(pool.clone(), ISSUER.to_string()))).await;
    let app = with_native_history(native.router(), Some(host.svc.clone()));
    Provided {
        app,
        svc: host.svc,
        pool: pool.clone(),
    }
}

struct Session {
    tkt: String,
    secret: String,
    transcript: ApprovalTranscript,
    sig: Vec<u8>,
}

async fn json(app: &Router, req: Request<Body>) -> (StatusCode, serde_json::Value, String) {
    let answer = send(app, req, [10, 0, 0, 1]).await;
    let cookie = answer
        .headers
        .get("set-cookie")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .to_string();
    (
        answer.status,
        serde_json::from_slice(&answer.body).unwrap_or(serde_json::Value::Null),
        cookie,
    )
}

fn json_post(path: &str, body: serde_json::Value) -> axum::http::request::Builder {
    let _ = &body;
    Request::builder()
        .method("POST")
        .uri(path)
        .header("content-type", "application/json")
        .header("origin", ISSUER)
}

/// The app's half and the browser's half of the approval standard, up to
/// a signed approval for `xid` over `ast` under `device`.
async fn attached(world: &Provided, xid: [u8; 32], ast: [u8; 32], device: &[u8; 32]) -> Session {
    let body = serde_json::json!({ "xid": Xid::from_bytes(xid).to_string(), "mode": "local" });
    let (status, minted, _) = json(
        &world.app,
        json_post("/native-approval/tickets", body.clone())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{minted}");
    let text = |v: &serde_json::Value, k: &str| v[k].as_str().unwrap().to_string();
    let (tkt, secret, attach_secret) = (
        text(&minted, "tkt"),
        text(&minted, "app_secret"),
        text(&minted, "attach_secret"),
    );
    let body = serde_json::json!({ "purpose": "first-party-session" });
    let (status, created, cookie) = json(
        &world.app,
        json_post("/native-approval/requests", body.clone())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let req = text(&created, "req");
    let body = serde_json::json!({ "tkt": tkt, "attach_secret": attach_secret });
    let (status, _, _) = json(
        &world.app,
        json_post("/native-approval/claim", body.clone())
            .header("cookie", &cookie)
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert!(status.is_success(), "claim {status}");
    let body = serde_json::json!({ "tkt": tkt, "req": req, "attach_secret": attach_secret });
    let (status, answer, _) = json(
        &world.app,
        json_post("/native-approval/attach", body.clone())
            .header("cookie", &cookie)
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    let (_, view, _) = json(
        &world.app,
        Request::builder()
            .uri(format!("/native-approval/tickets/{tkt}"))
            .header("authorization", format!("Bearer {secret}"))
            .body(Body::empty())
            .unwrap(),
    )
    .await;
    let raw = |name: &str| URL_SAFE_NO_PAD.decode(view[name].as_str().unwrap()).unwrap();
    let transcript = ApprovalTranscript {
        issuer: view["iss"].as_str().unwrap().to_string(),
        use_for: ApprovalUse::FirstPartySession,
        request_id: raw("req").try_into().unwrap(),
        server_random: raw("srv").try_into().unwrap(),
        ticket_id: raw("tkt").try_into().unwrap(),
        bind: raw("bind").try_into().unwrap(),
        issued_at: view["iat"].as_u64().unwrap(),
        expires_at: view["exp"].as_u64().unwrap(),
        xid,
        authority_state: ast,
        key: ApprovalPublicKey::Classical(ClassicalPublicKey {
            alg: ClassicalAlg::Ed25519,
            bytes: public(device).to_vec(),
        }),
    };
    let sig = sign_approval(&SoftwareSigner::from_ed25519_seed(*device), &transcript)
        .unwrap()
        .bytes()
        .to_vec();
    Session {
        tkt,
        secret,
        transcript,
        sig,
    }
}

async fn approve(world: &Provided, s: &Session) -> (StatusCode, serde_json::Value) {
    let body = serde_json::json!({
        "tkt": s.tkt,
        "transcript": URL_SAFE_NO_PAD.encode(s.transcript.to_bytes()),
        "sig": URL_SAFE_NO_PAD.encode(&s.sig),
    });
    let (status, answer, _) = json(
        &world.app,
        Request::builder()
            .method("POST")
            .uri("/native-approval/approve")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {}", s.secret))
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    (status, answer)
}

async fn sync_with(world: &Provided, s: &Session, secret: &str, transcript: &[u8], sig: &[u8], chain: &[Signed]) -> Answer {
    let tkt: [u8; 16] = URL_SAFE_NO_PAD.decode(&s.tkt).unwrap().try_into().unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("/native-history/v1/issuer-sync")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(sync_body(&tkt, transcript, sig, chain)))
        .unwrap();
    send(&world.app, req, [10, 0, 0, 1]).await
}

async fn sync(world: &Provided, s: &Session, chain: &[Signed]) -> Answer {
    sync_with(world, s, &s.secret, &s.transcript.to_bytes(), &s.sig, chain).await
}

async fn approval_rows(pool: &PgPool) -> Vec<String> {
    let mut rows: Vec<String> = sqlx::query_scalar(
        "SELECT row_to_json(t)::text FROM native_approval_tickets t
         UNION ALL SELECT row_to_json(r)::text FROM native_approval_requests r",
    )
    .fetch_all(pool)
    .await
    .unwrap();
    rows.sort();
    rows
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn stale_state_then_synced_then_approved(pool: PgPool) {
    let world = provider(&pool).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(2);
    let session = attached(&world, id.xid, id.head(), &id.device).await;
    // The provider has never seen the identity.
    let (status, answer) = approve(&world, &session).await;
    assert_eq!((status, answer["error"].as_str()), (StatusCode::CONFLICT, Some("stale-state")), "{answer}");
    let before = approval_rows(&world.pool).await;
    let synced = sync(&world, &session, &id.chain).await;
    assert_eq!((synced.status, synced.outcome()), (StatusCode::OK, "synced".into()));
    assert_eq!(
        Value::canonical(&synced.body),
        Some(Value::Map(vec![("outcome".into(), Value::Text("synced".into()))])),
        "no reason and no have"
    );
    // No approval row changed.
    assert_eq!(approval_rows(&world.pool).await, before);
    // The provider's head is the chain's last record.
    let store = NativeAuthority::new(pool.clone());
    assert_eq!(store.status(&id.xid).await.unwrap().unwrap().head_digest, Some(id.head()));
    // It stored no document, made no marker, and serves nothing.
    assert_eq!(store.document(&id.xid, &sha256(&id.doc)).await.unwrap(), None);
    assert!(store.declared().await.unwrap().is_empty());
    assert_eq!(get(&world.app, &id).await.status, StatusCode::NOT_FOUND);
    assert_eq!(post(&world.app, &id, &id.chain[0], None).await.outcome(), "refused:not-linked");
    // The same approval, sent again, is accepted.
    let (status, answer) = approve(&world, &session).await;
    assert_eq!((status, answer["state"].as_str()), (StatusCode::OK, Some("approved")), "{answer}");
    // A second sync on one ticket is not-synced.
    assert_eq!(sync(&world, &session, &id.chain).await.outcome(), "not-synced");
    // The log names no XID for any of it.
    assert!(world.svc.lines().iter().all(|l| !l.contains("xid=")));
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn every_refused_sync_is_one_answer(pool: PgPool) {
    let world = provider(&pool).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(2);
    let reference = Value::Map(vec![("outcome".into(), Value::Text("not-synced".into()))]).to_bytes();
    let mut shapes = Vec::new();
    let refuse = async |name: &str, answer: Answer| {
        assert_eq!(answer.status, StatusCode::CONFLICT, "{name}");
        assert_eq!(answer.body, reference, "{name}");
        answer.shape()
    };
    let transcript = |s: &Session| s.transcript.to_bytes();

    // Step 2: a wrong secret; an unknown ticket; a ticket that is not attached.
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    let wrong = URL_SAFE_NO_PAD.encode([7u8; 32]);
    shapes.push(refuse("wrong secret", sync_with(&world, &s, &wrong, &transcript(&s), &s.sig, &id.chain).await).await);
    let mut ghost = Session { tkt: URL_SAFE_NO_PAD.encode([9u8; 16]), ..attached(&world, id.xid, id.head(), &id.device).await };
    ghost.transcript.ticket_id = [9; 16];
    shapes.push(refuse("unknown ticket", sync(&world, &ghost, &id.chain).await).await);
    // Step 3: a transcript the provider did not issue; another XID.
    let mut changed = s.transcript.clone();
    changed.server_random = [1; 32];
    let sig = sign_approval(&SoftwareSigner::from_ed25519_seed(id.device), &changed).unwrap().bytes().to_vec();
    shapes.push(refuse("changed transcript", sync_with(&world, &s, &s.secret, &changed.to_bytes(), &sig, &id.chain).await).await);
    shapes.push(refuse("not a transcript", sync_with(&world, &s, &s.secret, &[1, 2, 3], &s.sig, &id.chain).await).await);
    // Step 4: a signature that does not verify.
    let mut bad_sig = s.sig.clone();
    bad_sig[0] ^= 1;
    shapes.push(refuse("bad signature", sync_with(&world, &s, &s.secret, &transcript(&s), &bad_sig, &id.chain).await).await);
    // None of those spent the ticket's one sync, and none touched the store.
    assert_eq!(world.svc.ingest_calls(), 0);

    // Step 5: the chain's last record is not `ast`; a gap; another XID's
    // record; a head that does not list the key.
    shapes.push(refuse("ast is not the head", sync(&world, &s, &id.chain[..2]).await).await);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    let gap = vec![id.chain[0].clone(), id.chain[2].clone()];
    shapes.push(refuse("gap", sync(&world, &s, &gap).await).await);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    shapes.push(refuse("empty chain", sync(&world, &s, &[]).await).await);
    let stranger = [77u8; 32];
    let s = attached(&world, id.xid, id.head(), &stranger).await;
    shapes.push(refuse("key not listed", sync(&world, &s, &id.chain).await).await);
    // A caller with their own ticket, their own key, and the public
    // chain of another identity.
    let mut own = Ident::new(5, &[BASE_A, BASE_B]);
    own.extend(1);
    let s = attached(&world, own.xid, id.head(), &own.device).await;
    shapes.push(refuse("another identity's chain", sync(&world, &s, &id.chain).await).await);
    // Step 6: a chain that does not verify, whose last digest is `ast`.
    let mut forged = id.chain.clone();
    forged[1].sigs[0].sig[0] ^= 1;
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    shapes.push(refuse("chain does not verify", sync(&world, &s, &forged).await).await);
    // Nothing before step 7 reached the store or stored a row.
    assert_eq!(world.svc.ingest_calls(), 0);
    let store = NativeAuthority::new(pool.clone());
    assert_eq!(store.status(&id.xid).await.unwrap(), None);
    assert_eq!(store.native_count().await.unwrap(), 0);

    // Step 7. The provider is ahead; diverged; frozen; hosted.
    let mut ahead = Ident::new(2, &[BASE_A, BASE_B]);
    ahead.extend(2);
    for rec in &ahead.chain {
        ingest(&pool, rec).await;
    }
    let s = attached(&world, ahead.xid, ahead.chain[1].digest(), &ahead.device).await;
    shapes.push(refuse("provider ahead", sync(&world, &s, &ahead.chain[..2]).await).await);
    let mut diverged = Ident::new(3, &[BASE_A, BASE_B]);
    diverged.extend(1);
    ingest(&pool, &diverged.chain[0]).await;
    ingest(&pool, &diverged.rival(2, 1)).await;
    let s = attached(&world, diverged.xid, diverged.head(), &diverged.device).await;
    shapes.push(refuse("provider diverged", sync(&world, &s, &diverged.chain).await).await);
    let mut frozen = Ident::new(4, &[BASE_A, BASE_B]);
    frozen.extend(2);
    ingest(&pool, &frozen.chain[0]).await;
    ingest(&pool, &frozen.rival(1, 1)).await;
    let s = attached(&world, frozen.xid, frozen.head(), &frozen.device).await;
    shapes.push(refuse("provider frozen", sync(&world, &s, &frozen.chain).await).await);
    let hosted = Ident::new(6, &[BASE_A, BASE_B]);
    store.enroll_hosted(&hosted.xid).await.unwrap();
    let s = attached(&world, hosted.xid, hosted.head(), &hosted.device).await;
    shapes.push(refuse("hosted", sync(&world, &s, &hosted.chain).await).await);
    // The sync stored nothing in any of them and made no evidence.
    for who in [&ahead, &diverged, &frozen] {
        assert_eq!(store.record_digests(&who.xid).await.unwrap().len(), if who.xid == ahead.xid { 3 } else { 2 });
    }
    assert_eq!(store.status(&diverged.xid).await.unwrap().unwrap().evidence_count, 0);
    assert_eq!(store.status(&frozen.xid).await.unwrap().unwrap().evidence_count, 1);
    assert_eq!(world.svc.ingest_calls(), 1, "only the hosted genesis, already verified, reached the store");
    // Byte-equal in status, headers, and body.
    assert!(shapes.windows(2).all(|w| w[0] == w[1]));

    // The same head: synced, and nothing is written.
    let s = attached(&world, ahead.xid, ahead.head(), &ahead.device).await;
    let calls = world.svc.ingest_calls();
    assert_eq!(sync(&world, &s, &ahead.chain).await.outcome(), "synced");
    assert_eq!(world.svc.ingest_calls(), calls);
    // A wrong method and a missing bearer.
    assert_eq!(call(&world.app, "GET", "/native-history/v1/issuer-sync", Vec::new()).await.status, StatusCode::NOT_FOUND);
    assert_eq!(call(&world.app, "POST", "/native-history/v1/issuer-sync", Vec::new()).await.body, reference);
}

/// The limit of design 7.6 and section 14, on record and not a guarantee:
/// a device key the identity has since removed is still authorized under
/// the older head, and its holder can bring an empty provider to it.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn sync_removed_key_empty_provider(pool: PgPool) {
    let world = provider(&pool).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    let old_device = id.device;
    let old_chain = id.chain.clone();
    // The identity replaces its device key.
    id.device = [50; 32];
    let replaced = id.next(&id.doc);
    id.chain.push(replaced);
    // Sent with the full chain: the head does not list the old key (step 5).
    let s = attached(&world, id.xid, id.head(), &old_device).await;
    assert_eq!(sync(&world, &s, &id.chain).await.outcome(), "not-synced");
    assert_eq!(world.svc.ingest_calls(), 0);
    // Sent with the older chain to a provider that holds nothing: synced.
    let s = attached(&world, id.xid, old_chain.last().unwrap().digest(), &old_device).await;
    assert_eq!(sync(&world, &s, &old_chain).await.outcome(), "synced");
    let (status, answer) = approve(&world, &s).await;
    assert_eq!(status, StatusCode::OK, "{answer}: the removed key signs in at the older head");
    // Once the provider holds the newer chain, the older one is refused (step 7).
    let current = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync(&world, &current, &id.chain).await.outcome(), "synced");
    let s = attached(&world, id.xid, old_chain.last().unwrap().digest(), &old_device).await;
    assert_eq!(sync(&world, &s, &old_chain).await.outcome(), "not-synced");
    let (status, answer) = approve(&world, &s).await;
    assert_eq!(answer["error"].as_str(), Some("stale-state"), "{status} {answer}");
}

#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn issuer_sync_load_refusals_and_a_fake_proof(pool: PgPool) {
    // With an injected proof, so the bound is met before any ticket.
    let id = Ident::new(1, &[BASE_A, BASE_B]);
    let (xid, ast, key) = (id.xid, id.head(), public(&id.device).to_vec());
    let proof: TicketProof = Arc::new(move |request: ProofRequest| {
        let key = key.clone();
        Box::pin(async move {
            (request.app_secret == b"secret").then(|| SyncProof {
                xid,
                ast,
                key_alg: "ed25519".into(),
                key,
            })
        })
    });
    let bearer = format!("Bearer {}", URL_SAFE_NO_PAD.encode(b"secret"));
    let go = |app: Router, tkt: u8, chain: Vec<Signed>| {
        let bearer = bearer.clone();
        async move {
            let req = Request::builder()
                .method("POST")
                .uri("/native-history/v1/issuer-sync")
                .header("authorization", bearer)
                .body(Body::from(sync_body(&[tkt; 16], &[0], &[0], &chain)))
                .unwrap();
            send(&app, req, [10, 0, 0, 1]).await
        }
    };
    let hour = Duration::from_secs(3_600);
    let rated = host_with(&pool, None, Limits { seeds: (6.0, 0.0, hour), ..loose() }, Some(proof.clone())).await;
    let over = go(rated.app.clone(), 1, id.chain.clone()).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:rate".into()));
    let queue = host_with(&pool, None, Limits { seed_queue: 0, ..loose() }, Some(proof.clone())).await;
    let over = go(queue.app.clone(), 1, id.chain.clone()).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    let small = host_with(&pool, None, Limits { seed_records: 0, ..loose() }, Some(proof.clone())).await;
    assert_eq!(go(small.app.clone(), 1, id.chain.clone()).await.status, StatusCode::PAYLOAD_TOO_LARGE);
    // The new-XID allowance is not a load refusal here: it would say the
    // provider held nothing. It is not-synced.
    let full = host_with(&pool, None, Limits { native_xids: 0, ..loose() }, Some(proof.clone())).await;
    assert_eq!(go(full.app.clone(), 1, id.chain.clone()).await.outcome(), "not-synced");
    assert_eq!(full.svc.ingest_calls(), 0);
    // A key whose window has closed is not listed (step 5).
    let open = host_with(&pool, None, loose(), Some(proof.clone())).await;
    assert_eq!(go(open.app.clone(), 1, id.chain.clone()).await.outcome(), "synced");
    assert_eq!(go(open.app.clone(), 1, id.chain.clone()).await.outcome(), "not-synced", "one sync for a ticket");
    assert_eq!(go(open.app.clone(), 2, id.chain.clone()).await.outcome(), "synced");
    // Without a proof the route does not exist.
    let none = host(&pool, Some(BASE_A)).await;
    assert_eq!(go(none.app.clone(), 3, id.chain.clone()).await.status, StatusCode::NOT_FOUND);
}

/// Design 4.5: record text is chosen by whoever holds the identity's keys.
/// A head with markup in an operational entry reaches the provider through
/// issuer-sync, the identity signs in, and the account page shows none of
/// it as markup. This reads the page the `/account` route serves for a
/// native session (`native_account_html`); the route adds the policy
/// header, which quf.8's own tests cover.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn hostile_record_text_does_not_reach_the_account_page(pool: PgPool) {
    const HOSTILE: &str = "<script src=//ab.cd></script>";
    let world = provider(&pool).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    let ops = vec![
        // Entries are ordered by (alg, key), and `<` sorts before `e`.
        op(HOSTILE, &[0x3c; 8], &[HOSTILE]),
        op("ed25519", &public(&id.device), &["auth"]),
    ];
    let hostile = record(&id.control, 2, Some(id.head()), ops, Some(&id.doc));
    id.chain.push(hostile);
    let session = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync(&world, &session, &id.chain).await.outcome(), "synced");
    let (status, answer) = approve(&world, &session).await;
    assert_eq!((status, answer["state"].as_str()), (StatusCode::OK, Some("approved")), "{answer}");

    let store = identikey_keys::KeysStore::from_pool(pool.clone());
    let page = crate::native_approval::native_account_html(&store, Xid::from_bytes(id.xid))
        .await
        .expect("the identity is active at the provider");
    assert!(page.contains("&lt;script"), "the entry is shown, escaped: {page}");
    assert!(!page.contains("<script"), "{page}");
    assert!(!page.contains(HOSTILE), "{page}");
    // No service log line holds text from the record.
    assert!(world.svc.lines().iter().all(|l| !l.contains("script")));
}
