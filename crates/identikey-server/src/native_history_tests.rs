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
    Bundle, Config, LIMIT_RANGES, Limits, MAX_SPACING, NativeHistory, ProofRequest, Signed, SyncProof,
    TicketProof, Value, alone_router, approval_proof, declared_set, declared_uri, flag_from_env, post_body, sync_body,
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
    // State 1: a host that has never seen the XID. Its pool is open here;
    // the closed-pool run that shows no statement is made is further down.
    let never = host(&pool, Some(BASE_A)).await;
    let reference: Vec<_> = {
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
    assert!(sqlx::query("DELETE FROM native_history_served").execute(&pool).await.is_err());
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
    provider_with(pool, loose()).await
}

async fn provider_with(pool: &PgPool, limits: Limits) -> Provided {
    let keys = KeysStore::from_pool(pool.clone());
    let salt = PairwiseSalt::from_hex(&"ab".repeat(32)).unwrap();
    let oidc = Arc::new(Provider::generate(ISSUER, salt).unwrap());
    let accounts = Arc::new(crate::account::AccountSessions::default());
    let native = NativeApproval {
        store: keys.clone(),
        provider: Arc::clone(&oidc),
        accounts: Arc::clone(&accounts),
        issuer: ISSUER.to_string(),
        now_override: Arc::new(AtomicU64::new(0)),
        fail_issue: Arc::new(AtomicBool::new(false)),
    };
    // The provider has no base: issuer-sync is its only way in.
    let host = host_with(pool, None, limits, Some(approval_proof(pool.clone(), ISSUER.to_string()))).await;
    // The whole OP router, as `main` mounts it, so `/account` here is the
    // real route with its session cookie and its policy header.
    let webauthn = crate::parse_webauthn_config(Some("localhost"), Some(ISSUER)).unwrap();
    let op = crate::native_approval::with_native_approval(
        crate::router_with_keyring(
            keys,
            oidc,
            false,
            webauthn,
            accounts,
            Arc::new(crate::ManagedKeyring::single("test", [0x6d; 32])),
            None,
            true,
        ),
        Some(native.clone()),
    );
    let app = with_native_history(op, Some(host.svc.clone()));
    Provided {
        app,
        svc: host.svc,
        pool: pool.clone(),
    }
}

struct Session {
    tkt: String,
    secret: String,
    /// The browser's half: the request id and its cookie.
    req: String,
    cookie: String,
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
        req,
        cookie,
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
    let markers: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM native_history_served")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(markers, 0);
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
    assert!(over.headers.contains_key("retry-after"));
    // After the proof there is one answer. No worker, and a chain over
    // the record cap, are `not-synced` like every other failure, with no
    // `Retry-After` (recheck C3).
    let queue = host_with(&pool, None, Limits { seed_queue: 0, ..loose() }, Some(proof.clone())).await;
    let over = go(queue.app.clone(), 1, id.chain.clone()).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::CONFLICT, "not-synced".into()));
    assert!(!over.headers.contains_key("retry-after"));
    let small = host_with(&pool, None, Limits { seed_records: 0, ..loose() }, Some(proof.clone())).await;
    let over = go(small.app.clone(), 1, id.chain.clone()).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::CONFLICT, "not-synced".into()));
    assert!(!over.headers.contains_key("retry-after"));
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
/// issuer-sync, the identity signs in, and the real `/account` route, asked
/// with the session cookie, shows none of it as markup and carries a policy
/// that allows no script.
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
    // The browser finishes the sign-in and gets the account cookie.
    let body = serde_json::json!({ "req": session.req });
    let (status, done, account_cookie) = json(
        &world.app,
        json_post("/native-approval/complete", body.clone())
            .header("cookie", &session.cookie)
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert!(!account_cookie.is_empty());

    let page = send(
        &world.app,
        Request::builder()
            .uri("/account")
            .header("cookie", &account_cookie)
            .body(Body::empty())
            .unwrap(),
        [10, 0, 0, 1],
    )
    .await;
    assert_eq!(page.status, StatusCode::OK);
    let csp = page.headers["content-security-policy"].to_str().unwrap();
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(!csp.contains("script-src"), "no script source is allowed: {csp}");
    let html = String::from_utf8(page.body.clone()).unwrap();
    assert!(html.contains("&lt;script"), "the entry is shown, escaped: {html}");
    assert!(!html.contains("<script"), "{html}");
    assert!(!html.contains(HOSTILE), "{html}");
    // Without the cookie the route shows nothing of the identity.
    let anon = send(
        &world.app,
        Request::builder().uri("/account").body(Body::empty()).unwrap(),
        [10, 0, 0, 1],
    )
    .await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);
    assert!(!String::from_utf8_lossy(&anon.body).contains("script"));
    // No service log line holds text from the record.
    assert!(world.svc.lines().iter().all(|l| !l.contains("script")));
}

// ---------------------------------------------------------------------
// Review 2026-12-10, B1 to B8
// ---------------------------------------------------------------------

async fn record_rows(pool: &PgPool, xid: &[u8; 32]) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM native_authority_records WHERE xid = $1")
        .bind(xid.as_slice())
        .fetch_one(pool)
        .await
        .unwrap()
}

/// B6. Exactly `1` enables. Every other set value stops the boot, and so
/// does a base or a limit that is set and not valid. Nothing is trimmed.
#[test]
fn settings_are_taken_as_written() {
    assert!(!flag_from_env(None).unwrap());
    assert!(flag_from_env(Some("1")).unwrap());
    for wrong in ["", " ", " 1", "1 ", "1\n", "\t1", "01", "true", "yes", "0", "on"] {
        assert!(flag_from_env(Some(wrong)).is_err(), "flag {wrong:?}");
    }
    assert_eq!(Config::from_values(None, None).unwrap().base, None);
    assert_eq!(
        Config::from_values(Some(BASE_A), None).unwrap().base.as_deref(),
        Some(BASE_A)
    );
    for wrong in [
        "",
        " ",
        " https://host-a.example",
        "https://host-a.example ",
        "https://host-a.example\n",
        "host-a.example",
        "http://host-a.example",
        "https://localhost",
        "https://10.0.0.1",
    ] {
        assert!(Config::from_values(Some(wrong), None).is_err(), "base {wrong:?}");
    }
    for wrong in ["", " true", "TRUE", "yes"] {
        assert!(Config::from_values(None, Some(wrong)).is_err(), "sound {wrong:?}");
    }
    // Limits: the defaults unless set, and then by name.
    let defaults = Limits::from_spec(None).unwrap();
    assert_eq!((defaults.evidence_held, defaults.post_body), (64, 94_208));
    let set = Limits::from_spec(Some("evidence_held=8,writes_per_minute=5,writes_burst=5,queue_wait_ms=1500,cache_mib=16")).unwrap();
    assert_eq!(set.evidence_held, 8);
    assert_eq!(set.writes.0, 5.0);
    assert_eq!(set.writes.1, 5.0);
    assert_eq!(set.seeds, defaults.seeds);
    assert_eq!(set.queue_wait, Duration::from_millis(1_500));
    assert_eq!(set.cache_bytes, 16 * 1024 * 1024);
    for wrong in ["", "evidence_held", "evidence_held=", "evidence_held=x", "nope=1", "trial_workers=0", "evidence_held=8,", " evidence_held=8", "evidence_held=-1"] {
        assert!(Limits::from_spec(Some(wrong)).is_err(), "limits {wrong:?}");
    }
}

/// Boundary rows written by hand from the standard's section 3. They are
/// in the protocol vectors beside `URI_TABLE`.
pub(crate) const URI_EDGES: &[(&str, Result<&str, &str>)] = &[
    ("HTTPS://host-a.example", Ok("https://host-a.example")),
    ("https://HOST-A.EXAMPLE:443/", Ok("https://host-a.example")),
    ("https://host-a.example:65535", Ok("https://host-a.example:65535")),
    ("https://xn--nxasmq6b.example", Ok("https://xn--nxasmq6b.example")),
    ("https://a.b", Ok("https://a.b")),
    ("https://1a.example", Ok("https://1a.example")),
    ("https://host-a.example/Path/x", Ok("https://host-a.example/Path/x")),
    ("https://host-a.example.", Err("host")),
    ("https://-a.example", Err("host")),
    ("https://a-.example", Err("host")),
    ("https://host_a.example", Err("host")),
    ("https://a..example", Err("host")),
    ("https://host%2da.example", Err("host")),
    ("https://sub.localhost", Err("host")),
    ("https://LOCALHOST", Err("host")),
    ("https://1.2.3.4", Err("host")),
    ("https://123.456", Err("host")),
    ("https://[2001:db8::1]", Err("host")),
    ("https://", Err("syntax")),
    ("https://host-a.example:65536", Err("syntax")),
    // Recheck C4: the port is 1 to 5 digits as written. A URL parser
    // takes the next two and drops the port.
    ("https://example.com:", Err("syntax")),
    ("https://example.com:000443", Err("syntax")),
    ("https://example.com:/x", Err("syntax")),
    ("https://example.com:0000000", Err("syntax")),
    ("https://example.com:+443", Err("syntax")),
    ("https://example.com:44 3", Err("syntax")),
    ("https://example.com:00443", Ok("https://example.com")),
    ("https://example.com:08443/x", Ok("https://example.com:8443/x")),
    ("https://example.com:1", Ok("https://example.com:1")),
    ("https://host-a.example:x", Err("syntax")),
    ("https://host-a.example//a", Err("syntax")),
    ("https://host-a.example/a\\b", Err("syntax")),
    ("https://h\u{f6}st.example", Err("syntax")),
    ("https://host-a.example/\u{e9}", Err("syntax")),
    ("https://host-a.example/a\tb", Err("syntax")),
    ("https://user:pw@host-a.example", Err("userinfo")),
    ("https://host-a.example/a?", Err("query")),
    ("https://host-a.example/#", Err("fragment")),
    ("https://host-a.example/a/%2E%2E", Err("dot-segment")),
    ("https://host-a.example/a/.", Err("dot-segment")),
    ("ftp://host-a.example", Err("scheme")),
    ("https:/host-a.example", Err("scheme")),
];

/// B4, item 12. The declared-host boundary, written out by hand. Every
/// row is a rule of the standard's section 3 and not what a URL parser
/// happens to accept.
#[test]
fn declared_uri_boundaries_by_hand() {
    let label63 = "a".repeat(63);
    let label64 = "a".repeat(64);
    for (uri, want) in URI_EDGES {
        assert_eq!(declared_uri(uri), want.map(str::to_string), "{uri}");
    }
    assert_eq!(
        declared_uri(&format!("https://{label63}.example")),
        Ok(format!("https://{label63}.example"))
    );
    assert_eq!(declared_uri(&format!("https://{label64}.example")), Err("host"));
    let host253 = format!("{}.{}.{}.{}", "a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61));
    assert_eq!(host253.len(), 253);
    // 8 bytes of scheme and 253 of host is over the 255 the URI may have.
    assert_eq!(declared_uri(&format!("https://{host253}")), Err("too-long"));
    // The compared form is what two entries are told apart by.
    assert_eq!(
        declared_set(&["https://host-a.example", "https://HOST-A.example:443/x"]),
        Err("duplicate-host")
    );
    assert_eq!(
        declared_set(&["https://host-a.example", "https://host-a.example:8443"]),
        Err("duplicate-host")
    );
}

/// B1. A marker belongs to the base it was proved for. The same database
/// under another base serves none of the old identities, and under the
/// first base again serves them all. An identity that later stops naming
/// a host is still served there.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_marker_belongs_to_the_base_it_was_proved_for(pool: PgPool) {
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    let stranger = Ident::new(9, &[BASE_A, BASE_B]);
    let a = host(&pool, Some(BASE_A)).await;
    assert_eq!(put(&a.app, &id).await.outcome(), "seeded");
    assert_eq!(get(&a.app, &id).await.status, StatusCode::OK);
    let served = get(&a.app, &id).await.body;

    // The operator changes the base to C. The identity never named C.
    let c = host(&pool, Some(BASE_C)).await;
    assert_eq!(get(&c.app, &id).await.shape(), get(&c.app, &stranger).await.shape());
    assert_eq!(get(&c.app, &id).await.status, StatusCode::NOT_FOUND);
    let probe = post(&c.app, &id, &id.chain[1], None).await;
    assert_eq!(probe.outcome(), "refused:not-linked");
    let mut unknown = post(&c.app, &stranger, &stranger.chain[0], None).await;
    unknown.headers.remove("date");
    assert_eq!(probe.status, unknown.status);
    assert_eq!(probe.body, unknown.body);
    // A seed there is refused from the request alone: the document does
    // not name C.
    assert_eq!(put(&c.app, &id).await.outcome(), "refused:not-declared");
    assert_eq!(c.svc.ingest_calls(), 0);

    // A database restored under B: the document names B, and that still
    // has to be proved to B by a seed. Until then B serves nothing.
    let b = host(&pool, Some(BASE_B)).await;
    assert_eq!(get(&b.app, &id).await.status, StatusCode::NOT_FOUND);
    assert_eq!(post(&b.app, &id, &id.chain[1], None).await.outcome(), "refused:not-linked");
    assert_eq!(put(&b.app, &id).await.outcome(), "seeded");
    assert_eq!(get(&b.app, &id).await.body, served);
    // No host with no base serves anything.
    let none = host(&pool, None).await;
    assert_eq!(get(&none.app, &id).await.status, StatusCode::NOT_FOUND);

    // Back under A, after a restart: served, the same bytes.
    let again = host(&pool, Some(BASE_A)).await;
    assert_eq!(get(&again.app, &id).await.body, served);
    // The identity moves to B and C. A keeps serving it, also after a restart.
    let moved = document(&id.xid, &[BASE_B, BASE_C]);
    let next = id.next(&moved);
    assert_eq!(post(&again.app, &id, &next, Some(&moved)).await.outcome(), "accepted");
    let later = host(&pool, Some(BASE_A)).await;
    let bundle = bundle_of(&get(&later.app, &id).await);
    assert_eq!(bundle.chain.len(), 3);
    assert_eq!(bundle.document.as_deref(), Some(moved.as_slice()));
    // One marker row for each base it was proved to, and no other.
    let rows: Vec<String> = sqlx::query_scalar("SELECT base FROM native_history_served ORDER BY base")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(rows, vec![BASE_A.to_string(), BASE_B.to_string()]);
    // C learns of it only now that a document names C and is seeded there.
    id.chain.push(next);
    id.doc = moved;
    let c = host(&pool, Some(BASE_C)).await;
    assert_eq!(get(&c.app, &id).await.status, StatusCode::NOT_FOUND);
    assert_eq!(put(&c.app, &id).await.outcome(), "seeded");
    assert_eq!(get(&c.app, &id).await.status, StatusCode::OK);
}

/// B2. A host with chain 1..n and a handoff at n + 1 has no chain record
/// at n + 1. A verified seed whose record n + 1 is a different record is
/// evidence there, and is charged as evidence before it is written.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_seed_rival_of_a_handoff_is_charged_as_evidence(pool: PgPool) {
    let hour = Duration::from_secs(3_600);
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    let seed_with = |salt: u8| {
        let mut bundle = id.bundle();
        let rival = id.rival(3, salt);
        bundle.head = rival.digest();
        bundle.chain.push(rival);
        bundle.to_bytes()
    };
    // Default cap of 64, no rate, so the cap is what is met.
    let open = host(&pool, Some(BASE_A)).await;
    assert_eq!(put(&open.app, &id).await.outcome(), "seeded");
    let bye = handoff(&id.control, 3, id.head());
    assert_eq!(post(&open.app, &id, &bye, None).await.outcome(), "superseded");
    for salt in 0..64u8 {
        let answer = call(&open.app, "PUT", &id.path(), seed_with(salt)).await;
        let want = if salt == 0 { "conflict" } else { "retained" };
        assert_eq!(answer.outcome(), want, "rival {salt}");
    }
    let store = NativeAuthority::new(pool.clone());
    assert_eq!(store.status(&id.xid).await.unwrap().unwrap().evidence_count, 64);
    let (rows, calls) = (record_rows(&pool, &id.xid).await, open.svc.ingest_calls());
    let full = call(&open.app, "PUT", &id.path(), seed_with(200)).await;
    assert_eq!((full.status, full.outcome()), (StatusCode::CONFLICT, "refused:evidence-full".into()));
    assert_eq!(record_rows(&pool, &id.xid).await, rows, "the 65th rival wrote nothing");
    assert_eq!(open.svc.ingest_calls(), calls, "and never reached the store");
    // The same through POST, for comparison: one rule for both routes.
    let by_post = post(&open.app, &id, &id.rival(3, 201), None).await;
    assert_eq!(by_post.outcome(), "refused:evidence-full");

    // The rate for one XID, on a second identity: one rival an hour.
    let mut two = Ident::new(2, &[BASE_A, BASE_B]);
    two.extend(1);
    let rated = host_with(&pool, Some(BASE_A), Limits { evidence: (1.0, 1.0, hour), ..loose() }, None).await;
    assert_eq!(put(&rated.app, &two).await.outcome(), "seeded");
    let bye = handoff(&two.control, 3, two.head());
    assert_eq!(post(&rated.app, &two, &bye, None).await.outcome(), "superseded");
    let seed_two = |salt: u8| {
        let mut bundle = two.bundle();
        let rival = two.rival(3, salt);
        bundle.head = rival.digest();
        bundle.chain.push(rival);
        bundle.to_bytes()
    };
    assert_eq!(call(&rated.app, "PUT", &two.path(), seed_two(1)).await.outcome(), "conflict");
    let (rows, calls) = (record_rows(&pool, &two.xid).await, rated.svc.ingest_calls());
    let over = call(&rated.app, "PUT", &two.path(), seed_two(2)).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:rate".into()));
    assert!(over.headers.contains_key("retry-after"));
    assert_eq!(record_rows(&pool, &two.xid).await, rows);
    assert_eq!(rated.svc.ingest_calls(), calls);

    // The rate for the whole host, on a third identity.
    let mut three = Ident::new(3, &[BASE_A, BASE_B]);
    three.extend(1);
    let tight = host_with(&pool, Some(BASE_A), Limits { evidence_host: (1.0, 0.0, hour), ..loose() }, None).await;
    assert_eq!(put(&tight.app, &three).await.outcome(), "seeded");
    let bye = handoff(&three.control, 3, three.head());
    assert_eq!(post(&tight.app, &three, &bye, None).await.outcome(), "superseded");
    let mut bundle = three.bundle();
    let rival = three.rival(3, 1);
    bundle.head = rival.digest();
    bundle.chain.push(rival);
    let rows = record_rows(&pool, &three.xid).await;
    let over = call(&tight.app, "PUT", &three.path(), bundle.to_bytes()).await;
    assert_eq!((over.status, over.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    assert_eq!(record_rows(&pool, &three.xid).await, rows);
}

// Hand encoding, so a body can break the rules the encoder keeps.
fn cbor_head(major: u8, n: usize) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => {
            let mut out = vec![m | 25];
            out.extend_from_slice(&(n as u16).to_be_bytes());
            out
        }
        _ => {
            let mut out = vec![m | 26];
            out.extend_from_slice(&(n as u32).to_be_bytes());
            out
        }
    }
}

fn cbor_text(text: &str) -> Vec<u8> {
    let mut out = cbor_head(3, text.len());
    out.extend_from_slice(text.as_bytes());
    out
}

fn cbor_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = cbor_head(2, bytes.len());
    out.extend_from_slice(bytes);
    out
}

/// A map with exactly these entries in exactly this order. The values are
/// already encoded.
fn cbor_map(entries: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let mut out = cbor_head(5, entries.len());
    for (key, value) in entries {
        out.extend_from_slice(&cbor_text(key));
        out.extend_from_slice(value);
    }
    out
}

fn cbor_array(items: &[Vec<u8>]) -> Vec<u8> {
    let mut out = cbor_head(4, items.len());
    for item in items {
        out.extend_from_slice(item);
    }
    out
}

fn signed_by_hand(rec: &Signed) -> Vec<u8> {
    let sigs: Vec<Vec<u8>> = rec
        .sigs
        .iter()
        .map(|s| cbor_map(&[("alg", cbor_text(&s.alg)), ("sig", cbor_bytes(&s.sig))]))
        .collect();
    cbor_map(&[("sigs", cbor_array(&sigs)), ("record", cbor_bytes(&rec.record))])
}

/// B3. A map has no key twice, at any depth, also when the two values are
/// equal. Hand-encoded bodies for POST, PUT and issuer-sync. Each is
/// refused before any proof or store work.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_repeated_map_key_is_refused_before_any_work(pool: PgPool) {
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    let host = host(&pool, Some(BASE_A)).await;
    assert_eq!(put(&host.app, &id).await.outcome(), "seeded");
    let next = id.next(&id.doc);
    let other = id.rival(3, 4);
    let records = format!("{}/records", id.path());
    let entry = signed_by_hand(&next);
    let sig = &next.sigs[0];
    let sig_map = cbor_map(&[("alg", cbor_text(&sig.alg)), ("sig", cbor_bytes(&sig.sig))]);

    // The hand encoder agrees with the host's on a good body, so the
    // refusals below are for the repeated key and nothing else.
    let good = cbor_map(&[("entry", entry.clone())]);
    assert_eq!(good, post_body(&next, None));
    assert_eq!(Value::canonical(&good).map(|v| v.to_bytes()), Some(good.clone()));

    let calls = host.svc.ingest_calls();
    let before = get(&host.app, &id).await.body;
    let posts: Vec<(&str, Vec<u8>)> = vec![
        ("entry twice, equal", cbor_map(&[("entry", entry.clone()), ("entry", entry.clone())])),
        ("entry twice, different", cbor_map(&[("entry", entry.clone()), ("entry", signed_by_hand(&other))])),
        (
            "document twice, equal",
            cbor_map(&[("entry", entry.clone()), ("document", cbor_bytes(&id.doc)), ("document", cbor_bytes(&id.doc))]),
        ),
        (
            "sigs twice inside the signed record",
            cbor_map(&[(
                "entry",
                cbor_map(&[
                    ("sigs", cbor_array(&[sig_map.clone()])),
                    ("sigs", cbor_array(&[sig_map.clone()])),
                    ("record", cbor_bytes(&next.record)),
                ]),
            )]),
        ),
        (
            "record twice, different",
            cbor_map(&[(
                "entry",
                cbor_map(&[
                    ("sigs", cbor_array(&[sig_map.clone()])),
                    ("record", cbor_bytes(&next.record)),
                    ("record", cbor_bytes(&other.record)),
                ]),
            )]),
        ),
        (
            "alg twice inside a signature",
            cbor_map(&[(
                "entry",
                cbor_map(&[
                    (
                        "sigs",
                        cbor_array(&[cbor_map(&[
                            ("alg", cbor_text(&sig.alg)),
                            ("alg", cbor_text(&sig.alg)),
                            ("sig", cbor_bytes(&sig.sig)),
                        ])]),
                    ),
                    ("record", cbor_bytes(&next.record)),
                ]),
            )]),
        ),
    ];
    for (name, body) in &posts {
        assert_eq!(Value::canonical(body), None, "{name}");
        let answer = call(&host.app, "POST", &records, body.clone()).await;
        assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{name}");
        assert!(answer.body.is_empty(), "{name}");
    }
    // A repeated key inside the record's own bytes: the verifier's parser
    // would refuse it, and the parse stage says so from the bytes alone.
    let mut inner = next.clone();
    inner.record = cbor_map(&[("v", vec![0x02]), ("v", vec![0x02])]);
    let answer = call(&host.app, "POST", &records, post_body(&inner, None)).await;
    assert_eq!((answer.status, answer.outcome()), (StatusCode::UNPROCESSABLE_ENTITY, "rejected:malformed".into()));

    // PUT: the bundle's own map, and a signed record inside it.
    let chain: Vec<Vec<u8>> = id.chain.iter().map(signed_by_hand).collect();
    let bundle_with = |head_twice: bool, chain: Vec<Vec<u8>>| {
        let mut entries = vec![("xid", cbor_bytes(&id.xid)), ("head", cbor_bytes(&id.head()))];
        if head_twice {
            entries.push(("head", cbor_bytes(&id.head())));
        }
        entries.extend([
            ("chain", cbor_array(&chain)),
            ("other", cbor_array(&[])),
            ("format", cbor_text("identikey-native-history/1")),
            ("document", cbor_bytes(&id.doc)),
        ]);
        cbor_map(&entries)
    };
    assert_eq!(bundle_with(false, chain.clone()), id.bundle().to_bytes(), "the hand encoder is right");
    let fresh = Ident::new(1, &[BASE_A, BASE_B]);
    let _ = fresh;
    let twice = call(&host.app, "PUT", &id.path(), bundle_with(true, chain.clone())).await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST);
    let mut nested = chain.clone();
    nested[1] = cbor_map(&[
        ("sigs", cbor_array(&[sig_map.clone()])),
        ("record", cbor_bytes(&id.chain[1].record)),
        ("record", cbor_bytes(&id.chain[1].record)),
    ]);
    let twice = call(&host.app, "PUT", &id.path(), bundle_with(false, nested)).await;
    assert_eq!(twice.status, StatusCode::BAD_REQUEST);

    assert_eq!(host.svc.ingest_calls(), calls, "no body above reached the store");
    assert_eq!(get(&host.app, &id).await.body, before);

    // Issuer-sync: `not-synced`, and the proof was never asked.
    let asked = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&asked);
    let proof: TicketProof = Arc::new(move |_request: ProofRequest| {
        counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async move { None })
    });
    let prov = host_with(&pool, None, loose(), Some(proof)).await;
    let sync_chain = cbor_array(&chain);
    let bodies: Vec<(&str, Vec<u8>)> = vec![
        (
            "tkt twice, equal",
            cbor_map(&[
                ("sig", cbor_bytes(&[1; 64])),
                ("tkt", cbor_bytes(&[2; 16])),
                ("tkt", cbor_bytes(&[2; 16])),
                ("chain", sync_chain.clone()),
                ("transcript", cbor_bytes(&[3; 40])),
            ]),
        ),
        (
            "tkt twice, different",
            cbor_map(&[
                ("sig", cbor_bytes(&[1; 64])),
                ("tkt", cbor_bytes(&[2; 16])),
                ("tkt", cbor_bytes(&[4; 16])),
                ("chain", sync_chain.clone()),
                ("transcript", cbor_bytes(&[3; 40])),
            ]),
        ),
        (
            "a signed record with record twice",
            cbor_map(&[
                ("sig", cbor_bytes(&[1; 64])),
                ("tkt", cbor_bytes(&[2; 16])),
                (
                    "chain",
                    cbor_array(&[cbor_map(&[
                        ("sigs", cbor_array(&[sig_map.clone()])),
                        ("record", cbor_bytes(&id.chain[0].record)),
                        ("record", cbor_bytes(&id.chain[0].record)),
                    ])]),
                ),
                ("transcript", cbor_bytes(&[3; 40])),
            ]),
        ),
    ];
    let reference = Value::Map(vec![("outcome".into(), Value::Text("not-synced".into()))]).to_bytes();
    for (name, body) in bodies {
        let req = Request::builder()
            .method("POST")
            .uri("/native-history/v1/issuer-sync")
            .header("authorization", format!("Bearer {}", URL_SAFE_NO_PAD.encode([5u8; 32])))
            .body(Body::from(body))
            .unwrap();
        let answer = send(&prov.app, req, [10, 0, 0, 1]).await;
        assert_eq!((answer.status, &answer.body), (StatusCode::CONFLICT, &reference), "{name}");
    }
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 0, "the proof was never asked");
    assert_eq!(prov.svc.ingest_calls(), 0);
    // The same body without the repeat does reach the proof.
    let good = cbor_map(&[
        ("sig", cbor_bytes(&[1; 64])),
        ("tkt", cbor_bytes(&[2; 16])),
        ("chain", sync_chain),
        ("transcript", cbor_bytes(&[3; 40])),
    ]);
    assert_eq!(good, sync_body(&[2; 16], &[3; 40], &[1; 64], &id.chain));
    let req = Request::builder()
        .method("POST")
        .uri("/native-history/v1/issuer-sync")
        .header("authorization", format!("Bearer {}", URL_SAFE_NO_PAD.encode([5u8; 32])))
        .body(Body::from(good))
        .unwrap();
    assert_eq!(send(&prov.app, req, [10, 0, 0, 1]).await.body, reference);
    assert_eq!(asked.load(std::sync::atomic::Ordering::SeqCst), 1);
}

/// B5. A sync that fails in the store on its second missing record stores
/// nothing, and its answer is the one `not-synced`: the same status and
/// body as every other failure, never 500.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_sync_that_fails_in_the_store_writes_nothing_and_says_not_synced(pool: PgPool) {
    let world = provider(&pool).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(3);
    let reference = Value::Map(vec![("outcome".into(), Value::Text("not-synced".into()))]).to_bytes();
    let all_rows = || async {
        let records: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM native_authority_records")
            .fetch_one(&pool)
            .await
            .unwrap();
        let heads: Vec<String> = sqlx::query_scalar("SELECT row_to_json(h)::text FROM native_authority_heads h ORDER BY xid")
            .fetch_all(&pool)
            .await
            .unwrap();
        let enrolled: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM authority_enrollments")
            .fetch_one(&pool)
            .await
            .unwrap();
        (records, heads, enrolled)
    };
    sqlx::raw_sql(
        "CREATE FUNCTION test_fail_at(n bigint) RETURNS void LANGUAGE sql AS 'SELECT 1';
         CREATE TABLE test_fail (seq bigint);
         CREATE FUNCTION test_fail_insert() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN
             IF EXISTS (SELECT 1 FROM test_fail WHERE seq = NEW.seq) THEN
                 RAISE EXCEPTION 'injected';
             END IF;
             RETURN NEW;
         END; $$;
         CREATE TRIGGER test_fail_insert BEFORE INSERT ON native_authority_records
             FOR EACH ROW EXECUTE FUNCTION test_fail_insert();",
    )
    .execute(&pool)
    .await
    .unwrap();

    // The provider holds nothing. The second of four missing records fails.
    sqlx::query("INSERT INTO test_fail VALUES (2)").execute(&pool).await.unwrap();
    let before = all_rows().await;
    assert_eq!(before.0, 0);
    let session = attached(&world, id.xid, id.head(), &id.device).await;
    let approvals = approval_rows(&world.pool).await;
    let failed = sync(&world, &session, &id.chain).await;
    assert_eq!((failed.status, &failed.body), (StatusCode::CONFLICT, &reference), "never 500");
    assert_eq!(all_rows().await, before, "not the first record, not a head, not the enrollment");
    assert_eq!(approval_rows(&world.pool).await, approvals);

    // The provider holds a prefix of two. The second of the two missing
    // records (sequence 4) fails: the provider stays at 2, not at 3.
    sqlx::query("DELETE FROM test_fail").execute(&pool).await.unwrap();
    for rec in &id.chain[..2] {
        ingest(&pool, rec).await;
    }
    sqlx::query("INSERT INTO test_fail VALUES (4)").execute(&pool).await.unwrap();
    let before = all_rows().await;
    let session = attached(&world, id.xid, id.head(), &id.device).await;
    let failed = sync(&world, &session, &id.chain).await;
    assert_eq!((failed.status, &failed.body), (StatusCode::CONFLICT, &reference));
    assert_eq!(all_rows().await, before, "no intermediate head");
    let store = NativeAuthority::new(pool.clone());
    assert_eq!(store.status(&id.xid).await.unwrap().unwrap().head_seq, 2);
    // The approval for the head the wallet signed is still stale: the
    // provider did not move.
    let (status, answer) = approve(&world, &session).await;
    assert_eq!((status, answer["error"].as_str()), (StatusCode::CONFLICT, Some("stale-state")), "{answer}");

    // The head lock held by another writer: the same answer, nothing stored.
    sqlx::query("DELETE FROM test_fail").execute(&pool).await.unwrap();
    let mut held = pool.begin().await.unwrap();
    sqlx::query("SELECT 1 FROM native_authority_heads WHERE xid = $1 FOR UPDATE")
        .bind(id.xid.as_slice())
        .execute(&mut *held)
        .await
        .unwrap();
    let session = attached(&world, id.xid, id.head(), &id.device).await;
    let busy = sync(&world, &session, &id.chain).await;
    assert_eq!((busy.status, &busy.body), (StatusCode::CONFLICT, &reference));
    held.rollback().await.unwrap();
    assert_eq!(all_rows().await, before);

    // With the faults gone, a new ticket brings the provider to the head.
    let session = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync(&world, &session, &id.chain).await.outcome(), "synced");
    assert_eq!(store.status(&id.xid).await.unwrap().unwrap().head_digest, Some(id.head()));
    let (status, answer) = approve(&world, &session).await;
    assert_eq!((status, answer["state"].as_str()), (StatusCode::OK, Some("approved")), "{answer}");
}

fn windowed(alg: &str, key: &[u8], privileges: &[&str], not_before: Option<u64>, not_after: Option<u64>) -> Value {
    let Value::Map(mut map) = op(alg, key, privileges) else {
        unreachable!()
    };
    if let Some(t) = not_before {
        map.push(("not_before".into(), Value::Uint(t)));
    }
    if let Some(t) = not_after {
        map.push(("not_after".into(), Value::Uint(t)));
    }
    Value::Map(map)
}

/// B8. The rules of design 4.6 the first tests did not reach, each with a
/// live ticket and the real proof, and each with the store unchanged:
/// an expired request, a ticket that was never attached, a request that
/// is already finished, the key's window at both edges, a key without
/// `auth`, and a pin.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn the_remaining_sync_rules_each_leave_the_store_alone(pool: PgPool) {
    let world = provider(&pool).await;
    let store = NativeAuthority::new(pool.clone());
    let reference = Value::Map(vec![("outcome".into(), Value::Text("not-synced".into()))]).to_bytes();
    let refused = |name: &'static str, answer: Answer| {
        assert_eq!((answer.status, &answer.body), (StatusCode::CONFLICT, &reference), "{name}");
    };
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);

    // Step 2: the provider's clock is past the request's `exp`.
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    world.svc.set_now(s.transcript.expires_at + 1);
    refused("expired", sync(&world, &s, &id.chain).await);
    // At `exp` itself the request is still good.
    world.svc.set_now(s.transcript.expires_at);
    assert_eq!(sync(&world, &s, &id.chain).await.outcome(), "synced");
    world.svc.set_now(0);
    assert_eq!(record_rows(&pool, &id.xid).await, 2);

    // Step 2: a ticket that was minted and never attached.
    let two = {
        let mut two = Ident::new(2, &[BASE_A, BASE_B]);
        two.extend(1);
        two
    };
    let body = serde_json::json!({ "xid": Xid::from_bytes(two.xid).to_string(), "mode": "local" });
    let (status, minted, _) = json(
        &world.app,
        json_post("/native-approval/tickets", body.clone())
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{minted}");
    let tkt = minted["tkt"].as_str().unwrap().to_string();
    let secret = minted["app_secret"].as_str().unwrap().to_string();
    let live = attached(&world, two.xid, two.head(), &two.device).await;
    let mut transcript = live.transcript.clone();
    transcript.ticket_id = URL_SAFE_NO_PAD.decode(&tkt).unwrap().try_into().unwrap();
    let sig = sign_approval(&SoftwareSigner::from_ed25519_seed(two.device), &transcript)
        .unwrap()
        .bytes()
        .to_vec();
    let unattached = Session {
        tkt,
        secret,
        req: String::new(),
        cookie: String::new(),
        transcript,
        sig,
    };
    refused("never attached", sync(&world, &unattached, &two.chain).await);
    assert_eq!(record_rows(&pool, &two.xid).await, 0);
    assert_eq!(world.svc.ingest_calls(), 1, "only the first identity's sync reached the store");

    // Step 2: a request that is already finished. The provider holds the
    // chain, the approval passes and the browser completes; then a sync.
    let mut three = Ident::new(3, &[BASE_A, BASE_B]);
    three.extend(1);
    for rec in &three.chain {
        ingest(&pool, rec).await;
    }
    let s = attached(&world, three.xid, three.head(), &three.device).await;
    let (status, answer) = approve(&world, &s).await;
    assert_eq!((status, answer["state"].as_str()), (StatusCode::OK, Some("approved")), "{answer}");
    let more = three.next(&three.doc);
    let mut longer = three.chain.clone();
    longer.push(more);
    refused("approved, not attached any more", sync(&world, &s, &three.chain).await);
    let body = serde_json::json!({ "req": s.req });
    let (status, _, _) = json(
        &world.app,
        json_post("/native-approval/complete", body.clone())
            .header("cookie", &s.cookie)
            .body(Body::from(body.to_string()))
            .unwrap(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    refused("finished", sync(&world, &s, &three.chain).await);
    assert_eq!(record_rows(&pool, &three.xid).await, 2);

    // Step 5: the key's window. `not_before` ≤ now < `not_after`. The
    // provider's clock is set to one second, a few seconds from now and so
    // inside every ticket's life, and each window is built around it.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 5;
    let cases: Vec<(&'static str, Option<u64>, Option<u64>, bool)> = vec![
        ("opens now", Some(now), None, true),
        ("opens in one second", Some(now + 1), None, false),
        ("closes in one second", None, Some(now + 1), true),
        ("closes now", None, Some(now), false),
        ("closed", Some(now - 10), Some(now - 1), false),
        ("open", Some(now - 10), Some(now + 10), true),
    ];
    for (n, (name, nb, na, good)) in cases.into_iter().enumerate() {
        let mut who = Ident::new(20 + n as u8, &[BASE_A, BASE_B]);
        let ops = vec![windowed("ed25519", &public(&who.device), &["auth"], nb, na)];
        who.chain.push(record(&who.control, 2, Some(who.head()), ops, Some(&who.doc)));
        let s = attached(&world, who.xid, who.head(), &who.device).await;
        world.svc.set_now(now);
        let answer = sync(&world, &s, &who.chain).await;
        world.svc.set_now(0);
        if good {
            assert_eq!(answer.outcome(), "synced", "{name}");
        } else {
            refused(name, answer);
            assert_eq!(record_rows(&pool, &who.xid).await, 0, "{name}");
        }
    }

    // Step 5: the key is listed and has no `auth`; the key is listed under
    // another `alg`.
    for (n, (name, alg, privs)) in [
        ("no auth privilege", "ed25519", vec!["sign"]),
        ("another alg, the same bytes", "x-ed25519", vec!["auth"]),
    ]
    .into_iter()
    .enumerate()
    {
        let mut who = Ident::new(40 + n as u8, &[BASE_A, BASE_B]);
        let ops = vec![op(alg, &public(&who.device), &privs)];
        who.chain.push(record(&who.control, 2, Some(who.head()), ops, Some(&who.doc)));
        let s = attached(&world, who.xid, who.head(), &who.device).await;
        refused(name, sync(&world, &s, &who.chain).await);
        assert_eq!(record_rows(&pool, &who.xid).await, 0, "{name}");
    }

    // Step 7: a pin. An operator pins an identity before any record is
    // stored. A sent chain that does not satisfy the pin is refused before
    // the store is written. One that does satisfy it is refused by the
    // store, which takes a pinned identity only through its pinned run:
    // this route has no path to that, and stores nothing.
    for (n, satisfied) in [(50u8, false), (51u8, true)] {
        let mut pinned = Ident::new(n, &[BASE_A, BASE_B]);
        pinned.extend(2);
        let digest = if satisfied { pinned.chain[1].digest() } else { [0x77; 32] };
        let pin = store.install_pin(&pinned.xid, 2, &digest).await.unwrap();
        assert!(matches!(pin.outcome, identikey_keys::native_authority::Outcome::Accepted), "{:?}", pin.outcome);
        let calls = world.svc.ingest_calls();
        let s = attached(&world, pinned.xid, pinned.head(), &pinned.device).await;
        refused("a pinned identity", sync(&world, &s, &pinned.chain).await);
        assert_eq!(record_rows(&pool, &pinned.xid).await, 0);
        assert_eq!(world.svc.ingest_calls() > calls, satisfied, "an unsatisfied pin never reaches the store");
    }
}

/// The optional remark on seeds: the spacing between two writes for one
/// XID holds for a seed as for a POST, in both orders. It is not applied
/// inside one seed, and a seed that has nothing to store is not paced.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn seeds_and_posts_share_one_pace(pool: PgPool) {
    let limits = Limits { spacing_min: Duration::from_secs(60), ..loose() };
    let host = host_with(&pool, Some(BASE_A), limits, None).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(2);
    // Three records in one seed: no spacing between them.
    assert_eq!(put(&host.app, &id).await.outcome(), "seeded");
    // A POST right after the seed waits.
    let next = id.next(&id.doc);
    let paced = post(&host.app, &id, &next, None).await;
    assert_eq!((paced.status, paced.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy".into()));
    let wait: u64 = paced.headers["retry-after"].to_str().unwrap().parse().unwrap();
    assert!((1..=60).contains(&wait), "{wait}");
    // A longer seed right after waits too, and stores nothing.
    let mut longer = id.bundle();
    longer.head = next.digest();
    longer.chain.push(next.clone());
    let calls = host.svc.ingest_calls();
    let paced = call(&host.app, "PUT", &id.path(), longer.to_bytes()).await;
    assert_eq!((paced.status, paced.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy".into()));
    assert!(paced.headers.contains_key("retry-after"));
    assert_eq!(host.svc.ingest_calls(), calls);
    // The same seed again has nothing to store and is answered at once.
    let again = put(&host.app, &id).await;
    assert_eq!((again.outcome(), again.text("document")), ("seeded".into(), "held".into()));
    // A duplicate POST is not paced either.
    assert_eq!(post(&host.app, &id, &id.chain[0], None).await.outcome(), "duplicate");

    // The other order: a POST, then a seed.
    let open = host_with(&pool, Some(BASE_A), loose(), None).await;
    let mut two = Ident::new(2, &[BASE_A, BASE_B]);
    assert_eq!(put(&open.app, &two).await.outcome(), "seeded");
    let slow = host_with(&pool, Some(BASE_A), Limits { spacing_min: Duration::from_secs(60), ..loose() }, None).await;
    let second = two.next(&two.doc);
    assert_eq!(post(&slow.app, &two, &second, None).await.outcome(), "accepted");
    two.chain.push(second);
    two.extend(1);
    let paced = put(&slow.app, &two).await;
    assert_eq!((paced.status, paced.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy".into()));
    assert_eq!(bundle_of(&get(&slow.app, &two).await).chain.len(), 2);
}

/// B8. Bytes and statuses worked out by hand from the standard, compared
/// with what the host sends. These do not come from the host's encoder.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn answers_match_bytes_written_by_hand(pool: PgPool) {
    fn outcome(word: &str) -> Vec<u8> {
        // a1                      map of one pair
        //   67 6f7574636f6d65     "outcome"
        //   6x/78 nn ...          the word
        let mut out = vec![0xa1, 0x67];
        out.extend_from_slice(b"outcome");
        assert!(word.len() < 256);
        if word.len() < 24 {
            out.push(0x60 | word.len() as u8);
        } else {
            out.extend_from_slice(&[0x78, word.len() as u8]);
        }
        out.extend_from_slice(word.as_bytes());
        out
    }
    assert_eq!(outcome("synced"), [&[0xa1, 0x67][..], b"outcome", &[0x66], b"synced"].concat());

    let host = host(&pool, Some(BASE_A)).await;
    // Service description: keys in the order of their encoded bytes,
    // "base" (0x64...) before "service" (0x67...).
    let description = [
        &[0xa2][..],
        &[0x64],
        b"base",
        &[0x78, 34],
        b"https://host-a.native-history.test",
        &[0x67],
        b"service",
        &[0x78, 35],
        b"identikey-native-history-service-v1",
    ]
    .concat();
    let got = call(&host.app, "GET", "/native-history/v1", Vec::new()).await;
    assert_eq!((got.status, &got.body), (StatusCode::OK, &description));
    assert_eq!(got.headers["content-type"], "application/cbor");
    assert_eq!(got.headers["cache-control"], "no-store");
    // With no base the key is absent.
    let none = super::native_history_tests::host(&pool, None).await;
    let bare = [&[0xa1, 0x67][..], b"service", &[0x78, 35], b"identikey-native-history-service-v1"].concat();
    assert_eq!(call(&none.app, "GET", "/native-history/v1", Vec::new()).await.body, bare);

    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    // Not served: GET is 404 with nothing; POST is 409 with the fixed body.
    let miss = get(&host.app, &id).await;
    assert_eq!(miss.status, StatusCode::NOT_FOUND);
    assert!(miss.body.is_empty());
    for forbidden in ["etag", "last-modified", "access-control-allow-origin"] {
        assert!(!miss.headers.contains_key(forbidden), "{forbidden}");
    }
    let miss = post(&host.app, &id, &id.chain[0], None).await;
    assert_eq!((miss.status, miss.body), (StatusCode::CONFLICT, outcome("refused:not-linked")));
    // A seed whose document does not name the host.
    let elsewhere = Ident::new(2, &[BASE_B, BASE_C]);
    let refused = put(&host.app, &elsewhere).await;
    assert_eq!((refused.status, refused.body), (StatusCode::CONFLICT, outcome("refused:not-declared")));

    // Seeded: { "have": { "seq": 2, "digest": h }, "outcome": "seeded",
    // "document": "stored" }, keys ordered "have" (0x64), "outcome"
    // (0x67), "document" (0x68); inside `have`, "seq" (0x63) then
    // "digest" (0x66).
    let have = |seq: u8, digest: [u8; 32]| {
        [&[0x64][..], b"have", &[0xa2, 0x63], b"seq", &[seq], &[0x66], b"digest", &[0x58, 0x20], &digest].concat()
    };
    let result = |seq: u8, digest: [u8; 32], word: &str, document: Option<&str>| {
        let mut out = vec![if document.is_some() { 0xa3 } else { 0xa2 }];
        out.extend_from_slice(&have(seq, digest));
        out.extend_from_slice(&outcome(word)[1..]);
        if let Some(doc) = document {
            out.push(0x68);
            out.extend_from_slice(b"document");
            out.push(0x60 | doc.len() as u8);
            out.extend_from_slice(doc.as_bytes());
        }
        out
    };
    let seeded = put(&host.app, &id).await;
    assert_eq!((seeded.status, seeded.body), (StatusCode::OK, result(2, id.head(), "seeded", Some("stored"))));
    let again = put(&host.app, &id).await;
    assert_eq!(again.body, result(2, id.head(), "seeded", Some("held")));
    // A served bundle: the headers the standard names, and none it forbids.
    let served = get(&host.app, &id).await;
    assert_eq!(served.status, StatusCode::OK);
    assert_eq!(served.headers["content-type"], "application/cbor");
    assert_eq!(served.headers["cache-control"], "no-store");
    for forbidden in ["etag", "last-modified", "access-control-allow-origin", "vary"] {
        assert!(!served.headers.contains_key(forbidden), "{forbidden}");
    }
    // The bundle's first bytes: a6 (six pairs), then "xid" (0x63), the
    // shortest key, with its 32 bytes.
    assert_eq!(&served.body[..7], [&[0xa6, 0x63][..], b"xid", &[0x58, 0x20]].concat().as_slice());
    assert_eq!(&served.body[7..39], &id.xid);

    // Publish answers.
    let next = id.next(&id.doc);
    let accepted = post(&host.app, &id, &next, None).await;
    assert_eq!((accepted.status, accepted.body), (StatusCode::OK, result(3, next.digest(), "accepted", None)));
    let duplicate = post(&host.app, &id, &next, Some(&id.doc)).await;
    assert_eq!(duplicate.body, result(3, next.digest(), "duplicate", Some("held")));
    let rival = post(&host.app, &id, &id.rival(3, 1), None).await;
    assert_eq!((rival.status, rival.body), (StatusCode::OK, result(3, next.digest(), "conflict", None)));
    let frozen = post(&host.app, &id, &handoff(&id.control, 4, next.digest()), None).await;
    assert_eq!((frozen.status, frozen.body), (StatusCode::UNPROCESSABLE_ENTITY, outcome("rejected:frozen")));
    let mut short = id.rival(3, 2);
    short.sigs[0].sig.pop();
    let malformed = post(&host.app, &id, &short, None).await;
    assert_eq!((malformed.status, malformed.body), (StatusCode::UNPROCESSABLE_ENTITY, outcome("rejected:malformed")));
    let far = record(&id.control, 9, Some([7; 32]), id.ops(), None);
    let unlinked = post(&host.app, &id, &far, None).await;
    assert_eq!((unlinked.status, unlinked.body), (StatusCode::CONFLICT, outcome("refused:not-linked")));
    // Not canonical: the same good body with its length written the long
    // way (0xb9 0x00 0x01 for a map of one pair).
    let mut long_form = vec![0xb9, 0x00, 0x01];
    long_form.extend_from_slice(&post_body(&next, None)[1..]);
    let bad = call(&host.app, "POST", &format!("{}/records", id.path()), long_form).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);
    assert!(bad.body.is_empty());
    // A path XID that is not the record's.
    let other = Ident::new(3, &[BASE_A, BASE_B]);
    let wrong = call(&host.app, "POST", &format!("{}/records", other.path()), post_body(&next, None)).await;
    assert_eq!(wrong.status, StatusCode::BAD_REQUEST);

    // Issuer-sync: the two bodies.
    assert_eq!(outcome("not-synced"), [&[0xa1, 0x67][..], b"outcome", &[0x6a], b"not-synced"].concat());
    let world = provider(&pool).await;
    let mut who = Ident::new(4, &[BASE_A, BASE_B]);
    who.extend(1);
    let s = attached(&world, who.xid, who.head(), &who.device).await;
    let short_chain = sync(&world, &s, &who.chain[..1]).await;
    assert_eq!((short_chain.status, short_chain.body), (StatusCode::CONFLICT, outcome("not-synced")));
    let s = attached(&world, who.xid, who.head(), &who.device).await;
    let done = sync(&world, &s, &who.chain).await;
    assert_eq!((done.status, done.body), (StatusCode::OK, outcome("synced")));
}

// ---------------------------------------------------------------------
// Recheck 2026-12-10, C1 to C6
// ---------------------------------------------------------------------

fn not_synced_bytes() -> Vec<u8> {
    Value::Map(vec![("outcome".into(), Value::Text("not-synced".into()))]).to_bytes()
}

async fn sync_from(world: &Provided, peer: u8, s: &Session, secret: &str, sig: &[u8], chain: &[Signed]) -> Answer {
    let tkt: [u8; 16] = URL_SAFE_NO_PAD.decode(&s.tkt).unwrap().try_into().unwrap();
    let req = Request::builder()
        .method("POST")
        .uri("/native-history/v1/issuer-sync")
        .header("authorization", format!("Bearer {secret}"))
        .body(Body::from(sync_body(&tkt, &s.transcript.to_bytes(), sig, chain)))
        .unwrap();
    send(&world.app, req, [10, 0, 1, peer]).await
}

/// C2. Every limit has a finite range. A value outside it, a number no
/// machine word holds, and a combination that would empty a bound each
/// stop the boot. The settings stay the operator's.
#[test]
fn limits_have_finite_ranges_and_safe_combinations() {
    let spec = |pairs: &[(&str, u64)]| pairs.iter().map(|(n, v)| format!("{n}={v}")).collect::<Vec<_>>().join(",");
    // Every lowest value together, and every highest value together
    // (with the seed body left at its default: the highest seed body
    // times the highest writes in flight is over the memory bound, which
    // is checked below).
    let lows: Vec<(&str, u64)> = LIMIT_RANGES.iter().map(|(n, low, _)| (*n, *low)).collect();
    let low = Limits::from_spec(Some(&spec(&lows))).expect("all lowest values");
    assert_eq!((low.post_body, low.seed_records, low.evidence_held, low.native_xids), (1_024, 1, 0, 0));
    let highs: Vec<(&str, u64)> = LIMIT_RANGES
        .iter()
        .filter(|(n, _, _)| *n != "seed_body")
        .map(|(n, _, high)| (*n, *high))
        .collect();
    let high = Limits::from_spec(Some(&spec(&highs))).expect("all highest values");
    assert_eq!(high.cache_bytes, 16_384 * 1024 * 1024, "no saturation");
    assert_eq!((high.writes_in_flight, high.trial_workers, high.seed_records), (256, 64, 16_384));
    Limits::from_spec(Some("seed_body=268435456")).expect("the highest seed body with the default in flight");

    for (name, low, high) in LIMIT_RANGES {
        // Past either end, whatever else is set.
        if *low > 0 {
            assert!(Limits::from_spec(Some(&format!("{name}={}", low - 1))).is_err(), "{name} under");
            assert!(Limits::from_spec(Some(&format!("{name}=0"))).is_err(), "{name} zero");
        }
        assert!(Limits::from_spec(Some(&format!("{name}={}", high + 1))).is_err(), "{name} over");
        // Numbers at and past what a machine word holds, and forms a
        // lenient parser would repair.
        for wrong in [
            "18446744073709551615",
            "18446744073709551616",
            "99999999999999999999999999999999999999",
            "4294967296",
            "-1",
            "+1",
            "1.0",
            " 1",
            "1 ",
            "0x10",
            "1e3",
            "",
        ] {
            assert!(Limits::from_spec(Some(&format!("{name}={wrong}"))).is_err(), "{name}={wrong:?}");
        }
        assert!(Limits::from_spec(Some(&format!("{name}={high},{name}={high}"))).is_err(), "{name} twice");
    }

    // Zero is taken only where it closes the host to that work.
    let closed = Limits::from_spec(Some("evidence_held=0,native_xids=0,cache_states=0,cache_mib=0,spacing_factor=0")).unwrap();
    assert_eq!((closed.evidence_held, closed.native_xids, closed.cache_states, closed.cache_bytes), (0, 0, 0, 0));

    // Pacing cannot be set to nothing, alone or together.
    for wrong in [
        "spacing_min_ms=0",
        "spacing_min_ms=0,spacing_factor=0",
        "spacing_factor=0,spacing_min_ms=0",
        "spacing_min_ms=9",
        "spacing_min_ms=0,spacing_factor=1000",
    ] {
        assert!(Limits::from_spec(Some(wrong)).is_err(), "{wrong}");
    }
    // With the factor at 0 the minimum still spaces every write, and with
    // both at their highest nothing overflows: the wait stops at an hour.
    assert_eq!(closed.spacing_after(Duration::from_secs(5)), closed.spacing_min);
    assert!(closed.spacing_min >= Duration::from_millis(10));
    assert_eq!(high.spacing_after(Duration::MAX), MAX_SPACING);
    assert_eq!(high.spacing_after(Duration::from_secs(u64::MAX / 2)), MAX_SPACING);
    assert_eq!(high.spacing_after(Duration::ZERO), MAX_SPACING, "the highest minimum is the hour");
    let usual = Limits::default();
    assert_eq!(usual.spacing_after(Duration::from_millis(100)), Duration::from_secs(2));
    assert_eq!(usual.spacing_after(Duration::from_millis(1)), Duration::from_millis(250));
    assert_eq!(usual.spacing_after(Duration::from_secs(600)), MAX_SPACING);

    // Combinations, each of values that are in range one at a time.
    for wrong in [
        // More request bytes in memory than the bound.
        "writes_in_flight=256,seed_body=268435456",
        "writes_in_flight=33,seed_body=268435456",
        // A seed body under the POST body.
        "seed_body=1024",
        "post_body=1048576,seed_body=1048575",
        // A burst over its rate.
        "writes_per_minute=5",
        "writes_burst=31",
        "seeds_per_hour=1",
        "seeds_burst=7",
        "evidence_per_hour=3",
        "evidence_burst=13",
        "new_xids_per_hour=19",
        "new_xids_burst=121",
        // One identity's evidence rate over the whole host's.
        "evidence_per_hour=601",
        "evidence_host_per_hour=11",
    ] {
        assert!(Limits::from_spec(Some(wrong)).is_err(), "{wrong}");
    }
    assert!(Limits::from_spec(Some("writes_in_flight=32,seed_body=268435456")).is_ok());
    assert!(Limits::from_spec(Some("writes_per_minute=5,writes_burst=5")).is_ok());
    // The same rules on a value built in code.
    assert!(Limits::default().check().is_ok());
    assert!(Limits { spacing_min: Duration::ZERO, spacing_factor: 0, ..Limits::default() }.check().is_err());
    assert!(Limits { writes_in_flight: usize::MAX, ..Limits::default() }.check().is_err(), "the product overflows");
}

/// C2. The highest worker counts start a host; a count no semaphore can
/// hold is an error at boot and not a panic.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn the_highest_limits_boot_and_an_impossible_count_is_an_error(pool: PgPool) {
    let highs = LIMIT_RANGES
        .iter()
        .filter(|(n, _, _)| *n != "seed_body")
        .map(|(n, _, high)| format!("{n}={high}"))
        .collect::<Vec<_>>()
        .join(",");
    let limits = Limits::from_spec(Some(&highs)).unwrap();
    let config = Config::from_values(Some(BASE_A), None).unwrap();
    assert!(NativeHistory::boot(pool.clone(), config.clone(), limits, None).await.is_ok());
    for limits in [
        Limits { trial_workers: usize::MAX, ..Limits::default() },
        Limits { writes_in_flight: usize::MAX, ..Limits::default() },
    ] {
        assert!(NativeHistory::boot(pool.clone(), config.clone(), limits, None).await.is_err());
    }
}

/// C3. What is decided from the request alone has a transport answer and
/// spends nothing. From the ticket proof on there is one failure answer,
/// with one status, one body and the same headers: also when no worker is
/// free and when the chain is over the record cap, both after the ticket's
/// one sync is spent.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn sync_has_transport_answers_before_the_ticket_and_one_answer_after(pool: PgPool) {
    let hour = Duration::from_secs(3_600);
    let limits = Limits {
        seed_body: 8_192,
        seeds: (1.0, 1.0, hour),
        queue_wait: Duration::from_millis(300),
        ..loose()
    };
    let world = provider_with(&pool, limits).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(1);
    let s = attached(&world, id.xid, id.head(), &id.device).await;

    // The reference: a failure every caller can produce (a wrong secret).
    let reference = sync_from(&world, 1, &s, "AAAA", &s.sig, &id.chain).await;
    assert_eq!((reference.status, &reference.body), (StatusCode::CONFLICT, &not_synced_bytes()));
    assert!(!reference.headers.contains_key("retry-after"));

    // Step 1, the source's rate: 429 with the wait. Source 1 used its one.
    let rated = sync_from(&world, 1, &s, &s.secret, &s.sig, &id.chain).await;
    assert_eq!((rated.status, rated.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:rate".into()));
    assert!(rated.headers["retry-after"].to_str().unwrap().parse::<u64>().unwrap() >= 1);
    // Step 1, the body cap: 413 with an empty body, from the length alone.
    let big = Request::builder()
        .method("POST")
        .uri("/native-history/v1/issuer-sync")
        .header("authorization", format!("Bearer {}", s.secret))
        .body(Body::from(vec![0u8; 8_193]))
        .unwrap();
    let big = send(&world.app, big, [10, 0, 1, 2]).await;
    assert_eq!(big.status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(big.body.is_empty() && !big.headers.contains_key("retry-after"));
    // Step 1, the host's requests in flight: 503 with the wait.
    let in_flight = world.svc.occupy("writes");
    let busy = sync_from(&world, 3, &s, &s.secret, &s.sig, &id.chain).await;
    assert_eq!((busy.status, busy.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    assert!(busy.headers.contains_key("retry-after"));
    drop(in_flight);
    // None of the three looked at the ticket: its one sync is still there.
    let (proofs, verified) = world.svc.work();
    assert_eq!((proofs, verified), (1, 0), "only the reference request reached the proof");
    assert_eq!(record_rows(&pool, &id.xid).await, 0);
    let done = sync_from(&world, 4, &s, &s.secret, &s.sig, &id.chain).await;
    assert_eq!((done.status, done.outcome()), (StatusCode::OK, "synced".into()));

    // After the proof: no worker in time. The one answer, and the ticket
    // is spent.
    id.extend(1);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    let worker = world.svc.occupy("seed");
    assert_eq!(worker.len(), 1);
    let started = std::time::Instant::now();
    let starved = sync_from(&world, 5, &s, &s.secret, &s.sig, &id.chain).await;
    assert!(started.elapsed() >= Duration::from_millis(280), "it waited for a worker");
    assert_eq!(starved.shape(), reference.shape());
    drop(worker);
    let again = sync_from(&world, 6, &s, &s.secret, &s.sig, &id.chain).await;
    assert_eq!(again.shape(), reference.shape(), "the ticket's one sync was spent");
    assert_eq!(record_rows(&pool, &id.xid).await, 2);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync_from(&world, 7, &s, &s.secret, &s.sig, &id.chain).await.outcome(), "synced");

    // After the proof: a chain over the record cap. An unproved request
    // with the same chain spends nothing.
    id.extend(1);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    world.svc.cap_sync_records(3);
    let unproved = sync_from(&world, 8, &s, "AAAA", &s.sig, &id.chain).await;
    assert_eq!(unproved.shape(), reference.shape());
    let (_, before) = world.svc.work();
    let over = sync_from(&world, 9, &s, &s.secret, &s.sig, &id.chain).await;
    assert_eq!(over.shape(), reference.shape(), "over the cap is the one answer, not 413");
    assert_eq!(world.svc.work().1, before, "refused at step 5, before any signature of the chain");
    // The cap is lifted and the same request sent again: the ticket was
    // spent by the proved over-count request.
    world.svc.cap_sync_records(0);
    let reused = sync_from(&world, 10, &s, &s.secret, &s.sig, &id.chain).await;
    assert_eq!(reused.shape(), reference.shape());
    assert_eq!(record_rows(&pool, &id.xid).await, 3);
    // A new ticket for the same chain is taken.
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync_from(&world, 11, &s, &s.secret, &s.sig, &id.chain).await.outcome(), "synced");
    assert_eq!(record_rows(&pool, &id.xid).await, 4);

    // The other way round: an unproved over-count request leaves the
    // ticket usable.
    id.extend(1);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    world.svc.cap_sync_records(3);
    assert_eq!(sync_from(&world, 12, &s, "AAAA", &s.sig, &id.chain).await.shape(), reference.shape());
    world.svc.cap_sync_records(0);
    assert_eq!(sync_from(&world, 13, &s, &s.secret, &s.sig, &id.chain).await.outcome(), "synced");
}

/// The pin rule of design 4.6 step 7. An identity whose stored prefix is
/// active under a pin that the sent chain satisfies is extended like any
/// other. Only a pin the chain does not satisfy refuses.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_compatible_pin_on_an_active_prefix_is_synced(pool: PgPool) {
    let world = provider(&pool).await;
    let store = NativeAuthority::new(pool.clone());
    let mut id = Ident::new(60, &[BASE_A, BASE_B]);
    id.extend(1);
    // An operator pins record 2 and brings the pinned run in.
    let pin = store.install_pin(&id.xid, 2, &id.chain[1].digest()).await.unwrap();
    assert!(matches!(pin.outcome, identikey_keys::native_authority::Outcome::Accepted));
    let run: Vec<(&[u8], &[RawSig])> = id.chain.iter().map(|r| (r.record.as_slice(), r.sigs.as_slice())).collect();
    let brought = store
        .ingest_pinned_run(&id.xid, &run, true, None, &identikey_keys::native_authority::RunLimits::default())
        .await
        .unwrap();
    assert!(matches!(brought.outcome, identikey_keys::native_authority::Outcome::Accepted), "{:?}", brought.outcome);
    let head = store.status(&id.xid).await.unwrap().unwrap();
    assert_eq!((head.status.as_str(), head.head_seq, head.pin.map(|p| p.0)), ("active", 2, Some(2)));

    // The wallet is two records ahead. Its chain holds the pinned record.
    id.extend(2);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    let done = sync(&world, &s, &id.chain).await;
    assert_eq!((done.status, done.outcome()), (StatusCode::OK, "synced".into()));
    let head = store.status(&id.xid).await.unwrap().unwrap();
    assert_eq!((head.status.as_str(), head.head_seq, head.head_digest), ("active", 4, Some(id.head())));
    assert_eq!(head.pin.map(|p| p.0), Some(2), "the pin stays");
    let (status, answer) = approve(&world, &s).await;
    assert_eq!(status, StatusCode::OK, "{answer}");
}

/// C5. Nothing before step 7 reads the authority store. Every table the
/// store and this service own is locked against reading by another
/// connection. Requests that fail at steps 2 to 6 are answered all the
/// same; a request that reaches step 7 is not answered until the lock is
/// gone.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn nothing_before_step_seven_reads_the_authority_store(pool: PgPool) {
    let world = provider(&pool).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(3);
    // The provider holds a prefix, so there is something a read would find.
    for rec in &id.chain[..2] {
        ingest(&pool, rec).await;
    }
    let other = Ident::new(2, &[BASE_A, BASE_B]);
    let mut sessions = Vec::new();
    for _ in 0..7 {
        sessions.push(attached(&world, id.xid, id.head(), &id.device).await);
    }
    let reference = not_synced_bytes();

    let mut reader_lock = pool.begin().await.unwrap();
    sqlx::raw_sql(
        "LOCK TABLE authority_enrollments, native_authority_heads, native_authority_records,
                    native_authority_attempts, native_history_documents, native_history_served
         IN ACCESS EXCLUSIVE MODE",
    )
    .execute(&mut *reader_lock)
    .await
    .unwrap();

    let mut gap = id.chain.clone();
    gap.remove(1);
    let mut bad_sig_inside = id.chain.clone();
    bad_sig_inside[1].sigs[0].sig[0] ^= 1;
    let mut forged_proof = sessions[1].sig.clone();
    forged_proof[0] ^= 1;
    let cases: Vec<(&str, usize, String, Vec<u8>, Vec<Signed>)> = vec![
        ("step 2: a wrong secret", 0, "AAAA".into(), sessions[0].sig.clone(), id.chain.clone()),
        ("step 4: a signature that does not verify", 1, sessions[1].secret.clone(), forged_proof, id.chain.clone()),
        ("step 5: another identity's chain", 2, sessions[2].secret.clone(), sessions[2].sig.clone(), other.chain.clone()),
        ("step 4: the ticket used again", 2, sessions[2].secret.clone(), sessions[2].sig.clone(), id.chain.clone()),
        ("step 5: a gap", 3, sessions[3].secret.clone(), sessions[3].sig.clone(), gap),
        ("step 5: a head that is not the approved one", 4, sessions[4].secret.clone(), sessions[4].sig.clone(), id.chain[..3].to_vec()),
        ("step 6: a record whose signature fails", 5, sessions[5].secret.clone(), sessions[5].sig.clone(), bad_sig_inside),
    ];
    for (n, (name, session, secret, sig, chain)) in cases.iter().enumerate() {
        let answer = tokio::time::timeout(
            Duration::from_secs(20),
            sync_from(&world, n as u8, &sessions[*session], secret, sig, chain),
        )
        .await
        .unwrap_or_else(|_| panic!("{name}: the request waited on a locked authority table"));
        assert_eq!((answer.status, &answer.body), (StatusCode::CONFLICT, &reference), "{name}");
    }
    // The instrument works: a request that passes step 6 stops at the
    // first read of step 7.
    let reached = tokio::time::timeout(
        Duration::from_millis(1_500),
        sync_from(&world, 50, &sessions[6], &sessions[6].secret, &sessions[6].sig, &id.chain),
    )
    .await;
    assert!(reached.is_err(), "step 7 reads the store, so it waits for the lock");
    reader_lock.rollback().await.unwrap();
    // The handler runs to its end without the client. The chain arrives.
    let mut rows = 0;
    for _ in 0..100 {
        rows = record_rows(&pool, &id.xid).await;
        if rows == 4 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(rows, 4);
}

/// C5. Proof calls and record-verifier attempts, counted where the host
/// makes them. A request that is refused before any record reaches the
/// verifier adds nothing. A lone genesis on POST goes to the verifier
/// before the trial workers are reached. A ticket used a second time still
/// costs a proof call.
///
/// These are counts of calls this module makes, not of signature checks:
/// a proof call that fails at the ticket verifies nothing and still
/// counts, a trial replay is counted whole before it runs, a record may
/// carry several signatures, and the store's own replay under its lock is
/// not counted here at all.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn proof_calls_and_verifier_attempts_are_counted_where_they_happen(pool: PgPool) {
    let a = host_with(
        &pool,
        Some(BASE_A),
        Limits { trial_workers: 1, queue_wait: Duration::from_millis(200), ..loose() },
        None,
    )
    .await;
    let records = |h: &Host| h.svc.work().1;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    id.extend(2);
    // A seed: every record of its chain, once.
    assert_eq!(put(&a.app, &id).await.outcome(), "seeded");
    assert_eq!(a.svc.work(), (0, 3));

    // Nothing for a XID that is not served, for bytes that do not parse,
    // for a record the host already holds, for a seed that does not name
    // the host.
    let stranger = Ident::new(9, &[BASE_A, BASE_B]);
    assert_eq!(post(&a.app, &stranger, &stranger.chain[0], None).await.outcome(), "refused:not-linked");
    assert_eq!(call(&a.app, "POST", &format!("{}/records", id.path()), vec![0xff; 64]).await.status, StatusCode::BAD_REQUEST);
    assert_eq!(post(&a.app, &id, &id.chain[0], None).await.outcome(), "duplicate");
    let elsewhere = Ident::new(8, &["https://x.example", "https://y.example"]);
    assert_eq!(put(&a.app, &elsewhere).await.outcome(), "refused:not-declared");
    assert_eq!(records(&a), 3);

    // A second genesis for a served identity. With no trial worker free it
    // is still verified once, alone, before the trial queue refuses it:
    // that work is bounded by the writes in flight, not by the workers.
    let rival = id.rival(1, 9);
    let workers = a.svc.occupy("trial");
    let waiting = post(&a.app, &id, &rival, None).await;
    assert_eq!((waiting.status, waiting.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    assert_eq!(records(&a), 4, "one genesis verification outside the trial pool");
    drop(workers);
    // With a worker: the lone verification, the replay of the three held
    // records, and the candidate.
    assert_eq!(post(&a.app, &id, &rival, None).await.outcome(), "conflict");
    assert_eq!(records(&a), 4 + 1 + 3 + 1);
    // A malformed signature list costs nothing.
    let mut broken = id.next(&id.doc);
    broken.sigs[0].sig.truncate(10);
    assert_eq!(post(&a.app, &id, &broken, None).await.outcome(), "rejected:malformed");
    assert_eq!(records(&a), 9);

    // Issuer-sync.
    let world = provider(&pool).await;
    let work = |w: &Provided| w.svc.work();
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync_with(&world, &s, "AAAA", &s.transcript.to_bytes(), &s.sig, &id.chain).await.outcome(), "not-synced");
    assert_eq!(work(&world), (1, 0), "step 2: the proof was asked, no record was checked");
    assert_eq!(sync(&world, &s, &id.chain[..2]).await.outcome(), "not-synced");
    assert_eq!(work(&world), (2, 0), "step 5: one proof, no record");
    assert_eq!(sync(&world, &s, &id.chain).await.outcome(), "not-synced");
    assert_eq!(work(&world), (3, 0), "a ticket used again costs its proof and nothing more");
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync(&world, &s, &id.chain).await.outcome(), "not-synced", "the provider holds a conflict for it");
    assert_eq!(work(&world), (4, 3), "step 6: the chain, once");
}

/// C5. Work that stays in a worker, a queue that fills, a wait that runs
/// out, and light work that is not held behind heavy work: on the routes.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn queues_fill_wait_and_run_out_on_the_routes(pool: PgPool) {
    let wait = Duration::from_millis(400);
    let h = host_with(
        &pool,
        Some(BASE_A),
        // Heavy: any identity whose replay has been timed here at all, or
        // one with more than three records before that.
        Limits {
            trial_workers: 1,
            trial_queue: 1,
            queue_wait: wait,
            heavy_records: 3,
            heavy_replay: Duration::ZERO,
            ..loose()
        },
        None,
    )
    .await;
    let mut one = Ident::new(1, &[BASE_A, BASE_B]);
    let mut two = Ident::new(2, &[BASE_A, BASE_B]);
    assert_eq!(put(&h.app, &one).await.outcome(), "seeded");
    assert_eq!(put(&h.app, &two).await.outcome(), "seeded");
    let stored = h.svc.ingest_calls();

    // The one trial worker is busy.
    let worker = h.svc.occupy("trial");
    let first = {
        let (app, path, body) = (h.app.clone(), format!("{}/records", one.path()), post_body(&one.next(&one.doc), None));
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            (call(&app, "POST", &path, body).await, started.elapsed())
        })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // The queue holds one. A second request is refused at once.
    let started = std::time::Instant::now();
    let second = post(&h.app, &two, &two.next(&two.doc), None).await;
    assert!(started.elapsed() < Duration::from_millis(250), "{:?}", started.elapsed());
    assert_eq!((second.status, second.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    assert!(second.headers.contains_key("retry-after"));
    // The one that waited gives up when its wait is over.
    let (first, waited) = first.await.unwrap();
    assert!(waited >= wait - Duration::from_millis(20), "{waited:?}");
    assert_eq!((first.status, first.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    assert!(first.headers.contains_key("retry-after"));
    assert_eq!(h.svc.ingest_calls(), stored, "neither reached the store");
    // A request still waiting when the worker is freed is served.
    let third = {
        let (app, path, body) = (h.app.clone(), format!("{}/records", one.path()), post_body(&one.next(&one.doc), None));
        tokio::spawn(async move { call(&app, "POST", &path, body).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    drop(worker);
    assert_eq!(third.await.unwrap().outcome(), "accepted");
    let next = one.next(&one.doc);
    one.chain.push(next);

    // Heavy and light. `one` grows past the heavy line; `two` stays light.
    for _ in 0..3 {
        let next = one.next(&one.doc);
        assert_eq!(post(&h.app, &one, &next, None).await.outcome(), "accepted");
        one.chain.push(next);
    }
    let heavy_slot = h.svc.take_heavy_trial().await.unwrap();
    let heavy = {
        let (app, path, body) = (h.app.clone(), format!("{}/records", one.path()), post_body(&one.next(&one.doc), None));
        tokio::spawn(async move { call(&app, "POST", &path, body).await })
    };
    tokio::time::sleep(Duration::from_millis(100)).await;
    // While the heavy request waits for the heavy slot, light work runs.
    let next = two.next(&two.doc);
    assert_eq!(post(&h.app, &two, &next, None).await.outcome(), "accepted");
    two.chain.push(next);
    let heavy = heavy.await.unwrap();
    assert_eq!((heavy.status, heavy.outcome()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy".into()));
    drop(heavy_slot);
    assert_eq!(post(&h.app, &one, &one.next(&one.doc), None).await.outcome(), "accepted");
}

/// C5. The wait between two writes to one identity follows the time the
/// store call was seen to take. The store is made slow by a known amount
/// and the wait that was set, and the `Retry-After` given, are compared
/// with it.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn pacing_follows_the_observed_store_duration(pool: PgPool) {
    let floor = Duration::from_millis(200);
    let factor = 20u32;
    let limits = || Limits { spacing_min: floor, spacing_factor: factor, ..loose() };
    let h = host_with(&pool, Some(BASE_A), limits(), None).await;
    let mut id = Ident::new(1, &[BASE_A, BASE_B]);
    assert_eq!(put(&h.app, &id).await.outcome(), "seeded");
    let (took, spacing, left) = h.svc.pace_of(&id.xid).expect("a seed that stored something sets the pace");
    assert_eq!(spacing, (took * factor).max(floor));
    assert!(left <= spacing);
    tokio::time::sleep(left + Duration::from_millis(50)).await;

    // A slow store call: the wait is the factor times what was observed.
    let delay = Duration::from_millis(60);
    h.svc.slow_store_by(delay);
    let next = id.next(&id.doc);
    assert_eq!(post(&h.app, &id, &next, None).await.outcome(), "accepted");
    id.chain.push(next);
    h.svc.slow_store_by(Duration::ZERO);
    let (took, spacing, left) = h.svc.pace_of(&id.xid).unwrap();
    assert!(took >= delay, "the observed call includes the delay: {took:?}");
    assert_eq!(spacing, took * factor, "the wait is the factor times the observed call");
    assert!(spacing >= delay * factor && spacing > floor);
    assert!(left <= spacing && left + Duration::from_secs(1) > spacing, "{left:?} of {spacing:?}");
    // The next write is told to wait that long, and stores nothing.
    let stored = h.svc.ingest_calls();
    let soon = post(&h.app, &id, &id.next(&id.doc), None).await;
    assert_eq!((soon.status, soon.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy".into()));
    let told: u64 = soon.headers["retry-after"].to_str().unwrap().parse().unwrap();
    let whole = spacing.as_secs_f64().ceil() as u64;
    assert!(told <= whole && told + 1 >= whole, "told {told}s of {spacing:?}");
    // A seed that would store something is held by the same clock.
    let mut longer = Ident { chain: id.chain.clone(), doc: id.doc.clone(), ..Ident::new(1, &[BASE_A, BASE_B]) };
    longer.extend(1);
    let seed = put(&h.app, &longer).await;
    assert_eq!((seed.status, seed.outcome()), (StatusCode::TOO_MANY_REQUESTS, "refused:xid-busy".into()));
    assert_eq!(h.svc.ingest_calls(), stored);
    // When the wait is over the write goes through, and a fast call sets
    // the wait back to the floor or the factor times its own time.
    let (_, _, left) = h.svc.pace_of(&id.xid).unwrap();
    tokio::time::sleep(left + Duration::from_millis(50)).await;
    let next = id.next(&id.doc);
    assert_eq!(post(&h.app, &id, &next, None).await.outcome(), "accepted");
    id.chain.push(next);
    let (took, spacing, _) = h.svc.pace_of(&id.xid).unwrap();
    assert_eq!(spacing, (took * factor).max(floor));

    // Issuer-sync sets the same clock, and its refusal is the one answer.
    let world = provider_with(&pool, limits()).await;
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    world.svc.slow_store_by(delay);
    // (The provider held this chain already, so the sync stores nothing
    // and sets no pace.)
    assert_eq!(sync(&world, &s, &id.chain).await.outcome(), "synced");
    assert!(world.svc.pace_of(&id.xid).is_none(), "nothing stored, nothing paced");
    id.extend(1);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync(&world, &s, &id.chain).await.outcome(), "synced");
    world.svc.slow_store_by(Duration::ZERO);
    let (took, spacing, _) = world.svc.pace_of(&id.xid).unwrap();
    assert!(took >= delay);
    assert_eq!(spacing, took * factor);
    id.extend(1);
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    let soon = sync(&world, &s, &id.chain).await;
    assert_eq!((soon.status, &soon.body), (StatusCode::CONFLICT, &not_synced_bytes()));
    assert!(!soon.headers.contains_key("retry-after"));
    let (_, _, left) = world.svc.pace_of(&id.xid).unwrap();
    tokio::time::sleep(left + Duration::from_millis(50)).await;
    let s = attached(&world, id.xid, id.head(), &id.device).await;
    assert_eq!(sync(&world, &s, &id.chain).await.outcome(), "synced");
}

// ---------------------------------------------------------------------
// Third review 2026-12-10, D-1
// ---------------------------------------------------------------------

/// What one run of the heavy-ingest scene saw.
#[derive(Debug)]
struct HeavyScene {
    /// The store pool while the first heavy ingest was inside the store:
    /// workers free, heavy slot free, waiting light, waiting heavy.
    pool_with_one_inside: (usize, bool, usize, usize),
    /// The same after the second heavy request was sent.
    pool_with_second_sent: (usize, bool, usize, usize),
    /// Store calls that had reached the barrier by then.
    inside_after_second: usize,
    third_heavy: (StatusCode, String, Duration, bool),
    light: (StatusCode, String),
    /// Rows (first heavy, second heavy, third heavy, light) when the light
    /// request had been answered and nothing had been released.
    rows_before_release: [i64; 4],
    /// The second heavy request, if it was answered while the first was
    /// still inside the store, and how long it took.
    second_heavy: Option<(StatusCode, String, Duration)>,
    first_heavy_after_release: String,
    second_heavy_again: String,
    rows_at_the_end: [i64; 4],
}

/// Three identities whose last store call was seen to be slow, so the
/// host's own measure classes them heavy; one whose store call was quick.
/// The first heavy identity's next ingest is stopped inside the store,
/// with its worker. Then: a second heavy request, a third, a light one.
async fn heavy_ingest_scene(pool: &PgPool, seed: u8, ignore_heavy: bool) -> HeavyScene {
    let wait = Duration::from_millis(700);
    let line = Duration::from_millis(400);
    let h = host_with(
        pool,
        Some(BASE_A),
        Limits {
            trial_workers: 4,
            trial_queue: 8,
            ingest_workers: 2,
            ingest_queue: 1,
            queue_wait: wait,
            heavy_replay: line,
            ..loose()
        },
        None,
    )
    .await;
    let mut ids: Vec<Ident> = (0..4).map(|n| Ident::new(seed + n, &[BASE_A, BASE_B])).collect();
    for id in &ids {
        assert_eq!(put(&h.app, id).await.outcome(), "seeded");
    }
    // One real write each. For the first three the store call is slow, and
    // the host times it: that is what makes them heavy from here on.
    for (n, id) in ids.iter_mut().enumerate() {
        h.svc.slow_store_by(if n < 3 { line + Duration::from_millis(100) } else { Duration::ZERO });
        let next = id.next(&id.doc);
        assert_eq!(post(&h.app, id, &next, None).await.outcome(), "accepted");
        id.chain.push(next);
        let (took, _, _) = h.svc.pace_of(&id.xid).unwrap();
        assert_eq!(took > line, n < 3, "identity {n}: its store call took {took:?}");
    }
    h.svc.slow_store_by(Duration::ZERO);
    h.svc.ignore_heavy_ingest(ignore_heavy);
    let rows = |ids: &[Ident]| {
        let xids: Vec<[u8; 32]> = ids.iter().map(|i| i.xid).collect();
        async move {
            let mut out = [0i64; 4];
            for (n, xid) in xids.iter().enumerate() {
                out[n] = record_rows(pool, xid).await;
            }
            out
        }
    };
    assert_eq!(rows(&ids).await, [2, 2, 2, 2]);
    let send = |id: &Ident| {
        let (app, path, body) = (h.app.clone(), format!("{}/records", id.path()), post_body(&id.next(&id.doc), None));
        tokio::spawn(async move {
            let started = std::time::Instant::now();
            let answer = call(&app, "POST", &path, body).await;
            (answer, started.elapsed())
        })
    };

    // The barrier is in the store call of the first two heavy identities.
    let (arrived, release) = h.svc.gate_store(Some(vec![ids[0].xid, ids[1].xid]));
    let first = send(&ids[0]);
    // Wait until the first is inside the store.
    tokio::time::timeout(Duration::from_secs(20), async {
        while arrived.available_permits() == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the first heavy ingest reaches the store");
    let pool_with_one_inside = h.svc.ingest_pool();

    let second = send(&ids[1]);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let pool_with_second_sent = h.svc.ingest_pool();
    let inside_after_second = arrived.available_permits();

    let started = std::time::Instant::now();
    let third = post(&h.app, &ids[2], &ids[2].next(&ids[2].doc), None).await;
    let third_heavy = (third.status, third.outcome(), started.elapsed(), third.headers.contains_key("retry-after"));

    let light = post(&h.app, &ids[3], &ids[3].next(&ids[3].doc), None).await;
    let light = (light.status, light.outcome());
    let rows_before_release = rows(&ids).await;

    // The second heavy request is given time to run out of its wait. If it
    // is inside the store instead, it cannot answer before the release.
    let mut second = second;
    let second_heavy = match tokio::time::timeout(wait + Duration::from_secs(2), &mut second).await {
        Ok(done) => {
            let (answer, took) = done.unwrap();
            Some((answer.status, answer.outcome(), took))
        }
        Err(_) => None,
    };
    // Send it again where it was answered, then let everything through.
    let again = second_heavy.is_some().then(|| send(&ids[1]));
    tokio::time::sleep(Duration::from_millis(100)).await;
    release.add_permits(16);
    let first_heavy_after_release = first.await.unwrap().0.outcome();
    let second_heavy_again = match again {
        Some(again) => again.await.unwrap().0.outcome(),
        None => second.await.unwrap().0.outcome(),
    };
    h.svc.gate_store(None);
    HeavyScene {
        pool_with_one_inside,
        pool_with_second_sent,
        inside_after_second,
        third_heavy,
        light,
        rows_before_release,
        second_heavy,
        first_heavy_after_release,
        second_heavy_again,
        rows_at_the_end: rows(&ids).await,
    }
}

/// D-1. A heavy ingest that is running, inside the store and holding its
/// worker, does not keep a light identity from being written, and a
/// second heavy ingest does not start beside it. The heavy queue fills
/// and a wait in it runs out. Nothing here holds a permit by hand: the
/// requests are real POSTs, the heavy class is the host's own measure of
/// a slow store call, and the barrier is inside the real store call.
#[sqlx::test(migrator = "identikey_keys::MIGRATOR")]
async fn a_running_heavy_ingest_leaves_a_worker_for_a_light_identity(pool: PgPool) {
    let wait = Duration::from_millis(700);
    let seen = heavy_ingest_scene(&pool, 10, false).await;
    // The first heavy ingest is in the store with one of the two workers
    // and the one heavy slot.
    assert_eq!(seen.pool_with_one_inside, (1, false, 0, 0), "{seen:?}");
    // The second heavy request waits for the heavy slot. It holds no
    // worker and has not reached the store.
    assert_eq!(seen.pool_with_second_sent, (1, false, 0, 1), "{seen:?}");
    assert_eq!(seen.inside_after_second, 1, "{seen:?}");
    // The heavy queue holds one. A third heavy request is refused at once.
    assert_eq!((seen.third_heavy.0, seen.third_heavy.1.as_str()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy"), "{seen:?}");
    assert!(seen.third_heavy.2 < Duration::from_millis(400) && seen.third_heavy.3, "{seen:?}");
    // The light identity is written while the heavy one is still inside.
    assert_eq!((seen.light.0, seen.light.1.as_str()), (StatusCode::OK, "accepted"), "{seen:?}");
    assert_eq!(seen.rows_before_release, [2, 2, 2, 3], "only the light identity gained a row: {seen:?}");
    // The second heavy request's wait ran out.
    let (status, outcome, took) = seen.second_heavy.clone().expect("it was answered without entering the store");
    assert_eq!((status, outcome.as_str()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy"), "{seen:?}");
    assert!(took >= wait - Duration::from_millis(20), "{seen:?}");
    // After the release the first is stored, and the second, sent again,
    // follows it. The third was refused and stored nothing.
    assert_eq!((seen.first_heavy_after_release.as_str(), seen.second_heavy_again.as_str()), ("accepted", "accepted"), "{seen:?}");
    assert_eq!(seen.rows_at_the_end, [3, 3, 2, 3], "{seen:?}");

    // The same scene with stage 5 made to ignore the heavy class. The
    // checks above are about that class and nothing else: without it the
    // second heavy ingest goes into the store beside the first, both
    // workers are held, and the light identity is refused.
    let broken = heavy_ingest_scene(&pool, 20, true).await;
    assert_eq!(broken.inside_after_second, 2, "{broken:?}");
    assert_eq!(broken.pool_with_second_sent.0, 0, "no worker left: {broken:?}");
    assert_eq!((broken.light.0, broken.light.1.as_str()), (StatusCode::SERVICE_UNAVAILABLE, "refused:busy"), "{broken:?}");
    assert_eq!(broken.rows_before_release, [2, 2, 2, 2], "{broken:?}");
    assert!(broken.second_heavy.is_none(), "it was inside the store: {broken:?}");
}
