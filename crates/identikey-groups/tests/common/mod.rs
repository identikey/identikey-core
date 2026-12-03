//! The harness the registrar's tests share: the router over real Postgres,
//! an injected clock, and fixtures built with the group standard's
//! fixed-seed builders.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use dcbor::{CBOR, Map};
use identikey_group::{
    Key, Settled, State,
    build::{self, SignedEntry},
    scenarios::{
        A, B, C, Chain, OWNER, SALT, WITNESS, founding, grant, member, owners_policy, signer,
    },
    settle::By,
};
use identikey_groups::{
    registrar::{BASE_PATH, Clock, Config, Registrar},
    wire,
};
use sqlx::PgPool;
use tower::ServiceExt;

/// The registrar's clock in most tests. Earlier than the fixtures' `exp`
/// (`scenarios::EXP`, 1,900,000,000).
pub const NOW: u64 = 1_800_000_000;
/// The time on a receipt: not later than the fixtures' `exp`.
pub const RECEIPT_TIME: u64 = 1_750_000_000;
pub const DAY: u64 = 24 * 60 * 60;

/// One answer: the status and the body's bytes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answer {
    pub status: StatusCode,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn cbor(&self) -> CBOR {
        CBOR::try_from_data(&self.body).expect("a registrar body is one CBOR item")
    }

    pub fn get(&self, key: &str) -> Option<CBOR> {
        field(&self.cbor(), key)
    }

    pub fn text(&self, key: &str) -> Option<String> {
        self.get(key).and_then(|v| v.as_text().map(str::to_owned))
    }

    pub fn uint(&self, key: &str) -> Option<u64> {
        self.get(key).and_then(|v| wire::as_unsigned(&v))
    }

    pub fn error(&self) -> Option<String> {
        self.text("error")
    }

    pub fn reason(&self) -> Option<String> {
        self.text("reason")
    }

    /// `tip` as `(seq, entry hash)`.
    pub fn tip(&self) -> Option<(u64, [u8; 32])> {
        let tip = self.get("tip")?;
        Some((
            wire::as_unsigned(&field(&tip, "seq")?)?,
            field(&tip, "entry")?.as_byte_string()?.try_into().ok()?,
        ))
    }

    pub fn len_of(&self, key: &str) -> usize {
        self.get(key)
            .and_then(|v| v.as_array().map(<[CBOR]>::len))
            .unwrap_or(0)
    }

    /// Assert a refusal by name and status.
    #[track_caller]
    pub fn refused(&self, status: u16, error: &str) -> &Answer {
        assert_eq!(
            (self.status.as_u16(), self.error().as_deref()),
            (status, Some(error)),
            "body: {}",
            self.cbor().diagnostic()
        );
        self
    }

    /// Assert an `entry-rejected` with the verifier's reason.
    #[track_caller]
    pub fn rejected(&self, reason: &str) -> &Answer {
        self.refused(422, "entry-rejected");
        assert_eq!(self.reason().as_deref(), Some(reason));
        self
    }

    /// Assert a success with this status.
    #[track_caller]
    pub fn ok(&self, status: u16) -> &Answer {
        assert_eq!(
            self.status.as_u16(),
            status,
            "body: {}",
            self.cbor().diagnostic()
        );
        self
    }
}

pub fn field(map: &CBOR, key: &str) -> Option<CBOR> {
    map.as_map()?
        .iter()
        .find(|(k, _)| k.as_text() == Some(key))
        .map(|(_, v)| v.clone())
}

/// The registrar over one test database, with a clock the test sets.
pub struct T {
    pub app: Router,
    pub pool: PgPool,
    pub clock: Arc<AtomicU64>,
}

impl T {
    pub fn new(pool: PgPool) -> T {
        T::with_config(pool, Config::default())
    }

    pub fn with_config(pool: PgPool, config: Config) -> T {
        let clock = Arc::new(AtomicU64::new(NOW));
        let read = Arc::clone(&clock);
        let registrar = Registrar::new(pool.clone(), config)
            .with_clock(Arc::new(move || read.load(Ordering::SeqCst)));
        T {
            app: registrar.router(),
            pool,
            clock,
        }
    }

    pub fn set_clock(&self, now: u64) {
        self.clock.store(now, Ordering::SeqCst);
    }

    /// The registrar's clock, for the prune.
    pub fn clock(&self) -> Clock {
        let read = Arc::clone(&self.clock);
        Arc::new(move || read.load(Ordering::SeqCst))
    }

    pub async fn call(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(format!("{BASE_PATH}{path}"))
            .body(Body::from(body.unwrap_or_default()))
            .unwrap();
        let response = self.app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        // Every response, errors included, is CBOR and `no-store`.
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/cbor"
        );
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL).unwrap(),
            "no-store"
        );
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        Answer { status, body }
    }

    pub async fn get(&self, path: &str) -> Answer {
        self.call(Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: Vec<u8>) -> Answer {
        self.call(Method::POST, path, Some(body)).await
    }

    pub async fn submit(&self, xid: &[u8; 32], entry: &SignedEntry) -> Answer {
        self.post(&format!("/groups/{}/proposals", b58(xid)), proposal(entry))
            .await
    }

    pub async fn sign(&self, xid: &[u8; 32], entry: &[u8; 32], key: &Key, sig: [u8; 64]) -> Answer {
        self.post(
            &format!("/groups/{}/proposals/{}/signatures", b58(xid), b58(entry)),
            signature(key, sig),
        )
        .await
    }

    pub async fn deliver(&self, xid: &[u8; 32], settled: &Settled) -> Answer {
        self.post(
            &format!("/groups/{}/entries", b58(xid)),
            settled.to_cbor().to_cbor_data(),
        )
        .await
    }

    pub async fn view(&self, xid: &[u8; 32], entry: &[u8; 32]) -> Answer {
        self.get(&format!("/groups/{}/proposals/{}", b58(xid), b58(entry)))
            .await
    }

    pub async fn list(&self, xid: &[u8; 32]) -> Answer {
        self.get(&format!("/groups/{}/proposals", b58(xid))).await
    }

    pub async fn log(&self, xid: &[u8; 32]) -> Answer {
        self.get(&format!("/groups/{}/log", b58(xid))).await
    }

    pub async fn group(&self, xid: &[u8; 32]) -> Answer {
        self.get(&format!("/groups/{}", b58(xid))).await
    }

    /// Everything a reader can see of a group, for "nothing changed".
    pub async fn snapshot(&self, xid: &[u8; 32], proposals: &[[u8; 32]]) -> Vec<Answer> {
        let mut seen = vec![
            self.group(xid).await,
            self.log(xid).await,
            self.list(xid).await,
        ];
        for entry in proposals {
            seen.push(self.view(xid, entry).await);
        }
        seen
    }

    /// How many founding proposals the registrar holds, over all groups.
    pub async fn founding_pool(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM group_registrar_proposals WHERE parent IS NULL")
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Fill the founding pool with rows of other XIDs, first stored at
    /// `stored_at`. The pool counts rows, so these stand for held founding
    /// proposals of other groups.
    pub async fn fill_founding_pool(&self, from: i32, count: i32, stored_at: u64) {
        sqlx::query(
            "INSERT INTO group_registrar_proposals
                 (xid, entry_hash, seq, parent, op, keys, approved, exp, stored_at)
             SELECT sha256(('filler-xid-' || g)::bytea), sha256(('filler-entry-' || g)::bytea),
                    0, NULL, '\\x00', '\\x80', false, NULL, $3
             FROM generate_series($1::int, $1::int + $2::int - 1) g",
        )
        .bind(from)
        .bind(count)
        .bind(i64::try_from(stored_at).unwrap())
        .execute(&self.pool)
        .await
        .unwrap();
    }
}

pub fn b58(bytes: &[u8; 32]) -> String {
    wire::bytes32_to_path(bytes)
}

/// A `Proposal` body: the signed entry and one key per signature.
pub fn proposal(entry: &SignedEntry) -> Vec<u8> {
    proposal_with(
        entry.to_bytes(),
        entry.keys().iter().map(Key::to_cbor).collect(),
    )
}

pub fn proposal_with(op: Vec<u8>, keys: Vec<CBOR>) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("op", CBOR::to_byte_string(op));
    m.insert("keys", CBOR::from(keys));
    CBOR::from(m).to_cbor_data()
}

/// A `Signature` body.
pub fn signature(key: &Key, sig: [u8; 64]) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("key", key.to_cbor());
    m.insert("sig", CBOR::to_byte_string(sig));
    CBOR::from(m).to_cbor_data()
}

/// A receipt by the fixtures' witness on `entry` at `seq`.
pub fn settled(xid: &[u8; 32], entry: &SignedEntry, seq: u64) -> Settled {
    build::settled(entry, &signer(WITNESS), By::Witness, xid, seq, RECEIPT_TIME)
}

/// The founding entry of owners A, B, C under `k of owner`, with this salt,
/// signed by the given seeds and proposed by A.
pub fn founding_entry(k: u64, salt: [u8; 16], seeds: &[u8]) -> (SignedEntry, State) {
    let roster = [
        member(A, &[OWNER]),
        member(B, &[OWNER]),
        member(C, &[OWNER]),
    ];
    founding(&roster, &owners_policy(k), salt, A, seeds)
}

pub fn salt(n: u8) -> [u8; 16] {
    let mut s = SALT;
    s[0] = n;
    s
}

/// A group the registrar serves, with the chain as the test knows it.
pub struct World {
    pub t: T,
    pub chain: Chain,
    pub founding: SignedEntry,
}

impl World {
    /// Owners A, B, C; every rule `k of owner`; the settled founding entry
    /// delivered.
    pub async fn founded(pool: PgPool, k: u64) -> World {
        let t = T::new(pool);
        let (signed, state) = founding_entry(k, SALT, &[A, B, C]);
        let chain = Chain::start(&signed, state);
        let placed = t
            .deliver(&chain.xid, &settled(&chain.xid, &signed, 0))
            .await;
        placed.ok(201);
        assert_eq!(placed.text("placed").as_deref(), Some("chain"));
        World {
            t,
            chain,
            founding: signed,
        }
    }

    pub fn xid(&self) -> [u8; 32] {
        self.chain.xid
    }

    /// An entry at the tip: `group.delegate` of grant `n`, proposed by A and
    /// signed by these seeds. Different `n` gives a different entry.
    pub fn entry(&self, n: u8, seeds: &[u8]) -> (SignedEntry, State) {
        self.chain.delegate(grant(n), A, seeds)
    }

    /// The settled form of an entry at the tip.
    pub fn settle(&self, entry: &SignedEntry) -> Settled {
        settled(&self.chain.xid, entry, self.chain.seq())
    }

    /// Deliver an approved entry at the tip, settled, and move the test's
    /// chain with it.
    pub async fn extend(&mut self, n: u8) -> SignedEntry {
        let (entry, state) = self.entry(n, &[A, B]);
        let placed = self.t.deliver(&self.xid(), &self.settle(&entry)).await;
        placed.ok(201);
        assert_eq!(placed.text("placed").as_deref(), Some("chain"));
        self.chain = self.chain.clone().then((entry.clone(), state));
        entry
    }
}
