//! The witness's tests: one test for each witness case of profile section
//! 11, under its name, and the further scenarios of the `group-witness`
//! capability. Every test runs the router over real Postgres with the one
//! migrator the server runs.

#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

#[path = "../common/mod.rs"]
mod common;

mod admission;
mod custody;
mod entries;
mod head;
mod inspection;
mod mount;
mod recovery;
mod register;
mod settle;

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use axum::{
    Router,
    body::Body,
    http::{Method, Request, header},
};
use dcbor::{CBOR, Map};
use identikey_group::{
    Key, Settled, State, Stored,
    body::Policy,
    build::{self, Content, SignedEntry},
    scenarios::{
        A, B, C, Chain, EXIT, OWNER, SALT, WITNESS, founding, grant, key, member, owners_policy,
        signer,
    },
    settle::{self as rules, By, Receipt},
    verify::{Input, Verdict, verify},
};
use identikey_groups::{
    wire::RawSettled,
    witness::{BASE_PATH, KeySource, Point, Probe, Step, Witness},
};
use sqlx::PgPool;
use tower::ServiceExt;

pub use common::{Answer, NOW, RECEIPT_TIME, b58, field, proposal, proposal_with, salt};

/// The seed of the witness under test in most tests: the key the fixtures'
/// policies name as their witness.
pub const K: u8 = WITNESS;

/// The status the table of profile section 7 gives a name.
fn status_of(error: &str) -> u16 {
    match error {
        "malformed" => 400,
        "unauthorized" => 403,
        "unknown-group" | "unknown-sequence" => 404,
        "parent-unknown" | "sequence-settled" | "not-witness" | "witness-recovering"
        | "group-conflict" | "group-unsupported" => 409,
        "entry-rejected" | "not-approved" | "not-settled" | "unreadable" | "expired" => 422,
        "limit" => 429,
        "unavailable" => 503,
        other => panic!("no status for {other}"),
    }
}

pub trait Refused {
    /// Assert a refusal by name, with the status the table gives the name.
    fn is(&self, error: &str) -> &Answer;
}

impl Refused for Answer {
    #[track_caller]
    fn is(&self, error: &str) -> &Answer {
        self.refused(status_of(error), error)
    }
}

/// The `Settled` an answer holds.
#[track_caller]
pub fn settled_in(answer: &Answer) -> RawSettled {
    RawSettled::from_bytes(&answer.body).expect("the body is a Settled")
}

/// A witness over one test database, with a clock the test sets.
pub struct W {
    pub witness: Witness,
    pub app: Router,
    pub pool: PgPool,
    pub seed: u8,
    pub clock: Arc<AtomicU64>,
    /// How many times the witness read its clock.
    pub reads: Arc<AtomicU64>,
}

impl W {
    /// The witness holding `K`, not in recovery.
    pub async fn new(pool: PgPool) -> W {
        W::with_seed(pool, K).await
    }

    /// The witness holding the key of this seed, not in recovery. The key is
    /// loaded, so the register records it as in recovery; the operator's
    /// act ends that, as it would for a register known to be complete.
    pub async fn with_seed(pool: PgPool, seed: u8) -> W {
        let w = W::loaded(pool, seed, Arc::new(AtomicU64::new(NOW))).await;
        w.end_recovery().await;
        w
    }

    /// Mount with a key that existed before: what a boot with the key in
    /// the environment does, and what a restart is.
    pub async fn loaded(pool: PgPool, seed: u8, clock: Arc<AtomicU64>) -> W {
        let witness = Witness::mount(pool.clone(), KeySource::Loaded([seed; 32]), None)
            .await
            .expect("the witness mounts");
        W::around(witness, pool, seed, clock)
    }

    fn around(witness: Witness, pool: PgPool, seed: u8, clock: Arc<AtomicU64>) -> W {
        let reads = Arc::new(AtomicU64::new(0));
        let (time, count) = (Arc::clone(&clock), Arc::clone(&reads));
        let witness = witness.with_clock(Arc::new(move || {
            count.fetch_add(1, Ordering::SeqCst);
            time.load(Ordering::SeqCst)
        }));
        W {
            app: witness.clone().router(),
            witness,
            pool,
            seed,
            clock,
            reads,
        }
    }

    /// A new process over the same database, key, and clock.
    pub async fn restart(&self) -> W {
        W::loaded(self.pool.clone(), self.seed, Arc::clone(&self.clock)).await
    }

    /// The same witness with another limit on founded groups.
    pub fn limited(&self, max: i64) -> W {
        self.rebuilt(self.witness.clone().with_max_groups(max))
    }

    /// The same witness calling this probe.
    pub fn probed(&self, probe: Probe) -> W {
        self.rebuilt(self.witness.clone().with_probe(probe))
    }

    pub fn rebuilt(&self, witness: Witness) -> W {
        W {
            app: witness.clone().router(),
            witness,
            pool: self.pool.clone(),
            seed: self.seed,
            clock: Arc::clone(&self.clock),
            reads: Arc::clone(&self.reads),
        }
    }

    /// The same witness stopping at this point.
    pub fn stopping_at(&self, point: Point) -> W {
        self.probed(Arc::new(move |at| {
            Box::pin(async move { if at == point { Step::Stop } else { Step::Go } })
        }))
    }

    pub fn set_clock(&self, now: u64) {
        self.clock.store(now, Ordering::SeqCst);
    }

    pub fn key(&self) -> Key {
        key(self.seed)
    }

    /// A POST to a router, for a probe that calls another process.
    pub async fn call_on(app: &Router, path: &str, body: Vec<u8>) -> Answer {
        W::send(app, Method::POST, path, Some(body)).await
    }

    pub async fn call(&self, method: Method, path: &str, body: Option<Vec<u8>>) -> Answer {
        W::send(&self.app, method, path, body).await
    }

    async fn send(app: &Router, method: Method, path: &str, body: Option<Vec<u8>>) -> Answer {
        let request = Request::builder()
            .method(method)
            .uri(format!("{BASE_PATH}{path}"))
            .body(Body::from(body.unwrap_or_default()))
            .unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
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

    pub async fn settle(&self, xid: &[u8; 32], entry: &SignedEntry) -> Answer {
        self.post(&format!("/groups/{}/settle", b58(xid)), proposal(entry))
            .await
    }

    pub async fn head(&self, xid: &[u8; 32], nonce: Option<[u8; 32]>) -> Answer {
        let mut m = Map::new();
        if let Some(nonce) = nonce {
            m.insert("nonce", CBOR::to_byte_string(nonce));
        }
        self.post(
            &format!("/groups/{}/head", b58(xid)),
            CBOR::from(m).to_cbor_data(),
        )
        .await
    }

    pub async fn deliver(&self, xid: &[u8; 32], settled: &Settled) -> Answer {
        self.deliver_raw(xid, settled.to_cbor().to_cbor_data())
            .await
    }

    pub async fn deliver_raw(&self, xid: &[u8; 32], body: Vec<u8>) -> Answer {
        self.post(&format!("/groups/{}/entries", b58(xid)), body)
            .await
    }

    pub async fn read(&self, xid: &[u8; 32], seq: u64) -> Answer {
        self.get(&format!("/groups/{}/entries/{seq}", b58(xid)))
            .await
    }

    pub async fn recovering(&self) -> bool {
        self.witness.recovering().await.unwrap()
    }

    /// The operator's act that ends recovery, with both statements.
    pub async fn end_recovery(&self) {
        self.witness.end_recovery(true, true, None).await.unwrap();
    }

    // What the register holds, read past the witness.

    pub async fn row_count(&self, xid: &[u8; 32]) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM group_witness_rows WHERE xid = $1")
            .bind(xid.as_slice())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    pub async fn serves(&self, xid: &[u8; 32]) -> bool {
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM group_witness_groups WHERE xid = $1)")
            .bind(xid.as_slice())
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Whether a row exists at a sequence.
    pub async fn has_row(&self, xid: &[u8; 32], seq: u64) -> bool {
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM group_witness_rows WHERE xid = $1 AND seq = $2)",
        )
        .bind(xid.as_slice())
        .bind(i64::try_from(seq).unwrap())
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    /// A row as `(entry hash, signer, label, own, receipt, time)`.
    pub async fn row(&self, xid: &[u8; 32], seq: u64) -> RowView {
        let (entry_hash, signer, label, own, receipt, time): RowColumns = sqlx::query_as(
            "SELECT entry_hash, signer, label, own, receipt, time
             FROM group_witness_rows WHERE xid = $1 AND seq = $2",
        )
        .bind(xid.as_slice())
        .bind(i64::try_from(seq).unwrap())
        .fetch_one(&self.pool)
        .await
        .unwrap();
        RowView {
            entry_hash: entry_hash.try_into().unwrap(),
            signer: Key::decode(&signer).unwrap(),
            label,
            own,
            receipt,
            time: u64::from_be_bytes(time.try_into().unwrap()),
        }
    }

    /// The group's stored record.
    pub async fn record(&self, xid: &[u8; 32]) -> Stored {
        let bytes: Vec<u8> =
            sqlx::query_scalar("SELECT record FROM group_witness_groups WHERE xid = $1")
                .bind(xid.as_slice())
                .fetch_one(&self.pool)
                .await
                .unwrap();
        Stored::decode(&bytes).unwrap()
    }

    /// Everything the register holds for a group, for "as it was".
    pub async fn dump(&self, xid: &[u8; 32]) -> (Vec<u8>, Vec<(i64, Vec<u8>, Vec<u8>, Vec<u8>)>) {
        let record: Vec<u8> =
            sqlx::query_scalar("SELECT record FROM group_witness_groups WHERE xid = $1")
                .bind(xid.as_slice())
                .fetch_one(&self.pool)
                .await
                .unwrap();
        let rows = sqlx::query_as(
            "SELECT seq, entry_hash, op, time FROM group_witness_rows WHERE xid = $1 ORDER BY seq",
        )
        .bind(xid.as_slice())
        .fetch_all(&self.pool)
        .await
        .unwrap();
        (record, rows)
    }

    /// How many groups and rows the register holds in all.
    pub async fn totals(&self) -> (i64, i64) {
        let groups = sqlx::query_scalar("SELECT count(*) FROM group_witness_groups")
            .fetch_one(&self.pool)
            .await
            .unwrap();
        let rows = sqlx::query_scalar("SELECT count(*) FROM group_witness_rows")
            .fetch_one(&self.pool)
            .await
            .unwrap();
        (groups, rows)
    }

    /// The bundle of a group's chain as the read route gives it, with a
    /// head if one is given.
    pub async fn bundle(&self, xid: &[u8; 32], head: Option<CBOR>) -> Vec<u8> {
        let mut entries = Vec::new();
        for seq in 0.. {
            let read = self.read(xid, seq).await;
            if read.status.as_u16() != 200 {
                break;
            }
            entries.push(read.cbor());
        }
        let mut m = Map::new();
        m.insert("v", 1u64);
        m.insert("entries", CBOR::from(entries));
        if let Some(head) = head {
            m.insert("head", head);
        }
        CBOR::from(m).to_cbor_data()
    }

    /// The verifier's verdict on the witness's chain, from nothing.
    pub async fn verdict(
        &self,
        xid: &[u8; 32],
        head: Option<CBOR>,
        nonce: Option<[u8; 32]>,
    ) -> Verdict {
        let bundle = self.bundle(xid, head).await;
        verify(&Input {
            xid: *xid,
            bundle: &bundle,
            stored: None,
            now: self.clock.load(Ordering::SeqCst),
            nonce,
            grant: None,
            cap: None,
        })
        .verdict
    }
}

/// The columns [`W::row`] reads.
type RowColumns = (Vec<u8>, Vec<u8>, String, bool, Option<Vec<u8>>, Vec<u8>);

pub struct RowView {
    pub entry_hash: [u8; 32],
    pub signer: Key,
    pub label: String,
    pub own: bool,
    pub receipt: Option<Vec<u8>>,
    pub time: u64,
}

/// Whether a `Settled` holds a settlement record by this key at `seq`.
pub fn is_receipt_of(settled: &RawSettled, by: &Key, xid: &[u8; 32], seq: u64) -> bool {
    let entry = identikey_group::Entry::decode(&settled.op).unwrap();
    rules::receipt_verifies(by, xid, seq, &entry.entry_hash, &settled.receipt)
}

/// A `Settled` with a receipt this seed signs under `by`.
pub fn settled_by(
    seed: u8,
    by: By,
    xid: &[u8; 32],
    entry: &SignedEntry,
    seq: u64,
    time: u64,
) -> Settled {
    build::settled(entry, &signer(seed), by, xid, seq, time)
}

/// A receipt under the witness's key that the register does not explain.
pub fn own_unexplained(xid: &[u8; 32], entry: &SignedEntry, seq: u64) -> Settled {
    settled_by(K, By::Witness, xid, entry, seq, RECEIPT_TIME)
}

/// The founding entry of owners A, B, C under `2 of owner`, with this
/// witness key and the fixtures' exit key.
pub fn founding_with(witness: u8, salt: [u8; 16]) -> (SignedEntry, State) {
    let roster = [
        member(A, &[OWNER]),
        member(B, &[OWNER]),
        member(C, &[OWNER]),
    ];
    let mut policy = owners_policy(2);
    policy.witness = key(witness);
    founding(&roster, &policy, salt, A, &[A, B, C])
}

/// A witness-only replacement at the chain's tip (group standard §9.4):
/// a policy entry that names another witness, keeps the grants, and
/// changes nothing else, proposed by A and signed by A and B.
pub fn replacement(chain: &Chain, witness: u8) -> (SignedEntry, State) {
    let mut policy = chain.state.policy.clone();
    policy.witness = key(witness);
    chain.set_policy(&policy, keep(chain), A, &[A, B])
}

/// A policy entry at the chain's tip, keeping the grants.
pub fn policy_entry(chain: &Chain, policy: &Policy) -> (SignedEntry, State) {
    chain.set_policy(policy, keep(chain), A, &[A, B])
}

fn keep(chain: &Chain) -> Option<Vec<[u8; 32]>> {
    (!chain.state.grants.is_empty()).then(|| chain.state.grants.clone())
}

/// An entry of a kind the verifier does not implement, at the chain's tip,
/// proposed by A and signed by these seeds.
pub fn unreadable_entry(chain: &Chain, seeds: &[u8]) -> SignedEntry {
    let body = CBOR::from(Map::new()).to_cbor_data();
    sign(chain.content("group.future", body, A), seeds)
}

pub fn sign(content: Content, seeds: &[u8]) -> SignedEntry {
    seeds
        .iter()
        .fold(SignedEntry::new(content), |e, seed| e.sign(&signer(*seed)))
}

/// A group the witness serves, with the chain as the test knows it.
pub struct Group {
    pub w: W,
    pub chain: Chain,
    pub founding: SignedEntry,
}

impl Group {
    /// Owners A, B, C; every rule `2 of owner`; witness K; exit key X. The
    /// founding entry is settled by the settle route.
    pub async fn founded(pool: PgPool) -> Group {
        let w = W::new(pool).await;
        let (chain, founding) = found(&w, SALT).await;
        Group { w, chain, founding }
    }

    pub fn xid(&self) -> [u8; 32] {
        self.chain.xid
    }

    /// A delegation of grant `n` at the tip, proposed by A, signed by A
    /// and B: an approved entry.
    pub fn entry(&self, n: u8) -> (SignedEntry, State) {
        self.chain.delegate(grant(n), A, &[A, B])
    }

    /// Settle an approved delegation of grant `n` at the tip and move the
    /// test's chain with it.
    pub async fn extend(&mut self, n: u8) -> (SignedEntry, Answer) {
        let (entry, state) = self.entry(n);
        let answer = self.w.settle(&self.xid(), &entry).await;
        answer.ok(200);
        self.chain = self.chain.clone().then((entry.clone(), state));
        (entry, answer)
    }

    /// Settle this entry at the tip and move the test's chain with it.
    pub async fn settle(&mut self, next: (SignedEntry, State)) -> Answer {
        let answer = self.w.settle(&self.xid(), &next.0).await;
        answer.ok(200);
        self.chain = self.chain.clone().then(next);
        answer
    }

    /// Deliver this settled entry as an extension and move the chain.
    pub async fn import(&mut self, next: (SignedEntry, State), settled: &Settled) -> Answer {
        let answer = self.w.deliver(&self.xid(), settled).await;
        answer.ok(201);
        assert_eq!(answer.text("placed").as_deref(), Some("chain"));
        self.chain = self.chain.clone().then(next);
        answer
    }

    pub fn tip(&self) -> (u64, [u8; 32]) {
        (self.chain.state.seq, self.chain.last)
    }

    /// Put K into recovery by delivering, in this group, an approved entry
    /// at the tip with a receipt under K that no row explains. The entry
    /// becomes a row; the chain moves with it.
    pub async fn start_recovery_by_delivery(&mut self, n: u8) -> SignedEntry {
        let next = self.entry(n);
        let settled = own_unexplained(&self.xid(), &next.0, self.chain.seq());
        let entry = next.0.clone();
        self.import(next, &settled).await;
        assert!(self.w.recovering().await);
        entry
    }
}

/// Found one more group on a witness, by the settle route.
pub async fn found(w: &W, salt: [u8; 16]) -> (Chain, SignedEntry) {
    let (signed, state) = founding_with(w.seed, salt);
    let chain = Chain::start(&signed, state);
    w.settle(&chain.xid, &signed).await.ok(200);
    (chain, signed)
}

/// A probe that runs `act` once, at `point`, and lets the request go on.
pub fn acting_at<F, Fut>(point: Point, act: F) -> Probe
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
{
    let act = Arc::new(act);
    Arc::new(move |at| {
        let act = Arc::clone(&act);
        Box::pin(async move {
            if at == point {
                act().await;
            }
            Step::Go
        })
    })
}

/// A copy of a CBOR map with one key set, or removed.
pub fn with_field(map: &CBOR, key: &str, value: Option<CBOR>) -> CBOR {
    let mut m = Map::new();
    for (k, v) in map.as_map().unwrap().iter() {
        if k.as_text() != Some(key) {
            m.insert(k.clone(), v.clone());
        }
    }
    if let Some(value) = value {
        m.insert(key, value);
    }
    CBOR::from(m)
}

pub fn receipt_of(settled: &Settled) -> Receipt {
    Receipt {
        by: settled.by,
        time: settled.time,
        sig: settled.receipt,
    }
}

pub const EXIT_KEY: u8 = EXIT;
