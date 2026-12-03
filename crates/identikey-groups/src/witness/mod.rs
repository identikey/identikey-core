//! The witness role of `identikey-group-service-v1` (profile section 6).
//!
//! A witness is the ordering authority of the groups whose state names its
//! key: trusted for order, for its clock, and for what is current, and for
//! nothing else. The one thing it must never do is sign receipts for two
//! entries at one sequence of one group.
//!
//! How this witness keeps that:
//!
//! - **The row is the decision.** A request to settle writes a row of
//!   `group_witness_rows` and commits it durably before any signature
//!   exists. The receipt is signed from the row afterwards, and whenever it
//!   is asked for again; it is never stored for the witness's own key.
//! - **The store refuses a second row.** One row for a sequence of a group
//!   is a primary key, a row names the row before it by a foreign key, and
//!   rows cannot be changed or removed. The group's turn (an advisory lock)
//!   orders requests; the constraints hold whatever the code does.
//! - **A register in doubt stops signing.** A key is in recovery when the
//!   register has no record of it, when it is shown a receipt under that
//!   key that no row explains, or when the operator says so. Every new
//!   decision and every head takes the key's turn (`FOR SHARE` on the key's
//!   row) as its last check, so a recovery that committed first is seen in
//!   whatever group it started.
//!
//! Every check of an entry, a receipt, a bundle, and a record is the
//! `identikey-group` verifier's. The gates G0 to G12 named in comments are
//! those of profile 6.4, and each route takes them in the profile's order.

mod admin;
mod inspect;
mod store;

use std::{
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use axum::{
    Router,
    extract::{Request, State},
    http::{Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
};
use dcbor::{CBOR, Map};
use identikey_group::{
    Applied, Checked, Entry, Reason, Rejected, Stored,
    build::{self, Signer},
    settle::{self, By, Receipt},
    stored::StoredTip,
    verify::{Input, verify},
    why_unreadable,
};
use sqlx::{PgConnection, PgPool};

use crate::{
    check::{check, established, read_keys, rejected, replay_whole, wants_signatures},
    registrar::{Clock, system_clock},
    wire::{self, ErrorName, Placed, PlacedAs, RawProposal, RawSettled, Refusal, Service, Tip},
};

pub use admin::{AdminError, Admission, AdmitRefusal, Status};
pub use identikey_group::Key;
pub use store::{Event, FOUNDING_LOCK_CLASS, GROUP_LOCK_CLASS, group_lock_id};

/// The base path of the witness on the server's origin. Its base URL `W`
/// is the origin followed by this.
pub const BASE_PATH: &str = "/group-witness";
/// The environment variable that mounts the witness. Exactly `1` mounts
/// it; any other value fails boot; unset leaves the base path at 404.
pub const FLAG: &str = "IDENTIKEY_GROUP_WITNESS";
/// The environment variable that gives the witness key's seed: 64 hex
/// digits. An operator secret.
pub const KEY_ENV: &str = "IDENTIKEY_GROUP_WITNESS_KEY";
/// The file under the data directory that holds the seed when
/// [`KEY_ENV`] is unset. Created on first boot, mode 0600.
pub const KEY_FILE: &str = "group-witness.key";
/// The most groups the witness comes to serve by settling a founding
/// entry. Founding takes nothing but the group's own keys (profile section
/// 9) and a witness's rows are permanent, so this is where an operator
/// needs a limit. A founding entry past it is refused `unauthorized` at G9.
pub const MAX_GROUPS: i64 = 1_024;
/// The most bundle bytes admission reads unless the operator gives a cap.
pub const DEFAULT_ADMIT_CAP: u64 = 8 * 1024 * 1024;

/// A value of [`FLAG`] that is neither unset nor `1`.
#[derive(Debug, thiserror::Error)]
#[error("{FLAG} must be exactly `1` to mount the group witness, or unset")]
pub struct FlagError;

/// Read [`FLAG`]: unset is off, exactly `1` is on, anything else is an
/// error that fails boot.
pub fn flag_from_env(value: Option<&str>) -> Result<bool, FlagError> {
    match value {
        None => Ok(false),
        Some("1") => Ok(true),
        Some(_) => Err(FlagError),
    }
}

/// A boxed future, for the two seams a caller fills.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// ---------------------------------------------------------------------------
// Custody (profile 10.2)
// ---------------------------------------------------------------------------

/// The custodian could not answer.
#[derive(Debug, thiserror::Error)]
#[error("custody source unavailable: {0}")]
pub struct CustodyError(pub String);

/// The keys the operator holds outside the witness, in any of its services
/// (profile 10.1). The server fills this.
pub trait Custodian: Send + Sync {
    /// Those of `keys` the operator holds. Where it cannot tell, it reports
    /// the key as held: over-reporting only makes a group look more
    /// dependent (profile 10.3).
    fn held<'a>(&'a self, keys: &'a [Key]) -> BoxFuture<'a, Result<Vec<Key>, CustodyError>>;
}

/// An operator that holds no key but the witness's own.
pub struct NoCustodian;

impl Custodian for NoCustodian {
    fn held<'a>(&'a self, _keys: &'a [Key]) -> BoxFuture<'a, Result<Vec<Key>, CustodyError>> {
        Box::pin(async { Ok(Vec::new()) })
    }
}

// ---------------------------------------------------------------------------
// The seam for tests that stop the witness mid-request
// ---------------------------------------------------------------------------

/// A point in a request where a test may run code or stop the witness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Point {
    /// A settlement has passed G11 and has written nothing yet.
    SettleGatesPassed,
    /// The row is inserted and its transaction is not committed.
    SettleRowInserted,
    /// The row is committed and no receipt is signed yet.
    SettleCommitted,
    /// A head request has passed G9 and has not signed.
    HeadGatesPassed,
}

/// What the probe tells the witness to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Go,
    /// Drop whatever transaction is open and answer `unavailable` without
    /// doing anything further: what a process that died here leaves behind.
    Stop,
}

/// Called at each [`Point`]. Not reachable from a route.
pub type Probe = Arc<dyn Fn(Point) -> BoxFuture<'static, Step> + Send + Sync>;

// ---------------------------------------------------------------------------
// Durability
// ---------------------------------------------------------------------------

/// The database settings a witness depends on, as `SHOW` prints them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DbSettings {
    pub fsync: String,
    pub full_page_writes: String,
}

impl DbSettings {
    /// Why a register on this database would not survive a crash of the
    /// machine, if it would not. With `fsync` off a commit is not on disk
    /// when it returns; with `full_page_writes` off a torn page can corrupt
    /// what the log cannot repair. These are necessary and not the whole
    /// guarantee: the storage must also honour a flush, which the software
    /// cannot see.
    pub fn unsafe_reason(&self) -> Option<&'static str> {
        if self.fsync != "on" {
            Some("the database has fsync off: a committed row would not survive a crash")
        } else if self.full_page_writes != "on" {
            Some("the database has full_page_writes off: a torn page could corrupt the register")
        } else {
            None
        }
    }

    async fn read(pool: &PgPool) -> sqlx::Result<DbSettings> {
        let mut conn = pool.acquire().await?;
        Ok(DbSettings {
            fsync: store::setting(&mut conn, "fsync").await?,
            full_page_writes: store::setting(&mut conn, "full_page_writes").await?,
        })
    }
}

// ---------------------------------------------------------------------------
// The key
// ---------------------------------------------------------------------------

/// Where the witness key came from, which decides how it is enrolled.
#[derive(Clone)]
pub enum KeySource {
    /// A key that existed before this boot: from [`KEY_ENV`] or the file.
    Loaded([u8; 32]),
    /// A key this boot generated. It has signed nothing. `path` is where it
    /// is written once the register records it.
    Fresh { seed: [u8; 32], path: PathBuf },
}

/// The key could not be loaded.
#[derive(Debug, thiserror::Error)]
pub enum KeyError {
    #[error("{KEY_ENV} must be 64 hex digits")]
    BadEnv,
    #[error("the witness key file {0} does not hold 64 hex digits")]
    BadFile(String),
    #[error("the witness key file {0} cannot be read or written: {1}")]
    Io(String, String),
    #[error("no witness key: set {KEY_ENV} or boot the server once to create {KEY_FILE}")]
    Missing,
    #[error("no entropy for a new witness key")]
    Entropy,
}

fn seed_from_hex(text: &str) -> Option<[u8; 32]> {
    let text = text.trim();
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut seed = [0u8; 32];
    for (byte, pair) in seed.iter_mut().zip(text.as_bytes().chunks(2)) {
        *byte = u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok()?;
    }
    Some(seed)
}

fn seed_to_hex(seed: &[u8; 32]) -> String {
    seed.iter().map(|b| format!("{b:02x}")).collect()
}

/// Find the witness key: [`KEY_ENV`] if set, else [`KEY_FILE`] under
/// `data_dir`. With neither, `new_seed` makes one (the server passes its
/// entropy source); a subcommand passes `None` and never creates a key.
pub fn key_source(
    env: Option<&str>,
    data_dir: &Path,
    new_seed: Option<&dyn Fn() -> Option<[u8; 32]>>,
) -> Result<KeySource, KeyError> {
    if let Some(value) = env {
        return seed_from_hex(value)
            .map(KeySource::Loaded)
            .ok_or(KeyError::BadEnv);
    }
    let path = data_dir.join(KEY_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => seed_from_hex(&text)
            .map(KeySource::Loaded)
            .ok_or_else(|| KeyError::BadFile(path.display().to_string())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let make = new_seed.ok_or(KeyError::Missing)?;
            let seed = make().ok_or(KeyError::Entropy)?;
            Ok(KeySource::Fresh { seed, path })
        }
        Err(e) => Err(KeyError::Io(path.display().to_string(), e.to_string())),
    }
}

/// Write a new key file, mode 0600, only if none exists. `false` when
/// another process wrote one first.
fn write_key_file(path: &Path, seed: &[u8; 32]) -> std::io::Result<bool> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(path) {
        Ok(mut file) => {
            file.write_all(seed_to_hex(seed).as_bytes())?;
            file.sync_all()?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(false),
        Err(e) => Err(e),
    }
}

/// The witness could not be mounted.
#[derive(Debug, thiserror::Error)]
pub enum MountError {
    #[error("the group witness refuses this database: {0}")]
    Unsafe(&'static str),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error("group witness: database error: {0}")]
    Database(#[from] sqlx::Error),
    #[error(
        "the register holds rows that another witness key settled as its own; \
         changing the key under a register is not supported"
    )]
    AnotherKey,
}

// ---------------------------------------------------------------------------
// The witness
// ---------------------------------------------------------------------------

#[derive(Default)]
struct Counters {
    receipts: AtomicU64,
    heads: AtomicU64,
}

/// The witness. Cheap to clone. It holds no state but its key, its clock,
/// and its configuration: everything else is in the database, so a new
/// `Witness` over the same database and key is a restart.
#[derive(Clone)]
pub struct Witness {
    pool: PgPool,
    clock: Clock,
    signer: Arc<Signer>,
    key: Key,
    key_bytes: Arc<Vec<u8>>,
    custodian: Arc<dyn Custodian>,
    probe: Option<Probe>,
    counters: Arc<Counters>,
    max_groups: i64,
    settings: Option<DbSettings>,
}

impl Witness {
    fn with_seed(pool: PgPool, seed: &[u8; 32], settings: Option<DbSettings>) -> Witness {
        let signer = Signer::from_seed(seed);
        let key = signer.key();
        Witness {
            pool,
            clock: system_clock(),
            key_bytes: Arc::new(key.encoded()),
            key,
            signer: Arc::new(signer),
            custodian: Arc::new(NoCustodian),
            probe: None,
            counters: Arc::new(Counters::default()),
            max_groups: MAX_GROUPS,
            settings,
        }
    }

    /// Mount the witness: check the database's durability settings, enrol
    /// the key, and check that the register is under it.
    ///
    /// `settings` is what the database reports; `None` reads it. A key this
    /// boot created is recorded as not in recovery, and that record is
    /// committed before the key file is written. A key that was loaded and
    /// that the register does not record is recorded as in recovery
    /// (profile 6.10: a store started empty).
    pub async fn mount(
        pool: PgPool,
        source: KeySource,
        settings: Option<DbSettings>,
    ) -> Result<Witness, MountError> {
        let found = match &settings {
            Some(s) => s.clone(),
            None => DbSettings::read(&pool).await?,
        };
        if let Some(why) = found.unsafe_reason() {
            return Err(MountError::Unsafe(why));
        }
        let seed = match source {
            KeySource::Loaded(seed) => seed,
            KeySource::Fresh { seed, path } => {
                let fresh = Witness::with_seed(pool.clone(), &seed, None);
                let mut tx = pool.begin().await?;
                store::durable_commit(&mut tx).await?;
                store::insert_key(&mut tx, &fresh.key_bytes, false).await?;
                tx.commit().await?;
                let io =
                    |e: std::io::Error| KeyError::Io(path.display().to_string(), e.to_string());
                if write_key_file(&path, &seed).map_err(io)? {
                    seed
                } else {
                    // Another process created the file first. Its key's row
                    // was committed before its file was written.
                    let text = std::fs::read_to_string(&path).map_err(io)?;
                    seed_from_hex(&text)
                        .ok_or_else(|| KeyError::BadFile(path.display().to_string()))?
                }
            }
        };
        let witness = Witness::with_seed(pool, &seed, settings);
        let mut tx = witness.pool.begin().await?;
        store::durable_commit(&mut tx).await?;
        witness.enrol_loaded(&mut tx).await?;
        if store::own_rows_under_another_key(&mut tx, &witness.key_bytes).await? {
            return Err(MountError::AnotherKey);
        }
        tx.commit().await?;
        Ok(witness)
    }

    /// The witness for an operator's subcommand: the key is loaded, never
    /// created, and each command that writes checks the database first.
    pub fn for_operator(pool: PgPool, seed: &[u8; 32], settings: Option<DbSettings>) -> Witness {
        Witness::with_seed(pool, seed, settings)
    }

    /// Record a key that existed before this process, if the register has
    /// no record of it: in recovery, with the cause.
    async fn enrol_loaded(&self, conn: &mut PgConnection) -> sqlx::Result<()> {
        if store::insert_key(conn, &self.key_bytes, true).await? {
            store::insert_event(conn, &self.key_bytes, "started", "unknown-key", None).await?;
            tracing::warn!(
                "group witness: the register has no record of this key; it starts in recovery"
            );
        }
        Ok(())
    }

    /// The same witness reading another clock.
    pub fn with_clock(mut self, clock: Clock) -> Witness {
        self.clock = clock;
        self
    }

    /// The same witness answering custody from this custodian too.
    pub fn with_custodian(mut self, custodian: Arc<dyn Custodian>) -> Witness {
        self.custodian = custodian;
        self
    }

    /// The same witness calling `probe` at each [`Point`].
    pub fn with_probe(mut self, probe: Probe) -> Witness {
        self.probe = Some(probe);
        self
    }

    /// The same witness with another limit on groups founded by route.
    pub fn with_max_groups(mut self, max: i64) -> Witness {
        self.max_groups = max;
        self
    }

    /// The witness key.
    pub fn key(&self) -> &Key {
        &self.key
    }

    /// How many receipts and heads this witness has signed, counting a
    /// receipt signed again from its row.
    pub fn signatures_made(&self) -> u64 {
        self.counters
            .receipts
            .load(Ordering::SeqCst)
            .saturating_add(self.heads_signed())
    }

    /// How many heads this witness has signed.
    pub fn heads_signed(&self) -> u64 {
        self.counters.heads.load(Ordering::SeqCst)
    }

    /// Whether the key is in recovery. A key the register has no record of
    /// is.
    pub async fn recovering(&self) -> sqlx::Result<bool> {
        let mut conn = self.pool.acquire().await?;
        Ok(store::recovering(&mut conn, &self.key_bytes)
            .await?
            .unwrap_or(true))
    }

    /// The routes of profile section 4 under [`BASE_PATH`], and no others.
    /// Any other path or method under it answers `malformed`, so nothing
    /// under the base path reaches a fallback.
    pub fn router(self) -> Router {
        Router::new()
            .route(BASE_PATH, any(serve))
            .route(&format!("{BASE_PATH}/"), any(serve))
            .route(&format!("{BASE_PATH}/{{*rest}}"), any(serve))
            .with_state(self)
    }

    fn now(&self) -> u64 {
        (self.clock)()
    }

    async fn at(&self, point: Point) -> Result<(), Refusal> {
        match &self.probe {
            Some(probe) if probe(point).await == Step::Stop => {
                Err(Refusal::new(ErrorName::Unavailable))
            }
            _ => Ok(()),
        }
    }

    /// The receipt of a row under the witness's own key: the signature of
    /// the transcript of §9 over the row. The same bytes each time.
    fn own_receipt(&self, xid: &[u8; 32], row: &store::Row) -> [u8; 64] {
        self.counters.receipts.fetch_add(1, Ordering::SeqCst);
        build::receipt(
            &self.signer,
            By::Witness,
            xid,
            row.seq,
            &row.entry_hash,
            row.time,
        )
    }

    /// The `Settled` of a row: the entry and keys it holds, with the stored
    /// receipt or the own receipt signed from the row.
    fn settled_of(&self, xid: &[u8; 32], row: &store::Row) -> Option<RawSettled> {
        let keys = wire::decode(&row.keys, wire::MAX_BODY_DEPTH)?
            .as_array()?
            .iter()
            .map(CBOR::to_cbor_data)
            .collect();
        let (by, sig) = if row.own {
            (By::Witness, self.own_receipt(xid, row))
        } else {
            (if row.exit { By::Exit } else { By::Witness }, row.receipt?)
        };
        Some(RawSettled {
            op: row.op.clone(),
            keys,
            receipt: Receipt {
                by,
                time: row.time,
                sig,
            },
        })
    }

    fn settled_bytes(&self, xid: &[u8; 32], row: &store::Row) -> Result<Vec<u8>, Refusal> {
        self.settled_of(xid, row)
            .map(|s| s.to_cbor().to_cbor_data())
            .ok_or_else(|| corrupt(xid, "row"))
    }
}

/// The base path when the witness is off: it and everything under it
/// answer 404, and no witness table is read or written.
pub fn off_router() -> Router {
    let off = || async { StatusCode::NOT_FOUND };
    Router::new()
        .route(BASE_PATH, any(off))
        .route(&format!("{BASE_PATH}/"), any(off))
        .route(&format!("{BASE_PATH}/{{*rest}}"), any(off))
}

// ---------------------------------------------------------------------------
// Routing
// ---------------------------------------------------------------------------

enum Route {
    Service,
    Settle([u8; 32]),
    Head([u8; 32]),
    Deliver([u8; 32]),
    Read([u8; 32], u64),
    Custody,
}

fn route(method: &Method, path: &str) -> Option<Route> {
    let rest = path.strip_prefix(BASE_PATH)?.strip_prefix('/')?;
    let parts: Vec<&str> = rest.split('/').collect();
    let get = method == Method::GET;
    let post = method == Method::POST;
    let id = wire::bytes32_from_path;
    Some(match parts.as_slice() {
        ["service"] if get => Route::Service,
        ["custody"] if post => Route::Custody,
        ["groups", x, "settle"] if post => Route::Settle(id(x)?),
        ["groups", x, "head"] if post => Route::Head(id(x)?),
        ["groups", x, "entries"] if post => Route::Deliver(id(x)?),
        ["groups", x, "entries", seq] if get => Route::Read(id(x)?, wire::seq_from_path(seq)?),
        _ => return None,
    })
}

async fn serve(State(witness): State<Witness>, request: Request) -> Response {
    let (parts, body) = request.into_parts();
    let Some(route) = route(&parts.method, parts.uri.path()) else {
        return Refusal::new(ErrorName::Malformed).into_response();
    };
    let answer = match route {
        Route::Service => Ok(witness.service()),
        Route::Read(xid, seq) => witness.read(&xid, seq).await,
        // G0: a body over the limit is refused and is not read.
        Route::Settle(xid) => match wire::read_body(body).await {
            Ok(body) => witness.settle(&xid, &body).await,
            Err(refusal) => Err(refusal),
        },
        Route::Head(xid) => match wire::read_body(body).await {
            Ok(body) => witness.head(&xid, &body).await,
            Err(refusal) => Err(refusal),
        },
        Route::Deliver(xid) => match wire::read_body(body).await {
            Ok(body) => witness.deliver(&xid, &body).await,
            Err(refusal) => Err(refusal),
        },
        Route::Custody => match wire::read_body(body).await {
            Ok(body) => witness.custody(&body).await,
            Err(refusal) => Err(refusal),
        },
    };
    answer.unwrap_or_else(IntoResponse::into_response)
}

// ---------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------

type Answer = Result<Response, Refusal>;

/// A stored row or record that is not what this witness wrote, or a chain
/// that no longer replays. The witness answers `unavailable` and signs
/// nothing; it is logged.
fn corrupt(xid: &[u8; 32], what: &'static str) -> Refusal {
    tracing::error!(
        xid = %wire::bytes32_to_path(xid),
        what,
        "group witness: the register does not check; refusing to decide for this group"
    );
    Refusal::new(ErrorName::Unavailable)
}

fn ok(status: StatusCode, body: &CBOR) -> Response {
    wire::cbor_response(status, body)
}

fn tip_of(rows: &[store::Row]) -> Option<Tip> {
    rows.last().map(|r| Tip {
        seq: r.seq,
        entry: r.entry_hash,
    })
}

fn record_of(xid: &[u8; 32], bytes: &[u8]) -> Result<Stored, Refusal> {
    Stored::decode(bytes).map_err(|_| corrupt(xid, "record"))
}

/// The governing finding of a record (group standard §14.1 step 5): the
/// only one, or the one at the lower sequence, or the unsupported one when
/// both are at one sequence.
fn finding(record: &Stored) -> Option<Refusal> {
    let conflict = record.conflict.map(|c| c.seq);
    let name = match (conflict, record.unsupported) {
        (None, None) => return None,
        (Some(c), None) => (ErrorName::GroupConflict, c),
        (None, Some(u)) => (ErrorName::GroupUnsupported, u),
        (Some(c), Some(u)) if c < u => (ErrorName::GroupConflict, c),
        (Some(_), Some(u)) => (ErrorName::GroupUnsupported, u),
    };
    Some(Refusal::new(name.0).seq(name.1))
}

/// The state at every row, replayed by the verifier from sequence 0.
fn replay_rows(xid: &[u8; 32], rows: &[store::Row]) -> Result<Vec<Applied>, Refusal> {
    let mut chain = Vec::with_capacity(rows.len());
    for row in rows {
        let keys = wire::decode(&row.keys, wire::MAX_BODY_DEPTH)
            .and_then(|c| {
                c.as_array()?
                    .iter()
                    .map(|k| Key::from_cbor(k).ok())
                    .collect::<Option<Vec<Key>>>()
            })
            .ok_or_else(|| corrupt(xid, "keys"))?;
        chain.push((row.op.clone(), keys));
    }
    let hashes: Vec<&[u8]> = rows.iter().map(|r| r.entry_hash.as_slice()).collect();
    replay_whole(xid, &chain, &hashes).ok_or_else(|| corrupt(xid, "chain"))
}

/// The keys of a request as the `keys` column holds them.
fn keys_column(raw: &[Vec<u8>]) -> Vec<u8> {
    wire::raw_array(raw).to_cbor_data()
}

/// A bundle built on the witness's chain with one rival and no head.
fn bundle_bytes(entries: &[RawSettled], rival: &RawSettled) -> Vec<u8> {
    let mut m = Map::new();
    m.insert("v", 1u64);
    m.insert(
        "entries",
        CBOR::from(entries.iter().map(RawSettled::to_cbor).collect::<Vec<_>>()),
    );
    m.insert("rival", CBOR::from(vec![rival.to_cbor()]));
    CBOR::from(m).to_cbor_data()
}

/// What one pass of the settle route came to.
enum Pass {
    Done(Response),
    /// Another row was met at the sequence: start again at G5.
    Again,
}

// ---------------------------------------------------------------------------
// Routes
// ---------------------------------------------------------------------------

impl Witness {
    /// `GET W/service`.
    fn service(&self) -> Response {
        let service = Service {
            roles: vec!["witness"],
            keys: vec![self.key.clone()],
            witnesses: Vec::new(),
        };
        ok(StatusCode::OK, &service.to_cbor())
    }

    /// `POST W/groups/{xid}/settle` (profile 6.5).
    async fn settle(&self, xid: &[u8; 32], body: &[u8]) -> Answer {
        // G1. The container, then the entry (§14 step 1).
        let proposal = RawProposal::from_bytes(body).ok_or(Refusal::new(ErrorName::Malformed))?;
        let entry = Entry::decode(&proposal.op)
            .map_err(|reason| Refusal::new(ErrorName::EntryRejected).reason(reason.name()))?;
        // A request that finds another row at its sequence starts again at
        // G5 (step 11). Twice in a row is `unavailable`.
        for _ in 0..2 {
            if let Pass::Done(response) = self.settle_once(xid, &proposal, &entry).await? {
                return Ok(response);
            }
        }
        Err(Refusal::new(ErrorName::Unavailable))
    }

    async fn settle_once(
        &self,
        xid: &[u8; 32],
        proposal: &RawProposal,
        entry: &Entry,
    ) -> Result<Pass, Refusal> {
        let founding = entry.parent.is_none();
        let mut tx = self.pool.begin().await?;
        store::lock_group(&mut tx, xid).await?;

        // G3. The witness serves the group, or the entry is a founding one.
        let record = store::record(&mut tx, xid).await?;
        if record.is_none() && !founding {
            return Err(Refusal::new(ErrorName::UnknownGroup));
        }
        let rows = store::rows(&mut tx, xid).await?;
        let tip = tip_of(&rows);

        // G4. The parent is a row, which gives the sequence.
        let seq = match &entry.parent {
            None => 0,
            Some(parent) => match rows.iter().find(|r| r.entry_hash == *parent) {
                Some(row) => row.seq.saturating_add(1),
                None => return Err(Refusal::new(ErrorName::ParentUnknown).tip(tip)),
            },
        };

        // G5. Answer again from a row with this entry hash.
        if let Some(row) = rows.iter().find(|r| r.entry_hash == entry.entry_hash) {
            if !row.own {
                return Err(Refusal::new(ErrorName::SequenceSettled)
                    .seq(row.seq)
                    .entry(row.entry_hash));
            }
            drop(tx);
            return Ok(Pass::Done(ok(
                StatusCode::OK,
                &self
                    .settled_of(xid, row)
                    .ok_or_else(|| corrupt(xid, "row"))?
                    .to_cbor(),
            )));
        }

        // G6. The key that would sign: the witness key of the state at the
        // tip, or the one a founding entry names.
        let chain = replay_rows(xid, &rows)?;
        let names = if founding {
            inspect::founding_witness(&entry.body)
        } else {
            chain.last().map(|a| a.state.policy.witness.clone())
        };
        let ours = names.as_ref() == Some(&self.key);
        if ours
            && store::recovering(&mut tx, &self.key_bytes)
                .await?
                .unwrap_or(true)
        {
            return Err(Refusal::new(ErrorName::WitnessRecovering));
        }

        // G7. A finding in the group's record.
        let stored = match &record {
            Some(bytes) => Some(record_of(xid, bytes)?),
            None => None,
        };
        if let Some(refusal) = stored.as_ref().and_then(finding) {
            return Err(refusal);
        }

        // G8. The parent is the tip.
        if let (Some(parent), Some(tip)) = (&entry.parent, &tip)
            && tip.entry != *parent
        {
            let there = rows
                .iter()
                .find(|r| r.seq == seq)
                .ok_or_else(|| corrupt(xid, "chain"))?;
            return Err(Refusal::new(ErrorName::SequenceSettled)
                .seq(seq)
                .entry(there.entry_hash));
        }

        // G9. The witness is in office. For a founding entry, the
        // operator's limit on the groups it takes on.
        if !ours {
            return Err(Refusal::new(ErrorName::NotWitness));
        }
        if founding {
            store::lock_founding(&mut tx).await?;
            if store::count_groups(&mut tx).await? >= self.max_groups {
                return Err(Refusal::new(ErrorName::Unauthorized));
            }
        }

        // G10. The check. Unreadable is decided first, whatever else is
        // wrong with the entry, before any key element is read.
        if why_unreadable(entry).is_some() {
            return Err(Refusal::new(ErrorName::Unreadable));
        }
        let prior = if founding { None } else { chain.last() };
        let keys = read_keys(xid, prior, &proposal.op, &proposal.keys)?;
        let applied = match check(xid, prior, &proposal.op, &keys) {
            Ok(Checked::Applied(applied)) => applied,
            Ok(Checked::Unreadable(_)) => return Err(Refusal::new(ErrorName::Unreadable)),
            Err(r) if wants_signatures(r.reason) => {
                return Err(Refusal::new(ErrorName::NotApproved).reason(r.reason.name()));
            }
            Err(r) => return Err(rejected(r)),
        };

        // G11. The one reading of the clock. It is the row's time.
        let now = self.now();
        if applied.exp.is_some_and(|exp| exp < now) {
            return Err(Refusal::new(ErrorName::Expired));
        }
        self.at(Point::SettleGatesPassed).await?;

        // G12. The write. G6 is part of it: the key's turn is taken last,
        // so a recovery committed in any group before this is seen, and one
        // that starts later waits for this transaction. G7 cannot have
        // changed: the group's turn has been held since G3.
        store::durable_commit(&mut tx).await?;
        if store::recovering_shared(&mut tx, &self.key_bytes)
            .await?
            .unwrap_or(true)
        {
            return Err(Refusal::new(ErrorName::WitnessRecovering));
        }
        let new_tip = StoredTip {
            seq,
            entry_hash: entry.entry_hash,
        };
        let recorded = match (&record, stored) {
            (Some(old), Some(mut stored)) => {
                stored.tip = Some(new_tip);
                store::swap_record(&mut tx, xid, old, &stored.encode())
                    .await
                    .map(|swapped| swapped.then_some(()))
            }
            _ => {
                let first = Stored {
                    tip: Some(new_tip),
                    ..Stored::default()
                };
                store::insert_group(&mut tx, xid, &first.encode(), "founded")
                    .await
                    .map(Some)
            }
        };
        match recorded {
            Ok(Some(())) => {}
            Ok(None) => return Ok(Pass::Again),
            Err(e) if store::met_a_row(&e) => return Ok(Pass::Again),
            Err(e) => return Err(e.into()),
        }
        let row = store::Row {
            seq,
            entry_hash: entry.entry_hash,
            time: now,
            signer: self.key_bytes.to_vec(),
            exit: false,
            own: true,
            receipt: None,
            op: proposal.op.clone(),
            keys: keys_column(&proposal.keys),
        };
        let written = store::insert_row(
            &mut tx,
            store::NewRow {
                xid,
                seq,
                entry_hash: &row.entry_hash,
                parent: entry.parent.as_ref(),
                time: now,
                signer: &row.signer,
                exit: false,
                own: true,
                receipt: None,
                op: &row.op,
                keys: &row.keys,
            },
        )
        .await;
        match written {
            Ok(()) => {}
            Err(e) if store::met_a_row(&e) => return Ok(Pass::Again),
            Err(e) => return Err(e.into()),
        }
        self.at(Point::SettleRowInserted).await?;
        // No signature exists before this commit returns. If it fails, or
        // its outcome is unknown, nothing is signed: asking again finds the
        // row at G5 if it was written.
        tx.commit().await?;
        self.at(Point::SettleCommitted).await?;

        // The answer: the row's `Settled`, signed from the row.
        Ok(Pass::Done(ok(
            StatusCode::OK,
            &self
                .settled_of(xid, &row)
                .ok_or_else(|| corrupt(xid, "row"))?
                .to_cbor(),
        )))
    }

    /// `POST W/groups/{xid}/head` (profile 6.6).
    async fn head(&self, xid: &[u8; 32], body: &[u8]) -> Answer {
        // G1.
        let nonce = wire::head_request(body).ok_or(Refusal::new(ErrorName::Malformed))?;
        let mut tx = self.pool.begin().await?;
        store::lock_group(&mut tx, xid).await?;

        // G3.
        let Some(record) = store::record(&mut tx, xid).await? else {
            return Err(Refusal::new(ErrorName::UnknownGroup));
        };
        let rows = store::rows(&mut tx, xid).await?;
        let chain = replay_rows(xid, &rows)?;
        let (Some(tip), Some(state)) = (rows.last(), chain.last()) else {
            return Err(corrupt(xid, "chain"));
        };

        // G6.
        let ours = state.state.policy.witness == self.key;
        if ours
            && store::recovering(&mut tx, &self.key_bytes)
                .await?
                .unwrap_or(true)
        {
            return Err(Refusal::new(ErrorName::WitnessRecovering));
        }
        // G7.
        if let Some(refusal) = finding(&record_of(xid, &record)?) {
            return Err(refusal);
        }
        // G9.
        if !ours {
            return Err(Refusal::new(ErrorName::NotWitness));
        }
        self.at(Point::HeadGatesPassed).await?;

        // The head is signed while this transaction holds the group's turn
        // and, from here, the key's: a recovery that began in another group
        // after G6 is seen, and one that starts now waits.
        if store::recovering_shared(&mut tx, &self.key_bytes)
            .await?
            .unwrap_or(true)
        {
            return Err(Refusal::new(ErrorName::WitnessRecovering));
        }
        let head = build::head(
            &self.signer,
            xid,
            tip.seq,
            &tip.entry_hash,
            self.now(),
            nonce,
        );
        self.counters.heads.fetch_add(1, Ordering::SeqCst);
        // Nothing was written; ending the transaction releases both turns.
        tx.commit().await?;
        Ok(ok(StatusCode::OK, &wire::head_cbor(&head)))
    }

    /// `POST W/groups/{xid}/entries` (profile 6.7). No clock is read.
    async fn deliver(&self, xid: &[u8; 32], body: &[u8]) -> Answer {
        // G1, the container. A request refused here is not inspected.
        let settled = RawSettled::from_bytes(body).ok_or(Refusal::new(ErrorName::Malformed))?;

        // G2. Receipt inspection, in a transaction of its own that commits
        // before the request goes on: recovery stands whatever follows.
        {
            let mut tx = self.pool.begin().await?;
            if self
                .inspect(&mut tx, xid, &settled.op, &settled.receipt)
                .await?
            {
                tx.commit().await?;
            }
        }

        // G1, the entry (§14 step 1).
        let entry = Entry::decode(&settled.op)
            .map_err(|reason| Refusal::new(ErrorName::EntryRejected).reason(reason.name()))?;

        let mut tx = self.pool.begin().await?;
        store::lock_group(&mut tx, xid).await?;

        // G3.
        let Some(record) = store::record(&mut tx, xid).await? else {
            return Err(Refusal::new(ErrorName::UnknownGroup));
        };
        let rows = store::rows(&mut tx, xid).await?;
        let tip = tip_of(&rows);

        // G4. A founding entry is the chain's own first entry; any other
        // entry's parent is a row.
        let parent_at = match &entry.parent {
            None => {
                if rows.first().map(|r| r.entry_hash) != Some(entry.entry_hash) {
                    return Err(
                        Refusal::new(ErrorName::EntryRejected).reason(Reason::XidMismatch.name())
                    );
                }
                None
            }
            Some(parent) => match rows.iter().position(|r| r.entry_hash == *parent) {
                Some(at) => Some(at),
                None => return Err(Refusal::new(ErrorName::ParentUnknown).tip(tip)),
            },
        };

        // G5. An entry of the chain. The row is not changed.
        if rows.iter().any(|r| r.entry_hash == entry.entry_hash) {
            let placed = Placed {
                tip,
                placed: PlacedAs::Known,
            };
            return Ok(ok(StatusCode::OK, &placed.to_cbor()));
        }

        // G10. The check against the state at the parent, as step 4 of
        // profile 5.8.
        let chain = replay_rows(xid, &rows)?;
        let prior = parent_at.and_then(|at| chain.get(at));
        let keys = read_keys(xid, prior, &settled.op, &settled.keys)?;
        let checked = check(xid, prior, &settled.op, &keys).map_err(rejected)?;
        let extends = match &checked {
            Checked::Applied(applied) => {
                settle::settles(xid, prior.map(|p| &p.state), applied, &settled.receipt)
                    .map_err(|fault| Refusal::new(ErrorName::NotSettled).reason(fault.name()))?;
                tip.is_some_and(|t| Some(t.entry) == entry.parent)
            }
            Checked::Unreadable(u) => {
                if !established(xid, prior, u, &settled.receipt) {
                    return Err(rejected(Rejected {
                        seq: u.seq,
                        reason: Reason::UnreadableUnsettled,
                    }));
                }
                false
            }
        };
        let stored = record_of(xid, &record)?;
        store::durable_commit(&mut tx).await?;

        // G12. A settled entry whose parent is the tip: an imported row.
        if let (true, Checked::Applied(applied), Some(prior)) = (extends, &checked, prior) {
            let exit = settled.receipt.by == By::Exit;
            let signer = if exit {
                prior.state.policy.exit.clone()
            } else {
                Some(prior.state.policy.witness.clone())
            }
            .ok_or_else(|| corrupt(xid, "exit key"))?;
            let own = !exit && signer == self.key;
            store::insert_row(
                &mut tx,
                store::NewRow {
                    xid,
                    seq: applied.seq,
                    entry_hash: &entry.entry_hash,
                    parent: entry.parent.as_ref(),
                    time: settled.receipt.time,
                    signer: &signer.encoded(),
                    exit,
                    own,
                    receipt: (!own).then_some(&settled.receipt.sig),
                    op: &settled.op,
                    keys: &keys_column(&settled.keys),
                },
            )
            .await?;
            // The record's tip moves with the row when it holds no finding,
            // and stays as it was when it holds one (§14.1).
            if finding(&stored).is_none() {
                let mut moved = stored;
                moved.tip = Some(StoredTip {
                    seq: applied.seq,
                    entry_hash: entry.entry_hash,
                });
                if !store::swap_record(&mut tx, xid, &record, &moved.encode()).await? {
                    return Err(Refusal::new(ErrorName::Unavailable));
                }
            }
            tx.commit().await?;
            let placed = Placed {
                tip: Some(Tip {
                    seq: applied.seq,
                    entry: entry.entry_hash,
                }),
                placed: PlacedAs::Chain,
            };
            return Ok(ok(StatusCode::CREATED, &placed.to_cbor()));
        }

        // G12. Anything else is a rival, judged by the verifier on a bundle
        // built on the witness's chain. Signing own receipts for that
        // bundle produces receipts of rows that exist, which recovery does
        // not stop.
        let entries = rows
            .iter()
            .map(|row| self.settled_of(xid, row))
            .collect::<Option<Vec<RawSettled>>>()
            .ok_or_else(|| corrupt(xid, "row"))?;
        let bundle = bundle_bytes(&entries, &settled);
        let judge = |against: &Stored| {
            verify(&Input {
                xid: *xid,
                bundle: &bundle,
                stored: Some(against),
                // The bundle has no head, so no clock is consulted.
                now: 0,
                nonce: None,
                grant: None,
                cap: None,
            })
            .stored
        };
        // First against the tip alone: does the rival show anything? A
        // rival that fails a check or is retired evidence shows nothing.
        let tip_only = Stored {
            tip: stored.tip,
            ..Stored::default()
        };
        let shown = judge(&tip_only);
        if shown.conflict.is_none() && shown.unsupported.is_none() {
            let placed = Placed {
                tip,
                placed: PlacedAs::Ignored,
            };
            return Ok(ok(StatusCode::OK, &placed.to_cbor()));
        }
        // Then against the record: the verifier merges the finding as
        // §14.1 says. The record's tip and head stay as they were.
        let mut merged = judge(&stored);
        merged.tip = stored.tip;
        merged.head = stored.head;
        let merged = merged.encode();
        let changed = merged != record;
        if changed {
            if !store::swap_record(&mut tx, xid, &record, &merged).await? {
                return Err(Refusal::new(ErrorName::Unavailable));
            }
            tx.commit().await?;
        }
        let placed = Placed {
            tip,
            placed: PlacedAs::Rival,
        };
        let status = if changed {
            StatusCode::CREATED
        } else {
            StatusCode::OK
        };
        Ok(ok(status, &placed.to_cbor()))
    }

    /// `GET W/groups/{xid}/entries/{seq}` (profile 6.8). The same under a
    /// finding and during recovery: a row never changes.
    async fn read(&self, xid: &[u8; 32], seq: u64) -> Answer {
        let mut conn = self.pool.acquire().await?;
        // G3.
        if store::record(&mut conn, xid).await?.is_none() {
            return Err(Refusal::new(ErrorName::UnknownGroup));
        }
        // G5.
        let Some(row) = store::row_at(&mut conn, xid, seq).await? else {
            let tip = store::tip(&mut conn, xid)
                .await?
                .map(|(seq, entry)| Tip { seq, entry });
            return Err(Refusal::new(ErrorName::UnknownSequence).tip(tip));
        };
        Ok(wire::bytes_response(
            StatusCode::OK,
            self.settled_bytes(xid, &row)?,
        ))
    }

    /// `POST W/custody` (profile 10.2). G0 and G1 only.
    async fn custody(&self, body: &[u8]) -> Answer {
        let asked = wire::custody_request(body).ok_or(Refusal::new(ErrorName::Malformed))?;
        let reported = self.custodian.held(&asked).await.map_err(|error| {
            tracing::error!(%error, "group witness: custody source failed");
            Refusal::new(ErrorName::Unavailable)
        })?;
        // `held` is a subset of the request, in the request's order.
        let mut held: Vec<Key> = Vec::new();
        for key in &asked {
            if (*key == self.key || reported.contains(key)) && !held.contains(key) {
                held.push(key.clone());
            }
        }
        Ok(ok(StatusCode::OK, &wire::custody_cbor(&held, self.now())))
    }

    // -----------------------------------------------------------------------
    // Receipt inspection (rule 11)
    // -----------------------------------------------------------------------

    /// Inspect one receipt against the witness's key, reading and writing
    /// through `conn`. When it verifies under the key and no row explains
    /// it, the key is put into recovery in `conn`'s transaction and the
    /// answer is `true`: the caller commits. A receipt that does not verify
    /// changes nothing.
    async fn inspect(
        &self,
        conn: &mut PgConnection,
        xid: &[u8; 32],
        op: &[u8],
        receipt: &Receipt,
    ) -> sqlx::Result<bool> {
        let Some(readable) = inspect::read(op) else {
            return Ok(false);
        };
        let mut sequences = readable.named.clone();
        if let Some(parent) = &readable.parent
            && let Some(at) = store::seq_of(conn, xid, parent).await?
        {
            let next = at.saturating_add(1);
            if !sequences.contains(&next) {
                sequences.push(next);
            }
        }
        let mut unexplained = None;
        for seq in sequences {
            // Both transcripts, whatever `by` says.
            for by in [By::Witness, By::Exit] {
                let as_labelled = Receipt {
                    by,
                    time: receipt.time,
                    sig: receipt.sig,
                };
                if !settle::receipt_verifies(
                    &self.key,
                    xid,
                    seq,
                    &readable.entry_hash,
                    &as_labelled,
                ) {
                    continue;
                }
                let explained = by == By::Witness
                    && store::explains(
                        conn,
                        xid,
                        seq,
                        &readable.entry_hash,
                        &self.key_bytes,
                        receipt.time,
                    )
                    .await?;
                if !explained {
                    unexplained = Some((seq, by));
                }
            }
        }
        let Some((seq, by)) = unexplained else {
            return Ok(false);
        };
        tracing::error!(
            xid = %wire::bytes32_to_path(xid),
            seq,
            "group witness: a receipt under this key that no row explains; the key is in recovery"
        );
        store::durable_commit(conn).await?;
        store::set_recovering(conn, &self.key_bytes, true).await?;
        store::insert_evidence(
            conn,
            &self.key_bytes,
            store::Evidence {
                xid,
                seq,
                entry_hash: &readable.entry_hash,
                time: receipt.time,
                exit: by == By::Exit,
                receipt: &receipt.sig,
            },
        )
        .await?;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flag_is_exactly_one_or_unset() {
        assert!(matches!(flag_from_env(None), Ok(false)));
        assert!(matches!(flag_from_env(Some("1")), Ok(true)));
        for other in ["", "0", "true", "yes", "01", " 1"] {
            assert!(flag_from_env(Some(other)).is_err(), "{other:?}");
        }
    }

    #[test]
    fn a_seed_is_64_hex_digits() {
        let seed = [0xabu8; 32];
        assert_eq!(seed_from_hex(&seed_to_hex(&seed)), Some(seed));
        assert_eq!(
            seed_from_hex(&format!("{}\n", seed_to_hex(&seed))),
            Some(seed)
        );
        assert_eq!(seed_from_hex("ab"), None);
        assert_eq!(seed_from_hex(&"zz".repeat(32)), None);
        assert_eq!(seed_from_hex(&"ab".repeat(33)), None);
    }

    #[test]
    fn unsafe_settings_are_named() {
        let on = |fsync: &str, fpw: &str| DbSettings {
            fsync: fsync.into(),
            full_page_writes: fpw.into(),
        };
        assert!(on("on", "on").unsafe_reason().is_none());
        assert!(on("off", "on").unsafe_reason().is_some());
        assert!(on("on", "off").unsafe_reason().is_some());
    }

    #[test]
    fn the_lower_finding_governs_and_a_tie_is_unsupported() {
        use identikey_group::StoredConflict;
        let record = |conflict: Option<u64>, unsupported| Stored {
            conflict: conflict.map(|seq| StoredConflict::new(seq, [1; 32], [2; 32])),
            unsupported,
            ..Stored::default()
        };
        assert!(finding(&record(None, None)).is_none());
        let name = |r: Option<Refusal>| r.map(|r| (r.error, r.seq));
        assert_eq!(
            name(finding(&record(Some(4), None))),
            Some((ErrorName::GroupConflict, Some(4)))
        );
        assert_eq!(
            name(finding(&record(Some(2), Some(4)))),
            Some((ErrorName::GroupConflict, Some(2)))
        );
        assert_eq!(
            name(finding(&record(Some(4), Some(2)))),
            Some((ErrorName::GroupUnsupported, Some(2)))
        );
        assert_eq!(
            name(finding(&record(Some(3), Some(3)))),
            Some((ErrorName::GroupUnsupported, Some(3)))
        );
    }
}
